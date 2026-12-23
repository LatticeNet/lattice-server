package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Every audit record of somebody's request names the address it came from,
// whether the handler writes it, a scope check does, or it is a refusal.
func TestPrincipalAuditsNameTheSourceAddress(t *testing.T) {
	handler, st := newTestServer(t)
	seedOrderTargets(t, st)
	cookies, csrf := loginSession(t, handler)
	token := createPAT(t, handler, cookies, csrf, []string{"node:read", "node:admin", "task:run", "netguard:admin"}, []string{"order-node"})
	call := func(method, path, body string, bearer bool) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.77:5000"
		req.Header.Set("Content-Type", "application/json")
		if bearer {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Set("X-Lattice-CSRF", csrf)
			for _, c := range cookies {
				req.AddCookie(c)
			}
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	seen := map[string]bool{}
	for _, ev := range st.AuditEvents() {
		seen[ev.ID] = true
	}
	for _, order := range orderRequests {
		call(http.MethodPost, order.path, order.body, false)
	}
	// Refusals of a confined token: another node, a missing scope, a
	// fleet-wide write.
	call(http.MethodPost, "/api/tasks", `{"targets":["elsewhere"],"script":"true"}`, true)
	call(http.MethodPost, "/api/terminal/sessions", `{"node_id":"order-node"}`, true)
	call(http.MethodPost, "/api/netguard/groups", `{"name":"g"}`, true)
	call(http.MethodPost, "/api/security/cutoff", `{"scope":"fleet"}`, true)
	checked := 0
	for _, ev := range st.AuditEvents() {
		if seen[ev.ID] {
			continue
		}
		checked++
		if ev.Metadata["source_ip"] != "198.51.100.77" {
			t.Errorf("%s (%s %s) has source_ip %q", ev.Action, ev.Decision, ev.Reason, ev.Metadata["source_ip"])
		}
	}
	if checked < len(orderRequests)+4 {
		t.Fatalf("only %d audit records", checked)
	}
}

func TestAuditSourceDoesNotTouchTheCallersEvent(t *testing.T) {
	metadata := map[string]string{"k": "v"}
	p := principal{sourceIP: "198.51.100.7"}
	if got := p.withSource(model.AuditEvent{Metadata: metadata}); got.Metadata["source_ip"] != "198.51.100.7" || got.Metadata["k"] != "v" || len(metadata) != 1 {
		t.Fatalf("event %v, caller's map %v", got.Metadata, metadata)
	}
	if got := p.withSource(model.AuditEvent{Metadata: map[string]string{"source_ip": "192.0.2.1"}}); got.Metadata["source_ip"] != "192.0.2.1" {
		t.Fatal("a named address was replaced")
	}
	if got := (principal{}).withSource(model.AuditEvent{}); got.Metadata != nil {
		t.Fatal("the server's own work got an address")
	}
}

// recordAudit does not know the caller, so an event that names one goes
// through recordPrincipalAudit.
func TestPrincipalAuditsGoThroughOneFunction(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	direct := regexp.MustCompile(`(?s)s\.recordAudit\(model\.AuditEvent\{.{0,400}?ActorID:\s+p\.ActorID`)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if direct.Match(raw) {
			t.Errorf("%s records a caller's audit event with recordAudit", entry.Name())
		}
	}
}
