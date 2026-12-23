package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestAutomationTokensGiveNoOrders(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	created := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"bot","tier":"automation","scopes":["node:admin","network:plan","monitor:admin"]}`)
	call := func(path, body string) *http.Response {
		return bearerFrom(t, f.handler, http.MethodPost, path, body, created.Token, "192.0.2.10")
	}
	for path, body := range map[string]string{
		"/api/nodes/ip-config":           `{"node_id":"node-a","mode":"script","script":"echo 192.0.2.1"}`,
		"/api/nodes/enroll-token":        `{"node_id":"node-new","name":"node-new"}`,
		"/api/nodes/rotate-token":        `{"node_id":"node-a"}`,
		"/api/nodes/reconfigure-command": `{"node_id":"node-a","agent_launch":{"allow_exec":true}}`,
	} {
		f.want(t, call(path, body), http.StatusForbidden, model.APIErrorCapabilityDenied)
	}
	if n, _ := f.st.Node("node-a"); n.AgentLaunch != nil && n.AgentLaunch.AllowExec {
		t.Error("the refused launch settings were stored")
	}
	f.want(t, call("/api/nodes/ip-config", `{"node_id":"node-a","mode":"auto"}`), http.StatusOK, "")
}

func TestATokenEndsNoLaterThanTheOneThatMadeIt(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	parent := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"parent","scopes":["*"],"ttl_hours":1}`)
	endless := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"endless","scopes":["*"],"ttl_hours":1}`)
	tok, _ := f.st.Token(endless.ID)
	tok.ExpiresAt = time.Time{}
	if err := f.st.UpsertToken(tok); err != nil {
		t.Fatal(err)
	}
	child := func(maker createdToken, body string) model.Token {
		t.Helper()
		var out createdToken
		decodeOK(t, bearerFrom(t, f.handler, http.MethodPost, "/api/tokens", body, maker.Token, "192.0.2.10"), "child token", &out)
		tok, _ := f.st.Token(out.ID)
		return tok
	}
	end := func(id string) time.Time { tok, _ := f.st.Token(id); return tok.ExpiresAt }
	for _, body := range []string{`{"name":"long","scopes":["*"],"ttl_hours":2160}`, `{"name":"bot","tier":"automation","scopes":["node:read"]}`} {
		if got := child(parent, body).ExpiresAt; !got.Equal(end(parent.ID)) {
			t.Errorf("%s ends %s, its maker %s", body, got, end(parent.ID))
		}
	}
	got := child(endless, `{"name":"bot","tier":"automation","scopes":["node:read"]}`).ExpiresAt
	if left := time.Until(got); left <= 0 || left > maxTokenTTLHours*time.Hour {
		t.Errorf("a child of a token without an end has %s left", left)
	}
	if got := child(parent, `{"name":"short","scopes":["node:read"],"ttl_hours":1}`); got.ExpiresAt.After(end(parent.ID)) {
		t.Error("one hour from now is past the maker's end")
	}
}

func TestApprovalsThatTakeEffectAtOnceNeedAGrant(t *testing.T) {
	f := newSessionCodeFixture(t)
	seedOrderTargets(t, f.st)
	for _, a := range []model.Approval{
		{ID: "mirror", Plugin: model.AgentMirrorsApprovalPlugin, Action: model.AgentMirrorsPlanKind, Status: model.ApprovalPending},
		{ID: "beacon", NodeID: "order-node", Plugin: model.BeaconApprovalPlugin, Action: model.BeaconPlanKind, Status: model.ApprovalPending},
	} {
		if err := f.st.UpsertApproval(a); err != nil {
			t.Fatal(err)
		}
		res := f.post(t, "/api/network/approvals/approve", `{"approval_id":"`+a.ID+`","queue_apply":false}`)
		if res.StatusCode != http.StatusForbidden || errorCodeFromHTTPResponse(t, res) != apiErrorStepUpRequired {
			t.Errorf("%s: %d without a grant", a.ID, res.StatusCode)
		}
	}
}

// These two need a discovered line to succeed; the gate stands before that.
func TestSingBoxOrdersOnALineNeedAGrant(t *testing.T) {
	f := newSessionCodeFixture(t)
	seedOrderTargets(t, f.st)
	for path, body := range map[string]string{
		"/api/proxy/managed/users":     `{"node_id":"order-node","line_hash_id":"order-line","bind_user_ids":["u"]}`,
		"/api/proxy/managed/conncheck": `{"node_id":"order-node","name":"order-line"}`,
	} {
		res := f.post(t, path, body)
		if res.StatusCode != http.StatusForbidden || errorCodeFromHTTPResponse(t, res) != apiErrorStepUpRequired {
			t.Errorf("%s: %d without a grant", path, res.StatusCode)
		}
		if res := f.post(t, path, withGrant(t, body, f.grant(t))); res.StatusCode == http.StatusForbidden {
			t.Errorf("%s: refused with a grant", path)
		}
	}
	if res := f.post(t, "/api/proxy/managed/probe", `{"node_id":"order-node"}`); res.StatusCode != http.StatusOK {
		t.Errorf("the probe asks for a grant: %d", res.StatusCode)
	}
}

// A stored automation token is judged by its tier, whatever its scopes say.
func TestNoScopeLetsAnAutomationTokenGiveAnOrder(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	seedOrderTargets(t, f.st)
	created := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"bot","tier":"automation","scopes":["node:admin"]}`)
	tok, _ := f.st.Token(created.ID)
	tok.Scopes = []string{"*"}
	if err := f.st.UpsertToken(tok); err != nil {
		t.Fatal(err)
	}
	for _, order := range orderRequests {
		res := bearerFrom(t, f.handler, http.MethodPost, order.path, order.body, created.Token, "192.0.2.10")
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", order.name, res.StatusCode)
		}
	}
	if n := len(f.st.Tasks()); n != 1 {
		t.Errorf("%d tasks, want the seeded one", n)
	}
}
