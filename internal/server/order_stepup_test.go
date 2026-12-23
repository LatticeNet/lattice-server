package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// orderRequests are the calls requireOrderStepUp stands in front of. Each body
// is complete but for the grant.
var orderRequests = []struct{ name, path, body string }{
	{"task create", "/api/tasks", `{"targets":["order-node"],"script":"true"}`},
	{"task rerun", "/api/tasks/rerun", `{"id":"order-task"}`},
	{"terminal open", "/api/terminal/sessions", `{"node_id":"order-node"}`},
	{"approve and queue", "/api/network/approvals/approve", `{"approval_id":"order-approval","queue_apply":true}`},
	{"token create", "/api/tokens", `{"name":"order-token","scopes":["node:read"],"ttl_hours":1}`},
	{"user create", "/api/users", `{"username":"order-user","scopes":["node:read"]}`},
	{"user update", "/api/users/update", `{"id":"order-other","scopes":["node:read"]}`},
	{"user delete", "/api/users/delete", `{"id":"order-other"}`},
	{"node enroll", "/api/nodes/enroll-token", `{"node_id":"order-new","name":"order-new"}`},
	{"node token rotation", "/api/nodes/rotate-token", `{"node_id":"order-node"}`},
	{"sing-box add", "/api/proxy/managed/add", `{"node_id":"order-node","protocol":"vless"}`},
	{"address script", "/api/nodes/ip-config", `{"node_id":"order-node","mode":"script","script":"echo 192.0.2.1"}`},
}

func seedOrderTargets(t *testing.T, st *store.Store) {
	t.Helper()
	for _, err := range []error{
		st.UpsertNode(model.Node{ID: "order-node", Name: "order-node", CreatedAt: time.Now().UTC()}),
		st.CreateTask(model.Task{ID: "order-task", Targets: []string{"order-node"}, Interpreter: "sh", Script: "true", TimeoutSec: 5, OutputLimit: 1024, Status: model.TaskQueued, CreatedAt: time.Now().UTC()}),
		st.UpsertApproval(model.Approval{ID: "order-approval", NodeID: "order-node", Plugin: "manualtask", Action: "apply", Status: model.ApprovalPending}),
		st.UpsertUser(model.User{ID: "order-other", Username: "order-other", Scopes: []string{"audit:read"}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func orderStepUpOf(t *testing.T, h http.Handler, cookies []*http.Cookie) string {
	t.Helper()
	res := doJSON(t, h, http.MethodGet, "/api/me", "", cookies, "")
	defer res.Body.Close()
	var me struct {
		OrderStepUp string `json:"order_step_up"`
	}
	if err := json.NewDecoder(res.Body).Decode(&me); err != nil {
		t.Fatal(err)
	}
	return me.OrderStepUp
}

func TestOrdersNeedAStepUpGrant(t *testing.T) {
	for _, order := range orderRequests {
		t.Run(order.name, func(t *testing.T) {
			f := newSessionCodeFixture(t)
			seedOrderTargets(t, f.st)
			refused := func(body, why string) {
				t.Helper()
				res := f.post(t, order.path, body)
				if res.StatusCode != http.StatusForbidden {
					t.Fatalf("%s: got %d, want 403", why, res.StatusCode)
				}
				if code := errorCodeFromHTTPResponse(t, res); code != apiErrorStepUpRequired {
					t.Fatalf("%s: code %q, want %q", why, code, apiErrorStepUpRequired)
				}
			}
			refused(order.body, "without a grant")
			refused(withGrant(t, order.body, "made-up"), "with an unknown grant")
			grant := adminStepUp(t, f.srv, f.st, f.cookies[0].Value)
			serverClock(t, f.srv).advance(orderStepUpTTL)
			refused(withGrant(t, order.body, grant), "with an expired grant")

			grant = adminStepUp(t, f.srv, f.st, f.cookies[0].Value)
			serverClock(t, f.srv).advance(orderStepUpTTL - time.Minute)
			if res := f.post(t, order.path, withGrant(t, order.body, grant)); res.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(res.Body)
				t.Fatalf("with a nine minute old grant: got %d: %s", res.StatusCode, raw)
			}
		})
	}
}

func TestOrdersWorkForAnAccountWithoutASecondFactor(t *testing.T) {
	for _, order := range orderRequests {
		t.Run(order.name, func(t *testing.T) {
			handler, st := newTestServer(t)
			seedOrderTargets(t, st)
			cookies, csrf := loginSession(t, handler)
			if state := orderStepUpOf(t, handler, cookies); state != orderStepUpNoSecondFactor {
				t.Fatalf("order_step_up = %q, want %q", state, orderStepUpNoSecondFactor)
			}
			res := doJSON(t, handler, http.MethodPost, order.path, order.body, cookies, csrf)
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(res.Body)
				t.Fatalf("got %d, want 200: %s", res.StatusCode, raw)
			}
		})
	}
}

func TestOrdersByTokenAreNotAskedForACode(t *testing.T) {
	handler, st := newTestServer(t)
	seedOrderTargets(t, st)
	cookies, csrf := loginSession(t, handler)
	token := createPAT(t, handler, cookies, csrf, []string{"task:run"}, nil)
	enableAdminTOTP(t, st)
	if state := orderStepUpOf(t, handler, cookies); state != orderStepUpRequired {
		t.Fatalf("order_step_up = %q, want %q", state, orderStepUpRequired)
	}
	res := doBearerJSON(t, handler, http.MethodPost, "/api/tasks", orderRequests[0].body, token)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("task create by token: got %d, want 200", res.StatusCode)
	}
}

// An approval that queues nothing, and an address setting without a script,
// start nothing on a node.
func TestStepUpIsNotAskedForWhatStartsNothing(t *testing.T) {
	f := newSessionCodeFixture(t)
	seedOrderTargets(t, f.st)
	for path, body := range map[string]string{
		"/api/network/approvals/approve": `{"approval_id":"order-approval"}`,
		"/api/nodes/ip-config":           `{"node_id":"order-node","mode":"static","static_ipv4":"8.8.8.8"}`,
	} {
		if res := f.post(t, path, body); res.StatusCode != http.StatusOK {
			t.Fatalf("%s: got %d, want 200", path, res.StatusCode)
		}
	}
}

func TestOneGrantServesOrdersLongerThanReveals(t *testing.T) {
	f := newSessionCodeFixture(t)
	res := f.post(t, "/api/security/step-up", `{"code":"`+f.code(t, 0)+`"}`)
	var out struct {
		Grant          string    `json:"grant"`
		ExpiresAt      time.Time `json:"expires_at"`
		OrderExpiresAt time.Time `json:"order_expires_at"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if got := out.OrderExpiresAt.Sub(out.ExpiresAt); got != orderStepUpTTL-stepUpGrantTTL {
		t.Fatalf("order_expires_at is %s after expires_at", got)
	}
	admin, _ := f.st.UserByUsername("admin")
	p := principal{sessionID: f.cookies[0].Value}
	p.ActorID = admin.ID
	serverClock(t, f.srv).advance(2 * time.Minute)
	if d := f.srv.decideSecretReveal(p, out.Grant); d.Allowed {
		t.Fatal("a two minute old grant revealed a secret")
	}
	if !f.srv.stepUpGrantCovers(p, out.Grant, orderStepUpTTL) {
		t.Fatal("a two minute old grant no longer covers orders")
	}
}

func TestPasskeyCountsAsSecondFactorOnlyWhereItCanBeVerified(t *testing.T) {
	for publicURL, want := range map[string]string{"https://console.example": orderStepUpRequired, "": orderStepUpNoSecondFactor} {
		st, err := store.Open("")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass, PublicURL: publicURL, DisableRenewalScheduler: true, Logger: log.New(io.Discard, "", 0)})
		if err != nil {
			t.Fatal(err)
		}
		admin, _ := st.UserByUsername("admin")
		if err := st.UpsertWebAuthnCredential(auth.WebAuthnCredential{ID: "wacred_1", UserID: admin.ID, CredentialID: []byte("c")}); err != nil {
			t.Fatal(err)
		}
		p := principal{sessionID: "s"}
		p.ActorID = admin.ID
		if got := srv.orderStepUpState(p); got != want {
			t.Fatalf("public URL %q: state %q, want %q", publicURL, got, want)
		}
	}
}
