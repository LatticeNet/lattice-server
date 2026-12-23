package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/ratelimit"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// auditFixture is one node that may send as often as it likes, and sends of the
// kinds that have a budget.
type auditFixture struct {
	srv           *Server
	st            *store.Store
	nodeID, token string
	handler       http.Handler
}

func newAuditFixture(t *testing.T) *auditFixture {
	t.Helper()
	srv, handler, st := newDDNSServer(t)
	srv.agentLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	return &auditFixture{srv: srv, st: st, nodeID: nodeID, token: token, handler: handler}
}

func (f *auditFixture) login(t *testing.T, user, address string) {
	t.Helper()
	body := fmt.Sprintf(`{"node_id":%q,"kind":"ssh_login","user":%q,"address":%q,"method":"password"}`, f.nodeID, user, address)
	if rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/event", body, f.token); rec.Code != http.StatusOK {
		t.Fatalf("event: %d", rec.Code)
	}
}

func (f *auditFixture) suspect(user, address string) {
	f.srv.handleSSHPressure(f.nodeID, &sshPressurePayload{Failures: 1, SuspectSuccess: []sshSuspectSuccess{{Address: address, User: user, PriorFailures: 9}}})
}

// traceGap is the row a trace batch with lost lines leaves.
func (f *auditFixture) traceGap() {
	r := httptest.NewRequest(http.MethodPost, "/api/agent/trace", nil)
	f.srv.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "trace.ingest.gap"})
}

func (f *auditFixture) rows(action string) []model.AuditEvent {
	return auditsOf(f.st.AuditEvents(), action)
}

func (f *auditFixture) summaries() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, ev := range f.rows("node.audit_summary") {
		out[ev.Metadata["action"]] = ev.Metadata
	}
	return out
}

func TestNoKindOfReportUsesUpTheRoomOfAnother(t *testing.T) {
	f := newAuditFixture(t)
	for range 10 * nodeAuditLimit {
		f.traceGap()
	}
	for i := range loginAuditLimit {
		f.login(t, fmt.Sprintf("u%d", i), "203.0.113.5")
	}
	f.login(t, "root", "203.0.113.9")
	f.suspect("root", "203.0.113.9")
	f.srv.recordRequestAudit(httptest.NewRequest(http.MethodPost, "/api/agent/metrics", nil), model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "singbox.service.state", Decision: "observe"})
	for action, want := range map[string]int{"trace.ingest.gap": nodeAuditLimit, "ssh.login": loginAuditLimit, EventSSHCompromiseSuspected: 1, EventSSHPressureWindow: 1, "singbox.service.state": 1} {
		if got := len(f.rows(action)); got != want {
			t.Errorf("%d rows of %s, want %d", got, action, want)
		}
	}
	serverClock(t, f.srv).advance(loginNoticeWindow + time.Second)
	f.srv.sendLoginSummaries(false)
	f.srv.sendLoginSummaries(false)
	sums := f.summaries()
	if len(sums) != 2 || len(f.rows("node.audit_summary")) != 2 {
		t.Fatalf("summaries %v", sums)
	}
	if got := sums["ssh.login"]; got["held_back"] != "1" || got["left_out"] != "root from 203.0.113.9" {
		t.Errorf("login summary %v", got)
	}
	if got := sums["trace.ingest.gap"]; got["held_back"] != fmt.Sprint(9*nodeAuditLimit) {
		t.Errorf("trace summary %v", got)
	}
	f.login(t, "later", "203.0.113.5")
	if len(f.rows("ssh.login")) != loginAuditLimit+1 {
		t.Error("nothing is audited after the window")
	}
}

func TestASummaryNamesABoundedNumberOfTheLeftOut(t *testing.T) {
	f := newAuditFixture(t)
	for i := range suspectAuditLimit + maxSummaryNames + 7 {
		f.suspect(fmt.Sprintf("u%d", i), "203.0.113.9")
	}
	if got := len(f.rows(EventSSHCompromiseSuspected)); got != suspectAuditLimit {
		t.Fatalf("%d rows, want %d", got, suspectAuditLimit)
	}
	f.srv.sendLoginSummaries(true)
	got := f.summaries()[EventSSHCompromiseSuspected]
	names := strings.Split(got["left_out"], "; ")
	if len(names) != maxSummaryNames || names[0] != fmt.Sprintf("u%d from 203.0.113.9", suspectAuditLimit) || got["not_named"] != "7" {
		t.Fatalf("summary %v", got)
	}
}

func TestAnswersToOrdersAndForeignRequestsHaveNoBudget(t *testing.T) {
	f := newAuditFixture(t)
	result := httptest.NewRequest(http.MethodPost, "/api/agent/task-result", nil)
	beat := httptest.NewRequest(http.MethodPost, "/api/agent/metrics", nil)
	const n = 3 * loginAuditLimit
	for range n {
		f.srv.recordRequestAudit(result, model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "network.apply", Decision: "deny"})
		f.srv.recordRequestAudit(result, model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "agent.update.failed", Decision: "deny"})
		f.srv.recordRequestAudit(beat, model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "agent.update.applied", Decision: "allow"})
		// A result nobody asked for can be sent again and again.
		f.srv.recordRequestAudit(result, model.AuditEvent{ID: id.New("audit"), NodeID: f.nodeID, Action: "task.result", Decision: "deny"})
	}
	for action, want := range map[string]int{"network.apply": n, "agent.update.failed": n, "agent.update.applied": n, "task.result": nodeAuditLimit} {
		if got := len(f.rows(action)); got != want {
			t.Errorf("%d rows of %s, want %d", got, action, want)
		}
	}
	doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/event", `{"node_id":"`+f.nodeID+`"}`, "wrong")
	if len(f.rows("agent.auth")) != 1 {
		t.Error("a refused sign-in is not audited")
	}
}

func TestANodeHasOneRequestBudgetFromAllItsAddresses(t *testing.T) {
	srv, handler, _ := newDDNSServer(t)
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	srv.agentLimiter = ratelimit.New(ratelimit.Config{Rate: 0.001, Burst: 3})
	call := func(bearer string, i int) int {
		req := httptest.NewRequest(http.MethodGet, "/api/agent/tasks?node_id="+nodeID, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:4000", i+1)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	// Someone else who names the node uses up none of it.
	for i := range 6 {
		if got := call("wrong", 100+i); got != http.StatusUnauthorized && got != http.StatusTooManyRequests {
			t.Fatalf("wrong token: %d", got)
		}
	}
	for i := range 3 {
		if got := call(token, i); got != http.StatusOK {
			t.Fatalf("request %d: %d", i, got)
		}
	}
	if got := call(token, 9); got != http.StatusTooManyRequests {
		t.Fatalf("a fourth request from a fourth address: %d", got)
	}
}

func TestAReportedAgentVersionIsShort(t *testing.T) {
	_, handler, st := newDDNSServer(t)
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	long := "v1.2.3\\u0007" + strings.Repeat("9", 900_000)
	for _, path := range []string{"/api/agent/hello", "/api/agent/metrics"} {
		if rec := doAgentRaw(t, handler, http.MethodPost, path, `{"node_id":"`+nodeID+`","version":"`+long+`"}`, token); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		if n, _ := st.Node(nodeID); len(n.AgentVersion) > 64 || !strings.HasPrefix(n.AgentVersion, "v1.2.39") {
			t.Fatalf("%s stored %d bytes", path, len(n.AgentVersion))
		}
	}
}

func TestTaskListGivesNoDigestOfAScriptWithACredential(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	if err := f.st.UpsertApproval(model.Approval{ID: "arm", NodeID: "node-a", Plugin: sshGuardPlugin, Action: sshGuardArmAction, Status: model.ApprovalApproved}); err != nil {
		t.Fatal(err)
	}
	for id, approvalID := range map[string]string{"guard": "arm", "plain": ""} {
		if err := f.st.CreateTask(model.Task{ID: id, ApprovalID: approvalID, Targets: []string{"node-a"}, Script: "sequence = 7001,7002,7003", Status: model.TaskQueued, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	var out struct {
		Tasks []taskView `json:"tasks"`
	}
	decodeOK(t, f.call(t, http.MethodGet, "/api/tasks?limit=10", ""), "tasks", &out)
	if len(out.Tasks) != 2 {
		t.Fatalf("%d tasks", len(out.Tasks))
	}
	task, _ := f.st.Task("guard")
	views := append(out.Tasks, f.srv.toTaskView(task))
	for _, v := range views {
		if (v.ScriptSHA256 != "") != (v.ID == "plain") {
			t.Errorf("%s has digest %q", v.ID, v.ScriptSHA256)
		}
	}
}

func TestARefusedBeaconPortNamesNoReason(t *testing.T) {
	srv, handler, st := beaconFleet(t)
	seedArmApproval(t, st, "arm", "node-t", model.ApprovalApplied, []int{41001, 41002, 41003}, srv.now())
	answer := func(port int) string {
		code, _, raw := planBeacon(t, handler, model.BeaconPlanRequest{NodeID: "node-t", Action: model.BeaconActionEnable, Port: port})
		if code != http.StatusConflict {
			t.Fatalf("port %d: %d %s", port, code, raw)
		}
		raw, _, _ = strings.Cut(raw, `"request_id"`)
		return strings.ReplaceAll(raw, fmt.Sprint(port), "PORT")
	}
	want := answer(51820)
	for _, port := range []int{41001, 58394} {
		if got := answer(port); got != want {
			t.Errorf("port %d answers\n%s\nand the WireGuard port\n%s", port, got, want)
		}
	}
}
