package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ratelimit"
)

func TestReportsOfANodeFillABoundedPartOfTheAuditLog(t *testing.T) {
	srv, handler, st := newDDNSServer(t)
	srv.agentLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	for i := range nodeAuditLimit + 40 {
		body := fmt.Sprintf(`{"node_id":%q,"kind":"ssh_login","user":"u%d","address":"203.0.113.5","method":"password"}`, nodeID, i)
		if rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", body, token); rec.Code != http.StatusOK {
			t.Fatalf("event: %d", rec.Code)
		}
	}
	for range 5 {
		srv.handleSSHPressure(nodeID, &sshPressurePayload{Failures: 1, SuspectSuccess: []sshSuspectSuccess{{Address: "203.0.113.9", User: "root", PriorFailures: 9}}})
	}
	count := func() (n int) {
		for _, ev := range st.AuditEvents() {
			if ev.NodeID == nodeID && ev.Decision == "observe" {
				n++
			}
		}
		return n
	}
	if n := count(); n != nodeAuditLimit {
		t.Fatalf("%d rows, want %d", n, nodeAuditLimit)
	}
	// What an operator does to the node, and what somebody else does in its
	// name, does not depend on the budget.
	doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", `{"node_id":"`+nodeID+`"}`, "wrong")
	if len(auditsOf(st.AuditEvents(), "agent.auth")) != 1 {
		t.Fatal("a refused sign-in is not audited once the budget is used up")
	}
	serverClock(t, srv).advance(loginNoticeWindow + time.Second)
	srv.sendLoginSummaries(false)
	srv.sendLoginSummaries(false)
	sums := auditsOf(st.AuditEvents(), "node.audit_summary")
	if len(sums) != 1 || sums[0].NodeID != nodeID || sums[0].Metadata["held_back"] != "50" || !strings.Contains(sums[0].Metadata["actions"], "ssh.login") {
		t.Fatalf("summary %+v", sums)
	}
	doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", `{"node_id":"`+nodeID+`","kind":"later"}`, token)
	if len(auditsOf(st.AuditEvents(), "agent.event")) != 1 {
		t.Fatal("nothing is audited after the window")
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
