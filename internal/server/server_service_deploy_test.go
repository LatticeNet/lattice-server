package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	a1WebKey   = "node_a1/systemd/web.service"
	trialBody  = `{"node_id":"node_a1","unit":"web.service","mode":"dropin","exec_start":"/opt/web/web-2","memory_max_mb":256,"local_check":{"kind":"http","port":7001,"path":"/up"},"reason":"version 2"}`
	trialArmed = "lattice-trial: armed=1000 now=1010\n"
)

// deployFixture is node_a1 and node_b2, both of which can be changed.
type deployFixture struct{ *meteredFixture }

func newDeployFixture(t *testing.T) *deployFixture {
	t.Helper()
	f := &deployFixture{newMeteredFixture(t, "node_a1", "node_b2")}
	for _, nodeID := range []string{"node_a1", "node_b2"} {
		f.host(nodeID, nil)
	}
	f.report("node_a1", "units", listening("web.service", "tcp/127.0.0.1:7001"), listening("two.service", "tcp/*:7002", "tcp/*:7003"))
	f.report("node_b2", "units", listening("ledgerd.service", "tcp/*:39991"))
	return f
}

// automation is a token as the lattice command and its MCP server get one.
func (f *deployFixture) automation(scopes []string, nodes ...string) string {
	f.t.Helper()
	return automationToken(f.t, f.handler, f.cookies, f.csrf, scopes, nodes)
}

func automationToken(t *testing.T, h http.Handler, cookies []*http.Cookie, csrf string, scopes, nodes []string) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	body := mustJSON(t, map[string]any{"name": "agent-desk", "tier": "automation", "scopes": scopes, "server_allowlist": nodes})
	decodeOK(t, doJSON(t, h, http.MethodPost, "/api/tokens", string(body), cookies, csrf), "token", &out)
	return out.Token
}

// ask sends a request, by the operator's session when token is empty.
func (f *deployFixture) ask(token, method, path, body string, into any) (status int, code string) {
	f.t.Helper()
	var res *http.Response
	if token == "" {
		res = doJSON(f.t, f.handler, method, path, body, f.cookies, f.csrf)
	} else {
		res = doBearerJSON(f.t, f.handler, method, path, body, token)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, errorCodeFromHTTPResponse(f.t, res)
	}
	if into != nil {
		if err := json.NewDecoder(res.Body).Decode(into); err != nil {
			f.t.Fatal(err)
		}
	}
	return res.StatusCode, ""
}

func (f *deployFixture) refused(what, token, path, body string, status int, code string) {
	f.t.Helper()
	if gotStatus, gotCode := f.ask(token, http.MethodPost, path, body, nil); gotStatus != status || gotCode != code {
		f.t.Errorf("%s = %d %s, want %d %s", what, gotStatus, gotCode, status, code)
	}
}

func (f *deployFixture) propose(token, kind, body string) (out model.ServiceProposalResult) {
	f.t.Helper()
	if status, code := f.ask(token, http.MethodPost, "/api/services/"+kind, body, &out); status != http.StatusOK {
		f.t.Fatalf("propose %s = %d %s", kind, status, code)
	}
	if out.Status != model.ApprovalPending || out.Approval == nil || out.Approval.ID != out.ApprovalID || out.PlanSHA256 != approvalPlanSHA(*out.Approval) || out.Summary == "" {
		f.t.Fatalf("propose %s: %+v", kind, out)
	}
	return out
}

func approveBody(p model.ServiceProposalResult) string {
	return fmt.Sprintf(`{"approval_id":%q,"queue_apply":true,"plan_sha256":%q}`, p.ApprovalID, p.PlanSHA256)
}

// approve approves a proposal at the console and returns the order that the node
// gets for it.
func (f *deployFixture) approve(p model.ServiceProposalResult) agentTaskView {
	f.t.Helper()
	if status, code := f.ask("", http.MethodPost, "/api/network/approvals/approve", approveBody(p), nil); status != http.StatusOK {
		f.t.Fatalf("approve = %d %s", status, code)
	}
	tasks := f.lease(p.Approval.NodeID)
	if len(tasks) != 1 {
		f.t.Fatalf("%d orders after the approval", len(tasks))
	}
	return tasks[0]
}

func (f *deployFixture) lease(nodeID string) (tasks []agentTaskView) {
	f.t.Helper()
	if status, _ := f.ask(f.tokens[nodeID], http.MethodGet, "/api/agent/tasks?node_id="+nodeID, "", &tasks); status != http.StatusOK {
		f.t.Fatalf("tasks of %s = %d", nodeID, status)
	}
	return tasks
}

func (f *deployFixture) finish(nodeID string, task agentTaskView, exit int, stdout, stderr string) {
	f.t.Helper()
	body := mustJSON(f.t, map[string]any{"node_id": nodeID, "result": model.TaskResult{TaskID: task.ID, LeaseID: task.LeaseID, ExitCode: exit, Stdout: stdout, Stderr: stderr, FinishedAt: f.clock.now()}})
	if status, code := f.ask(f.tokens[nodeID], http.MethodPost, "/api/agent/task-result", string(body), nil); status != http.StatusOK {
		f.t.Fatalf("task result = %d %s", status, code)
	}
}

func (f *deployFixture) approval(id, status string) model.Approval {
	f.t.Helper()
	a, _ := f.store.Approval(id)
	if a.Status != status {
		f.t.Fatalf("approval is %s (%s), want %s", a.Status, a.Reason, status)
	}
	return a
}

func (f *deployFixture) trial() services.Trial {
	f.t.Helper()
	var page servicePage
	f.get(itemPath(a1Web), &page)
	listed := serviceNamed(f.t, f.list("?node_id=node_a1"), "web.service")
	if page.Service.Trial == nil || listed.Trial == nil {
		f.t.Fatalf("no trial: %+v, %+v", page.Service.Trial, listed.Trial)
	}
	if string(mustJSON(f.t, page.Service.Trial)) != string(mustJSON(f.t, listed.Trial)) {
		f.t.Errorf("the page has %+v and the list %+v", page.Service.Trial, listed.Trial)
	}
	return *page.Service.Trial
}

func (f *deployFixture) trialIs(status, reason string) services.Trial {
	f.t.Helper()
	v := f.trial()
	if v.Status != status || v.RevertReason != reason {
		f.t.Fatalf("the trial is %s %q, want %s %q", v.Status, v.RevertReason, status, reason)
	}
	return v
}

// nodeSays reports what the agent read from the status file of the trial.
func (f *deployFixture) nodeSays(trialID, state, reason string) {
	f.t.Helper()
	o := listening("web.service", "tcp/127.0.0.1:7001")
	o.state = fmt.Sprintf(`{"active":"active","sub":"running","trial_id":%q,"trial_state":%q,"trial_reason":%q}`, trialID, state, reason)
	f.report("node_a1", "units", o)
}

func decisionBody(trialID, more string) string {
	return fmt.Sprintf(`{"id":%q,"trial_id":%q%s}`, a1Web, trialID, more)
}

func TestATrialIsProposedApprovedAndPromoted(t *testing.T) {
	f := newDeployFixture(t)
	token := f.automation([]string{"node:read", "service:write"}, "node_a1")

	p := f.propose(token, "trial", trialBody)
	a := f.approval(p.ApprovalID, model.ApprovalPending)
	if a.Plugin != "service" || a.Action != "service.trial" || a.TokenID == "" || a.TokenName != "agent-desk" || a.ActorID == "" || a.Reason != "version 2" {
		t.Errorf("approval = %+v", a)
	}
	for _, line := range []string{"trial_sec: 180\n", "local_check: http://127.0.0.1:7001/up answers 200 to 399\n", "+++ /run/systemd/system/web.service.d/90-lattice-trial.conf\n", "+ExecStart=/opt/web/web-2\n", "+MemoryMax=256M\n", "+Restart=no\n"} {
		if !strings.Contains(a.Plan, line) {
			t.Errorf("the plan lacks %q:\n%s", line, a.Plan)
		}
	}
	if v := f.trialIs(store.TrialPendingApproval, ""); v.TrialID != p.TrialID || v.ApprovalID != p.ApprovalID || v.Mode != "dropin" || v.TrialSec != 180 || v.ExpiresAt != nil || v.LocalCheck == nil {
		t.Errorf("trial = %+v", v)
	}
	// The token reads what it proposed, and that it did.
	var listed struct {
		Approval approvalView `json:"approval"`
	}
	if status, _ := f.ask(token, http.MethodGet, "/api/network/approvals?id="+p.ApprovalID, "", &listed); status != http.StatusOK || listed.Approval.TokenID != a.TokenID || listed.Approval.TokenName != "agent-desk" {
		t.Errorf("the token reads %+v (%d)", listed.Approval, status)
	}
	if n := len(f.lease("node_a1")); n != 0 {
		t.Fatalf("a proposal queued %d orders", n)
	}
	f.refused("a second trial", token, "/api/services/trial", trialBody, http.StatusConflict, apiErrorTrialExists)
	f.refused("a promotion before the start", token, "/api/services/promote", decisionBody(p.TrialID, ""), http.StatusConflict, apiErrorTrialNotActive)

	task := f.approve(p)
	trial := f.store.ServiceLedger().Trials[a1WebKey]
	if task.Script != services.TrialScript(trial) || task.TimeoutSec != 180 {
		t.Errorf("the order takes %d s and is\n%s", task.TimeoutSec, task.Script)
	}
	f.clock.advance(20 * time.Second)
	began := f.clock.now().Add(-10 * time.Second)
	f.finish("node_a1", task, 0, trialArmed, "")
	f.approval(p.ApprovalID, model.ApprovalApplied)
	if v := f.trialIs(store.TrialActive, ""); !v.StartedAt.Equal(began) || !v.ExpiresAt.Equal(began.Add(3*time.Minute)) {
		t.Errorf("began %s and ends %s, want %s and three minutes", v.StartedAt, v.ExpiresAt, began)
	}

	f.refused("a trial of another id", token, "/api/services/promote", decisionBody("trial_other", ""), http.StatusNotFound, model.APIErrorNotFound)
	keep := f.propose(token, "promote", decisionBody(p.TrialID, `,"name":"Web","note":"second version"`))
	f.refused("a second decision", token, "/api/services/revert", decisionBody(p.TrialID, ""), http.StatusConflict, apiErrorProposalOpen)
	task = f.approve(keep)
	if task.TimeoutSec != 120 || !strings.Contains(task.Script, "lattice-promote") {
		t.Errorf("the order takes %d s", task.TimeoutSec)
	}
	if _, signed := f.store.ServiceLedger().Declarations[a1WebKey]; signed {
		t.Error("declared before the node promoted it")
	}
	f.finish("node_a1", task, 0, "", "")
	f.approval(keep.ApprovalID, model.ApprovalApplied)
	f.trialIs(store.TrialPromoted, "")
	admin, _ := f.store.UserByUsername("admin")
	d := f.store.ServiceLedger().Declarations[a1WebKey]
	if d.State != store.ServiceDeclared || d.SignedBy != admin.ID || d.Name != "Web" || d.Note != "second version" || len(d.Snapshot.Listen) != 1 {
		t.Errorf("declaration = %+v", d)
	}
	f.clock.advance(time.Hour)
	f.trialIs(store.TrialPromoted, "")
}

func TestATrialEndsAsTheNodeSays(t *testing.T) {
	f := newDeployFixture(t)
	start := func() model.ServiceProposalResult {
		t.Helper()
		p := f.propose("", "trial", trialBody)
		f.finish("node_a1", f.approve(p), 0, trialArmed, "")
		f.trialIs(store.TrialActive, "")
		return p
	}

	p := start()
	keep := f.propose("", "promote", decisionBody(p.TrialID, ""))
	f.nodeSays(p.TrialID, "reverted", "check_failed")
	f.trialIs(store.TrialReverted, "check_failed")
	f.refused("approving to keep what is gone", "", "/api/network/approvals/approve", approveBody(keep), http.StatusConflict, model.APIErrorApprovalStale)
	f.approval(keep.ApprovalID, model.ApprovalRejected)

	// The status of the last trial says nothing about the next one.
	p = start()
	f.clock.advance(4 * time.Minute)
	f.trialIs(store.TrialReverted, services.ReasonDeadline)
	f.refused("keeping it too late", "", "/api/services/promote", decisionBody(p.TrialID, ""), http.StatusConflict, apiErrorTrialNotActive)

	p = start()
	keep = f.propose("", "promote", decisionBody(p.TrialID, ""))
	f.clock.advance(3*time.Minute + time.Second)
	f.refused("approving too late", "", "/api/network/approvals/approve", approveBody(keep), http.StatusConflict, model.APIErrorApprovalStale)
	f.clock.advance(time.Minute)

	p = start()
	f.finish("node_a1", f.approve(f.propose("", "revert", decisionBody(p.TrialID, ""))), 0, "", "")
	f.trialIs(store.TrialReverted, services.ReasonOperator)

	p = f.propose("", "trial", trialBody)
	f.finish("node_a1", f.approve(p), 1, "", "lattice-trial: the check of web.service does not pass")
	f.trialIs(store.TrialFailed, services.ReasonApplyFailed)
	if a := f.approval(p.ApprovalID, model.ApprovalRejected); !strings.Contains(a.Reason, "does not pass") {
		t.Errorf("reason %q", a.Reason)
	}

	p = f.propose("", "trial", trialBody)
	if status, _ := f.ask("", http.MethodPost, "/api/network/approvals/reject", fmt.Sprintf(`{"approval_id":%q}`, p.ApprovalID), nil); status != http.StatusOK {
		t.Fatalf("reject = %d", status)
	}
	f.trialIs(store.TrialFailed, services.ReasonRejected)
}

func TestWhereNoServiceCanBeChanged(t *testing.T) {
	f := newDeployFixture(t)
	runtime := func(change func(*agentRuntimeConfig)) func() {
		return func() {
			f.srv.agentRuntimeMu.Lock()
			defer f.srv.agentRuntimeMu.Unlock()
			c := f.srv.agentRuntime["node_a1"]
			change(&c)
			f.srv.agentRuntime["node_a1"] = c
		}
	}
	node := func(change func(*model.Node)) func() { return func() { f.host("node_a1", change) } }
	for name, set := range map[string]func(){
		"disabled":       node(func(n *model.Node) { n.Disabled = true }),
		"draining":       node(func(n *model.Node) { n.Lifecycle = "draining" }),
		"a Mac":          node(func(n *model.Node) { n.HostFacts.OS = "darwin" }),
		"OpenWrt":        node(func(n *model.Node) { n.HostFacts.InitSystem = "procd" }),
		"observe":        node(func(n *model.Node) { n.AgentLevel = model.AgentLevelObserve }),
		"private":        node(func(n *model.Node) { n.AgentLevel = model.AgentLevelPrivate }),
		"frozen":         node(func(n *model.Node) { n.AgentFrozen = true }),
		"no exec":        runtime(func(c *agentRuntimeConfig) { c.NoExec = true }),
		"exec not given": runtime(func(c *agentRuntimeConfig) { c.AllowExec = false }),
	} {
		f.host("node_a1", func(n *model.Node) { n.Disabled = false })
		p := f.propose("", "trial", trialBody)
		set()
		f.refused(name+": approve", "", "/api/network/approvals/approve", approveBody(p), http.StatusConflict, apiErrorNodeNotEligible)
		if status, _ := f.ask("", http.MethodPost, "/api/network/approvals/reject", fmt.Sprintf(`{"approval_id":%q}`, p.ApprovalID), nil); status != http.StatusOK {
			t.Fatalf("reject = %d", status)
		}
		f.refused(name+": propose", "", "/api/services/trial", trialBody, http.StatusConflict, apiErrorNodeNotEligible)
		n, _ := f.store.Node("node_a1")
		n.Disabled, n.Lifecycle, n.AgentLevel, n.AgentFrozen = false, "", "", false
		if err := f.store.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	f.host("node_a1", nil)

	f.refused("the agent", "", "/api/services/trial", strings.Replace(trialBody, "web.service", "lattice-agent.service", 1), http.StatusConflict, apiErrorProtectedUnit)
	f.refused("sshd", "", "/api/services/trial", strings.Replace(trialBody, "web.service", "sshd.service", 1), http.StatusConflict, apiErrorProtectedUnit)
	f.refused("no node", "", "/api/services/trial", strings.Replace(trialBody, "node_a1", "node_zz", 1), http.StatusNotFound, model.APIErrorNotFound)
	f.refused("ten minutes and more", "", "/api/services/trial", strings.Replace(trialBody, `"mode"`, `"trial_sec":601,"mode"`, 1), http.StatusBadRequest, model.APIErrorBadRequest)

	p := f.propose("", "trial", trialBody)
	if err := f.store.SetNodeCapability(store.NodeCapability{NodeID: "node_a1", Capability: servicePlugin, State: store.CapabilityExcluded, Reason: "kept by hand"}); err != nil {
		t.Fatal(err)
	}
	f.refused("an excluded node", "", "/api/services/trial", trialBody, http.StatusForbidden, model.APIErrorForbidden)
	f.refused("approving for an excluded node", "", "/api/network/approvals/approve", approveBody(p), http.StatusForbidden, model.APIErrorForbidden)
}

func TestOnlyAPersonApprovesAPlanForAService(t *testing.T) {
	f := newDeployFixture(t)
	f.srv.approvalAutoRules = []approvalAutoRule{{Name: "service", Plugin: servicePlugin, Queue: true}, {Name: "wireguard", Plugin: "wireguard", Queue: true}}
	p := f.propose("", "trial", trialBody)
	f.approval(p.ApprovalID, model.ApprovalPending)

	everything := createPAT(t, f.handler, f.cookies, f.csrf, []string{"*"}, nil)
	f.refused("a token with every scope", everything, "/api/network/approvals/approve", approveBody(p), http.StatusForbidden, apiErrorSessionRequired)
	f.refused("without the order", "", "/api/network/approvals/approve", strings.Replace(approveBody(p), "true", "false", 1), http.StatusBadRequest, model.APIErrorBadRequest)
	f.refused("without the hash", "", "/api/network/approvals/approve", fmt.Sprintf(`{"approval_id":%q,"queue_apply":true}`, p.ApprovalID), http.StatusBadRequest, model.APIErrorBadRequest)
	f.refused("with another hash", "", "/api/network/approvals/approve", strings.Replace(approveBody(p), p.PlanSHA256, strings.Repeat("0", 64), 1), http.StatusConflict, model.APIErrorApprovalStale)

	// A plan that a token made waits for a person, whatever it is about.
	ctx := withPrincipal(t.Context(), principal{Principal: rbac.Principal{TokenID: "tok_1"}, viaBearer: true})
	byToken, err := f.srv.submitApproval(ctx, model.Approval{ID: "approval_wg", NodeID: "node_a1", Plugin: "wireguard", Action: "apply-config", Plan: "x", Status: model.ApprovalPending})
	if err != nil || byToken.Status != model.ApprovalPending || byToken.TokenID != "tok_1" || byToken.ActorID != "token:tok_1" {
		t.Fatalf("%+v, %v", byToken, err)
	}
	f.refused("a token decides about a token's plan", everything, "/api/network/approvals/approve", `{"approval_id":"approval_wg","queue_apply":true}`, http.StatusForbidden, apiErrorSessionRequired)

	enableAdminTOTP(t, f.store)
	f.refused("without the second factor", "", "/api/network/approvals/approve", approveBody(p), http.StatusForbidden, apiErrorStepUpRequired)
	grant := adminStepUp(t, f.srv, f.store, f.cookies[0].Value)
	if status, code := f.ask("", http.MethodPost, "/api/network/approvals/approve", withGrant(t, approveBody(p), grant), nil); status != http.StatusOK {
		t.Fatalf("with the second factor = %d %s", status, code)
	}
}

// What is approved is what was shown: a ledger that says something else stops it.
func TestAPlanThatNoLongerFitsItsTrial(t *testing.T) {
	f := newDeployFixture(t)
	p := f.propose("", "trial", trialBody)
	if err := f.store.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		trial := l.Trials[a1WebKey]
		trial.Spec.ExecStart = "/bin/other"
		l.Trials[a1WebKey] = trial
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.refused("another trial than the one shown", "", "/api/network/approvals/approve", approveBody(p), http.StatusConflict, model.APIErrorApprovalStale)
	f.approval(p.ApprovalID, model.ApprovalRejected)
	if n := len(f.lease("node_a1")); n != 0 {
		t.Errorf("%d orders", n)
	}
}
