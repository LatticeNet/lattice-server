package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// lineMetaFleet is a hub (relay-1) whose one line has two exits, exit-b first
// and exit-c second, posting inventories through the agent endpoint. The hub
// declares no downstream_line_uuid, so its exits are only known by host:port.
type lineMetaFleet struct {
	t       *testing.T
	srv     *Server
	st      *store.Store
	handler http.Handler
	now     time.Time
	tokens  map[string]string
	inv     map[string]model.SingBoxInventory
	cookies []*http.Cookie
	csrf    string
}

func newLineMetaFleet(t *testing.T, rulesJSON string) *lineMetaFleet {
	t.Helper()
	resetAgentAuthCacheForTest()
	t.Cleanup(resetAgentAuthCacheForTest)
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{
		Store: st, AdminPassword: testAdminPass, DisableRenewalScheduler: true,
		ApprovalAutoRules: rulesJSON, Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &lineMetaFleet{
		t: t, srv: srv, st: st, handler: srv.Handler(),
		now:    time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour),
		tokens: map[string]string{},
		inv: map[string]model.SingBoxInventory{
			"relay-1": {Status: "ok", Nodes: []model.SingBoxNode{
				{
					Name: "hub.json", Protocol: "vless", Network: "tcp", Address: "203.0.113.1", Port: "443", OutboundRef: "select",
					Metadata: map[string]string{singBoxDownstreamTargetsKey: `[{"tag":"to-b","server":"198.51.100.2","server_port":8443},{"tag":"to-c","server":"198.51.100.3","server_port":8443}]`},
					// The primary route is the first exit of the list.
					OutboundServer: "198.51.100.2", OutboundPort: "8443",
				},
			}},
			"exit-b": {Status: "ok", Nodes: []model.SingBoxNode{{Name: "in-b.json", Protocol: "vless", Network: "tcp", Address: "198.51.100.2", Port: "8443"}}},
			"exit-c": {Status: "ok", Nodes: []model.SingBoxNode{{Name: "in-c.json", Protocol: "vless", Network: "tcp", Address: "198.51.100.3", Port: "8443"}}},
		},
	}
	serverClock(t, srv).set(f.now)
	f.cookies, f.csrf = loginSession(t, f.handler)
	for _, nodeID := range []string{"relay-1", "exit-b", "exit-c"} {
		f.tokens[nodeID] = enrollNodeForAuthCacheTest(t, f.handler, f.cookies, f.csrf, nodeID)
	}
	return f
}

// post sends the inventories of the named nodes, one after the other, ten
// seconds apart.
func (f *lineMetaFleet) post(nodeIDs ...string) {
	f.t.Helper()
	for _, nodeID := range nodeIDs {
		f.advance(10 * time.Second)
		body, err := json.Marshal(map[string]any{"node_id": nodeID, "inventory": f.inv[nodeID]})
		if err != nil {
			f.t.Fatal(err)
		}
		if rec := doAgentRaw(f.t, f.handler, http.MethodPost, "/api/agent/singbox-inventory", string(body), f.tokens[nodeID]); rec.Code != http.StatusOK {
			f.t.Fatalf("inventory of %s: %d %s", nodeID, rec.Code, rec.Body.String())
		}
	}
}

func (f *lineMetaFleet) advance(d time.Duration) {
	f.t.Helper()
	f.now = f.now.Add(d)
	serverClock(f.t, f.srv).set(f.now)
}

// restart drops what a new process does not have: every inventory, the
// discovery fingerprints and the refusal log.
func (f *lineMetaFleet) restart() {
	f.t.Helper()
	f.advance(time.Hour)
	f.srv.singboxInvMu.Lock()
	f.srv.singboxInv = nil
	f.srv.singboxInvMu.Unlock()
	f.srv.linemetaSyncMu.Lock()
	f.srv.linemetaSyncFP = nil
	f.srv.linemetaRefusals = nil
	f.srv.linemetaSyncMu.Unlock()
	f.srv.invalidateLineReadModel()
}

// approvals returns the line metadata approvals of a node, oldest first.
func (f *lineMetaFleet) approvals(nodeID string) []model.Approval {
	var out []model.Approval
	for _, ap := range f.st.Approvals() {
		if ap.Plugin == singBoxLineMetaPlugin && ap.NodeID == nodeID {
			out = append(out, ap)
		}
	}
	slices.Reverse(out)
	return out
}

// only returns the single approval of a node in the given status.
func (f *lineMetaFleet) only(nodeID, status string) model.Approval {
	f.t.Helper()
	var found []model.Approval
	for _, ap := range f.approvals(nodeID) {
		if ap.Status == status {
			found = append(found, ap)
		}
	}
	if len(found) != 1 {
		f.t.Fatalf("%s has %d %s line metadata approvals, want 1: %+v", nodeID, len(found), status, f.approvals(nodeID))
	}
	return found[0]
}

func (f *lineMetaFleet) stored(id string) model.Approval {
	f.t.Helper()
	ap, ok := f.st.Approval(id)
	if !ok {
		f.t.Fatalf("approval %s is gone", id)
	}
	return ap
}

func (f *lineMetaFleet) setStatus(ap model.Approval, status string) model.Approval {
	f.t.Helper()
	ap.Status = status
	if err := f.st.UpsertApproval(ap); err != nil {
		f.t.Fatal(err)
	}
	return f.stored(ap.ID)
}

// render is the document the node would get from a manual sync now.
func (f *lineMetaFleet) render(nodeID string) string {
	f.t.Helper()
	payload, err := f.srv.renderLineMetadataJSON(nodeID)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(payload)
}

// planNamed is a render of the hub that names the given exit.
func (f *lineMetaFleet) planNamed(exit string) model.Approval {
	f.t.Helper()
	plan := f.render("relay-1")
	if !strings.Contains(plan, `"downstream_node": "exit-b"`) {
		f.t.Fatalf("fixture: the full view should name the first exit: %s", plan)
	}
	plan = strings.Replace(plan, `"downstream_node": "exit-b"`, `"downstream_node": "`+exit+`"`, 1)
	return model.Approval{
		ID: "approval_" + exit, NodeID: "relay-1", Plugin: singBoxLineMetaPlugin, ActorID: systemActorID,
		Action: lineMetaApplyActionPrefix + lineMetaSHA([]byte(plan)), Plan: plan,
		Status: model.ApprovalPending, CreatedAt: f.now,
	}
}

// settled is a fleet that has reported in full, with a plan naming exit-b
// applied on every node.
func settledLineMetaFleet(t *testing.T, rulesJSON string) (*lineMetaFleet, model.Approval) {
	t.Helper()
	f := newLineMetaFleet(t, "")
	f.post("exit-b", "exit-c", "relay-1")
	for _, nodeID := range []string{"exit-b", "exit-c"} {
		f.setStatus(f.only(nodeID, model.ApprovalPending), model.ApprovalApplied)
	}
	filed := f.only("relay-1", model.ApprovalPending)
	named := f.planNamed("exit-b")
	filed.Plan, filed.Action = named.Plan, named.Action
	applied := f.setStatus(filed, model.ApprovalApplied)
	rules, err := parseApprovalAutoRules(rulesJSON)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.approvalAutoRules = rules
	return f, applied
}

func TestLineMetaRestartFilesNothingWhateverExitReportsFirst(t *testing.T) {
	for _, order := range [][]string{
		{"relay-1", "exit-c", "relay-1", "exit-b", "relay-1"},
		{"relay-1", "exit-b", "relay-1", "exit-c", "relay-1"},
		{"exit-c", "relay-1", "exit-b", "relay-1"},
		{"relay-1", "relay-1", "exit-c", "relay-1"},
	} {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			f, applied := settledLineMetaFleet(t, "")
			for range 3 {
				f.restart()
				f.post(order...)
			}
			got := f.approvals("relay-1")
			if len(got) != 1 || got[0].ID != applied.ID {
				t.Fatalf("the hub has %d approvals after three restarts, want only the applied one: %+v", len(got), got)
			}
		})
	}
}

func TestLineMetaRestartFilesARealChangeAtOnce(t *testing.T) {
	f, _ := settledLineMetaFleet(t, "")
	f.restart()
	hub := f.inv["relay-1"]
	hub.Nodes = append(hub.Nodes, model.SingBoxNode{Name: "extra.json", Protocol: "trojan", Network: "tcp", Address: "203.0.113.1", Port: "9443", OutboundRef: "direct"})
	f.inv["relay-1"] = hub
	f.post("exit-c", "relay-1")

	filed := f.only("relay-1", model.ApprovalPending)
	if !strings.Contains(filed.Plan, `"tag": "extra.json"`) {
		t.Fatalf("the plan does not carry the new line: %s", filed.Plan)
	}
	// Only exit-c has reported. The unchanged line keeps the applied name.
	if !strings.Contains(filed.Plan, `"downstream_node": "exit-b"`) || strings.Contains(filed.Plan, "exit-c") {
		t.Fatalf("the plan of a real change names an exit by the order of reports: %s", filed.Plan)
	}

	before := filed.Plan
	f.post("exit-b", "relay-1")
	if got := f.only("relay-1", model.ApprovalPending); got.ID != filed.ID || got.Plan != before {
		t.Fatalf("the plan moved when the last exit reported: %s", got.Plan)
	}
}

// A line without an applied name gets one from the declared downstream line,
// whose owner is stored, and otherwise none. Neither depends on who reported.
func TestLineMetaDiscoveryNamesANewLineTheSameInAnyOrder(t *testing.T) {
	plans := func(declare bool, order ...string) string {
		t.Helper()
		f := newLineMetaFleet(t, "")
		f.post("exit-b", "exit-c")
		if declare {
			hub := f.inv["relay-1"]
			hub.Nodes = slices.Clone(hub.Nodes)
			hub.Nodes[0].DownstreamLineUUID = findLine(t, f.srv.buildLineGroups(), "exit-c", "in-c.json").LineUUID
			f.inv["relay-1"] = hub
		}
		f.restart()
		f.post(order...)
		return f.only("relay-1", model.ApprovalPending).Plan
	}
	for _, order := range [][]string{{"relay-1"}, {"exit-b", "relay-1"}, {"exit-c", "relay-1", "exit-b", "relay-1"}} {
		if plan := plans(true, order...); !strings.Contains(plan, `"downstream_node": "exit-c"`) {
			t.Errorf("%v: the plan does not name the node of the declared line: %s", order, plan)
		}
		if plan := plans(false, order...); strings.Contains(plan, `"downstream_node"`) {
			t.Errorf("%v: the plan names an exit nobody declared: %s", order, plan)
		}
	}
}

func TestLineMetaManualSyncNamesTheExitKnownNow(t *testing.T) {
	f, _ := settledLineMetaFleet(t, "")
	f.restart()
	f.post("exit-c", "relay-1")
	if _, err := f.srv.queueLineMetaSync(lineUserTestPrincipal(), "relay-1"); err != nil {
		t.Fatal(err)
	}
	if got := f.only("relay-1", model.ApprovalPending); !strings.Contains(got.Plan, `"downstream_node": "exit-c"`) {
		t.Fatalf("a manual sync should render the view of this moment: %s", got.Plan)
	}
}

// Two nodes that answer on one host:port resolve to one line, the same one on
// every build of the read model, in both passes that fill the endpoint index.
func TestLineMetaSharedEndpointRendersOneResult(t *testing.T) {
	for _, tc := range []struct {
		name  string
		share func(node *model.SingBoxNode)
	}{
		{"own address", func(node *model.SingBoxNode) { node.Address, node.Port = "198.51.100.9", "8443" }},
		{"forwarded port", func(node *model.SingBoxNode) { node.Address, node.PublicPort = "198.51.100.9", "9000" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLineMetaFleet(t, "")
			for i, nodeID := range []string{"exit-b", "exit-c"} {
				node := &f.inv[nodeID].Nodes[0]
				node.Port = []string{"7001", "7002"}[i] // own listen ports, unless shared
				tc.share(node)
			}
			hub := &f.inv["relay-1"].Nodes[0]
			hub.Metadata = nil
			hub.OutboundServer, hub.OutboundPort = "198.51.100.9", firstNonEmpty(f.inv["exit-b"].Nodes[0].PublicPort, "8443")
			f.post("exit-c", "relay-1", "exit-b")

			first := f.render("relay-1")
			if !strings.Contains(first, `"downstream_node"`) {
				t.Fatalf("fixture: the shared endpoint should resolve: %s", first)
			}
			for i := range 200 {
				if got := f.render("relay-1"); got != first {
					t.Fatalf("render %d differs from the first:\n%s\n%s", i+2, first, got)
				}
			}
		})
	}
}

// queueTask gives an approval an apply task in the given status.
func (f *lineMetaFleet) queueTask(ap model.Approval, status string) {
	f.t.Helper()
	if err := f.st.CreateTask(model.Task{
		ID: "task_" + ap.ID, ApprovalID: ap.ID, Targets: []string{ap.NodeID}, Status: status, CreatedAt: f.now,
	}); err != nil {
		f.t.Fatal(err)
	}
}

// hubPlanWithExtraLine is a plan of the hub with one more line than the applied one.
func (f *lineMetaFleet) hubPlanWithExtraLine() model.Approval {
	f.t.Helper()
	ap := f.planNamed("exit-b")
	var doc lineMetadataDocV2
	if err := json.Unmarshal([]byte(ap.Plan), &doc); err != nil {
		f.t.Fatal(err)
	}
	doc.Inbounds = append(doc.Inbounds, lineMetadataInboundV2{Tag: "extra.json", LineUUID: "7c1f0c58-51a5-4c62-9d55-0c3f4a7d2e11"})
	plan, err := doc.encode()
	if err != nil {
		f.t.Fatal(err)
	}
	ap.ID, ap.Plan, ap.Action = "approval_extra", string(plan), lineMetaApplyActionPrefix+lineMetaSHA(plan)
	return ap
}

func TestLineMetaComparesWithTheApprovedPlanStillToRun(t *testing.T) {
	for _, tc := range []struct {
		task  string
		files bool // the render equals the applied plan, not the approved one
	}{
		{model.TaskQueued, true},
		{model.TaskLeased, true},
		{model.TaskFailed, false},
		{model.TaskCancelled, false},
		{model.TaskFinished, false}, // it ran before the applied one
		{"", false},
	} {
		t.Run("task "+tc.task, func(t *testing.T) {
			f, applied := settledLineMetaFleet(t, "")
			approved := f.setStatus(f.hubPlanWithExtraLine(), model.ApprovalApproved)
			if tc.task != "" {
				f.queueTask(approved, tc.task)
			}
			// Recording an older result late does not make that plan the last one.
			f.setStatus(applied, model.ApprovalApplied)
			f.restart()
			f.post("exit-b", "exit-c", "relay-1")

			pending := 0
			for _, ap := range f.approvals("relay-1") {
				if ap.Status == model.ApprovalPending {
					pending++
				}
			}
			if filed := pending == 1; filed != tc.files {
				t.Fatalf("filed = %v, want %v: %+v", filed, tc.files, f.approvals("relay-1"))
			}
		})
	}
}

func TestLineMetaFilesNothingEqualToTheApprovedPlan(t *testing.T) {
	for _, status := range []string{model.TaskQueued, model.TaskLeased, model.TaskFinished} {
		f, applied := settledLineMetaFleet(t, "")
		approved := f.setStatus(applied, model.ApprovalApproved)
		f.queueTask(approved, status)
		f.restart()
		f.post("exit-c", "relay-1", "exit-b", "relay-1")
		if got := f.approvals("relay-1"); len(got) != 1 {
			t.Fatalf("task %s: a plan equal to the approved one was filed: %+v", status, got)
		}
	}
}

const lineMetaCapOfOne = `[{"name":"linemeta","writer":"` + systemActorID + `","plugin":"` + singBoxLineMetaPlugin + `","queue":true,"daily_cap":1}]`

// addLine gives a node one more line, which is a change worth a plan.
func (f *lineMetaFleet) addLine(nodeID, tag, port string) {
	inv := f.inv[nodeID]
	inv.Nodes = append(slices.Clone(inv.Nodes), model.SingBoxNode{Name: tag, Protocol: "trojan", Network: "tcp", Address: inv.Nodes[0].Address, Port: port, OutboundRef: "direct"})
	f.inv[nodeID] = inv
}

func (f *lineMetaFleet) audits(action string) int {
	n := 0
	for _, ev := range f.st.AuditEvents() {
		if ev.Action == action {
			n++
		}
	}
	return n
}

func TestLineMetaPlanLeftAtTheCapIsApprovedAfterMidnight(t *testing.T) {
	f, _ := settledLineMetaFleet(t, lineMetaCapOfOne)
	for _, nodeID := range []string{"relay-1", "exit-b", "exit-c"} {
		f.addLine(nodeID, "extra.json", "9443")
	}
	f.post("relay-1", "exit-b", "exit-c")
	f.only("relay-1", model.ApprovalApproved)
	waitingB, waitingC := f.only("exit-b", model.ApprovalPending), f.only("exit-c", model.ApprovalPending)

	// The rest of the day the plans wait, and each post does not ask again.
	skips := f.audits("approval.auto_skip")
	for range 4 {
		f.post("exit-b", "exit-c")
	}
	if got := f.audits("approval.auto_skip"); got != skips || skips != 2 {
		t.Fatalf("auto_skip events = %d after more posts, %d before, want 2 and 2", got, skips)
	}

	// The new day has room for one of the two, although both are from yesterday.
	f.advance(24 * time.Hour)
	f.post("exit-b", "exit-c", "exit-b", "exit-c")
	if got := f.stored(waitingB.ID); got.Status != model.ApprovalApproved || got.Plan != waitingB.Plan {
		t.Fatalf("the first waiting plan is %s on the next day, want approved as filed", got.Status)
	}
	if got := f.stored(waitingC.ID); got.Status != model.ApprovalPending {
		t.Fatalf("the second waiting plan is %s: a decision about yesterday's plan must count for today", got.Status)
	}

	f.advance(24 * time.Hour)
	f.post("exit-c")
	if got := f.stored(waitingC.ID); got.Status != model.ApprovalApproved {
		t.Fatalf("the second waiting plan is %s on the third day, want approved", got.Status)
	}
	if tasks := len(f.st.Tasks()); tasks != 3 {
		t.Fatalf("%d apply tasks, want one per approved plan", tasks)
	}
}

func TestLineMetaPlanReplacedInPlaceIsOfferedToTheRule(t *testing.T) {
	f, _ := settledLineMetaFleet(t, "")
	f.addLine("relay-1", "extra.json", "9443")
	f.post("relay-1")
	waiting := f.only("relay-1", model.ApprovalPending)

	f.srv.approvalAutoRules, _ = parseApprovalAutoRules(lineMetaCapOfOne)
	f.addLine("relay-1", "more.json", "9444")
	f.post("relay-1")
	got := f.stored(waiting.ID)
	if got.Status != model.ApprovalApproved || !strings.Contains(got.Plan, `"tag": "more.json"`) {
		t.Fatalf("the replaced plan is %s, want approved with the new line: %s", got.Status, got.Plan)
	}
	if got.Action != lineMetaApplyActionPrefix+lineMetaSHA([]byte(got.Plan)) {
		t.Fatalf("the action does not bind the replaced plan: %s", got.Action)
	}
}

func TestLineMetaRetiresAPendingPlanWithNothingToChange(t *testing.T) {
	t.Run("same content as the applied plan", func(t *testing.T) {
		f, applied := settledLineMetaFleet(t, lineMetaCapOfOne)
		stale := f.setStatus(f.planNamed("exit-c"), model.ApprovalPending)
		f.restart()
		f.post("relay-1")
		got := f.stored(stale.ID)
		if got.Status != model.ApprovalRejected || got.Reason != lineMetaRetiredReason {
			t.Fatalf("the pending plan is %s (%q), want rejected with the reason", got.Status, got.Reason)
		}
		if got := f.stored(applied.ID); got.Status != model.ApprovalApplied || len(f.st.Tasks()) != 0 {
			t.Fatalf("retiring touched the applied plan (%s) or queued a task", got.Status)
		}
	})
	t.Run("the change was taken back", func(t *testing.T) {
		f, _ := settledLineMetaFleet(t, "")
		unchanged := f.inv["relay-1"]
		f.addLine("relay-1", "extra.json", "9443")
		f.post("relay-1")
		pending := f.only("relay-1", model.ApprovalPending)
		f.inv["relay-1"] = unchanged
		f.post("relay-1")
		if got := f.stored(pending.ID); got.Status != model.ApprovalRejected || got.Reason != lineMetaRetiredReason {
			t.Fatalf("the pending plan is %s (%q), want rejected with the reason", got.Status, got.Reason)
		}
	})
	t.Run("a sync a person asked for stays", func(t *testing.T) {
		f, _ := settledLineMetaFleet(t, lineMetaCapOfOne)
		if _, err := f.srv.queueLineMetaSync(lineUserTestPrincipal(), "relay-1"); err != nil {
			t.Fatal(err)
		}
		asked := f.only("relay-1", model.ApprovalPending)
		f.restart()
		f.post("exit-c", "relay-1", "exit-b", "relay-1")
		if got := f.stored(asked.ID); got.Status != model.ApprovalPending || got.ActorID != asked.ActorID || got.Plan != asked.Plan {
			t.Fatalf("discovery changed a sync a person asked for: %+v", got)
		}
	})
}

func TestLineMetaFailedPlanWaitsForAPersonUntilItIsOutdated(t *testing.T) {
	f, _ := settledLineMetaFleet(t, lineMetaCapOfOne)
	unchanged := f.inv["relay-1"]
	f.addLine("relay-1", "extra.json", "9443")
	f.post("relay-1")
	approved := f.only("relay-1", model.ApprovalApproved)
	task := f.st.Tasks()[0]
	r, _ := http.NewRequest(http.MethodPost, "/api/agent/task-result", nil)
	if err := f.srv.handleLineMetaTaskResult(r, approved, task, model.TaskResult{TaskID: task.ID, ExitCode: 1}); err != nil {
		t.Fatal(err)
	}
	f.advance(24 * time.Hour)
	f.post("relay-1")
	got := f.stored(approved.ID)
	if got.Status != model.ApprovalPending || !strings.HasPrefix(got.Reason, "execution failed") {
		t.Fatalf("the failed plan is %s (%q), want pending with the failure", got.Status, got.Reason)
	}

	f.inv["relay-1"] = unchanged
	f.post("relay-1")
	if got := f.stored(approved.ID); got.Status != model.ApprovalRejected {
		t.Fatalf("the failed plan is %s after the change was taken back, want rejected", got.Status)
	}
}

// reject is a person rejecting a plan in the console.
func (f *lineMetaFleet) reject(ap model.Approval) {
	f.t.Helper()
	f.advance(time.Minute)
	res := doJSON(f.t, f.handler, http.MethodPost, "/api/network/approvals/reject", `{"approval_id":"`+ap.ID+`"}`, f.cookies, f.csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || f.stored(ap.ID).Status != model.ApprovalRejected {
		f.t.Fatalf("reject %s: %d, status %s", ap.ID, res.StatusCode, f.stored(ap.ID).Status)
	}
}

// waitingAtTheCap is a fleet whose exit-b has a plan the daily cap left
// pending.
func waitingAtTheCap(t *testing.T) (*lineMetaFleet, model.Approval) {
	t.Helper()
	f, _ := settledLineMetaFleet(t, lineMetaCapOfOne)
	f.addLine("relay-1", "extra.json", "9443")
	f.addLine("exit-b", "extra.json", "9443")
	f.post("relay-1", "exit-b")
	return f, f.only("exit-b", model.ApprovalPending)
}

func TestLineMetaRejectionHoldsUntilTheContentChanges(t *testing.T) {
	f, waiting := waitingAtTheCap(t)
	f.reject(waiting)
	filed := len(f.approvals("exit-b"))
	tasks := len(f.st.Tasks())
	same := func(when string) {
		t.Helper()
		if got := f.approvals("exit-b"); len(got) != filed || len(f.st.Tasks()) != tasks {
			t.Fatalf("%s: the rejected plan was filed again: %+v", when, got)
		}
	}
	f.post("exit-b")
	same("the same day")
	f.advance(24 * time.Hour)
	f.post("exit-b", "exit-b")
	same("the next day")
	f.restart()
	f.post("exit-b", "relay-1", "exit-b")
	same("after a restart")

	// Another line is a plan of its own, which the rule may approve.
	rejected := f.inv["exit-b"]
	f.addLine("exit-b", "more.json", "9444")
	f.post("exit-b")
	if got := f.only("exit-b", model.ApprovalApproved); !strings.Contains(got.Plan, `"tag": "more.json"`) {
		t.Fatalf("the changed content was not filed: %s", got.Plan)
	}
	// So is the way back: the rejection was about the state before.
	f.advance(24 * time.Hour)
	f.inv["exit-b"] = rejected
	f.post("exit-b")
	if got := len(f.approvals("exit-b")); got != filed+2 {
		t.Fatalf("%d approvals after the content changed twice, want %d", got, filed+2)
	}
}

func TestLineMetaRejectionDoesNotStopAManualSync(t *testing.T) {
	f, waiting := waitingAtTheCap(t)
	f.reject(waiting)
	if _, err := f.srv.queueLineMetaSync(lineUserTestPrincipal(), "exit-b"); err != nil {
		t.Fatal(err)
	}
	f.only("exit-b", model.ApprovalPending)
}

// A plan the server retired is no decision of a person: the same change is
// filed when it comes back.
func TestLineMetaRetiredPlanIsFiledWhenTheChangeReturns(t *testing.T) {
	f, _ := settledLineMetaFleet(t, "")
	unchanged := f.inv["relay-1"]
	f.addLine("relay-1", "extra.json", "9443")
	changed := f.inv["relay-1"]
	f.post("relay-1")
	retired := f.only("relay-1", model.ApprovalPending)
	f.inv["relay-1"] = unchanged
	f.post("relay-1")
	if got := f.stored(retired.ID); got.Status != model.ApprovalRejected {
		t.Fatalf("fixture: the plan is %s, want retired", got.Status)
	}
	f.inv["relay-1"] = changed
	f.post("relay-1")
	f.only("relay-1", model.ApprovalPending)
}

func TestLineMetaApprovedWithoutATaskIsNotOnTheNode(t *testing.T) {
	t.Run("the change is filed after a restart", func(t *testing.T) {
		f, _ := settledLineMetaFleet(t, "")
		f.addLine("relay-1", "extra.json", "9443")
		f.post("relay-1")
		approved := f.setStatus(f.only("relay-1", model.ApprovalPending), model.ApprovalApproved)
		f.restart()
		f.post("relay-1")
		if got := f.only("relay-1", model.ApprovalPending); lineMetaContentSHA([]byte(got.Plan)) != lineMetaContentSHA([]byte(approved.Plan)) {
			t.Fatalf("the filed plan is another one: %s", got.Plan)
		}
	})
	t.Run("a waiting plan of the same content stays", func(t *testing.T) {
		f, _ := settledLineMetaFleet(t, "")
		f.addLine("relay-1", "extra.json", "9443")
		f.post("relay-1")
		waiting := f.only("relay-1", model.ApprovalPending)
		approved := waiting
		approved.ID = "approval_without_task"
		f.setStatus(approved, model.ApprovalApproved)
		f.restart()
		f.post("relay-1")
		if got := f.stored(waiting.ID); got.Status != model.ApprovalPending {
			t.Fatalf("the waiting plan is %s (%q), want pending", got.Status, got.Reason)
		}
	})
}

func TestLineMetaWaitingPlanDoesNotDropALabelOfTheLastPlan(t *testing.T) {
	f, _ := settledLineMetaFleet(t, "")
	f.addLine("relay-1", "extra.json", "9443")
	f.post("relay-1")
	waiting := f.only("relay-1", model.ApprovalPending)
	var doc lineMetadataDocV2
	if err := json.Unmarshal([]byte(waiting.Plan), &doc); err != nil {
		t.Fatal(err)
	}
	for _, ib := range doc.Inbounds {
		if ib.Chain != nil {
			ib.Chain.DownstreamNode = ""
		}
	}
	plan, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	waiting.Plan, waiting.Action = string(plan), lineMetaApplyActionPrefix+lineMetaSHA(plan)
	f.setStatus(waiting, model.ApprovalPending)

	f.srv.approvalAutoRules, _ = parseApprovalAutoRules(lineMetaCapOfOne)
	f.restart()
	f.post("exit-c", "relay-1")
	got := f.stored(waiting.ID)
	if got.Status != model.ApprovalApproved || !strings.Contains(got.Plan, `"downstream_node": "exit-b"`) {
		t.Fatalf("the plan is %s, want approved with the label of the last plan: %s", got.Status, got.Plan)
	}
	if got.Action != lineMetaApplyActionPrefix+lineMetaSHA([]byte(got.Plan)) {
		t.Fatalf("the action does not bind the plan: %s", got.Action)
	}
}
