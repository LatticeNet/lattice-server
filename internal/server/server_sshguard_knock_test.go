package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/sshguard"
	"github.com/LatticeNet/lattice-server/internal/store"
)

var knockTestPorts = []int{23853, 36932, 24556}

// seedArmApproval stores an SSH Guard arm approval carrying a known sequence.
// The plan text is rendered by the real renderer rather than hand-written, so
// these tests fail if the document format moves under the reader.
func seedArmApproval(t *testing.T, st interface {
	UpsertApproval(model.Approval) error
}, id, nodeID, status string, ports []int, updatedAt time.Time) {
	t.Helper()
	seedSSHGuardArm(t, st, model.Approval{
		ID: id, NodeID: nodeID, Status: status, CreatedAt: updatedAt, UpdatedAt: updatedAt,
	}, ports, []string{"203.0.113.5"})
}

// seedSSHGuardArm stores an arm approval whose plan is rendered from ports and
// mgmt: no ports means knocking off, no mgmt means hardening only with no
// firewall at all. Status, reason and timestamps come from the caller so a
// test can lay down a node's real history record by record.
func seedSSHGuardArm(t *testing.T, st interface {
	UpsertApproval(model.Approval) error
}, a model.Approval, ports []int, mgmt []string) {
	t.Helper()
	profile := sshguard.Profile{
		NodeID: a.NodeID, SSHPort: 58394, KeepLegacyPort: true,
		Hardening: sshguard.DefaultHardening(), MgmtSources: mgmt,
		ConfirmWindowSec: 900,
		// Set so every reveal test reads a plan that carries the control plane
		// install line, the way a server with a public URL writes it.
		ControlPlane: "https://lattice.example.com",
	}
	if len(ports) > 0 {
		profile.Knock = &sshguard.KnockPolicy{Ports: ports, SeqTimeoutSec: 15, OpenFor: "12h"}
	}
	plan, err := sshguard.RenderArmPlan(profile, "Node A")
	if err != nil {
		t.Fatal(err)
	}
	a.Plugin, a.Action, a.Plan = sshGuardPlugin, sshGuardArmAction, plan
	if a.ActorID == "" {
		a.ActorID = "admin"
	}
	if err := st.UpsertApproval(a); err != nil {
		t.Fatal(err)
	}
}

func seedSSHGuardConfirm(t *testing.T, st interface {
	UpsertApproval(model.Approval) error
}, a model.Approval) {
	t.Helper()
	plan, err := sshguard.RenderConfirmPlan(a.NodeID, "Node A")
	if err != nil {
		t.Fatal(err)
	}
	a.Plugin, a.Action, a.Plan = sshGuardPlugin, sshGuardConfirmAction, plan
	if a.ActorID == "" {
		a.ActorID = "admin"
	}
	if err := st.UpsertApproval(a); err != nil {
		t.Fatal(err)
	}
}

// dismissAsSuperseded retires an approved-but-never-applied record through the
// real dismiss endpoint, so the fixture carries the exact reason text the
// 2026-08-28 cleanup wrote rather than a hand-typed imitation of it.
func dismissAsSuperseded(t *testing.T, handler http.Handler, cookies []*http.Cookie, csrf, approvalID string) {
	t.Helper()
	res := doJSON(t, handler, http.MethodPost, "/api/network/approvals/dismiss",
		`{"approval_id":"`+approvalID+`"}`, cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(res.Body)
		t.Fatalf("dismiss %s: want 200, got %d (%s)", approvalID, res.StatusCode, raw)
	}
	out := knockBody(t, res)
	if out["status"] != approvalStatusDismissed || out["stale_code"] != sshGuardApprovalStaleCode {
		t.Fatalf("dismissal must record the superseded code on the view, got status=%v stale_code=%v", out["status"], out["stale_code"])
	}
}

func knockBody(t *testing.T, res *http.Response) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The reveal is the second check the operator asked for. Without a grant it
// must refuse, and with one it must produce the sequence that was applied.
func TestKnockRevealRequiresStepUp(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	denied := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal", `{"node_id":"node-a"}`, cookies, csrf)
	body, _ := io.ReadAll(denied.Body)
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("reveal without step-up: want 403, got %d (%s)", denied.StatusCode, body)
	}
	if strings.Contains(string(body), "23853") {
		t.Fatal("a refused reveal must not carry the sequence")
	}

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	ok := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(ok.Body)
		t.Fatalf("reveal with step-up: want 200, got %d (%s)", ok.StatusCode, raw)
	}
	out := knockBody(t, ok)
	ports, _ := out["ports"].([]any)
	if len(ports) != len(knockTestPorts) {
		t.Fatalf("want %d ports, got %v", len(knockTestPorts), out["ports"])
	}
	for i, want := range knockTestPorts {
		if int(ports[i].(float64)) != want {
			t.Fatalf("port %d: want %d, got %v (order is part of the secret)", i, want, ports[i])
		}
	}
	commands, _ := out["commands"].([]any)
	if len(commands) != 2 {
		t.Fatalf("the reveal must hand over the knock client and the bash form: %v", out["commands"])
	}
	for _, raw := range commands {
		c, _ := raw.(map[string]any)
		cmd, _ := c["command"].(string)
		if !strings.Contains(cmd, "23853") {
			t.Fatalf("the reveal must hand over commands that actually knock the sequence: %q", cmd)
		}
	}
}

// An arm can gate sshd where it already listens instead of moving it, and its
// plan header then records ssh_port 0. The plan's own instructions log in on
// the gated port; the reveal has to say the same instead of dropping the login.
func TestKnockRevealLogsInOnTheGatedPortWhenTheArmKeptSSHD(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	plan, err := sshguard.RenderArmPlan(sshguard.Profile{
		NodeID: "node-a", GatePorts: []int{22},
		Hardening: sshguard.DefaultHardening(), MgmtSources: []string{"203.0.113.5"},
		ConfirmWindowSec: 900,
		Knock:            &sshguard.KnockPolicy{Ports: knockTestPorts, SeqTimeoutSec: 15, OpenFor: "12h"},
	}, "Node A")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.UpsertApproval(model.Approval{
		ID: "approval_arm", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: now, UpdatedAt: now,
		Plugin: sshGuardPlugin, Action: sshGuardArmAction, Plan: plan, ActorID: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler)
	grant := issueStepUpGrant(t, handler, cookies, csrf)
	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(res.Body)
		t.Fatalf("reveal: want 200, got %d (%s)", res.StatusCode, raw)
	}
	out := knockBody(t, res)
	commands, _ := out["commands"].([]any)
	if len(commands) != 2 {
		t.Fatalf("want two commands, got %v", out["commands"])
	}
	for _, raw := range commands {
		c, _ := raw.(map[string]any)
		cmd, _ := c["command"].(string)
		if !strings.Contains(cmd, "&& ssh -p 22 root@") {
			t.Fatalf("an arm that kept sshd on 22 must still print the login on 22: %q", cmd)
		}
	}
}

// The fourth axiom says a person's reach is an agent's reach. A token reaches
// a secret only through the separate, audited secrets:reveal grant
// (secret_reveal_test.go), so the refusal for every other token has to name
// itself rather than read as a generic authorization failure an agent would
// retry.
func TestKnockRevealRefusesABearerTokenAndSaysWhy(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)
	token := createPAT(t, handler, cookies, csrf, []string{"network:plan", "sshguard:admin"}, []string{"node-a"})

	res := doBearerJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal", `{"node_id":"node-a"}`, token)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer reveal: want 403, got %d", res.StatusCode)
	}
	if strings.Contains(string(raw), "23853") {
		t.Fatal("a bearer token must never receive the sequence")
	}
	// The message has to point at the half an agent can have, or the agent
	// learns only that it failed.
	if !strings.Contains(string(raw), "/api/sshguard/knock") {
		t.Fatalf("the refusal must name what an agent can call instead: %s", raw)
	}
}

// The state endpoint is the half an agent gets, so it must work from a bearer
// token and must never carry the ports.
func TestKnockStateIsAgentReachableAndCarriesNoPorts(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)
	token := createPAT(t, handler, cookies, csrf, []string{"network:plan", "sshguard:read"}, []string{"node-a"})

	res := doBearerJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, token)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("state from a bearer token: want 200, got %d (%s)", res.StatusCode, raw)
	}
	for _, port := range knockTestPorts {
		if strings.Contains(string(raw), strconv.Itoa(port)) {
			t.Fatalf("the state endpoint leaked port %d: %s", port, raw)
		}
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out["knowledge"] != string(knockInstalled) {
		t.Fatalf("an applied arm is installed, got %v", out["knowledge"])
	}
	if out["revealable"] != true {
		t.Fatal("a node whose sequence is known must offer the reveal")
	}
	if n, _ := out["port_count"].(float64); int(n) != len(knockTestPorts) {
		t.Fatalf("port_count: want %d, got %v", len(knockTestPorts), out["port_count"])
	}
}

// The page that said nothing is what produced the question. When there is no
// plan, the API must say that in words rather than return an empty object the
// console can render as silence.
func TestKnockStateSaysPlainlyWhenTheSequenceIsUnknown(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockUnknown) {
		t.Fatalf("no plan means unknown, got %v", out["knowledge"])
	}
	if out["revealable"] != false {
		t.Fatal("nothing to reveal must not offer a reveal")
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "does not know") {
		t.Fatalf("the note must state the absence plainly, got %q", note)
	}

	// And the reveal must agree rather than returning an empty sequence.
	grant := issueStepUpGrant(t, handler, cookies, csrf)
	missing := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("revealing an unknown sequence: want 404, got %d", missing.StatusCode)
	}
}

// A node re-armed since is running the newest sequence that actually reached
// it. Handing back a pending plan's sequence would send the operator to knock
// ports the node is not listening for.
func TestKnockRevealPrefersTheAppliedArmOverAPendingOne(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	applied := []int{21111, 22222, 23333}
	pending := []int{41111, 42222, 43333}
	base := time.Now().UTC().Add(-time.Hour)
	seedArmApproval(t, st, "approval_applied", "node-a", model.ApprovalApplied, applied, base)
	seedArmApproval(t, st, "approval_pending", "node-a", model.ApprovalPending, pending, base.Add(time.Minute*30))
	cookies, csrf := loginSession(t, handler)

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(raw), "21111") {
		t.Fatalf("the applied arm is what the node is running: %s", raw)
	}
	if strings.Contains(string(raw), "41111") {
		t.Fatalf("a pending arm has not reached the node: %s", raw)
	}
}

// A rejected arm's sequence was never written to the node and never will be.
// Reporting it as planned would send an operator to knock ports nothing is
// listening for, and that failure looks exactly like a wrong sequence.
func TestKnockStateDoesNotOfferARejectedArmsSequence(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", "rejected", knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockUnknown) {
		t.Fatalf("a rejected arm governs nothing, got %v", out["knowledge"])
	}
	if out["revealable"] != false {
		t.Fatal("a rejected arm must not offer a reveal")
	}
	// "there was never a plan" and "the plans there were all died" are
	// different things to tell someone who cannot get in.
	note, _ := out["note"].(string)
	if !strings.Contains(note, "rejected or dismissed") {
		t.Fatalf("the note must say the plans died rather than claiming none existed, got %q", note)
	}

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	reveal := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer reveal.Body.Close()
	raw, _ := io.ReadAll(reveal.Body)
	if reveal.StatusCode != http.StatusNotFound {
		t.Fatalf("revealing a rejected arm: want 404, got %d", reveal.StatusCode)
	}
	if strings.Contains(string(raw), "23853") {
		t.Fatalf("a rejected arm's sequence must not be handed over: %s", raw)
	}
}

// A pending arm is different: it is a live decision, and saying so lets the
// page explain why knocking does not work yet instead of going silent.
func TestKnockStateReportsAPendingArmAsPlanned(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalPending, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockPlanned) {
		t.Fatalf("a pending arm is planned, got %v", out["knowledge"])
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "not knocking on it yet") {
		t.Fatalf("the note must say the node is not knocking yet, got %q", note)
	}
}

// A profile applied with knocking off has no sequence, and saying "unknown"
// there would send an operator hunting for a secret that does not exist.
func TestKnockStateDistinguishesNoKnockFromUnknown(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, nil, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockNoKnock) {
		t.Fatalf("knocking off is not the same as unknown, got %v", out["knowledge"])
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "without port knocking") {
		t.Fatalf("the note must say knocking is off, got %q", note)
	}
}

// An arm that applied but was never confirmed may have been undone by its own
// revert timer, which the control plane does not observe. The page must not
// claim the sequence is in force.
func TestKnockStateDoesNotClaimAnUnconfirmedArmIsInForce(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["confirmed"] != false {
		t.Fatalf("no confirm approval means unconfirmed, got %v", out["confirmed"])
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "never confirmed") {
		t.Fatalf("the note must flag the revert risk, got %q", note)
	}
}

// The audit trail records that a sequence was revealed and by whom. It must
// not record the sequence: an audit row is read by more people, kept longer,
// and shipped further than the reveal response.
func TestKnockRevealAuditNeverCarriesTheSequence(t *testing.T) {
	srv, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, time.Now().UTC())
	cookies, csrf := loginSession(t, handler)

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	res.Body.Close()

	found := false
	for _, event := range srv.store.AuditEvents() {
		if event.Action != "sshguard.knock.reveal" {
			continue
		}
		found = true
		raw, _ := json.Marshal(event)
		for _, port := range knockTestPorts {
			if strings.Contains(string(raw), strconv.Itoa(port)) {
				t.Fatalf("the audit row carries the sequence: %s", raw)
			}
		}
		if event.Metadata["approval_id"] != "approval_arm" {
			t.Fatalf("the audit row must name the plan it read: %v", event.Metadata)
		}
	}
	if !found {
		t.Fatal("a reveal must leave an audit row")
	}
}

// The sequence a node still runs can sit in a record the cleanup dismissed. This
// fixture mirrors one real node's history: a hardening-only arm and its confirm
// in the morning, a knock arm rejected at midday, then the knock arm that was
// actually approved, dispatched and confirmed, all four retired a week later as
// superseded because the task result never reached the approval. None of the
// ports here are that node's.
func TestKnockKnowledgeSurvivesTheSupersededCleanup(t *testing.T) {
	srv, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	day := time.Date(2026, 8, 21, 0, 0, 0, 0, time.UTC)
	at := func(h, m int) time.Time { return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute) }
	rejected := []int{31111, 32222, 33333}
	installed := []int{51111, 52222, 53333}

	seedSSHGuardArm(t, st, model.Approval{ID: "arm_harden", NodeID: "node-a", Status: model.ApprovalApproved, CreatedAt: at(3, 8), UpdatedAt: at(3, 8)}, nil, nil)
	seedSSHGuardConfirm(t, st, model.Approval{ID: "confirm_harden", NodeID: "node-a", Status: model.ApprovalApproved, CreatedAt: at(3, 9), UpdatedAt: at(3, 9)})
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_rejected", NodeID: "node-a", Status: model.ApprovalRejected, CreatedAt: at(6, 37), UpdatedAt: at(10, 35)}, rejected, []string{"203.0.113.5"})
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_knock", NodeID: "node-a", Status: model.ApprovalApproved, CreatedAt: at(8, 37), UpdatedAt: at(8, 37)}, installed, []string{"203.0.113.5"})
	seedSSHGuardConfirm(t, st, model.Approval{ID: "confirm_knock", NodeID: "node-a", Status: model.ApprovalApproved, CreatedAt: at(10, 47), UpdatedAt: at(10, 47)})
	for _, id := range []string{"arm_harden", "confirm_harden", "arm_knock", "confirm_knock"} {
		dismissAsSuperseded(t, handler, cookies, csrf, id)
	}
	if a, _ := srv.store.Approval("arm_knock"); !sshGuardApprovalSuperseded(a) {
		t.Fatalf("the fixture must produce a superseded record, got status=%q reason=%q", a.Status, a.Reason)
	}

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockInstalledSuperseded) {
		t.Fatalf("the dispatched and confirmed knock arm governs even though its record was dismissed, got %v (%v)", out["knowledge"], out["note"])
	}
	if out["approval_id"] != "arm_knock" {
		t.Fatalf("the governing record must be the knock arm, got %v", out["approval_id"])
	}
	if out["revealable"] != true {
		t.Fatal("a sequence the control plane holds must be revealable")
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "superseded") {
		t.Fatalf("the note must say the sequence comes from a superseded record, got %q", note)
	}

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	reveal := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer reveal.Body.Close()
	raw, _ := io.ReadAll(reveal.Body)
	if reveal.StatusCode != http.StatusOK {
		t.Fatalf("reveal from a superseded record: want 200, got %d (%s)", reveal.StatusCode, raw)
	}
	if !strings.Contains(string(raw), "51111") || strings.Contains(string(raw), "31111") {
		t.Fatalf("the reveal must hand over the dispatched sequence and never the rejected one: %s", raw)
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if n, _ := body["note"].(string); !strings.Contains(n, "superseded") {
		t.Fatalf("the reveal must carry the superseded caveat with the ports, got %q", n)
	}
}

// A hardening-only re-arm writes the sshd drop-in and touches neither knockd
// nor the knock table, so it must not retire the sequence an earlier arm
// installed. A firewall re-arm with knocking off does retire it: the table it
// installs has no allowed set for knockd to add to.
func TestAHardenOnlyRearmDoesNotRetireTheKnock(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	base := time.Now().UTC().Add(-48 * time.Hour)
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_knock", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: base, UpdatedAt: base.Add(time.Minute)}, knockTestPorts, []string{"203.0.113.5"})
	seedSSHGuardConfirm(t, st, model.Approval{ID: "confirm_knock", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: base.Add(5 * time.Minute), UpdatedAt: base.Add(6 * time.Minute)})
	later := base.Add(24 * time.Hour)
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_harden", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: later, UpdatedAt: later.Add(time.Minute)}, nil, nil)
	seedSSHGuardConfirm(t, st, model.Approval{ID: "confirm_harden", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: later.Add(5 * time.Minute), UpdatedAt: later.Add(6 * time.Minute)})

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockInstalled) || out["approval_id"] != "arm_knock" {
		t.Fatalf("the knock arm still governs after a hardening-only re-arm, got knowledge=%v approval=%v", out["knowledge"], out["approval_id"])
	}
	if out["confirmed"] != true {
		t.Fatal("the confirm that followed the knock arm must count for it")
	}

	// A firewall without knocking replaces the table and retires the knock.
	nokKnock := later.Add(24 * time.Hour)
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_firewall", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: nokKnock, UpdatedAt: nokKnock.Add(time.Minute)}, nil, []string{"203.0.113.5"})
	res2 := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res2.Body.Close()
	out2 := knockBody(t, res2)
	if out2["knowledge"] != string(knockNoKnock) {
		t.Fatalf("a firewall arm with knocking off retires the sequence, got %v", out2["knowledge"])
	}
}

// A node that was only ever hardened has had no plan touch its knock either
// way. Reporting "no knock" there was wrong for the one node in the fleet whose
// knock was installed by hand: the honest answer is that Lattice does not know.
func TestAHardenOnlyArmLeavesTheKnockUnknownRatherThanOff(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	seedSSHGuardArm(t, st, model.Approval{ID: "arm_harden", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}, nil, nil)

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	defer res.Body.Close()
	out := knockBody(t, res)
	if out["knowledge"] != string(knockUnknown) {
		t.Fatalf("hardening only says nothing about knocking, got %v", out["knowledge"])
	}
	if out["revealable"] != false {
		t.Fatal("nothing to reveal")
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "without installing a firewall") || !strings.Contains(note, "configured outside Lattice") {
		t.Fatalf("the note must say why the knock is unknown on a hardened node, got %q", note)
	}
}

// A rotation must keep the sequence the node runs alive beside the new one,
// and must refuse to retire a sequence other than the one the control plane
// holds as installed: the operator names it by the digest the reveal returned.
func TestRotationPlanKeepsTheInstalledSequenceUntilConfirm(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	base := time.Now().UTC().Add(-time.Hour)
	seedArmApproval(t, st, "approval_arm", "node-a", model.ApprovalApplied, knockTestPorts, base)
	seedSSHGuardConfirm(t, st, model.Approval{ID: "approval_confirm", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: base.Add(5 * time.Minute), UpdatedAt: base.Add(6 * time.Minute)})
	cookies, csrf := loginSession(t, handler)

	grant := issueStepUpGrant(t, handler, cookies, csrf)
	reveal := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	revealed := knockBody(t, reveal)
	reveal.Body.Close()
	digest, _ := revealed["sequence_sha256"].(string)
	if digest != sshguard.KnockSequenceDigest(knockTestPorts) {
		t.Fatalf("the reveal must hand over the digest a rotation names the sequence by, got %q", digest)
	}

	wrong := doJSON(t, handler, http.MethodPost, "/api/sshguard/plan",
		sshGuardPlanBody("node-a", map[string]any{"enable_knock": true, "rotate_from_sha256": sshguard.KnockSequenceDigest([]int{20001, 20002, 20003})}), cookies, csrf)
	raw, _ := io.ReadAll(wrong.Body)
	wrong.Body.Close()
	if wrong.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "approval_arm") {
		t.Fatalf("rotating from a sequence the control plane does not hold must be refused and name the record it does hold: %d %s", wrong.StatusCode, raw)
	}

	res := doJSON(t, handler, http.MethodPost, "/api/sshguard/plan",
		sshGuardPlanBody("node-a", map[string]any{"enable_knock": true, "rotate_from_sha256": digest}), cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(res.Body)
		t.Fatalf("rotation plan: want 200, got %d (%s)", res.StatusCode, raw)
	}
	var out struct {
		Approval struct {
			ID   string `json:"id"`
			Plan string `json:"plan"`
		} `json:"approval"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	// The answer masks both sequences; the store has them.
	stored, _ := st.Approval(out.Approval.ID)
	art, err := sshguard.ParseApprovalPlan(stored.Plan)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := sshguard.ParseKnockdConf(art.KnockdConf)
	if err != nil {
		t.Fatal(err)
	}
	if strconvJoin(seq.PreviousPorts) != strconvJoin(knockTestPorts) {
		t.Fatalf("the plan must keep the installed sequence as the previous stanza, got %v", seq.PreviousPorts)
	}
	if strconvJoin(seq.Ports) == strconvJoin(knockTestPorts) {
		t.Fatal("a rotation must draw a fresh sequence")
	}
	if !strings.Contains(out.Approval.Plan, "## Rotation") {
		t.Fatal("the reviewer must be told the arm is a rotation")
	}

	// A node whose sequence Lattice never installed cannot resolve a digest,
	// and says so; the explicit path exists for exactly that node.
	enrolSSHGuard(t, st, "node-b")
	if err := st.UpsertNode(model.Node{ID: "node-b", Name: "Node B", Online: true, LastSeen: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	unknown := doJSON(t, handler, http.MethodPost, "/api/sshguard/plan",
		sshGuardPlanBody("node-b", map[string]any{"enable_knock": true, "rotate_from_sha256": digest}), cookies, csrf)
	raw, _ = io.ReadAll(unknown.Body)
	unknown.Body.Close()
	if unknown.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "previous_knock_ports") {
		t.Fatalf("a digest against an unknown sequence must be refused and point at the explicit path: %d %s", unknown.StatusCode, raw)
	}
	explicit := doJSON(t, handler, http.MethodPost, "/api/sshguard/plan",
		sshGuardPlanBody("node-b", map[string]any{"enable_knock": true, "previous_knock_ports": []int{27431, 45902, 38117}}), cookies, csrf)
	defer explicit.Body.Close()
	if explicit.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(explicit.Body)
		t.Fatalf("an explicit previous sequence must plan: %d %s", explicit.StatusCode, raw)
	}
}

func strconvJoin(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

// "Rejected" used to mean two different things on one row: a person said no,
// or the node's task died. The console told them apart by ApprovedBy being
// empty, which is a guess. The view now says who rejected and when, from a
// record written only on the person's path.
func TestRejectRecordsTheActorAndTaskFailuresDoNot(t *testing.T) {
	srv, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	now := time.Now().UTC()
	seedArmApproval(t, st, "approval_by_person", "node-a", model.ApprovalPending, knockTestPorts, now)
	seedArmApproval(t, st, "approval_by_task", "node-a", model.ApprovalApproved, knockTestPorts, now)
	cookies, csrf := loginSession(t, handler)

	res := doJSON(t, handler, http.MethodPost, "/api/network/approvals/reject", `{"approval_id":"approval_by_person"}`, cookies, csrf)
	out := knockBody(t, res)
	res.Body.Close()
	if out["status"] != model.ApprovalRejected || out["rejected_by"] != "user_admin" || out["rejected_at"] == nil {
		t.Fatalf("the reject response must name the actor and time: %v", out)
	}

	// The node's task failing the other approval leaves no actor.
	failed, _ := srv.store.Approval("approval_by_task")
	if err := srv.rejectApprovalWithReason(failed, "lattice sshguard: knockd did not come up"); err != nil {
		t.Fatal(err)
	}

	list := doJSON(t, handler, http.MethodGet, "/api/network/approvals?plugin=sshguard&limit=10", "", cookies, csrf)
	defer list.Body.Close()
	var page struct {
		Approvals []map[string]any `json:"approvals"`
	}
	if err := json.NewDecoder(list.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[string]any{}
	for _, row := range page.Approvals {
		seen[row["id"].(string)] = row
	}
	if seen["approval_by_person"]["rejected_by"] != "user_admin" {
		t.Fatalf("the listing must carry the rejecting actor: %v", seen["approval_by_person"])
	}
	if _, ok := seen["approval_by_task"]["rejected_by"]; ok {
		t.Fatalf("a task failure is not a person's rejection: %v", seen["approval_by_task"])
	}
	if seen["approval_by_task"]["status"] != model.ApprovalRejected {
		t.Fatalf("the task-failed approval must still read rejected: %v", seen["approval_by_task"])
	}
}

// Moving sshd out-of-band (by editing /etc/ssh/sshd_config on the host without
// re-arming SSH Guard) used to make knock/reveal print `ssh -p 22` from the
// older arm plan even while /api/sshguard/status reported the new port.
// Reveal must use the observed port when the planned port is no longer bound,
// flag port_drift, and explain the mismatch in the note; when the planned port
// is still among the live listeners, keep the planned port without false drift.
func TestKnockRevealUsesObservedPortOnOutOfBandDrift(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	seedAgentUpdateNode(t, st)
	enrolSSHGuard(t, st, "node-a")
	plan, err := sshguard.RenderArmPlan(sshguard.Profile{
		NodeID: "node-a", GatePorts: []int{22},
		Hardening: sshguard.DefaultHardening(), MgmtSources: []string{"203.0.113.5"},
		ConfirmWindowSec: 900,
		Knock:            &sshguard.KnockPolicy{Ports: knockTestPorts, SeqTimeoutSec: 15, OpenFor: "12h"},
	}, "Node A")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.UpsertApproval(model.Approval{
		ID: "approval_arm", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: now, UpdatedAt: now,
		Plugin: sshGuardPlugin, Action: sshGuardArmAction, Plan: plan, ActorID: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	seedSSHGuardConfirm(t, st, model.Approval{
		ID: "approval_confirm", NodeID: "node-a", Status: model.ApprovalApplied,
		CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(2 * time.Minute),
	})
	if _, _, err := st.UpsertGuardRealitySnapshot("", store.GuardRealitySnapshot{
		Reality: model.GuardNodeReality{
			NodeID:        "node-a",
			CollectedAt:   now.Add(3 * time.Minute),
			ForeignTables: []string{"inet lattice_knock"},
			SSHD: &model.GuardSSHDFacts{
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				PermitRootLogin:        "without-password",
				Ports:                  []int{28498},
				ObservedAt:             now.Add(3 * time.Minute),
			},
		},
		ReceivedAt: now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	cookies, csrf := loginSession(t, handler)
	grant := issueStepUpGrant(t, handler, cookies, csrf)

	stateRes := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock", `{"node_id":"node-a"}`, cookies, csrf)
	stateOut := knockBody(t, stateRes)
	stateRes.Body.Close()
	if stateOut["port_drift"] != true || int(stateOut["login_port"].(float64)) != 28498 {
		t.Fatalf("knock state must surface drift onto observed port 28498, got %v", stateOut)
	}
	if note, _ := stateOut["note"].(string); !strings.Contains(note, "tcp/28498") || !strings.Contains(note, "tcp/22") {
		t.Fatalf("knock state note must explain the port drift, got %q", note)
	}

	revealRes := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer revealRes.Body.Close()
	if revealRes.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(revealRes.Body)
		t.Fatalf("reveal: want 200, got %d (%s)", revealRes.StatusCode, raw)
	}
	out := knockBody(t, revealRes)
	if out["port_drift"] != true || int(out["login_port"].(float64)) != 28498 {
		t.Fatalf("reveal must report port_drift and login_port=28498, got %v", out)
	}
	commands, _ := out["commands"].([]any)
	if len(commands) != 2 {
		t.Fatalf("want two commands, got %v", out["commands"])
	}
	for _, raw := range commands {
		c, _ := raw.(map[string]any)
		cmd, _ := c["command"].(string)
		if !strings.Contains(cmd, "&& ssh -p 28498 root@") {
			t.Fatalf("reveal command must use observed port 28498 when sshd moved off 22, got %q", cmd)
		}
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "tcp/28498") || !strings.Contains(note, "tcp/22") {
		t.Fatalf("reveal note must warn about out-of-band port drift, got %q", note)
	}

	// Once sshd still listens on the planned port (even alongside legacy 22),
	// keep the planned port and do not flag drift.
	seedArmApproval(t, st, "approval_arm_58394", "node-a", model.ApprovalApplied, knockTestPorts, now.Add(4*time.Minute))
	if _, _, err := st.UpsertGuardRealitySnapshot("", store.GuardRealitySnapshot{
		Reality: model.GuardNodeReality{
			NodeID:        "node-a",
			CollectedAt:   now.Add(5 * time.Minute),
			ForeignTables: []string{"inet lattice_knock"},
			SSHD: &model.GuardSSHDFacts{
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				PermitRootLogin:        "without-password",
				Ports:                  []int{22, 58394},
				ObservedAt:             now.Add(5 * time.Minute),
			},
		},
		ReceivedAt: now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	reveal2 := doJSON(t, handler, http.MethodPost, "/api/sshguard/knock/reveal",
		`{"node_id":"node-a","step_up_grant":"`+grant+`"}`, cookies, csrf)
	defer reveal2.Body.Close()
	out2 := knockBody(t, reveal2)
	if _, drifted := out2["port_drift"]; drifted {
		t.Fatalf("planned port 58394 is still bound alongside 22; must not report drift: %v", out2)
	}
	for _, raw := range out2["commands"].([]any) {
		c, _ := raw.(map[string]any)
		cmd, _ := c["command"].(string)
		if !strings.Contains(cmd, "&& ssh -p 58394 root@") {
			t.Fatalf("must keep planned port 58394 when it is still live, got %q", cmd)
		}
	}
}
