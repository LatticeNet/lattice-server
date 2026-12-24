package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The proposals of the lattice command and its MCP server, over HTTP and with the
// packages of the SDK, by an automation token that is confined to node_a1.

func (f *confinementFixture) proposer(scopes ...string) (*apiclient.Client, string) {
	f.t.Helper()
	token := automationToken(f.t, f.handler, f.cookies, f.csrf, scopes, []string{"node_a1"})
	file := filepath.Join(f.t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		f.t.Fatal(err)
	}
	c, err := apiclient.New(apiclient.Config{Server: f.server.URL, TokenFile: file})
	if err != nil {
		f.t.Fatal(err)
	}
	return c, token
}

func TestConfinementOfProposals(t *testing.T) {
	f := newConfinementFixture(t)
	d := &deployFixture{f.metered}
	d.cookies, d.csrf = f.cookies, f.csrf
	f.srv.approvalAutoRules = []approvalAutoRule{{Name: "everything of a service", Plugin: servicePlugin, Queue: true}}
	c, token := f.proposer("node:read", "service:write", "ddns:admin")
	manual := func(id, host string) model.ServicePublishProposalRequest {
		return model.ServicePublishProposalRequest{ServiceID: id, Hostname: host, Front: "nginx", AccessMode: "public", DNSMode: "manual_diff"}
	}

	trial, err := c.ProposeServiceTrial(t.Context(), model.ServiceTrialProposalRequest{NodeID: "node_a1", Unit: "web.service", Mode: "dropin", ExecStart: "/opt/web-2"})
	if err != nil || trial.Status != "pending" || trial.TrialID == "" || trial.Approval.TokenName != "agent-desk" {
		t.Fatalf("trial = %+v, %v", trial, err)
	}
	if a, _ := f.store.Approval(trial.ApprovalID); a.Status != model.ApprovalPending || a.TokenID == "" || a.ApprovedBy != "" {
		t.Fatalf("approval = %+v", a)
	}
	name, err := c.ProposeServicePublish(t.Context(), manual(a1Web, "new.example.net"))
	if err != nil || name.Status != "pending" {
		t.Fatalf("publish = %+v, %v", name, err)
	}

	// Nothing of node_b2, and nothing about it either.
	refusals := map[string]error{}
	_, refusals["trial"] = c.ProposeServiceTrial(t.Context(), model.ServiceTrialProposalRequest{NodeID: "node_b2", Unit: "ledgerd.service", Mode: "dropin", ExecStart: "/bin/true"})
	_, refusals["promote"] = c.ProposeServicePromote(t.Context(), model.ServicePromoteProposalRequest{ID: b2Ledgerd, TrialID: "trial_x"})
	_, refusals["revert"] = c.ProposeServiceRevert(t.Context(), model.ServiceRevertProposalRequest{ID: b2Ledgerd, TrialID: "trial_x"})
	_, refusals["publish"] = c.ProposeServicePublish(t.Context(), manual(b2Ledgerd, "far2.example.net"))
	for what, err := range refusals {
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("%s on node_b2: %v", what, err)
		}
	}
	for _, nodeID := range []string{"node_b2", "node_c3"} { // one that exists and one that does not
		d.refused(nodeID, token, "/api/services/trial", `{"node_id":"`+nodeID+`","unit":"x.service","mode":"dropin","exec_start":"/bin/true"}`, http.StatusForbidden, model.APIErrorCapabilityDenied)
	}

	// Neither this token nor a stronger one decides.
	approve := approveBody(trial)
	d.refused("the token approves its own plan", token, "/api/network/approvals/approve", approve, http.StatusForbidden, model.APIErrorCapabilityDenied)
	d.refused("a token that may apply", f.token([]string{"*"}), "/api/network/approvals/approve", approve, http.StatusForbidden, apiErrorSessionRequired)
	for path, body := range map[string]string{
		"/api/tasks":             `{"targets":["node_a1"],"script":"id"}`,
		"/api/terminal/sessions": `{"node_id":"node_a1"}`,
		"/api/services/declare":  `{"items":[{"id":"` + a1Web + `","observed_hash":"x"}]}`,
	} {
		if status, _ := d.ask(token, http.MethodPost, path, body, nil); status != http.StatusForbidden {
			t.Errorf("%s = %d", path, status)
		}
	}
	d.finish("node_a1", d.approve(trial), 0, trialArmed, "")
	if got := f.store.ServiceLedger().Trials[a1WebKey]; got.Status != store.TrialActive {
		t.Fatalf("trial = %+v", got)
	}

	// The same through the tools.
	calls := []toolCall{
		{"lattice_propose_service_promote", map[string]any{"id": a1Web, "trial_id": trial.TrialID, "name": "Web"}},
		{"lattice_propose_service_revert", map[string]any{"id": a1Web, "trial_id": trial.TrialID}}, // the promotion is open
		{"lattice_propose_service_trial", map[string]any{"node_id": "node_a1", "unit": "sing-box.service", "mode": "dropin", "memory_max_mb": 128}},
		{"lattice_propose_service_trial", map[string]any{"node_id": "node_b2", "unit": "ledgerd.service", "mode": "dropin", "memory_max_mb": 128}},
		{"lattice_propose_service_publish", map[string]any{"service_id": a1Web, "hostname": "tool.example.net", "front": "nginx", "access_mode": "public", "dns_mode": "manual_diff"}},
		{"lattice_propose_service_publish", map[string]any{"service_id": b2Ledgerd, "hostname": "tool2.example.net", "front": "nginx", "access_mode": "public", "dns_mode": "manual_diff"}},
		{"lattice_approve", map[string]any{"approval_id": trial.ApprovalID}},
	}
	whole, answers := toolSession(t, c, calls)
	for i, call := range calls {
		if got, refused := answers[call.String()], !slices.Contains([]int{0, 2, 4}, i); got.isError != refused {
			t.Errorf("%s: error %v, %.300s", call, got.isError, got.text)
		} else if !refused && !strings.Contains(got.text, `"status":"pending"`) {
			t.Errorf("%s: %s", call, got.text)
		}
	}
	if found := b2In(strings.ReplaceAll(whole, "node_b2", "")); len(found) > 0 {
		t.Errorf("the tools tell %q", found)
	}

	pending := 0
	for _, a := range f.store.Approvals() {
		if a.Plugin != servicePlugin || a.Status != model.ApprovalPending {
			continue
		}
		pending++
		if a.NodeID != "node_a1" || a.TokenName != "agent-desk" {
			t.Errorf("approval = %+v", a)
		}
	}
	if pending != 4 {
		t.Errorf("%d plans wait, want the name, the promotion, the trial and the name of the tools", pending)
	}
	if n := len(d.lease("node_a1")) + len(d.lease("node_b2")); n != 0 {
		t.Errorf("%d orders came of proposals", n)
	}
	var list struct {
		Approvals []approvalView `json:"approvals"`
	}
	raw := json.RawMessage{}
	if status, code := d.ask(token, http.MethodGet, "/api/network/approvals", "", &raw); status != http.StatusOK {
		t.Fatalf("approvals = %d %s", status, code)
	}
	if json.Unmarshal(raw, &list) != nil || len(list.Approvals) == 0 {
		if err := json.Unmarshal(raw, &list.Approvals); err != nil {
			t.Fatalf("approvals: %v %.200s", err, raw)
		}
	}
	if len(list.Approvals) != 5 || len(b2In(string(raw))) > 0 {
		t.Errorf("the token lists %d plans: %.600s", len(list.Approvals), raw)
	}
}
