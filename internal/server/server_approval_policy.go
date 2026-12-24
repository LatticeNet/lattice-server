package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// approvalPolicyActorPrefix prefixes the synthetic actor identity stamped on
// auto-approved records, so they are distinguishable from human decisions and
// countable for the per-rule daily cap.
const approvalPolicyActorPrefix = "policy:"

// approvalAutoApproveAction is the audit action of one decision of a rule.
const approvalAutoApproveAction = "approval.auto_approve"

// approvalAutoRule is one operator-configured auto-approve rule. Rules are
// opt-in (empty config = fully manual approvals) and match freshly submitted
// pending approvals; the first matching rule wins.
type approvalAutoRule struct {
	// Name is required: it identifies the rule in audit events, logs, and the
	// synthetic actor identity used for the daily cap.
	Name string `json:"name"`
	// Writer exact-matches the approval's creator (ActorID); empty matches any.
	Writer string `json:"writer"`
	// Plugin exact-matches the approval's plugin; empty matches any plugin
	// except those in approvalPluginsNamedOnly.
	Plugin string `json:"plugin"`
	// ActionPrefix prefix-matches the approval's action; empty matches any.
	ActionPrefix string `json:"action_prefix"`
	// Queue selects approve-and-queue (true) over approve-only (false).
	Queue bool `json:"queue"`
	// DailyCap bounds how many approvals this rule may auto-approve per UTC
	// day; 0 means no cap.
	DailyCap int `json:"daily_cap"`
}

// parseApprovalAutoRules decodes the operator's JSON rule list. The empty
// string is the disabled default and yields no rules; any malformed input is
// an error so the caller can warn and start with zero rules.
func parseApprovalAutoRules(raw string) ([]approvalAutoRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var rules []approvalAutoRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("invalid approval auto rules JSON: %w", err)
	}
	for i := range rules {
		rules[i].Name = strings.TrimSpace(rules[i].Name)
		if rules[i].Name == "" {
			return nil, fmt.Errorf("approval auto rule #%d is missing its required name", i+1)
		}
		if rules[i].DailyCap < 0 {
			return nil, fmt.Errorf("approval auto rule %q has a negative daily_cap", rules[i].Name)
		}
		// A rule with no matcher at all would fire on EVERY fresh approval —
		// including plans a human just submitted. That is never a legitimate
		// policy, so it is a config error, not a silent wildcard.
		if rules[i].Writer == "" && rules[i].Plugin == "" && rules[i].ActionPrefix == "" {
			return nil, fmt.Errorf("approval auto rule %q must name at least one of writer, plugin, action_prefix", rules[i].Name)
		}
	}
	return rules, nil
}

// approvalPluginsNamedOnly are the approval plugins a rule matches only when
// it names the plugin itself. A Sub-Store plan changes what existing
// identity holders receive across the fleet, so a rule written for some
// other writer or action (a rule that leaves plugin empty matches every
// plugin) must not approve one by accident. Every other plugin keeps the
// wildcard, so existing rules behave as they did. An agent.mirrors plan
// steers which host every node downloads its agent from, so it joins them.
var approvalPluginsNamedOnly = map[string]bool{subStorePlanApprovalPlugin: true, model.AgentMirrorsApprovalPlugin: true, servicePlugin: true}

// matches reports whether the rule applies to a freshly submitted approval.
func (r approvalAutoRule) matches(a model.Approval) bool {
	if r.Plugin == "" && approvalPluginsNamedOnly[a.Plugin] {
		return false
	}
	if r.Writer != "" && r.Writer != a.ActorID {
		return false
	}
	if r.Plugin != "" && r.Plugin != a.Plugin {
		return false
	}
	if r.ActionPrefix != "" && !strings.HasPrefix(a.Action, r.ActionPrefix) {
		return false
	}
	return true
}

// submitApproval is the single chokepoint for recording a NEW approval: it
// persists the plan, then lets the opt-in auto-approve policy engine evaluate
// it. It returns the approval as stored after evaluation so HTTP callers
// answer the terminal state (e.g. already auto-approved) instead of the
// pre-evaluation pending one. Status transitions of existing approvals
// (approve/reject/dismiss/apply) keep calling store.UpsertApproval directly.
// The one pending approval policies see again is a line metadata plan of
// discovery that is replaced in place or waits for a rule (linemeta_sync.go).
func (s *Server) submitApproval(ctx context.Context, a model.Approval) (model.Approval, error) {
	if p, ok := ctx.Value(principalContextKey{}).(principal); ok {
		a = s.attributeToken(p, a)
	}
	if err := s.store.UpsertApproval(a); err != nil {
		return model.Approval{}, err
	}
	// The store stamps UpdatedAt, and CreatedAt when it is zero, on its own
	// copy. Carry on with that row, or every plan response says the approval
	// was last updated in year 1.
	if stored, ok := s.store.Approval(a.ID); ok {
		a = stored
	}
	return s.evaluateApprovalAutoRules(ctx, a), nil
}

// evaluateApprovalAutoRules runs the first matching auto-approve rule against
// a pending approval, unless only a person may decide it. With no rules configured (the default) it is
// a pure pass-through, so an unconfigured server behaves exactly as before.
func (s *Server) evaluateApprovalAutoRules(ctx context.Context, a model.Approval) model.Approval {
	if a.Status != model.ApprovalPending || len(s.approvalAutoRules) == 0 || approvalNeedsSession(a) {
		return a
	}
	// Serialise match + cap-count + decide: concurrent plan submissions must not
	// all observe the cap below its limit and all approve (check-then-act).
	s.approvalPolicyMu.Lock()
	defer s.approvalPolicyMu.Unlock()
	for _, rule := range s.approvalAutoRules {
		if !rule.matches(a) {
			continue
		}
		// First matching rule wins; later rules never see the approval.
		return s.applyApprovalAutoRule(ctx, a, rule)
	}
	return a
}

// applyApprovalAutoRule auto-approves a fresh pending approval through the
// same decision path as the manual approve endpoint, crediting the decision to
// the rule's synthetic policy identity. Any failure leaves the approval
// pending for a human; a policy engine must never lose a submitted plan.
func (s *Server) applyApprovalAutoRule(ctx context.Context, a model.Approval, rule approvalAutoRule) model.Approval {
	actor := approvalPolicyActorPrefix + rule.Name
	decided := 0
	if rule.DailyCap > 0 {
		var err error
		if decided, err = s.countPolicyApprovalsToday(actor, s.now()); err != nil {
			s.logger.Printf("approval auto-approve policy %q left approval %s pending: count today's approvals: %v", rule.Name, a.ID, err)
			return a
		}
	}
	if rule.DailyCap > 0 && decided >= rule.DailyCap {
		s.recordAudit(model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   a.NodeID,
			ActorID:  actor,
			Action:   "approval.auto_skip",
			Scope:    approvalDecisionAuditScope(a),
			Metadata: map[string]string{"policy": rule.Name, "approval_id": a.ID, "reason": "daily_cap"},
		})
		return a
	}
	// Bind the decision to the exact stored plan, mirroring the manual
	// endpoint's plan_sha256 check: the hash is computed over the plan bytes we
	// just persisted, so the auto path can never approve a different plan than
	// the one recorded for review.
	sum := sha256.Sum256([]byte(a.Plan))
	p := principal{Principal: rbac.Principal{ActorID: actor}}
	updated, err := s.approveApprovalCore(ctx, p, a, rule.Queue, hex.EncodeToString(sum[:]))
	if err != nil {
		s.logger.Printf("approval auto-approve policy %q left approval %s pending: %v", rule.Name, a.ID, err)
		// The in-memory copy may lag what the decision path persisted (e.g. a
		// stale agent-update plan is auto-rejected there); answer the stored row.
		if stored, ok := s.store.Approval(a.ID); ok {
			return stored
		}
		return a
	}
	// The decision path already records the policy identity in ApprovedBy, and
	// the creation audit keeps the original writer. ActorID is NOT restamped:
	// the creator is part of the record's identity (a partially auto-approved
	// event must still group as one event), and the daily cap counts decisions
	// by ApprovedBy instead.
	s.recordAudit(model.AuditEvent{
		ID:       id.New("audit"),
		At:       s.now().UTC(), // the daily cap counts this event by its day
		NodeID:   updated.NodeID,
		ActorID:  actor,
		Action:   approvalAutoApproveAction,
		Scope:    approvalDecisionAuditScope(updated),
		Metadata: map[string]string{"policy": rule.Name, "approval_id": updated.ID, "queued": fmt.Sprintf("%t", rule.Queue)},
	})
	return updated
}

// countPolicyApprovalsToday counts the approvals the policy actor decided on
// the UTC day of now. An approval can be decided on a later day than it was
// created, so the decisions are counted by their audit events. The walk goes
// from the newest back a day past midnight, since the log is in append order
// and an event can carry an earlier time than the one appended before it. An
// approval created today whose event is missing counts
// too: a failed audit append must not widen the cap. Decisions are attributed
// by ApprovedBy, since ActorID stays with the plan's creator.
func (s *Server) countPolicyApprovalsToday(actor string, now time.Time) (int, error) {
	midnight := now.UTC().Truncate(24 * time.Hour)
	count := 0
	audited := map[string]bool{}
	if err := s.store.ScanAuditEventsDesc(func(ev model.AuditEvent) bool {
		if ev.Action == approvalAutoApproveAction && ev.ActorID == actor && !ev.At.Before(midnight) {
			count++
			audited[ev.Metadata["approval_id"]] = true
		}
		return !ev.At.Before(midnight.Add(-24 * time.Hour))
	}); err != nil {
		return 0, err
	}
	for _, a := range s.store.Approvals() {
		if a.ApprovedBy == actor && !audited[a.ID] && a.CreatedAt.UTC().Truncate(24*time.Hour).Equal(midnight) {
			count++
		}
	}
	return count, nil
}
