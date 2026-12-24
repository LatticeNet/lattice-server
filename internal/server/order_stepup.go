package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
)

// orderStepUpTTL is how long one step-up grant covers orders. Revealing a
// secret keeps the shorter stepUpGrantTTL of the same grant.
const orderStepUpTTL = 10 * time.Minute

// The values of "order_step_up" in /api/me: what the caller's orders need.
const (
	orderStepUpRequired       = "required"
	orderStepUpNoSecondFactor = "no_second_factor"
	orderStepUpToken          = "token"
)

// orderStepUpState says whether an order from p needs a step-up grant. An
// order is a request that makes a node run something or that hands out
// standing access: tasks, terminals, approvals that queue their apply, tokens,
// accounts, node credentials, the address script.
//
// A passkey counts while this server has the public URL to verify one.
func (s *Server) orderStepUpState(p principal) string {
	if p.viaBearer || p.sessionID == "" {
		return orderStepUpToken
	}
	if user, ok := s.store.User(p.ActorID); ok && user.TOTPEnabled && user.TOTPSecret != "" {
		return orderStepUpRequired
	}
	if s.store.CountWebAuthnCredentialsByUser(p.ActorID) > 0 {
		if _, err := s.webAuthnRP(); err == nil {
			return orderStepUpRequired
		}
	}
	return orderStepUpNoSecondFactor
}

// refuseAutomationTier refuses an automation token what can end in root on a
// node, and reports whether it did. Scopes that lead there alone are refused by
// rbac; this is for the ones that also cover harmless work, as node:admin does.
func (s *Server) refuseAutomationTier(w http.ResponseWriter, p principal, ev model.AuditEvent) bool {
	if p.TokenTier != model.TokenTierAutomation {
		return false
	}
	ev.ID, ev.Decision, ev.Reason = id.New("audit"), "deny", "automation tokens give no orders"
	s.recordPrincipalAudit(p, ev)
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "an automation token cannot do this; it takes a session or a token of another tier"))
	return true
}

type principalContextKey struct{}

// withPrincipal lets submitApproval see who made the request, so that no handler
// can forget to say that a token did.
func withPrincipal(ctx context.Context, p principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// attributeToken names on an approval the API token that proposes it.
func (s *Server) attributeToken(p principal, a model.Approval) model.Approval {
	if !p.viaBearer || p.TokenID == "" {
		return a
	}
	if a.ActorID == "" {
		a.ActorID = "token:" + p.TokenID
	}
	a.TokenID = p.TokenID
	if token, ok := s.store.Token(p.TokenID); ok {
		a.TokenName = token.Name
	}
	return a
}

// apiErrorSessionRequired refuses a token what only a person at the console may
// decide.
const apiErrorSessionRequired = "session_required"

// approvalNeedsSession reports whether only a person at the console may approve a:
// a plan for a service, and everything that a token proposed. Neither a token nor
// an auto-approve rule does.
func approvalNeedsSession(a model.Approval) bool { return a.Plugin == servicePlugin || a.TokenID != "" }

func (s *Server) requireDecisionSession(w http.ResponseWriter, p principal, a model.Approval) bool {
	if !p.viaBearer || !approvalNeedsSession(a) {
		return true
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: a.NodeID, Action: "network." + a.Plugin + ".approve",
		Scope: approvalDecisionAuditScope(a), Decision: "deny", Reason: "a token cannot approve this plan", Metadata: map[string]string{"approval_id": a.ID}})
	writeError(w, http.StatusForbidden, apiError(apiErrorSessionRequired, "this plan is approved in a console session, not with a token"))
	return false
}

// approvalTakesEffectAtOnce reports whether approving a is itself the change,
// with or without queue_apply: the mirrors nodes fetch their agent from, and the
// beacon settings a node pulls.
func approvalTakesEffectAtOnce(a model.Approval) bool {
	return isAgentMirrorsApproval(a) || isBeaconApproval(a)
}

// requireFactorStepUp is the gate in front of a change of the caller's factors:
// a passkey added or removed, an authenticator set up. The first factor of an
// account asks for none, because there is nothing to ask. Turning the
// authenticator off is not behind it: that takes a code of its own.
func (s *Server) requireFactorStepUp(w http.ResponseWriter, p principal, grantID, action string) bool {
	return s.requireOrderStepUp(w, p, grantID, model.AuditEvent{Action: action})
}

// requireOrderStepUp is the gate in front of an order. It answers a missing or
// expired grant as the secret reveal gate does, 403 step_up_required, and
// audits the refusal as ev. The handler checks scope first. An automation token
// gives no orders, whatever its scopes.
func (s *Server) requireOrderStepUp(w http.ResponseWriter, p principal, grantID string, ev model.AuditEvent) bool {
	if s.refuseAutomationTier(w, p, ev) {
		return false
	}
	if s.orderStepUpState(p) != orderStepUpRequired {
		return true
	}
	grantID = strings.TrimSpace(grantID)
	if s.stepUpGrantCovers(p, grantID, orderStepUpTTL) {
		return true
	}
	reason := "missing or expired second-factor step-up"
	if grantID == "" {
		reason = "missing second-factor step-up"
	}
	s.refuseSecretReveal(p, secretRevealDecision{Reason: reason}, ev)
	writeError(w, http.StatusForbidden, apiError(apiErrorStepUpRequired, "second-factor step-up required"))
	return false
}
