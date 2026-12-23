package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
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

// requireOrderStepUp is the gate in front of an order. It answers a missing or
// expired grant as the secret reveal gate does, 403 step_up_required, and
// audits the refusal as ev. The handler checks scope first.
func (s *Server) requireOrderStepUp(w http.ResponseWriter, p principal, grantID string, ev model.AuditEvent) bool {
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
