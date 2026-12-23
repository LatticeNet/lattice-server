package server

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/id"
)

// stepUpGrantTTL is how long a grant reveals secrets and covers destructive
// single actions; orderStepUpTTL is how long the same grant covers orders.
const stepUpGrantTTL = time.Minute

type stepUpGrant struct {
	ID        string
	ActorID   string
	SessionID string
	IssuedAt  time.Time
}

// stepUpBook is the set of grants that are still good for something.
type stepUpBook struct {
	mu     sync.Mutex
	grants map[string]stepUpGrant
}

func (s *Server) handleSecurityStepUp(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if p.viaBearer || p.ActorID == "" || p.sessionID == "" {
		writeError(w, http.StatusForbidden, errors.New("second-factor step-up requires an interactive session"))
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	user, ok := s.store.User(p.ActorID)
	if !ok || !user.TOTPEnabled || user.TOTPSecret == "" {
		writeError(w, http.StatusForbidden, errors.New("an authenticator passcode must be enabled before passcode step-up"))
		return
	}
	if !s.requireSessionCode(w, r, p, user, req.Code, "security.step_up", false) {
		return
	}
	grant, expiresAt, err := s.issueStepUpGrant(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "security.step_up", Decision: "allow", Reason: "totp"})
	writeStepUpGrant(w, grant, expiresAt)
}

// requireSessionCode checks a second-factor code sent from inside a session. A
// passcode works once: its time step is advanced as at login. A recovery code
// is accepted only where the caller says so. Failures draw on a budget per user
// that is apart from the one for logins; once it is spent every code answers 429
// with Retry-After, the right one included, and the operator gets one message an
// hour. Passkey step-up does not draw on it.
func (s *Server) requireSessionCode(w http.ResponseWriter, r *http.Request, p principal, user model.User, code, action string, allowRecovery bool) bool {
	key := "session-totp:" + user.ID
	deny := func(status int, reason, message string) bool {
		if emit, suppressed, _ := s.authFailAuditThrottle.Allow("session-code|"+action+"|"+reason+"|"+user.ID, s.now()); emit {
			ev := model.AuditEvent{ID: id.New("audit"), Action: action, Decision: "deny", Reason: reason, Metadata: map[string]string{"source_ip": s.clientIP(r)}}
			if suppressed > 0 {
				ev.Metadata["suppressed_repeats"] = strconv.Itoa(suppressed)
			}
			s.recordPrincipalAudit(p, ev)
		}
		if status == http.StatusTooManyRequests {
			wait := int(math.Ceil(s.totpLimiter.RetryAfter(key).Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(max(wait, 1)))
		}
		writeError(w, status, errors.New(message))
		return false
	}
	if !s.totpLimiter.Allow(key) {
		return deny(http.StatusTooManyRequests, "second factor attempt limit exceeded", "too many second factor attempts; try again later")
	}
	ok := false
	if step, valid := auth.ValidateTOTPStep(user.TOTPSecret, code, s.now()); valid {
		advanced, err := s.store.AdvanceTOTPStep(user.ID, step)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return false
		}
		ok = advanced
	} else if allowRecovery {
		consumed, err := s.store.ConsumeRecoveryCode(user.ID, code)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return false
		}
		ok = consumed
	}
	if ok {
		s.totpLimiter.Refund(key)
		return true
	}
	// The failure that spends the last attempt sends the message. Its own key
	// takes the whole hourly budget at once, which makes it one an hour.
	if s.totpLimiter.RetryAfter(key) > 0 && s.totpLimiter.AllowN("totp-notice:"+user.ID, 5) {
		s.emitNotify("🔐 2FA attempt limit", fmt.Sprintf("user %s hit the 2FA attempt limit in a signed-in session (last attempt from %s)", user.Username, s.clientIP(r)))
	}
	return deny(http.StatusUnauthorized, "invalid second factor", "invalid second factor")
}

// handle2FADisable turns 2FA off after verifying a current code or recovery code,
// wiping the secret and recovery hashes.
func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if p.viaBearer {
		writeError(w, http.StatusForbidden, errors.New("2fa management requires an interactive session"))
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	user, ok := s.store.User(p.ActorID)
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("unknown user"))
		return
	}
	if !user.TOTPEnabled {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if !s.requireSessionCode(w, r, p, user, req.Code, "2fa.disable", true) {
		return
	}
	user.TOTPEnabled = false
	user.TOTPSecret = ""
	user.RecoveryCodeHashes = nil
	user.SecurityEpoch++
	if err := s.store.UpsertUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "2fa.disable", Decision: "allow"})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// writeStepUpGrant answers a completed step-up: the grant, until when it
// reveals secrets, and until when it covers orders.
func writeStepUpGrant(w http.ResponseWriter, grant string, expiresAt time.Time) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "grant": grant, "expires_at": expiresAt,
		"order_expires_at": expiresAt.Add(orderStepUpTTL - stepUpGrantTTL),
	})
}

func (s *Server) issueStepUpGrant(p principal) (string, time.Time, error) {
	token, err := auth.NewRandomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now().UTC()
	s.stepUp.mu.Lock()
	if s.stepUp.grants == nil {
		s.stepUp.grants = map[string]stepUpGrant{}
	}
	s.pruneStepUpGrantsLocked(now)
	s.stepUp.grants[token] = stepUpGrant{
		ID:        token,
		ActorID:   p.ActorID,
		SessionID: p.sessionID,
		IssuedAt:  now,
	}
	s.stepUp.mu.Unlock()
	return token, now.Add(stepUpGrantTTL), nil
}

// dropStepUpGrants ends every grant of the account, in all its sessions.
func (s *Server) dropStepUpGrants(userID string) {
	s.stepUp.mu.Lock()
	defer s.stepUp.mu.Unlock()
	maps.DeleteFunc(s.stepUp.grants, func(_ string, g stepUpGrant) bool { return g.ActorID == userID })
}

// pruneStepUpGrantsLocked drops grants too old for any use.
func (s *Server) pruneStepUpGrantsLocked(now time.Time) {
	for k, grant := range s.stepUp.grants {
		if now.Sub(grant.IssuedAt) >= orderStepUpTTL {
			delete(s.stepUp.grants, k)
		}
	}
}

func (s *Server) requireStepUpGrant(w http.ResponseWriter, p principal, grantID, action string) bool {
	if p.viaBearer || p.ActorID == "" || p.sessionID == "" {
		writeError(w, http.StatusForbidden, errors.New("second-factor step-up requires an interactive session"))
		return false
	}
	if grantID == "" {
		writeError(w, http.StatusForbidden, errors.New("second-factor step-up required"))
		return false
	}
	if !s.stepUpGrantHeld(p, grantID) {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: action, Decision: "deny", Reason: "missing or expired second-factor step-up"})
		writeError(w, http.StatusForbidden, errors.New("second-factor step-up required"))
		return false
	}
	return true
}

// stepUpGrantHeld reports whether grantID is a step-up grant fresh enough to
// reveal a secret.
func (s *Server) stepUpGrantHeld(p principal, grantID string) bool {
	return s.stepUpGrantCovers(p, grantID, stepUpGrantTTL)
}

// stepUpGrantCovers reports whether grantID was issued to this principal's
// actor in this session less than ttl ago. A grant is reusable until then; it
// is never valid for another session or a bearer token.
func (s *Server) stepUpGrantCovers(p principal, grantID string, ttl time.Duration) bool {
	if p.viaBearer || p.ActorID == "" || p.sessionID == "" || grantID == "" {
		return false
	}
	now := s.now().UTC()
	s.stepUp.mu.Lock()
	defer s.stepUp.mu.Unlock()
	s.pruneStepUpGrantsLocked(now)
	grant, ok := s.stepUp.grants[grantID]
	return ok && grant.ActorID == p.ActorID && grant.SessionID == p.sessionID && now.Sub(grant.IssuedAt) < ttl
}
