package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// maxTokenTTLHours is the longest life of a new token above the automation
// tier: 90 days. An automation token may be made without an end. The list shows
// no_expiry for each token that has none.
const maxTokenTTLHours = 90 * 24

// admitTokenUse is the last check of a bearer token whose secret is right: it
// must come from one of the token's allowed networks. An accepted use is
// recorded with its time and address.
func (s *Server) admitTokenUse(r *http.Request, token model.Token) error {
	address := s.clientIP(r)
	if !agentSourceAllowed(s.store.TokenAccess(token.ID).AllowedNetworks, address) {
		if emit, suppressed, _ := s.authFailAuditThrottle.Allow("token-network|"+token.ID+"|"+auditBucketedIP(address), s.now()); emit {
			ev := model.AuditEvent{ID: id.New("audit"), ActorID: token.ActorID, TokenID: token.ID, Action: "token.auth", Decision: "deny",
				Reason: "address outside the token's allowed networks", Metadata: map[string]string{}}
			if suppressed > 0 {
				ev.Metadata["suppressed_repeats"] = fmt.Sprint(suppressed)
			}
			s.recordRequestAudit(r, ev)
		}
		return errors.New("this bearer token is not accepted from this address")
	}
	if err := s.store.TouchToken(token.ID, address, s.now()); err != nil {
		s.logger.Printf("token use not written: token_id=%s: %v", token.ID, err)
	}
	return nil
}

// containTokenNetworks keeps a token made by a network-confined token inside
// the same networks. Asking for none takes over the maker's.
func (s *Server) containTokenNetworks(p principal, networks []string) ([]string, error) {
	parent := s.store.TokenAccess(p.TokenID).AllowedNetworks
	if p.TokenID == "" || len(parent) == 0 {
		return networks, nil
	}
	if len(networks) == 0 {
		return parent, nil
	}
	for _, network := range networks {
		if !networkWithin(parent, network) {
			return nil, fmt.Errorf("cannot allow network %s beyond your own", network)
		}
	}
	return networks, nil
}

// childTokenEnd is when a token made by p ends, given the end that was asked
// for. It is never later than the end of the token p came in with; a child of a
// token without an end lives maxTokenTTLHours at most. A session's is as asked.
func (s *Server) childTokenEnd(p principal, asked, now time.Time) time.Time {
	if p.TokenID == "" {
		return asked
	}
	latest := now.Add(maxTokenTTLHours * time.Hour)
	if parent, ok := s.store.Token(p.TokenID); ok && !parent.ExpiresAt.IsZero() && parent.ExpiresAt.Before(latest) {
		latest = parent.ExpiresAt
	}
	if asked.IsZero() || asked.After(latest) {
		return latest
	}
	return asked
}

// networkWithin reports whether one of the parents holds all of network. Both
// are entries normalizeSourceAllowlist made.
func networkWithin(parents []string, network string) bool {
	inner, ok := sourcePrefix(network)
	if !ok {
		return false
	}
	for _, entry := range parents {
		if outer, ok := sourcePrefix(entry); ok && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr()) {
			return true
		}
	}
	return false
}

func sourcePrefix(entry string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix, true
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// accountTokens is the part of an account change's answer about API tokens:
// those that work after it, and how many it revoked.
type accountTokens struct {
	Tokens        []tokenView `json:"tokens"`
	TokensRevoked int         `json:"tokens_revoked"`
}

// settleAccountTokens revokes the account's tokens when asked and lists what
// still works. It answers the request itself when the revocation did not
// reach the disk.
func (s *Server) settleAccountTokens(w http.ResponseWriter, p principal, userID string, revoke bool) (accountTokens, bool) {
	out := accountTokens{Tokens: []tokenView{}}
	if revoke {
		n, err := s.store.RevokeTokensByActor(userID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("revoke tokens: %w", err))
			return out, false
		}
		out.TokensRevoked = n
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "token.revoke_all", Scope: "user:admin", Decision: "allow",
			Metadata: map[string]string{"target": userID, "tokens_revoked": fmt.Sprint(n)}})
	}
	now := s.now()
	for _, t := range s.store.Tokens() {
		if t.ActorID == userID && t.RevokedAt.IsZero() && (t.ExpiresAt.IsZero() || now.Before(t.ExpiresAt)) {
			out.Tokens = append(out.Tokens, toTokenView(t, s.store.TokenAccess(t.ID)))
		}
	}
	sort.Slice(out.Tokens, func(i, j int) bool { return out.Tokens[i].CreatedAt.Before(out.Tokens[j].CreatedAt) })
	return out, true
}

// tokenView is the safe projection of a token returned to clients: it never
// includes the hash or the secret.
type tokenView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	ActorID         string     `json:"actor_id"`
	Tier            string     `json:"tier,omitempty"`
	Scopes          []string   `json:"scopes"`
	ServerAllowlist []string   `json:"server_allowlist"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	// NoExpiry marks a token that works until somebody revokes it.
	NoExpiry        bool       `json:"no_expiry,omitempty"`
	AllowedNetworks []string   `json:"allowed_networks"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	LastUsedAddress string     `json:"last_used_address,omitempty"`
}

func toTokenView(t model.Token, access store.TokenAccess) tokenView {
	v := tokenView{
		ID:              t.ID,
		Name:            t.Name,
		ActorID:         t.ActorID,
		Tier:            t.Tier,
		Scopes:          t.Scopes,
		ServerAllowlist: t.ServerAllowlist,
		CreatedAt:       t.CreatedAt,
		NoExpiry:        t.ExpiresAt.IsZero() && t.RevokedAt.IsZero(),
		AllowedNetworks: append([]string{}, access.AllowedNetworks...),
		LastUsedAddress: access.LastUsedAddress,
	}
	if !t.ExpiresAt.IsZero() {
		e := t.ExpiresAt.UTC()
		v.ExpiresAt = &e
	}
	if !t.LastUsedAt.IsZero() {
		u := t.LastUsedAt.UTC()
		v.LastUsedAt = &u
	}
	// Serialize empty lists as [] (not null): a nil slice marshals to JSON null,
	// and clients that do `server_allowlist.length` would throw on it.
	if v.ServerAllowlist == nil {
		v.ServerAllowlist = []string{}
	}
	if v.Scopes == nil {
		v.Scopes = []string{}
	}
	// Only emit revoked_at for genuinely revoked tokens. encoding/json's omitempty
	// does NOT omit a zero time.Time (it is a struct), so emitting it raw makes
	// active tokens look revoked to clients — use a pointer so it is nil (omitted)
	// while the token is active.
	if !t.RevokedAt.IsZero() {
		r := t.RevokedAt.UTC()
		v.RevokedAt = &r
	}
	return v
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		// tokenView carries ServerAllowlist, so listing every token handed a
		// node-confined principal the node ids of the whole fleet out of other
		// tokens' allowlists, plus who holds which scope. The route's node check
		// keys on ?node_id, which this GET never carries, so nothing applied.
		//
		// Filtered, not refused: this is a list. A confined principal sees the
		// tokens whose allowlist is a subset of its own, which is the same
		// containment rule token creation already enforces on the write side.
		tokens := s.store.Tokens()
		views := make([]tokenView, 0, len(tokens))
		for _, t := range tokens {
			if principalHasNodeRestriction(p) && !serverAllowlistSubset(p.ServerAllowlist, t.ServerAllowlist) {
				continue
			}
			views = append(views, toTokenView(t, s.store.TokenAccess(t.ID)))
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		var req struct {
			Name            string   `json:"name"`
			Tier            string   `json:"tier,omitempty"`
			TTLHours        int      `json:"ttl_hours,omitempty"`
			Scopes          []string `json:"scopes"`
			ServerAllowlist []string `json:"server_allowlist"`
			AllowedNetworks []string `json:"allowed_networks"`
			// StepUpGrant covers any token for orderStepUpTTL; granting
			// secrets:reveal or minting break_glass needs a fresh one.
			StepUpGrant string `json:"step_up_grant"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Name) == "" || len(req.Scopes) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("name and at least one scope are required"))
			return
		}
		req.Tier = strings.TrimSpace(req.Tier)
		if req.Tier != "" && req.Tier != model.TokenTierAutomation && req.Tier != model.TokenTierBreakGlass {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid token tier %q (want automation or break_glass)", req.Tier))
			return
		}
		if req.Tier == model.TokenTierBreakGlass {
			if req.TTLHours <= 0 || req.TTLHours > 24 {
				writeError(w, http.StatusBadRequest, errors.New("break_glass tokens require ttl_hours between 1 and 24"))
				return
			}
			if !s.requireSecretRevealGrantAuthority(w, p, req.StepUpGrant) {
				return
			}
		}
		// Privilege containment: a caller may only mint a token whose scopes are
		// a subset of its own, so token creation cannot be used to escalate.
		// secrets:reveal is the exception with its own door
		// (requireSecretRevealGrantAuthority): nobody holds it by delegation.
		grantsReveal := false
		for _, scope := range req.Scopes {
			if !rbac.ValidScope(scope) {
				writeError(w, http.StatusBadRequest, fmt.Errorf("unknown scope %q", scope))
				return
			}
			if req.Tier == model.TokenTierAutomation && rbac.AutomationForbidden(scope) {
				writeError(w, http.StatusBadRequest, fmt.Errorf("automation tier cannot hold scope %q", scope))
				return
			}
			if rbac.ExplicitOnly(scope) {
				grantsReveal = true
				continue
			}
			if !rbac.CanDelegateScope(p.Principal, scope) {
				writeError(w, http.StatusForbidden, fmt.Errorf("cannot grant scope %q beyond your own", scope))
				return
			}
		}
		if grantsReveal && !s.requireSecretRevealGrantAuthority(w, p, req.StepUpGrant) {
			return
		}
		if !serverAllowlistSubset(p.ServerAllowlist, req.ServerAllowlist) {
			writeError(w, http.StatusForbidden, errors.New("cannot grant server allowlist beyond your own"))
			return
		}
		if req.Tier != model.TokenTierAutomation && (req.TTLHours <= 0 || req.TTLHours > maxTokenTTLHours) {
			writeError(w, http.StatusBadRequest, fieldErrorf("ttl_hours", "a token above the automation tier needs ttl_hours between 1 and %d", maxTokenTTLHours))
			return
		}
		networks, err := normalizeSourceAllowlist("allowed_networks", req.AllowedNetworks)
		if err != nil {
			writeError(w, http.StatusBadRequest, fieldError("allowed_networks", err))
			return
		}
		if networks, err = s.containTokenNetworks(p, networks); err != nil {
			writeError(w, http.StatusForbidden, fieldError("allowed_networks", err))
			return
		}
		if !s.requireOrderStepUp(w, p, req.StepUpGrant, model.AuditEvent{Action: "token.create", Scope: "token:admin"}) {
			return
		}
		secret, err := auth.NewRandomToken(32)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		hash, err := auth.HashSecret(secret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		var expiresAt time.Time
		if req.TTLHours > 0 {
			expiresAt = s.now().Add(time.Duration(req.TTLHours) * time.Hour)
		}
		expiresAt = s.childTokenEnd(p, expiresAt, s.now())
		tok := model.Token{
			ID:              id.New("token"),
			Name:            req.Name,
			Tier:            req.Tier,
			TokenHash:       hash,
			ActorID:         p.ActorID,
			Scopes:          req.Scopes,
			ServerAllowlist: req.ServerAllowlist,
			CreatedAt:       s.now(),
			ExpiresAt:       expiresAt,
		}
		if err := s.store.CreateToken(tok, networks); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		createMeta := map[string]string{"token_id": tok.ID}
		if len(networks) > 0 {
			createMeta["allowed_networks"] = strings.Join(networks, ",")
		}
		if grantsReveal {
			// The one grant that lets a token read secrets is named in the
			// trail where it was made, not only in the token's scope list.
			createMeta["grants_secret_reveal"] = "true"
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "token.create", Scope: "token:admin", Metadata: createMeta})
		// The credential is returned exactly once, in "<id>.<secret>" form.
		writeJSON(w, http.StatusOK, map[string]any{
			"id":    tok.ID,
			"token": auth.FormatToken(tok.ID, secret),
			"view":  toTokenView(tok, s.store.TokenAccess(tok.ID)),
		})
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		TokenID string `json:"token_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	tok, ok := s.store.Token(req.TokenID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("token not found"))
		return
	}
	if tok.RevokedAt.IsZero() {
		tok.RevokedAt = time.Now().UTC()
		if err := s.store.UpsertToken(tok); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "token.revoke", Scope: "token:admin", Metadata: map[string]string{"token_id": tok.ID}})
	writeJSON(w, http.StatusOK, toTokenView(tok, s.store.TokenAccess(tok.ID)))
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		TokenID string `json:"token_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	tok, ok := s.store.Token(req.TokenID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("token not found"))
		return
	}
	if tok.RevokedAt.IsZero() {
		writeError(w, http.StatusConflict, errors.New("token must be revoked before deletion"))
		return
	}
	deleted, ok, err := s.store.DeleteToken(tok.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("token not found"))
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "token.delete", Scope: "token:admin", Metadata: map[string]string{"token_id": deleted.ID}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
