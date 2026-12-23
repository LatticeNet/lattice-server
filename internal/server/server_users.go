package server

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// userView is the secret-free projection of an operator user. model.User
// serializes PasswordHash/TOTPSecret/RecoveryCodeHashes by default, so user
// endpoints MUST return this view and never a raw model.User.
type userView struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Scopes   []string `json:"scopes"`
	// ServerAllowlist confines the account to a set of nodes. Empty means every
	// node, which is what an account created before this field had.
	ServerAllowlist []string  `json:"server_allowlist"`
	TOTPEnabled     bool      `json:"totp_enabled"`
	HasPassword     bool      `json:"has_password"`
	CreatedAt       time.Time `json:"created_at"`
}

func toUserView(u model.User) userView {
	return userView{
		ID:              u.ID,
		Username:        u.Username,
		Scopes:          u.Scopes,
		ServerAllowlist: u.ServerAllowlist,
		TOTPEnabled:     u.TOTPEnabled,
		HasPassword:     u.PasswordHash != "",
		CreatedAt:       u.CreatedAt,
	}
}

func hasWildcardScope(scopes []string) bool {
	for _, s := range scopes {
		if s == "*" {
			return true
		}
	}
	return false
}

// normalizeScopes trims, drops empties, and de-duplicates a requested scope set.
func normalizeScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	seen := map[string]struct{}{}
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		out = append(out, sc)
	}
	return out
}

// normalizeAllowlist applies the same trim, drop-empty and de-duplicate pass as
// scopes. Kept under its own name because node ids and scopes are different
// vocabularies even where the cleanup is identical.
func normalizeAllowlist(nodeIDs []string) []string {
	return normalizeScopes(nodeIDs)
}

// unrestrictedAdminsBesides counts accounts that hold "*" and are confined to no
// node subset, ignoring one id. Confinement is what makes an administrator able
// to administer users at all (see validateGrantScopes), so confining the last
// unrestricted one would leave nobody who can undo it.
func (s *Server) unrestrictedAdminsBesides(excludeID string) int {
	n := 0
	for _, u := range s.store.Users() {
		if u.ID == excludeID || !hasWildcardScope(u.Scopes) {
			continue
		}
		if !principalHasNodeRestriction(principal{Principal: rbac.Principal{ServerAllowlist: u.ServerAllowlist}}) {
			n++
		}
	}
	return n
}

// validateGrantAllowlist keeps an account's node confinement inside the granting
// principal's own.
//
// validateGrantScopes already refuses any confined principal outright, so today
// the parent set here is always unrestricted and this cannot reject. It is not
// dead: it is the check that has to be correct before that refusal can ever be
// relaxed, and leaving it out would make relaxing it look safe.
func (s *Server) validateGrantAllowlist(p principal, allowlist []string) (int, error) {
	if !serverAllowlistSubset(p.ServerAllowlist, allowlist) {
		return http.StatusForbidden, errors.New("cannot grant access to nodes beyond your own server allowlist")
	}
	return 0, nil
}

// validateGrantScopes enforces three rules on a scope assignment: the acting
// admin is not itself confined to a node subset, every scope is a real catalog
// scope (no typos / made-up strings), and every scope is within the acting
// admin's own grant (no privilege escalation, mirroring token creation).
// Returns (status, err) with status 0 on success.
func (s *Server) validateGrantScopes(p principal, scopes []string) (int, error) {
	// A user account has no server allowlist: model.User carries scopes only,
	// and principalFromRequest builds a session principal with an empty
	// allowlist, which rbac.Allows reads as "every node". So a token confined to
	// one node that also held user:admin could mint an account with its own
	// scopes and then log in as that account with the confinement gone. The
	// allowlist was not bypassed, it was laundered through a second identity.
	//
	// Token creation already contains this with serverAllowlistSubset, and node
	// enroll with principalHasNodeRestriction. This is the third door.
	//
	// Not widened to make anything work: an operator who genuinely needs to
	// administer users needs an unrestricted allowlist, because the accounts
	// they create are unrestricted by construction.
	if principalHasNodeRestriction(p) {
		return http.StatusForbidden, errors.New("administering users requires an unrestricted server allowlist, because a user account carries no allowlist of its own")
	}
	for _, sc := range scopes {
		if !rbac.ValidScope(sc) {
			return http.StatusBadRequest, fmt.Errorf("unknown scope %q", sc)
		}
		// A person reveals a secret through step-up in their own session; the
		// scope exists for API tokens only (secret_reveal.go). An account
		// holding it would turn every later session of that account into a
		// standing reveal grant with no second factor in front of it.
		if rbac.ExplicitOnly(sc) {
			return http.StatusBadRequest, fmt.Errorf("scope %q is granted to API tokens only; a user reveals secrets through second-factor step-up", sc)
		}
		if !rbac.CanDelegateScope(p.Principal, sc) {
			return http.StatusForbidden, fmt.Errorf("cannot grant scope %q beyond your own access", sc)
		}
	}
	return 0, nil
}

// handleUsers lists operator users (GET) or creates one (POST). Gated by
// user:admin. Username is the login id and — for SSO — must equal the operator's
// verified IdP email (Lattice matches OIDC email to username). Password is
// optional: omit it for an SSO-only account (no password login).
func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		users := s.store.Users()
		out := make([]userView, 0, len(users))
		for _, u := range users {
			out = append(out, toUserView(u))
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.Before(out[j].CreatedAt)
			}
			return out[i].Username < out[j].Username
		})
		writeJSON(w, http.StatusOK, map[string]any{"users": out})
	case http.MethodPost:
		var req struct {
			Username        string   `json:"username"`
			Scopes          []string `json:"scopes"`
			ServerAllowlist []string `json:"server_allowlist"`
			Password        string   `json:"password"`
			StepUpGrant     string   `json:"step_up_grant"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		username := strings.TrimSpace(req.Username)
		if username == "" {
			writeError(w, http.StatusBadRequest, errors.New("username is required"))
			return
		}
		if _, exists := s.store.UserByUsername(username); exists {
			writeError(w, http.StatusConflict, errors.New("a user with that username already exists"))
			return
		}
		scopes := normalizeScopes(req.Scopes)
		if status, err := s.validateGrantScopes(p, scopes); err != nil {
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.create", Scope: "user:admin", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"username": username}})
			writeError(w, status, err)
			return
		}
		allowlist := normalizeAllowlist(req.ServerAllowlist)
		if status, err := s.validateGrantAllowlist(p, allowlist); err != nil {
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.create", Scope: "user:admin", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"username": username}})
			writeError(w, status, err)
			return
		}
		if !s.requireOrderStepUp(w, p, req.StepUpGrant, model.AuditEvent{Action: "user.create", Scope: "user:admin", Metadata: map[string]string{"username": username}}) {
			return
		}
		u := model.User{
			ID:              id.New("user"),
			Username:        username,
			Scopes:          scopes,
			ServerAllowlist: allowlist,
			CreatedAt:       s.now(),
		}
		if req.Password != "" {
			hash, err := auth.HashSecret(req.Password)
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			u.PasswordHash = hash
		}
		if err := s.store.UpsertUser(u); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.create", Scope: "user:admin", Decision: "allow", Metadata: map[string]string{"target": u.ID, "username": username, "scopes": strings.Join(u.Scopes, ","), "server_allowlist": strings.Join(u.ServerAllowlist, ","), "sso_only": fmt.Sprintf("%t", u.PasswordHash == "")}})
		writeJSON(w, http.StatusOK, toUserView(u))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// handleUserUpdate changes a user's scopes and/or resets their password. Empty
// password leaves the existing one untouched. A scope or password change bumps
// SecurityEpoch, which revokes that user's live cookie sessions on their next
// request. Enforces the self-de-admin and last-admin guards.
func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID     string   `json:"id"`
		Scopes []string `json:"scopes"`
		// A pointer so an absent key can be told from an explicit empty list.
		// Absent leaves the confinement untouched, the way an empty password
		// leaves the existing one; sending [] is how you deliberately widen an
		// account back to every node. Applying nil as "no confinement" would
		// mean every scope edit and every password reset silently un-confined
		// the account it touched.
		ServerAllowlist *[]string `json:"server_allowlist"`
		Password        string    `json:"password"`
		StepUpGrant     string    `json:"step_up_grant"`
		RevokeTokens    bool      `json:"revoke_tokens"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	target, ok := s.store.User(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("user not found"))
		return
	}
	newScopes := normalizeScopes(req.Scopes)
	if status, err := s.validateGrantScopes(p, newScopes); err != nil {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"target": target.ID}})
		writeError(w, status, err)
		return
	}
	newAllowlist := target.ServerAllowlist
	if req.ServerAllowlist != nil {
		newAllowlist = normalizeAllowlist(*req.ServerAllowlist)
	}
	if status, err := s.validateGrantAllowlist(p, newAllowlist); err != nil {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"target": target.ID}})
		writeError(w, status, err)
		return
	}
	// Confining an administrator takes away their ability to administer users,
	// because validateGrantScopes refuses a confined principal. Do it to the
	// last unconfined administrator and there is nobody left who can undo it,
	// including them: the account keeps "*" and still cannot reach this
	// endpoint. Same shape as the last-administrator guard below, and it has to
	// run whether or not the scopes are changing in the same request.
	confiningTarget := principalHasNodeRestriction(principal{Principal: rbac.Principal{ServerAllowlist: newAllowlist}})
	keepsAdmin := hasWildcardScope(newScopes)
	wasUnrestricted := !principalHasNodeRestriction(principal{Principal: rbac.Principal{ServerAllowlist: target.ServerAllowlist}})
	if confiningTarget && keepsAdmin && wasUnrestricted && s.unrestrictedAdminsBesides(target.ID) == 0 {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "deny", Reason: "would confine the last unrestricted admin", Metadata: map[string]string{"target": target.ID}})
		writeError(w, http.StatusConflict, errors.New("refusing to confine the last unrestricted administrator: no one would be left who can administer users"))
		return
	}

	losingAdmin := hasWildcardScope(target.Scopes) && !hasWildcardScope(newScopes)
	if losingAdmin && target.ID == p.ActorID {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "deny", Reason: "cannot remove own admin access", Metadata: map[string]string{"target": target.ID}})
		writeError(w, http.StatusForbidden, errors.New("cannot remove your own admin (*) access"))
		return
	}
	if losingAdmin && s.store.CountWildcardAdmins(target.ID) == 0 {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "deny", Reason: "would remove last admin", Metadata: map[string]string{"target": target.ID}})
		writeError(w, http.StatusConflict, errors.New("refusing to remove the last administrator (*)"))
		return
	}
	if !s.requireOrderStepUp(w, p, req.StepUpGrant, model.AuditEvent{Action: "user.update", Scope: "user:admin", Metadata: map[string]string{"target": target.ID}}) {
		return
	}
	target.Scopes = newScopes
	target.ServerAllowlist = newAllowlist
	if req.Password != "" {
		hash, err := auth.HashSecret(req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target.PasswordHash = hash
	}
	target.SecurityEpoch++ // revoke the target's existing cookie sessions
	if err := s.store.UpsertUser(target); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.update", Scope: "user:admin", Decision: "allow", Metadata: map[string]string{"target": target.ID, "scopes": strings.Join(target.Scopes, ","), "server_allowlist": strings.Join(target.ServerAllowlist, ","), "password_reset": fmt.Sprintf("%t", req.Password != "")}})
	tokens, ok := s.settleAccountTokens(w, p, target.ID, req.RevokeTokens)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, struct {
		userView
		accountTokens
	}{toUserView(target), tokens})
}

// handleDeleteUser removes a user and cascades: revoke their API tokens (bearer
// tokens ignore SecurityEpoch and would otherwise outlive the account), drop
// their OIDC subject links, and kill their cookie sessions. Refuses to delete
// the caller's own account or the last administrator.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID          string `json:"id"`
		StepUpGrant string `json:"step_up_grant"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	target, ok := s.store.User(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("user not found"))
		return
	}
	if target.ID == p.ActorID {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.delete", Scope: "user:admin", Decision: "deny", Reason: "cannot delete own account", Metadata: map[string]string{"target": target.ID}})
		writeError(w, http.StatusForbidden, errors.New("cannot delete your own account"))
		return
	}
	if hasWildcardScope(target.Scopes) && s.store.CountWildcardAdmins(target.ID) == 0 {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.delete", Scope: "user:admin", Decision: "deny", Reason: "would remove last admin", Metadata: map[string]string{"target": target.ID}})
		writeError(w, http.StatusConflict, errors.New("refusing to delete the last administrator (*)"))
		return
	}
	if !s.requireOrderStepUp(w, p, req.StepUpGrant, model.AuditEvent{Action: "user.delete", Scope: "user:admin", Metadata: map[string]string{"target": target.ID}}) {
		return
	}
	tokensRevoked, err := s.store.RevokeTokensByActor(target.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("revoke tokens: %w", err))
		return
	}
	oidcRemoved := s.store.DeleteOIDCIdentitiesByUser(target.ID)
	sessionsKilled := s.store.DeleteSessionsByActor(target.ID)
	s.store.DeleteUser(target.ID)
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "user.delete", Scope: "user:admin", Decision: "allow", Metadata: map[string]string{
		"target":          target.ID,
		"username":        target.Username,
		"tokens_revoked":  fmt.Sprintf("%d", tokensRevoked),
		"oidc_removed":    fmt.Sprintf("%d", oidcRemoved),
		"sessions_killed": fmt.Sprintf("%d", sessionsKilled),
	}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
