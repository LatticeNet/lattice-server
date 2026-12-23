package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	// The plugin id and action prefix are shared with the store, which has
	// to recognise an update task at re-lease time to refuse a downgrade.
	agentUpdatePlugin         = store.AgentUpdatePlugin
	agentUpdateAction         = "update-agent"
	agentUpdateActionPrefix   = store.AgentUpdateActionPrefix
	agentUpdateAwaitingPrefix = "awaiting agent version confirmation"

	defaultAgentInstallPath         = "/opt/lattice/node-agent/lattice-agent"
	previousDefaultAgentInstallPath = "/opt/lattice/lattice-agent"
	defaultAgentServiceName         = "lattice-agent.service"
	legacyAgentInstallPath          = "/usr/local/bin/lattice-agent"
	defaultAgentReleaseRepo         = "LatticeNet/lattice-node-agent"
	agentReleaseLatest              = "latest"
	agentReleaseMetadataLimit       = 512 * 1024
	agentReleaseSuccessCacheTTL     = 10 * time.Minute
	agentReleaseErrorCacheTTL       = 60 * time.Second
)

var (
	agentVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:-]{0,63}$`)
	agentSHA256Re  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	agentServiceRe = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,128}$`)
	agentRepoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

type agentUpdatePayload struct {
	NodeID         string `json:"node_id"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	BinaryURL      string `json:"binary_url"`
	SHA256         string `json:"sha256"`
	InstallPath    string `json:"install_path"`
	ServiceName    string `json:"service_name"`
	// BinarySource records where the node was told to fetch the binary from, so
	// the choice is visible in the plan an operator approves and is bound into
	// the approval rather than decided silently at apply time. Approvals planned
	// before this field existed decode as empty and normalize to upstream.
	BinarySource string `json:"binary_source,omitempty"`
	// FallbackURL is the upstream release URL for the same pinned bytes, set
	// only when BinarySource is the control plane. The apply script fetches it,
	// without the task lease, when the control-plane download fails: a node
	// whose agent reaches the control plane through a proxy or relay that the
	// task's clean environment cannot use still has a direct path to the
	// release. The digest check is the same for both URLs. Approvals planned
	// before this field existed decode as empty and render no fallback.
	FallbackURL string `json:"fallback_url,omitempty"`
	// ResumeDownload keeps an interrupted download beside the install path,
	// in a file named by the pinned digest, so the next attempt continues it
	// instead of starting from byte zero. 2026-10-17: four nodes fetching at
	// 15 to 18 KB/s pulled 7 to 9 MB of a 14 MB agent before the 480 s budget
	// ran out, and every retry started over, so they could never update.
	// Every plan made now sets it. Approvals planned before this field existed
	// decode as false and render the download they were approved with.
	ResumeDownload bool `json:"resume_download,omitempty"`
	// CompressedSHA256, CompressedSize and BinarySize are set together when
	// the control plane holds the binary gzip-compressed (design 31, S3). The
	// control-plane URL then names the compressed object. The node holds it to
	// CompressedSHA256 before decompressing, stops decompressing past
	// BinarySize bytes, and holds the result to SHA256 like every download.
	// The fallback stays the uncompressed release asset, held to SHA256, and
	// CompressedSize lets the script compare progress on the two files. Only
	// a resumable control-plane plan carries them. Approvals planned before
	// compression decode without them and render the download they were
	// approved with.
	CompressedSHA256 string `json:"compressed_sha256,omitempty"`
	CompressedSize   int    `json:"compressed_size,omitempty"`
	BinarySize       int    `json:"binary_size,omitempty"`
	// Sources is the ordered download list (design 31, S5): mirrors
	// preferred for the node, the control plane when it holds the digest,
	// global mirrors, then upstream. The server computes it when it plans,
	// the plan prints it, and the approval binds it. It agrees with
	// binary_url and fallback_url, which stay for the binary route, prefetch
	// and approvals planned before it. Approvals planned before it decode
	// without it and render the download they were approved with.
	Sources []model.AgentUpdateSource `json:"sources,omitempty"`
	// ChunkManifest is set exactly when Sources lists a mirror: the digest
	// of every agentChunkSize bytes of the binary, which the script holds
	// each fetch to, so a mirror that sends wrong bytes loses only its own.
	ChunkManifest *agentChunkManifest `json:"chunk_manifest,omitempty"`
}

type agentReleaseInfoView struct {
	Repo          string                      `json:"repo"`
	Channel       string                      `json:"channel"`
	LatestTag     string                      `json:"latest_tag"`
	LatestVersion string                      `json:"latest_version"`
	ReleaseURL    string                      `json:"release_url"`
	Artifacts     []string                    `json:"artifacts"`
	SHA256        map[string]string           `json:"sha256"`
	Candidates    []agentReleaseCandidateView `json:"candidates,omitempty"`
	FetchedAt     time.Time                   `json:"fetched_at"`
}

type agentReleaseCandidateView struct {
	TagName          string `json:"tag_name"`
	Version          string `json:"version"`
	Channel          string `json:"channel"`
	Prerelease       bool   `json:"prerelease"`
	LatestForChannel bool   `json:"latest_for_channel"`
	ReleaseURL       string `json:"release_url"`
}

type githubAgentRelease struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

type agentReleaseCacheEntry struct {
	body      string
	err       error
	expiresAt time.Time
}

func (s *Server) handleAgentUpdatePolicies(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		policies := s.store.AgentUpdatePolicies()
		visible := make([]model.AgentUpdatePolicy, 0, len(policies))
		for _, policy := range policies {
			if rbac.Allows(p.Principal, "node:read", policy.NodeID) {
				visible = append(visible, policy)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": visible})
	case http.MethodPost:
		var req model.AgentUpdatePolicy
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if !s.requireNodeScope(w, p, "node:admin", strings.TrimSpace(req.NodeID)) {
			return
		}
		policy, err := s.normalizeAgentUpdatePolicy(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		existing, hadExisting := s.store.AgentUpdatePolicy(policy.NodeID)
		if err := s.store.UpsertAgentUpdatePolicy(policy); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !hadExisting || agentUpdatePolicyApprovalBindingChanged(existing, policy) {
			if err := s.rejectSupersededAgentUpdateApprovals(policy.NodeID, "", s.now()); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:     id.New("audit"),
			NodeID: policy.NodeID,
			Action: "agent.update.policy",
			Scope:  "node:admin",
			Metadata: map[string]string{
				"target_version": policy.TargetVersion,
				"auto_plan":      fmt.Sprintf("%t", policy.AutoPlan),
			},
		})
		// The store stamped created_at and updated_at on its own copy, and
		// this one still holds year 1. Only the times are taken, so the body
		// stays what this caller wrote.
		if stored, ok := s.store.AgentUpdatePolicy(policy.NodeID); ok {
			policy.CreatedAt, policy.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
		}
		writeJSON(w, http.StatusOK, policy)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteAgentUpdatePolicy(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if !s.requireNodeScope(w, p, "node:admin", nodeID) {
		return
	}
	if err := s.store.DeleteAgentUpdatePolicy(nodeID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.rejectSupersededAgentUpdateApprovals(nodeID, "", s.now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "agent.update.policy.delete", Scope: "node:admin"})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAgentUpdatePlan(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		Force  bool   `json:"force"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if !s.requireNodeScope(w, p, "node:admin", nodeID) {
		return
	}
	if !s.requireNodeScope(w, p, "network:plan", nodeID) {
		return
	}
	approval, err := s.createAgentUpdateApprovalFor(r.Context(), nodeID, p, req.Force, "manual", s.now())
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errAgentUpdateNoop) {
			status = http.StatusConflict
			err = apiError(model.APIErrorAgentUpdateNoop, err.Error())
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, toApprovalView(approval))
}

func (s *Server) handleAgentUpdateReleaseInfo(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	info, err := s.fetchAgentReleaseInfo()
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

var (
	errAgentUpdateNoop          = errors.New("agent already reports the target version")
	errAgentUpdateApprovalStale = errors.New("agent update policy changed since this approval was planned")
)

const (
	agentUpdateApprovalStaleCode   = model.ApprovalStaleAgentUpdatePolicyChanged
	agentUpdateApprovalStaleReason = "agent update policy changed since this approval was planned; re-plan before approving"
)

func (s *Server) normalizeAgentUpdatePolicy(req model.AgentUpdatePolicy) (model.AgentUpdatePolicy, error) {
	out := model.AgentUpdatePolicy{}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return model.AgentUpdatePolicy{}, errors.New("node_id is required")
	}
	if _, ok := s.store.Node(nodeID); !ok {
		return model.AgentUpdatePolicy{}, errors.New("node not found")
	}
	if existing, ok := s.store.AgentUpdatePolicy(nodeID); ok {
		out = existing
	}
	out.NodeID = nodeID
	out.Enabled = req.Enabled
	out.AutoPlan = req.AutoPlan
	out.TargetVersion = strings.TrimSpace(req.TargetVersion)
	binaryRaw := strings.TrimSpace(req.BinaryURL)
	shaRaw := strings.TrimSpace(req.SHA256)
	officialRelease := binaryRaw == "" && shaRaw == ""
	if (binaryRaw == "") != (shaRaw == "") {
		return model.AgentUpdatePolicy{}, errors.New("binary_url and sha256 must be provided together, or both left empty for the official release")
	}
	if officialRelease {
		target, err := normalizeOfficialAgentTarget(out.TargetVersion)
		if err != nil {
			return model.AgentUpdatePolicy{}, err
		}
		out.TargetVersion = target
	} else if !agentVersionRe.MatchString(out.TargetVersion) {
		return model.AgentUpdatePolicy{}, errors.New("target_version is required and must be an auditable version string")
	}
	if officialRelease {
		out.BinaryURL = ""
		out.SHA256 = ""
	} else {
		binaryURL, err := normalizeAgentUpdateURL(req.BinaryURL)
		if err != nil {
			return model.AgentUpdatePolicy{}, err
		}
		out.BinaryURL = binaryURL
		out.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
		if !agentSHA256Re.MatchString(out.SHA256) {
			return model.AgentUpdatePolicy{}, errors.New("sha256 must be a 64-character lowercase hex digest")
		}
	}
	out.InstallPath = strings.TrimSpace(req.InstallPath)
	if out.InstallPath == "" {
		out.InstallPath = defaultAgentInstallPath
	}
	out.InstallPath = normalizeDefaultAgentInstallPath(out.InstallPath)
	if err := validateAgentInstallPath(out.InstallPath); err != nil {
		return model.AgentUpdatePolicy{}, err
	}
	out.ServiceName = strings.TrimSpace(req.ServiceName)
	if out.ServiceName == "" {
		out.ServiceName = defaultAgentServiceName
	}
	if !agentServiceRe.MatchString(out.ServiceName) {
		return model.AgentUpdatePolicy{}, errors.New("service_name contains unsupported characters")
	}
	return out, nil
}

func normalizeOfficialAgentTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" || strings.EqualFold(target, agentReleaseLatest) {
		return agentReleaseLatest, nil
	}
	if strings.HasPrefix(target, "v") && len(target) > 1 {
		target = strings.TrimPrefix(target, "v")
	}
	if !agentVersionRe.MatchString(target) {
		return "", errors.New("target_version must be latest or an auditable version string")
	}
	return target, nil
}

func agentUpdatePolicyApprovalBindingChanged(before, after model.AgentUpdatePolicy) bool {
	return before.Enabled != after.Enabled ||
		before.TargetVersion != after.TargetVersion ||
		before.BinaryURL != after.BinaryURL ||
		before.SHA256 != after.SHA256 ||
		before.InstallPath != after.InstallPath ||
		before.ServiceName != after.ServiceName
}

func normalizeDefaultAgentInstallPath(value string) string {
	switch strings.TrimSpace(value) {
	case "", previousDefaultAgentInstallPath:
		return defaultAgentInstallPath
	default:
		return value
	}
}

func isAgentVersionDowngrade(current, target string) bool {
	cmp, ok := compareAgentVersions(current, target)
	return ok && cmp > 0
}

// compareAgentVersions is the store's ordering: the re-lease gate has to make
// the same downgrade call this package makes at plan time, so there is one
// implementation and it lives where the lock is held.
func compareAgentVersions(a, b string) (int, bool) {
	return store.CompareAgentVersions(a, b)
}

func normalizeAgentReleaseRepo(raw string) (string, error) {
	repo := strings.TrimSpace(raw)
	if repo == "" {
		repo = defaultAgentReleaseRepo
	}
	if !agentRepoRe.MatchString(repo) {
		return "", errors.New("agent release repo must be owner/repo")
	}
	return repo, nil
}

func normalizeAgentUpdateURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("binary_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", errors.New("binary_url must be an HTTPS URL")
	}
	if u.User != nil {
		return "", errors.New("binary_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errors.New("binary_url must not contain a query")
	}
	if u.Fragment != "" {
		return "", errors.New("binary_url must not contain a fragment")
	}
	return u.String(), nil
}

func validateAgentInstallPath(value string) error {
	if strings.TrimSpace(value) != value {
		return errors.New("install_path has leading or trailing whitespace")
	}
	if !strings.HasPrefix(value, "/") {
		return errors.New("install_path must be absolute")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return errors.New("install_path must not contain a .. segment")
		}
	}
	if strings.ContainsFunc(value, proxyUnsafeControl) || strings.ContainsAny(value, "\"'`$;&|<>") {
		return errors.New("install_path contains unsafe characters")
	}
	if !strings.HasSuffix(value, "/lattice-agent") {
		return errors.New("install_path must end with /lattice-agent")
	}
	return nil
}

func (s *Server) evaluateAgentUpdatePolicies(now time.Time) {
	for _, policy := range s.store.AgentUpdatePolicies() {
		if !policy.Enabled || !policy.AutoPlan {
			continue
		}
		// A plan for a node that cannot receive it is noise that outlives the
		// release it was cut for. It sits pending, an operator has to read and
		// triage it, and by the time the node is back the version it names may
		// already be superseded. A machine that has been switched off collects
		// one of these per release and there is nothing to approve them onto.
		//
		// Waiting costs nothing, because this sweep runs continuously: the plan
		// is cut on the first pass after the node is heard from again. An
		// operator asking for a plan explicitly still gets one either way; only
		// the automatic path defers.
		if node, ok := s.store.Node(policy.NodeID); ok && (nodeReachability(node) != ReachabilityOnline || agentlevel.Withholds(node, model.AgentWithheldTasks)) {
			continue
		}
		if _, err := s.createAgentUpdateApproval(context.Background(), policy.NodeID, systemActorID, false, "auto", now); err != nil && !errors.Is(err, errAgentUpdateNoop) {
			s.logger.Printf("agent update policy %s: %v", policy.NodeID, err)
		}
	}
}

// createAgentUpdateApproval plans an update for an actor who is not calling:
// the sweep.
func (s *Server) createAgentUpdateApproval(ctx context.Context, nodeID, actorID string, force bool, mode string, now time.Time) (model.Approval, error) {
	return s.createAgentUpdateApprovalFor(ctx, nodeID, principal{Principal: rbac.Principal{ActorID: actorID}}, force, mode, now)
}

func (s *Server) createAgentUpdateApprovalFor(ctx context.Context, nodeID string, p principal, force bool, mode string, now time.Time) (model.Approval, error) {
	node, ok := s.store.Node(nodeID)
	if !ok {
		return model.Approval{}, errors.New("node not found")
	}
	policy, ok := s.store.AgentUpdatePolicy(nodeID)
	if !ok || !policy.Enabled {
		return model.Approval{}, errors.New("agent update policy is not enabled for this node")
	}
	payload, err := s.agentUpdatePayloadForPolicy(node, policy)
	if err != nil {
		return model.Approval{}, err
	}
	currentVersion := strings.TrimSpace(node.AgentVersion)
	cmp, comparable := 0, true
	if currentVersion != "" {
		cmp, comparable = compareAgentVersions(currentVersion, payload.TargetVersion)
	}
	if !force && !comparable {
		return model.Approval{}, fmt.Errorf("unsupported agent version syntax: current=%q target=%q", currentVersion, payload.TargetVersion)
	}
	if !force && cmp > 0 {
		return model.Approval{}, fmt.Errorf("refusing to plan agent downgrade from %s to %s", strings.TrimSpace(node.AgentVersion), payload.TargetVersion)
	}
	if !force && strings.TrimSpace(node.AgentVersion) == payload.TargetVersion {
		if err := s.rejectSupersededAgentUpdateApprovals(nodeID, "", now); err != nil {
			return model.Approval{}, err
		}
		if err := s.markAgentUpdatePolicySatisfied(policy, payload.TargetVersion, now); err != nil {
			return model.Approval{}, err
		}
		return model.Approval{}, errAgentUpdateNoop
	}
	currentAction := agentUpdateApprovalAction(payload)
	if err := s.rejectSupersededAgentUpdateApprovals(nodeID, currentAction, now); err != nil {
		return model.Approval{}, err
	}
	if approval, ok := s.openAgentUpdateApproval(payload); ok {
		return approval, nil
	}
	plan := renderAgentUpdatePlanWith(node, payload, mode, s.lastAppliedAgentUpdateSources(nodeID))
	approval := model.Approval{
		ID:        id.New("approval"),
		NodeID:    nodeID,
		Plugin:    agentUpdatePlugin,
		Action:    agentUpdateApprovalAction(payload),
		Plan:      plan,
		Status:    model.ApprovalPending,
		ActorID:   p.ActorID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	approval, err = s.submitApproval(ctx, approval)
	if err != nil {
		return model.Approval{}, err
	}
	s.noteAgentMirrorsPlanned(node, payload, approval.ID, now)
	policy.LastPlannedVersion = policy.TargetVersion
	if payload.TargetVersion != "" {
		policy.LastPlannedVersion = payload.TargetVersion
	}
	policy.LastPlannedAt = now
	policy.LastError = ""
	if err := s.store.UpsertAgentUpdatePolicy(policy); err != nil {
		return model.Approval{}, err
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   nodeID,
		Action:   "agent.update.plan",
		Scope:    "network:plan",
		Decision: "observe",
		Metadata: map[string]string{
			"target_version": policy.TargetVersion,
			"mode":           mode,
			"approval_id":    approval.ID,
		},
	})
	return approval, nil
}

func (s *Server) markAgentUpdatePolicySatisfied(policy model.AgentUpdatePolicy, targetVersion string, now time.Time) error {
	targetVersion = strings.TrimSpace(targetVersion)
	changed := false
	if strings.TrimSpace(policy.LastError) != "" {
		policy.LastError = ""
		changed = true
	}
	if targetVersion != "" && policy.LastAppliedVersion != targetVersion {
		policy.LastAppliedVersion = targetVersion
		if now.IsZero() {
			now = s.now()
		}
		policy.LastAppliedAt = now.UTC()
		changed = true
	}
	if !changed {
		return nil
	}
	if now.IsZero() {
		now = s.now()
	}
	policy.UpdatedAt = now.UTC()
	return s.store.UpsertAgentUpdatePolicy(policy)
}

func (s *Server) agentUpdatePayloadForPolicy(node model.Node, policy model.AgentUpdatePolicy) (agentUpdatePayload, error) {
	if _, err := managedAgentUpdateOS(node); err != nil {
		return agentUpdatePayload{}, err
	}
	policy.NodeID = strings.TrimSpace(policy.NodeID)
	if policy.NodeID == "" {
		return agentUpdatePayload{}, errors.New("agent update policy is missing node_id")
	}
	if policy.InstallPath == "" {
		policy.InstallPath = defaultAgentInstallPath
	}
	policy.InstallPath = normalizeDefaultAgentInstallPath(policy.InstallPath)
	if err := validateAgentInstallPath(policy.InstallPath); err != nil {
		return agentUpdatePayload{}, err
	}
	if policy.ServiceName == "" {
		policy.ServiceName = defaultAgentServiceName
	}
	if !agentServiceRe.MatchString(policy.ServiceName) {
		return agentUpdatePayload{}, errors.New("invalid service_name")
	}
	binaryRaw := strings.TrimSpace(policy.BinaryURL)
	shaRaw := strings.TrimSpace(policy.SHA256)
	if (binaryRaw == "") != (shaRaw == "") {
		return agentUpdatePayload{}, errors.New("binary_url and sha256 must be provided together, or both left empty for the official release")
	}
	var payload agentUpdatePayload
	if binaryRaw != "" {
		normalized, err := sNormalizeAgentUpdatePayload(policy)
		if err != nil {
			return agentUpdatePayload{}, err
		}
		payload = s.withControlPlaneBinarySource(node, agentUpdatePayload{
			NodeID:         normalized.NodeID,
			CurrentVersion: strings.TrimSpace(node.AgentVersion),
			TargetVersion:  normalized.TargetVersion,
			BinaryURL:      normalized.BinaryURL,
			SHA256:         normalized.SHA256,
			InstallPath:    normalized.InstallPath,
			ServiceName:    normalized.ServiceName,
		})
	} else {
		resolved, err := s.resolveOfficialAgentUpdatePayload(node, policy)
		if err != nil {
			return agentUpdatePayload{}, err
		}
		payload = resolved
	}
	payload.ResumeDownload = true
	payload.Sources, payload.ChunkManifest = s.agentUpdateSourcesFor(node, payload)
	return payload, nil
}

// withControlPlaneBinarySource points a payload at the control plane when it
// already holds exactly the pinned bytes for this node's platform. Preferring
// the nearer copy is automatic, but it is never silent: the source is written
// into the payload, shown in the rendered plan, and bound into the approval the
// operator signs off on. The policy's own pinned URL stays in the plan as the
// fallback for a node that cannot complete the control-plane download.
func (s *Server) withControlPlaneBinarySource(node model.Node, payload agentUpdatePayload) agentUpdatePayload {
	payload.BinarySource = agentBinarySourceUpstream
	osName, arch, err := agentPlatformForNode(node)
	if err != nil {
		return payload
	}
	if artifact, ok := s.controlPlaneAgentArtifact(payload.TargetVersion, osName, arch, payload.SHA256); ok {
		// A policy URL on this control plane's own binary route is the same
		// copy, and that route answers only a lease, which a fallback never
		// carries, so it is not a fallback. The gzip form gives that copy a
		// second URL, so comparing with the one URL chosen is not enough.
		if !strings.HasPrefix(payload.BinaryURL, s.agentBinaryBaseURL()+agentBinaryPathPrefix) {
			payload.FallbackURL = payload.BinaryURL
		}
		applyControlPlaneArtifact(&payload, artifact)
	}
	return payload
}

// applyControlPlaneArtifact points a payload at the stored copy, and at its
// compressed form with both digests and sizes when that is what is stored.
func applyControlPlaneArtifact(payload *agentUpdatePayload, artifact agentControlPlaneArtifact) {
	payload.BinaryURL = artifact.url
	payload.BinarySource = agentBinarySourceControlPlane
	if artifact.ref.GzipSHA256 != "" {
		payload.CompressedSHA256 = artifact.ref.GzipSHA256
		payload.CompressedSize = artifact.compressedSize
		payload.BinarySize = artifact.binarySize
	}
}

func (s *Server) resolveOfficialAgentUpdatePayload(node model.Node, policy model.AgentUpdatePolicy) (agentUpdatePayload, error) {
	target, tag, err := s.officialAgentTargetAndTag(policy.TargetVersion)
	if err != nil {
		return agentUpdatePayload{}, err
	}
	osName, arch, err := agentPlatformForNode(node)
	if err != nil {
		return agentUpdatePayload{}, err
	}
	payload := agentUpdatePayload{
		NodeID:         policy.NodeID,
		CurrentVersion: strings.TrimSpace(node.AgentVersion),
		TargetVersion:  target,
		InstallPath:    policy.InstallPath,
		ServiceName:    policy.ServiceName,
	}
	artifact := agentArtifactName(osName, arch)
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s", s.agentReleaseRepo, url.PathEscape(tag))
	releaseURL := base + "/" + url.PathEscape(artifact)
	// When the control plane already holds this version for this platform, its
	// stored digest is authoritative and no third-party request happens at all.
	// Those bytes were verified against the release checksums on import, or
	// against the digest the operator declared on upload, so the pin is no
	// weaker than the one a SHA256SUMS fetch would produce. The release URL is
	// still deterministic, so it goes into the plan as the fallback without a
	// fetch; the stored digest is what either download is verified against.
	if stored, ok := s.storedAgentArtifact(target, osName, arch); ok {
		if artifact, ok := s.controlPlaneAgentArtifact(target, osName, arch, stored.SHA256); ok {
			payload.SHA256 = stored.SHA256
			applyControlPlaneArtifact(&payload, artifact)
			payload.FallbackURL = releaseURL
			return payload, nil
		}
	}
	// An import that did not fit the store still verified the release
	// against its SHA256SUMS and recorded the digest, which pins the plan as
	// well as a fetch would; the plan then downloads from the mirrors and
	// the release.
	if sha, ok := s.importedAgentArtifactDigest(target, osName, arch); ok {
		payload.SHA256 = sha
		payload.BinaryURL = releaseURL
		payload.BinarySource = agentBinarySourceUpstream
		return payload, nil
	}
	sums, err := s.fetchAgentReleaseText(base + "/SHA256SUMS")
	if err != nil {
		return agentUpdatePayload{}, err
	}
	sha, ok := shaFromSums(sums, artifact)
	if !ok {
		return agentUpdatePayload{}, fmt.Errorf("official release %s does not publish checksum for %s", tag, artifact)
	}
	payload.SHA256 = sha
	payload.BinaryURL = releaseURL
	payload.BinarySource = agentBinarySourceUpstream
	return payload, nil
}

func (s *Server) officialAgentTargetAndTag(raw string) (targetVersion string, tag string, err error) {
	target := strings.TrimSpace(raw)
	if target == "" || strings.EqualFold(target, agentReleaseLatest) {
		tag, err := s.fetchLatestAgentReleaseTag()
		if err != nil {
			return "", "", err
		}
		return strings.TrimPrefix(tag, "v"), tag, nil
	}
	if strings.HasPrefix(target, "v") {
		tag = target
		target = strings.TrimPrefix(target, "v")
	} else {
		tag = "v" + target
	}
	if !agentVersionRe.MatchString(target) {
		return "", "", errors.New("target_version is required and must be an auditable version string")
	}
	return target, tag, nil
}

func (s *Server) fetchLatestAgentReleaseTag() (string, error) {
	tag, err := s.fetchCachedAgentReleaseValue("latest-stable-tag:"+s.agentReleaseRepo, func() (string, error) {
		body, err := s.fetchAgentReleaseListBody()
		if err != nil {
			return "", err
		}
		return latestStableAgentReleaseTag(body)
	})
	if err != nil {
		return "", err
	}
	tag = strings.TrimSpace(tag)
	if tag == "" || !strings.HasPrefix(tag, "v") {
		return "", errors.New("latest agent release has no v* tag")
	}
	return tag, nil
}

func (s *Server) fetchAgentReleaseListBody() (string, error) {
	return s.fetchAgentReleaseText("https://api.github.com/repos/" + s.agentReleaseRepo + "/releases?per_page=20")
}

func latestStableAgentReleaseTag(body string) (string, error) {
	var releases []githubAgentRelease
	if err := json.Unmarshal([]byte(body), &releases); err != nil {
		return "", fmt.Errorf("decode agent releases: %w", err)
	}
	for _, release := range releases {
		tag := strings.TrimSpace(release.TagName)
		if release.Draft || release.Prerelease || !strings.HasPrefix(tag, "v") {
			continue
		}
		return tag, nil
	}
	return "", errors.New("no stable v* agent release found")
}

func agentReleaseCandidates(repo, body string, limit int) ([]agentReleaseCandidateView, error) {
	if limit <= 0 {
		return nil, nil
	}
	var releases []githubAgentRelease
	if err := json.Unmarshal([]byte(body), &releases); err != nil {
		return nil, fmt.Errorf("decode agent releases: %w", err)
	}
	out := make([]agentReleaseCandidateView, 0, min(limit, len(releases)))
	seenTags := map[string]bool{}
	seenChannels := map[string]bool{}
	for _, release := range releases {
		tag := strings.TrimSpace(release.TagName)
		if release.Draft || !strings.HasPrefix(tag, "v") || seenTags[tag] {
			continue
		}
		channel := agentReleaseChannel(tag, release.Prerelease)
		latestForChannel := !seenChannels[channel]
		seenTags[tag] = true
		seenChannels[channel] = true
		out = append(out, agentReleaseCandidateView{
			TagName:          tag,
			Version:          strings.TrimPrefix(tag, "v"),
			Channel:          channel,
			Prerelease:       release.Prerelease,
			LatestForChannel: latestForChannel,
			ReleaseURL:       "https://github.com/" + repo + "/releases/tag/" + url.PathEscape(tag),
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func agentReleaseChannel(tag string, prerelease bool) string {
	if !prerelease {
		return "stable"
	}
	version := strings.ToLower(strings.TrimPrefix(tag, "v"))
	for _, channel := range []string{"alpha", "beta", "rc"} {
		if releaseVersionHasIdentifier(version, channel) {
			return channel
		}
	}
	return "prerelease"
}

func releaseVersionHasIdentifier(version, identifier string) bool {
	for _, token := range strings.FieldsFunc(version, func(r rune) bool {
		return r == '-' || r == '.' || r == '+' || r == '_'
	}) {
		if token == identifier {
			return true
		}
	}
	return false
}

func (s *Server) fetchLatestAgentReleaseRedirectTag(rawURL string) (string, error) {
	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequest(http.MethodHead, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "lattice-server-agent-update")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch latest agent release redirect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("fetch latest agent release redirect: %s", resp.Status)
	}
	if resp.Request == nil || resp.Request.URL == nil {
		return "", errors.New("latest agent release redirect did not expose final URL")
	}
	parts := strings.Split(strings.Trim(resp.Request.URL.EscapedPath(), "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "tag" {
			tag, err := url.PathUnescape(parts[i+1])
			if err != nil {
				return "", fmt.Errorf("decode latest agent release tag: %w", err)
			}
			return strings.TrimSpace(tag), nil
		}
	}
	return "", fmt.Errorf("latest agent release redirect did not resolve to a release tag: %s", resp.Request.URL.String())
}

func (s *Server) fetchAgentReleaseInfo() (agentReleaseInfoView, error) {
	releasesBody, err := s.fetchAgentReleaseListBody()
	if err != nil {
		return agentReleaseInfoView{}, err
	}
	candidates, err := agentReleaseCandidates(s.agentReleaseRepo, releasesBody, 12)
	if err != nil {
		return agentReleaseInfoView{}, err
	}
	tag, err := latestStableAgentReleaseTag(releasesBody)
	if err != nil {
		return agentReleaseInfoView{}, err
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s", s.agentReleaseRepo, url.PathEscape(tag))
	sums, err := s.fetchAgentReleaseText(base + "/SHA256SUMS")
	if err != nil {
		return agentReleaseInfoView{}, err
	}
	sha := map[string]string{}
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		artifact := fields[1]
		if !agentSHA256Re.MatchString(sum) {
			continue
		}
		sha[artifact] = sum
	}
	artifacts := make([]string, 0, len(sha))
	for artifact := range sha {
		artifacts = append(artifacts, artifact)
	}
	sort.Strings(artifacts)
	return agentReleaseInfoView{
		Repo:          s.agentReleaseRepo,
		Channel:       "stable",
		LatestTag:     tag,
		LatestVersion: strings.TrimPrefix(tag, "v"),
		ReleaseURL:    "https://github.com/" + s.agentReleaseRepo + "/releases/tag/" + url.PathEscape(tag),
		Artifacts:     artifacts,
		SHA256:        sha,
		Candidates:    candidates,
		FetchedAt:     s.now(),
	}, nil
}

func (s *Server) fetchAgentReleaseText(rawURL string) (string, error) {
	return s.fetchCachedAgentReleaseValue("text:"+rawURL, func() (string, error) {
		return s.fetchAgentReleaseTextUncached(rawURL)
	})
}

func (s *Server) fetchCachedAgentReleaseValue(key string, fetch func() (string, error)) (string, error) {
	now := s.now()
	s.agentReleaseCacheMu.Lock()
	if s.agentReleaseCache != nil {
		if cached, ok := s.agentReleaseCache[key]; ok && now.Before(cached.expiresAt) {
			s.agentReleaseCacheMu.Unlock()
			return cached.body, cached.err
		}
	}
	s.agentReleaseCacheMu.Unlock()

	body, err := fetch()
	ttl := agentReleaseSuccessCacheTTL
	if err != nil {
		ttl = agentReleaseErrorCacheTTL
	}
	s.agentReleaseCacheMu.Lock()
	if s.agentReleaseCache == nil {
		s.agentReleaseCache = map[string]agentReleaseCacheEntry{}
	}
	s.agentReleaseCache[key] = agentReleaseCacheEntry{body: body, err: err, expiresAt: now.Add(ttl)}
	s.agentReleaseCacheMu.Unlock()
	return body, err
}

func (s *Server) fetchAgentReleaseTextUncached(rawURL string) (string, error) {
	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json, text/plain")
	req.Header.Set("User-Agent", "lattice-server-agent-update")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch agent release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("fetch agent release metadata: %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, agentReleaseMetadataLimit+1))
	if err != nil {
		return "", err
	}
	if len(data) > agentReleaseMetadataLimit {
		return "", fmt.Errorf("fetch agent release metadata: response exceeds %d bytes", agentReleaseMetadataLimit)
	}
	return string(data), nil
}

func shaFromSums(sums string, artifact string) (string, bool) {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[1] == artifact && agentSHA256Re.MatchString(strings.ToLower(fields[0])) {
			return strings.ToLower(fields[0]), true
		}
	}
	return "", false
}

func agentArtifactForNode(node model.Node) (string, error) {
	osName, arch, err := agentPlatformForNode(node)
	if err != nil {
		return "", err
	}
	return agentArtifactName(osName, arch), nil
}

func managedAgentUpdateOS(node model.Node) (string, error) {
	osName := strings.ToLower(strings.TrimSpace(node.HostFacts.OS))
	if osName == "" {
		platform := strings.ToLower(strings.TrimSpace(node.HostFacts.Platform))
		if strings.Contains(platform, "darwin") || strings.Contains(platform, "mac") {
			osName = "darwin"
		} else {
			osName = "linux"
		}
	}
	switch osName {
	case "linux":
		return osName, nil
	case "darwin":
		return "", errors.New("server-controlled agent updates currently require linux/systemd nodes; darwin release artifacts are manual-only")
	default:
		return "", fmt.Errorf("server-controlled agent updates currently require linux/systemd nodes; got os %q", osName)
	}
}

func (s *Server) openAgentUpdateApproval(payload agentUpdatePayload) (model.Approval, bool) {
	action := agentUpdateApprovalAction(payload)
	for _, approval := range s.store.Approvals() {
		if approval.Plugin != agentUpdatePlugin || approval.NodeID != payload.NodeID || approval.Action != action {
			continue
		}
		if approval.Status == model.ApprovalPending || approval.Status == model.ApprovalApproved {
			return approval, true
		}
	}
	return model.Approval{}, false
}

func (s *Server) hasActiveTaskForApproval(approvalID string) bool {
	_, ok := s.activeTaskApprovalIDs()[approvalID]
	return ok
}

func (s *Server) activeTaskApprovalIDs() map[string]struct{} {
	active := map[string]struct{}{}
	for _, task := range s.store.Tasks() {
		if task.ApprovalID == "" {
			continue
		}
		if task.Status == model.TaskQueued || task.Status == model.TaskLeased {
			active[task.ApprovalID] = struct{}{}
		}
	}
	return active
}

func renderAgentUpdatePlan(node model.Node, payload agentUpdatePayload, mode string) string {
	return renderAgentUpdatePlanWith(node, payload, mode, nil)
}

// renderAgentUpdatePlanWith is renderAgentUpdatePlan with the node's last
// successful update, whose source list a plan with sources compares its own
// with.
func renderAgentUpdatePlanWith(node model.Node, payload agentUpdatePayload, mode string, last *agentUpdateLastSuccess) string {
	var b strings.Builder
	fmt.Fprintf(&b, "plugin: agentupdate\n")
	fmt.Fprintf(&b, "mode: %s\n", mode)
	fmt.Fprintf(&b, "node_id: %s\n", payload.NodeID)
	if node.Name != "" {
		fmt.Fprintf(&b, "node_name: %s\n", node.Name)
	}
	currentVersion := strings.TrimSpace(payload.CurrentVersion)
	if currentVersion == "" {
		currentVersion = strings.TrimSpace(node.AgentVersion)
	}
	fmt.Fprintf(&b, "current_version: %s\n", currentVersion)
	fmt.Fprintf(&b, "target_version: %s\n", payload.TargetVersion)
	fmt.Fprintf(&b, "binary_source: %s\n", normalizeAgentBinarySource(payload.BinarySource))
	fmt.Fprintf(&b, "binary_url: %s\n", payload.BinaryURL)
	if payload.FallbackURL != "" {
		fmt.Fprintf(&b, "fallback_url: %s\n", payload.FallbackURL)
	}
	fmt.Fprintf(&b, "sha256: %s\n", payload.SHA256)
	compressed := payload.CompressedSHA256 != ""
	if compressed {
		fmt.Fprintf(&b, "compressed_sha256: %s\n", payload.CompressedSHA256)
		fmt.Fprintf(&b, "compressed_size: %d\n", payload.CompressedSize)
		fmt.Fprintf(&b, "binary_size: %d\n", payload.BinarySize)
	}
	fmt.Fprintf(&b, "install_path: %s\n", payload.InstallPath)
	fmt.Fprintf(&b, "service_name: %s\n", payload.ServiceName)
	if payload.ResumeDownload {
		fmt.Fprintf(&b, "resume_download: true\n")
	}
	if len(payload.Sources) > 0 {
		fmt.Fprintf(&b, "sources: %s\n", strings.Join(agentUpdateSourceLabels(payload.Sources), " "))
	}
	if payload.ChunkManifest != nil {
		fmt.Fprintf(&b, "chunk_manifest: %s\n", payload.ChunkManifest.digest())
	}
	fmt.Fprintf(&b, "\nSafety:\n")
	if len(payload.Sources) > 0 {
		writeAgentUpdateSourceLines(&b, payload, last)
	} else if normalizeAgentBinarySource(payload.BinarySource) == agentBinarySourceControlPlane {
		fmt.Fprintf(&b, "- the binary comes from this control plane, so the node needs no third-party egress\n")
		fmt.Fprintf(&b, "- the control plane re-verifies the stored bytes against this digest before serving them\n")
		switch {
		case payload.FallbackURL != "" && payload.ResumeDownload && compressed:
			fmt.Fprintf(&b, "- if the control-plane download fails or is left early, the node fetches fallback_url, the uncompressed release binary, without the task lease, continuing its own kept download, and holds it to sha256; both share the same %s s download budget\n", agentFetchBudgetSec)
		case payload.FallbackURL != "" && payload.ResumeDownload:
			fmt.Fprintf(&b, "- if the control-plane download fails or is left early, the node fetches fallback_url without the task lease, continuing from what the control plane already sent, and verifies the result against the same digest; both share the same %s s download budget\n", agentFetchBudgetSec)
		case payload.FallbackURL != "":
			fmt.Fprintf(&b, "- if the control-plane download fails, the node fetches fallback_url once, without the task lease, and verifies it against the same digest; with curl the fallback gets what is left of the same %s s download budget\n", agentFetchBudgetSec)
		}
		if compressed {
			fmt.Fprintf(&b, "- the control plane sends the binary gzip-compressed, %d bytes for %d; the node holds the compressed file to compressed_sha256 before decompressing it, stops decompressing past binary_size bytes and refuses any other size, then holds the result to sha256 before running it; the compressed download is kept between attempts as %s<compressed_sha256>, like the binary's\n",
				payload.CompressedSize, payload.BinarySize, agentUpdatePartialPrefix)
			if payload.FallbackURL != "" {
				fmt.Fprintf(&b, "- a node without a working gzip or head -c skips the compressed download and fetches fallback_url\n")
			} else {
				fmt.Fprintf(&b, "- a node without a working gzip or head -c has no source it can use, and the task fails with that reason\n")
			}
		}
	} else {
		fmt.Fprintf(&b, "- the binary comes from the upstream release, so this node needs egress to it\n")
		fmt.Fprintf(&b, "- import this version under Agent updates to serve it from the control plane instead\n")
	}
	fmt.Fprintf(&b, "- download is HTTPS-only and verified against the pinned SHA-256 digest\n")
	fmt.Fprintf(&b, "- binary is installed atomically with a timestamped backup\n")
	fmt.Fprintf(&b, "- service restart is delayed so the current agent can post the task result\n")
	fmt.Fprintf(&b, "- the download gives up after %s s without a connection or %s s in total, so a node without egress to the source fails the task instead of hanging it\n", agentFetchConnectSec, agentFetchBudgetSec)
	if payload.ResumeDownload {
		fmt.Fprintf(&b, "%s\n", agentUpdateResumePlanLine)
		fmt.Fprintf(&b, "%s\n", agentUpdateCutoffPlanLine)
	}
	fmt.Fprintf(&b, "- default/legacy install targets follow the running lattice-agent path and default service may follow the running systemd unit\n")
	fmt.Fprintf(&b, "%s\n", agentUpdateKeepalivePlanLine)
	fmt.Fprintf(&b, "%s\n", agentUpdateGuardPlanLine)
	fmt.Fprintf(&b, "- execution still requires node-agent -allow-exec and root updates require -allow-root-exec\n")
	return b.String()
}

// The plan lines that authorize the keepalive drop-in and the update guard.
// The apply script adds each step only to an approval whose plan carries its
// line, so an approval planned before they existed runs exactly the script it
// was approved with.
const (
	agentUpdateKeepalivePlanLine = "- keepalive: a binary that advertises sd-notify-v1 in -compat-json gets the unit drop-in 10-lattice-keepalive.conf (NotifyAccess=main and a runtime directory; the unit type is unchanged), so it can arm its own 120 s watchdog"
	agentUpdateGuardPlanLine     = "- update guard: when the new binary also advertises health-marker-v1, a timer restores the previous binary and restarts the service if the new agent has not completed its first hello within 300 s; the timer lives in /run, so a reboot before it fires cancels the guard and keeps the new binary"
	// agentUpdateGuardDelay is how long the new agent has to complete its
	// first hello. Hello follows durable recovery and IP discovery, seconds on
	// any node; five minutes also covers a slow first resolver round. A node
	// whose startup recovery runs longer is restored, and its previous binary
	// resumes the same crash-safe recovery.
	agentUpdateGuardDelay = "300s"
	// agentUpdateTimerAccuracy makes the guard and restart timers fire within
	// a second of their delay instead of systemd's default one minute
	// AccuracySec. systemd-run gained --timer-property in systemd 229; on an
	// older systemd the script leaves it out and the default applies.
	agentUpdateTimerAccuracy = "--timer-property=AccuracySec=1s"
)

// agentUpdateGuardScript is written to a root-only file under /run and run by
// a transient systemd unit, outside the agent's cgroup, agentUpdateGuardDelay
// after the update. Its inputs come from the environment systemd-run sets, so
// no value is quoted into it. It keeps the new binary when the new agent
// wrote its version to the health marker, leaves a binary that changed since
// the update alone (a later update owns it), and otherwise restores the
// backup and restarts the service. The keepalive drop-in stays: it is inert
// under a binary that never notifies.
const agentUpdateGuardScript = `trap "rm -f $0" EXIT
  m="$LATTICE_GUARD_MARKER"
  if [ -r "$m" ] && [ "$(cat "$m")" = "$LATTICE_GUARD_VERSION" ]; then
    echo "lattice agent update guard: $LATTICE_GUARD_VERSION completed its first hello, keeping it"
    exit 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then now=$(sha256sum "$LATTICE_GUARD_TARGET" | cut -d" " -f1); else now=$(shasum -a 256 "$LATTICE_GUARD_TARGET" | cut -d" " -f1); fi
  if [ "$now" != "$LATTICE_GUARD_SHA" ]; then
    echo "lattice agent update guard: $LATTICE_GUARD_TARGET changed since the update, leaving it"
    exit 0
  fi
  echo "lattice agent update guard: $LATTICE_GUARD_VERSION did not complete its first hello in time, restoring $LATTICE_GUARD_BACKUP" >&2
  cp -p "$LATTICE_GUARD_BACKUP" "$LATTICE_GUARD_TARGET.rollback"
  mv "$LATTICE_GUARD_TARGET.rollback" "$LATTICE_GUARD_TARGET"
  systemctl restart "$LATTICE_GUARD_SERVICE"
`

// agentUpdateCompatStep reads the candidate's -compat-json, whose features
// decide the keepalive and guard steps. An older candidate prints no
// features, and an empty answer turns both steps off. It also probes whether
// systemd-run can set timer properties, which the guard and restart timers
// use for one second accuracy.
func agentUpdateCompatStep(plan string) string {
	if !strings.Contains(plan, agentUpdateKeepalivePlanLine) {
		return ""
	}
	return "CANDIDATE_COMPAT=$(\"$CANDIDATE\" -compat-json 2>/dev/null || true)\n" +
		"TIMER_ACCURACY=\"\"\n" +
		"if systemd-run --help 2>/dev/null | grep -q -- '--timer-property'; then TIMER_ACCURACY=" + shellQuote(agentUpdateTimerAccuracy) + "; fi\n"
}

// agentUpdateRestartStep schedules the restart that brings up the new binary.
// An approval whose plan predates the keepalive line keeps the exact line it
// was approved with; a newer one adds the timer accuracy the compat step
// probed, so the guard's 300 s count and the restart start together.
func agentUpdateRestartStep(plan string) string {
	if !strings.Contains(plan, agentUpdateKeepalivePlanLine) {
		return "systemd-run --unit=\"$RESTART_UNIT\" --on-active=3s /bin/systemctl restart \"$SERVICE\" >/dev/null\n"
	}
	return "systemd-run --unit=\"$RESTART_UNIT\" --on-active=3s $TIMER_ACCURACY /bin/systemctl restart \"$SERVICE\" >/dev/null\n"
}

// agentUpdateKeepaliveStep writes the keepalive drop-in when the candidate
// advertises sd-notify-v1. It runs after the binary is in place and before
// the daemon-reload that precedes the delayed restart.
func agentUpdateKeepaliveStep(plan string) string {
	if !strings.Contains(plan, agentUpdateKeepalivePlanLine) {
		return ""
	}
	return "UNIT_NAME=\"${SERVICE%.service}\"\n" +
		"DROPIN_DIR=\"/etc/systemd/system/$UNIT_NAME.service.d\"\n" +
		"DROPIN=\"$DROPIN_DIR/10-lattice-keepalive.conf\"\n" +
		"KEEPALIVE=0\n" +
		"case \"$CANDIDATE_COMPAT\" in\n" +
		"  *'\"sd-notify-v1\"'*)\n" +
		"    KEEPALIVE=1\n" +
		"    mkdir -p \"$DROPIN_DIR\"\n" +
		"    printf '%s\\n' '# Written by the Lattice agent installer or an agent update.' '[Service]' 'NotifyAccess=main' \"RuntimeDirectory=$UNIT_NAME\" 'RuntimeDirectoryMode=0700' >\"$DROPIN.new\"\n" +
		"    chmod 0644 \"$DROPIN.new\"\n" +
		"    mv \"$DROPIN.new\" \"$DROPIN\"\n" +
		"    echo \"lattice agent update: wrote keepalive drop-in $DROPIN\"\n" +
		"    ;;\n" +
		"esac\n"
}

// agentUpdateGuardStep arms the dead-man timer when the candidate advertises
// health-marker-v1, the drop-in that gives it a runtime directory was
// written, and there is a previous binary to restore. It is armed before the
// restart is scheduled, so the restart can never run without it.
func agentUpdateGuardStep(plan string) string {
	if !strings.Contains(plan, agentUpdateKeepalivePlanLine) || !strings.Contains(plan, agentUpdateGuardPlanLine) {
		return ""
	}
	return "case \"$CANDIDATE_COMPAT\" in\n" +
		"  *'\"health-marker-v1\"'*)\n" +
		"    if [ \"$KEEPALIVE\" = 1 ] && [ -n \"$BACKUP\" ]; then\n" +
		"      GUARD_UNIT=\"lattice-agent-update-guard-$(date +%Y%m%d%H%M%S)-$$\"\n" +
		"      GUARD_FILE=\"/run/$GUARD_UNIT.sh\"\n" +
		"      printf '%s\\n' " + shellQuote(agentUpdateGuardScript) + " >\"$GUARD_FILE\"\n" +
		"      if ! systemd-run --unit=\"$GUARD_UNIT\" --on-active=" + agentUpdateGuardDelay + " $TIMER_ACCURACY --description=\"Lattice agent update guard for $TARGET_VERSION\"" +
		" --setenv=LATTICE_GUARD_TARGET=\"$TARGET\" --setenv=LATTICE_GUARD_BACKUP=\"$BACKUP\" --setenv=LATTICE_GUARD_SERVICE=\"$SERVICE\"" +
		" --setenv=LATTICE_GUARD_MARKER=\"/run/$UNIT_NAME/healthy\" --setenv=LATTICE_GUARD_VERSION=\"$TARGET_VERSION\" --setenv=LATTICE_GUARD_SHA=\"$EXPECT_SHA\"" +
		" /bin/sh \"$GUARD_FILE\" >/dev/null; then\n" +
		"        rm -f \"$GUARD_FILE\"\n" +
		// The plan promised a guard. Without one the update does not
		// proceed: the previous binary goes back and the running agent,
		// which was never restarted, carries on.
		"        cp -p \"$BACKUP\" \"$TARGET.rollback\"\n" +
		"        mv \"$TARGET.rollback\" \"$TARGET\"\n" +
		"        echo \"lattice agent update: could not arm the update guard; restored $BACKUP and left the running agent alone\" >&2\n" +
		"        exit 1\n" +
		"      fi\n" +
		"      echo \"lattice agent update: armed $GUARD_UNIT, which restores $BACKUP unless $TARGET_VERSION completes its first hello within " + agentUpdateGuardDelay + "\"\n" +
		"    fi\n" +
		"    ;;\n" +
		"esac\n"
}

func agentUpdateApprovalAction(payload agentUpdatePayload) string {
	data, _ := json.Marshal(payload)
	return agentUpdateActionPrefix + base64.RawURLEncoding.EncodeToString(data)
}

func agentUpdateApprovalDisplayAction(action string) string {
	if action == agentUpdateAction || strings.HasPrefix(action, agentUpdateActionPrefix) {
		return agentUpdateAction
	}
	return action
}

func agentUpdatePayloadFromApproval(approval model.Approval) (agentUpdatePayload, error) {
	if approval.Plugin != agentUpdatePlugin {
		return agentUpdatePayload{}, errors.New("not an agent update approval")
	}
	if !strings.HasPrefix(approval.Action, agentUpdateActionPrefix) {
		return agentUpdatePayload{}, errors.New("agent update approval is missing its bound payload")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(approval.Action, agentUpdateActionPrefix))
	if err != nil {
		return agentUpdatePayload{}, err
	}
	var payload agentUpdatePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return agentUpdatePayload{}, err
	}
	payload.NodeID = strings.TrimSpace(payload.NodeID)
	if payload.NodeID == "" {
		return agentUpdatePayload{}, errors.New("agent update approval is missing node_id")
	}
	if payload.NodeID != approval.NodeID {
		return agentUpdatePayload{}, errors.New("agent update approval node_id mismatch")
	}
	payload.CurrentVersion = strings.TrimSpace(payload.CurrentVersion)
	policy := model.AgentUpdatePolicy{
		NodeID:        payload.NodeID,
		Enabled:       true,
		TargetVersion: payload.TargetVersion,
		BinaryURL:     payload.BinaryURL,
		SHA256:        payload.SHA256,
		InstallPath:   payload.InstallPath,
		ServiceName:   payload.ServiceName,
	}
	normalized, err := sNormalizeAgentUpdatePayload(policy)
	if err != nil {
		return agentUpdatePayload{}, err
	}
	source := normalizeAgentBinarySource(payload.BinarySource)
	fallbackURL := ""
	if strings.TrimSpace(payload.FallbackURL) != "" {
		// A fallback only means something behind a control-plane source; an
		// upstream plan already names the release URL as its only download.
		if source != agentBinarySourceControlPlane {
			return agentUpdatePayload{}, errors.New("agent update approval names a fallback_url without a control-plane binary source")
		}
		fallbackURL, err = normalizeAgentUpdateURL(payload.FallbackURL)
		if err != nil {
			return agentUpdatePayload{}, fmt.Errorf("fallback_url: %w", err)
		}
	}
	compressedSHA := strings.ToLower(strings.TrimSpace(payload.CompressedSHA256))
	if compressedSHA != "" || payload.CompressedSize != 0 || payload.BinarySize != 0 {
		// Compression is a control-plane form of a resumable download: the
		// script that decompresses is the one that keeps partials, and the
		// upstream release asset is never compressed.
		if source != agentBinarySourceControlPlane || !payload.ResumeDownload {
			return agentUpdatePayload{}, errors.New("agent update approval names a compressed binary outside a resumable control-plane download")
		}
		if !agentSHA256Re.MatchString(compressedSHA) {
			return agentUpdatePayload{}, errors.New("compressed_sha256 must be a 64-character lowercase hex digest")
		}
		if payload.BinarySize <= 0 || payload.BinarySize > maxAgentArtifactBytes ||
			payload.CompressedSize <= 0 || payload.CompressedSize > maxAgentArtifactBytes {
			return agentUpdatePayload{}, fmt.Errorf("binary_size and compressed_size must be between 1 and %d bytes", maxAgentArtifactBytes)
		}
	}
	out := agentUpdatePayload{
		NodeID:           payload.NodeID,
		CurrentVersion:   payload.CurrentVersion,
		TargetVersion:    normalized.TargetVersion,
		BinaryURL:        normalized.BinaryURL,
		SHA256:           normalized.SHA256,
		InstallPath:      normalized.InstallPath,
		ServiceName:      normalized.ServiceName,
		BinarySource:     source,
		FallbackURL:      fallbackURL,
		ResumeDownload:   payload.ResumeDownload,
		CompressedSHA256: compressedSHA,
		CompressedSize:   payload.CompressedSize,
		BinarySize:       payload.BinarySize,
		Sources:          slices.Clone(payload.Sources),
	}
	if payload.ChunkManifest != nil {
		manifest := *payload.ChunkManifest
		out.ChunkManifest = &manifest
	}
	// Nothing operator-entered reaches the script except through this
	// validation and shellQuote: every source URL is a canonical HTTPS URL,
	// a mirror's path holds no character a shell treats specially, and the
	// control-plane entry names exactly the pinned bytes.
	if err := validateAgentUpdateSources(out); err != nil {
		return agentUpdatePayload{}, err
	}
	return out, nil
}

// normalizeAgentBinarySource keeps approvals planned before control-plane
// distribution existed comparable with ones planned after it. They decode with
// an empty source and have always meant the upstream release URL.
func normalizeAgentBinarySource(raw string) string {
	if strings.TrimSpace(raw) == agentBinarySourceControlPlane {
		return agentBinarySourceControlPlane
	}
	return agentBinarySourceUpstream
}

func sNormalizeAgentUpdatePayload(policy model.AgentUpdatePolicy) (model.AgentUpdatePolicy, error) {
	policy.TargetVersion = strings.TrimSpace(policy.TargetVersion)
	if !agentVersionRe.MatchString(policy.TargetVersion) {
		return model.AgentUpdatePolicy{}, errors.New("invalid target_version")
	}
	binaryURL, err := normalizeAgentUpdateURL(policy.BinaryURL)
	if err != nil {
		return model.AgentUpdatePolicy{}, err
	}
	policy.BinaryURL = binaryURL
	policy.SHA256 = strings.ToLower(strings.TrimSpace(policy.SHA256))
	if !agentSHA256Re.MatchString(policy.SHA256) {
		return model.AgentUpdatePolicy{}, errors.New("invalid sha256")
	}
	if policy.InstallPath == "" {
		policy.InstallPath = defaultAgentInstallPath
	}
	policy.InstallPath = normalizeDefaultAgentInstallPath(policy.InstallPath)
	if err := validateAgentInstallPath(policy.InstallPath); err != nil {
		return model.AgentUpdatePolicy{}, err
	}
	if policy.ServiceName == "" {
		policy.ServiceName = defaultAgentServiceName
	}
	if !agentServiceRe.MatchString(policy.ServiceName) {
		return model.AgentUpdatePolicy{}, errors.New("invalid service_name")
	}
	return policy, nil
}

func (s *Server) requireCurrentAgentUpdateApproval(approval model.Approval) error {
	payload, err := agentUpdatePayloadFromApproval(approval)
	if err != nil {
		return fmt.Errorf("agent update approval payload is invalid; re-plan before approving")
	}
	policy, ok := s.store.AgentUpdatePolicy(approval.NodeID)
	if !ok {
		return fmt.Errorf("agent update policy %q not found; re-plan before approving", approval.NodeID)
	}
	if !policy.Enabled {
		return fmt.Errorf("agent update policy %q is disabled; re-enable and re-plan before approving", approval.NodeID)
	}
	node, ok := s.store.Node(approval.NodeID)
	if !ok {
		return fmt.Errorf("agent update node %q not found; re-plan before approving", approval.NodeID)
	}
	current, err := s.agentUpdatePayloadForPolicy(node, policy)
	if err != nil {
		return fmt.Errorf("agent update policy %q is invalid; re-plan before approving: %w", approval.NodeID, err)
	}
	if !agentUpdatePayloadEqual(current, payload) {
		return fmt.Errorf("%w; %s; re-plan before approving", errAgentUpdateApprovalStale, agentUpdatePayloadChangeSummary(payload, current))
	}
	return nil
}

func agentUpdatePayloadChangeSummary(planned, current agentUpdatePayload) string {
	changes := []string{}
	if planned.CurrentVersion != current.CurrentVersion {
		changes = append(changes, fmt.Sprintf("current_version planned=%s current=%s", planned.CurrentVersion, current.CurrentVersion))
	}
	if planned.TargetVersion != current.TargetVersion {
		changes = append(changes, fmt.Sprintf("target_version planned=%s current=%s", planned.TargetVersion, current.TargetVersion))
	}
	if normalizeAgentBinarySource(planned.BinarySource) != normalizeAgentBinarySource(current.BinarySource) {
		changes = append(changes, fmt.Sprintf("binary_source planned=%s current=%s",
			normalizeAgentBinarySource(planned.BinarySource), normalizeAgentBinarySource(current.BinarySource)))
	}
	if planned.BinaryURL != current.BinaryURL {
		changes = append(changes, fmt.Sprintf("binary_url planned=%s current=%s", planned.BinaryURL, current.BinaryURL))
	}
	if planned.FallbackURL != current.FallbackURL {
		changes = append(changes, fmt.Sprintf("fallback_url planned=%s current=%s", planned.FallbackURL, current.FallbackURL))
	}
	if planned.SHA256 != current.SHA256 {
		changes = append(changes, fmt.Sprintf("sha256 planned=%s current=%s", shortDigest(planned.SHA256), shortDigest(current.SHA256)))
	}
	if planned.InstallPath != current.InstallPath {
		changes = append(changes, fmt.Sprintf("install_path planned=%s current=%s", planned.InstallPath, current.InstallPath))
	}
	if planned.ServiceName != current.ServiceName {
		changes = append(changes, fmt.Sprintf("service_name planned=%s current=%s", planned.ServiceName, current.ServiceName))
	}
	if planned.ResumeDownload != current.ResumeDownload {
		changes = append(changes, fmt.Sprintf("resume_download planned=%t current=%t", planned.ResumeDownload, current.ResumeDownload))
	}
	if planned.CompressedSHA256 != current.CompressedSHA256 {
		changes = append(changes, fmt.Sprintf("compressed_sha256 planned=%s current=%s", shortDigest(planned.CompressedSHA256), shortDigest(current.CompressedSHA256)))
	}
	if planned.CompressedSize != current.CompressedSize {
		changes = append(changes, fmt.Sprintf("compressed_size planned=%d current=%d", planned.CompressedSize, current.CompressedSize))
	}
	if planned.BinarySize != current.BinarySize {
		changes = append(changes, fmt.Sprintf("binary_size planned=%d current=%d", planned.BinarySize, current.BinarySize))
	}
	if change := agentUpdateSourcesChange(planned.Sources, current.Sources); change != "" {
		changes = append(changes, change)
	}
	if p, c := agentChunkManifestDigest(planned.ChunkManifest), agentChunkManifestDigest(current.ChunkManifest); p != c {
		changes = append(changes, fmt.Sprintf("chunk_manifest planned=%s current=%s", shortDigest(p), shortDigest(c)))
	}
	if len(changes) == 0 {
		return "resolved update payload changed"
	}
	return "changed fields: " + strings.Join(changes, "; ")
}

func shortDigest(value string) string {
	if len(value) <= 16 {
		return value
	}
	return value[:16] + "..."
}

func (s *Server) rejectSupersededAgentUpdateApprovals(nodeID, currentAction string, now time.Time) error {
	activeApprovals := s.activeTaskApprovalIDs()
	for _, approval := range s.store.Approvals() {
		if approval.Plugin != agentUpdatePlugin || approval.NodeID != nodeID {
			continue
		}
		if currentAction != "" && approval.Action == currentAction {
			continue
		}
		if !agentUpdateApprovalCanAutoReject(approval, activeApprovals) {
			continue
		}
		approval.Status = model.ApprovalRejected
		approval.Reason = s.agentUpdateApprovalStaleReason(approval)
		approval.UpdatedAt = now
		if err := s.store.UpsertApproval(approval); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) rejectAgentUpdateApproval(approval model.Approval, now time.Time) error {
	return s.rejectAgentUpdateApprovalWithReason(approval, s.agentUpdateApprovalStaleReason(approval), now)
}

func (s *Server) rejectAgentUpdateApprovalWithReason(approval model.Approval, reason string, now time.Time) error {
	active := s.activeTaskApprovalIDs()
	if !agentUpdateApprovalCanAutoReject(approval, active) {
		return nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = agentUpdateApprovalStaleReason
	}
	// The decision was made on a snapshot. The 2026-09-05 rollout lost three
	// confirmed updates this way: the listing judged an approval stale while
	// the node's heartbeat was marking it applied, then wrote "rejected" over
	// "applied" a few seconds later. Re-check the live row before leaving it.
	_, _, err := s.store.MutateApproval(approval.ID, func(current *model.Approval) bool {
		if !agentUpdateApprovalCanAutoReject(*current, active) {
			return false
		}
		current.Status = model.ApprovalRejected
		current.Reason = reason
		current.UpdatedAt = now
		return true
	})
	return err
}

// rejectLocallyStaleAgentUpdateApprovals retires plans the current policy no
// longer describes. An approved plan whose node already reports the target
// version is not stale, it is done: a successful update changes exactly the
// field (current_version) that the staleness check compares, so the check has
// to yield to the node's report first or it rejects every update it did not
// see confirmed.
func (s *Server) rejectLocallyStaleAgentUpdateApprovals(r *http.Request, now time.Time) error {
	activeApprovals := s.activeTaskApprovalIDs()
	for _, approval := range s.store.Approvals() {
		if !agentUpdateApprovalCanAutoReject(approval, activeApprovals) {
			continue
		}
		if approval.Status == model.ApprovalApproved {
			if node, ok := s.store.Node(approval.NodeID); ok {
				confirmed, err := s.confirmAgentUpdateApproval(r, approval, node.AgentVersion, node.LastSeen)
				if err != nil {
					return err
				}
				if confirmed {
					continue
				}
			}
		}
		if stale, reason := s.agentUpdateApprovalLocalStaleness(approval); stale {
			if err := s.rejectAgentUpdateApprovalWithReason(approval, reason, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func agentUpdateApprovalCanAutoReject(approval model.Approval, activeApprovals map[string]struct{}) bool {
	if approval.Plugin != agentUpdatePlugin {
		return false
	}
	if approval.Status == model.ApprovalPending {
		return true
	}
	_, active := activeApprovals[approval.ID]
	return approval.Status == model.ApprovalApproved && !active
}

func (s *Server) agentUpdateApprovalStaleReason(approval model.Approval) string {
	_, reason := s.agentUpdateApprovalLocalStaleness(approval)
	return reason
}

func (s *Server) dismissibleAgentUpdateApprovalReason(approval model.Approval) (string, bool) {
	reason := strings.TrimSpace(approval.Reason)
	if strings.HasPrefix(reason, errAgentUpdateApprovalStale.Error()) {
		return reason, true
	}
	stale, reason := s.agentUpdateApprovalLocalStaleness(approval)
	if stale {
		return reason, true
	}
	return "", false
}

func agentUpdateApprovalStaleReasonWithDetails(details string) string {
	details = strings.TrimSpace(details)
	if details == "" {
		return agentUpdateApprovalStaleReason
	}
	return fmt.Sprintf("%s; %s; re-plan before approving", errAgentUpdateApprovalStale.Error(), details)
}

func (s *Server) agentUpdateApprovalLocalStaleness(approval model.Approval) (bool, string) {
	payload, err := agentUpdatePayloadFromApproval(approval)
	if err != nil {
		return true, agentUpdateApprovalStaleReasonWithDetails("approval payload is invalid")
	}
	policy, ok := s.store.AgentUpdatePolicy(approval.NodeID)
	if !ok || !policy.Enabled {
		if !ok {
			return true, agentUpdateApprovalStaleReasonWithDetails(fmt.Sprintf("policy %q not found", approval.NodeID))
		}
		return true, agentUpdateApprovalStaleReasonWithDetails(fmt.Sprintf("policy %q is disabled", approval.NodeID))
	}
	node, ok := s.store.Node(approval.NodeID)
	if !ok {
		return true, agentUpdateApprovalStaleReasonWithDetails(fmt.Sprintf("node %q not found", approval.NodeID))
	}
	// The source list is derived from the registry and the plan's own URLs,
	// so it is checked without a fetch: a registry change re-plans every open
	// approval it changes, and an approval planned before sources existed is
	// re-planned once. An approval whose task already ran is awaiting
	// confirmation of what that run did; the sources it no longer needs are
	// no reason to record it as rejected.
	ran := approval.Status == model.ApprovalApproved && s.agentUpdateTaskDispatched(approval.ID, approval.NodeID)
	binaryURL := strings.TrimSpace(policy.BinaryURL)
	sha256 := strings.TrimSpace(policy.SHA256)
	if binaryURL != "" || sha256 != "" {
		if binaryURL == "" || sha256 == "" {
			return true, agentUpdateApprovalStaleReasonWithDetails("binary_url and sha256 are no longer provided together")
		}
		current, err := s.agentUpdatePayloadForPolicy(node, policy)
		if err != nil {
			return true, agentUpdateApprovalStaleReasonWithDetails("current policy is invalid: " + err.Error())
		}
		if ran {
			current.Sources, current.ChunkManifest = payload.Sources, payload.ChunkManifest
		}
		if !agentUpdatePayloadEqual(current, payload) {
			return true, agentUpdateApprovalStaleReasonWithDetails(agentUpdatePayloadChangeSummary(payload, current))
		}
		return false, ""
	}
	current := payload
	changed := false
	if policy.InstallPath == "" {
		policy.InstallPath = defaultAgentInstallPath
	}
	policy.InstallPath = normalizeDefaultAgentInstallPath(policy.InstallPath)
	if err := validateAgentInstallPath(policy.InstallPath); err != nil {
		return true, agentUpdateApprovalStaleReasonWithDetails("install_path is invalid: " + err.Error())
	}
	if policy.InstallPath != payload.InstallPath {
		current.InstallPath = policy.InstallPath
		changed = true
	}
	if policy.ServiceName == "" {
		policy.ServiceName = defaultAgentServiceName
	}
	if !agentServiceRe.MatchString(policy.ServiceName) {
		return true, agentUpdateApprovalStaleReasonWithDetails("service_name is invalid")
	}
	if policy.ServiceName != payload.ServiceName {
		current.ServiceName = policy.ServiceName
		changed = true
	}
	// Every plan made now resumes an interrupted download, so one planned
	// before that would rerun the download that cannot finish on a slow node.
	if !payload.ResumeDownload {
		current.ResumeDownload = true
		changed = true
	}
	target, err := normalizeOfficialAgentTarget(policy.TargetVersion)
	if err != nil {
		return true, agentUpdateApprovalStaleReasonWithDetails("target_version is invalid: " + err.Error())
	}
	if target == agentReleaseLatest {
		resolved := strings.TrimSpace(policy.LastPlannedVersion)
		if strings.HasPrefix(resolved, "v") {
			resolved = strings.TrimPrefix(resolved, "v")
		}
		if resolved != "" && resolved != payload.TargetVersion {
			current.TargetVersion = resolved
			changed = true
		}
	} else if target != payload.TargetVersion {
		current.TargetVersion = target
		changed = true
	}
	if sources, manifest := s.agentUpdateSourcesFor(node, current); !ran && (!slices.Equal(sources, payload.Sources) ||
		agentChunkManifestDigest(manifest) != agentChunkManifestDigest(payload.ChunkManifest)) {
		current.Sources, current.ChunkManifest = sources, manifest
		changed = true
	}
	if changed {
		return true, agentUpdateApprovalStaleReasonWithDetails(agentUpdatePayloadChangeSummary(payload, current))
	}
	return false, ""
}

// agentUpdateApplyScript renders the shell the node runs. controlPlaneBase is
// this server's own public base URL; a plan that says the bytes come from the
// control plane must resolve to a URL under it, or the script is refused rather
// than rendered, because that URL is the only place the script will present its
// task lease.
func agentUpdateApplyScript(approval model.Approval, controlPlaneBase string) (string, error) {
	payload, err := agentUpdatePayloadFromApproval(approval)
	if err != nil {
		return "", err
	}
	source := normalizeAgentBinarySource(payload.BinarySource)
	if source == agentBinarySourceControlPlane {
		base := normalizeAgentBinaryBaseURL(controlPlaneBase)
		if base == "" || !strings.HasPrefix(payload.BinaryURL, base+agentBinaryPathPrefix) {
			return "", errors.New("approval pins control-plane binary distribution but its binary_url is not served by this control plane; re-plan before approving")
		}
	}
	walk := agentUpdateWalks(approval.Plan, payload)
	compressed := payload.CompressedSHA256 != ""
	if compressed && !walk {
		// Only the walk keeps the compressed download apart from the binary
		// and checks it before decompressing; no other download may run it.
		return "", errors.New("approval pins a compressed binary but its plan predates the source walk; re-plan before approving")
	}
	if len(payload.Sources) > 0 && !walk {
		return "", errors.New("approval names sources but its plan predates the source walk; re-plan before approving")
	}
	return "set -e\n" +
		"umask 077\n" +
		// The task shim caps every file the script writes at 8 MiB
		// (RLIMIT_FSIZE, agent taskexec) — and the agent release binary is
		// larger, so the download dies to SIGXFSZ (exit 153, "File size limit
		// exceeded"). That cap is inherited, and tasks run as root, so the
		// script can raise its own limit here; this is the only fix that works
		// with the agents already on the fleet (a taskexec fix only ships with
		// the binary this very task is trying to install).
		"ulimit -Hf unlimited 2>/dev/null || true\n" +
		"ulimit -Sf unlimited 2>/dev/null || true\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
		"URL=" + shellQuote(payload.BinaryURL) + "\n" +
		agentUpdateFallbackURLLine(payload.FallbackURL) +
		agentUpdateMirrorURLLines(payload) +
		"BINARY_SOURCE=" + shellQuote(source) + "\n" +
		"EXPECT_SHA=" + shellQuote(payload.SHA256) + "\n" +
		agentUpdateCompressedHeader(payload) +
		"TARGET=" + shellQuote(payload.InstallPath) + "\n" +
		"SERVICE=" + shellQuote(payload.ServiceName) + "\n" +
		"TARGET_VERSION=" + shellQuote(payload.TargetVersion) + "\n" +
		"DEFAULT_TARGET=" + shellQuote(defaultAgentInstallPath) + "\n" +
		"OLD_DEFAULT_TARGET=" + shellQuote(previousDefaultAgentInstallPath) + "\n" +
		"LEGACY_TARGET=" + shellQuote(legacyAgentInstallPath) + "\n" +
		"DEFAULT_SERVICE=" + shellQuote(defaultAgentServiceName) + "\n" +
		"RUNNING_AGENT=\"\"\n" +
		"if [ -r \"/proc/$PPID/exe\" ]; then\n" +
		"  RUNNING_AGENT=$(readlink -f \"/proc/$PPID/exe\" 2>/dev/null || readlink \"/proc/$PPID/exe\" 2>/dev/null || true)\n" +
		"fi\n" +
		"case \"$RUNNING_AGENT\" in\n" +
		"  */lattice-agent)\n" +
		"    if [ \"$TARGET\" = \"$DEFAULT_TARGET\" ] || [ \"$TARGET\" = \"$OLD_DEFAULT_TARGET\" ] || [ \"$TARGET\" = \"$LEGACY_TARGET\" ]; then TARGET=\"$RUNNING_AGENT\"; fi\n" +
		"    ;;\n" +
		"esac\n" +
		"RUNNING_SERVICE=\"\"\n" +
		"if [ -r \"/proc/$PPID/cgroup\" ]; then\n" +
		"  RUNNING_SERVICE=$(sed -n 's#.*system\\.slice/\\([^/]*\\.service\\).*#\\1#p' \"/proc/$PPID/cgroup\" | head -n 1)\n" +
		"fi\n" +
		"if [ -z \"$RUNNING_SERVICE\" ] && [ -r /proc/self/cgroup ]; then\n" +
		"  RUNNING_SERVICE=$(sed -n 's#.*system\\.slice/\\([^/]*\\.service\\).*#\\1#p' /proc/self/cgroup | head -n 1)\n" +
		"fi\n" +
		"if [ -n \"$RUNNING_SERVICE\" ] && [ \"$SERVICE\" = \"$DEFAULT_SERVICE\" ]; then SERVICE=\"$RUNNING_SERVICE\"; fi\n" +
		"echo \"lattice agent update: effective target=$TARGET service=$SERVICE binary_source=$BINARY_SOURCE\"\n" +
		agentUpdateSummaryStep(walk) +
		"if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then\n" +
		"  echo 'lattice agent update: systemd is required for managed agent updates; refusing to install without a restart manager' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"if ! command -v systemd-run >/dev/null 2>&1; then\n" +
		"  echo 'lattice agent update: systemd-run is required to schedule a verified delayed restart' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"systemctl daemon-reload\n" +
		"if ! systemctl status \"$SERVICE\" >/dev/null 2>&1 && ! systemctl --no-legend list-unit-files \"$SERVICE\" 2>/dev/null | awk '{print $1}' | grep -Fxq \"$SERVICE\"; then\n" +
		"  echo \"lattice agent update: service $SERVICE not found before installing $TARGET\" >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		agentUpdateLeasePreflight(source) +
		agentUpdateDownload(payload, source, walk) +
		agentUpdateStageLine(walk, "verify") +
		"if command -v sha256sum >/dev/null 2>&1; then\n" +
		"  ACTUAL_SHA=$(sha256sum \"$CANDIDATE\" | awk '{print $1}')\n" +
		"elif command -v shasum >/dev/null 2>&1; then\n" +
		"  ACTUAL_SHA=$(shasum -a 256 \"$CANDIDATE\" | awk '{print $1}')\n" +
		"else\n" +
		"  echo 'lattice agent update: sha256sum or shasum is required' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		agentUpdateMismatch(payload, walk) +
		agentUpdateVerifiedModeStep(payload.ResumeDownload) +
		"CANDIDATE_VERSION=$(\"$CANDIDATE\" -version)\n" +
		"if [ \"$CANDIDATE_VERSION\" != \"$TARGET_VERSION\" ]; then\n" +
		"  echo \"lattice agent update: version mismatch expected=$TARGET_VERSION actual=$CANDIDATE_VERSION\" >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		agentUpdateCompatStep(approval.Plan) +
		agentUpdateStageLine(walk, "install") +
		"mkdir -p \"$(dirname \"$TARGET\")\"\n" +
		"BACKUP=\"\"\n" +
		"if [ -e \"$TARGET\" ]; then\n" +
		"  BACKUP=\"$TARGET.bak.$(date +%Y%m%d%H%M%S)\"\n" +
		"  cp -p \"$TARGET\" \"$BACKUP\"\n" +
		"fi\n" +
		"install -m 0755 \"$CANDIDATE\" \"$TARGET.new\"\n" +
		"mv \"$TARGET.new\" \"$TARGET\"\n" +
		agentUpdateInstalled(payload, walk) +
		agentUpdateKeepaliveStep(approval.Plan) +
		"systemctl daemon-reload\n" +
		agentUpdateGuardStep(approval.Plan) +
		"RESTART_UNIT=\"lattice-agent-delayed-restart-$(date +%Y%m%d%H%M%S)-$$\"\n" +
		agentUpdateRestartStep(approval.Plan) +
		agentUpdateStageLine(walk, "done") +
		"echo \"lattice agent update: installed $TARGET_VERSION and scheduled $SERVICE restart via $RESTART_UNIT\"\n", nil
}

// agentUpdateDownload renders where the download lands and how it is
// fetched: the walk for a plan that carries the cutoff line, otherwise the
// download the approval was planned with.
func agentUpdateDownload(payload agentUpdatePayload, source string, walk bool) string {
	if walk {
		compressed := payload.CompressedSHA256 != ""
		return agentUpdateWalkCandidateStep(compressed) +
			agentUpdateWalkStep(payload) +
			agentUpdateUnpackStep(compressed)
	}
	return agentUpdateCandidateStep(payload.ResumeDownload) +
		agentUpdateFetchStep(source, payload.FallbackURL != "", payload.ResumeDownload)
}

func agentUpdateMismatch(payload agentUpdatePayload, walk bool) string {
	if walk {
		return agentUpdateWalkDigestMismatchStep(payload.CompressedSHA256 != "")
	}
	return agentUpdateDigestMismatchStep(payload.ResumeDownload)
}

func agentUpdateInstalled(payload agentUpdatePayload, walk bool) string {
	if walk {
		return agentUpdateWalkInstalledStep(payload.CompressedSHA256 != "")
	}
	return agentUpdateInstalledStep(payload.ResumeDownload)
}

// agentUpdateLeasePreflight stops a control-plane download before it starts on
// an agent too old to prove which task it is running. The agent has exported
// LATTICE_TASK_ID and LATTICE_TASK_LEASE_ID into every task environment since
// v0.2.0, and nothing else on the node carries a credential this script may
// use, so the honest failure is here with the reason named rather than later on
// an unauthenticated fetch.
func agentUpdateLeasePreflight(source string) string {
	if source != agentBinarySourceControlPlane {
		return ""
	}
	return "if [ -z \"${LATTICE_TASK_ID:-}\" ] || [ -z \"${LATTICE_TASK_LEASE_ID:-}\" ]; then\n" +
		"  echo 'lattice agent update: this agent does not expose its task lease; control-plane binary distribution needs node-agent v0.2.0 or newer' >&2\n" +
		"  exit 1\n" +
		"fi\n"
}

// Fetch timeouts for the update download. Without them a node that cannot
// reach the source (a CN node and github.com, observed 2026-09-02) sits in a
// TCP connect that never completes and the task runs to its lease timeout.
// Agents before v0.3.10-alpha.1 ran tasks on their report loop, so such a
// node also read as offline for the whole time; from v0.3.10-alpha.1 the
// heartbeat runs on its own goroutine (node-agent 81ae17e) and the node stays
// online, but the task still hangs. 20 s to connect keeps an unreachable
// source explicit.
//
// The total was 300 s, which left half the task's own budget unused and failed
// every node too slow to finish inside it. xuezhang-jp fetches at about 34 KiB/s
// from both github.com and the control plane, so a 13 MiB agent needs roughly
// 385 s and died at 300 s having pulled 10 MiB, from the control-plane source
// as well as the upstream one. It is not an egress problem, it is an uplink.
//
// approvalApplyTaskTimeoutSec gives an agent update 600 s, and the steps after
// the download (digest check, install, restart, health wait) are seconds on any
// node. 480 s spends the download budget that already exists and still leaves
// two minutes of headroom, so a hung source fails inside the task rather than
// at the lease. Raising it further means raising the task timeout, which cannot
// go past ten minutes on any agent: from v0.3.10-alpha.1 the agent clamps a
// larger value to 600 s (node-agent c8de23e), and older agents treat it as out
// of range and fall back to their 30 s default.
//
// A plan with a fallback URL makes two attempts, and two full 480 s attempts
// cannot fit in 600 s. So the 480 s is a budget for the download as a whole:
// the control-plane attempt runs exactly as before, and the fallback gets what
// that attempt left. The failure the fallback exists for is a connect timeout
// (2026-10-04, a gomami node whose agent reaches the control plane through a
// relay the task cannot use), which spends 20 s and leaves 460 s, more than
// the slowest uplink on the fleet needs. The source walk of a plan made now
// (agentUpdateWalkStep) divides the same budget between its sources instead.
//
// The plan an operator approves states these limits, so it reads them from
// here rather than repeating the numbers: the 300 s total stayed in the plan
// text for a month after the script moved to 480 s.
const (
	agentFetchConnectSec   = "20"
	agentFetchBudgetSec    = "480"
	agentFetchCurlTimeouts = " --connect-timeout " + agentFetchConnectSec + " --max-time " + agentFetchBudgetSec
	agentFetchWgetTimeouts = " --timeout=" + agentFetchConnectSec + " --tries=2"

	// The task lease, as the control-plane fetch presents it and no other
	// fetch ever does.
	agentFetchCurlLease = " -H \"" + agentTaskIDHeader + ": $LATTICE_TASK_ID\"" +
		" -H \"" + agentTaskLeaseHeader + ": $LATTICE_TASK_LEASE_ID\""
	agentFetchWgetLease = " --header=\"" + agentTaskIDHeader + ": $LATTICE_TASK_ID\"" +
		" --header=\"" + agentTaskLeaseHeader + ": $LATTICE_TASK_LEASE_ID\""
)

// A download that does not finish inside one budget is kept and continued by
// the next attempt. The budget cannot grow (see above), and on 2026-10-17 four
// nodes at 15 to 18 KB/s needed 800 to 950 s for the 14 MB agent: each attempt
// pulled 7 to 9 MB and the next started from byte zero again. Kept, two
// attempts finish it.
//
// agentUpdatePartialPrefix names the kept file. It lives beside the installed
// binary, in the directory the script already writes the new binary and its
// backup into, and the pinned digest completes the name. The digest is
// validated as 64 lowercase hex characters before any script renders, so
// nothing a caller supplies can steer the path.
//
// The plan states the behaviour, reading the name and the budget from here.
const (
	agentUpdatePartialPrefix  = ".lattice-agent-download-"
	agentUpdateResumePlanLine = "- an interrupted download is kept beside the install path as " + agentUpdatePartialPrefix +
		"<sha256>, readable by root only, and the next attempt continues it instead of starting over, so a node too slow to fetch the binary inside one " +
		agentFetchBudgetSec + " s budget finishes it over successive attempts; the finished file is held to the pinned digest and deleted if it fails, and kept downloads for any other digest are removed first"
)

// agentUpdateFallbackURLLine declares the fallback URL for a plan that has one
// and nothing for a plan that does not, so an approval planned before the
// fallback existed renders the script it was approved with.
func agentUpdateFallbackURLLine(fallbackURL string) string {
	if fallbackURL == "" {
		return ""
	}
	return "FALLBACK_URL=" + shellQuote(fallbackURL) + "\n"
}

// agentUpdateDownloadStep renders the fetch the approved plan chose. An upstream
// plan, and a control-plane plan without a fallback, get a single download
// command. A control-plane plan with a fallback gets the same control-plane
// command and, only if it fails, one fetch of the fallback URL in the upstream
// form. The task lease is presented only on the control-plane form: attaching
// it to an upstream release URL would hand a live server credential to a third
// party.
func agentUpdateDownloadStep(source string, withFallback bool) string {
	curl := "curl -fsSL --proto '=https' --tlsv1.2" + agentFetchCurlTimeouts + " -o \"$CANDIDATE\" \"$URL\""
	wget := "wget --https-only -q" + agentFetchWgetTimeouts + " -O \"$CANDIDATE\" \"$URL\""
	if source == agentBinarySourceControlPlane {
		// No redirect following on the credentialed fetch. curl only strips the
		// standard Authorization header across a cross-host redirect, never a
		// custom -H, and wget strips nothing, so a 3xx from anything in front of
		// the control plane would forward a live task lease to whatever it
		// points at. A single self-hosted digest-pinned object never needs a
		// redirect, so refusing them costs nothing and makes "the lease goes
		// only to this control plane" a property of the script rather than of
		// the current proxy configuration. The upstream branch keeps following
		// redirects, because release assets legitimately land on CDN storage,
		// and it carries no credential.
		curl = "curl -fsS --proto '=https' --tlsv1.2" + agentFetchCurlTimeouts + agentFetchCurlLease + " -o \"$CANDIDATE\" \"$URL\""
		wget = "wget --https-only -q --max-redirect=0" + agentFetchWgetTimeouts + agentFetchWgetLease + " -O \"$CANDIDATE\" \"$URL\""
		if withFallback {
			return agentUpdateDownloadWithFallback(curl, wget)
		}
	}
	return "if command -v curl >/dev/null 2>&1; then\n" +
		"  " + curl + "\n" +
		"elif command -v wget >/dev/null 2>&1; then\n" +
		"  " + wget + "\n" +
		"else\n" +
		"  echo 'lattice agent update: curl or wget is required' >&2\n" +
		"  exit 1\n" +
		"fi\n"
}

// agentUpdateDownloadWithFallback wraps the credentialed control-plane fetch so
// that a failure tries FALLBACK_URL once. The fallback is the plain upstream
// form: it follows release redirects and never carries the lease headers. A
// partial control-plane file is removed first, and the digest check after this
// step applies to whichever download produced the file. curl gives the
// fallback the part of the download budget the first attempt did not use;
// wget has no total time limit (not on the upstream path today either), so
// its fallback keeps the per-operation timeouts. A failed fallback exits with
// the fetch's own status under set -e, as a failed single download does.
//
// The clock only sizes the fallback, so it must never stop a download: a
// missing date or one without %s reads as 0, and an unreadable or backwards
// clock gives the fallback the budget less one connect timeout, which is what
// the connect failure it exists for leaves. The fallback may not follow a
// redirect off HTTPS; --proto already refuses that, and --proto-redir says so
// on the command itself.
func agentUpdateDownloadWithFallback(controlPlaneCurl, controlPlaneWget string) string {
	fallbackCurl := "curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout " + agentFetchConnectSec +
		" --max-time \"$FETCH_LEFT\" -o \"$CANDIDATE\" \"$FALLBACK_URL\""
	fallbackWget := "wget --https-only -q" + agentFetchWgetTimeouts + " -O \"$CANDIDATE\" \"$FALLBACK_URL\""
	unknownLeft := "FETCH_LEFT=$((" + agentFetchBudgetSec + " - " + agentFetchConnectSec + "))"
	return "FETCH_START=$(date +%s 2>/dev/null || echo 0)\n" +
		"if command -v curl >/dev/null 2>&1; then\n" +
		"  if ! " + controlPlaneCurl + "; then\n" +
		"    FETCH_NOW=$(date +%s 2>/dev/null || echo 0)\n" +
		"    case \"$FETCH_START:$FETCH_NOW\" in\n" +
		"      0:*|*:0|:*|*:|*[!0-9:]*) " + unknownLeft + " ;;\n" +
		"      *) FETCH_LEFT=$((" + agentFetchBudgetSec + " - ($FETCH_NOW - $FETCH_START))) ;;\n" +
		"    esac\n" +
		"    if [ \"$FETCH_LEFT\" -gt " + agentFetchBudgetSec + " ]; then " + unknownLeft + "; fi\n" +
		"    rm -f \"$CANDIDATE\"\n" +
		"    if [ \"$FETCH_LEFT\" -lt " + agentFetchConnectSec + " ]; then\n" +
		"      echo \"lattice agent update: control-plane download failed with ${FETCH_LEFT}s of the " + agentFetchBudgetSec + " s download budget left; not falling back to $FALLBACK_URL\" >&2\n" +
		"      exit 1\n" +
		"    fi\n" +
		"    echo \"lattice agent update: control-plane download failed; falling back to the release URL $FALLBACK_URL with ${FETCH_LEFT}s left\" >&2\n" +
		"    " + fallbackCurl + "\n" +
		"  fi\n" +
		"elif command -v wget >/dev/null 2>&1; then\n" +
		"  if ! " + controlPlaneWget + "; then\n" +
		"    rm -f \"$CANDIDATE\"\n" +
		"    echo \"lattice agent update: control-plane download failed; falling back to the release URL $FALLBACK_URL\" >&2\n" +
		"    " + fallbackWget + "\n" +
		"  fi\n" +
		"else\n" +
		"  echo 'lattice agent update: curl or wget is required' >&2\n" +
		"  exit 1\n" +
		"fi\n"
}

// agentUpdateCandidateStep says where the download lands. A plan without
// resume gets the per-task temp directory, removed on exit, that it was
// approved with. A plan with resume gets a file beside the install path named
// by the pinned digest, which outlives the task so a later attempt can
// continue it, and kept files for any other digest are removed first so the
// directory holds at most one.
//
// A kept file is trusted as far as the directory it lives in, which holds the
// binary root runs: anyone who can write there can already replace the agent
// itself. Even so, a kept file is continued only when it is a regular file,
// not a symlink, owned by the user the script runs as. Anything else at that
// name is removed and the download starts over, and so does everything on a
// shell whose test lacks -O. The bytes need no trust: the digest check after
// the download decides.
func agentUpdateCandidateStep(resume bool) string {
	if !resume {
		return "WORK=$(mktemp -d \"${TMPDIR:-/tmp}/lattice-agent-update.XXXXXX\")\n" +
			"cleanup() { rm -rf \"$WORK\"; }\n" +
			"trap cleanup EXIT\n" +
			"CANDIDATE=\"$WORK/lattice-agent\"\n"
	}
	return "PARTIAL_DIR=$(dirname \"$TARGET\")\n" +
		"mkdir -p \"$PARTIAL_DIR\"\n" +
		"CANDIDATE=\"$PARTIAL_DIR/" + agentUpdatePartialPrefix + "$EXPECT_SHA\"\n" +
		"for KEPT in \"$PARTIAL_DIR\"/" + agentUpdatePartialPrefix + "*; do\n" +
		"  if [ \"$KEPT\" != \"$CANDIDATE\" ]; then rm -rf \"$KEPT\"; fi\n" +
		"done\n" +
		"if [ -f \"$CANDIDATE\" ] && [ ! -L \"$CANDIDATE\" ] && [ -O \"$CANDIDATE\" ]; then\n" +
		"  chmod 0600 \"$CANDIDATE\"\n" +
		"  echo \"lattice agent update: continuing the download an earlier attempt kept in $CANDIDATE ($(wc -c <\"$CANDIDATE\") bytes)\"\n" +
		"else\n" +
		"  rm -rf \"$CANDIDATE\"\n" +
		"fi\n"
}

// agentUpdateFetchStep renders the download an approval was planned with.
func agentUpdateFetchStep(source string, withFallback, resume bool) string {
	if !resume {
		return agentUpdateDownloadStep(source, withFallback)
	}
	return agentUpdateResumableDownloadStep(source, withFallback)
}

// agentUpdateResumableDownloadStep is agentUpdateDownloadStep for a plan that
// resumes. Each fetch continues the kept file from where it ends: curl -C -
// and wget -c ask for the rest with a Range header, and leave a complete file
// alone when the server answers 416. The commands are otherwise the ones
// agentUpdateDownloadStep renders: the same timeouts, the lease only on the
// control-plane fetch and no redirect following there, and the fallback in
// the plain upstream form within what is left of the budget.
//
// A failed fetch leaves what it received for the next attempt, and the
// fallback continues the control-plane partial instead of discarding it. The
// bytes are pinned by digest, so which source sent them does not matter; a
// file spliced from two different binaries fails the digest check after this
// step and is deleted there. The one failure that discards the partial is
// curl's 33, a server that ignored the range: the partial cannot be continued
// from that server, so the next fetch starts over, as it did before resume.
func agentUpdateResumableDownloadStep(source string, withFallback bool) string {
	curl := "curl -fsSL --proto '=https' --tlsv1.2" + agentFetchCurlTimeouts + " -C - -o \"$CANDIDATE\" \"$URL\""
	wget := "wget --https-only -q" + agentFetchWgetTimeouts + " -c -O \"$CANDIDATE\" \"$URL\""
	if source == agentBinarySourceControlPlane {
		curl = "curl -fsS --proto '=https' --tlsv1.2" + agentFetchCurlTimeouts + agentFetchCurlLease + " -C - -o \"$CANDIDATE\" \"$URL\""
		wget = "wget --https-only -q --max-redirect=0" + agentFetchWgetTimeouts + agentFetchWgetLease + " -c -O \"$CANDIDATE\" \"$URL\""
	}
	const dropUnresumable = "  if [ \"$FETCH_STATUS\" = 33 ]; then rm -f \"$CANDIDATE\"; fi\n"
	const keepOrFail = "if [ \"$FETCH_STATUS\" != 0 ]; then\n" +
		"  if [ -s \"$CANDIDATE\" ]; then\n" +
		"    echo \"lattice agent update: download failed; kept the $(wc -c <\"$CANDIDATE\") bytes received so far for the next attempt to continue\" >&2\n" +
		"  fi\n" +
		"  exit \"$FETCH_STATUS\"\n" +
		"fi\n"
	if source != agentBinarySourceControlPlane || !withFallback {
		return "FETCH_STATUS=0\n" +
			"if command -v curl >/dev/null 2>&1; then\n" +
			"  " + curl + " || FETCH_STATUS=$?\n" +
			dropUnresumable +
			"elif command -v wget >/dev/null 2>&1; then\n" +
			"  " + wget + " || FETCH_STATUS=$?\n" +
			"else\n" +
			"  echo 'lattice agent update: curl or wget is required' >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			keepOrFail
	}
	fallbackCurl := "curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout " + agentFetchConnectSec +
		" --max-time \"$FETCH_LEFT\" -C - -o \"$CANDIDATE\" \"$FALLBACK_URL\""
	fallbackWget := "wget --https-only -q" + agentFetchWgetTimeouts + " -c -O \"$CANDIDATE\" \"$FALLBACK_URL\""
	unknownLeft := "FETCH_LEFT=$((" + agentFetchBudgetSec + " - " + agentFetchConnectSec + "))"
	return "FETCH_STATUS=0\n" +
		"FETCH_START=$(date +%s 2>/dev/null || echo 0)\n" +
		"if command -v curl >/dev/null 2>&1; then\n" +
		"  " + curl + " || FETCH_STATUS=$?\n" +
		dropUnresumable +
		"  if [ \"$FETCH_STATUS\" != 0 ]; then\n" +
		"    FETCH_NOW=$(date +%s 2>/dev/null || echo 0)\n" +
		"    case \"$FETCH_START:$FETCH_NOW\" in\n" +
		"      0:*|*:0|:*|*:|*[!0-9:]*) " + unknownLeft + " ;;\n" +
		"      *) FETCH_LEFT=$((" + agentFetchBudgetSec + " - ($FETCH_NOW - $FETCH_START))) ;;\n" +
		"    esac\n" +
		"    if [ \"$FETCH_LEFT\" -gt " + agentFetchBudgetSec + " ]; then " + unknownLeft + "; fi\n" +
		"    if [ \"$FETCH_LEFT\" -lt " + agentFetchConnectSec + " ]; then\n" +
		"      echo \"lattice agent update: control-plane download failed with ${FETCH_LEFT}s of the " + agentFetchBudgetSec + " s download budget left; not falling back to $FALLBACK_URL\" >&2\n" +
		"      FETCH_STATUS=1\n" +
		"    else\n" +
		"      echo \"lattice agent update: control-plane download failed; falling back to the release URL $FALLBACK_URL with ${FETCH_LEFT}s left\" >&2\n" +
		"      FETCH_STATUS=0\n" +
		"      " + fallbackCurl + " || FETCH_STATUS=$?\n" +
		"    " + dropUnresumable +
		"    fi\n" +
		"  fi\n" +
		"elif command -v wget >/dev/null 2>&1; then\n" +
		"  " + wget + " || FETCH_STATUS=$?\n" +
		"  if [ \"$FETCH_STATUS\" != 0 ]; then\n" +
		"    echo \"lattice agent update: control-plane download failed; falling back to the release URL $FALLBACK_URL\" >&2\n" +
		"    FETCH_STATUS=0\n" +
		"    " + fallbackWget + " || FETCH_STATUS=$?\n" +
		"  fi\n" +
		"else\n" +
		"  echo 'lattice agent update: curl or wget is required' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		keepOrFail
}

// agentUpdateDigestMismatchStep fails the task when the downloaded bytes are
// not the pinned ones. With resume it also deletes them: a kept file that
// fails the digest was spliced or corrupted, and continuing it can only fail
// again.
func agentUpdateDigestMismatchStep(resume bool) string {
	if !resume {
		return "if [ \"$ACTUAL_SHA\" != \"$EXPECT_SHA\" ]; then\n" +
			"  echo \"lattice agent update: sha256 mismatch expected=$EXPECT_SHA actual=$ACTUAL_SHA\" >&2\n" +
			"  exit 1\n" +
			"fi\n"
	}
	return "if [ \"$ACTUAL_SHA\" != \"$EXPECT_SHA\" ]; then\n" +
		"  rm -f \"$CANDIDATE\"\n" +
		"  echo \"lattice agent update: sha256 mismatch expected=$EXPECT_SHA actual=$ACTUAL_SHA; deleted the download so the next attempt starts over\" >&2\n" +
		"  exit 1\n" +
		"fi\n"
}

// agentUpdateVerifiedModeStep makes the verified download executable so its
// version can be checked. A kept download sits beside the install path rather
// than in a private temp directory, so it stays root-only: the installed copy
// gets its own 0755 from install.
func agentUpdateVerifiedModeStep(resume bool) string {
	if !resume {
		return "chmod 0755 \"$CANDIDATE\"\n"
	}
	return "chmod 0700 \"$CANDIDATE\"\n"
}

// agentUpdateInstalledStep removes the kept download once its copy is in
// place. Until then it stays: a verified file that a later step failed on is
// finished in one request by the next attempt.
func agentUpdateInstalledStep(resume bool) string {
	if !resume {
		return ""
	}
	return "rm -f \"$CANDIDATE\"\n"
}

func (s *Server) handleAgentUpdateTaskResult(r *http.Request, approval model.Approval, result model.TaskResult) error {
	payload, err := agentUpdatePayloadFromApproval(approval)
	if err != nil {
		return err
	}
	// The node's own report may already have confirmed this update: the
	// result is posted by the agent the update replaces, and when that post
	// loses the race against the new agent's first hello the approval is
	// applied before its task result lands. A result cannot un-apply what the
	// node has proven, so it is recorded as a task result and nothing else.
	summary, fetch, hasFetch := s.agentUpdateFetchRecord(approval, payload, result)
	if approval.Status == model.ApprovalApplied {
		return s.recordAgentUpdateFetch(r, approval, payload, summary, fetch, hasFetch)
	}
	succeeded := result.Error == "" && result.ExitCode == 0
	var status, reason, lastError, action, decision string
	if succeeded {
		reason = agentUpdateAwaitingConfirmationReason(payload.TargetVersion)
		lastError = reason
		status, action, decision = model.ApprovalApproved, "agent.update.awaiting_confirmation", "allow"
	} else {
		lastError = taskFailureSummary(result)
		// An execution failure is not a decision: return the approval to
		// pending with the failure reason attached, so the operator can fix the
		// cause and re-approve the exact same plan. Marking it rejected burned
		// the review and left no retry path (2026-08-12 fleet rollout: 20
		// nodes failed on the rlimit and read as "rejected" in the UI).
		reason = "execution failed: " + lastError
		status, action, decision = model.ApprovalPending, "agent.update.failed", "deny"
	}
	// Same race, other order: the heartbeat can apply the approval between
	// the status read above and this write. Leave an applied row alone.
	_, written, err := s.store.MutateApproval(approval.ID, func(current *model.Approval) bool {
		if current.Status == model.ApprovalApplied {
			return false
		}
		current.Status = status
		current.Reason = reason
		current.UpdatedAt = time.Now().UTC()
		return true
	})
	if err != nil {
		return err
	}
	if !written {
		return s.recordAgentUpdateFetch(r, approval, payload, summary, fetch, hasFetch)
	}
	// The policy takes this result's last_error and, when the walk printed
	// one, its fetch record. Only those fields are written, under the store
	// lock: once the approval reads approved, the node's report can apply it
	// and write the applied version at any moment, and a whole policy read
	// before that would put the old version back. A success the report has
	// already confirmed for this approval keeps the cleared error rather
	// than "awaiting confirmation". A missing policy is created, as before.
	var fetchRecord *model.AgentUpdateFetch
	if hasFetch {
		fetchRecord = &fetch
	}
	if _, err := s.writeAgentUpdateResult(payload.NodeID, approval, true, fetchRecord, func(policy *model.AgentUpdatePolicy) {
		if succeeded && policy.LastAppliedVersion == payload.TargetVersion && !policy.LastAppliedAt.Before(approval.CreatedAt) {
			return
		}
		policy.LastError = lastError
	}); err != nil {
		return err
	}
	ev := model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   approval.NodeID,
		Action:   action,
		Decision: decision,
		Metadata: map[string]string{"target_version": payload.TargetVersion, "approval_id": approval.ID},
	}
	// What each source delivered, from the line the walk prints last. It is
	// kept for success and failure alike: a slow download that finished is
	// the measurement the next change to the sources needs.
	if hasFetch {
		ev.Metadata["fetch"] = summary
	}
	if decision == "deny" {
		ev.Reason = lastError
	}
	s.recordRequestAudit(r, ev)
	return nil
}

// recordAgentUpdateFetch keeps the fetch summary of a result that arrives
// after the node's own report already applied its approval. Those are often
// the slow downloads that finished, the measurement the summary exists for.
// The policy takes last_fetch alone; a policy deleted meanwhile is not
// re-created for it, and the audit records the line either way.
func (s *Server) recordAgentUpdateFetch(r *http.Request, approval model.Approval, payload agentUpdatePayload, summary string, fetch model.AgentUpdateFetch, ok bool) error {
	if !ok {
		return nil
	}
	if _, err := s.writeAgentUpdateResult(payload.NodeID, approval, false, &fetch, nil); err != nil {
		return err
	}
	s.recordRequestAudit(r, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   approval.NodeID,
		Action:   "agent.update.fetch",
		Decision: "observe",
		Metadata: map[string]string{"target_version": payload.TargetVersion, "approval_id": approval.ID, "fetch": summary},
	})
	return nil
}

// writeAgentUpdateResult writes what one task result tells a node's policy,
// field by field under the store lock: set, when given, and fetch as
// last_fetch, when given and not older than the record the policy holds.
//
// Older means planned earlier. The agent keeps results in a durable outbox
// and can deliver one after a restart, so the result of an older approval
// can land after a newer approval's; arrival order cannot decide. Within one
// approval it can: an attempt's result must land before the approval
// returns to pending and runs again. The record's approval is looked up
// before the lock is taken, so the write is made only if the policy still
// holds that record then.
func (s *Server) writeAgentUpdateResult(nodeID string, approval model.Approval, create bool, fetch *model.AgentUpdateFetch, set func(policy *model.AgentUpdatePolicy)) (bool, error) {
	var seen string
	if fetch != nil {
		if current, ok := s.store.AgentUpdatePolicy(nodeID); ok && current.LastFetch != nil {
			seen = current.LastFetch.ApprovalID
			if seen != approval.ID {
				if prior, ok := s.store.Approval(seen); ok && prior.CreatedAt.After(approval.CreatedAt) {
					fetch = nil
				}
			}
		}
	}
	return s.store.MutateAgentUpdatePolicy(nodeID, create, func(policy *model.AgentUpdatePolicy) bool {
		changed := false
		if set != nil {
			set(policy)
			changed = true
		}
		if fetch != nil {
			held := ""
			if policy.LastFetch != nil {
				held = policy.LastFetch.ApprovalID
			}
			if held == seen || held == approval.ID {
				policy.LastFetch = fetch
				changed = true
			}
		}
		return changed
	})
}

// agentUpdateFetchRecord reads the fetch summary out of a task result: the
// line the audit keeps, and the record the policy keeps as last_fetch, stamped
// with the approval, its target and when the control plane received it.
func (s *Server) agentUpdateFetchRecord(approval model.Approval, payload agentUpdatePayload, result model.TaskResult) (string, model.AgentUpdateFetch, bool) {
	summary, fetch, ok := parseAgentFetchSummary(result.Stderr)
	if !ok {
		return "", model.AgentUpdateFetch{}, false
	}
	fetch.ApprovalID = approval.ID
	fetch.TargetVersion = payload.TargetVersion
	fetch.At = s.now().UTC()
	return summary, fetch, true
}

func agentUpdateAwaitingConfirmationReason(targetVersion string) string {
	targetVersion = strings.TrimSpace(targetVersion)
	if targetVersion == "" {
		return agentUpdateAwaitingPrefix
	}
	return agentUpdateAwaitingPrefix + ": " + targetVersion
}

func isAgentUpdateAwaitingConfirmation(approval model.Approval) bool {
	return approval.Plugin == agentUpdatePlugin &&
		approval.Status == model.ApprovalApproved &&
		strings.HasPrefix(strings.TrimSpace(approval.Reason), agentUpdateAwaitingPrefix)
}

// agentUpdateConfirmedReason is what an approval carries once the node's own
// report, not the apply task, proved the update took. It keeps the upgrade
// title in front so the applied list still reads "from -> to (node)".
func agentUpdateConfirmedReason(plan, version string) string {
	return agentUpdateDisplayReason(plan) + "; confirmed by the node's report: agent version " + strings.TrimSpace(version)
}

// agentUpdateConfirmedByReport decides whether a version the node reported
// proves that an approved update took.
//
// The apply task's result is posted by the agent the update replaces, and the
// restart that follows can cut that post short, so the result is evidence the
// control plane may never get. The node's report is evidence it always gets.
// Two shapes count. An approval already awaiting confirmation needs only the
// target version to arrive. One with no result at all is confirmed by the
// version change itself, but only when this approval's apply task was
// dispatched to the node: the plan froze the version the node ran when it was
// made, the node took the task, and it now runs the target. Without a
// dispatched task the version proves nothing about this approval. An operator
// can approve without queuing the apply, and the node can reach the target
// through another approval or a manual upgrade; marking that approval applied
// would assert in the store and the audit log that something it authorized
// ran when nothing did. A plan whose current and target are the same (a
// forced reinstall) cannot be told apart from nothing having happened, so it
// keeps waiting for its task result.
func agentUpdateConfirmedByReport(approval model.Approval, payload agentUpdatePayload, reported string, taskDispatched bool) bool {
	if approval.Plugin != agentUpdatePlugin || approval.Status != model.ApprovalApproved {
		return false
	}
	reported = strings.TrimSpace(reported)
	if reported == "" || payload.TargetVersion != reported {
		return false
	}
	if isAgentUpdateAwaitingConfirmation(approval) {
		return true
	}
	return taskDispatched && strings.TrimSpace(payload.CurrentVersion) != payload.TargetVersion
}

// agentUpdateTaskDispatched reports whether an apply task for this approval
// was handed to the node: a task row bound to the approval that the node
// leased, or that has already left the queue. A task still queued was never
// delivered, and no task at all means the approval was approved without
// queuing its apply, so neither counts as the node having run this plan.
func (s *Server) agentUpdateTaskDispatched(approvalID, nodeID string) bool {
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return false
	}
	for _, task := range s.store.Tasks() {
		if task.ApprovalID != approvalID {
			continue
		}
		if lease, ok := task.TargetLeases[nodeID]; ok && lease.LeaseID != "" {
			return true
		}
		if task.LeasedBy == nodeID && task.LeaseID != "" {
			return true
		}
		switch task.Status {
		case model.TaskLeased, model.TaskFinished, model.TaskFailed:
			return true
		}
	}
	return false
}

// confirmAgentUpdateApproval marks one approved update applied when the node's
// reported version proves it. It reports whether it did.
func (s *Server) confirmAgentUpdateApproval(r *http.Request, approval model.Approval, reported string, seenAt time.Time) (bool, error) {
	payload, err := agentUpdatePayloadFromApproval(approval)
	if err != nil {
		return false, nil
	}
	if !agentUpdateConfirmedByReport(approval, payload, reported, s.agentUpdateTaskDispatched(approval.ID, approval.NodeID)) {
		return false, nil
	}
	if seenAt.IsZero() {
		seenAt = s.now()
	}
	seenAt = seenAt.UTC()
	reason := agentUpdateConfirmedReason(approval.Plan, payload.TargetVersion)
	// Re-check under the store lock: the listing's staleness sweep and both
	// agent report handlers can reach this row at the same time, and only the
	// first transition out of "approved" may win.
	_, written, err := s.store.MutateApproval(approval.ID, func(current *model.Approval) bool {
		if current.Status != model.ApprovalApproved {
			return false
		}
		current.Status = model.ApprovalApplied
		current.Reason = reason
		current.UpdatedAt = seenAt
		return true
	})
	if err != nil || !written {
		return false, err
	}
	policy, ok := s.store.AgentUpdatePolicy(approval.NodeID)
	if !ok {
		policy = model.AgentUpdatePolicy{NodeID: approval.NodeID}
	}
	policy.LastAppliedVersion = payload.TargetVersion
	policy.LastAppliedAt = seenAt
	policy.LastError = ""
	if err := s.store.UpsertAgentUpdatePolicy(policy); err != nil {
		return true, err
	}
	s.recordRequestAudit(r, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   approval.NodeID,
		Action:   "agent.update.applied",
		Decision: "allow",
		Reason:   reason,
		Metadata: map[string]string{"target_version": payload.TargetVersion, "approval_id": approval.ID},
	})
	return true, nil
}

// reconcileAgentUpdateHeartbeat runs on every hello and metrics report and
// confirms the node's approved updates from the version it reports.
func (s *Server) reconcileAgentUpdateHeartbeat(r *http.Request, nodeID, version string, seenAt time.Time) error {
	nodeID = strings.TrimSpace(nodeID)
	version = strings.TrimSpace(version)
	if nodeID == "" || version == "" {
		return nil
	}
	for _, approval := range s.store.Approvals() {
		if approval.NodeID != nodeID || approval.Plugin != agentUpdatePlugin || approval.Status != model.ApprovalApproved {
			continue
		}
		if _, err := s.confirmAgentUpdateApproval(r, approval, version, seenAt); err != nil {
			return err
		}
	}
	return nil
}
