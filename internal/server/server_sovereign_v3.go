package server

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/cloudservices"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

const (
	correlationIDHeader = "X-Lattice-Correlation-ID"
)

type sovereignRegistry struct {
	mu       sync.Mutex
	byServer map[*Server]*sovereignRuntime
}

type sovereignRuntime struct {
	backupMu    sync.Mutex
	witnessPriv ed25519.PrivateKey
	witnessPub  ed25519.PublicKey
	activeLease *model.WitnessMaintenanceLease
}

var sovereignState = sovereignRegistry{
	byServer: map[*Server]*sovereignRuntime{},
}

func correlationIDFromRequest(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get(correlationIDHeader))
	if raw != "" && sdkid.IsCanonical(raw, sdkid.PrefixCorrelation) {
		return raw
	}
	return requestIDFromRequest(r)
}

func (s *Server) sovereignRuntime() *sovereignRuntime {
	sovereignState.mu.Lock()
	defer sovereignState.mu.Unlock()
	rt, ok := sovereignState.byServer[s]
	if ok {
		return rt
	}
	var seed []byte
	var active *model.WitnessMaintenanceLease
	if rawEnv := strings.TrimSpace(os.Getenv("LATTICE_WITNESS_LEASE_SEED")); rawEnv != "" {
		if decoded, err := base64.StdEncoding.DecodeString(rawEnv); err == nil && len(decoded) == ed25519.SeedSize {
			seed = decoded
		}
	}
	if s.store != nil {
		storedSeed, storedLease, _ := s.store.EnsureWitnessLeaseState(func() string {
			buf := make([]byte, ed25519.SeedSize)
			_, _ = rand.Read(buf)
			return base64.StdEncoding.EncodeToString(buf)
		})
		if len(seed) != ed25519.SeedSize {
			if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(storedSeed)); err == nil && len(decoded) == ed25519.SeedSize {
				seed = decoded
			}
		}
		if storedLease != nil && time.Now().UTC().Before(storedLease.ExpiresAt) {
			active = storedLease
		}
	}
	if len(seed) != ed25519.SeedSize {
		seed = make([]byte, ed25519.SeedSize)
		_, _ = rand.Read(seed)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	rt = &sovereignRuntime{
		witnessPriv: priv,
		witnessPub:  pub,
		activeLease: active,
	}
	sovereignState.byServer[s] = rt
	return rt
}

func (s *Server) fallbackServerURLs() []string {
	raw := strings.TrimSpace(os.Getenv("LATTICE_FALLBACK_SERVERS"))
	if raw == "" {
		return nil
	}
	var urls []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			urls = append(urls, part)
		}
	}
	return urls
}

// BlastRadiusAssessment reports whether a ChangeSet risks simultaneous lockout
// across witness, control-plane, or sole-gateway pillars.
type BlastRadiusAssessment struct {
	TotalNodes         int      `json:"total_nodes"`
	TouchesWitness     bool     `json:"touches_witness"`
	TouchesControl     bool     `json:"touches_control"`
	TouchesSoleGateway bool     `json:"touches_sole_gateway"`
	RequiresBreakGlass bool     `json:"requires_break_glass"`
	CanaryRequired     bool     `json:"canary_required"`
	PillarNodes        []string `json:"pillar_nodes,omitempty"`
	BreakGlassReasons  []string `json:"break_glass_reasons,omitempty"`
}

func (s *Server) registerSovereignV3Routes(mux graph.RouteMux) {
	// Wave 0: Online crash-consistent hot backup, Heartbeat dead-man switch, Witness maintenance lease
	mux.HandleFunc("/api/system/backup", s.withAuth("", s.handleSystemOnlineBackup))
	mux.HandleFunc("/api/monitors/heartbeat/ping", s.withAuth("", s.handleHeartbeatMonitorPing))
	mux.HandleFunc("/api/notify/witness/maintenance-lease", s.withAuth("notify:admin", s.handleWitnessMaintenanceLease))

	// Wave 1: Node identity rekey + aliases, BlastRadiusGuard + ChangeSet, Correlation timeline, Spend & Renewals
	mux.HandleFunc("/api/nodes/rekey", s.withAuth("node:admin", s.handleNodesRekey))
	mux.HandleFunc("/api/nodes/aliases", s.withAuth("node:read", s.handleNodeAliases))
	mux.HandleFunc("/api/nodes/reachability", s.withAuth("", s.handleNodeReachability))
	mux.HandleFunc("/api/nodes/identity", s.withAuth("node:admin", s.handleNodeIdentity))
	mux.HandleFunc("/api/changesets", s.withAuth("", s.handleChangeSets))
	mux.HandleFunc("/api/changesets/approve", s.withAuth("network:apply", s.handleChangeSetApprove))
	mux.HandleFunc("/api/correlations/", s.withAuth("audit:read", s.handleCorrelationTimeline))
	mux.HandleFunc("/api/inventory/declared-expiries", s.withAuth("", s.handleDeclaredExpiries))
	mux.HandleFunc("/api/inventory/declared-expiries/delete", s.withAuth("inventory:admin", s.handleDeleteDeclaredExpiry))
	mux.HandleFunc("/api/inventory/renewals", s.withAuth("", s.handleRenewalReceipts))
	mux.HandleFunc("/api/inventory/spend-summary", s.withAuth("inventory:read", s.handleSpendSummary))

	// Wave 2: Live console release metadata & plugin hot-reload
	mux.HandleFunc("/api/system/console-release", s.withAuth("node:read", s.handleConsoleRelease))
	mux.HandleFunc("/api/plugins/reload", s.withAuth("plugin:admin", s.handlePluginsHotReload))

	// Wave 3: Sovereign Cloud Services (Workloads, Managed Databases, Published Routes, WireGuard Mesh v3)
	mux.HandleFunc("/api/cloud/overview", s.withAuth("node:read", s.handleCloudOverview))
	mux.HandleFunc("/api/cloud/workloads", s.withAuth("", s.handleCloudWorkloads))
	mux.HandleFunc("/api/cloud/workloads/delete", s.withAuth("workload:admin", s.handleDeleteCloudWorkload))
	mux.HandleFunc("/api/cloud/discover", s.withAuth("", s.handleCloudDiscover))
	mux.HandleFunc("/api/cloud/adopt", s.withAuth("workload:admin", s.handleCloudAdopt))
	mux.HandleFunc("/api/nodes/assessment", s.withAuth("", s.handleNodeAssessment))
	mux.HandleFunc("/api/dns/discover", s.withAuth("dns:admin", s.handleDNSDiscover))
	mux.HandleFunc("/api/network/lines/topology", s.withAuth("proxy:read", s.handleNetworkLinesTopology))
	mux.HandleFunc("/api/cloud/databases", s.withAuth("", s.handleCloudDatabases))
	mux.HandleFunc("/api/cloud/databases/delete", s.withAuth("workload:admin", s.handleDeleteCloudDatabase))
	mux.HandleFunc("/api/cloud/routes", s.withAuth("", s.handleCloudRoutes))
	mux.HandleFunc("/api/cloud/routes/delete", s.withAuth("workload:admin", s.handleDeleteCloudRoute))
	mux.HandleFunc("/api/wireguard/networks", s.withAuth("", s.handleWGNetworks))
	mux.HandleFunc("/api/wireguard/external-peers", s.withAuth("", s.handleWGExternalPeers))
	mux.HandleFunc("/api/wireguard/external-peers/delete", s.withAuth("wireguard:admin", s.handleDeleteWGExternalPeer))
}

func (s *Server) requireBreakGlassStepUpAuthority(w http.ResponseWriter, p principal, grantID, action, scope string) bool {
	refuse := func(code, message, reason string) bool {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   action,
			Scope:    scope,
			Decision: "deny",
			Reason:   reason,
		})
		writeError(w, http.StatusForbidden, apiError(code, message))
		return false
	}
	if p.viaBearer {
		if p.TokenID != "" && p.TokenTier == model.TokenTierBreakGlass && rbac.HoldsExplicitScope(p.Scopes, scope) && !principalHasNodeRestriction(p) {
			return true
		}
		return refuse(apiErrorStepUpRequired, fmt.Sprintf("%s requires an interactive full-administrator session with second-factor step-up (or an explicit break_glass token carrying %s)", action, scope), "non-session or non-break-glass principal")
	}
	if p.ActorID == "" || p.sessionID == "" || !rbac.HoldsExplicitScope(p.Scopes, "*") || principalHasNodeRestriction(p) {
		return refuse(apiErrorStepUpRequired, fmt.Sprintf("%s requires an unrestricted full administrator session", action), "principal is not an unrestricted full administrator")
	}
	if !s.stepUpGrantHeld(p, strings.TrimSpace(grantID)) {
		return refuse(apiErrorStepUpRequired, "second-factor step-up required", "missing or expired second-factor step-up")
	}
	return true
}

// --- Wave 0: Online Hot Backup Bundle ---

type backupBundleManifest struct {
	SchemaVersion string            `json:"schema_version"`
	CreatedAt     time.Time         `json:"created_at"`
	ServerVersion string            `json:"server_version"`
	Files         map[string]string `json:"files_sha256"`
}

func sha256FileStream(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- caller passes server-owned temp snapshot path
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) handleSystemOnlineBackup(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "system.backup.online", "backup:admin") {
		return
	}
	var req struct {
		StepUpGrant string `json:"step_up_grant,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if !s.requireBreakGlassStepUpAuthority(w, p, req.StepUpGrant, "system.backup.online", "backup:admin") {
		return
	}

	rt := s.sovereignRuntime()
	if !rt.backupMu.TryLock() {
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusTooManyRequests, apiError(model.APIErrorRateLimited, "an online backup is already in progress"))
		return
	}
	defer rt.backupMu.Unlock()

	tmpDir, err := os.MkdirTemp("", "lattice-online-backup-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	defer os.RemoveAll(tmpDir)

	ctx := r.Context()
	// HTTP backups never include master.key: encrypted state and key material stay separated.
	if _, err := s.store.WriteOnlineBackupDirWithOptions(tmpDir, false); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("snapshot state: %w", err))
		return
	}
	if s.logStore != nil {
		f, err := os.OpenFile(filepath.Join(tmpDir, "logs.db"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed filename inside MkdirTemp
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		_, snapErr := s.logStore.WriteSnapshot(f)
		closeErr := f.Close()
		if snapErr != nil || closeErr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("snapshot logs.db: %v", errors.Join(snapErr, closeErr)))
			return
		}
	}
	if s.selfmon != nil && s.selfmon.db != nil {
		f, err := os.OpenFile(filepath.Join(tmpDir, "metrics.db"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed filename inside MkdirTemp
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		_, snapErr := s.selfmon.db.WriteSnapshot(f)
		closeErr := f.Close()
		if snapErr != nil || closeErr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("snapshot metrics.db: %v", errors.Join(snapErr, closeErr)))
			return
		}
	}
	if s.graphStore != nil {
		if err := s.graphStore.VacuumInto(ctx, filepath.Join(tmpDir, "graph.db")); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("snapshot graph.db: %w", err))
			return
		}
	}
	if s.traceStore != nil {
		if err := s.traceStore.VacuumInto(ctx, filepath.Join(tmpDir, "trace.db")); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("snapshot trace.db: %w", err))
			return
		}
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	manifest := backupBundleManifest{
		SchemaVersion: "backup.v3",
		CreatedAt:     s.now().UTC(),
		ServerVersion: s.build.ServerVersion,
		Files:         map[string]string{},
	}
	var archiveNames []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		sum, err := sha256FileStream(filepath.Join(tmpDir, ent.Name()))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		manifest.Files[ent.Name()] = sum
		archiveNames = append(archiveNames, ent.Name())
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "MANIFEST.json"), manifestRaw, 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	archiveNames = append(archiveNames, "MANIFEST.json")
	sort.Strings(archiveNames)

	archivePath := filepath.Join(tmpDir, "bundle.tar.gz")
	archiveOut, err := os.OpenFile(archivePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed filename inside MkdirTemp
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	gz := gzip.NewWriter(archiveOut)
	tw := tar.NewWriter(gz)
	for _, name := range archiveNames {
		fpath := filepath.Join(tmpDir, name)
		info, err := os.Stat(fpath)
		if err != nil {
			_ = archiveOut.Close()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("stat backup entry %s: %w", name, err))
			return
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			_ = archiveOut.Close()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("tar header %s: %w", name, err))
			return
		}
		hdr.Name = name
		if err := tw.WriteHeader(hdr); err != nil {
			_ = archiveOut.Close()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("write tar header %s: %w", name, err))
			return
		}
		f, err := os.Open(fpath) // #nosec G304 -- verified snapshot entry inside MkdirTemp
		if err != nil {
			_ = archiveOut.Close()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("open backup entry %s: %w", name, err))
			return
		}
		_, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil {
			_ = archiveOut.Close()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("archive %s: %v", name, errors.Join(copyErr, closeErr)))
			return
		}
	}
	if err := errors.Join(tw.Close(), gz.Close(), archiveOut.Sync(), archiveOut.Close()); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("finalize backup archive: %w", err))
		return
	}

	readArchive, err := os.Open(archivePath) // #nosec G304 -- fixed filename inside MkdirTemp
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	defer readArchive.Close()

	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "system.backup.online",
		Scope:    "backup:admin",
		Decision: "allow",
		Metadata: map[string]string{"files": fmt.Sprintf("%d", len(manifest.Files))},
	})

	stamp := manifest.CreatedAt.Format("20060102T150405Z")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="lattice-backup-%s.tar.gz"`, stamp))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, readArchive)
}

// --- Wave 0: Heartbeat Dead-Man's Switch Monitors ---

func (s *Server) handleHeartbeatMonitorPing(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	monitorID := strings.TrimSpace(r.URL.Query().Get("monitor_id"))
	if monitorID == "" {
		var body struct {
			MonitorID string `json:"monitor_id"`
		}
		if !decodeClientJSON(w, r, &body) {
			return
		}
		monitorID = strings.TrimSpace(body.MonitorID)
	}
	if monitorID == "" {
		writeError(w, http.StatusBadRequest, errors.New("monitor_id is required"))
		return
	}
	mon, ok := s.store.Monitor(monitorID)
	if !ok || mon.Type != model.MonitorTypeHeartbeat {
		writeError(w, http.StatusNotFound, errors.New("heartbeat monitor not found"))
		return
	}
	if len(mon.NodeIDs) > 0 {
		for _, nid := range mon.NodeIDs {
			if !rbac.Allows(p.Principal, "monitor:admin", nid) && !rbac.Allows(p.Principal, "notify:send", nid) {
				writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
				return
			}
		}
	} else {
		if principalHasNodeRestriction(p) {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "fleet-wide heartbeat monitor requires unrestricted scope"))
			return
		}
		if !rbac.Allows(p.Principal, "monitor:admin", "") && !rbac.Allows(p.Principal, "notify:send", "") {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
	}
	now := s.now()
	res := model.MonitorResult{
		MonitorID: mon.ID,
		Success:   true,
		LatencyMs: 0,
		At:        now,
	}
	out, err := s.store.AddMonitorResult(res)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if out.Stored() {
		s.notifyMonitorTransition("", res, out.PriorFailStreak)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "monitor_id": mon.ID, "at": now})
}

func (s *Server) evaluateHeartbeatMonitors(now time.Time) {
	for _, mon := range s.store.Monitors() {
		if mon.Type != model.MonitorTypeHeartbeat || !mon.Enabled {
			continue
		}
		grace := time.Duration(mon.IntervalSec*2) * time.Second
		if grace < 2*time.Minute {
			grace = 2 * time.Minute
		}
		latest, hasPrior, err := s.store.MonitorLatest(mon.ID, "")
		if err != nil {
			continue
		}
		ref := mon.CreatedAt
		if hasPrior {
			ref = latest.At
		}
		if ref.IsZero() || now.Sub(ref) <= grace {
			continue
		}
		if hasPrior && !latest.Success && now.Sub(latest.At) < time.Duration(mon.IntervalSec)*time.Second {
			continue
		}
		failRes := model.MonitorResult{
			MonitorID: mon.ID,
			Success:   false,
			Error:     fmt.Sprintf("heartbeat missed dead-man window (%s)", grace),
			At:        now,
		}
		out, err := s.store.AddMonitorResult(failRes)
		if err == nil && out.Stored() {
			s.notifyMonitorTransition("", failRes, out.PriorFailStreak)
		}
	}
}

// --- Wave 0: Signed Witness Maintenance Lease ---

func (s *Server) handleWitnessMaintenanceLease(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "notify.witness.lease", "notify:admin") {
		return
	}
	var req struct {
		DurationMinutes int    `json:"duration_minutes"`
		Reason          string `json:"reason"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.DurationMinutes <= 0 || req.DurationMinutes > 30 {
		writeError(w, http.StatusBadRequest, errors.New("duration_minutes must be between 1 and 30"))
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len(reason) > 256 || strings.ContainsAny(reason, "\r\n") {
		writeError(w, http.StatusBadRequest, errors.New("reason must be a single line between 1 and 256 bytes"))
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	rt := s.sovereignRuntime()
	lease := model.WitnessMaintenanceLease{
		ID:            sdkid.New(sdkid.PrefixMaintenance),
		Reason:        reason,
		CorrelationID: p.CorrelationID,
		IssuedAt:      now,
		ExpiresAt:     now.Add(time.Duration(req.DurationMinutes) * time.Minute),
		KeyID:         hex.EncodeToString(rt.witnessPub[:8]),
	}
	payload := fmt.Sprintf("LATTICE-WITNESS-LEASE-V1\n%s\n%d\n%d\n%s",
		lease.ID, lease.IssuedAt.Unix(), lease.ExpiresAt.Unix(), lease.Reason)
	sig := ed25519.Sign(rt.witnessPriv, []byte(payload))
	lease.SignatureEd25519 = base64.StdEncoding.EncodeToString(sig)

	sovereignState.mu.Lock()
	leaseCopy := lease
	rt.activeLease = &leaseCopy
	sovereignState.mu.Unlock()
	if s.store != nil {
		_ = s.store.SetActiveWitnessLease(&lease)
	}

	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "notify.witness.maintenance_lease",
		Scope:    "notify:admin",
		Decision: "allow",
		Metadata: map[string]string{
			"lease_id":   lease.ID,
			"expires_at": lease.ExpiresAt.Format(time.RFC3339),
			"reason":     reason,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"lease":         lease,
		"public_key":    base64.StdEncoding.EncodeToString(rt.witnessPub),
		"signed_string": payload,
	})
}

func (s *Server) activeWitnessMaintenanceLease(now time.Time) *model.WitnessMaintenanceLease {
	rt := s.sovereignRuntime()
	sovereignState.mu.Lock()
	defer sovereignState.mu.Unlock()
	if rt.activeLease == nil || !now.Before(rt.activeLease.ExpiresAt) {
		return nil
	}
	cp := *rt.activeLease
	return &cp
}

// --- Wave 1: Node Canonical Identity, Rekey & Reachability ---

func (s *Server) handleNodesRekey(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "node.rekey", "node:admin") {
		return
	}
	var req struct {
		OldID        string `json:"old_id,omitempty"`
		NewID        string `json:"new_id,omitempty"`
		AllMalformed bool   `json:"all_malformed,omitempty"`
		Dry          bool   `json:"dry_run,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.Dry {
		var pending []string
		for _, n := range s.store.Nodes() {
			if !sdkid.ValidNodeID(n.ID) {
				pending = append(pending, n.ID)
			}
		}
		sort.Strings(pending)
		writeJSON(w, http.StatusOK, map[string]any{
			"dry_run":               true,
			"malformed_node_ids":    pending,
			"malformed_nodes_count": len(pending),
		})
		return
	}

	if strings.TrimSpace(req.OldID) == "" && !req.AllMalformed {
		writeError(w, http.StatusBadRequest, errors.New("specify old_id or set all_malformed:true"))
		return
	}

	remapped := map[string]string{}
	var err error
	if strings.TrimSpace(req.OldID) != "" {
		newID := strings.TrimSpace(req.NewID)
		if newID == "" {
			newID = sdkid.New(sdkid.PrefixNode)
		}
		res, rerr := s.store.RekeyNode(req.OldID, newID)
		err = rerr
		if err == nil {
			remapped[res.OldID] = res.NewID
		}
	} else {
		results, rerr := s.store.RekeyMalformedNodes()
		err = rerr
		for _, res := range results {
			remapped[res.OldID] = res.NewID
		}
	}

	if len(remapped) > 0 {
		if s.graphStore != nil {
			for oldID := range remapped {
				_ = s.graphStore.DeleteNodeCascade(r.Context(), oldID)
			}
			invalidateGraphProjectCache(s.graphStore)
			s.projectNodesToGraph()
		}
		s.invalidateLineReadModel()
		s.resyncCheckDefinitions("node")

		remappedJSON, _ := json.Marshal(remapped)
		decision := "allow"
		reason := ""
		if err != nil {
			decision = "partial"
			reason = err.Error()
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "node.rekey",
			Scope:    "node:admin",
			Decision: decision,
			Reason:   reason,
			Metadata: map[string]string{
				"remapped_count": fmt.Sprintf("%d", len(remapped)),
				"remapped":       string(remappedJSON),
			},
		})
	} else if err == nil {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "node.rekey",
			Scope:    "node:admin",
			Decision: "allow",
			Metadata: map[string]string{"remapped_count": "0"},
		})
	}

	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"remapped": remapped,
		"aliases":  s.store.NodeAliases(),
	})
}

func (s *Server) handleNodeAliases(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if principalHasNodeRestriction(p) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "aliases are fleet-wide"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"aliases": s.store.NodeAliases(),
	})
}

func (s *Server) handleNodeReachability(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
			return
		}
		resolvedID := s.store.ResolveNodeID(nodeID)
		if !s.requireNodeScope(w, p, "node:read", resolvedID) {
			return
		}
		n, ok := s.store.Node(resolvedID)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":      n.ID,
			"reachability": n.Reachability,
		})
	case http.MethodPost:
		var req struct {
			NodeID       string                 `json:"node_id"`
			Reachability model.NodeReachability `json:"reachability"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
			return
		}
		resolvedID := s.store.ResolveNodeID(req.NodeID)
		if !s.requireNodeScope(w, p, "node:admin", resolvedID) {
			return
		}
		updated, ok, err := s.store.UpdateNodeReachability(resolvedID, &req.Reachability)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		invalidateGraphProjectCache(s.graphStore)
		s.invalidateLineReadModel()
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   updated.ID,
			Action:   "node.reachability.update",
			Scope:    "node:admin",
			Decision: "allow",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"node_id":      updated.ID,
			"reachability": updated.Reachability,
		})
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleNodeIdentity(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID              string            `json:"node_id"`
		DisplayName         string            `json:"display_name"`
		Slug                string            `json:"slug"`
		Lifecycle           string            `json:"lifecycle,omitempty"`
		ConnectivityProfile string            `json:"connectivity_profile,omitempty"`
		Labels              map[string]string `json:"labels"`
		PillarRoles         []string          `json:"pillar_roles"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	resolvedID := s.store.ResolveNodeID(req.NodeID)
	if !s.requireNodeScope(w, p, "node:admin", resolvedID) {
		return
	}
	updated, ok, err := s.store.UpdateNodeIdentityFields(
		resolvedID, req.DisplayName, req.Slug, req.Lifecycle, req.ConnectivityProfile, req.Labels, req.PillarRoles,
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	invalidateGraphProjectCache(s.graphStore)
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   updated.ID,
		Action:   "node.identity.update",
		Scope:    "node:admin",
		Decision: "allow",
	})
	writeJSON(w, http.StatusOK, s.toNodeView(updated))
}

// --- Wave 1: BlastRadiusGuard & ChangeSet Transaction Engine ---

func (s *Server) evaluateBlastRadius(targetNodes []string) BlastRadiusAssessment {
	summary := BlastRadiusAssessment{
		TotalNodes: len(targetNodes),
	}
	targetSet := map[string]bool{}
	for _, nid := range targetNodes {
		resolved := s.store.ResolveNodeID(nid)
		targetSet[resolved] = true
	}
	allNodes := s.store.Nodes()
	var onlineGateways, targetedGateways int
	for _, n := range allNodes {
		isGateway := n.Role == "relay" || n.Role == "gateway" || slices.Contains(n.PillarRoles, model.PillarRoleAppIngress) || slices.Contains(n.PillarRoles, model.PillarRoleEdgeGateway)
		if isGateway && n.Online {
			onlineGateways++
		}
		if !targetSet[n.ID] {
			continue
		}
		if isGateway {
			targetedGateways++
		}
		if slices.Contains(n.PillarRoles, "witness") || s.hasActiveWitnessOnNode(n.ID) {
			summary.TouchesWitness = true
			summary.PillarNodes = append(summary.PillarNodes, n.ID)
			summary.BreakGlassReasons = append(summary.BreakGlassReasons, fmt.Sprintf("node %s hosts an active control-plane witness", n.ID))
		}
		if slices.Contains(n.PillarRoles, "control-plane") || strings.EqualFold(n.Role, "control-plane") {
			summary.TouchesControl = true
			summary.PillarNodes = append(summary.PillarNodes, n.ID)
			summary.BreakGlassReasons = append(summary.BreakGlassReasons, fmt.Sprintf("node %s is marked control-plane", n.ID))
		}
	}
	if onlineGateways > 0 && targetedGateways >= onlineGateways {
		summary.TouchesSoleGateway = true
		summary.BreakGlassReasons = append(summary.BreakGlassReasons, "changeset targets all online ingress/relay gateways simultaneously")
	}
	if summary.TotalNodes > 5 {
		summary.CanaryRequired = true
	}
	if summary.TouchesWitness || summary.TouchesControl || summary.TouchesSoleGateway {
		summary.RequiresBreakGlass = true
		summary.CanaryRequired = true
	}
	return summary
}

func (s *Server) hasActiveWitnessOnNode(nodeID string) bool {
	if _, ok := s.witnessReportFor(nodeID); ok {
		return true
	}
	if applied, ok := latestAppliedWitness(s.store.Approvals(), nodeID); ok && applied.Action == witnessConfigureAction {
		return true
	}
	return false
}

func computeChangeSetDigest(cs model.ChangeSet) string {
	payload := fmt.Sprintf("LATTICE-CHANGESET-V3\nkind=%s\ntargets=%s\npriv=%s\ninterp=%s\nartifact=%s\nscript=%s\nrollback=%s\n",
		cs.Kind,
		strings.Join(cs.Targets, ","),
		cs.Privilege,
		cs.Interpreter,
		cs.ArtifactSHA256,
		cs.Script,
		cs.RollbackScript,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func sanitizeChangeSetView(cs model.ChangeSet) model.ChangeSet {
	cs.Script = ""
	cs.RollbackScript = ""
	return cs
}

func (s *Server) handleChangeSets(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if principalHasNodeRestriction(p) {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "changesets listing requires unrestricted network:plan or audit:read"))
			return
		}
		if !rbac.Allows(p.Principal, "network:plan", "") && !rbac.Allows(p.Principal, "audit:read", "") {
			s.requireScope(w, p, "audit:read")
			return
		}
		all := s.store.ChangeSets()
		for i := range all {
			all[i] = sanitizeChangeSetView(all[i])
		}
		writeJSON(w, http.StatusOK, all)
	case http.MethodPost:
		if !rbac.Allows(p.Principal, "network:plan", "") && !rbac.Allows(p.Principal, "changeset:plan", "") {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		var body struct {
			Name           string   `json:"name"`
			Description    string   `json:"description,omitempty"`
			Targets        []string `json:"targets"`
			CanaryCount    int      `json:"canary_count,omitempty"`
			WaveSize       int      `json:"wave_size,omitempty"`
			Kind           string   `json:"kind,omitempty"`
			Privilege      string   `json:"privilege,omitempty"`
			Interpreter    string   `json:"interpreter,omitempty"`
			Script         string   `json:"script,omitempty"`
			ArtifactSHA256 string   `json:"artifact_sha256,omitempty"`
			RollbackMode   string   `json:"rollback_mode,omitempty"`
			RollbackScript string   `json:"rollback_script,omitempty"`
			TimeoutSec     int      `json:"timeout_sec,omitempty"`
		}
		if !decodeClientJSON(w, r, &body) {
			return
		}
		body.Name = strings.TrimSpace(body.Name)
		if body.Name == "" || len(body.Targets) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("name and at least one target node are required"))
			return
		}
		var resolvedTargets []string
		seenNodes := map[string]bool{}
		for _, rawNID := range body.Targets {
			nid := s.store.ResolveNodeID(strings.TrimSpace(rawNID))
			if nid == "" {
				continue
			}
			if _, ok := s.store.Node(nid); !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("unknown node %q", rawNID))
				return
			}
			if !s.requireNodeScope(w, p, "network:plan", nid) {
				return
			}
			if !seenNodes[nid] {
				seenNodes[nid] = true
				resolvedTargets = append(resolvedTargets, nid)
			}
		}
		if len(resolvedTargets) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("at least one valid target node is required"))
			return
		}
		corrID := p.CorrelationID
		if !sdkid.IsCanonical(corrID, sdkid.PrefixCorrelation) {
			corrID = sdkid.New(sdkid.PrefixCorrelation)
		}
		cs := model.ChangeSet{
			ID:             sdkid.New(sdkid.PrefixChangeSet),
			CorrelationID:  corrID,
			Name:           body.Name,
			Description:    strings.TrimSpace(body.Description),
			Targets:        resolvedTargets,
			CanaryCount:    body.CanaryCount,
			WaveSize:       body.WaveSize,
			Kind:           strings.TrimSpace(body.Kind),
			Privilege:      strings.TrimSpace(body.Privilege),
			Interpreter:    strings.TrimSpace(body.Interpreter),
			Script:         body.Script,
			ArtifactSHA256: strings.TrimSpace(body.ArtifactSHA256),
			RollbackMode:   strings.TrimSpace(body.RollbackMode),
			RollbackScript: body.RollbackScript,
			TimeoutSec:     body.TimeoutSec,
			Status:         "proposed",
			ActorID:        p.ActorID,
		}
		if cs.Kind == "" {
			cs.Kind = "script"
		}
		if cs.Interpreter == "" {
			cs.Interpreter = "sh"
		}
		if cs.RollbackMode == "" {
			cs.RollbackMode = "exit_trap_watchdog"
		}
		cs.PlanSHA256 = computeChangeSetDigest(cs)

		blast := s.evaluateBlastRadius(resolvedTargets)
		if blast.CanaryRequired && cs.CanaryCount <= 0 {
			cs.CanaryCount = 1
		}
		saved, err := s.store.UpsertChangeSet(cs)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:            id.New("audit"),
			Action:        "changeset.create",
			Scope:         "network:plan",
			Decision:      "allow",
			CorrelationID: corrID,
			Metadata:      map[string]string{"changeset_id": saved.ID, "plan_sha256": saved.PlanSHA256},
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"changeset":    saved,
			"blast_radius": blast,
		})
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleChangeSetApprove(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ChangeSetID string `json:"changeset_id"`
		PlanSHA256  string `json:"plan_sha256"`
		StepUpGrant string `json:"step_up_grant,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	cs, ok := s.store.ChangeSet(strings.TrimSpace(req.ChangeSetID))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("changeset not found"))
		return
	}
	if cs.Status != "proposed" {
		writeError(w, http.StatusConflict, fmt.Errorf("changeset status is %q (want proposed)", cs.Status))
		return
	}
	if strings.TrimSpace(req.PlanSHA256) == "" || strings.TrimSpace(req.PlanSHA256) != cs.PlanSHA256 {
		writeError(w, http.StatusConflict, errors.New("plan_sha256 is required and must match the proposed changeset digest"))
		return
	}
	for _, nid := range cs.Targets {
		if !s.requireNodeScope(w, p, "network:apply", nid) {
			return
		}
		if !s.requireNodeScope(w, p, "node:admin", nid) {
			return
		}
	}
	blast := s.evaluateBlastRadius(cs.Targets)
	if blast.RequiresBreakGlass {
		if !s.requireBreakGlassStepUpAuthority(w, p, req.StepUpGrant, "changeset.approve", "network:apply") {
			return
		}
	}
	cs.Status = "approved"
	cs.ApprovedBy = p.ActorID
	saved, err := s.store.UpsertChangeSet(cs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:            id.New("audit"),
		Action:        "changeset.approve",
		Scope:         "network:apply",
		Decision:      "allow",
		CorrelationID: saved.CorrelationID,
		Metadata:      map[string]string{"changeset_id": saved.ID, "plan_sha256": saved.PlanSHA256},
	})
	writeJSON(w, http.StatusOK, sanitizeChangeSetView(saved))
}

// --- Wave 1: Correlation ID Unified Timeline ---

func (s *Server) handleCorrelationTimeline(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if principalHasNodeRestriction(p) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "correlation timeline requires unrestricted audit:read"))
		return
	}
	corrID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/correlations/"))
	if corrID == "" {
		writeError(w, http.StatusBadRequest, errors.New("correlation id is required"))
		return
	}

	audits := make([]model.AuditEvent, 0, 32)
	scanned := 0
	visible := auditVisibility(p)
	if err := s.store.ScanAuditEventsDesc(func(ev model.AuditEvent) bool {
		scanned++
		if ev.CorrelationID == corrID && visible(ev) {
			audits = append(audits, ev)
		}
		return len(audits) < 500 && scanned < auditScanCap
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	var approvals []approvalView
	for _, ap := range s.store.Approvals() {
		if ap.CorrelationID == corrID && s.approvalVisibleToPrincipal(p, ap) {
			view := s.approvalViewFor(ap)
			view.Plan = ""
			approvals = append(approvals, view)
		}
	}
	var tasks []taskView
	if rbac.Allows(p.Principal, "task:read", "") {
		for _, tk := range s.store.Tasks() {
			if tk.CorrelationID == corrID {
				tasks = append(tasks, s.toTaskView(tk))
			}
		}
	}
	var changeSets []model.ChangeSet
	for _, cs := range s.store.ChangeSets() {
		if cs.CorrelationID == corrID {
			changeSets = append(changeSets, sanitizeChangeSetView(cs))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"correlation_id": corrID,
		"changesets":     changeSets,
		"approvals":      approvals,
		"tasks":          tasks,
		"audit_events":   audits,
	})
}

// --- Wave 1: Declared Expiries, Renewal Receipts & Spend Projection ---

func (s *Server) handleDeclaredExpiries(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "inventory:read") {
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.DeclaredExpiryItem{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.DeclaredExpiryItems())
	case http.MethodPost:
		if !s.requireScope(w, p, "inventory:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "inventory.declared_expiry.upsert", "inventory:admin") {
			return
		}
		var item model.DeclaredExpiryItem
		if !decodeClientJSON(w, r, &item) {
			return
		}
		item.Name = strings.TrimSpace(item.Name)
		item.Category = strings.TrimSpace(item.Category)
		if item.Name == "" || item.ExpiresAt.IsZero() {
			writeError(w, http.StatusBadRequest, errors.New("name and expires_at are required"))
			return
		}
		if item.Category == "" {
			item.Category = "domain"
		}
		saved, err := s.store.UpsertDeclaredExpiryItem(item)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "inventory.declared_expiry.upsert",
			Scope:    "inventory:admin",
			Decision: "allow",
			Metadata: map[string]string{"id": saved.ID, "name": saved.Name},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteDeclaredExpiry(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "inventory.declared_expiry.delete", "inventory:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.ID)
	if err := s.store.DeleteDeclaredExpiryItem(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "inventory.declared_expiry.delete",
		Scope:    "inventory:admin",
		Decision: "allow",
		Metadata: map[string]string{"id": targetID},
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRenewalReceipts(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "inventory:read") {
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.RenewalReceipt{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.RenewalReceipts())
	case http.MethodPost:
		if !s.requireScope(w, p, "inventory:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "inventory.renewal_receipt.record", "inventory:admin") {
			return
		}
		var rc model.RenewalReceipt
		if !decodeClientJSON(w, r, &rc) {
			return
		}
		if strings.TrimSpace(rc.SubjectID) == "" || rc.NewExpiryDate.IsZero() {
			writeError(w, http.StatusBadRequest, errors.New("subject_id and new_expiry_date are required"))
			return
		}
		rc.ActorID = p.ActorID
		rc.Currency = model.NormalizeCurrency(rc.Currency)
		saved, err := s.store.RecordRenewalReceipt(rc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "inventory.renewal_receipt.record",
			Scope:    "inventory:admin",
			Decision: "allow",
			Metadata: map[string]string{"receipt_id": saved.ID, "subject_id": saved.SubjectID},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleSpendSummary(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if principalHasNodeRestriction(p) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "spend summary is fleet-wide"))
		return
	}
	monthlyByCurrency := map[string]int64{}
	annualByCurrency := map[string]int64{}
	byVendor := map[string]map[string]int64{}

	var freeCount, unconfiguredCount int
	profileNodeIDs := map[string]bool{}
	for _, mp := range s.store.MachineProfiles() {
		profileNodeIDs[mp.NodeID] = true
		if mp.BillingMode == model.BillingModeFree {
			freeCount++
			continue
		}
		monthly, annual, cur, ok := machineRecurringSpendCents(mp)
		if !ok {
			if mp.BillingMode != model.BillingModeOneTime && mp.PriceCents == 0 {
				unconfiguredCount++
			}
			continue
		}
		annualByCurrency[cur] += annual
		monthlyByCurrency[cur] += monthly

		vendor := mp.Vendor
		if vendor == "" {
			vendor = "unspecified"
		}
		if byVendor[vendor] == nil {
			byVendor[vendor] = map[string]int64{}
		}
		byVendor[vendor][cur] += annual
	}
	for _, n := range s.store.Nodes() {
		if !profileNodeIDs[n.ID] {
			unconfiguredCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"monthly_cents_by_currency": monthlyByCurrency,
		"annual_cents_by_currency":  annualByCurrency,
		"annual_by_vendor":          byVendor,
		"free_count":                freeCount,
		"unconfigured_count":        unconfiguredCount,
	})
}

// machineRecurringSpendCents computes a recurring MachineProfile's normalized
// monthly and annual spend in minor units, matching Inventory's cycle divisors
// (1, 3, 6, 12, 24, 36 months; custom_days via 365.25/12). One-time purchases
// (empty RenewalCycle) and incomplete renewal setups return ok=false.
func machineRecurringSpendCents(mp model.MachineProfile) (monthlyCents, annualCents int64, currency string, ok bool) {
	if mp.BillingMode == model.BillingModeFree || mp.BillingMode == model.BillingModeOneTime {
		return 0, 0, "", false
	}
	if mp.PriceCents <= 0 {
		return 0, 0, "", false
	}
	cycle := strings.ToLower(strings.TrimSpace(mp.RenewalCycle))
	if cycle == "" {
		return 0, 0, "", false
	}
	hasIntent := cycle != "" || !mp.NextRenewal.IsZero() || mp.AutoRoll || mp.RemindersEnabled || len(mp.RemindDaysBefore) > 0
	if hasIntent && mp.NextRenewal.IsZero() {
		return 0, 0, "", false
	}
	cur := model.NormalizeCurrency(mp.Currency)
	if cur == "" {
		cur = "USD"
	}
	var monthly float64
	switch cycle {
	case "monthly", "month":
		monthly = float64(mp.PriceCents)
	case "quarterly", "quarter":
		monthly = float64(mp.PriceCents) / 3.0
	case "semiannual":
		monthly = float64(mp.PriceCents) / 6.0
	case "annual", "yearly", "year":
		monthly = float64(mp.PriceCents) / 12.0
	case "biennial":
		monthly = float64(mp.PriceCents) / 24.0
	case "triennial":
		monthly = float64(mp.PriceCents) / 36.0
	case "custom_days":
		if mp.CycleDays <= 0 {
			monthly = float64(mp.PriceCents)
		} else {
			monthly = (float64(mp.PriceCents) * 30.4375) / float64(mp.CycleDays)
		}
	default:
		if mp.CycleDays > 0 {
			monthly = (float64(mp.PriceCents) * 30.4375) / float64(mp.CycleDays)
		} else {
			monthly = float64(mp.PriceCents) / 12.0
		}
	}
	m := int64(monthly + 0.5)
	a := int64(monthly*12.0 + 0.5)
	if m <= 0 {
		return 0, 0, "", false
	}
	return m, a, cur, true
}

// --- Wave 2: Console Release Symlink Metadata & Plugin Status ---

func (s *Server) handleConsoleRelease(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	info := map[string]any{
		"server_version":  s.build.ServerVersion,
		"server_commit":   s.build.ServerCommit,
		"dashboard_ref":   s.build.DashboardRef,
		"dashboard_built": s.build.DashboardBuilt,
	}
	if s.webFS != nil {
		if raw, err := os.ReadFile(filepath.Join(envOrDefault("LATTICE_WEB_ROOT", ""), "release.json")); err == nil {
			var dynamic map[string]any
			if json.Unmarshal(raw, &dynamic) == nil {
				info["live_release"] = dynamic
			}
		}
	}
	writeJSON(w, http.StatusOK, info)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func (s *Server) handlePluginsHotReload(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "plugin.status.inspect", "plugin:admin") {
		return
	}
	var activeIDs []string
	var restarted int
	if s.pluginRuntime != nil {
		for _, pl := range s.plugins.snapshot() {
			inst, ok := s.store.PluginInstallation(pl.Manifest.ID)
			if !ok || inst.Status != model.PluginStatusActive {
				continue
			}
			activeIDs = append(activeIDs, pl.Manifest.ID)
			if _, err := s.pluginRuntime.Start(r.Context(), pl); err == nil {
				restarted++
			}
		}
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "plugin.reload",
		Scope:    "plugin:admin",
		Decision: "allow",
		Metadata: map[string]string{
			"active_plugins": fmt.Sprintf("%d", len(activeIDs)),
			"restarted":      fmt.Sprintf("%d", restarted),
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"active_plugins": activeIDs,
		"restarted":      restarted,
	})
}

// --- Wave 3: Sovereign Cloud Services (Workloads, Databases, Edge Routes, WG v3) ---

func (s *Server) handleCloudOverview(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if principalHasNodeRestriction(p) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "cloud overview is fleet-wide"))
		return
	}
	nodes := s.store.Nodes()
	var totalCores int
	var totalMemBytes, totalDiskBytes uint64
	var onlineCount, natCount int
	for _, n := range nodes {
		if n.Online {
			onlineCount++
		}
		totalCores += n.HostFacts.CPUCores
		totalMemBytes += n.HostFacts.MemoryTotal
		totalDiskBytes += n.Metrics.DiskTotal
		if n.Reachability != nil && (n.Reachability.Mode == model.ReachabilityNATPortMapped || n.Reachability.Mode == model.ReachabilityNATOutboundOnly || n.Reachability.Mode == model.ReachabilityCGNATCellular) {
			natCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"compute": map[string]any{
			"total_nodes":      len(nodes),
			"online_nodes":     onlineCount,
			"nat_nodes":        natCount,
			"total_cpu_cores":  totalCores,
			"total_mem_bytes":  totalMemBytes,
			"total_disk_bytes": totalDiskBytes,
		},
		"services": map[string]any{
			"workloads":         len(s.store.WorkloadUnits()),
			"databases":         len(s.store.ManagedDatabases()),
			"published_routes":  len(s.store.PublishedRoutes()),
			"wg_networks":       len(s.store.WGNetworks()),
			"wg_external_peers": len(s.store.WGExternalPeers("")),
		},
	})
}

func (s *Server) resolvePlacementNode(spec model.PlacementSpec) (string, error) {
	if spec.Mode == model.PlacementPinned || spec.NodeID != "" {
		resolved := s.store.ResolveNodeID(spec.NodeID)
		if _, ok := s.store.Node(resolved); !ok {
			return "", fmt.Errorf("placement node %q not found", spec.NodeID)
		}
		return resolved, nil
	}
	for _, n := range s.store.Nodes() {
		if n.Disabled || !n.Online {
			continue
		}
		if !spec.AllowNATNodes && n.Reachability != nil && n.Reachability.Mode != "" && n.Reachability.Mode != model.ReachabilityDirect {
			continue
		}
		if spec.PillarRole != "" && !slices.Contains(n.PillarRoles, spec.PillarRole) {
			continue
		}
		matched := true
		for k, v := range spec.MatchLabels {
			if n.Labels[k] != v {
				matched = false
				break
			}
		}
		if matched {
			return n.ID, nil
		}
	}
	return "", errors.New("no healthy node satisfies placement constraints")
}

func validateWorkloadSpecBridge(w model.WorkloadUnit) error {
	return cloudservices.ValidateWorkloadSpec(w)
}

func (s *Server) handleCloudWorkloads(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !rbac.Allows(p.Principal, "workload:read", "") && !rbac.Allows(p.Principal, "node:read", "") {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.WorkloadUnit{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.WorkloadUnits())
	case http.MethodPost:
		if !s.requireScope(w, p, "workload:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "cloud.workload.upsert", "workload:admin") {
			return
		}
		var item model.WorkloadUnit
		if !decodeClientJSON(w, r, &item) {
			return
		}
		if err := cloudservices.ValidateWorkloadSpec(item); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		assigned, err := s.resolvePlacementNode(item.Placement)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		item.Placement.NodeID = assigned
		saved, err := s.store.UpsertWorkloadUnit(item)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		invalidateGraphProjectCache(s.graphStore)
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   assigned,
			Action:   "cloud.workload.upsert",
			Scope:    "workload:admin",
			Decision: "allow",
			Metadata: map[string]string{"workload_id": saved.ID, "slug": saved.Slug},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteCloudWorkload(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "cloud.workload.delete", "workload:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.ID)
	if err := s.store.DeleteWorkloadUnit(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	invalidateGraphProjectCache(s.graphStore)
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "cloud.workload.delete",
		Scope:    "workload:admin",
		Decision: "allow",
		Metadata: map[string]string{"workload_id": targetID},
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCloudDatabases(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !rbac.Allows(p.Principal, "workload:read", "") && !rbac.Allows(p.Principal, "node:read", "") {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.ManagedDatabase{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.ManagedDatabases())
	case http.MethodPost:
		if !s.requireScope(w, p, "workload:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "cloud.database.upsert", "workload:admin") {
			return
		}
		var item model.ManagedDatabase
		if !decodeClientJSON(w, r, &item) {
			return
		}
		if err := sdkid.ValidateDisplayName(item.Name); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if item.Slug != "" && !sdkid.ValidSlug(item.Slug) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid database slug %q", item.Slug))
			return
		}
		if item.Engine != "sqlite_litestream" && item.Engine != "postgres_single" {
			writeError(w, http.StatusBadRequest, errors.New("engine must be sqlite_litestream or postgres_single"))
			return
		}
		resolvedNode := s.store.ResolveNodeID(item.NodeID)
		n, ok := s.store.Node(resolvedNode)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Errorf("database node %q not found", item.NodeID))
			return
		}
		if n.HostFacts.FlashStorage {
			writeError(w, http.StatusBadRequest, fmt.Errorf("node %s uses flash storage and refuses stateful database placement", resolvedNode))
			return
		}
		item.NodeID = resolvedNode
		if item.Status == "" {
			item.Status = "provisioning"
		}
		saved, err := s.store.UpsertManagedDatabase(item)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		invalidateGraphProjectCache(s.graphStore)
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   resolvedNode,
			Action:   "cloud.database.upsert",
			Scope:    "workload:admin",
			Decision: "allow",
			Metadata: map[string]string{"database_id": saved.ID, "engine": saved.Engine},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteCloudDatabase(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "cloud.database.delete", "workload:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.ID)
	if err := s.store.DeleteManagedDatabase(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	invalidateGraphProjectCache(s.graphStore)
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "cloud.database.delete",
		Scope:    "workload:admin",
		Decision: "allow",
		Metadata: map[string]string{"database_id": targetID},
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCloudRoutes(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !rbac.Allows(p.Principal, "workload:read", "") && !rbac.Allows(p.Principal, "node:read", "") {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.PublishedRoute{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.PublishedRoutes())
	case http.MethodPost:
		if !s.requireScope(w, p, "workload:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "cloud.route.upsert", "workload:admin") {
			return
		}
		var item model.PublishedRoute
		if !decodeClientJSON(w, r, &item) {
			return
		}
		item.Hostname = strings.ToLower(strings.TrimSpace(item.Hostname))
		if item.IngressMode == "" {
			item.IngressMode = model.IngressModeUnifiedEdge
		}
		if item.PathPrefix == "" {
			item.PathPrefix = "/"
		}
		if err := cloudservices.ValidatePublishedRouteSpec(item); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		saved, err := s.store.UpsertPublishedRoute(item)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		invalidateGraphProjectCache(s.graphStore)
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "cloud.route.upsert",
			Scope:    "workload:admin",
			Decision: "allow",
			Metadata: map[string]string{"route_id": saved.ID, "hostname": saved.Hostname},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteCloudRoute(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "cloud.route.delete", "workload:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.ID)
	if err := s.store.DeletePublishedRoute(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	invalidateGraphProjectCache(s.graphStore)
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "cloud.route.delete",
		Scope:    "workload:admin",
		Decision: "allow",
		Metadata: map[string]string{"route_id": targetID},
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleWGNetworks(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !rbac.Allows(p.Principal, "wireguard:read", "") && !rbac.Allows(p.Principal, "node:read", "") {
			s.requireScope(w, p, "wireguard:read")
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.WGNetwork{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.WGNetworks())
	case http.MethodPost:
		if !s.requireScope(w, p, "wireguard:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "wireguard.network.upsert", "wireguard:admin") {
			return
		}
		var netCfg model.WGNetwork
		if !decodeClientJSON(w, r, &netCfg) {
			return
		}
		if _, err := netip.ParsePrefix(strings.TrimSpace(netCfg.CIDR)); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid cidr %q: %w", netCfg.CIDR, err))
			return
		}
		if netCfg.Name != "" {
			if err := sdkid.ValidateDisplayName(netCfg.Name); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
		}
		if netCfg.ListenPort == 0 {
			netCfg.ListenPort = 51820
		}
		if netCfg.ListenPort < 1 || netCfg.ListenPort > 65535 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid listen_port %d", netCfg.ListenPort))
			return
		}
		saved, err := s.store.UpsertWGNetwork(netCfg)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "wireguard.network.upsert",
			Scope:    "wireguard:admin",
			Decision: "allow",
			Metadata: map[string]string{"network_id": saved.ID, "cidr": saved.CIDR},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleWGExternalPeers(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "wireguard:read") {
			return
		}
		if principalHasNodeRestriction(p) {
			writeJSON(w, http.StatusOK, []model.WGExternalPeer{})
			return
		}
		writeJSON(w, http.StatusOK, s.store.WGExternalPeers(strings.TrimSpace(r.URL.Query().Get("network_id"))))
	case http.MethodPost:
		if !s.requireScope(w, p, "wireguard:admin") {
			return
		}
		if s.refuseConfinedFleetWrite(w, p, "wireguard.external_peer.upsert", "wireguard:admin") {
			return
		}
		var peer model.WGExternalPeer
		if !decodeClientJSON(w, r, &peer) {
			return
		}
		if err := cloudservices.ValidateWGExternalPeerSpec(peer); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		saved, err := s.store.UpsertWGExternalPeer(peer)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "wireguard.external_peer.upsert",
			Scope:    "wireguard:admin",
			Decision: "allow",
			Metadata: map[string]string{"peer_id": saved.ID, "address": saved.Address},
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteWGExternalPeer(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "wireguard.external_peer.delete", "wireguard:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.ID)
	if err := s.store.DeleteWGExternalPeer(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   "wireguard.external_peer.delete",
		Scope:    "wireguard:admin",
		Decision: "allow",
		Metadata: map[string]string{"peer_id": targetID},
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
