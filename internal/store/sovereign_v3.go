package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/audit"
	bolt "go.etcd.io/bbolt"
)

// ResolveNodeID maps an incoming node ID (canonical or legacy alias) to its
// current canonical ID in State.Nodes. Returns raw unchanged when no alias exists.
func (s *Store) ResolveNodeID(raw string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resolveNodeIDLocked(raw)
}

func (s *Store) resolveNodeIDLocked(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, ok := s.state.Nodes[raw]; ok {
		return raw
	}
	if s.state.NodeAliases != nil {
		if target, ok := s.state.NodeAliases[raw]; ok {
			if _, exists := s.state.Nodes[target]; exists {
				return target
			}
		}
	}
	return raw
}

// NodeAliases returns a copy of the legacy-ID -> canonical-ID alias table.
func (s *Store) NodeAliases() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.state.NodeAliases))
	for k, v := range s.state.NodeAliases {
		out[k] = v
	}
	return out
}

// RekeyNodeResult summarizes one atomic online node ID migration.
type RekeyNodeResult struct {
	OldID       string `json:"old_id"`
	NewID       string `json:"new_id"`
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	// IncidentsErr says that the node has its new id and that its incidents and
	// maintenance windows could not be stored under it. They are in memory; a restart before the next write
	// of each reads the old id.
	IncidentsErr error `json:"-"`
}

// RekeyNode atomically migrates a node's primary key from oldID to newID across
// every store map, slice, composite key, and bbolt hot-store record while
// recording NodeAliases[oldID] = newID so connected agents keep authenticating
// seamlessly until they switch to CanonicalNodeID.
func (s *Store) RekeyNode(oldID, newID string) (RekeyNodeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	oldID = strings.TrimSpace(oldID)
	newID = strings.TrimSpace(newID)
	if oldID == "" || newID == "" || oldID == newID {
		return RekeyNodeResult{}, errors.New("distinct non-empty old_id and new_id are required")
	}
	if !sdkid.ValidNodeID(newID) {
		return RekeyNodeResult{}, fmt.Errorf("new node id %q is invalid", newID)
	}
	if _, ok := s.state.Nodes[oldID]; !ok {
		return RekeyNodeResult{}, fmt.Errorf("node %q not found", oldID)
	}
	if _, exists := s.state.Nodes[newID]; exists {
		return RekeyNodeResult{}, fmt.Errorf("target node id %q already exists", newID)
	}

	raw, err := json.Marshal(s.state)
	if err != nil {
		return RekeyNodeResult{}, err
	}
	staged := emptyState()
	if err := json.Unmarshal(raw, &staged); err != nil {
		return RekeyNodeResult{}, err
	}
	staged.ensureMaps()

	moved := staged.Nodes[oldID]
	delete(staged.Nodes, oldID)
	moved.ID = newID
	if strings.TrimSpace(moved.DisplayName) == "" {
		if strings.TrimSpace(moved.Name) != "" {
			moved.DisplayName = moved.Name
		} else {
			moved.DisplayName = oldID
		}
	}
	if strings.TrimSpace(moved.Slug) == "" {
		candidate := sdkid.NormalizeSlug(oldID)
		if candidate == "" {
			candidate = sdkid.NormalizeSlug(moved.Name)
		}
		if candidate != "" && !slugInUseLocked(staged.Nodes, candidate, newID) {
			moved.Slug = candidate
		}
	}
	staged.Nodes[newID] = moved
	if staged.NodeAliases == nil {
		staged.NodeAliases = map[string]string{}
	}
	staged.NodeAliases[oldID] = newID
	// Update any transitive aliases that previously pointed to oldID.
	for alias, target := range staged.NodeAliases {
		if target == oldID {
			staged.NodeAliases[alias] = newID
		}
	}

	replaceSlice := func(in []string) []string {
		for i, v := range in {
			if v == oldID {
				in[i] = newID
			}
		}
		return in
	}

	// Direct node-keyed maps.
	if v, ok := staged.NFTInputs[oldID]; ok {
		delete(staged.NFTInputs, oldID)
		v.NodeID = newID
		if v.ID == oldID {
			v.ID = newID
		}
		staged.NFTInputs[newID] = v
	}
	if v, ok := staged.NetPolicies[oldID]; ok {
		delete(staged.NetPolicies, oldID)
		v.TargetNodeID = newID
		if v.ID == oldID {
			v.ID = newID
		}
		staged.NetPolicies[newID] = v
	}
	for k, np := range staged.NetPolicies {
		changed := false
		for i := range np.Rules {
			if np.Rules[i].Remote.Kind == model.NetRefNode && np.Rules[i].Remote.NodeID == oldID {
				np.Rules[i].Remote.NodeID = newID
				changed = true
			}
		}
		if changed {
			staged.NetPolicies[k] = np
		}
	}
	if v, ok := staged.GuardBindings[oldID]; ok {
		delete(staged.GuardBindings, oldID)
		v.NodeID = newID
		staged.GuardBindings[newID] = v
	}
	if v, ok := staged.GuardRealitySnapshots[oldID]; ok {
		delete(staged.GuardRealitySnapshots, oldID)
		v.Reality.NodeID = newID
		staged.GuardRealitySnapshots[newID] = v
	}
	if v, ok := staged.SingBoxLiveness[oldID]; ok {
		delete(staged.SingBoxLiveness, oldID)
		staged.SingBoxLiveness[newID] = v
	}
	if v, ok := staged.SSHGuardRetirements[oldID]; ok {
		delete(staged.SSHGuardRetirements, oldID)
		v.NodeID = newID
		staged.SSHGuardRetirements[newID] = v
	}
	staged.ServiceLedger = staged.ServiceLedger.rekeyNode(oldID, newID)
	if v, ok := staged.NodeOfflineAlerts[oldID]; ok {
		delete(staged.NodeOfflineAlerts, oldID)
		staged.NodeOfflineAlerts[newID] = v
	}
	if v, ok := staged.AcceptedAgentLevels[oldID]; ok {
		delete(staged.AcceptedAgentLevels, oldID)
		staged.AcceptedAgentLevels[newID] = v
	}
	if v, ok := staged.ReportedAgain[oldID]; ok {
		delete(staged.ReportedAgain, oldID)
		staged.ReportedAgain[newID] = v
	}
	if v, ok := staged.Cutoff.Nodes[oldID]; ok {
		staged.Cutoff = staged.Cutoff.With(oldID, nil).With(newID, &v)
	}
	if v, ok := staged.AgentUpdates[oldID]; ok {
		delete(staged.AgentUpdates, oldID)
		v.NodeID = newID
		staged.AgentUpdates[newID] = v
	}
	if v, ok := staged.ProxyProfiles[oldID]; ok {
		delete(staged.ProxyProfiles, oldID)
		v.NodeID = newID
		staged.ProxyProfiles[newID] = v
	}
	if v, ok := staged.ProxyUsage[oldID]; ok {
		delete(staged.ProxyUsage, oldID)
		v.NodeID = newID
		staged.ProxyUsage[newID] = v
	}

	// Object maps referencing NodeID.
	for k, d := range staged.DDNS {
		if d.NodeID == oldID {
			d.NodeID = newID
			staged.DDNS[k] = d
		}
	}
	for k, mp := range staged.MachineProfiles {
		if mp.NodeID == oldID {
			mp.NodeID = newID
			staged.MachineProfiles[k] = mp
		}
	}
	for k, dep := range staged.DNSDeployments {
		if dep.NodeID == oldID {
			dep.NodeID = newID
			staged.DNSDeployments[k] = dep
		}
	}
	for k, ls := range staged.LogSources {
		if ls.NodeID == oldID {
			ls.NodeID = newID
			staged.LogSources[k] = ls
		}
	}
	for k, ts := range staged.TraceSessions {
		if len(ts.Filter.NodeIDs) > 0 {
			ts.Filter.NodeIDs = replaceSlice(ts.Filter.NodeIDs)
			staged.TraceSessions[k] = ts
		}
	}
	for k, tun := range staged.Tunnels {
		if tun.NodeID == oldID {
			tun.NodeID = newID
			staged.Tunnels[k] = tun
		}
	}
	for k, g := range staged.Groups {
		g.Members = replaceSlice(g.Members)
		if g.LeaderID == oldID {
			g.LeaderID = newID
		}
		staged.Groups[k] = g
	}
	for k, gp := range staged.GroupPolicies {
		if gp.Scope != nil {
			gp.Scope.Nodes = replaceSlice(gp.Scope.Nodes)
			gp.Scope.Exclude = replaceSlice(gp.Scope.Exclude)
		}
		for i := range gp.Rules {
			if gp.Rules[i].Remote.Kind == model.NetRefNode && gp.Rules[i].Remote.NodeID == oldID {
				gp.Rules[i].Remote.NodeID = newID
			}
		}
		staged.GroupPolicies[k] = gp
	}
	for k, sg := range staged.SecurityGroups {
		changed := false
		for i := range sg.Rules {
			if sg.Rules[i].Remote.Kind == model.NetRefNode && sg.Rules[i].Remote.NodeID == oldID {
				sg.Rules[i].Remote.NodeID = newID
				changed = true
			}
		}
		if changed {
			staged.SecurityGroups[k] = sg
		}
	}
	for k, gr := range staged.GeoRouting {
		gr.NodeIDs = replaceSlice(gr.NodeIDs)
		gr.DNSNodeIDs = replaceSlice(gr.DNSNodeIDs)
		staged.GeoRouting[k] = gr
	}
	for k, m := range staged.Monitors {
		m.NodeIDs = replaceSlice(m.NodeIDs)
		m.PausedNodeIDs = replaceSlice(m.PausedNodeIDs)
		if m.TargetNode == oldID {
			m.TargetNode = newID
		}
		staged.Monitors[k] = m
	}
	for k, tok := range staged.Tokens {
		if len(tok.ServerAllowlist) > 0 {
			tok.ServerAllowlist = replaceSlice(tok.ServerAllowlist)
			staged.Tokens[k] = tok
		}
	}
	for k, u := range staged.Users {
		if len(u.ServerAllowlist) > 0 {
			u.ServerAllowlist = replaceSlice(u.ServerAllowlist)
			staged.Users[k] = u
		}
	}
	if sg, has := staged.SecurityGroups["sg-legacy-"+oldID]; has {
		delete(staged.SecurityGroups, "sg-legacy-"+oldID)
		sg.ID = "sg-legacy-" + newID
		staged.SecurityGroups[sg.ID] = sg
	}
	for k, b := range staged.GuardBindings {
		changed := false
		for i := range b.GroupIDs {
			if b.GroupIDs[i] == "sg-legacy-"+oldID {
				b.GroupIDs[i] = "sg-legacy-" + newID
				changed = true
			}
		}
		if changed {
			staged.GuardBindings[k] = b
		}
	}
	for k, wm := range staged.WGMemberships {
		if wm.NodeID == oldID {
			delete(staged.WGMemberships, k)
			wm.NodeID = newID
			staged.WGMemberships[wgMembershipKey(wm.NetworkID, newID)] = wm
		}
	}
	for k, db := range staged.ManagedDatabases {
		if db.NodeID == oldID {
			db.NodeID = newID
			staged.ManagedDatabases[k] = db
		}
	}
	for k, wu := range staged.WorkloadUnits {
		if wu.Placement.NodeID == oldID {
			wu.Placement.NodeID = newID
			staged.WorkloadUnits[k] = wu
		}
	}
	for k, pr := range staged.PublishedRoutes {
		if pr.Placement.NodeID == oldID {
			pr.Placement.NodeID = newID
			staged.PublishedRoutes[k] = pr
		}
	}
	for k, cs := range staged.ChangeSets {
		if len(cs.Targets) > 0 {
			cs.Targets = replaceSlice(cs.Targets)
		}
		if out, has := cs.TargetOutcomes[oldID]; has {
			delete(cs.TargetOutcomes, oldID)
			cs.TargetOutcomes[newID] = out
		}
		staged.ChangeSets[k] = cs
	}
	if staged.Beacon != nil {
		if sid, has := staged.Beacon.SourceIDs[oldID]; has {
			delete(staged.Beacon.SourceIDs, oldID)
			staged.Beacon.SourceIDs[newID] = sid
		}
		if eg, has := staged.Beacon.Egress[oldID]; has {
			delete(staged.Beacon.Egress, oldID)
			staged.Beacon.Egress[newID] = eg
		}
		if bt, has := staged.Beacon.Targets[oldID]; has {
			delete(staged.Beacon.Targets, oldID)
			bt.NodeID = newID
			staged.Beacon.Targets[newID] = bt
		}
		for tid, bt := range staged.Beacon.Targets {
			changed := false
			for i := range bt.Approved {
				if bt.Approved[i].NodeID == oldID {
					bt.Approved[i].NodeID = newID
					changed = true
				}
			}
			if changed {
				staged.Beacon.Targets[tid] = bt
			}
		}
	}
	for k, a := range staged.Approvals {
		if a.NodeID == oldID {
			a.NodeID = newID
		}
		if len(a.Targets) > 0 {
			a.Targets = replaceSlice(a.Targets)
		}
		staged.Approvals[k] = a
	}
	for k, t := range staged.Tasks {
		t.Targets = replaceSlice(t.Targets)
		if t.LeasedBy == oldID {
			t.LeasedBy = newID
		}
		if t.RerunOfNodeID == oldID {
			t.RerunOfNodeID = newID
		}
		if lease, has := t.TargetLeases[oldID]; has {
			delete(t.TargetLeases, oldID)
			t.TargetLeases[newID] = lease
		}
		staged.Tasks[k] = t
	}
	for i := range staged.Results {
		if staged.Results[i].NodeID == oldID {
			staged.Results[i].NodeID = newID
		}
	}
	for k, rec := range staged.TaskResultReceipts {
		if rec.NodeID == oldID {
			delete(staged.TaskResultReceipts, k)
			rec.NodeID = newID
			staged.TaskResultReceipts[taskResultReceiptKey(rec.TaskID, newID)] = rec
		}
	}
	for k, ctx := range staged.TaskExecContexts {
		if ctx.NodeID == oldID {
			delete(staged.TaskExecContexts, k)
			ctx.NodeID = newID
			staged.TaskExecContexts[taskResultReceiptKey(ctx.TaskID, newID)] = ctx
		}
	}
	for k, ts := range staged.TaskTargetStates {
		if ts.NodeID == oldID {
			delete(staged.TaskTargetStates, k)
			ts.NodeID = newID
			staged.TaskTargetStates[taskResultReceiptKey(ts.TaskID, newID)] = ts
		}
	}
	for k, capRec := range staged.NodeCapabilities {
		if capRec.NodeID == oldID {
			delete(staged.NodeCapabilities, k)
			capRec.NodeID = newID
			staged.NodeCapabilities[nodeCapabilityKey(newID, capRec.Capability)] = capRec
		}
	}
	for k, ml := range staged.ManagedLines {
		if ml.NodeID == oldID {
			ml.NodeID = newID
			staged.ManagedLines[k] = ml
		}
	}
	for k, lcd := range staged.LineChainDefinitions {
		if lcd.SourceNodeID == oldID {
			lcd.SourceNodeID = newID
		}
		if lcd.TargetNodeID == oldID {
			lcd.TargetNodeID = newID
		}
		staged.LineChainDefinitions[k] = lcd
	}
	for k, lca := range staged.LineChainAttempts {
		if lca.SourceNodeID == oldID {
			lca.SourceNodeID = newID
		}
		if lca.CandidateTargetNodeID == oldID {
			lca.CandidateTargetNodeID = newID
		}
		staged.LineChainAttempts[k] = lca
	}
	for k, lct := range staged.LineClientTemplates {
		if lct.NodeID == oldID {
			lct.NodeID = newID
			staged.LineClientTemplates[k] = lct
		}
	}

	var updatedKVs []model.KVEntry
	for k, kv := range staged.KV {
		if kv.Bucket == "vpnmeta/lineuuid-owner" && kv.Value == oldID {
			kv.Value = newID
			staged.KV[k] = kv
			updatedKVs = append(updatedKVs, kv)
		}
	}

	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed || err != nil {
		return RekeyNodeResult{}, fmt.Errorf("persist rekeyed state: %w", err)
	}
	s.state = staged
	if s.runtimeBoltHot != nil {
		for _, kv := range updatedKVs {
			_ = s.runtimeBoltHot.PutKV(kv)
		}
		_ = s.runtimeBoltHot.RekeyNodeHotRecords(oldID, newID, moved)
	}
	incidentsErr := s.rekeyIncidentsLocked(oldID, newID)
	if ts, ok := s.metricsPersistedAt[oldID]; ok {
		delete(s.metricsPersistedAt, oldID)
		s.metricsPersistedAt[newID] = ts
	}
	return RekeyNodeResult{
		OldID:        oldID,
		NewID:        newID,
		Slug:         moved.Slug,
		DisplayName:  moved.DisplayName,
		IncidentsErr: incidentsErr,
	}, nil
}

func slugInUseLocked(nodes map[string]model.Node, slug, ignoreID string) bool {
	for id, n := range nodes {
		if id == ignoreID {
			continue
		}
		if strings.EqualFold(n.Slug, slug) {
			return true
		}
	}
	return false
}

// RekeyMalformedNodes scans State.Nodes and atomically rekeys any node whose ID
// fails sdkid.ValidNodeID (for instance "[openjobs-curvtrail]-xz-can-nat") into
// a canonical node_<base32> ID while preserving its display name, normalized
// slug, and NodeAliases entry.
func (s *Store) RekeyMalformedNodes() ([]RekeyNodeResult, error) {
	nodes := s.Nodes()
	var results []RekeyNodeResult
	for _, n := range nodes {
		if sdkid.ValidNodeID(n.ID) {
			continue
		}
		res, err := s.RekeyNode(n.ID, sdkid.New(sdkid.PrefixNode))
		if err != nil {
			return results, err
		}
		results = append(results, res)
	}
	return results, nil
}

// HotBackupSummary reports the files written by Store.WriteOnlineBackupDir.
type HotBackupSummary struct {
	Dir             string    `json:"dir"`
	StateJSONBytes  int64     `json:"state_json_bytes"`
	HotBoltBytes    int64     `json:"hot_bolt_bytes"`
	AuditWALBytes   int64     `json:"audit_wal_bytes"`
	AuditWALRecords int       `json:"audit_wal_records"`
	AuditWALHead    string    `json:"audit_wal_head"`
	TakenAt         time.Time `json:"taken_at"`
}

// WriteOnlineBackupDir captures a crash-consistent, zero-downtime hot snapshot
// of state.json, state-hot.db (via bbolt Tx.WriteTo), audit WAL prefix +
// matching anchor, and optionally master.key (only for trusted local CLI/offline
// calls; HTTP backup endpoints pass includeMasterKey=false so bearer/session
// downloads never exfiltrate raw encryption keys).
func (s *Store) WriteOnlineBackupDir(destDataDir string) (HotBackupSummary, error) {
	return s.WriteOnlineBackupDirWithOptions(destDataDir, true)
}

func (s *Store) WriteOnlineBackupDirWithOptions(destDataDir string, includeMasterKey bool) (HotBackupSummary, error) {
	if strings.TrimSpace(destDataDir) == "" {
		return HotBackupSummary{}, errors.New("destDataDir is required")
	}
	if err := os.MkdirAll(destDataDir, 0o700); err != nil {
		return HotBackupSummary{}, err
	}

	s.mu.Lock()
	s.ensureMaps()
	persist, err := encryptedState(projectedState(s.jsonPersistState()), s.cipher)
	if err != nil {
		s.mu.Unlock()
		return HotBackupSummary{}, fmt.Errorf("encrypt state for backup: %w", err)
	}
	stateBytes, err := json.Marshal(persist)
	if err != nil {
		s.mu.Unlock()
		return HotBackupSummary{}, fmt.Errorf("marshal state for backup: %w", err)
	}

	var (
		walPath      = s.walPath
		walBytesSnap int64
		walHead      string
		walCount     int
	)
	if s.wal != nil && walPath != "" {
		walHead, walCount = s.wal.Head()
		if st, statErr := os.Stat(walPath); statErr == nil {
			walBytesSnap = st.Size()
		}
	}
	var boltTx *bolt.Tx
	if s.runtimeBoltHot != nil {
		var txErr error
		boltTx, txErr = s.runtimeBoltHot.BeginReadSnapshot()
		if txErr != nil {
			s.mu.Unlock()
			return HotBackupSummary{}, fmt.Errorf("begin state-hot.db snapshot: %w", txErr)
		}
	}
	srcStatePath := s.path
	s.mu.Unlock()
	if boltTx != nil {
		defer func() { _ = boltTx.Rollback() }()
	}

	if err := writeSyncedFile(filepath.Join(destDataDir, "state.json"), stateBytes, 0o600); err != nil {
		return HotBackupSummary{}, fmt.Errorf("write backup state.json: %w", err)
	}

	var hotBytes int64
	if boltTx != nil {
		hotFile, err := os.OpenFile(filepath.Join(destDataDir, "state-hot.db"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- fixed filename inside caller-owned backup dir
		if err != nil {
			return HotBackupSummary{}, err
		}
		n, werr := boltTx.WriteTo(hotFile)
		serr := hotFile.Sync()
		cerr := hotFile.Close()
		if werr != nil {
			return HotBackupSummary{}, fmt.Errorf("snapshot state-hot.db: %w", werr)
		}
		if serr != nil {
			return HotBackupSummary{}, serr
		}
		if cerr != nil {
			return HotBackupSummary{}, cerr
		}
		hotBytes = n
	}

	var sealedAuditBytes int64
	if walPath != "" && walCount > 0 {
		mPath := audit.SegmentsManifestPath(walPath)
		if mRaw, err := os.ReadFile(mPath); err == nil { // #nosec G304 -- derived from configured walPath
			if err := writeSyncedFile(filepath.Join(destDataDir, filepath.Base(mPath)), mRaw, 0o600); err != nil {
				return HotBackupSummary{}, fmt.Errorf("write backup audit segment manifest: %w", err)
			}
			manifest, _, _, merr := audit.ReadSegmentManifest(walPath)
			if merr != nil {
				return HotBackupSummary{}, merr
			}
			walDir := filepath.Dir(walPath)
			for _, seg := range manifest.Segments {
				segSrc := filepath.Join(walDir, seg.File)
				info, serr := os.Stat(segSrc)
				if serr != nil {
					return HotBackupSummary{}, serr
				}
				if err := copyFilePrefix(segSrc, filepath.Join(destDataDir, seg.File), info.Size()); err != nil {
					return HotBackupSummary{}, fmt.Errorf("copy sealed audit segment %s: %w", seg.File, err)
				}
				sealedAuditBytes += info.Size()
			}
		}
		if walBytesSnap > 0 {
			if err := copyFilePrefix(walPath, filepath.Join(destDataDir, filepath.Base(walPath)), walBytesSnap); err != nil {
				return HotBackupSummary{}, fmt.Errorf("copy audit wal prefix: %w", err)
			}
		}
		if s.walAnchorPath != "" {
			anchorRaw, _ := json.Marshal(map[string]any{
				"version":    1,
				"count":      walCount,
				"head":       walHead,
				"updated_at": time.Now().UTC(),
			})
			anchorRaw = append(anchorRaw, '\n')
			if err := writeSyncedFile(filepath.Join(destDataDir, filepath.Base(s.walAnchorPath)), anchorRaw, 0o600); err != nil {
				return HotBackupSummary{}, fmt.Errorf("write backup audit anchor: %w", err)
			}
		}
	}

	if includeMasterKey && srcStatePath != "" {
		masterKeySrc := filepath.Join(filepath.Dir(srcStatePath), "master.key")
		if keyBytes, err := os.ReadFile(masterKeySrc); err == nil { // #nosec G304 -- fixed sibling filename beside configured state path
			_ = writeSyncedFile(filepath.Join(destDataDir, "master.key"), keyBytes, 0o600)
		}
	}

	return HotBackupSummary{
		Dir:             destDataDir,
		StateJSONBytes:  int64(len(stateBytes)),
		HotBoltBytes:    hotBytes,
		AuditWALBytes:   walBytesSnap + sealedAuditBytes,
		AuditWALRecords: walCount,
		AuditWALHead:    walHead,
		TakenAt:         time.Now().UTC(),
	}, nil
}

func copyFilePrefix(src, dst string, n int64) error {
	in, err := os.Open(src) // #nosec G304 -- internal WAL path configured at store startup
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- fixed WAL basename inside backup dir
	if err != nil {
		return err
	}
	if _, err := io.CopyN(out, in, n); err != nil && !errors.Is(err, io.EOF) {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
