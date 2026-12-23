package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

var ErrLineChainDeleteConflict = errors.New("node deletion conflicts with an issued line chain lease")

// NodeCascadeReport tallies what a node hard-delete removed (or, in plan mode,
// would remove) from the JSON store. It is a server-LOCAL plain report: the
// store cannot import internal/server (that would be an import cycle), so it
// returns this struct and the server layer maps it onto the wire DTO.
//
// SHARED resources (GeoRouting, Monitors, Groups) are stripped of the gone node
// rather than deleted, because deleting them would also affect other still-live
// nodes. Node-owned resources are deleted outright.
type NodeCascadeReport struct {
	NodeID        string `json:"node_id"`
	TasksStripped int    `json:"tasks_stripped"` // nodeID removed from Targets, task kept
	// TaskNodeRefsCleared counts tasks that still named the node through
	// TargetLeases or RerunOfNodeID after Targets no longer did.
	TaskNodeRefsCleared int `json:"task_node_refs_cleared"`
	TasksDeleted        int `json:"tasks_deleted"` // task deleted (sole target)
	TaskResults         int `json:"task_results"`
	DDNSProfiles        int `json:"ddns_profiles"`
	MachineProfiles     int `json:"machine_profiles"`
	NFTInputs           int `json:"nft_inputs"`
	DNSDeployments      int `json:"dns_deployments"`
	NetPolicies         int `json:"net_policies"`
	// NetPeerRulesStripped / GroupPolicyRulesStripped count node-reference rules
	// removed from OTHER nodes' net policies and from group policies (SHARED:
	// strip the dangling Remote.NodeID rule, keep the owner's policy).
	NetPeerRulesStripped     int `json:"net_peer_rules_stripped"`
	GroupPolicyRulesStripped int `json:"group_policy_rules_stripped"`
	// GroupPolicyScopesStripped counts outbound policies whose target selector
	// named the node as a target (SHARED: strip the target, keep the policy;
	// an exclusion naming the node stays).
	GroupPolicyScopesStripped   int `json:"group_policy_scopes_stripped"`
	GeoRoutingStripped          int `json:"geo_routing_stripped"` // SHARED: stripped, kept
	GeoRoutingDeleted           int `json:"geo_routing_deleted"`  // became empty -> deleted
	AgentUpdatePolicies         int `json:"agent_update_policies"`
	ProxyNodeProfiles           int `json:"proxy_node_profiles"`
	ProxyUsageSnapshots         int `json:"proxy_usage_snapshots"`
	MonitorsStripped            int `json:"monitors_stripped"` // SHARED: stripped from Monitor.NodeIDs
	MonitorResults              int `json:"monitor_results"`
	LogSources                  int `json:"log_sources"`
	Groups                      int `json:"groups"`    // Members/LeaderID edited
	Approvals                   int `json:"approvals"` // NO existing primitive
	Tunnels                     int `json:"tunnels"`
	GuardRealitySnapshots       int `json:"guard_reality_snapshots"`
	GuardBindings               int `json:"guard_bindings"`
	SingBoxLiveness             int `json:"singbox_liveness"`
	ManagedLines                int `json:"managed_lines"`
	LineChainAttemptsReleased   int `json:"line_chain_attempts_released"`
	LineChainDefinitionsDeleted int `json:"line_chain_definitions_deleted"`
	LineChainTargetsDrifted     int `json:"line_chain_targets_drifted"`
	LineChainLeaseConflicts     int `json:"line_chain_lease_conflicts"`
	// RemovedLogSourceIDs lists the log-source IDs whose records this delete
	// removed from the JSON store. The SERVER must call logStore.PurgeSource on
	// each (the log lines live in a separate bbolt db the store cannot reach).
	RemovedLogSourceIDs []string `json:"-"`
}

// cloneGeoRouting deep-copies a geo-routing record's mutable node-id slices so a
// strip-edit never mutates the caller's (or the persisted state's) backing
// arrays. Mirrors cloneGroup's contract.
func cloneGeoRouting(gr model.GeoRouting) model.GeoRouting {
	gr.NodeIDs = append([]string(nil), gr.NodeIDs...)
	gr.DNSNodeIDs = append([]string(nil), gr.DNSNodeIDs...)
	return gr
}

// cloneMonitor deep-copies a monitor's NodeIDs assignment slice so a strip-edit
// never shares a backing array with persisted state.
func cloneMonitor(m model.Monitor) model.Monitor {
	m.NodeIDs = append([]string(nil), m.NodeIDs...)
	m.PausedNodeIDs = append([]string(nil), m.PausedNodeIDs...)
	return m
}

// withoutString returns a new slice with every occurrence of value removed. A
// nil input yields nil so JSON omitempty round-trips unchanged.
func withoutString(values []string, value string) []string {
	if len(values) == 0 {
		return values
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != value {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// DeleteNode hard-deletes a node and cascades the removal across every
// node-owned and node-referencing resource in a SINGLE critical section, then
// performs exactly one whole-snapshot Save. The bool is false (and no Save runs)
// when the node does not exist, so the operation is idempotent. Audit rows are
// never touched: deletion would break the append-only hash-chained WAL, and the
// SERVER records one node.delete audit event afterwards.
//
// CRITICAL: every step is INLINE raw s.state mutation. The *ForNode / Delete* /
// Upsert* helpers each take s.mu themselves, and sync.Mutex is non-reentrant, so
// calling any of them here would self-deadlock.
func (s *Store) DeleteNode(nodeID string) (NodeCascadeReport, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	preview, ok := s.buildNodeCascadeLocked(nodeID, false)
	if !ok {
		return preview, false, nil
	}
	if preview.LineChainLeaseConflicts > 0 {
		return preview, true, ErrLineChainDeleteConflict
	}
	// The legacy cascade engine edits s.state inline. Run it against an exact
	// deep clone, restore the published state, then persist/publish only at the
	// atomic rename commit point.
	raw, err := json.Marshal(s.state)
	if err != nil {
		return preview, true, err
	}
	staged := emptyState()
	if err := json.Unmarshal(raw, &staged); err != nil {
		return preview, true, err
	}
	staged.ensureMaps()
	current := s.state
	s.state = staged
	report, ok := s.buildNodeCascadeLocked(nodeID, true)
	staged = s.state
	s.state = current
	if !ok {
		return report, false, nil
	}
	// The node's monitor rows in the hot store go before the commit. If this
	// fails nothing has changed; if the commit fails after it, the node keeps
	// an empty monitor history and a retried delete finishes the job. The
	// other order could leave a deleted node's failure streaks for a node
	// enrolled again under the same id.
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.DeleteMonitorResultsForNode(nodeID); err != nil {
			return report, true, err
		}
	}
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
		if s.runtimeBoltHot != nil {
			_ = s.runtimeBoltHot.DeleteNodeRecord(nodeID)
		}
		// Its incidents go once the node is gone, so a node enrolled again
		// under the same id starts with no open problem and owes no
		// recovery. They go after the commit: before it, a failed commit
		// would keep the node and lose its open incidents and owed
		// recoveries. Should this delete fail, the incident sweep drops the
		// rows it finds for a node that no longer exists.
		_ = s.deleteIncidentsLocked(func(inc Incident) bool { return inc.NodeID == nodeID })
		s.deletePathDegradedMemLocked(func(p MonitorPair) bool { return p.NodeID == nodeID })
	}
	return report, true, err
}

// PlanDeleteNode computes the same cascade report DeleteNode would produce
// without mutating or persisting anything (a dry run). The bool is false when
// the node does not exist.
func (s *Store) PlanDeleteNode(nodeID string) (NodeCascadeReport, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buildNodeCascadeLocked(nodeID, false)
}

// buildNodeCascadeLocked is the shared engine for DeleteNode (mutate=true) and
// PlanDeleteNode (mutate=false). The caller MUST already hold s.mu. When
// mutate is false the function only counts; the counts are identical to what a
// real delete would apply, so the plan is an exact preview. It never calls
// Save (DeleteNode owns the single persist).
func (s *Store) buildNodeCascadeLocked(nodeID string, mutate bool) (NodeCascadeReport, bool) {
	report := NodeCascadeReport{NodeID: nodeID}
	if _, ok := s.state.Nodes[nodeID]; !ok {
		return report, false
	}

	// Line-chain authority is inspected before generic task/approval deletion.
	// An issued source lease is frozen execution authority and blocks deletion.
	// Unissued source/target candidates are cancelled and released; target-side
	// issued candidates survive so their exact frozen result can still commit.
	now := time.Now().UTC()
	preserveApprovals := map[string]bool{}
	preserveTasks := map[string]bool{}
	chainChanged := false
	for approvalID, attempt := range s.state.LineChainAttempts {
		sourceGone := attempt.SourceNodeID == nodeID
		targetGone := attempt.CandidateTargetNodeID == nodeID
		if !sourceGone && !targetGone {
			continue
		}
		if attempt.IssuedLeaseID != "" && attempt.Status != LineChainStatusFailed {
			preserveApprovals[approvalID] = true
			preserveTasks[attempt.IssuedTaskID] = true
			if sourceGone {
				report.LineChainLeaseConflicts++
			}
			if targetGone {
				report.LineChainTargetsDrifted++
				chainChanged = true
			}
			continue
		}
		report.LineChainAttemptsReleased++
		chainChanged = true
		if !mutate {
			continue
		}
		delete(s.state.LineChainAttempts, approvalID)
		if approval, ok := s.state.Approvals[approvalID]; ok {
			approval.Status, approval.Stale, approval.StaleCode = model.ApprovalRejected, true, "line_chain_dependency_deleted"
			approval.Reason, approval.UpdatedAt = "line chain source or target was deleted before first lease", now
			s.state.Approvals[approvalID] = approval
			preserveApprovals[approvalID] = true
		}
		for taskID, task := range s.state.Tasks {
			if task.ApprovalID == approvalID {
				task.Status = model.TaskCancelled
				s.state.Tasks[taskID] = task
				preserveTasks[taskID] = true
			}
		}
	}
	for sourceUUID, definition := range s.state.LineChainDefinitions {
		if definition.SourceNodeID == nodeID {
			report.LineChainDefinitionsDeleted++
			chainChanged = true
			if mutate {
				delete(s.state.LineChainDefinitions, sourceUUID)
			}
			continue
		}
		if definition.TargetNodeID == nodeID && (definition.Status != LineChainStatusDrifted || definition.DriftCode != "target_missing") {
			report.LineChainTargetsDrifted++
			chainChanged = true
			if mutate {
				definition.Status, definition.DriftCode, definition.UpdatedAt = LineChainStatusDrifted, "target_missing", now
				s.state.LineChainDefinitions[sourceUUID] = definition
			}
		}
	}
	for lineUUID, definition := range s.state.ManagedLines {
		if definition.NodeID != nodeID {
			continue
		}
		report.ManagedLines++
		if mutate {
			delete(s.state.ManagedLines, lineUUID)
			delete(s.state.ManagedLineSecrets, lineUUID)
		}
	}
	if mutate && chainChanged {
		s.state.LineChainGraphRevision++
	}

	// Step 1: Tasks (multi-target). Strip nodeID from Targets; delete the task
	// only when it was the sole target. Track deleted task IDs so step 2 prunes
	// their results consistently in both plan and delete modes.
	deletedTasks := map[string]bool{}
	for tid, t := range s.state.Tasks {
		if preserveTasks[tid] {
			continue
		}
		if !contains(t.Targets, nodeID) {
			continue
		}
		remaining := withoutString(t.Targets, nodeID)
		if len(remaining) == 0 {
			report.TasksDeleted++
			deletedTasks[tid] = true
			if mutate {
				delete(s.state.Tasks, tid)
			}
		} else {
			report.TasksStripped++
			if mutate {
				t.Targets = remaining
				// Targets is not the only place a task names a node. TargetLeases
				// is keyed by the same id, and RerunOfNodeID holds one directly;
				// stripping Targets alone leaves the task still naming a node
				// that no longer exists. This is the shape step 17b was added
				// for: a second field carrying the same identifier, missed
				// because the first one was handled.
				delete(t.TargetLeases, nodeID)
				if t.RerunOfNodeID == nodeID {
					t.RerunOfNodeID = ""
				}
				s.state.Tasks[tid] = t
			}
		}
	}

	// The same two fields on tasks this node was never a target of: a lease or a
	// rerun pointer can outlive the target list it came from.
	for tid, t := range s.state.Tasks {
		if preserveTasks[tid] || deletedTasks[tid] {
			continue
		}
		_, leased := t.TargetLeases[nodeID]
		if !leased && t.RerunOfNodeID != nodeID {
			continue
		}
		report.TaskNodeRefsCleared++
		if mutate {
			delete(t.TargetLeases, nodeID)
			if t.RerunOfNodeID == nodeID {
				t.RerunOfNodeID = ""
			}
			s.state.Tasks[tid] = t
		}
	}

	// Step 2: TaskResult (per-node). Remove this node's results AND the results
	// of tasks deleted in step 1. taskGone is consistent across modes because it
	// consults deletedTasks (plan mode leaves the Tasks map intact).
	taskGone := func(taskID string) bool {
		if deletedTasks[taskID] {
			return true
		}
		_, ok := s.state.Tasks[taskID]
		return !ok
	}
	if mutate {
		kept := s.state.Results[:0]
		for _, r := range s.state.Results {
			if r.NodeID != nodeID && !taskGone(r.TaskID) {
				kept = append(kept, r)
			} else {
				report.TaskResults++
			}
		}
		s.state.Results = kept
		for key, receipt := range s.state.TaskResultReceipts {
			if receipt.NodeID == nodeID || taskGone(receipt.TaskID) {
				delete(s.state.TaskResultReceipts, key)
			}
		}
	} else {
		for _, r := range s.state.Results {
			if r.NodeID == nodeID || taskGone(r.TaskID) {
				report.TaskResults++
			}
		}
	}

	// Step 3: DDNSProfile (node-owned, CFAPIToken secret dropped).
	for id, p := range s.state.DDNS {
		if p.NodeID == nodeID {
			report.DDNSProfiles++
			if mutate {
				delete(s.state.DDNS, id)
			}
		}
	}

	// Step 4: MachineProfile (at most one per node).
	for id, mp := range s.state.MachineProfiles {
		if mp.NodeID == nodeID {
			report.MachineProfiles++
			if mutate {
				delete(s.state.MachineProfiles, id)
			}
		}
	}

	// Step 5: NFTInputs (keyed by nodeID).
	if _, ok := s.state.NFTInputs[nodeID]; ok {
		report.NFTInputs = 1
		if mutate {
			delete(s.state.NFTInputs, nodeID)
		}
	}

	// Step 6: DNSDeployment (node-owned, CFAPIToken secret dropped).
	for id, d := range s.state.DNSDeployments {
		if d.NodeID == nodeID {
			report.DNSDeployments++
			if mutate {
				delete(s.state.DNSDeployments, id)
			}
		}
	}

	// Step 7: NetPolicy keyed by this node (its own per-node policy, whether
	// manually authored or group-derived, is removed wholesale).
	if _, ok := s.state.NetPolicies[nodeID]; ok {
		report.NetPolicies = 1
		if mutate {
			delete(s.state.NetPolicies, nodeID)
		}
	}

	// Step 7b: peer node-references inside OTHER resources' rules. A NetRule /
	// GroupNetRule Remote endpoint can point at the gone node (Remote.Kind ==
	// NetRefNode, Remote.NodeID == nodeID). Left behind these are orphaned config
	// AND break the surviving owner's nft compile ("remote node ... not found"),
	// so strip every such rule. The container policy is KEPT — it belongs to a
	// live node/group. Group-derived NetPolicies live in NetPolicies too, so this
	// also prunes materialized rules; stripping the authored GroupPolicy stops the
	// gone node from being re-materialized on the next ExpandGroupPolicies run.
	for key, np := range s.state.NetPolicies {
		if key == nodeID {
			continue // this node's own policy is removed wholesale in step 7
		}
		stripped := 0
		for _, rule := range np.Rules {
			if rule.Remote.Kind == model.NetRefNode && rule.Remote.NodeID == nodeID {
				stripped++
			}
		}
		if stripped == 0 {
			continue
		}
		report.NetPeerRulesStripped += stripped
		if mutate {
			kept := make([]model.NetRule, 0, len(np.Rules)-stripped)
			for _, rule := range np.Rules {
				if rule.Remote.Kind == model.NetRefNode && rule.Remote.NodeID == nodeID {
					continue
				}
				kept = append(kept, rule)
			}
			np.Rules = kept
			s.state.NetPolicies[key] = np
		}
	}
	for key, gp := range s.state.GroupPolicies {
		stripped := 0
		for _, rule := range gp.Rules {
			if rule.Remote.Kind == model.NetRefNode && rule.Remote.NodeID == nodeID {
				stripped++
			}
		}
		if stripped == 0 {
			continue
		}
		report.GroupPolicyRulesStripped += stripped
		if mutate {
			kept := make([]model.GroupNetRule, 0, len(gp.Rules)-stripped)
			for _, rule := range gp.Rules {
				if rule.Remote.Kind == model.NetRefNode && rule.Remote.NodeID == nodeID {
					continue
				}
				kept = append(kept, rule)
			}
			gp.Rules = kept
			gp.Version++
			s.state.GroupPolicies[key] = gp
		}
	}

	// Step 7c: the node among outbound policy targets. A stored selector is
	// resolved against the live fleet, so a gone node already drops out of
	// every target; stripping it keeps a deleted id from coming back as a
	// target if a node with the same id enrolls later. An exclusion is the
	// opposite, a veto, so it stays: a node that enrolls later under the same
	// id is still left out. The policy is kept even when its last explicit
	// node goes: it then targets nothing, which the console shows, and the
	// operator retargets or deletes it.
	for key, gp := range s.state.GroupPolicies {
		if gp.Scope == nil || !contains(gp.Scope.Nodes, nodeID) {
			continue
		}
		report.GroupPolicyScopesStripped++
		if mutate {
			clone := cloneGroupPolicy(gp)
			clone.Scope.Nodes = withoutString(clone.Scope.Nodes, nodeID)
			clone.ScopeGroupID = ScopeGroupAlias(*clone.Scope)
			clone.Version++
			s.state.GroupPolicies[key] = clone
		}
	}

	// Step 8: GeoRouting (SHARED - strip, never DeleteGeoRouting).
	for id, gr := range s.state.GeoRouting {
		if !contains(gr.NodeIDs, nodeID) && !contains(gr.DNSNodeIDs, nodeID) {
			continue
		}
		clone := cloneGeoRouting(gr)
		clone.NodeIDs = withoutString(clone.NodeIDs, nodeID)
		clone.DNSNodeIDs = withoutString(clone.DNSNodeIDs, nodeID)
		if len(clone.NodeIDs) == 0 && len(clone.DNSNodeIDs) == 0 {
			report.GeoRoutingDeleted++
			if mutate {
				delete(s.state.GeoRouting, id)
			}
		} else {
			report.GeoRoutingStripped++
			if mutate {
				s.state.GeoRouting[id] = clone
			}
		}
	}

	// Step 9: AgentUpdatePolicy (keyed by nodeID).
	if _, ok := s.state.AgentUpdates[nodeID]; ok {
		report.AgentUpdatePolicies = 1
		if mutate {
			delete(s.state.AgentUpdates, nodeID)
		}
	}

	// Step 9b: the node's beacon state, its target key with it, its source
	// id, its egress address, and its place in every other beacon's
	// approved set, so a machine enrolled later under the same node id
	// holds no approval. The id number itself is never given out again.
	if s.state.Beacon != nil && mutate {
		delete(s.state.Beacon.Targets, nodeID)
		delete(s.state.Beacon.SourceIDs, nodeID)
		delete(s.state.Beacon.Egress, nodeID)
		for id, t := range s.state.Beacon.Targets {
			approved := slices.DeleteFunc(slices.Clone(t.Approved), func(src model.BeaconPlanSource) bool { return src.NodeID == nodeID })
			table := slices.DeleteFunc(slices.Clone(t.TableSources), func(src string) bool { return src == nodeID })
			if len(approved) != len(t.Approved) || len(table) != len(t.TableSources) {
				t.Approved, t.TableSources = approved, table
				s.state.Beacon.Targets[id] = t
			}
		}
	}

	// Step 10: ProxyNodeProfile (keyed by nodeID; central ProxyUser/ProxyInbound
	// left intact).
	if _, ok := s.state.ProxyProfiles[nodeID]; ok {
		report.ProxyNodeProfiles = 1
		if mutate {
			delete(s.state.ProxyProfiles, nodeID)
		}
	}

	// Step 11: ProxyUsageSnapshot (keyed by nodeID; global usage accounting
	// unaffected).
	if _, ok := s.state.ProxyUsage[nodeID]; ok {
		report.ProxyUsageSnapshots = 1
		if mutate {
			delete(s.state.ProxyUsage, nodeID)
		}
	}

	// Step 12: Monitor ASSIGNMENT (SHARED - strip; AssignAll monitors unchanged)
	// + MonitorResult (per-node).
	for id, m := range s.state.Monitors {
		assigned := !m.AssignAll && contains(m.NodeIDs, nodeID)
		if !assigned && !contains(m.PausedNodeIDs, nodeID) {
			continue
		}
		report.MonitorsStripped++
		if mutate {
			clone := cloneMonitor(m)
			clone.NodeIDs = withoutString(clone.NodeIDs, nodeID)
			clone.PausedNodeIDs = withoutString(clone.PausedNodeIDs, nodeID)
			// An edit read before the delete must not write the node back.
			clone.Version++
			s.state.Monitors[id] = clone
		}
	}
	// With the hot store the rows live in bolt: the count comes from each
	// pair's latest record, and DeleteNode removes them before it commits.
	if s.runtimeBoltHot != nil {
		report.MonitorResults += s.monitorResultsHeldForNodeLocked(nodeID)
	}
	for mid, series := range s.state.MonResults {
		removed := 0
		for _, mr := range series {
			if mr.NodeID == nodeID {
				removed++
			}
		}
		if removed == 0 {
			continue
		}
		report.MonitorResults += removed
		if mutate {
			kept := series[:0]
			for _, mr := range series {
				if mr.NodeID != nodeID {
					kept = append(kept, mr)
				}
			}
			s.state.MonResults[mid] = kept
			delete(s.monitorPersistedAt, monitorResultPersistenceKey(mid, nodeID))
		}
	}

	// Step 13: LogSource (node-owned). The store removes the record; the SERVER
	// must logStore.PurgeSource each collected ID (separate bbolt db).
	for id, ls := range s.state.LogSources {
		if ls.NodeID == nodeID {
			report.LogSources++
			report.RemovedLogSourceIDs = append(report.RemovedLogSourceIDs, id)
			if mutate {
				delete(s.state.LogSources, id)
			}
		}
	}

	// Step 14: Group MEMBERSHIP + LeaderID (edit, never DeleteGroup).
	for id, g := range s.state.Groups {
		if !contains(g.Members, nodeID) && g.LeaderID != nodeID {
			continue
		}
		report.Groups++
		if mutate {
			clone := cloneGroup(g)
			clone.Members = withoutString(clone.Members, nodeID)
			if clone.LeaderID == nodeID {
				clone.LeaderID = ""
			}
			s.state.Groups[id] = clone
		}
	}

	// Step 15: Approval (no DeleteApproval primitive exists).
	for id, a := range s.state.Approvals {
		if preserveApprovals[id] {
			continue
		}
		if a.NodeID == nodeID {
			report.Approvals++
			if mutate {
				delete(s.state.Approvals, id)
			}
		}
	}

	// Step 16: TunnelProfile (node-scoped; no node-indexed query helper).
	for id, t := range s.state.Tunnels {
		if t.NodeID == nodeID {
			report.Tunnels++
			if mutate {
				delete(s.state.Tunnels, id)
			}
		}
	}

	// Step 17: latest low-trust NetGuard reality snapshot (node-owned).
	if _, ok := s.state.GuardRealitySnapshots[nodeID]; ok {
		report.GuardRealitySnapshots++
		if mutate {
			delete(s.state.GuardRealitySnapshots, nodeID)
		}
	}

	// Step 17b: the node's own NetGuard binding (node-owned).
	//
	// Every other node-keyed map is purged above; this one was missed, and the
	// consequence is worse than a stale row. A binding says "this node is under
	// NetGuard authority with these groups, zones and overrides". Left behind,
	// it outlives the node, and a later enrolment that reuses the same node id
	// silently inherits a firewall posture nobody chose for it.
	if _, ok := s.state.GuardBindings[nodeID]; ok {
		report.GuardBindings++
		if mutate {
			delete(s.state.GuardBindings, nodeID)
		}
	}

	// Step 17c: the node's sing-box liveness record (node-owned).
	//
	// It carries the open incident: when the problem started and whether it
	// was already notified. Left behind, a node enrolled again under the same
	// id inherits that episode, so its first real outage can go unannounced
	// and its first healthy report can announce a recovery from nothing.
	if _, ok := s.state.SingBoxLiveness[nodeID]; ok {
		report.SingBoxLiveness++
		if mutate {
			delete(s.state.SingBoxLiveness, nodeID)
		}
	}

	// Step 17d: the paged offline spell. Left behind, a node enrolled again
	// under the same id would announce a recovery from a page it never got.
	// Not counted in the report: it is alert bookkeeping, not node data.
	if mutate {
		delete(s.state.NodeOfflineAlerts, nodeID)
	}

	// Step 17d2: the note that its SSH gate was given up. Left behind, a node
	// enrolled again under the same id would lose its gate without a word. Not
	// counted either.
	if mutate {
		delete(s.state.SSHGuardRetirements, nodeID)
	}

	// Step 17d3: what was signed about its services. Left behind, a node
	// enrolled again under the same id would be judged by the machine before it.
	// Not counted either.
	if mutate {
		var records []string
		for id, w := range s.state.WorkloadUnits {
			if s.resolveNodeIDLocked(w.Placement.NodeID) == nodeID {
				records = append(records, id)
			}
		}
		s.state.ServiceLedger = s.state.ServiceLedger.withoutNode(nodeID, records)
	}

	// Step 17e: the node's line client templates. They outlive a silent node
	// on purpose, so nothing else removes them; left behind, a subscription
	// could still offer a deleted node's endpoint. Not counted: they are a
	// derived copy of what the node reported, not node data of their own.
	if mutate {
		for hash, t := range s.state.LineClientTemplates {
			if t.NodeID == nodeID {
				delete(s.state.LineClientTemplates, hash)
			}
		}
	}

	// Step 17f: purge remaining composite maps (NodeCapabilities, TaskExecContexts,
	// TaskTargetStates, UsageDayNodes, NodeStatusEvents, WGMemberships, sg-legacy-*)
	// and clear any NodeAliases pointing to this deleted node.
	if mutate {
		for k, capRec := range s.state.NodeCapabilities {
			if capRec.NodeID == nodeID {
				delete(s.state.NodeCapabilities, k)
			}
		}
		for k, ctx := range s.state.TaskExecContexts {
			if ctx.NodeID == nodeID {
				delete(s.state.TaskExecContexts, k)
			}
		}
		for k, ts := range s.state.TaskTargetStates {
			if ts.NodeID == nodeID {
				delete(s.state.TaskTargetStates, k)
			}
		}
		nodeDayPrefix := nodeID + "/"
		for k := range s.state.UsageDayNodes {
			if strings.HasPrefix(k, nodeDayPrefix) {
				delete(s.state.UsageDayNodes, k)
			}
		}
		for k := range s.state.NodeStatusEvents {
			if strings.HasPrefix(k, nodeDayPrefix) {
				delete(s.state.NodeStatusEvents, k)
			}
		}
		for k, wm := range s.state.WGMemberships {
			if wm.NodeID == nodeID {
				delete(s.state.WGMemberships, k)
			}
		}
		delete(s.state.SecurityGroups, "sg-legacy-"+nodeID)
		for alias, target := range s.state.NodeAliases {
			if alias == nodeID || target == nodeID {
				delete(s.state.NodeAliases, alias)
			}
		}
	}

	// Step 18: the node itself (embedded TokenHash/Metrics/HostFacts/Geo/etc all
	// purged with the record).
	if mutate {
		// A surviving NetGuard binding may resolve this node from a node-ref
		// rule. Invalidate those compiled-plan anchors before removing the source
		// record so no already-reviewed task can commit against a dangling
		// dependency.
		s.invalidateGuardBindingsForNodeLocked(nodeID)
		delete(s.state.Nodes, nodeID)
		delete(s.metricsPersistedAt, nodeID)
	}

	return report, true
}
