package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/audit"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/groups"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/selfdns"
	"github.com/LatticeNet/lattice-server/internal/telemetry"
)

// maxSessions bounds how many sessions are retained to keep both memory and the
// on-disk state file from growing without limit. When exceeded, the oldest
// sessions are evicted.
const maxSessions = 4096

// maxTaskResults bounds total retained task-execution results. On-disk state grew
// unbounded otherwise; results are historical, so the oldest are evicted first.
const maxTaskResults = 2000

// metricsPersistenceInterval keeps hot heartbeat telemetry fresh in memory
// without rewriting the full encrypted JSON store on every agent poll. It
// bounds how stale a node's heartbeat (last seen, metrics, the token's last
// use) may get on disk. Every write carries every node's heartbeat, so the
// clock restarts for the whole fleet on any write: a quiet fleet is written
// once per interval, not once per node per interval.
const metricsPersistenceInterval = 5 * time.Minute

// NodeLastSeenDiskLag is how far a node's LastSeen, as loaded from the state
// file, may trail the node's real last heartbeat. A clean Close writes every
// heartbeat, but a crash leaves the fleet's heartbeats as the last write had
// them, up to metricsPersistenceInterval (and a beat) old, and the file does
// not say which way the last process ended. Until a node beats again, its
// LastSeen is a lower bound by this much; NodeLastSeenSlack says when.
const NodeLastSeenDiskLag = metricsPersistenceInterval

// tokenUseRidesWithin is how recent a node's heartbeat must be for a token
// use to wait for the next state write instead of writing at once. Within
// it the node is beating, and its own beats force that write.
const tokenUseRidesWithin = time.Minute

// monitorResultPersistenceInterval keeps monitor history live in memory while
// avoiding a full snapshot rewrite for every unchanged probe cycle. It applies
// only without the hot store, which writes every result at record level.
const monitorResultPersistenceInterval = 5 * time.Minute

// ReportClockPersistInterval bounds how stale the received clocks of the
// per-node agent reports (sing-box liveness, guard reality) may get on disk.
// A report that only moves its clocks updates memory; it is written when
// something durable changes, or when the copy on disk is this old. Every node
// reports every ten seconds, and writing each report rewrote the whole state
// file several times a second on a 34-node fleet.
const ReportClockPersistInterval = 15 * time.Minute

var errStoreDurabilityDegraded = errors.New("store durability degraded: parent directory sync not confirmed")

type State struct {
	Users              map[string]model.User        `json:"users"`
	Tokens             map[string]model.Token       `json:"tokens"`
	Nodes              map[string]model.Node        `json:"nodes"`
	Tasks              map[string]model.Task        `json:"tasks"`
	Results            []model.TaskResult           `json:"results"`
	TaskResultReceipts map[string]TaskResultReceipt `json:"task_result_receipts,omitempty"`
	TaskExecContexts   map[string]TaskExecContext   `json:"task_exec_contexts,omitempty"`
	TaskTargetStates   map[string]TaskTargetState   `json:"task_target_states,omitempty"`
	NodeCapabilities   map[string]NodeCapability    `json:"node_capabilities,omitempty"`
	CapabilityPolicies map[string]CapabilityPolicy  `json:"capability_policies,omitempty"`
	ApprovalRejections map[string]ApprovalRejection `json:"approval_rejections,omitempty"`
	Audit              []model.AuditEvent           `json:"audit"`
	KV                 map[string]model.KVEntry     `json:"kv"`
	// PluginSecrets is the encrypted, namespaced plugin vault (spec §9.4). It is a
	// distinct collection from KV on purpose: KV is plaintext at rest AND readable
	// over GET /api/kv by any principal holding kv:read. A secret must have neither
	// property, so it gets its own map, its own cipher pass, and no HTTP handler.
	PluginSecrets          map[string]model.KVEntry              `json:"plugin_secrets"`
	VpnUsers               map[string]VpnUserPublicRecord        `json:"vpn_users"`
	VpnUserSecrets         map[string]VpnUserSecretRecord        `json:"vpn_user_secrets"`
	ManagedLines           map[string]ManagedLinePublicRecord    `json:"managed_lines"`
	ManagedLineSecrets     map[string]ManagedLineSecretRecord    `json:"managed_line_secrets"`
	LineChainDefinitions   map[string]LineChainDefinition        `json:"line_chain_definitions"`
	LineChainAttempts      map[string]LineChainAttempt           `json:"line_chain_attempts"`
	LineChainAuditEvidence map[string]model.AuditEvent           `json:"line_chain_audit_evidence,omitempty"`
	LineChainGraphRevision uint64                                `json:"line_chain_graph_revision"`
	SubscriptionShares     map[string]model.SubscriptionShare    `json:"subscription_shares"`
	SubscriptionSnapshots  map[string]model.SubscriptionSnapshot `json:"subscription_snapshots"`
	Static                 map[string]model.StaticObject         `json:"static"`
	StorageBuckets         map[string]model.StorageBucket        `json:"storage_buckets"`
	StorageBindings        map[string]model.StorageBinding       `json:"storage_bindings"`
	StorageTokens          map[string]model.StorageAccessToken   `json:"storage_tokens"`
	Plugins                map[string]model.PluginInstallation   `json:"plugins"`
	Approvals              map[string]model.Approval             `json:"approvals"`
	Sessions               map[string]auth.Session               `json:"sessions"`
	DDNS                   map[string]model.DDNSProfile          `json:"ddns"`
	Monitors               map[string]model.Monitor              `json:"monitors"`
	MonResults             map[string][]MonitorResultRecord      `json:"monitor_results"`
	LogSources             map[string]model.LogSource            `json:"log_sources"`
	TraceSessions          map[string]model.TraceSession         `json:"trace_sessions"`
	NotifyChannels         map[string]model.NotifyChannel        `json:"notify_channels"`
	NotifyRules            map[string]model.NotifyRule           `json:"notify_rules"`
	// NotifyRuleOptions holds per-rule settings the SDK's model.NotifyRule does
	// not carry yet (notify_rule_options.go), keyed by rule id. Operator
	// configuration written only on a rule edit, so the JSON state is its home.
	NotifyRuleOptions map[string]NotifyRuleOptions `json:"notify_rule_options,omitempty"`
	// NotifyChannelOptions holds per-channel settings model.NotifyChannel
	// does not carry yet (notify_channel_options.go), keyed by channel id.
	NotifyChannelOptions map[string]NotifyChannelOptions `json:"notify_channel_options,omitempty"`
	// LatencyProbes is the operator's latency probe configuration
	// (latency_probes.go), nil until one is saved. Written only on an edit.
	LatencyProbes *model.LatencyProbeConfig `json:"latency_probes,omitempty"`
	// CheckDefinitions are the operator's check definitions (design 32 D1,
	// check_definitions.go), by id. Written only on an edit; the monitors
	// they expand into live in Monitors.
	CheckDefinitions map[string]model.CheckDefinition `json:"check_definitions,omitempty"`
	// CheckDefinitionsEnabled is the rollback projection of the definitions
	// that adopted the path set's monitors (design 32 R1, fleet_mesh.go):
	// on disk such a definition reads enabled false and its own setting
	// lives here, so the release before the migration, which knows neither
	// this map nor the adoption, plans it as a paused definition and
	// re-owns the path set's ids instead of measuring every pair twice.
	// Read back into the definitions on load; never set in memory.
	CheckDefinitionsEnabled map[string]bool `json:"check_definitions_enabled,omitempty"`
	// MonitorSettings is the operator's monitor history setting
	// (monitor_settings.go), nil until one is saved. Written only on an edit.
	MonitorSettings *model.MonitorSettings `json:"monitor_settings,omitempty"`
	// Beacon is the measurement beacon's state (beacon.go): source ids,
	// applied plans and target keys, nil until the first is written.
	Beacon *BeaconRegistry `json:"beacon,omitempty"`
	// AgentMirrors is the agent mirror registry (agent_mirrors.go), nil
	// until the first approved change. AgentArtifactManifests holds the
	// chunk manifest of every agent binary the control plane verified.
	AgentMirrors           *AgentMirrorRegistry             `json:"agent_mirrors,omitempty"`
	AgentArtifactManifests map[string]AgentArtifactManifest `json:"agent_artifact_manifests,omitempty"`
	// EvidenceSettings are the operator's evidence budgets
	// (evidence_settings.go), nil until saved. Written only on an edit.
	EvidenceSettings *model.EvidenceSettings `json:"evidence_settings,omitempty"`
	// ProbeTargets are the operator's saved outbound probe targets
	// (probe_targets.go), keyed by id. Written only on an edit.
	ProbeTargets map[string]ProbeTarget `json:"probe_targets,omitempty"`
	// TokenAccess is where API tokens may be used and were last used
	// (token_access.go), keyed by token id.
	TokenAccess map[string]TokenAccess `json:"token_access,omitempty"`
	// Cutoff holds the switches that stop work for the fleet or for a node
	// (cutoff.go).
	Cutoff cutoff.Record `json:"cutoff,omitzero"`
	// AcceptedAgentLevels is what the operator accepted that each node
	// withholds (agent_level.go), keyed by node id.
	AcceptedAgentLevels map[string]agentlevel.Accepted `json:"accepted_agent_levels,omitempty"`
	// ReportedAgain is when each node last began to report an item it had
	// withheld (evidence.go), keyed by node id.
	ReportedAgain map[string]agentlevel.Again `json:"reported_again,omitempty"`
	// NotifyWebhooks are operator-authored inbound entry points (notify_webhook.go).
	// They hold a PBKDF2 secret hash, not a reversible secret, so unlike
	// NotifyChannels they need no pass in crypto.go.
	NotifyWebhooks map[string]NotifyWebhook `json:"notify_webhooks"`
	// NotifyWebhookDeliveries is the bounded per-webhook attempt history keyed by
	// webhook id, retained for the console. The durable security record is the
	// audit stream, not this.
	NotifyWebhookDeliveries map[string][]NotifyWebhookDelivery  `json:"notify_webhook_deliveries,omitempty"`
	Tunnels                 map[string]model.TunnelProfile      `json:"tunnels"`
	MachineProfiles         map[string]model.MachineProfile     `json:"machine_profiles"`
	MachineVendors          map[string]model.MachineVendor      `json:"machine_vendors"`
	NFTInputs               map[string]model.NFTInputs          `json:"nft_inputs"`
	SecurityGroups          map[string]model.SecurityGroup      `json:"security_groups"`
	GuardZones              map[string]model.GuardZone          `json:"guard_zones"`
	GuardBindings           map[string]model.NodeGuardBinding   `json:"guard_bindings"`
	GuardRealitySnapshots   map[string]GuardRealitySnapshot     `json:"guard_reality_snapshots"`
	SingBoxLiveness         map[string]SingBoxLiveness          `json:"singbox_liveness"`
	NodeOfflineAlerts       map[string]time.Time                `json:"node_offline_alerts,omitempty"`
	LineClientTemplates     map[string]LineClientTemplate       `json:"line_client_templates,omitempty"`
	DNSDeployments          map[string]model.DNSDeployment      `json:"dns_deployments"`
	NetPolicies             map[string]model.NetPolicy          `json:"net_policies"`
	Groups                  map[string]model.Group              `json:"groups"`
	GroupPolicies           map[string]model.GroupNetPolicy     `json:"group_policies"`
	GeoRouting              map[string]model.GeoRouting         `json:"geo_routing"`
	AgentUpdates            map[string]model.AgentUpdatePolicy  `json:"agent_updates"`
	ProxyInbounds           map[string]model.ProxyInbound       `json:"proxy_inbounds"`
	ProxyUsers              map[string]model.ProxyUser          `json:"proxy_users"`
	ProxyProfiles           map[string]model.ProxyNodeProfile   `json:"proxy_profiles"`
	ProxyUsage              map[string]model.ProxyUsageSnapshot `json:"proxy_usage"`
	// UsageDayNodes and UsageDayUsers are the daily rollups (usage_days.go),
	// keyed "<id>/<yyyymmdd>". With the bolt hot store enabled they live only
	// in bolt and are read with a prefix seek, never held here.
	UsageDayNodes map[string]UsageDayNode `json:"usage_day_node"`
	UsageDayUsers map[string]UsageDayUser `json:"usage_day_user"`
	// NodeStatusEvents is the node status history (node_status_events.go),
	// keyed "<id>/<instant>" and placed like the day rollups.
	NodeStatusEvents map[string]NodeStatusEvent    `json:"node_status_events"`
	TOTPChallenges   map[string]auth.TOTPChallenge `json:"totp_challenges"`
	OIDCProviders    map[string]model.OIDCProvider `json:"oidc_providers"`
	OIDCIdentities   map[string]model.OIDCIdentity `json:"oidc_identities"`
	OIDCAuthStates   map[string]auth.OIDCAuthState `json:"oidc_auth_states"`
	// WebAuthnCreds holds registered passkeys keyed by store record id. The public
	// keys and credential ids are non-secret, so this map is persisted as-is (no
	// at-rest envelope like Users/Sessions carry).
	WebAuthnCreds map[string]auth.WebAuthnCredential `json:"webauthn_credentials"`
	// WebAuthnChallenges holds pending, short-lived passkey ceremony challenges,
	// mirroring TOTPChallenges.
	WebAuthnChallenges map[string]auth.WebAuthnChallenge `json:"webauthn_challenges"`
	// Migrations names the one-time data migrations this store has already
	// run, with when each ran. A name present here never runs again, so an
	// operator's later edits to the data it touched stay as they left them.
	Migrations map[string]time.Time `json:"migrations,omitempty"`
	// NodeGroupGuardBindings binds security groups to node groups, keyed by
	// node group id (design 32 S4).
	NodeGroupGuardBindings map[string]model.NodeGroupGuardBinding `json:"node_group_guard_bindings,omitempty"`
	// SSHGuardRetirements names the nodes whose SSH gate was given up on
	// purpose, keyed by node id.
	SSHGuardRetirements map[string]SSHGuardRetirement `json:"sshguard_retirements,omitempty"`
	// ServiceLedger is what the operator signed about services
	// (service_ledger.go). Replaced as a whole, never written into.
	ServiceLedger ServiceLedger `json:"service_ledger,omitzero"`
	// SealedServiceLedger is ServiceLedger on disk while encryption is on. It is
	// empty in memory.
	SealedServiceLedger string `json:"service_ledger_sealed,omitempty"`
	// v3 Sovereign Cloud state collections (zero-value omitempty for clean upgrades).
	WitnessLeaseSeed    string                              `json:"witness_lease_seed,omitempty"`
	ActiveWitnessLease  *model.WitnessMaintenanceLease      `json:"active_witness_lease,omitempty"`
	NodeAliases         map[string]string                   `json:"node_aliases,omitempty"`
	ChangeSets          map[string]model.ChangeSet          `json:"change_sets,omitempty"`
	WGNetworks          map[string]model.WGNetwork          `json:"wg_networks,omitempty"`
	WGMemberships       map[string]model.WGMembership       `json:"wg_memberships,omitempty"` // key: "<network_id>/<node_id>"
	WGExternalPeers     map[string]model.WGExternalPeer     `json:"wg_external_peers,omitempty"`
	WorkloadUnits       map[string]model.WorkloadUnit       `json:"workload_units,omitempty"`
	ManagedDatabases    map[string]model.ManagedDatabase    `json:"managed_databases,omitempty"`
	PublishedRoutes     map[string]model.PublishedRoute     `json:"published_routes,omitempty"`
	RenewalReceipts     map[string]model.RenewalReceipt     `json:"renewal_receipts,omitempty"`
	DeclaredExpiryItems map[string]model.DeclaredExpiryItem `json:"declared_expiry_items,omitempty"`
}

// TaskResultReceipt is the compact, durable idempotency record retained for a
// task target even after bounded result history evicts the display payload.
type TaskResultReceipt struct {
	TaskID  string `json:"task_id"`
	NodeID  string `json:"node_id"`
	LeaseID string `json:"lease_id"`
	Digest  string `json:"digest"`
}

// TaskExecContext is the agent's execution posture as of the moment a result
// was recorded, pinned so a later reader is not told about a configuration the
// run never had.
//
// The live posture lives in Server.agentRuntime, which is an in-memory map: it
// is empty after a restart until each node reports again, and it moves whenever
// an agent is restarted with different flags. Neither is a good basis for
// reading a result from last week. What decides whether a run could see
// privileged state is what was true when it ran.
type TaskExecContext struct {
	TaskID string `json:"task_id"`
	NodeID string `json:"node_id"`
	// Sandbox is the agent's reported hardening level, e.g.
	// "linux-rlimit-process-group". Empty when the node had not reported one.
	Sandbox string `json:"sandbox,omitempty"`
	// NonRoot is the fact that matters most: an unprivileged agent reads nothing
	// for any probe that needs root, and a script that hides stderr reports that
	// as a clean exit.
	NonRoot      bool `json:"non_root,omitempty"`
	RootExec     bool `json:"root_exec,omitempty"`
	ExecDisabled bool `json:"exec_disabled,omitempty"`
	// ReportedAt is when the AGENT reported this posture; RecordedAt is when the
	// result arrived. A wide gap means the posture is stale relative to the run.
	ReportedAt time.Time `json:"reported_at,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Node capability enrolment: which capabilities an operator has allowed to act
// on one node. Deliberately separate from role/tags/groups, which say what a
// node IS, and from agent_runtime, which says what the agent can do right now.
// Those are three different questions, and dispatch needs all three: a node can
// be perfectly capable and still be one an operator has decided to leave alone.
const (
	// CapabilityEnrolled allows the capability to act on this node.
	CapabilityEnrolled = "enrolled"
	// CapabilityExcluded refuses it, and records why. Distinct from having no
	// record at all: a NAT box with no exposed port is not "not got to yet",
	// it is "deliberately out, until port forwarding exists". Losing that
	// distinction is what makes an exclusion list decay into a backlog.
	CapabilityExcluded = "excluded"
)

// CapabilityPolicy is the operator's decision about whether one capability's
// gate is live on this fleet.
//
// Whether a gate is enforced is policy, not mechanism: the code knows how to
// resolve scope and what a sensible default is, but only the operator knows
// when their fleet has been curated enough to switch a capability on without
// refusing work that should succeed. Baking that into a compile-time constant
// meant a release per capability, on a product people self-host.
type CapabilityPolicy struct {
	Capability string    `json:"capability"`
	Enforced   bool      `json:"enforced"`
	ActorID    string    `json:"actor_id,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type NodeCapability struct {
	NodeID     string `json:"node_id"`
	Capability string `json:"capability"`
	State      string `json:"state"`
	// Reason is required for excluded, so a decision keeps its justification
	// where the decision lives rather than in a chat log.
	Reason    string    `json:"reason,omitempty"`
	ActorID   string    `json:"actor_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ApprovalRejection records who rejected an approval and when.
//
// The approval row itself cannot say: its model lives in the SDK and carries
// ApprovedBy but no rejecting actor, and an approval that a node's task
// failed is also marked rejected, with the approver still in ApprovedBy. So a
// console reading "rejected" had to guess whether a person said no or a task
// died, and it guessed from ApprovedBy being empty. This is the signal that
// guess stood in for: written only when a principal rejects, absent when the
// node did.
type ApprovalRejection struct {
	ApprovalID string    `json:"approval_id"`
	ActorID    string    `json:"actor_id"`
	At         time.Time `json:"at"`
}

func nodeCapabilityKey(nodeID, capability string) string {
	return nodeID + "\x00" + capability
}

type Store struct {
	mu                 sync.Mutex
	path               string
	state              State
	metricsPersistedAt map[string]time.Time
	monitorPersistedAt map[string]time.Time
	cipher             secret.Cipher // at-rest encryptor for persisted credentials
	wal                *audit.WAL    // append-only tamper-evident audit log; nil for in-memory stores
	walPath            string
	walAnchorPath      string
	// The last chain walk, guarded separately so a readiness probe reading it
	// never queues behind a long write holding mu.
	auditVerifyMu   sync.Mutex
	lastAuditVerify AuditWALVerification
	runtimeBoltHot  *BoltStateStore // optional record-level sidecar for high-churn runtime domains
	// pathDegraded holds the degraded evaluator's records without the hot
	// store (monitor_degraded.go). Guarded by mu.
	pathDegraded       map[MonitorPair]PathDegradedRecord
	runtimeBoltHotPath string
	syncParentDir      func(string) error
	// taskQueueDeadline is how long a task may sit undelivered before the
	// control plane stops offering it. Zero (the default) never expires, so
	// store-and-forward behaves exactly as it always has until an operator
	// opts in. Guarded by mu.
	taskQueueDeadline  time.Duration
	durabilityDegraded bool // guarded by mu; only a confirmed parent sync clears it
	testPersistCalls   int  // tests only: counts authoritative JSON persistence attempts
	// The received_at of each node's liveness record and guard reality snapshot
	// as the state file holds them, refreshed from every committed JSON write.
	// Guarded by mu.
	livenessOnDisk     map[string]time.Time
	guardRealityOnDisk map[string]time.Time
	// reportClock is the received_at of the latest liveness or guard reality
	// report, and reportClockAtCommit what it was at the last committed write.
	// A copy on disk newer than reportClockAtCommit was written after the
	// clock stepped back and is as fresh as that write (reportClockDueLocked).
	// Guarded by mu.
	reportClock         time.Time
	reportClockAtCommit time.Time
	// metricsPersistedAt above is each node's LastSeen as the state file holds
	// it, seeded at open and refreshed from every committed JSON write.
	// clocksUnflushed is set when a heartbeat, a token use or a DDNS run that
	// changed nothing moved a clock in memory without a write, cleared by the
	// next committed write, and written by Close. Guarded by mu.
	clocksUnflushed bool
	// leaseHold is set by SetLeaseHold.
	leaseHold func() bool
	// tokenUseWrittenAt is when a token's use last wrote the state
	// (token_access.go).
	tokenUseWrittenAt map[string]time.Time
	// loadedLastSeen is each node's LastSeen as Open read it from the state
	// file. While a node's LastSeen still equals it, the node has not beaten
	// in this process and the value is a lower bound (NodeLastSeenDiskLag).
	// Written only by Open. Guarded by mu.
	loadedLastSeen map[string]time.Time
	// testNow is the heartbeat clock in tests; nil means time.Now.
	testNow func() time.Time
	// testBeforePathDegradedWrite runs in PutPathDegradedRecord after the
	// first existence check and before the bolt write, outside the lock, so
	// a test can put a delete in that window. Tests only; set before use.
	testBeforePathDegradedWrite func(MonitorPair)
	// closed is set by the first Close. A later Close does nothing: the bolt
	// sidecar is gone by then, so a write would put its domains in the JSON
	// file. Guarded by mu.
	closed bool
	// notify is the notification outbox (notify_outbox.go). Guarded by mu.
	notify notifyOutbox
	// incidentBook holds incidents and maintenance windows (incidents.go).
	// Guarded by mu.
	incidentBook incidentBook
	// linkIndex resolves link tokens without a scan, and shareGen counts
	// share writes so the index knows when it is out of date; see
	// link_token_index.go. Guarded by mu.
	linkIndex *linkTokenIndex
	shareGen  uint64
	// vpnLinkGen counts identity writes for the same index.
	vpnLinkGen uint64
	// guardSuperseded holds the applies the lease superseded until the
	// server audits them (guard_writers.go). Guarded by mu.
	guardSuperseded []GuardSupersession
}

// NetGuardCompileSnapshot is one immutable, revision-consistent view of every
// store record that can affect compilation for a node.
type NetGuardCompileSnapshot struct {
	Node    model.Node
	Binding model.NodeGuardBinding
	// HasBinding is false when Binding was synthesised for a node with no
	// stored binding: an empty, observe-only intent that lets review and
	// suggestions run without creating a record.
	HasBinding  bool
	Groups      []model.SecurityGroup
	GuardZones  []model.GuardZone
	NFTInputs   model.NFTInputs
	HasNFTInput bool
	Nodes       map[string]model.Node
	// Derived is every security group the node receives through a node
	// group's binding, in compile order (design 32 D3). Their rules follow
	// the node's own in Groups only while the binding is managed: a group
	// binding never adopts a node.
	Derived []DerivedGuardGroup
	// RemoteGroups holds the resolved members, sorted by node id, of every
	// node group that a rule in Binding.Overrides or Groups names as its
	// remote.
	RemoteGroups map[string][]string
}

var ErrNetGuardCompileNodeNotFound = errors.New("netguard compile node not found")

// NetGuardCompileSnapshot captures all compiler inputs under one store lock so
// review, approval, and result validation cannot observe a combination of
// policy revisions that never existed together.
func (s *Store) NetGuardCompileSnapshot(nodeID string) (NetGuardCompileSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[nodeID]
	if !ok {
		return NetGuardCompileSnapshot{}, fmt.Errorf("%w: %q", ErrNetGuardCompileNodeNotFound, nodeID)
	}
	// An unbound or legacy node compiles as an empty observe-only binding.
	// Compile refuses it with ErrNodeUnmanaged, so nothing can be planned from
	// it, but review can still lint reality against no intent and Suggest can
	// say which listeners have no allow. Nothing is written: the binding lives
	// only in this snapshot.
	binding, hasBinding := s.state.GuardBindings[nodeID]
	if !hasBinding {
		binding = model.NodeGuardBinding{NodeID: nodeID}
	}
	snapshot := NetGuardCompileSnapshot{
		Node:       cloneNode(node),
		Binding:    cloneNodeGuardBinding(binding),
		HasBinding: hasBinding,
		Groups:     make([]model.SecurityGroup, 0, len(binding.GroupIDs)),
		GuardZones: make([]model.GuardZone, 0, len(s.state.GuardZones)),
		Nodes:      make(map[string]model.Node, len(s.state.Nodes)),
	}
	for _, groupID := range binding.GroupIDs {
		group, ok := s.state.SecurityGroups[groupID]
		if !ok {
			return NetGuardCompileSnapshot{}, fmt.Errorf("security group %q not found", groupID)
		}
		snapshot.Groups = append(snapshot.Groups, cloneSecurityGroup(group))
	}
	// The one place derived groups join a compile, so the operator path,
	// the system path, the beacon closure and the preview all see them.
	snapshot.Derived = s.derivedGuardGroupsLocked(node, binding.GroupIDs)
	if hasBinding && binding.Managed {
		for _, derived := range snapshot.Derived {
			group, ok := s.state.SecurityGroups[derived.SecurityGroupID]
			if !ok {
				return NetGuardCompileSnapshot{}, fmt.Errorf("security group %q bound to node group %q not found", derived.SecurityGroupID, derived.NodeGroupName)
			}
			snapshot.Groups = append(snapshot.Groups, cloneSecurityGroup(group))
		}
	}
	snapshot.RemoteGroups = s.remoteGroupMembersLocked(binding.Overrides, snapshot.Groups)
	for _, zone := range s.state.GuardZones {
		snapshot.GuardZones = append(snapshot.GuardZones, cloneGuardZone(zone))
	}
	sort.Slice(snapshot.GuardZones, func(i, j int) bool { return snapshot.GuardZones[i].ID < snapshot.GuardZones[j].ID })
	if inputs, ok := s.state.NFTInputs[nodeID]; ok {
		snapshot.NFTInputs = cloneNFTInputs(inputs)
		snapshot.HasNFTInput = true
	}
	for id, candidate := range s.state.Nodes {
		snapshot.Nodes[id] = cloneNode(candidate)
	}
	return snapshot, nil
}

// Open loads (or initializes) the store at path, resolving the at-rest
// encryption cipher from the environment or a key file under the data
// directory (see secret.Resolve). An empty path yields an in-memory store with
// encryption disabled (nothing is persisted).
func Open(path string) (*Store, error) {
	var cph secret.Cipher
	if path == "" {
		cph = secret.Disabled()
	} else {
		res, err := secret.Resolve(filepath.Dir(path), "")
		if err != nil {
			return nil, fmt.Errorf("store: resolve master key: %w", err)
		}
		cph = res.Cipher
	}
	return OpenWithCipher(path, cph)
}

// OpenWithCipher is Open with an explicitly supplied at-rest cipher. main uses
// it after logging the resolved key source; tests use it to inject a known
// cipher. A nil cipher disables encryption.
func OpenWithCipher(path string, cph secret.Cipher) (*Store, error) {
	return openWithCipher(path, cph, syncDir)
}

// openWithCipher lets store tests inject the startup directory sync without
// widening the public constructor or persistence API.
func openWithCipher(path string, cph secret.Cipher, syncParentDir func(string) error) (*Store, error) {
	if cph == nil {
		cph = secret.Disabled()
	}
	if syncParentDir == nil {
		syncParentDir = syncDir
	}
	s := &Store{
		path:               path,
		state:              emptyState(),
		metricsPersistedAt: map[string]time.Time{},
		monitorPersistedAt: map[string]time.Time{},
		cipher:             cph,
		syncParentDir:      syncParentDir,
	}
	if path == "" {
		// No file, no WAL, nothing to verify. Recording that explicitly keeps
		// "there is nothing to check" distinct from "the check never ran".
		s.recordDisabledAuditWAL(time.Now())
		return s, nil
	}
	if !cph.Enabled() {
		data, readErr := os.ReadFile(path) // #nosec G304 -- the path is the server's own state path, not request input
		if readErr == nil && len(data) != 0 {
			var probe State
			if err := json.Unmarshal(data, &probe); err != nil {
				return nil, err
			}
			if err := rejectSubscriptionSecretsWithoutCipher(probe, cph); err != nil {
				return nil, fmt.Errorf("store: %w", err)
			}
		} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
	}
	walPath := path + ".audit-wal"
	walAnchorPath := path + ".audit-anchor"
	wal, err := audit.OpenAnchoredWAL(walPath, walAnchorPath)
	if err != nil {
		return nil, err
	}
	s.wal = wal
	s.walPath = walPath
	s.walAnchorPath = walAnchorPath
	// OpenAnchoredWAL refuses to open a chain that does not verify, so reaching
	// here is itself a successful verification. Seeding it means a probe that
	// arrives before the first background walk reports what is true rather than
	// "never checked".
	openHead, openCount := wal.Head()
	s.recordAuditWALVerification(audit.Result{Count: openCount, Head: openHead}, walAnchorPath != "", nil, time.Now())
	data, err := os.ReadFile(path) // #nosec G304 -- the path is the server's own state path, not request input
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		s.confirmParentDirDurability()
		return s, nil
	}
	if err := json.Unmarshal(data, &s.state); err != nil {
		return nil, err
	}
	migrateSubscriptionSecrets := subscriptionSecretsNeedMigration(s.state, s.cipher)
	restoreProjection(&s.state)
	if err := decryptState(&s.state, s.cipher); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s.ensureMaps()
	snapshots, err := validateCloneSubscriptionSnapshots(s.state.SubscriptionSnapshots)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s.state.SubscriptionSnapshots = snapshots
	if err := validateVpnUserCollections(s.state.VpnUsers, s.state.VpnUserSecrets); err != nil {
		return nil, fmt.Errorf("store: invalid vpn user secret collections: %w", err)
	}
	if err := validateManagedLineCollections(s.state.ManagedLines, s.state.ManagedLineSecrets); err != nil {
		return nil, fmt.Errorf("store: invalid managed line secret collections: %w", err)
	}
	if migrateSubscriptionSecrets {
		committed, err := s.persistState(s.jsonPersistState())
		if err != nil || !committed {
			return nil, fmt.Errorf("store: migrate subscription secrets: %w", err)
		}
	}
	s.seedMetricsPersistence()
	s.seedMonitorResultPersistence()
	s.noteReportClocksOnDisk(s.state)
	s.loadedLastSeen = make(map[string]time.Time, len(s.state.Nodes))
	for nodeID, n := range s.state.Nodes {
		if !n.LastSeen.IsZero() {
			s.loadedLastSeen[nodeID] = n.LastSeen
		}
	}
	s.settleServiceLedger()
	s.confirmParentDirDurability()
	return s, nil
}

// lastSeenSlackLocked is NodeLastSeenDiskLag while the node's LastSeen is the
// one Open loaded and the node has not beaten since, and zero once this
// process has seen it beat. Requires mu.
//
// yagni: the slack also applies after a clean Close, whose final write left
// every LastSeen exact. For a node that died in the few minutes before a
// restart, the Online flag, the node.offline audit row, the status history
// edge and the console status word move up to NodeLastSeenDiskLag late. The
// page does not move with the default 10 minute delay: the node is marked
// offline by 90 s plus the slack after its LastSeen, which is before start
// plus the delay. Only a node whose offline-alert-after tag sets a delay
// under that 6 min 30 s (the tag allows 2m and up) can page late, by at most
// 6 min 30 s less its delay. A clean-close marker in the state file, cleared
// by the first write after open, is the upgrade if that starts to matter.
func (s *Store) lastSeenSlackLocked(n model.Node) time.Duration {
	if loaded, ok := s.loadedLastSeen[n.ID]; ok && n.LastSeen.Equal(loaded) {
		return NodeLastSeenDiskLag
	}
	return 0
}

// NodeLastSeenSlack reports how far the node's LastSeen may trail its real
// last heartbeat: NodeLastSeenDiskLag until the node beats in this process
// after a restart, zero after.
func (s *Store) NodeLastSeenSlack(nodeID string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return 0
	}
	return s.lastSeenSlackLocked(n)
}

// heartbeatNow is the clock heartbeats are stamped and judged by.
func (s *Store) heartbeatNow() time.Time {
	if s.testNow != nil {
		return s.testNow().UTC()
	}
	return time.Now().UTC()
}

func subscriptionSecretsNeedMigration(st State, cph secret.Cipher) bool {
	for _, snapshot := range st.SubscriptionSnapshots {
		if snapshot.NeedsRewrite() {
			return true
		}
	}
	if cph == nil || !cph.Enabled() {
		return false
	}
	for _, snapshot := range st.SubscriptionSnapshots {
		if snapshot.Raw != "" && !secret.IsEnvelope(snapshot.Raw) {
			return true
		}
	}
	for _, share := range st.SubscriptionShares {
		if share.Token != "" && !secret.IsEnvelope(share.Token) {
			return true
		}
	}
	return false
}

func (s *Store) confirmParentDirDurability() {
	syncParentDir := s.syncParentDir
	if syncParentDir == nil {
		syncParentDir = syncDir
	}
	s.durabilityDegraded = syncParentDir(filepath.Dir(s.path)) != nil
}

// EnableRuntimeBoltHotStore moves high-churn runtime collections to a
// record-level bbolt sidecar while keeping the Store API and in-memory read
// model unchanged. It is intentionally opt-in so operators can canary the Phase
// C runtime cutover without changing the JSON control-plane store.
//
// The sidecar owns audit events, interactive sessions, proxy users, per-node
// proxy profiles, and proxy usage snapshots. Existing JSON values are imported
// into bbolt on first enable; existing bbolt values are merged back into memory
// on every enable so a restart recovers hot-domain writes that intentionally did
// not rewrite the whole JSON file.
func (s *Store) EnableRuntimeBoltHotStore(path string) error {
	if path == "" {
		return errors.New("runtime bbolt hot store path is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runtimeBoltHot != nil {
		if s.runtimeBoltHotPath == path {
			return nil
		}
		return fmt.Errorf("runtime bbolt hot store already enabled at %s", s.runtimeBoltHotPath)
	}
	if err := rejectSubscriptionSecretsWithoutCipher(s.state, s.cipher); err != nil {
		return err
	}
	bs, err := OpenBoltState(path, s.cipher)
	if err != nil {
		return err
	}
	if err := syncRuntimeBoltHotState(bs, s.state); err != nil {
		_ = bs.Close()
		return err
	}
	// Audit is deliberately excluded: from here on bolt owns the log and reads
	// walk it with a cursor. Pulling it into State was what made a boot cost
	// gigabytes and, on a 3.8 GB host, eventually cost the boot itself.
	hot, err := bs.ExportStateWithoutAudit()
	if err != nil {
		_ = bs.Close()
		return err
	}
	// Whether the file still carries the two domains that just moved. The point
	// of moving them is that state.json stops being rewritten with them in it,
	// which only takes effect once the stale copy is actually dropped.
	staleInJSON := len(s.state.KV) > 0 || len(s.state.Static) > 0 || len(s.state.MonResults) > 0
	mergeRuntimeBoltHotState(&s.state, hot)
	// syncRuntimeBoltHotState has just copied any JSON-side events into bolt,
	// so the in-memory copy is now a duplicate of durable state that nothing
	// reads. Dropping it is the point of the move.
	s.state.Audit = nil
	s.seedMetricsPersistence()
	// Every result is a record-level write from here on, so the JSON
	// throttle's bookkeeping has nothing left to describe.
	s.monitorPersistedAt = map[string]time.Time{}
	s.runtimeBoltHot = bs
	s.runtimeBoltHotPath = path
	if staleInJSON {
		// Now that runtimeBoltHot is set, jsonPersistState excludes both domains,
		// so this write is what removes them from the file. A failure here is not
		// fatal — bolt already holds the entries and the migration flag is set,
		// so the next successful write drops them instead.
		_ = s.Save()
	}
	return nil
}

func syncRuntimeBoltHotState(bs *BoltStateStore, st State) error {
	existing, err := bs.ExportStateWithoutAudit()
	if err != nil {
		return err
	}
	subscriptionAuthorityInitialized, err := bs.subscriptionHotAuthorityInitialized()
	if err != nil {
		return err
	}
	// Dedupe the candidates against bolt, not bolt against the candidates. The
	// candidate set is whatever the JSON state still carries; the durable log
	// is unbounded, so it is read once and only the answer is kept.
	candidates := map[string]struct{}{}
	for _, ev := range st.Audit {
		candidates[auditEventStorageKey(ev)] = struct{}{}
	}
	for _, ev := range st.LineChainAuditEvidence {
		candidates[auditEventStorageKey(ev)] = struct{}{}
	}
	seenAudit, err := bs.AuditEventKeysPresent(candidates)
	if err != nil {
		return err
	}
	for _, ev := range st.Audit {
		if _, ok := seenAudit[auditEventStorageKey(ev)]; ok {
			continue
		}
		if err := bs.AppendAudit(ev); err != nil {
			return err
		}
		seenAudit[auditEventStorageKey(ev)] = struct{}{}
	}
	for _, ev := range st.LineChainAuditEvidence {
		if _, ok := seenAudit[auditEventStorageKey(ev)]; ok {
			continue
		}
		if err := bs.AppendAudit(ev); err != nil {
			return err
		}
		seenAudit[auditEventStorageKey(ev)] = struct{}{}
	}
	now := time.Now().UTC()
	for _, sess := range st.Sessions {
		if _, ok := existing.Sessions[sess.ID]; !ok && sess.Active(now) {
			if err := bs.PutSession(sess); err != nil {
				return err
			}
		}
	}
	for _, user := range st.ProxyUsers {
		if current, ok := existing.ProxyUsers[user.ID]; ok && !user.UpdatedAt.After(current.UpdatedAt) {
			continue
		}
		if err := bs.UpsertProxyUser(user); err != nil {
			return err
		}
	}
	for _, profile := range st.ProxyProfiles {
		if current, ok := existing.ProxyProfiles[profile.NodeID]; ok && !profile.UpdatedAt.After(current.UpdatedAt) {
			continue
		}
		if err := bs.UpsertProxyNodeProfile(profile); err != nil {
			return err
		}
	}
	for _, snapshot := range st.ProxyUsage {
		if current, ok := existing.ProxyUsage[snapshot.NodeID]; ok && !snapshot.At.After(current.At) {
			continue
		}
		if err := bs.UpsertProxyUsageSnapshot(snapshot); err != nil {
			return err
		}
	}
	if err := bs.SeedUsageDays(st.UsageDayNodes, st.UsageDayUsers); err != nil {
		return err
	}
	if err := bs.SeedNodeStatusEvents(st.NodeStatusEvents); err != nil {
		return err
	}
	if !subscriptionAuthorityInitialized {
		if err := bs.initializeSubscriptionHotAuthority(mergeSubscriptionHotSeed(st, existing)); err != nil {
			return err
		}
	}
	// KV and Static are moving out of the JSON state. Entries written under the
	// old behaviour live only there, so they are pushed across: without this they
	// would vanish the moment the JSON copy stopped being read.
	//
	// Exactly once, and guarded by a flag rather than by "is bolt empty". The
	// JSON file keeps its stale copy until the next write, so a second run would
	// push back every entry deleted since the first one and resurrect it.
	migrated, err := bs.KVStaticMigrated()
	if err != nil {
		return err
	}
	if !migrated {
		for key, entry := range st.KV {
			if _, ok := existing.KV[key]; ok {
				continue
			}
			if err := bs.migrateKV(entry); err != nil {
				return err
			}
		}
		for key, obj := range st.Static {
			if _, ok := existing.Static[key]; ok {
				continue
			}
			if err := bs.migrateStatic(obj); err != nil {
				return err
			}
		}
		if err := bs.MarkKVStaticMigrated(); err != nil {
			return err
		}
	}
	// Monitor results leave the JSON state the same way, exactly once and
	// behind their own flag. Production had no monitors when this moved, but
	// a self-hosted store may carry history, and the latest records and
	// failure streaks the alert hold reads are rebuilt from it.
	return bs.MigrateMonitorResults(st.MonResults, monitorHistoryLimitsOf(st.MonitorSettings))
}

func mergeSubscriptionHotSeed(jsonState, unmarkedBolt State) State {
	merged := jsonState
	merged.SubscriptionShares = make(map[string]model.SubscriptionShare, len(jsonState.SubscriptionShares)+len(unmarkedBolt.SubscriptionShares))
	for id, share := range unmarkedBolt.SubscriptionShares {
		merged.SubscriptionShares[id] = share
	}
	for id, share := range jsonState.SubscriptionShares {
		if existing, ok := merged.SubscriptionShares[id]; ok && !share.UpdatedAt.After(existing.UpdatedAt) {
			continue
		}
		merged.SubscriptionShares[id] = share
	}
	merged.SubscriptionSnapshots = make(map[string]model.SubscriptionSnapshot, len(jsonState.SubscriptionSnapshots)+len(unmarkedBolt.SubscriptionSnapshots))
	for key, snapshot := range unmarkedBolt.SubscriptionSnapshots {
		merged.SubscriptionSnapshots[key] = snapshot
	}
	for key, snapshot := range jsonState.SubscriptionSnapshots {
		if existing, ok := merged.SubscriptionSnapshots[key]; ok && !subscriptionSnapshotNewer(snapshot, existing) {
			continue
		}
		merged.SubscriptionSnapshots[key] = snapshot
	}
	return merged
}

func subscriptionSnapshotNewer(candidate, current model.SubscriptionSnapshot) bool {
	if !candidate.LastAttemptAt.Equal(current.LastAttemptAt) {
		return candidate.LastAttemptAt.After(current.LastAttemptAt)
	}
	return candidate.FetchedAt.After(current.FetchedAt)
}

func mergeRuntimeBoltHotState(dst *State, hot State) {
	// Audit is not merged. Its caller passes a State exported without the log
	// precisely so it is never held; the merge that used to happen here built a
	// second copy and then sorted it, which on a real deployment was the single
	// largest allocation the process ever made.
	if len(hot.Sessions) > 0 {
		dst.Sessions = hot.Sessions
	}
	if len(hot.ProxyUsers) > 0 {
		dst.ProxyUsers = hot.ProxyUsers
	}
	if len(hot.ProxyProfiles) > 0 {
		dst.ProxyProfiles = hot.ProxyProfiles
	}
	if len(hot.ProxyUsage) > 0 {
		dst.ProxyUsage = hot.ProxyUsage
	}
	// Day rollups are bolt-only once the hot store is on: the seed copied any
	// JSON-side rows across, and reads go to bolt, so a copy here would only
	// be a stale duplicate that jsonPersistState drops on the next write.
	dst.UsageDayNodes = map[string]UsageDayNode{}
	dst.UsageDayUsers = map[string]UsageDayUser{}
	dst.NodeStatusEvents = map[string]NodeStatusEvent{}
	dst.MonResults = map[string][]MonitorResultRecord{}
	// Once enabled, Bolt is authoritative for these hot collections, including
	// explicit empty/delete state. Conditional non-empty merge resurrects records
	// from the stale JSON bootstrap after a valid hot deletion.
	dst.SubscriptionShares = hot.SubscriptionShares
	dst.SubscriptionSnapshots = hot.SubscriptionSnapshots
	// Same reasoning for KV and Static, which are no longer written to the JSON
	// state at all. An empty bolt means empty, and taking the length as
	// permission to keep the stale JSON copy would resurrect every entry ever
	// deleted.
	dst.KV = hot.KV
	dst.Static = hot.Static
	dst.ensureMaps()
}

func auditEventStorageKey(ev model.AuditEvent) string {
	if ev.ID != "" {
		return ev.ID
	}
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s", ev.At.UTC().Format(time.RFC3339Nano), ev.Action, ev.Scope, ev.Decision, ev.CorrelationID)
}

func (s *Store) seedMetricsPersistence() {
	for nodeID, n := range s.state.Nodes {
		if !n.LastSeen.IsZero() {
			s.metricsPersistedAt[nodeID] = n.LastSeen
		}
	}
}

func (s *Store) seedMonitorResultPersistence() {
	for monitorID, series := range s.state.MonResults {
		for _, r := range series {
			if r.NodeID == "" || r.At.IsZero() {
				continue
			}
			key := monitorResultPersistenceKey(monitorID, r.NodeID)
			if prev, ok := s.monitorPersistedAt[key]; !ok || r.At.After(prev) {
				s.monitorPersistedAt[key] = r.At
			}
		}
	}
}

func monitorResultPersistenceKey(monitorID, nodeID string) string {
	return monitorID + "\x00" + nodeID
}

func emptyState() State {
	return State{
		Users:                   map[string]model.User{},
		Tokens:                  map[string]model.Token{},
		Nodes:                   map[string]model.Node{},
		Tasks:                   map[string]model.Task{},
		TaskResultReceipts:      map[string]TaskResultReceipt{},
		TaskTargetStates:        map[string]TaskTargetState{},
		KV:                      map[string]model.KVEntry{},
		PluginSecrets:           map[string]model.KVEntry{},
		VpnUsers:                map[string]VpnUserPublicRecord{},
		VpnUserSecrets:          map[string]VpnUserSecretRecord{},
		ManagedLines:            map[string]ManagedLinePublicRecord{},
		ManagedLineSecrets:      map[string]ManagedLineSecretRecord{},
		LineChainDefinitions:    map[string]LineChainDefinition{},
		LineChainAttempts:       map[string]LineChainAttempt{},
		LineChainAuditEvidence:  map[string]model.AuditEvent{},
		SubscriptionShares:      map[string]model.SubscriptionShare{},
		SubscriptionSnapshots:   map[string]model.SubscriptionSnapshot{},
		Static:                  map[string]model.StaticObject{},
		StorageBuckets:          map[string]model.StorageBucket{},
		StorageBindings:         map[string]model.StorageBinding{},
		StorageTokens:           map[string]model.StorageAccessToken{},
		Plugins:                 map[string]model.PluginInstallation{},
		Approvals:               map[string]model.Approval{},
		Sessions:                map[string]auth.Session{},
		DDNS:                    map[string]model.DDNSProfile{},
		Monitors:                map[string]model.Monitor{},
		MonResults:              map[string][]MonitorResultRecord{},
		LogSources:              map[string]model.LogSource{},
		TraceSessions:           map[string]model.TraceSession{},
		NotifyChannels:          map[string]model.NotifyChannel{},
		NotifyRules:             map[string]model.NotifyRule{},
		NotifyRuleOptions:       map[string]NotifyRuleOptions{},
		CheckDefinitions:        map[string]model.CheckDefinition{},
		NotifyChannelOptions:    map[string]NotifyChannelOptions{},
		ProbeTargets:            map[string]ProbeTarget{},
		NotifyWebhooks:          map[string]NotifyWebhook{},
		NotifyWebhookDeliveries: map[string][]NotifyWebhookDelivery{},
		Tunnels:                 map[string]model.TunnelProfile{},
		MachineProfiles:         map[string]model.MachineProfile{},
		MachineVendors:          map[string]model.MachineVendor{},
		NFTInputs:               map[string]model.NFTInputs{},
		SecurityGroups:          map[string]model.SecurityGroup{},
		GuardZones:              map[string]model.GuardZone{},
		GuardBindings:           map[string]model.NodeGuardBinding{},
		NodeGroupGuardBindings:  map[string]model.NodeGroupGuardBinding{},
		SSHGuardRetirements:     map[string]SSHGuardRetirement{},
		GuardRealitySnapshots:   map[string]GuardRealitySnapshot{},
		SingBoxLiveness:         map[string]SingBoxLiveness{},
		NodeOfflineAlerts:       map[string]time.Time{},
		LineClientTemplates:     map[string]LineClientTemplate{},
		DNSDeployments:          map[string]model.DNSDeployment{},
		NetPolicies:             map[string]model.NetPolicy{},
		Groups:                  map[string]model.Group{},
		GroupPolicies:           map[string]model.GroupNetPolicy{},
		GeoRouting:              map[string]model.GeoRouting{},
		AgentUpdates:            map[string]model.AgentUpdatePolicy{},
		AgentArtifactManifests:  map[string]AgentArtifactManifest{},
		ProxyInbounds:           map[string]model.ProxyInbound{},
		ProxyUsers:              map[string]model.ProxyUser{},
		ProxyProfiles:           map[string]model.ProxyNodeProfile{},
		ProxyUsage:              map[string]model.ProxyUsageSnapshot{},
		UsageDayNodes:           map[string]UsageDayNode{},
		UsageDayUsers:           map[string]UsageDayUser{},
		NodeStatusEvents:        map[string]NodeStatusEvent{},
		TOTPChallenges:          map[string]auth.TOTPChallenge{},
		OIDCProviders:           map[string]model.OIDCProvider{},
		OIDCIdentities:          map[string]model.OIDCIdentity{},
		OIDCAuthStates:          map[string]auth.OIDCAuthState{},
		WebAuthnCreds:           map[string]auth.WebAuthnCredential{},

		WebAuthnChallenges: map[string]auth.WebAuthnChallenge{},
		Migrations:         map[string]time.Time{},
	}
}

func (st *State) ensureMaps() {
	if st.Users == nil {
		st.Users = map[string]model.User{}
	}
	if st.Tokens == nil {
		st.Tokens = map[string]model.Token{}
	}
	if st.Nodes == nil {
		st.Nodes = map[string]model.Node{}
	}
	if st.Tasks == nil {
		st.Tasks = map[string]model.Task{}
	}
	if st.TaskResultReceipts == nil {
		st.TaskResultReceipts = map[string]TaskResultReceipt{}
	}
	if st.TaskTargetStates == nil {
		st.TaskTargetStates = map[string]TaskTargetState{}
	}
	if st.KV == nil {
		st.KV = map[string]model.KVEntry{}
	}
	if st.PluginSecrets == nil {
		st.PluginSecrets = map[string]model.KVEntry{}
	}
	if st.VpnUsers == nil {
		st.VpnUsers = map[string]VpnUserPublicRecord{}
	}
	if st.VpnUserSecrets == nil {
		st.VpnUserSecrets = map[string]VpnUserSecretRecord{}
	}
	if st.ManagedLines == nil {
		st.ManagedLines = map[string]ManagedLinePublicRecord{}
	}
	if st.ManagedLineSecrets == nil {
		st.ManagedLineSecrets = map[string]ManagedLineSecretRecord{}
	}
	if st.LineChainDefinitions == nil {
		st.LineChainDefinitions = map[string]LineChainDefinition{}
	}
	if st.LineChainAttempts == nil {
		st.LineChainAttempts = map[string]LineChainAttempt{}
	}
	if st.LineChainAuditEvidence == nil {
		st.LineChainAuditEvidence = map[string]model.AuditEvent{}
	}
	if st.SubscriptionShares == nil {
		st.SubscriptionShares = map[string]model.SubscriptionShare{}
	}
	if st.SubscriptionSnapshots == nil {
		st.SubscriptionSnapshots = map[string]model.SubscriptionSnapshot{}
	}
	if st.Static == nil {
		st.Static = map[string]model.StaticObject{}
	}
	if st.StorageBuckets == nil {
		st.StorageBuckets = map[string]model.StorageBucket{}
	}
	if st.StorageBindings == nil {
		st.StorageBindings = map[string]model.StorageBinding{}
	}
	if st.StorageTokens == nil {
		st.StorageTokens = map[string]model.StorageAccessToken{}
	}
	if st.Plugins == nil {
		st.Plugins = map[string]model.PluginInstallation{}
	}
	if st.Approvals == nil {
		st.Approvals = map[string]model.Approval{}
	}
	if st.Sessions == nil {
		st.Sessions = map[string]auth.Session{}
	}
	if st.DDNS == nil {
		st.DDNS = map[string]model.DDNSProfile{}
	}
	if st.Monitors == nil {
		st.Monitors = map[string]model.Monitor{}
	}
	if st.MonResults == nil {
		st.MonResults = map[string][]MonitorResultRecord{}
	}
	if st.LogSources == nil {
		st.LogSources = map[string]model.LogSource{}
	}
	if st.TraceSessions == nil {
		st.TraceSessions = map[string]model.TraceSession{}
	}
	if st.NotifyChannels == nil {
		st.NotifyChannels = map[string]model.NotifyChannel{}
	}
	if st.NotifyRules == nil {
		st.NotifyRules = map[string]model.NotifyRule{}
	}
	if st.NotifyRuleOptions == nil {
		st.NotifyRuleOptions = map[string]NotifyRuleOptions{}
	}
	if st.CheckDefinitions == nil {
		st.CheckDefinitions = map[string]model.CheckDefinition{}
	}
	if st.ProbeTargets == nil {
		st.ProbeTargets = map[string]ProbeTarget{}
	}
	if st.NotifyChannelOptions == nil {
		st.NotifyChannelOptions = map[string]NotifyChannelOptions{}
	}
	if st.NotifyWebhooks == nil {
		st.NotifyWebhooks = map[string]NotifyWebhook{}
	}
	if st.NotifyWebhookDeliveries == nil {
		st.NotifyWebhookDeliveries = map[string][]NotifyWebhookDelivery{}
	}
	if st.Tunnels == nil {
		st.Tunnels = map[string]model.TunnelProfile{}
	}
	if st.MachineProfiles == nil {
		st.MachineProfiles = map[string]model.MachineProfile{}
	}
	if st.MachineVendors == nil {
		st.MachineVendors = map[string]model.MachineVendor{}
	}
	if st.NFTInputs == nil {
		st.NFTInputs = map[string]model.NFTInputs{}
	}
	// Nil-checked so a pre-design-13 on-disk state file upgrades cleanly to
	// empty netguard collections on load.
	if st.SecurityGroups == nil {
		st.SecurityGroups = map[string]model.SecurityGroup{}
	}
	if st.GuardZones == nil {
		st.GuardZones = map[string]model.GuardZone{}
	}
	if st.GuardBindings == nil {
		st.GuardBindings = map[string]model.NodeGuardBinding{}
	}
	if st.NodeGroupGuardBindings == nil {
		st.NodeGroupGuardBindings = map[string]model.NodeGroupGuardBinding{}
	}
	if st.SSHGuardRetirements == nil {
		st.SSHGuardRetirements = map[string]SSHGuardRetirement{}
	}
	if st.GuardRealitySnapshots == nil {
		st.GuardRealitySnapshots = map[string]GuardRealitySnapshot{}
	}
	if st.SingBoxLiveness == nil {
		st.SingBoxLiveness = map[string]SingBoxLiveness{}
	}
	if st.NodeOfflineAlerts == nil {
		st.NodeOfflineAlerts = map[string]time.Time{}
	}
	if st.LineClientTemplates == nil {
		st.LineClientTemplates = map[string]LineClientTemplate{}
	}
	if st.DNSDeployments == nil {
		st.DNSDeployments = map[string]model.DNSDeployment{}
	}
	if st.NetPolicies == nil {
		st.NetPolicies = map[string]model.NetPolicy{}
	}
	// Nil-checked here so an existing on-disk state file from before grouping
	// upgrades cleanly to an empty groups/group-policies collection on load.
	if st.Groups == nil {
		st.Groups = map[string]model.Group{}
	}
	if st.GroupPolicies == nil {
		st.GroupPolicies = map[string]model.GroupNetPolicy{}
	}
	// A policy stored before versions existed reads as version 1, so two
	// editors who read it before its first save still conflict instead of
	// the later one silently winning. Kept in memory; the next save writes it.
	for id, gp := range st.GroupPolicies {
		if gp.Version < 1 {
			gp.Version = 1
			st.GroupPolicies[id] = gp
		}
	}
	if st.GeoRouting == nil {
		st.GeoRouting = map[string]model.GeoRouting{}
	}
	if st.AgentUpdates == nil {
		st.AgentUpdates = map[string]model.AgentUpdatePolicy{}
	}
	if st.ProxyInbounds == nil {
		st.ProxyInbounds = map[string]model.ProxyInbound{}
	}
	if st.ProxyUsers == nil {
		st.ProxyUsers = map[string]model.ProxyUser{}
	}
	if st.ProxyProfiles == nil {
		st.ProxyProfiles = map[string]model.ProxyNodeProfile{}
	}
	if st.ProxyUsage == nil {
		st.ProxyUsage = map[string]model.ProxyUsageSnapshot{}
	}
	if st.UsageDayNodes == nil {
		st.UsageDayNodes = map[string]UsageDayNode{}
	}
	if st.UsageDayUsers == nil {
		st.UsageDayUsers = map[string]UsageDayUser{}
	}
	if st.NodeStatusEvents == nil {
		st.NodeStatusEvents = map[string]NodeStatusEvent{}
	}
	if st.TOTPChallenges == nil {
		st.TOTPChallenges = map[string]auth.TOTPChallenge{}
	}
	if st.OIDCProviders == nil {
		st.OIDCProviders = map[string]model.OIDCProvider{}
	}
	if st.OIDCIdentities == nil {
		st.OIDCIdentities = map[string]model.OIDCIdentity{}
	}
	if st.OIDCAuthStates == nil {
		st.OIDCAuthStates = map[string]auth.OIDCAuthState{}
	}
	// Nil-checked so a state file written before passkeys existed upgrades cleanly
	// to empty passkey collections on load.
	if st.WebAuthnCreds == nil {
		st.WebAuthnCreds = map[string]auth.WebAuthnCredential{}
	}
	if st.WebAuthnChallenges == nil {
		st.WebAuthnChallenges = map[string]auth.WebAuthnChallenge{}
	}
	if st.Migrations == nil {
		st.Migrations = map[string]time.Time{}
	}
	if st.AgentArtifactManifests == nil {
		st.AgentArtifactManifests = map[string]AgentArtifactManifest{}
	}
	if st.NodeAliases == nil {
		st.NodeAliases = map[string]string{}
	}
	if st.ChangeSets == nil {
		st.ChangeSets = map[string]model.ChangeSet{}
	}
	if st.WGNetworks == nil {
		st.WGNetworks = map[string]model.WGNetwork{}
	}
	if st.WGMemberships == nil {
		st.WGMemberships = map[string]model.WGMembership{}
	}
	if st.WGExternalPeers == nil {
		st.WGExternalPeers = map[string]model.WGExternalPeer{}
	}
	if st.WorkloadUnits == nil {
		st.WorkloadUnits = map[string]model.WorkloadUnit{}
	}
	if st.ManagedDatabases == nil {
		st.ManagedDatabases = map[string]model.ManagedDatabase{}
	}
	if st.PublishedRoutes == nil {
		st.PublishedRoutes = map[string]model.PublishedRoute{}
	}
	if st.RenewalReceipts == nil {
		st.RenewalReceipts = map[string]model.RenewalReceipt{}
	}
	if st.DeclaredExpiryItems == nil {
		st.DeclaredExpiryItems = map[string]model.DeclaredExpiryItem{}
	}
	// Auto-normalize legacy currency typo ("CHY" -> "CNY") in MachineProfiles.
	for id, mp := range st.MachineProfiles {
		if norm := model.NormalizeCurrency(mp.Currency); norm != mp.Currency {
			mp.Currency = norm
			st.MachineProfiles[id] = mp
		}
	}
}

func (s *Store) ensureMaps() {
	s.state.ensureMaps()
}

func (s *Store) Save() error {
	_, err := s.persistState(s.jsonPersistState())
	return err
}

// persistState writes the supplied state without changing the live read model.
// Callers that need commit-style publication can persist a staged copy and
// install it in s.state only after this returns successfully.
func (s *Store) persistState(st State) (committed bool, err error) {
	s.testPersistCalls++
	caller := persistCaller()
	start := time.Now()
	defer func() {
		telemetry.ObserveStoreSave(caller, time.Since(start), err)
		if committed {
			s.noteReportClocksOnDisk(st)
		}
	}()
	if s.path == "" {
		return true, nil
	}
	// 0o700: this directory holds only the server's private state file and,
	// in the auto-generate case, the master key. It must match the 0o700 used
	// by secret.generateKeyFile so neither path can widen the other (MkdirAll
	// is a no-op once the directory exists, so the first creator's mode wins).
	if err = os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return false, err
	}
	persist, err := encryptedState(projectedState(st), s.cipher)
	if err != nil {
		return false, fmt.Errorf("encrypt state: %w", err)
	}
	data, err := json.Marshal(persist)
	if err != nil {
		return false, err
	}
	syncParentDir := s.syncParentDir
	if syncParentDir == nil {
		syncParentDir = syncDir
	}
	committed, err = syncedAtomicWriteStatus(s.path, data, 0o600, syncParentDir)
	if committed {
		s.durabilityDegraded = err != nil
	}
	return committed, err
}

// noteReportClocksOnDisk records what a committed write put on disk for the
// clock-throttled report domains: node heartbeats, sing-box liveness and guard
// reality. Every JSON write carries the whole in-memory copy of all three, so
// a write made for any reason also flushes their clocks and restarts
// metricsPersistenceInterval and ReportClockPersistInterval for every node.
func (s *Store) noteReportClocksOnDisk(st State) {
	// Capped at the write's own clock: after the clock steps back, a
	// LastSeen from before the step would otherwise look newer than now to
	// every node's next beat, and each of them would write again.
	written := s.heartbeatNow()
	s.metricsPersistedAt = make(map[string]time.Time, len(st.Nodes))
	for nodeID, n := range st.Nodes {
		if n.LastSeen.IsZero() {
			continue
		}
		if n.LastSeen.After(written) {
			s.metricsPersistedAt[nodeID] = written
		} else {
			s.metricsPersistedAt[nodeID] = n.LastSeen
		}
	}
	s.clocksUnflushed = false
	s.reportClockAtCommit = s.reportClock
	s.livenessOnDisk = make(map[string]time.Time, len(st.SingBoxLiveness))
	for nodeID, rec := range st.SingBoxLiveness {
		s.livenessOnDisk[nodeID] = rec.ReceivedAt
	}
	s.guardRealityOnDisk = make(map[string]time.Time, len(st.GuardRealitySnapshots))
	for nodeID, snapshot := range st.GuardRealitySnapshots {
		s.guardRealityOnDisk[nodeID] = snapshot.ReceivedAt
	}
}

// reportClocksUnflushedLocked reports whether memory holds a liveness record
// or guard reality snapshot newer than the copy on disk.
func (s *Store) reportClocksUnflushedLocked() bool {
	for nodeID, rec := range s.state.SingBoxLiveness {
		if written, ok := s.livenessOnDisk[nodeID]; !ok || !written.Equal(rec.ReceivedAt) {
			return true
		}
	}
	for nodeID, snapshot := range s.state.GuardRealitySnapshots {
		if written, ok := s.guardRealityOnDisk[nodeID]; !ok || !written.Equal(snapshot.ReceivedAt) {
			return true
		}
	}
	return false
}

// reportClockDue reports whether a clock-only update must still be written
// because the copy on disk is older than ReportClockPersistInterval, or there
// is no copy on disk at all.
func (s *Store) reportClockDueLocked(onDisk map[string]time.Time, nodeID string, receivedAt time.Time) bool {
	written, ok := onDisk[nodeID]
	if !ok {
		return true
	}
	// After the clock steps back, a copy written since carries a received_at
	// from before the step for every node that has not reported again. It is
	// as fresh as the write that put it there, so it is judged from that
	// write's report clock; otherwise each node would write once more.
	if c := s.reportClockAtCommit; !c.IsZero() && written.After(c) {
		written = c
	}
	// A report from before the copy on disk means the clock went back: write
	// once and restart the interval from there, instead of leaving the copy
	// on disk to age until the clock catches up.
	d := receivedAt.Sub(written)
	return d < 0 || d >= ReportClockPersistInterval
}

func (s *Store) jsonPersistState() State {
	return s.jsonPersistStateFrom(s.state)
}

func (s *Store) jsonPersistStateFrom(st State) State {
	if s.runtimeBoltHot == nil {
		return st
	}
	st.Audit = []model.AuditEvent{}
	st.Sessions = map[string]auth.Session{}
	st.ProxyUsers = map[string]model.ProxyUser{}
	st.ProxyProfiles = map[string]model.ProxyNodeProfile{}
	st.ProxyUsage = map[string]model.ProxyUsageSnapshot{}
	st.UsageDayNodes = map[string]UsageDayNode{}
	st.UsageDayUsers = map[string]UsageDayUser{}
	st.NodeStatusEvents = map[string]NodeStatusEvent{}
	// Monitor results arrive from every node on every probe interval. Kept
	// here, a fleet-wide monitor rewrote this file on every flip and every
	// five minutes per node, the a101 write storm again.
	st.MonResults = map[string][]MonitorResultRecord{}
	// Shares are read on every public subscription fetch and written whenever one
	// is created or rotated. They belong on the record-level path for the same
	// reason proxy users do: keeping them here would put a hot read behind a file
	// that is rewritten in full and fsynced on every unrelated state write.
	st.SubscriptionShares = map[string]model.SubscriptionShare{}
	// Snapshots are provider payloads: potentially megabytes each, rewritten on
	// every refresh. Keeping them in the JSON state would make every unrelated
	// write pay for them.
	st.SubscriptionSnapshots = map[string]model.SubscriptionSnapshot{}
	// KV and Static were the last two domains left in the JSON state that have
	// a record-level path in bolt. The buckets existed and were populated by a
	// whole-state import, but nothing wrote through to them and the merge on
	// open discarded what it read — so the authoritative copy was here, and
	// every plugin KV write and every uploaded object was rewritten and fsynced
	// in full alongside unrelated state. `static` in particular is designed to
	// hold file-sized content, which is the same argument that moved snapshots.
	st.KV = map[string]model.KVEntry{}
	st.Static = map[string]model.StaticObject{}
	return st
}

// ReadyCheck verifies that persistence has no unresolved directory-sync
// failure and that the in-memory state can still be serialized with the
// configured at-rest cipher. It does not write to disk or return state
// contents; callers use it for readiness probes.
func (s *Store) ReadyCheck() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if s.durabilityDegraded {
		return errStoreDurabilityDegraded
	}
	if s.path != "" {
		if _, err := os.Stat(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat state file: %w", err)
		}
	}
	if s.runtimeBoltHot != nil {
		// Readiness is a bounded question. It used to be answered by exporting
		// the whole hot store, audit log included, while holding this lock, so
		// every probe re-read a million immutable records and blocked the
		// requests it was meant to reassure anyone about. The log is validated
		// once, at open.
		if _, err := s.runtimeBoltHot.ExportStateWithoutAudit(); err != nil {
			return fmt.Errorf("runtime bbolt hot store: %w", err)
		}
	}
	persist, err := encryptedState(s.jsonPersistState(), s.cipher)
	if err != nil {
		return fmt.Errorf("encrypt state: %w", err)
	}
	if _, err := json.Marshal(persist); err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return nil
}

// ConfirmDurability retries the parent-directory synchronization after a
// committed atomic rename whose directory fsync was not confirmed. Callers use
// it before acknowledging a durable protocol transition (for example a lease
// delivery or terminal task-result receipt). A successful retry proves that the
// current state-file directory entry is stable; it does not rewrite state.
func (s *Store) ConfirmDurability() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmDurabilityLocked()
}

func (s *Store) confirmDurabilityLocked() error {
	if !s.durabilityDegraded {
		return nil
	}
	if s.path == "" {
		s.durabilityDegraded = false
		return nil
	}
	info, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("confirm state durability: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("confirm state durability: state path is not a regular file: %s", s.path)
	}
	syncParentDir := s.syncParentDir
	if syncParentDir == nil {
		syncParentDir = syncDir
	}
	if err := syncParentDir(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("confirm state durability: %w", err)
	}
	s.durabilityDegraded = false
	return nil
}

// syncedAtomicWrite writes data to a temp file, fsyncs the file, atomically
// renames it into place, then fsyncs the parent directory so the rename is
// durable. Plain WriteFile+Rename makes the *name* atomic but leaves a crash
// window where the file's data blocks or the rename's directory entry may not
// have reached disk (the classic ext4/xfs "renamed-but-zero-length" failure).
// For the primary state file that holds all credentials/secrets, that window is
// total data loss, so we close it the same way the audit WAL already does.
func syncedAtomicWrite(path string, data []byte, perm os.FileMode) error {
	_, err := syncedAtomicWriteStatus(path, data, perm, syncDir)
	return err
}

// syncedAtomicWriteStatus reports whether rename crossed the commit point even
// when the following parent-directory fsync fails.
func syncedAtomicWriteStatus(path string, data []byte, perm os.FileMode, syncParentDir func(string) error) (bool, error) {
	tmp := path + ".tmp"
	if err := writeSyncedFile(tmp, data, perm); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, syncParentDir(filepath.Dir(path))
}

// writeSyncedFile writes data to path (creating/truncating) and fsyncs the file
// before closing, so its contents are durable on disk.
func writeSyncedFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm) // #nosec G304 -- callers pass the server's own state path plus .tmp
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// syncDir fsyncs a directory so a rename within it is durable. A directory that
// cannot be opened/synced (rare; some platforms) is reported but non-fatal at
// the call sites that can tolerate it.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the parent directory of the server's own state path
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Store) UpsertUser(u model.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Users[u.ID] = u
	return s.Save()
}

func (s *Store) UserCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.state.Users)
}

// UserByUsername looks up a user by username, case-insensitively. Usernames are
// effectively case-insensitive identifiers (and OIDC binds on a lowercased
// email), so password login and SSO resolve the same account regardless of the
// case used to provision it.
func (s *Store) UserByUsername(username string) (model.User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.state.Users {
		if strings.EqualFold(u.Username, username) {
			return u, true
		}
	}
	return model.User{}, false
}

func (s *Store) User(id string) (model.User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.state.Users[id]
	return u, ok
}

func (s *Store) UpsertToken(t model.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Tokens[t.ID] = t
	return s.Save()
}

func (s *Store) Token(id string) (model.Token, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tokens[id]
	return t, ok
}

func (s *Store) Tokens() []model.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Token, 0, len(s.state.Tokens))
	for _, t := range s.state.Tokens {
		out = append(out, t)
	}
	return out
}

// DeleteToken removes a revoked API token by id. Active tokens must be revoked
// first by the caller so cleanup cannot accidentally invalidate live automation.
func (s *Store) DeleteToken(id string) (model.Token, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tokens[id]
	if !ok {
		return model.Token{}, false, nil
	}
	delete(s.state.Tokens, id)
	delete(s.state.TokenAccess, id)
	return t, true, s.Save()
}

// Users returns all operator user records (for the user-management admin API).
// Callers must project to a secret-free view before serializing.
func (s *Store) Users() []model.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.User, 0, len(s.state.Users))
	for _, u := range s.state.Users {
		out = append(out, u)
	}
	return out
}

// DeleteUser removes a user by id. Returns false if no such user existed.
func (s *Store) DeleteUser(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Users[id]; !ok {
		return false
	}
	delete(s.state.Users, id)
	_ = s.Save()
	return true
}

// CountWildcardAdmins counts users holding the global "*" scope, excluding the
// given user id. It is the last-admin guard for the user-management API: a
// delete or de-admin that would drop this to zero must be refused.
func (s *Store) CountWildcardAdmins(excludeID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, u := range s.state.Users {
		if id == excludeID {
			continue
		}
		for _, sc := range u.Scopes {
			if sc == "*" {
				n++
				break
			}
		}
	}
	return n
}

// RevokeTokensByActor marks every non-revoked API token owned by actorID as
// revoked. Used when deleting a user: bearer tokens are validated by hash +
// RevokedAt and ignore the user's SecurityEpoch, so they must be revoked
// explicitly or they outlive the account. Returns the count revoked.
func (s *Store) RevokeTokensByActor(actorID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	n := 0
	for id, t := range s.state.Tokens {
		if t.ActorID == actorID && t.RevokedAt.IsZero() {
			t.RevokedAt = now
			s.state.Tokens[id] = t
			n++
		}
	}
	if n > 0 {
		return n, s.Save()
	}
	return 0, nil
}

// DeleteSessionsExcept drops every live cookie session but keepID and returns
// how many it dropped.
func (s *Store) DeleteSessionsExcept(keepID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	var errs []error
	for id := range s.state.Sessions {
		if id == keepID {
			continue
		}
		delete(s.state.Sessions, id)
		n++
		if s.runtimeBoltHot != nil {
			errs = append(errs, s.runtimeBoltHot.DeleteSession(id))
		}
	}
	if n > 0 && s.runtimeBoltHot == nil {
		errs = append(errs, s.Save())
	}
	return n, errors.Join(errs...)
}

// DeleteSessionsByActor drops all live cookie sessions for actorID. Used on user
// delete so sessions are killed immediately rather than only failing closed on
// their next lookup. Returns the count removed.
func (s *Store) DeleteSessionsByActor(actorID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	deletedIDs := []string{}
	for id, sess := range s.state.Sessions {
		if sess.ActorID == actorID {
			delete(s.state.Sessions, id)
			deletedIDs = append(deletedIDs, id)
			n++
		}
	}
	if n > 0 {
		if s.runtimeBoltHot != nil {
			for _, id := range deletedIDs {
				_ = s.runtimeBoltHot.DeleteSession(id)
			}
			return n
		}
		_ = s.Save()
	}
	return n
}

func (s *Store) UpsertNode(n model.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, existed := s.state.Nodes[n.ID]
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	s.state.Nodes[n.ID] = cloneNode(n)
	if existed && (previous.PublicIP != n.PublicIP || previous.WireGuardIP != n.WireGuardIP) {
		s.invalidateGuardBindingsForNodeLocked(n.ID)
	}
	if existed {
		s.invalidateGuardBindingsForMembershipLocked(previous, n)
	}
	if !n.LastSeen.IsZero() {
		if s.metricsPersistedAt == nil {
			s.metricsPersistedAt = map[string]time.Time{}
		}
		s.metricsPersistedAt[n.ID] = n.LastSeen
	} else if s.metricsPersistedAt != nil {
		delete(s.metricsPersistedAt, n.ID)
	}
	return s.Save()
}

func (s *Store) RotateNodeToken(nodeID, tokenHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return false, nil
	}
	n.TokenHash = tokenHash
	n.TokenLastUsedAt = time.Time{}
	s.state.Nodes[nodeID] = n
	return true, s.Save()
}

func (s *Store) TouchNodeToken(nodeID string, at time.Time, minInterval time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return false, nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	// A clock stepped back past the stored use moves it rather than waiting
	// for the clock to catch up.
	if d := at.Sub(n.TokenLastUsedAt); minInterval > 0 && !n.TokenLastUsedAt.IsZero() && d >= 0 && d < minInterval {
		return false, nil
	}
	n.TokenLastUsedAt = at
	s.state.Nodes[nodeID] = n
	// The token's last use is heartbeat telemetry. It rides the next write
	// when the node is beating (its heartbeat is within tokenUseRidesWithin)
	// and its heartbeat on disk is fresh: the node's own beats then force
	// that write within metricsPersistenceInterval of the previous one. A
	// node that has not beaten lately, or whose heartbeat never reached disk,
	// writes the use at once. A node that goes silent right after the use
	// leaves it to the next write by any node, which the heartbeat throttle
	// forces within metricsPersistenceInterval while any node beats, or to
	// Close. Writing every use on its own clock rewrote the whole state file
	// once per node every minInterval.
	written, onDisk := s.metricsPersistedAt[nodeID]
	sinceWrite, sinceBeat := at.Sub(written), at.Sub(n.LastSeen)
	if onDisk && sinceWrite >= 0 && sinceWrite < metricsPersistenceInterval &&
		sinceBeat >= 0 && sinceBeat < tokenUseRidesWithin {
		s.clocksUnflushed = true
		return true, nil
	}
	return true, s.Save()
}

// SetNodeDisabled flips a node's revocation flag. A disabled node's token is
// refused by authentication, so this is an immediate revocation without deleting
// history or config.
func (s *Store) SetNodeDisabled(nodeID string, disabled bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return false, nil
	}
	// DisabledAt is the "since" of the disabled state: stamped on the flip to
	// disabled, kept across repeated disables, cleared on enable.
	switch {
	case disabled && !n.Disabled:
		n.DisabledAt = time.Now().UTC()
	case !disabled:
		n.DisabledAt = time.Time{}
	}
	n.Disabled = disabled
	s.state.Nodes[nodeID] = n
	return true, s.Save()
}

func (s *Store) UpdateNodeGeo(nodeID string, geo *model.NodeGeo) (model.Node, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return model.Node{}, false, nil
	}
	previous := n
	if geo != nil {
		copyGeo := *geo
		n.Geo = &copyGeo
	} else {
		n.Geo = nil
	}
	s.state.Nodes[nodeID] = n
	s.invalidateGuardBindingsForMembershipLocked(previous, n)
	return cloneNode(n), true, s.Save()
}

func (s *Store) Node(id string) (model.Node, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[id]
	return cloneNode(n), ok
}

func (s *Store) Nodes() []model.Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Node, 0, len(s.state.Nodes))
	for _, n := range s.state.Nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// UpdateMetrics applies one heartbeat. It reports whether the beat turned the
// node from offline to online, so the caller can audit the edge the way the
// liveness sweep audits the other one.
func (s *Store) UpdateMetrics(nodeID string, metrics model.Metrics, version, publicIP, publicIPv6, internalIP, internalIPv6, wgIP string, hostFacts model.HostFacts) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return false, fmt.Errorf("node %q not found", nodeID)
	}
	if s.metricsPersistedAt == nil {
		s.metricsPersistedAt = map[string]time.Time{}
	}
	now := s.heartbeatNow()
	cameOnline := !n.Online
	durableChanged := cameOnline
	previousPublicIP, previousWireGuardIP := n.PublicIP, n.WireGuardIP
	n.Metrics = metrics
	n.LastSeen = now
	// The first beat of a run is the instant the node came online; later beats
	// keep it, so the console can say how long the node has been reporting.
	if !n.Online {
		n.OnlineSince = now
	}
	n.Online = true
	if version != "" {
		durableChanged = durableChanged || n.AgentVersion != version
		n.AgentVersion = version
	}
	if publicIP != "" {
		durableChanged = durableChanged || n.PublicIP != publicIP
		n.PublicIP = publicIP
	}
	if publicIPv6 != "" {
		durableChanged = durableChanged || n.PublicIPv6 != publicIPv6
		n.PublicIPv6 = publicIPv6
	}
	if internalIP != "" {
		durableChanged = durableChanged || n.InternalIP != internalIP
		n.InternalIP = internalIP
	}
	if internalIPv6 != "" {
		durableChanged = durableChanged || n.InternalIPv6 != internalIPv6
		n.InternalIPv6 = internalIPv6
	}
	if wgIP != "" {
		durableChanged = durableChanged || n.WireGuardIP != wgIP
		n.WireGuardIP = wgIP
	}
	if !hostFacts.ReportedAt.IsZero() {
		durableChanged = durableChanged || hostFactsDurableChanged(n.HostFacts, hostFacts)
		n.HostFacts = hostFacts
	}
	s.state.Nodes[nodeID] = n
	if previousPublicIP != n.PublicIP || previousWireGuardIP != n.WireGuardIP {
		s.invalidateGuardBindingsForNodeLocked(nodeID)
		durableChanged = true
	}
	if cameOnline {
		// Inside the write this beat forces anyway: durableChanged is set, so
		// the Save below always runs and the row rides along with it.
		ev := NodeStatusEvent{At: now, To: NodeStatusOnline, Cause: NodeStatusCauseBeat}
		if err := s.appendNodeStatusEventsLocked([]nodeStatusAppend{{id: nodeID, event: ev}}); err != nil {
			return true, err
		}
	}
	// lastPersisted is this node's LastSeen as the last committed write of
	// any kind left it on disk, not the time of this node's own last write:
	// keyed per node but restarted fleet-wide (noteReportClocksOnDisk), so
	// 34 nodes beating every ten seconds force one write per interval, not 34.
	// A clock stepped back past the copy on disk writes once and restarts
	// the interval from there, rather than waiting for the clock to catch up.
	lastPersisted, persisted := s.metricsPersistedAt[nodeID]
	if d := now.Sub(lastPersisted); persisted && !durableChanged && d >= 0 && d < metricsPersistenceInterval {
		s.clocksUnflushed = true
		return false, nil
	}
	if err := s.Save(); err != nil {
		return cameOnline, err
	}
	return cameOnline, nil
}

// SetNodeProbeFacts stores the probe methods and refusals a node's agent
// reported (design 29 M2a), writing only when they changed: an agent sends
// them on every beat, and they change when the agent is upgraded or the
// host's ICMP permission does. nil methods is an agent that reports none.
func (s *Store) SetNodeProbeFacts(nodeID string, methods []string, refusals map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return fmt.Errorf("node %q not found", nodeID)
	}
	if slices.Equal(n.ProbeMethods, methods) && maps.Equal(n.ProbeRefusals, refusals) {
		return nil
	}
	n.ProbeMethods = slices.Clone(methods)
	n.ProbeRefusals = maps.Clone(refusals)
	s.state.Nodes[nodeID] = n
	return s.Save()
}

func (s *Store) SetNodeSealPublicKey(nodeID, sealPub string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return fmt.Errorf("node %q not found", nodeID)
	}
	if n.SealPublicKey == sealPub {
		return nil
	}
	n.SealPublicKey = sealPub
	s.state.Nodes[nodeID] = n
	if s.runtimeBoltHot != nil {
		_ = s.runtimeBoltHot.UpsertNode(n)
	}
	return s.Save()
}

func hostFactsDurableChanged(prev, next model.HostFacts) bool {
	prevBoot, nextBoot := prev.BootTime, next.BootTime
	prev.ReportedAt = time.Time{}
	next.ReportedAt = time.Time{}
	prev.BootTime = time.Time{}
	next.BootTime = time.Time{}
	// Zero jittery live CPU frequency before comparing durable machine facts.
	prev.CPUMHz = 0
	next.CPUMHz = 0
	if !reflect.DeepEqual(prev, next) {
		return true
	}
	if prevBoot.IsZero() || nextBoot.IsZero() {
		return !prevBoot.Equal(nextBoot)
	}
	return absDuration(prevBoot.Sub(nextBoot)) > 2*time.Minute
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// MarkStaleNodesOffline flips Online -> false for every node that is currently
// Online but whose last heartbeat (LastSeen) is older than threshold. It is the
// liveness sweep that corrects the otherwise-sticky Online flag (which was only
// ever set true on a beat and never reset, so a dead node kept showing online
// forever). It returns the nodes that transitioned online->offline so the caller
// can audit/notify, and persists once if anything changed. cause names the
// sweep in each flipped node's status history.
func (s *Store) MarkStaleNodesOffline(threshold time.Duration, now time.Time, cause string) ([]model.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var flipped []model.Node
	var events []nodeStatusAppend
	for nodeID, n := range s.state.Nodes {
		// A LastSeen loaded at open and not yet confirmed by a beat may trail
		// the truth by NodeLastSeenDiskLag after a crash, so it is judged
		// with that much more patience. Without it, the sweep that runs at
		// start, before any agent can beat, marked a beating fleet offline.
		if n.Online && !n.LastSeen.IsZero() && now.Sub(n.LastSeen) > threshold+agentlevel.Patience(n)+s.lastSeenSlackLocked(n) {
			n.Online = false
			s.state.Nodes[nodeID] = n
			flipped = append(flipped, n)
			events = append(events, nodeStatusAppend{id: nodeID, event: NodeStatusEvent{At: now.UTC(), To: NodeStatusOffline, Cause: cause}})
		}
	}
	if len(flipped) == 0 {
		return nil, nil
	}
	if err := s.appendNodeStatusEventsLocked(events); err != nil {
		return flipped, err
	}
	if err := s.Save(); err != nil {
		return flipped, err
	}
	return flipped, nil
}

// UpdateNodeMeta sets the operator-owned node identity fields and optional
// agent source allowlist in one locked read-modify-write so it cannot clobber
// concurrently-reported metrics/last-seen. Tags are trimmed, de-duplicated, and
// empties dropped. A nil agentSourceAllowlist leaves that policy unchanged;
// non-nil replaces it, including an empty slice to clear it. inventory uses the
// same nil-means-unchanged convention one level deeper: a nil outer pointer
// leaves the stored inventory untouched, while a non-nil outer replaces it with
// its (possibly nil, i.e. cleared) inner value. Returns the updated node and
// whether it existed.
func (s *Store) UpdateNodeMeta(nodeID, name, role, comment string, tags []string, agentSourceAllowlist *[]string, inventory **model.NodeInventory) (model.Node, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok {
		return model.Node{}, false, nil
	}
	previous := cloneNode(n)
	n.Name = name
	n.Role = role
	n.Comment = comment
	cleaned := []string{}
	seen := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		cleaned = append(cleaned, t)
	}
	sort.Strings(cleaned)
	n.Tags = cleaned
	if agentSourceAllowlist != nil {
		n.AgentSourceAllowlist = append([]string(nil), (*agentSourceAllowlist)...)
	}
	if inventory != nil {
		n.Inventory = *inventory
	}
	s.state.Nodes[nodeID] = n
	s.invalidateGuardBindingsForMembershipLocked(previous, n)
	if err := s.Save(); err != nil {
		return model.Node{}, true, err
	}
	return cloneNode(n), true, nil
}

// TaskExecContext returns the posture pinned for one result, if one was pinned.
// Results recorded before this existed have none, and the caller must fall back
// rather than assume a missing context means an unprivileged agent.
func (s *Store) TaskExecContext(taskID, nodeID string) (TaskExecContext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.TaskExecContexts[taskResultReceiptKey(taskID, nodeID)]
	return c, ok
}

// SetCapabilityPolicy turns one capability's gate on or off for this fleet.
func (s *Store) SetCapabilityPolicy(policy CapabilityPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if policy.Capability == "" {
		return errors.New("capability is required")
	}
	staged := s.state
	staged.CapabilityPolicies = make(map[string]CapabilityPolicy, len(s.state.CapabilityPolicies)+1)
	for k, v := range s.state.CapabilityPolicies {
		staged.CapabilityPolicies[k] = v
	}
	staged.CapabilityPolicies[policy.Capability] = policy
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

// CapabilityPolicy returns the operator's decision for one capability, if they
// have made one. No policy means the compiled default applies.
func (s *Store) CapabilityPolicy(capability string) (CapabilityPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.state.CapabilityPolicies[capability]
	return policy, ok
}

// SetApprovalRejection records a principal's rejection of an approval.
func (s *Store) SetApprovalRejection(r ApprovalRejection) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ApprovalID == "" || r.ActorID == "" {
		return errors.New("approval id and actor are required")
	}
	staged := s.state
	staged.ApprovalRejections = make(map[string]ApprovalRejection, len(s.state.ApprovalRejections)+1)
	for k, v := range s.state.ApprovalRejections {
		staged.ApprovalRejections[k] = v
	}
	staged.ApprovalRejections[r.ApprovalID] = r
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

// ApprovalRejection returns who rejected an approval, if a principal did. No
// record on a rejected approval means the node's task failed it.
func (s *Store) ApprovalRejection(approvalID string) (ApprovalRejection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.ApprovalRejections[approvalID]
	return r, ok
}

// SetNodeCapability records an enrolment decision. An empty state clears the
// record, which returns the node to the capability's default rather than
// asserting anything about it.
func (s *Store) SetNodeCapability(c NodeCapability) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.NodeID == "" || c.Capability == "" {
		return errors.New("node id and capability are required")
	}
	staged := s.state
	staged.NodeCapabilities = make(map[string]NodeCapability, len(s.state.NodeCapabilities)+1)
	for k, v := range s.state.NodeCapabilities {
		staged.NodeCapabilities[k] = v
	}
	key := nodeCapabilityKey(c.NodeID, c.Capability)
	if c.State == "" {
		delete(staged.NodeCapabilities, key)
	} else {
		staged.NodeCapabilities[key] = c
	}
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

// NodeCapability returns the recorded decision for one (node, capability), if
// any. No record is not a decision: the caller applies the capability default.
func (s *Store) NodeCapability(nodeID, capability string) (NodeCapability, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.NodeCapabilities[nodeCapabilityKey(nodeID, capability)]
	return c, ok
}

// NodeCapabilities lists every recorded decision, for the console's per-node
// and per-capability views.
func (s *Store) NodeCapabilities() []NodeCapability {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NodeCapability, 0, len(s.state.NodeCapabilities))
	for _, c := range s.state.NodeCapabilities {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].Capability < out[j].Capability
	})
	return out
}

// SetTaskQueueDeadline sets how long a task may sit undelivered before the
// control plane withdraws it. Zero disables expiry.
func (s *Store) SetTaskQueueDeadline(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d < 0 {
		d = 0
	}
	s.taskQueueDeadline = d
}

// TaskQueueDeadline reports the configured deadline, so the API layer can
// describe a task with the same rule the lease gate enforces.
func (s *Store) TaskQueueDeadline() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskQueueDeadline
}

func (s *Store) CreateTask(t model.Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	if t.Status == "" {
		t.Status = model.TaskQueued
	}
	s.state.Tasks[t.ID] = t
	return s.Save()
}

func (s *Store) Tasks() []model.Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Task, 0, len(s.state.Tasks))
	for _, t := range s.state.Tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) Task(id string) (model.Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tasks[id]
	return t, ok
}

func (s *Store) LeaseTasks(nodeID string, limit int) ([]model.Task, error) {
	return s.LeaseTasksWithApprovalGate(nodeID, limit, "", "", true)
}

// TaskDelivery carries protocol metadata decided under the same store lock as
// the lease. DurableResult is true only for the exact gated NetGuard action.
type TaskDelivery struct {
	Task            model.Task
	DurableResult   bool
	DurableProtocol string
}

const (
	DurableProtocolNetGuardV1  = "netguard-v1"
	DurableProtocolLineChainV2 = "linechain-e3-v2"
)

// LeaseTasksWithApprovalGate leases the same task set as LeaseTasks while
// gating one exact approval plugin/action pair. The approval lookup, current
// guard-plan-anchor check, and lease mutation share s.mu, so neither a
// capability downgrade nor dependency invalidation can slip through a
// server-side check-to-lease race. Empty plugin/action disables the gate.
func (s *Store) LeaseTasksWithApprovalGate(nodeID string, limit int, plugin, action string, allowed bool) ([]model.Task, error) {
	deliveries, err := s.LeaseTaskDeliveriesWithApprovalGate(nodeID, limit, plugin, action, allowed)
	if err != nil && !onlyGenericTaskDeliveries(deliveries) {
		return nil, err
	}
	tasks := make([]model.Task, 0, len(deliveries))
	for _, delivery := range deliveries {
		tasks = append(tasks, delivery.Task)
	}
	return tasks, nil
}

func onlyGenericTaskDeliveries(deliveries []TaskDelivery) bool {
	if len(deliveries) == 0 {
		return false
	}
	for _, delivery := range deliveries {
		if delivery.DurableResult {
			return false
		}
	}
	return true
}

func (s *Store) LeaseTaskDeliveriesWithApprovalGate(nodeID string, limit int, plugin, action string, allowed bool) ([]TaskDelivery, error) {
	return s.leaseTaskDeliveries(nodeID, limit, plugin, action, allowed, false)
}

func (s *Store) LeaseTaskDeliveriesWithDurableProtocols(nodeID string, limit int, netGuardAllowed, lineChainAllowed bool) ([]TaskDelivery, error) {
	return s.LeaseTaskDeliveriesWithLineChainValidator(nodeID, limit, netGuardAllowed, lineChainAllowed, nil)
}

type LineChainFirstLeaseValidator func(LineChainCompileStateSnapshot, model.Approval, LineChainAttempt, model.Task) error

func (s *Store) LeaseTaskDeliveriesWithLineChainValidator(nodeID string, limit int, netGuardAllowed, lineChainAllowed bool, validate LineChainFirstLeaseValidator) ([]TaskDelivery, error) {
	return s.leaseTaskDeliveries(nodeID, limit, "nft", NetGuardApplyAction, netGuardAllowed, lineChainAllowed, validate)
}

func (s *Store) leaseTaskDeliveries(nodeID string, limit int, plugin, action string, allowed, lineChainAllowed bool, validate ...LineChainFirstLeaseValidator) ([]TaskDelivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	out := []TaskDelivery{}
	if s.leasesStoppedLocked(nodeID) {
		return out, nil
	}
	stateChanged := false
	staged := s.state
	staged.Tasks = make(map[string]model.Task, len(s.state.Tasks))
	for id, task := range s.state.Tasks {
		staged.Tasks[id] = task
	}
	staged.Approvals = make(map[string]model.Approval, len(s.state.Approvals))
	for id, approval := range s.state.Approvals {
		staged.Approvals[id] = approval
	}
	staged.LineChainAttempts = cloneLineChainAttempts(s.state.LineChainAttempts)
	staged.TaskTargetStates = cloneTaskTargetStates(s.state.TaskTargetStates)
	var lineChainValidator LineChainFirstLeaseValidator
	if len(validate) > 0 {
		lineChainValidator = validate[0]
	}
	lineChainStaled := make(map[string]bool)
	var lineChainAuditErr error
	lineChainMapsCloned := true
	staleLineChain := func(t model.Task, cause error) {
		if lineChainMapsCloned == false {
			staged.Approvals = make(map[string]model.Approval, len(s.state.Approvals))
			for id, approval := range s.state.Approvals {
				staged.Approvals[id] = approval
			}
			staged.LineChainAttempts = cloneLineChainAttempts(s.state.LineChainAttempts)
			lineChainMapsCloned = true
		}
		approval := staged.Approvals[t.ApprovalID]
		approval.Status, approval.Stale, approval.StaleCode = model.ApprovalRejected, true, "line_chain_inputs_changed"
		approval.Reason, approval.UpdatedAt = "line chain inputs changed after approval", now
		staged.Approvals[approval.ID] = approval
		t.Status = model.TaskCancelled
		staged.Tasks[t.ID] = t
		attempt := staged.LineChainAttempts[t.ApprovalID]
		attempt.Status, attempt.LastErrorCode, attempt.UpdatedAt = LineChainStatusFailed, "line_chain_inputs_changed", now
		if cause != nil {
			attempt.LastError = cause.Error()
			if len(attempt.LastError) > 512 {
				attempt.LastError = attempt.LastError[:512]
			}
		}
		staged.LineChainAttempts[t.ApprovalID] = attempt
		failureAudit := lineChainFirstLeaseFailureAudit(approval, t, now, attempt.LastError)
		if err := stageLineChainAuditEvidence(&staged, staged, []model.AuditEvent{failureAudit}); err != nil {
			lineChainAuditErr = err
			return
		}
		staged.LineChainGraphRevision++
		lineChainStaled[t.ID], stateChanged = true, true
	}
	// A guard-writing apply whose writer no longer owns lattice_guard is
	// rejected with the sentence saying why and its task cancelled, in this
	// same commit; the server audits it after the lease.
	var superseded []GuardSupersession
	supersedeGuardWriter := func(t model.Task, reason string) {
		approval, w, rerun, _ := guardWriteOfTaskLocked(staged, t)
		// A rerun is cancelled alone: its approval was decided long ago and
		// says what its first run did. A first run's approval is rejected
		// with the reason, and a self-host DNS deployment it was applying is
		// marked failed, as a failed apply marks it.
		if !rerun {
			approval.Status, approval.Stale, approval.StaleCode = model.ApprovalRejected, true, ApprovalStaleGuardOwnerChanged
			approval.Reason, approval.UpdatedAt = truncateRunes(reason, 240), now
			staged.Approvals[approval.ID] = approval
			if depID, ok := selfdns.DeploymentIDOf(approval.Action); ok && approval.Plugin == "selfdns" {
				if dep, ok := staged.DNSDeployments[depID]; ok && dep.Status == model.DNSStatusApplying {
					staged.DNSDeployments = maps.Clone(staged.DNSDeployments)
					dep.Status, dep.LastError, dep.UpdatedAt = model.DNSStatusFailed, approval.Reason, now
					staged.DNSDeployments[depID] = dep
				}
			}
		}
		t.Status, t.FinishedAt = model.TaskCancelled, now
		staged.Tasks[t.ID] = t
		superseded = append(superseded, GuardSupersession{NodeID: nodeID, ApprovalID: approval.ID, TaskID: t.ID,
			Kind: w.Kind, Reason: reason, ActorID: t.ActorID, TokenID: t.TokenID, At: now})
		stateChanged = true
	}
	ids := make([]string, 0, len(staged.Tasks))
	for id := range staged.Tasks {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := staged.Tasks[ids[i]], staged.Tasks[ids[j]]
		if a.CreatedAt.Equal(b.CreatedAt) {
			return a.ID < b.ID
		}
		return a.CreatedAt.Before(b.CreatedAt)
	})
	gated := func(t model.Task) (protocol string, eligible bool) {
		if plugin == "" || action == "" || t.ApprovalID == "" {
			return "", true
		}
		approval, ok := s.state.Approvals[t.ApprovalID]
		if !ok {
			return "", false
		}
		if approval.Plugin == "singbox-linechain" && approval.Service == "network/lines" &&
			(approval.Method == "chain_set_apply" || approval.Method == "chain_remove_apply") && strings.HasPrefix(approval.Action, "apply-line-chain:") {
			attempt, attemptOK := s.state.LineChainAttempts[approval.ID]
			return DurableProtocolLineChainV2, lineChainAllowed && approval.Status == model.ApprovalApproved && approval.NodeID == nodeID &&
				attemptOK && attempt.Status == LineChainStatusApplying && attempt.SourceNodeID == nodeID
		}
		if approval.Plugin != plugin || approval.Action != action {
			return "", true
		}
		binding, bindingOK := s.state.GuardBindings[nodeID]
		planSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(approval.Plan)))
		return DurableProtocolNetGuardV1, allowed && approval.Status == model.ApprovalApproved && approval.NodeID == nodeID && bindingOK && strings.EqualFold(binding.LastPlanSHA, planSHA)
	}

	// Only the explicitly gated NetGuard action opts into durable same-lease
	// redelivery. Its agent lease response carries durable_result=true and is
	// journaled before host execution; heterogeneous legacy tasks keep their
	// historical one-shot delivery/reconciliation behavior.
	for _, id := range ids {
		if len(out) >= limit {
			break
		}
		t := staged.Tasks[id]
		protocol, current := gated(t)
		if protocol == "" || !current ||
			!taskTargetAwaitingResult(t, nodeID, s.state.Results, s.state.TaskResultReceipts, s.state.TaskTargetStates, now, s.taskQueueDeadline) {
			continue
		}
		// A lease is a durable delivery token, not a one-shot HTTP response. If
		// the previous GET response was lost after the lease commit, redeliver the
		// exact same lease. The agent journals (task, lease) idempotently before it
		// can execute, so this closes the lost-response hole without creating a
		// second execution authority.
		if lease, ok := t.TargetLeases[nodeID]; ok && lease.LeaseID != "" {
			if protocol == DurableProtocolLineChainV2 {
				attempt := s.state.LineChainAttempts[t.ApprovalID]
				scriptSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(t.Script)))
				approval := s.state.Approvals[t.ApprovalID]
				if attempt.IssuedTaskID != t.ID || attempt.IssuedLeaseID != lease.LeaseID || attempt.IssuedScriptSHA256 != scriptSHA || attempt.IssuedArtifactSHA256 != approval.ArtifactDigest {
					return nil, ErrTaskTransitionConflict
				}
			}
			redelivered := t
			redelivered.Status = model.TaskLeased
			redelivered.LeaseID = lease.LeaseID
			redelivered.LeasedBy = nodeID
			redelivered.StartedAt = lease.StartedAt
			out = append(out, TaskDelivery{Task: redelivered, DurableResult: true, DurableProtocol: protocol})
			continue
		}
		if t.LeasedBy == nodeID && t.LeaseID != "" {
			redelivered := t
			redelivered.Status = model.TaskLeased
			out = append(out, TaskDelivery{Task: redelivered, DurableResult: true, DurableProtocol: protocol})
			continue
		}
	}
	if len(out) > 0 && !stateChanged {
		if err := s.confirmDurabilityLocked(); err != nil {
			return nil, err
		}
		return out, nil
	}

	// Fresh batches are protocol-homogeneous. Prefer durable NetGuard work; if
	// none is eligible, lease generic one-shot tasks. This lets the caller handle
	// a post-rename directory-sync error without either exposing an unconfirmed
	// NetGuard lease or stranding an unredeliverable generic lease.
	leaseFresh := func(wantGated bool) error {
		for _, id := range ids {
			if len(out) >= limit {
				break
			}
			if lineChainStaled[id] {
				continue
			}
			t := staged.Tasks[id]
			protocol, current := gated(t)
			isGated := protocol != ""
			if !current || isGated != wantGated || !taskCanLeaseTarget(t, nodeID, s.state.Results, staged.TaskTargetStates, now, s.taskQueueDeadline) {
				continue
			}
			if reason, hold := s.guardOwnerAtLeaseLocked(staged, t, nodeID, now); reason != "" {
				supersedeGuardWriter(t, reason)
				continue
			} else if hold {
				continue
			}
			// Past the gate with a lease already recorded means that lease died
			// without a result and this poll would hand the task out again. That
			// is the moment to count, and the moment to stop: a script that
			// kills its own agent re-leases forever otherwise (KI-20), and an
			// update task re-run after a newer update landed is a downgrade.
			targetKey := taskResultReceiptKey(t.ID, nodeID)
			target := staged.TaskTargetStates[targetKey]
			target.TaskID, target.NodeID = t.ID, nodeID
			if _, releasing := taskTargetLeaseStart(t, nodeID); releasing {
				if target.Attempts == 0 {
					target.Attempts = 1
				}
				stallReason := ""
				if reason, superseded := agentUpdateSuperseded(staged, t, nodeID); superseded {
					stallReason = reason
				} else if target.Attempts >= MaxTaskLeaseAttempts {
					stallReason = TaskStalledAgentLostReason
				}
				if stallReason != "" {
					target.StalledReason, target.StalledAt = stallReason, now
					staged.TaskTargetStates[targetKey] = target
					stateChanged = true
					continue
				}
			}
			target.Attempts++
			staged.TaskTargetStates[targetKey] = target
			if protocol == DurableProtocolLineChainV2 {
				attempt := staged.LineChainAttempts[t.ApprovalID]
				currentDefinition := staged.LineChainDefinitions[attempt.SourceLineUUID]
				var validationErr error
				if currentDefinition.Generation != attempt.BaseGeneration || currentDefinition.ArtifactSHA256 != attempt.BaseArtifactSHA256 || lineChainGraphHasCycle(staged.LineChainDefinitions, staged.LineChainAttempts) {
					validationErr = ErrLineChainRevisionConflict
				} else if lineChainValidator == nil {
					validationErr = errors.New("line chain first lease validator is required")
				} else {
					validationErr = lineChainValidator(s.lineChainCompileStateSnapshotLocked(), staged.Approvals[t.ApprovalID], attempt, t)
				}
				if validationErr != nil {
					staleLineChain(t, validationErr)
					continue
				}
				if !lineChainMapsCloned {
					staged.LineChainAttempts = cloneLineChainAttempts(staged.LineChainAttempts)
					lineChainMapsCloned = true
				}
				attempt.FirstLeaseGraphRevision = staged.LineChainGraphRevision
				attempt.UpdatedAt = now
				staged.LineChainAttempts[t.ApprovalID] = attempt
			}
			leaseSecret, err := auth.NewRandomToken(24)
			if err != nil {
				return err
			}
			leaseID := "lease_" + leaseSecret
			if t.TargetLeases == nil {
				t.TargetLeases = map[string]model.TaskLease{}
			} else {
				leases := make(map[string]model.TaskLease, len(t.TargetLeases)+1)
				for target, lease := range t.TargetLeases {
					leases[target] = lease
				}
				t.TargetLeases = leases
			}
			t.TargetLeases[nodeID] = model.TaskLease{LeaseID: leaseID, StartedAt: now}
			t.Status = model.TaskLeased
			t.LeasedBy = nodeID
			t.LeaseID = leaseID
			if t.StartedAt.IsZero() {
				t.StartedAt = now
			}
			staged.Tasks[id] = t
			if protocol == DurableProtocolLineChainV2 {
				attempt := staged.LineChainAttempts[t.ApprovalID]
				attempt.IssuedTaskID, attempt.IssuedLeaseID = t.ID, leaseID
				attempt.IssuedScriptSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(t.Script)))
				attempt.IssuedArtifactSHA256 = staged.Approvals[t.ApprovalID].ArtifactDigest
				staged.LineChainAttempts[t.ApprovalID] = attempt
			}
			stateChanged = true
			leased := t
			leased.LeaseID = leaseID
			leased.LeasedBy = nodeID
			leased.StartedAt = now
			out = append(out, TaskDelivery{Task: leased, DurableResult: isGated, DurableProtocol: protocol})
		}
		return nil
	}
	if len(out) == 0 {
		if err := leaseFresh(true); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 && !stateChanged {
		if err := leaseFresh(false); err != nil {
			return nil, err
		}
	}
	if lineChainAuditErr != nil {
		return nil, lineChainAuditErr
	}
	if len(out) == 0 && !stateChanged {
		return out, nil
	}
	if !stateChanged {
		if err := s.confirmDurabilityLocked(); err != nil {
			return nil, err
		}
		return out, nil
	}
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed {
		return nil, err
	}
	s.state = staged
	s.guardSuperseded = append(s.guardSuperseded, superseded...)
	if err != nil {
		if onlyGenericTaskDeliveries(out) {
			// Generic tasks intentionally retain the historical one-shot protocol:
			// return the committed lease despite the directory-sync warning so it is
			// not permanently stranded. The HTTP layer logs this degraded outcome;
			// ReadyCheck remains failed until durability is later confirmed.
			return out, err
		}
		// Durable NetGuard leases remain live for same-lease redelivery, but the
		// server must not expose them until a later poll confirms the parent dir.
		return nil, err
	}
	return out, nil
}

func lineChainFirstLeaseFailureAudit(approval model.Approval, task model.Task, at time.Time, reason string) model.AuditEvent {
	return lineChainNotStartedAudit(approval, task, at, "line_chain_inputs_changed", reason)
}

// lineChainNotStartedAudit records an approved line chain change that no node
// was ever handed, and why.
func lineChainNotStartedAudit(approval model.Approval, task model.Task, at time.Time, code, reason string) model.AuditEvent {
	digest := sha256.Sum256([]byte("failed\x00" + approval.ID + "\x00" + task.ID + "\x00" + code))
	metadata := map[string]string{"approval_id": approval.ID, "task_id": task.ID, "artifact_sha256": approval.ArtifactDigest, "error_code": code}
	return model.AuditEvent{ID: "audit_linechain_" + fmt.Sprintf("%x", digest[:16]), At: at, ActorID: task.ActorID, TokenID: task.TokenID,
		NodeID: approval.NodeID, Action: "linechain.failed", Scope: "network:apply", Decision: "deny", Reason: reason, Metadata: metadata}
}

func (s *Store) AddTaskResult(r model.TaskResult) error {
	return s.AddTaskResultWithContext(r, nil)
}

// AddTaskResultWithContext records a result together with the agent posture it
// ran under. The two are staged into one snapshot on purpose: a result that
// persisted without its context would be exactly the ambiguous row this exists
// to remove, and a context without its result would outlive what it describes.
// A nil context records the result alone, which is what every caller predating
// this did and what the tests still exercise.
func (s *Store) AddTaskResultWithContext(r model.TaskResult, ctx *TaskExecContext) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	staged := s.state
	storedResult := r
	storedResult.LeaseID = ""
	staged.Results = append(append([]model.TaskResult(nil), s.state.Results...), storedResult)
	if len(staged.Results) > maxTaskResults {
		staged.Results = append([]model.TaskResult(nil), staged.Results[len(staged.Results)-maxTaskResults:]...)
	}
	staged.Tasks = make(map[string]model.Task, len(s.state.Tasks))
	for id, task := range s.state.Tasks {
		staged.Tasks[id] = task
	}
	if t, ok := staged.Tasks[r.TaskID]; ok {
		t.Status, t.FinishedAt = taskAggregateStatus(t, staged.Results)
		staged.Tasks[t.ID] = t
	}
	// Copy before touching: staged starts out sharing this map with live state,
	// and both the insert and the prune below would otherwise mutate committed
	// state before persistState has decided whether the write survives.
	addCtx := ctx != nil && ctx.TaskID != "" && ctx.NodeID != ""
	if addCtx || len(s.state.TaskExecContexts) > 0 {
		// Contexts describe results, so they are bounded by the results: once a
		// result has aged past maxTaskResults its context is dead weight, and
		// without this the map is the one collection here that only grows.
		live := make(map[string]bool, len(staged.Results))
		for _, res := range staged.Results {
			live[taskResultReceiptKey(res.TaskID, res.NodeID)] = true
		}
		next := make(map[string]TaskExecContext, len(s.state.TaskExecContexts)+1)
		for k, v := range s.state.TaskExecContexts {
			if live[k] {
				next[k] = v
			}
		}
		if addCtx {
			next[taskResultReceiptKey(ctx.TaskID, ctx.NodeID)] = *ctx
		}
		staged.TaskExecContexts = next
	}
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

// CompleteNetGuardTaskResult commits the terminal task result together with
// the approval and binding transition it proves. The three records are staged
// and persisted as one state snapshot so callers never acknowledge a task
// whose authoritative apply state was dropped.
//
// committed is true once the atomic rename crossed the persistence commit
// point. A non-nil error with committed=true means the parent-directory sync
// was not confirmed; live state is still published and ReadyCheck reports the
// durability degradation.
func (s *Store) CompleteNetGuardTaskResult(r model.TaskResult, approval model.Approval, binding model.NodeGuardBinding) (committed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, ok := s.state.Tasks[r.TaskID]
	if !ok || task.ApprovalID == "" || task.ApprovalID != approval.ID || !contains(task.Targets, r.NodeID) {
		return false, ErrTaskNotFound
	}
	if task.Status != model.TaskLeased || !taskLeaseMatches(task, r.NodeID, r.LeaseID) {
		return false, ErrTaskLeaseMismatch
	}
	currentApproval, ok := s.state.Approvals[approval.ID]
	if !ok || currentApproval.NodeID != r.NodeID {
		return false, ErrTaskNotFound
	}
	if currentApproval.Status != model.ApprovalApproved ||
		currentApproval.Plugin != approval.Plugin || currentApproval.Action != approval.Action || currentApproval.Plan != approval.Plan {
		return false, ErrTaskTransitionConflict
	}
	currentBinding, ok := s.state.GuardBindings[binding.NodeID]
	if !ok || binding.NodeID != r.NodeID {
		return false, ErrGuardVersionConflict
	}
	if binding.Version != currentBinding.Version {
		return false, ErrGuardVersionConflict
	}

	now := time.Now().UTC()
	storedResult := r
	storedResult.LeaseID = ""
	if storedResult.FinishedAt.IsZero() {
		storedResult.FinishedAt = now
	}
	approval.CreatedAt = currentApproval.CreatedAt
	approval.UpdatedAt = now
	binding.CreatedAt = currentBinding.CreatedAt
	binding.Version++
	binding.UpdatedAt = now

	staged := s.state
	staged.Results = append(append([]model.TaskResult(nil), s.state.Results...), storedResult)
	if len(staged.Results) > maxTaskResults {
		staged.Results = append([]model.TaskResult(nil), staged.Results[len(staged.Results)-maxTaskResults:]...)
	}
	staged.Tasks = make(map[string]model.Task, len(s.state.Tasks))
	for id, value := range s.state.Tasks {
		staged.Tasks[id] = value
	}
	task.Status, task.FinishedAt = taskAggregateStatus(task, staged.Results)
	staged.Tasks[task.ID] = task
	staged.Approvals = make(map[string]model.Approval, len(s.state.Approvals))
	for id, value := range s.state.Approvals {
		staged.Approvals[id] = value
	}
	staged.Approvals[approval.ID] = approval
	staged.GuardBindings = make(map[string]model.NodeGuardBinding, len(s.state.GuardBindings))
	for id, value := range s.state.GuardBindings {
		staged.GuardBindings[id] = value
	}
	staged.GuardBindings[binding.NodeID] = cloneNodeGuardBinding(binding)
	staged.TaskResultReceipts = cloneTaskResultReceipts(s.state.TaskResultReceipts)
	receiptResult := storedResult
	receiptResult.LeaseID = r.LeaseID
	staged.TaskResultReceipts[taskResultReceiptKey(r.TaskID, r.NodeID)] = taskResultReceipt(receiptResult)

	committed, err = s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return committed, err
}

func taskLeaseMatches(task model.Task, nodeID, leaseID string) bool {
	if leaseID == "" {
		return false
	}
	if lease, ok := task.TargetLeases[nodeID]; ok && lease.LeaseID != "" {
		return lease.LeaseID == leaseID
	}
	return task.LeasedBy == nodeID && task.LeaseID != "" && task.LeaseID == leaseID
}

// taskLeaseSafetyMargin bounds how long a lease may outlive its task timeout
// before it is treated as dead. A zero start remains non-expiring because
// legacy rows do not provide enough evidence to authorize re-execution.
const taskLeaseSafetyMargin = 5 * time.Minute

func taskLeaseExpired(startedAt time.Time, timeoutSec int) bool {
	return taskLeaseExpiredAt(startedAt, timeoutSec, time.Now())
}

func taskLeaseExpiredAt(startedAt time.Time, timeoutSec int, now time.Time) bool {
	if startedAt.IsZero() {
		return false
	}
	if timeoutSec <= 0 {
		timeoutSec = 900
	}
	return now.Sub(startedAt) > time.Duration(timeoutSec)*time.Second+taskLeaseSafetyMargin
}

// taskCanLeaseTarget gates a FRESH lease, where taskTargetAwaitingResult gates
// redelivery of one already issued. Both have to honour the queue deadline, and
// for the same reason: the console calls a task expired only because delivery
// was withdrawn, so a path that still hands it out turns that into a lie the
// operator acts on. Enforcing it in one of the two is worse than enforcing it
// in neither, because it looks correct from the console.
func taskCanLeaseTarget(t model.Task, nodeID string, results []model.TaskResult, targets map[string]TaskTargetState, now time.Time, deadline time.Duration) bool {
	if !contains(t.Targets, nodeID) {
		return false
	}
	if t.Status != model.TaskQueued && t.Status != model.TaskLeased {
		return false
	}
	if taskPastQueueDeadline(t, now, deadline) || taskTargetStalled(targets, t.ID, nodeID) {
		return false
	}
	for _, r := range results {
		if r.TaskID == t.ID && r.NodeID == nodeID {
			return false
		}
	}
	if lease, ok := t.TargetLeases[nodeID]; ok && lease.LeaseID != "" {
		if !taskLeaseExpired(lease.StartedAt, t.TimeoutSec) {
			return false
		}
	}
	// Backward-compatible single-lease tasks created before TargetLeases existed
	// may be re-leased only when their recorded lease is certainly dead.
	if t.LeasedBy == nodeID && t.LeaseID != "" {
		if !taskLeaseExpired(t.StartedAt, t.TimeoutSec) {
			return false
		}
	}
	return true
}

// TaskExpired marks a task the control plane has stopped waiting for: a target
// never leased it before the queue deadline, so delivery was withdrawn.
//
// Deliberately NOT model.TaskFailed. A node that was switched off is not a
// script that went wrong, and folding the two together would put offline
// machines in the failed count - the same conflation the task copy already
// avoids by leaving an unanswered target unreported rather than done.
//
// It lives here rather than beside model.TaskQueued because model is the SDK,
// pinned by sdk.ref and consumed by plugins; adding a status value there is a
// coordinated two-repo release and a change to a contract others read. The
// string is what goes over the wire either way. Move it when the SDK next ships.
const TaskExpired = "expired"

// TaskStalled marks a leased task that has stopped making progress: at least
// one target still owes a result and no resultless target holds a live lease,
// so nothing is running and nothing has answered. Saying "leased" there reads
// as "Running" on the console, which is a lie the operator waits on for days.
// Like TaskExpired it is a view-level status (derived, never persisted) and
// lives here rather than in the SDK for the same release-coordination reason.
const TaskStalled = "stalled"

// TaskPending is the status the plugin task host stored before a plugin's
// approved task was queued like any other. No delivery path hands a task in
// this status to an agent, so a row stored with it never ran. Such rows are
// neither migrated nor delivered, since running an approved task weeks late
// would surprise the operator; the task list filters and counts them and
// CancelTask accepts them, so an operator can find and close them.
const TaskPending = "pending"

// TaskProgressStalled reports whether this leased task has stopped making
// progress (see TaskStalled). A lease whose StartedAt is zero counts as not
// live here: for re-execution safety taskLeaseExpired treats it as never
// expiring, but as evidence of progress it proves nothing, and this method
// answers the honesty question, not the redelivery one.
func (s *Store) TaskProgressStalled(id string, now time.Time) bool {
	progress, ok := s.TaskProgress(id, now)
	return ok && progress.Stalled
}

// taskTargetAwaitingResult reports whether this node still owes a result.
//
// deadline is how long a task may sit undelivered before the control plane
// gives up on it; zero means never, which is the default and preserves
// store-and-forward exactly as it was. Past the deadline a target stops being
// "awaiting", which is what withdraws delivery: this predicate is the only gate
// leaseTaskDeliveries consults, so a task the console calls expired is one the
// agent genuinely will not be handed. Presenting it as terminal while the queue
// would still run it a week later would be a lie the operator acts on.
func taskTargetAwaitingResult(t model.Task, nodeID string, results []model.TaskResult, receipts map[string]TaskResultReceipt, targets map[string]TaskTargetState, now time.Time, deadline time.Duration) bool {
	if !contains(t.Targets, nodeID) || (t.Status != model.TaskQueued && t.Status != model.TaskLeased) {
		return false
	}
	// A stalled target is one the store has stopped waiting for, so it no
	// longer owes anything: redelivering it would undo the stall.
	if taskPastQueueDeadline(t, now, deadline) || taskTargetStalled(targets, t.ID, nodeID) {
		return false
	}
	for _, result := range results {
		if result.TaskID == t.ID && result.NodeID == nodeID {
			return false
		}
	}
	_, complete := receipts[taskResultReceiptKey(t.ID, nodeID)]
	return !complete
}

// taskPastQueueDeadline measures from CreatedAt, not from the last lease.
// The question an operator asks is "how long has this been outstanding", and a
// node that reconnects briefly every hour without ever running the task would
// otherwise keep renewing its own reprieve forever.
func taskPastQueueDeadline(t model.Task, now time.Time, deadline time.Duration) bool {
	if deadline <= 0 || t.CreatedAt.IsZero() {
		return false
	}
	return now.Sub(t.CreatedAt) > deadline
}

// TaskPastQueueDeadline exposes the same judgement to the API layer, so the
// status the console shows and the delivery the agent gets are decided by one
// rule rather than two that can drift.
func TaskPastQueueDeadline(t model.Task, now time.Time, deadline time.Duration) bool {
	return taskPastQueueDeadline(t, now, deadline)
}

func taskAggregateStatus(t model.Task, results []model.TaskResult) (string, time.Time) {
	if len(t.Targets) == 0 {
		return model.TaskFinished, time.Now().UTC()
	}
	latest := map[string]model.TaskResult{}
	for _, r := range results {
		if r.TaskID != t.ID || !contains(t.Targets, r.NodeID) {
			continue
		}
		prev, ok := latest[r.NodeID]
		if !ok || r.FinishedAt.After(prev.FinishedAt) {
			latest[r.NodeID] = r
		}
	}
	if len(latest) < len(uniqueStrings(t.Targets)) {
		return model.TaskLeased, time.Time{}
	}
	finishedAt := time.Time{}
	failed := false
	for _, r := range latest {
		if r.Error != "" || r.ExitCode != 0 {
			failed = true
		}
		if r.FinishedAt.After(finishedAt) {
			finishedAt = r.FinishedAt
		}
	}
	if failed {
		return model.TaskFailed, finishedAt
	}
	return model.TaskFinished, finishedAt
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (s *Store) Results() []model.TaskResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]model.TaskResult(nil), s.state.Results...)
	sort.Slice(out, func(i, j int) bool { return out[i].FinishedAt.After(out[j].FinishedAt) })
	return out
}

// TaskResult returns the latest recorded terminal result for one task target.
// Durable NetGuard replay uses TaskResultReceipts instead of this bounded
// display history.
func (s *Store) TaskResult(taskID, nodeID string) (model.TaskResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.state.Results) - 1; i >= 0; i-- {
		result := s.state.Results[i]
		if result.TaskID == taskID && result.NodeID == nodeID {
			return result, true
		}
	}
	return model.TaskResult{}, false
}

// TaskResultReceiptMatches reports whether a durable NetGuard replay receipt
// exists and whether the supplied lease/result exactly matches it.
func (s *Store) TaskResultReceiptMatches(r model.TaskResult) (matches, found bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt, found := s.state.TaskResultReceipts[taskResultReceiptKey(r.TaskID, r.NodeID)]
	if !found {
		return false, false
	}
	if _, taskExists := s.state.Tasks[r.TaskID]; !taskExists {
		return false, false
	}
	candidate := taskResultReceipt(r)
	return receipt.LeaseID == candidate.LeaseID && receipt.Digest == candidate.Digest, true
}

// ConfirmTaskResultReplay atomically classifies an agent result replay and, on
// an exact match, confirms the state-file directory durability before the HTTP
// layer may acknowledge it. Receipt matching survives display-history pruning;
// generic task results intentionally remain outside this protocol.
func (s *Store) ConfirmTaskResultReplay(r model.TaskResult) (matches, found bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt, ok := s.state.TaskResultReceipts[taskResultReceiptKey(r.TaskID, r.NodeID)]
	if !ok {
		return false, false, nil
	}
	if _, taskExists := s.state.Tasks[r.TaskID]; !taskExists {
		return false, false, nil
	}
	candidate := taskResultReceipt(r)
	if receipt.LeaseID != candidate.LeaseID || receipt.Digest != candidate.Digest {
		return false, true, nil
	}
	if err := s.confirmDurabilityLocked(); err != nil {
		return false, true, err
	}
	return true, true, nil
}

func taskResultReceipt(r model.TaskResult) TaskResultReceipt {
	leaseID := r.LeaseID
	r.LeaseID = ""
	data, _ := json.Marshal(r)
	digest := sha256.Sum256(data)
	return TaskResultReceipt{
		TaskID: r.TaskID, NodeID: r.NodeID, LeaseID: leaseID, Digest: fmt.Sprintf("%x", digest[:]),
	}
}

func taskResultReceiptKey(taskID, nodeID string) string {
	digest := sha256.Sum256([]byte(taskID + "\x00" + nodeID))
	return fmt.Sprintf("%x", digest[:])
}

func cloneTaskResultReceipts(in map[string]TaskResultReceipt) map[string]TaskResultReceipt {
	out := make(map[string]TaskResultReceipt, len(in)+1)
	for key, receipt := range in {
		out[key] = receipt
	}
	return out
}

// Task management sentinel errors so handlers can map store outcomes to HTTP
// status codes without string matching.
var (
	ErrTaskNotFound           = errors.New("task not found")
	ErrTaskNotCancelable      = errors.New("only queued tasks can be cancelled")
	ErrTaskDurableProtected   = errors.New("durable protocol task cannot be mutated through generic task management")
	ErrTaskLeaseMismatch      = errors.New("task lease mismatch")
	ErrTaskTransitionConflict = errors.New("task approval transition conflict")
)

// CancelTask marks a queued or leased task as cancelled. For a queued task
// that withdraws delivery. For a leased task it means "stop waiting": the
// server stops offering redelivery and the lease gate refuses any late
// result, while whatever already started on a node runs to completion there;
// cancelling cannot reach into the machine, and does not pretend to. Without
// this, a task whose result was lost (or whose target died) was stuck
// "Running" with no operator way out. Terminal tasks stay refused with
// ErrTaskNotCancelable. The check and the mutation happen under one lock, so
// concurrent lease/cancel cannot race.
func (s *Store) CancelTask(id string) (model.Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tasks[id]
	if !ok {
		return model.Task{}, ErrTaskNotFound
	}
	if s.lineChainTaskLocked(t) {
		return model.Task{}, ErrTaskDurableProtected
	}
	if t.Status != model.TaskQueued && t.Status != model.TaskLeased && t.Status != TaskPending {
		return model.Task{}, ErrTaskNotCancelable
	}
	t.Status = model.TaskCancelled
	t.FinishedAt = time.Now().UTC()
	s.state.Tasks[id] = t
	return t, s.Save()
}

// DeleteTask removes a task and any stored results for it from history. It
// returns ErrTaskNotFound when no such task exists.
func (s *Store) DeleteTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.state.Tasks[id]
	if !ok {
		return ErrTaskNotFound
	}
	if s.lineChainTaskLocked(task) {
		return ErrTaskDurableProtected
	}
	delete(s.state.Tasks, id)
	for key, receipt := range s.state.TaskResultReceipts {
		if receipt.TaskID == id {
			delete(s.state.TaskResultReceipts, key)
		}
	}
	for key, target := range s.state.TaskTargetStates {
		if target.TaskID == id {
			delete(s.state.TaskTargetStates, key)
		}
	}
	if len(s.state.Results) > 0 {
		kept := s.state.Results[:0]
		for _, r := range s.state.Results {
			if r.TaskID != id {
				kept = append(kept, r)
			}
		}
		s.state.Results = kept
	}
	return s.Save()
}

// TaskUsesLineChainProtocol reports whether task mutation belongs to the E3
// domain lifecycle rather than the generic task-management API.
func (s *Store) TaskUsesLineChainProtocol(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.state.Tasks[id]
	return ok && s.lineChainTaskLocked(task)
}

func (s *Store) lineChainTaskLocked(task model.Task) bool {
	if task.ApprovalID == "" {
		return false
	}
	approval, ok := s.state.Approvals[task.ApprovalID]
	return ok && approval.Plugin == "singbox-linechain" && approval.Service == "network/lines" &&
		(approval.Method == "chain_set_apply" || approval.Method == "chain_remove_apply") &&
		strings.HasPrefix(approval.Action, "apply-line-chain:")
}

func (s *Store) AppendAudit(ev model.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// With the hot store on, bolt is the audit log and reads walk it. Keeping a
	// parallel in-memory copy is what turned an append-only log into a resident
	// one that grew until the process could not start.
	if s.runtimeBoltHot == nil {
		s.state.Audit = append(s.state.Audit, ev)
	}
	if s.wal != nil {
		if err := s.wal.Append(ev); err != nil {
			return err
		}
	}
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.AppendAudit(ev)
	}
	return s.Save()
}

// AppendAuditIdempotent records required domain evidence exactly once by ID.
// External audit sinks deduplicate before the staged JSON authority is
// persisted, so a retry after any partial failure safely repairs the gap.
func (s *Store) AppendAuditIdempotent(ev model.AuditEvent) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.ID == "" || ev.At.IsZero() || ev.Decision == "" {
		return false, errors.New("idempotent audit requires id, at, and decision")
	}
	equal := func(a, b model.AuditEvent) bool {
		left, _ := json.Marshal(a)
		right, _ := json.Marshal(b)
		return string(left) == string(right)
	}
	if frozen, ok := s.state.LineChainAuditEvidence[ev.ID]; ok && !equal(frozen, ev) {
		return false, fmt.Errorf("audit id %q conflicts with frozen line chain evidence", ev.ID)
	}
	exists := false
	if s.runtimeBoltHot != nil {
		// One indexed-by-sequence scan that exits at the first hit, in place of
		// decoding the whole durable log to look for one id.
		durable, ok, err := s.runtimeBoltHot.AuditEventByID(ev.ID)
		if err != nil {
			return false, err
		}
		if ok {
			if !equal(durable, ev) {
				return false, fmt.Errorf("audit id %q conflicts with existing evidence", ev.ID)
			}
			exists = true
		}
	} else {
		for _, current := range s.state.Audit {
			if current.ID != ev.ID {
				continue
			}
			if !equal(current, ev) {
				return false, fmt.Errorf("audit id %q conflicts with existing evidence", ev.ID)
			}
			exists = true
			break
		}
	}
	if s.wal != nil {
		if _, err := s.wal.AppendIdempotent(ev); err != nil {
			return false, err
		}
	}
	if s.runtimeBoltHot != nil {
		if exists {
			return false, s.confirmDurabilityLocked()
		}
		if err := s.runtimeBoltHot.AppendAudit(ev); err != nil {
			return false, err
		}
		// Nothing is staged into the JSON state: with the hot store on,
		// jsonPersistStateFrom drops Audit anyway, so the staged copy of the
		// whole log was written to nothing.
		return true, s.confirmDurabilityLocked()
	}
	if exists {
		return false, s.confirmDurabilityLocked()
	}
	staged := s.state
	staged.Audit = append(append([]model.AuditEvent(nil), s.state.Audit...), ev)
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return committed, err
}

func (s *Store) AuditEventByID(id string) (model.AuditEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if event, ok := s.state.LineChainAuditEvidence[id]; ok {
		return event, true
	}
	if s.runtimeBoltHot != nil {
		event, ok, err := s.runtimeBoltHot.AuditEventByID(id)
		if err != nil {
			return model.AuditEvent{}, false
		}
		return event, ok
	}
	for _, event := range s.state.Audit {
		if event.ID == id {
			return event, true
		}
	}
	return model.AuditEvent{}, false
}

// PendingLineChainAuditEvidence returns transition-owned evidence that has not
// yet been copied into the ordinary audit sink. Callers use it to repair a
// committed transition after a lost response or sink failure.
func (s *Store) PendingLineChainAuditEvidence() ([]model.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Ask only about the evidence ids at hand. The old shape built a set of
	// every id in the log to answer a question about a handful of them.
	existing := map[string]struct{}{}
	if s.runtimeBoltHot != nil {
		want := make(map[string]struct{}, len(s.state.LineChainAuditEvidence))
		for id := range s.state.LineChainAuditEvidence {
			want[id] = struct{}{}
		}
		found, err := s.runtimeBoltHot.AuditEventKeysPresent(want)
		if err != nil {
			// Reporting "nothing pending" on a read failure would turn a broken
			// read into a silent decision not to repair evidence.
			return nil, err
		}
		existing = found
	} else {
		for _, event := range s.state.Audit {
			existing[event.ID] = struct{}{}
		}
	}
	ids := make([]string, 0, len(s.state.LineChainAuditEvidence))
	for id := range s.state.LineChainAuditEvidence {
		if _, ok := existing[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]model.AuditEvent, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.state.LineChainAuditEvidence[id])
	}
	return out, nil
}

// AuditWALVerification is the outcome of one chain walk, kept so a readiness
// probe can report what the last walk found instead of paying for its own.
type AuditWALVerification struct {
	// Enabled is false for a store with no WAL at all, which is not a failure:
	// an in-memory store has nothing to verify.
	Enabled  bool
	At       time.Time
	OK       bool
	Err      string
	Count    int
	Head     string
	Anchored bool
}

// LastAuditWALVerification returns the most recent chain walk, and whether one
// has happened at all. Opening the store counts as one: OpenAnchoredWAL
// verifies the chain before it will append to it.
func (s *Store) LastAuditWALVerification() (AuditWALVerification, bool) {
	s.auditVerifyMu.Lock()
	defer s.auditVerifyMu.Unlock()
	if s.lastAuditVerify.At.IsZero() {
		return AuditWALVerification{}, false
	}
	return s.lastAuditVerify, true
}

func (s *Store) recordDisabledAuditWAL(at time.Time) {
	s.auditVerifyMu.Lock()
	s.lastAuditVerify = AuditWALVerification{Enabled: false, At: at.UTC(), OK: true}
	s.auditVerifyMu.Unlock()
}

func (s *Store) recordAuditWALVerification(res audit.Result, anchored bool, err error, at time.Time) {
	record := AuditWALVerification{
		Enabled:  true,
		At:       at.UTC(),
		OK:       err == nil,
		Count:    res.Count,
		Head:     res.Head,
		Anchored: anchored,
	}
	if err != nil {
		record.Err = err.Error()
	}
	s.auditVerifyMu.Lock()
	s.lastAuditVerify = record
	s.auditVerifyMu.Unlock()
}

// AuditWALVerify re-reads the append-only audit WAL and validates its hash chain.
// The second return is false when no WAL is configured (in-memory store).
// The walk itself runs with the store lock released. Holding it for the length
// of the walk is what made a readiness probe block every write for six seconds
// on a log of a million records; the file is append-only, so the length and the
// anchor captured together under the lock describe a prefix that cannot change
// underneath the walk.
func (s *Store) AuditWALVerify() (audit.Result, bool, error) {
	s.mu.Lock()
	walPath := s.walPath
	anchorPath := s.walAnchorPath
	if walPath == "" {
		s.mu.Unlock()
		return audit.Result{}, false, nil
	}
	var limit int64
	if info, err := os.Stat(walPath); err == nil {
		limit = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		s.mu.Unlock()
		return audit.Result{}, true, err
	}
	var (
		anchor   audit.Anchor
		anchored bool
	)
	if anchorPath != "" {
		var err error
		anchor, anchored, err = audit.ReadAnchor(anchorPath)
		if err != nil {
			s.mu.Unlock()
			return audit.Result{}, true, fmt.Errorf("audit wal anchor read: %w", err)
		}
		if !anchored {
			s.mu.Unlock()
			return audit.Result{}, true, fmt.Errorf("audit wal anchor missing: %s", anchorPath)
		}
	}
	s.mu.Unlock()

	res, err := audit.VerifyPrefixAgainstAnchor(walPath, limit, anchor, anchored)
	s.recordAuditWALVerification(res, anchored, err, time.Now())
	return res, true, err
}

// AuditWALHead returns the current chain head hash and record count, and whether
// a WAL is configured. The head can be shipped off-box to detect end-truncation.
func (s *Store) AuditWALHead() (string, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wal == nil {
		return "", 0, false
	}
	h, n := s.wal.Head()
	return h, n, true
}

// Close releases the audit WAL file handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var closeErr error
	// Reports and heartbeats that only moved their clocks wait in memory for
	// the next write. A clean shutdown writes them, so a restart resumes from
	// the newest report rather than from one up to ReportClockPersistInterval
	// old.
	if s.clocksUnflushed || s.reportClocksUnflushedLocked() {
		closeErr = s.Save()
	}
	if s.wal != nil {
		if err := s.wal.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
		s.wal = nil
	}
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
		s.runtimeBoltHot = nil
	}
	return closeErr
}

// AuditEvents materialises the whole audit log, newest-first.
//
// It is unbounded by construction, which is why no production read path uses it
// any more: the API pages through ScanAuditEventsDesc. It stays for the
// JSON-only store and for tests, whose logs are small.
func (s *Store) AuditEvents() []model.AuditEvent {
	s.mu.Lock()
	hot := s.runtimeBoltHot
	var out []model.AuditEvent
	if hot == nil {
		out = append(out, s.state.Audit...)
	}
	s.mu.Unlock()
	if hot != nil {
		events, err := hot.AuditEvents()
		if err != nil {
			return nil
		}
		return events
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// ScanAuditEventsDesc hands each audit event to visit, newest first, stopping
// as soon as visit returns false. One event is held at a time, so a caller that
// wants a page of a few hundred rows out of a million pays for the page.
//
// Order is the order the events were appended, which is the order the audit
// chain records them; see BoltStateStore.ScanAuditEventsDesc.
func (s *Store) ScanAuditEventsDesc(visit func(model.AuditEvent) bool) error {
	s.mu.Lock()
	hot := s.runtimeBoltHot
	events := s.state.Audit
	s.mu.Unlock()
	if hot != nil {
		return hot.ScanAuditEventsDesc(visit)
	}
	// The slice header taken under the lock is a stable snapshot without a
	// copy. Audit events are only ever appended (AppendAudit) or the slice is
	// replaced wholesale (AppendAuditIdempotent, the hot store migration); no
	// path edits an element in place, and an append that fits the backing array
	// writes past this header's length. So the walk can run outside the lock
	// over the elements as they were at capture time. The copy this replaces
	// cost the whole log per call: about 170 MB of allocation per page view at
	// a million events, on a read path that only ever wants the newest page.
	for i := len(events) - 1; i >= 0; i-- {
		if !visit(events[i]) {
			return nil
		}
	}
	return nil
}

func (s *Store) PutKV(entry model.KVEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.UpdatedAt = time.Now().UTC()
	// With the hot store enabled KV lives only in bolt, because
	// jsonPersistStateFrom drops it. Rewriting and fsyncing the whole state
	// file here would pay the full cost of a write that persists nothing. The
	// record is committed before memory so a failed write never leaves the
	// in-memory copy ahead of disk.
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.PutKV(entry); err != nil {
			return err
		}
		s.state.KV[entry.Bucket+"/"+entry.Key] = entry
		return nil
	}
	staged := s.state
	staged.KV = cloneKVEntries(s.state.KV)
	staged.KV[entry.Bucket+"/"+entry.Key] = entry
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

func (s *Store) DeleteKV(bucket, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Same reasoning as PutKV: the deletion is committed to bolt first, then
	// dropped from memory.
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.DeleteKV(bucket, key); err != nil {
			return err
		}
		delete(s.state.KV, bucket+"/"+key)
		return nil
	}
	staged := s.state
	staged.KV = cloneKVEntries(s.state.KV)
	delete(staged.KV, bucket+"/"+key)
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return err
}

func cloneKVEntries(entries map[string]model.KVEntry) map[string]model.KVEntry {
	cloned := make(map[string]model.KVEntry, len(entries))
	for key, entry := range entries {
		cloned[key] = entry
	}
	return cloned
}

func (s *Store) KV(bucket string) []model.KVEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.KVEntry{}
	for _, e := range s.state.KV {
		if e.Bucket == bucket {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func (s *Store) KVEntry(bucket, key string) (model.KVEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.state.KV[bucket+"/"+key]
	return e, ok
}

// MaxPluginSecretsPerBucket bounds one plugin's vault. KV is unbounded, which is
// tolerable for plaintext scratch data; it is not tolerable here, because every write
// re-encrypts and rewrites the entire state file, so an unbounded vault is both a disk
// amplifier and a way for one plugin to bloat every other plugin's persistence path.
const MaxPluginSecretsPerBucket = 256

// PutPluginSecret stores an encrypted-at-rest secret. There is deliberately no
// PluginSecrets(bucket) listing counterpart: a plugin reads back a key it chose to
// write, and nothing — not a plugin, not an HTTP handler — can enumerate the vault.
func (s *Store) PutPluginSecret(entry model.KVEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := entry.Bucket + "/" + entry.Key
	if _, exists := s.state.PluginSecrets[id]; !exists {
		count := 0
		for _, e := range s.state.PluginSecrets {
			if e.Bucket == entry.Bucket {
				count++
			}
		}
		if count >= MaxPluginSecretsPerBucket {
			return fmt.Errorf("plugin secret bucket holds the maximum of %d entries", MaxPluginSecretsPerBucket)
		}
	}
	entry.UpdatedAt = time.Now().UTC()
	s.state.PluginSecrets[id] = entry
	return s.Save()
}

func (s *Store) PluginSecret(bucket, key string) (model.KVEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.state.PluginSecrets[bucket+"/"+key]
	return e, ok
}

func (s *Store) DeletePluginSecret(bucket, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.PluginSecrets, bucket+"/"+key)
	return s.Save()
}

// PurgePluginSecrets removes an entire plugin's vault. Spec §10 makes purging plugin
// data an explicit, audited operator action; this is the primitive it needs.
func (s *Store) PurgePluginSecrets(bucket string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.state.PluginSecrets {
		if e.Bucket == bucket {
			delete(s.state.PluginSecrets, id)
		}
	}
	return s.Save()
}

func (s *Store) PutStatic(obj model.StaticObject) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj.UpdatedAt = time.Now().UTC()
	obj.Size = len(obj.Content)
	// Committed to bolt before memory, as PutKV is. Static holds file-sized
	// content, so a failed write that left the in-memory copy ahead of disk
	// would be reported as stored and read back until the next restart.
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.PutStatic(obj); err != nil {
			return err
		}
		s.state.Static[obj.Bucket+"/"+obj.Path] = obj
		return nil
	}
	s.state.Static[obj.Bucket+"/"+obj.Path] = obj
	return s.Save()
}

// DeleteStatic removes one object. Static was write-only until now, which is
// tolerable for a handful of hand-uploaded assets and is not tolerable once
// something writes an object per record: without a delete, replacing a file's
// generator script would leave every previous version behind.
func (s *Store) DeleteStatic(bucket, objectPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.DeleteStatic(bucket, objectPath); err != nil {
			return err
		}
		delete(s.state.Static, bucket+"/"+objectPath)
		return nil
	}
	delete(s.state.Static, bucket+"/"+objectPath)
	return s.Save()
}

func (s *Store) Static(bucket string) []model.StaticObject {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.StaticObject{}
	for _, o := range s.state.Static {
		if o.Bucket == bucket {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (s *Store) StaticObject(bucket, objectPath string) (model.StaticObject, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.state.Static[bucket+"/"+objectPath]
	return o, ok
}

func storageKey(kind, name string) string {
	return kind + "/" + name
}

func (s *Store) UpsertStorageBucket(b model.StorageBucket) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	b.UpdatedAt = now
	s.state.StorageBuckets[storageKey(b.Kind, b.Name)] = b
	return s.Save()
}

func (s *Store) StorageBucket(kind, name string) (model.StorageBucket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.state.StorageBuckets[storageKey(kind, name)]
	return b, ok
}

// StorageBucketInventory counts what each bucket of a kind actually holds.
// StorageBuckets returns only the bucket records an operator registered, so a
// bucket a plugin wrote into without registering is invisible: the console
// listed nothing while the sub-store plugin kept its whole database, tens of
// kilobytes per subscription script, in plugin:latticenet.sub-store. A store
// that holds data must never read as empty.
func (s *Store) StorageBucketInventory(kind string) map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	switch kind {
	case model.StorageKindKV:
		for _, e := range s.state.KV {
			out[e.Bucket]++
		}
	case model.StorageKindStatic:
		for _, o := range s.state.Static {
			out[o.Bucket]++
		}
	}
	return out
}

func (s *Store) StorageBuckets(kind string) []model.StorageBucket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.StorageBucket{}
	for _, b := range s.state.StorageBuckets {
		if kind == "" || b.Kind == kind {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind == out[j].Kind {
			return out[i].Name < out[j].Name
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

func (s *Store) UpsertStorageBinding(b model.StorageBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	b.UpdatedAt = now
	s.state.StorageBindings[b.ID] = b
	return s.Save()
}

// StorageBinding returns one binding by id.
func (s *Store) StorageBinding(id string) (model.StorageBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.state.StorageBindings[id]
	return b, ok
}

func (s *Store) StorageBindings(kind string) []model.StorageBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.StorageBinding{}
	for _, b := range s.state.StorageBindings {
		if kind == "" || b.Kind == kind {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname == out[j].Hostname {
			return out[i].PathPrefix < out[j].PathPrefix
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out
}

func (s *Store) StorageBindingForHost(kind, hostname string) (model.StorageBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.state.StorageBindings {
		if b.Enabled && b.Kind == kind && strings.EqualFold(b.Hostname, hostname) {
			return b, true
		}
	}
	return model.StorageBinding{}, false
}

func (s *Store) DeleteStorageBinding(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.StorageBindings[id]; !ok {
		return nil
	}
	delete(s.state.StorageBindings, id)
	return s.Save()
}

func (s *Store) UpsertStorageAccessToken(t model.StorageAccessToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	s.state.StorageTokens[t.ID] = t
	return s.Save()
}

func (s *Store) StorageAccessToken(id string) (model.StorageAccessToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.StorageTokens[id]
	return t, ok
}

func (s *Store) StorageAccessTokens(kind string) []model.StorageAccessToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.StorageAccessToken{}
	for _, t := range s.state.StorageTokens {
		if kind == "" || t.Kind == kind {
			t.TokenHash = ""
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) RevokeStorageAccessToken(id string) (model.StorageAccessToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.StorageTokens[id]
	if !ok {
		return model.StorageAccessToken{}, false, nil
	}
	if t.RevokedAt.IsZero() {
		t.RevokedAt = time.Now().UTC()
		t.UpdatedAt = t.RevokedAt
		s.state.StorageTokens[id] = t
		if err := s.Save(); err != nil {
			return model.StorageAccessToken{}, true, err
		}
	}
	t.TokenHash = ""
	return t, true, nil
}

func (s *Store) TouchStorageAccessToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.StorageTokens[id]
	if !ok {
		return nil
	}
	t.LastUsedAt = time.Now().UTC()
	s.state.StorageTokens[id] = t
	return s.Save()
}

func (s *Store) UpsertPluginInstallation(p model.PluginInstallation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		return errors.New("plugin id is required")
	}
	if p.Status == "" {
		p.Status = model.PluginStatusVerified
	}
	if !validPluginStatus(p.Status) {
		return fmt.Errorf("invalid plugin status %q", p.Status)
	}
	now := time.Now().UTC()
	existing, hadExisting := s.state.Plugins[p.ID]
	if hadExisting && !validPluginTransition(existing.Status, p.Status) && existing.Status != p.Status {
		return fmt.Errorf("invalid plugin status transition %s -> %s", existing.Status, p.Status)
	}
	if hadExisting {
		if p.CreatedAt.IsZero() {
			p.CreatedAt = existing.CreatedAt
		}
		if p.VerifiedAt.IsZero() {
			p.VerifiedAt = existing.VerifiedAt
		}
		if p.InstalledAt.IsZero() {
			p.InstalledAt = existing.InstalledAt
		}
		if p.ActivatedAt.IsZero() {
			p.ActivatedAt = existing.ActivatedAt
		}
		if p.DisabledAt.IsZero() {
			p.DisabledAt = existing.DisabledAt
		}
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	p = stampPluginStatusTime(p, now)
	p.Capabilities = append([]string(nil), p.Capabilities...)
	s.state.Plugins[p.ID] = p
	return s.Save()
}

func (s *Store) PluginInstallation(id string) (model.PluginInstallation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.Plugins[id]
	return clonePluginInstallation(p), ok
}

func (s *Store) PluginInstallations() []model.PluginInstallation {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.PluginInstallation, 0, len(s.state.Plugins))
	for _, p := range s.state.Plugins {
		out = append(out, clonePluginInstallation(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) SetPluginStatus(id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validPluginStatus(status) {
		return fmt.Errorf("invalid plugin status %q", status)
	}
	p, ok := s.state.Plugins[id]
	if !ok {
		return fmt.Errorf("plugin installation not found: %s", id)
	}
	if p.Status == status {
		return nil
	}
	if !validPluginTransition(p.Status, status) {
		return fmt.Errorf("invalid plugin status transition %s -> %s", p.Status, status)
	}
	now := time.Now().UTC()
	p.Status = status
	p.UpdatedAt = now
	p = stampPluginStatusTime(p, now)
	s.state.Plugins[id] = p
	return s.Save()
}

func validPluginStatus(status string) bool {
	switch status {
	case model.PluginStatusVerified, model.PluginStatusInstalled, model.PluginStatusActive, model.PluginStatusDisabled:
		return true
	default:
		return false
	}
}

func validPluginTransition(from, to string) bool {
	switch from {
	case "":
		return to == model.PluginStatusVerified
	case model.PluginStatusVerified:
		return to == model.PluginStatusInstalled
	case model.PluginStatusInstalled:
		return to == model.PluginStatusActive || to == model.PluginStatusDisabled
	case model.PluginStatusActive:
		return to == model.PluginStatusDisabled
	case model.PluginStatusDisabled:
		return to == model.PluginStatusActive
	default:
		return false
	}
}

func stampPluginStatusTime(p model.PluginInstallation, now time.Time) model.PluginInstallation {
	switch p.Status {
	case model.PluginStatusVerified:
		if p.VerifiedAt.IsZero() {
			p.VerifiedAt = now
		}
	case model.PluginStatusInstalled:
		if p.VerifiedAt.IsZero() {
			p.VerifiedAt = now
		}
		if p.InstalledAt.IsZero() {
			p.InstalledAt = now
		}
	case model.PluginStatusActive:
		if p.VerifiedAt.IsZero() {
			p.VerifiedAt = now
		}
		if p.InstalledAt.IsZero() {
			p.InstalledAt = now
		}
		p.ActivatedAt = now
	case model.PluginStatusDisabled:
		if p.VerifiedAt.IsZero() {
			p.VerifiedAt = now
		}
		if p.InstalledAt.IsZero() {
			p.InstalledAt = now
		}
		p.DisabledAt = now
	}
	return p
}

// cloneNode copies a node deeply enough that nothing a caller holds shares
// memory with the stored node: every pointer and slice is copied, so a
// reader that writes through a field of its copy cannot change store state
// outside the lock. slices.Clone keeps a nil slice nil and an empty one
// empty, so the JSON a node encodes to does not change.
func cloneNode(n model.Node) model.Node {
	n.Tags = slices.Clone(n.Tags)
	n.AgentSourceAllowlist = slices.Clone(n.AgentSourceAllowlist)
	n.GroupIDs = slices.Clone(n.GroupIDs)
	if n.AgentLaunch != nil {
		launch := *n.AgentLaunch
		n.AgentLaunch = &launch
	}
	if n.IPConfig != nil {
		ipc := *n.IPConfig
		ipc.Resolvers = slices.Clone(ipc.Resolvers)
		n.IPConfig = &ipc
	}
	if n.Trace.Raw != nil {
		raw := *n.Trace.Raw
		n.Trace.Raw = &raw
	}
	if n.Geo != nil {
		geo := *n.Geo
		n.Geo = &geo
	}
	if n.Inventory != nil {
		inv := *n.Inventory
		if inv.PurityPercent != nil {
			p := *inv.PurityPercent
			inv.PurityPercent = &p
		}
		n.Inventory = &inv
	}
	return n
}

func clonePluginInstallation(p model.PluginInstallation) model.PluginInstallation {
	p.Capabilities = append([]string(nil), p.Capabilities...)
	return p
}

func cloneNFTInputs(inputs model.NFTInputs) model.NFTInputs {
	inputs.PublicTCP = append([]int(nil), inputs.PublicTCP...)
	inputs.PublicUDP = append([]int(nil), inputs.PublicUDP...)
	inputs.WireGuardTCP = append([]int(nil), inputs.WireGuardTCP...)
	inputs.WireGuardUDP = append([]int(nil), inputs.WireGuardUDP...)
	return inputs
}

func cloneGuardRules(rules []model.GuardRule) []model.GuardRule {
	if rules == nil {
		return nil
	}
	out := make([]model.GuardRule, len(rules))
	for i, rule := range rules {
		out[i] = rule
		out[i].Ports = append([]model.GuardPortRange(nil), rule.Ports...)
	}
	return out
}

func cloneSecurityGroup(group model.SecurityGroup) model.SecurityGroup {
	group.Rules = cloneGuardRules(group.Rules)
	return group
}

func cloneGuardZone(zone model.GuardZone) model.GuardZone {
	zone.Interfaces = append([]string(nil), zone.Interfaces...)
	zone.CIDRs = append([]string(nil), zone.CIDRs...)
	return zone
}

func cloneNodeGuardBinding(binding model.NodeGuardBinding) model.NodeGuardBinding {
	binding.GroupIDs = append([]string(nil), binding.GroupIDs...)
	binding.Overrides = cloneGuardRules(binding.Overrides)
	binding.ZoneIDs = append([]string(nil), binding.ZoneIDs...)
	binding.AppliedDerived = append([]model.DerivedSecurityGroup(nil), binding.AppliedDerived...)
	return binding
}

func (s *Store) UpsertApproval(a model.Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.UpdatedAt = time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = a.UpdatedAt
	}
	s.state.Approvals[a.ID] = a
	return s.Save()
}

// MutateApproval applies mutate to the stored row under the store lock and
// persists it only when mutate returns true. The row mutate sees is the current
// one, so a caller that decided on a snapshot (a listing, a heartbeat) re-checks
// the status it is about to leave before writing, rather than overwriting a
// transition another request committed in between. An UpdatedAt the callback
// leaves at zero is set to now. The second result is false when the row does
// not exist or mutate declined.
func (s *Store) MutateApproval(id string, mutate func(a *model.Approval) bool) (model.Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.state.Approvals[id]
	if !ok {
		return model.Approval{}, false, nil
	}
	if !mutate(&a) {
		return a, false, nil
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = time.Now().UTC()
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = a.UpdatedAt
	}
	s.state.Approvals[a.ID] = a
	return a, true, s.Save()
}

// ApproveNetGuard atomically transitions the reviewed NetGuard approval and,
// when task is non-nil, queues its one host task while the reviewed binding plan
// anchor is still current. This closes the approval-check-to-decision window: a group,
// zone, node-address, or NFT-input mutation either invalidates the binding
// first and this call fails, or happens after the task exists and the leasing
// gate withholds the now-stale task.
func (s *Store) ApproveNetGuard(approval model.Approval, task *model.Task) (committed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	currentApproval, ok := s.state.Approvals[approval.ID]
	if !ok || currentApproval.Status != model.ApprovalPending ||
		currentApproval.NodeID != approval.NodeID || currentApproval.Plugin != approval.Plugin ||
		currentApproval.Action != approval.Action || currentApproval.Plan != approval.Plan {
		return false, ErrTaskTransitionConflict
	}
	binding, ok := s.state.GuardBindings[approval.NodeID]
	planSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(approval.Plan)))
	if !ok || binding.LastPlanSHA == "" || !strings.EqualFold(binding.LastPlanSHA, planSHA) {
		return false, ErrGuardVersionConflict
	}
	if task != nil {
		if task.ID == "" || task.ApprovalID != approval.ID || len(task.Targets) != 1 || task.Targets[0] != approval.NodeID {
			return false, ErrTaskTransitionConflict
		}
		if _, exists := s.state.Tasks[task.ID]; exists {
			return false, ErrTaskTransitionConflict
		}
	}

	now := time.Now().UTC()
	approval.CreatedAt = currentApproval.CreatedAt
	approval.UpdatedAt = now
	if task != nil {
		if task.CreatedAt.IsZero() {
			task.CreatedAt = now
		}
		if task.Status == "" {
			task.Status = model.TaskQueued
		}
	}

	staged := s.state
	staged.Approvals = make(map[string]model.Approval, len(s.state.Approvals))
	for id, value := range s.state.Approvals {
		staged.Approvals[id] = value
	}
	staged.Approvals[approval.ID] = approval
	if task != nil {
		staged.Tasks = make(map[string]model.Task, len(s.state.Tasks)+1)
		for id, value := range s.state.Tasks {
			staged.Tasks[id] = value
		}
		staged.Tasks[task.ID] = *task
	}

	committed, err = s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	return committed, err
}

func (s *Store) Approval(id string) (model.Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.state.Approvals[id]
	return a, ok
}

// ApprovalsByID returns the stored approvals among ids, in the order of ids,
// under one lock. A caller resolving the approvals behind a page of tasks
// takes the lock once instead of once per row. Unknown and empty ids are
// skipped; a repeated id is returned each time it is named.
func (s *Store) ApprovalsByID(ids []string) []model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Approval, 0, len(ids))
	for _, id := range ids {
		if a, ok := s.state.Approvals[id]; ok {
			out = append(out, a)
		}
	}
	return out
}

func (s *Store) Approvals() []model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Approval, 0, len(s.state.Approvals))
	for _, a := range s.state.Approvals {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// OpenPluginApprovals returns the pending and approved approvals of one
// plugin, grouped by node and newest first, copying only those. The agent
// config pull reads it through a short-lived index, so one walk of the
// approval table serves every node's pull instead of one walk per pull.
func (s *Store) OpenPluginApprovals(plugin string) map[string][]model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]model.Approval{}
	for _, a := range s.state.Approvals {
		if a.Plugin == plugin && (a.Status == model.ApprovalPending || a.Status == model.ApprovalApproved) {
			out[a.NodeID] = append(out[a.NodeID], a)
		}
	}
	for _, list := range out {
		sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	}
	return out
}

// NodeOpenPluginApprovals is OpenPluginApprovals for one node, read fresh.
func (s *Store) NodeOpenPluginApprovals(nodeID, plugin string) []model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.Approval
	for _, a := range s.state.Approvals {
		if a.NodeID == nodeID && a.Plugin == plugin && (a.Status == model.ApprovalPending || a.Status == model.ApprovalApproved) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// ApprovalTaskState reports whether a task created for approvalID is queued
// and whether one is leased to a node now, without copying the task table.
func (s *Store) ApprovalTaskState(approvalID string) (queued, leased bool) {
	state := s.ApprovalTaskStates([]string{approvalID})[approvalID]
	return state.Queued, state.Leased
}

// ApprovalTaskStateView is whether an approval has a queued task and whether
// it has a leased one.
type ApprovalTaskStateView struct {
	Queued, Leased bool
}

// ApprovalTaskStates is ApprovalTaskState for several approvals in one walk
// of the task table. Approvals with no queued or leased task are absent.
func (s *Store) ApprovalTaskStates(approvalIDs []string) map[string]ApprovalTaskStateView {
	out := map[string]ApprovalTaskStateView{}
	want := map[string]bool{}
	for _, id := range approvalIDs {
		if id != "" {
			want[id] = true
		}
	}
	if len(want) == 0 {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.state.Tasks {
		if !want[t.ApprovalID] {
			continue
		}
		state := out[t.ApprovalID]
		switch t.Status {
		case model.TaskQueued:
			state.Queued = true
		case model.TaskLeased:
			state.Leased = true
		default:
			continue
		}
		out[t.ApprovalID] = state
	}
	return out
}

// PutSession persists a session, pruning expired entries and enforcing the
// session cap on every write so neither memory nor the state file grows
// unbounded under credential-stuffing or churn.
func (s *Store) PutSession(sess auth.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, existing := range s.state.Sessions {
		if !existing.Active(now) {
			delete(s.state.Sessions, id)
		}
	}
	s.state.Sessions[sess.ID] = sess
	if len(s.state.Sessions) > maxSessions {
		s.evictOldestSessionLocked()
	}
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.PutSession(sess)
	}
	return s.Save()
}

// Session returns an active session by id. Expired or revoked sessions report
// not-found without a write.
func (s *Store) Session(id string) (auth.Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.state.Sessions[id]
	if !ok || !sess.Active(time.Now().UTC()) {
		return auth.Session{}, false
	}
	return sess, true
}

// DeleteSession removes a session (logout / revocation).
func (s *Store) DeleteSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Sessions[id]; !ok {
		return nil
	}
	delete(s.state.Sessions, id)
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.DeleteSession(id)
	}
	return s.Save()
}

// maxTOTPChallenges bounds the number of pending 2FA challenges retained.
const maxTOTPChallenges = 4096

// PutTOTPChallenge stores a pending second-factor challenge, sweeping expired or
// used ones first so the set stays bounded (challenges have a short TTL).
func (s *Store) PutTOTPChallenge(c auth.TOTPChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, existing := range s.state.TOTPChallenges {
		if !existing.Active(now) {
			delete(s.state.TOTPChallenges, id)
		}
	}
	if len(s.state.TOTPChallenges) >= maxTOTPChallenges {
		// Refuse to grow without bound; the caller surfaces this as a transient
		// error and the client may retry after challenges expire.
		return errors.New("too many pending 2fa challenges")
	}
	s.state.TOTPChallenges[c.ID] = c
	return s.Save()
}

// TOTPChallenge returns an active (unused, unexpired) challenge by id.
func (s *Store) TOTPChallenge(id string) (auth.TOTPChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.TOTPChallenges[id]
	if !ok || !c.Active(time.Now().UTC()) {
		return auth.TOTPChallenge{}, false
	}
	return c, true
}

// ConsumeTOTPChallenge marks a challenge spent by deleting it (single-use).
func (s *Store) ConsumeTOTPChallenge(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.TOTPChallenges[id]; !ok {
		return nil
	}
	delete(s.state.TOTPChallenges, id)
	return s.Save()
}

// FailTOTPChallenge records a failed second-factor attempt against a challenge,
// burning it once it reaches maxAttempts so a single challenge cannot serve as an
// unlimited guessing oracle for its whole TTL.
func (s *Store) FailTOTPChallenge(id string, maxAttempts int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.TOTPChallenges[id]
	if !ok {
		return nil
	}
	c.Attempts++
	if maxAttempts > 0 && c.Attempts >= maxAttempts {
		delete(s.state.TOTPChallenges, id)
	} else {
		s.state.TOTPChallenges[id] = c
	}
	return s.Save()
}

// ConsumeRecoveryCode atomically verifies and removes a single-use recovery code
// for a user, returning true only if a code matched. The read-modify-write runs
// entirely under the store lock so concurrent requests cannot double-spend one
// code or clobber each other's removal.
func (s *Store) ConsumeRecoveryCode(userID, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return false, nil
	}
	want := auth.HashRecoveryCode(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.state.Users[userID]
	if !ok {
		return false, nil
	}
	idx := -1
	for i, h := range u.RecoveryCodeHashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			idx = i
		}
	}
	if idx < 0 {
		return false, nil
	}
	u.RecoveryCodeHashes = append(u.RecoveryCodeHashes[:idx], u.RecoveryCodeHashes[idx+1:]...)
	s.state.Users[userID] = u
	if err := s.Save(); err != nil {
		return false, err
	}
	return true, nil
}

// AdvanceTOTPStep atomically enforces single-use of a TOTP code: it accepts the
// matched RFC-6238 step only if it is strictly greater than the highest step
// previously accepted for the user, then persists the new high-water mark. The
// compare-and-set runs entirely under the store lock so two concurrent logins
// presenting the same code cannot both succeed (one wins, the other observes a
// non-increasing step and is rejected). Returns true when the step was accepted
// and recorded; false when it was a replay (step <= LastTOTPStep) or the user is
// unknown.
func (s *Store) AdvanceTOTPStep(userID string, step uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.state.Users[userID]
	if !ok {
		return false, nil
	}
	if step <= u.LastTOTPStep {
		return false, nil
	}
	u.LastTOTPStep = step
	s.state.Users[userID] = u
	if err := s.Save(); err != nil {
		return false, err
	}
	return true, nil
}

// BumpSecurityEpoch increments the user's SecurityEpoch under the store lock and
// returns the new value. Sessions carry the epoch at which they were minted, so
// bumping it invalidates every previously-issued session for the user (used on
// 2FA disable, password change, and admin revoke). Returns (0, nil) when the
// user is unknown.
func (s *Store) BumpSecurityEpoch(userID string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.state.Users[userID]
	if !ok {
		return 0, nil
	}
	u.SecurityEpoch++
	s.state.Users[userID] = u
	if err := s.Save(); err != nil {
		return 0, err
	}
	return u.SecurityEpoch, nil
}

// UpsertDDNSProfile creates or updates a DDNS profile.
func (s *Store) UpsertDDNSProfile(p model.DDNSProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.UpdatedAt = time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = p.UpdatedAt
	}
	s.state.DDNS[p.ID] = p
	return s.Save()
}

// DDNSRunOutcome is what one DDNS run learned: the run-status fields of a
// profile and nothing else.
type DDNSRunOutcome struct {
	// At is when the run ended, the clock the sweep spaces attempts by.
	At time.Time
	// CNAME is the record type the run published. An outcome reaching a
	// profile that was switched to the other type while it ran is dropped,
	// since it says nothing about the records the profile now describes.
	CNAME bool
	// Err is the run's error, "" when every record was published. A failed
	// run keeps the published fields as they are.
	Err string
	// IPv4 and IPv6 are the addresses an address run published; "" keeps
	// the stored value.
	IPv4, IPv6 string
	// Target is the CNAME target a CNAME run published.
	Target string
	// WriteNow writes the outcome before returning even when it matches the
	// stored one: a run an operator asked for answers only once it is on disk.
	WriteNow bool
}

// RecordDDNSRun stores the outcome of one DDNS run on the profile as it is
// stored now. A run lasts as long as the provider takes to answer, and an
// operator may save the profile meanwhile; writing back the copy the run
// started from would undo that edit, a new target or new domains, and leave
// the provider on the old one. Only the run-status fields change here, and a
// profile deleted while it ran stays deleted.
//
// An outcome that matches the stored one (the same failure again, or nothing
// new published) moves only LastRunAt, the clock that spaces out the next
// attempt: it waits in memory for the next state write, and Close writes it.
// A profile whose provider keeps refusing is retried every interval, and each
// retry rewrote the whole state file to record the same error. A changed
// outcome, an error that appeared, cleared or changed, or a newly published
// address or target, is written before this returns, as is any outcome with
// WriteNow. Errors are compared by ddnsErrorClass, so a provider message that
// differs only in a request id or a timestamp is the same failure; the
// profile in memory still takes the new text, and it reaches disk with the
// next write. A restart that loses LastRunAt only brings the next attempt
// forward.
func (s *Store) RecordDDNSRun(id string, out DDNSRunOutcome) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.state.DDNS[id]
	// The same test as ddns.IsCNAME, which this package does not import.
	if !ok || (strings.TrimSpace(current.RecordType) == model.DDNSRecordCNAME) != out.CNAME {
		return nil
	}
	next := current
	next.LastRunAt = out.At
	next.LastError = out.Err
	if out.Err == "" {
		if out.CNAME {
			next.LastTarget = out.Target
		} else {
			if out.IPv4 != "" {
				next.LastIPv4 = out.IPv4
			}
			if out.IPv6 != "" {
				next.LastIPv6 = out.IPv6
			}
		}
	}
	if !out.WriteNow && ddnsRunOutcomeEqual(current, next) {
		s.state.DDNS[id] = next
		s.clocksUnflushed = true
		return nil
	}
	next.UpdatedAt = time.Now().UTC()
	s.state.DDNS[id] = next
	return s.Save()
}

// DDNSProfile returns a profile by id.
func (s *Store) DDNSProfile(id string) (model.DDNSProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.DDNS[id]
	return p, ok
}

// DDNSProfiles returns all profiles sorted by creation time.
func (s *Store) DDNSProfiles() []model.DDNSProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.DDNSProfile, 0, len(s.state.DDNS))
	for _, p := range s.state.DDNS {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// DDNSProfilesForNode returns the profiles bound to a node.
func (s *Store) DDNSProfilesForNode(nodeID string) []model.DDNSProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.DDNSProfile{}
	for _, p := range s.state.DDNS {
		if p.NodeID == nodeID {
			out = append(out, p)
		}
	}
	return out
}

// DeleteDDNSProfile removes a profile.
func (s *Store) DeleteDDNSProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.DDNS[id]; !ok {
		return nil
	}
	delete(s.state.DDNS, id)
	return s.Save()
}

// UpsertMachineProfile creates or updates operator-authored machine metadata.
func (s *Store) UpsertMachineProfile(p model.MachineProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.UpdatedAt = time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = p.UpdatedAt
	}
	s.state.MachineProfiles[p.ID] = p
	return s.Save()
}

// UpdateMachineProfile applies fn to the current copy of one profile under the
// store lock and persists it when fn returns true, so a background writer
// decides against what is stored now rather than a snapshot an operator's edit
// may have replaced. fn must not call back into the store. ok is false when
// the profile no longer exists; the returned profile is the stored one.
func (s *Store) UpdateMachineProfile(id string, fn func(*model.MachineProfile) bool) (profile model.MachineProfile, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.state.MachineProfiles[id]
	if !ok {
		return model.MachineProfile{}, false, nil
	}
	next := current
	next.RemindDaysBefore = append([]int(nil), current.RemindDaysBefore...)
	if !fn(&next) {
		return current, true, nil
	}
	next.UpdatedAt = time.Now().UTC()
	profiles := make(map[string]model.MachineProfile, len(s.state.MachineProfiles))
	for k, v := range s.state.MachineProfiles {
		profiles[k] = v
	}
	profiles[id] = next
	staged := s.state
	staged.MachineProfiles = profiles
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed {
		return current, true, err
	}
	s.state.MachineProfiles = profiles
	return next, true, err
}

// MachineProfile returns a profile by id.
func (s *Store) MachineProfile(id string) (model.MachineProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.MachineProfiles[id]
	return p, ok
}

// MachineProfileForNode returns the profile bound to a node, enforcing the v1
// one-profile-per-node invariant at the API layer.
func (s *Store) MachineProfileForNode(nodeID string) (model.MachineProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.MachineProfiles {
		if p.NodeID == nodeID {
			return p, true
		}
	}
	return model.MachineProfile{}, false
}

// MachineProfiles returns all profiles sorted by creation time.
func (s *Store) MachineProfiles() []model.MachineProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.MachineProfile, 0, len(s.state.MachineProfiles))
	for _, p := range s.state.MachineProfiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// MigrateMachineProfilesOnce runs fn over every machine profile the first time
// it is called with name on this store, and never again. fn returns the
// rewritten profile and true to change it. The changed profiles and the marker
// commit in one write, so a failed write leaves neither behind and the next
// start tries again. ran is false when the marker was already present; changed
// lists the rewritten profile ids, sorted.
func (s *Store) MigrateMachineProfilesOnce(name string, fn func(model.MachineProfile) (model.MachineProfile, bool)) (changed []string, ran bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, done := s.state.Migrations[name]; done {
		return nil, false, nil
	}
	now := time.Now().UTC()
	profiles := make(map[string]model.MachineProfile, len(s.state.MachineProfiles))
	for id, p := range s.state.MachineProfiles {
		if next, ok := fn(p); ok {
			next.UpdatedAt = now
			p = next
			changed = append(changed, id)
		}
		profiles[id] = p
	}
	sort.Strings(changed)
	migrations := make(map[string]time.Time, len(s.state.Migrations)+1)
	for k, v := range s.state.Migrations {
		migrations[k] = v
	}
	migrations[name] = now
	staged := s.state
	staged.MachineProfiles = profiles
	staged.Migrations = migrations
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed {
		return nil, false, err
	}
	s.state = staged
	return changed, true, err
}

// DeleteMachineProfile removes a machine profile.
func (s *Store) DeleteMachineProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.MachineProfiles[id]; !ok {
		return nil
	}
	delete(s.state.MachineProfiles, id)
	return s.Save()
}

// UpsertMachineVendor creates or updates operator-authored vendor metadata.
func (s *Store) UpsertMachineVendor(v model.MachineVendor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.UpdatedAt = time.Now().UTC()
	if v.CreatedAt.IsZero() {
		v.CreatedAt = v.UpdatedAt
	}
	s.state.MachineVendors[v.ID] = v
	return s.Save()
}

func (s *Store) MachineVendor(id string) (model.MachineVendor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.state.MachineVendors[id]
	return v, ok
}

func (s *Store) MachineVendorByName(name string) (model.MachineVendor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	needle := strings.ToLower(strings.TrimSpace(name))
	if needle == "" {
		return model.MachineVendor{}, false
	}
	for _, v := range s.state.MachineVendors {
		if strings.ToLower(strings.TrimSpace(v.Name)) == needle {
			return v, true
		}
	}
	return model.MachineVendor{}, false
}

func (s *Store) MachineVendors() []model.MachineVendor {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.MachineVendor, 0, len(s.state.MachineVendors))
	for _, v := range s.state.MachineVendors {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (s *Store) DeleteMachineVendor(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.MachineVendors[id]; !ok {
		return nil
	}
	delete(s.state.MachineVendors, id)
	return s.Save()
}

// UpsertNFTInputs stores the authoritative baseline nft input set for a node.
// The key is NodeID so DNS/ACL/proxy providers can compose into one per-node
// lattice_guard render without coordinating a separate id namespace.
func (s *Store) UpsertNFTInputs(inputs model.NFTInputs) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inputs.UpdatedAt = time.Now().UTC()
	if inputs.CreatedAt.IsZero() {
		inputs.CreatedAt = inputs.UpdatedAt
	}
	inputs.ID = inputs.NodeID
	s.state.NFTInputs[inputs.NodeID] = cloneNFTInputs(inputs)
	// NFTInputs supply the per-node public interface and WireGuard CIDR used
	// while resolving builtin zones. Conservatively invalidate on every
	// operator upsert so future compiler inputs added to this record cannot
	// bypass the plan revision contract.
	s.invalidateGuardBindingLocked(inputs.NodeID)
	return s.Save()
}

// NFTInputs returns the persisted inputs for a node.
func (s *Store) NFTInputs(nodeID string) (model.NFTInputs, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inputs, ok := s.state.NFTInputs[nodeID]
	return cloneNFTInputs(inputs), ok
}

// AllNFTInputs returns all persisted nft inputs sorted by node id.
func (s *Store) AllNFTInputs() []model.NFTInputs {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.NFTInputs, 0, len(s.state.NFTInputs))
	for _, inputs := range s.state.NFTInputs {
		out = append(out, cloneNFTInputs(inputs))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// DeleteNFTInputs removes a node's stored baseline nft input set.
func (s *Store) DeleteNFTInputs(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.NFTInputs[nodeID]; !ok {
		return nil
	}
	delete(s.state.NFTInputs, nodeID)
	s.invalidateGuardBindingLocked(nodeID)
	return s.Save()
}

// UpsertDNSDeployment stores a self-hosted DNS deployment intent record.
//
// CertMonitorIDs is not written here: LinkDNSCertMonitors owns it. A save
// reads the record, edits it and writes it back, and keeping the stored list
// means a link made in between survives the save, and a record cannot link
// checks by carrying their ids.
func (s *Store) UpsertDNSDeployment(dep model.DNSDeployment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dep.UpdatedAt = time.Now().UTC()
	if dep.CreatedAt.IsZero() {
		dep.CreatedAt = dep.UpdatedAt
	}
	dep.CertMonitorIDs = nil
	if current, ok := s.state.DNSDeployments[dep.ID]; ok {
		dep.CertMonitorIDs = current.CertMonitorIDs
	}
	s.state.DNSDeployments[dep.ID] = dep
	return s.Save()
}

var (
	// ErrDNSDeploymentNotFound is a link to a deployment that is not stored.
	ErrDNSDeploymentNotFound = errors.New("dns deployment not found")
	// ErrDNSDeploymentNotExternal is a certificate link to a deployment
	// Lattice renders: only an external engine records a certificate.
	ErrDNSDeploymentNotExternal = errors.New("dns deployment is not an external engine")
	// ErrDNSCertMonitorGone is a link to a check deleted in between.
	ErrDNSCertMonitorGone = errors.New("a check to link was deleted")
	// ErrDNSDeploymentChanged is a link to a deployment saved since the
	// caller read it: the checks were built from what it held then.
	ErrDNSDeploymentChanged = errors.New("dns deployment changed since it was read")
)

// LinkDNSCertMonitors stores the checks in create and links them, with the
// stored checks named in link, to the external deployment depID, in one write
// (design 32 S5c). readAt is the UpdatedAt of the record the caller built the
// checks from and authorized against. The deployment's list keeps its order,
// drops checks that were deleted since, and adds each id once, so linking
// again is idempotent. Nothing is written when the deployment is gone, not
// external or saved since readAt, or a check in link no longer exists.
func (s *Store) LinkDNSCertMonitors(depID string, readAt time.Time, create []model.Monitor, link []string) (model.DNSDeployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dep, ok := s.state.DNSDeployments[depID]
	if !ok {
		return model.DNSDeployment{}, ErrDNSDeploymentNotFound
	}
	if dep.Engine != model.DNSEngineExternal {
		return model.DNSDeployment{}, ErrDNSDeploymentNotExternal
	}
	if !dep.UpdatedAt.Equal(readAt) {
		return model.DNSDeployment{}, ErrDNSDeploymentChanged
	}
	for _, id := range link {
		if _, ok := s.state.Monitors[id]; !ok {
			return model.DNSDeployment{}, fmt.Errorf("%w: %s", ErrDNSCertMonitorGone, id)
		}
	}
	now := time.Now().UTC()
	ids := make([]string, 0, len(dep.CertMonitorIDs)+len(link)+len(create))
	add := func(id string) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range dep.CertMonitorIDs {
		if _, ok := s.state.Monitors[id]; ok {
			add(id)
		}
	}
	for _, id := range link {
		add(id)
	}
	for _, m := range create {
		m.UpdatedAt = now
		if m.CreatedAt.IsZero() {
			m.CreatedAt = now
		}
		s.state.Monitors[m.ID] = m
		add(m.ID)
	}
	dep.CertMonitorIDs = ids
	dep.UpdatedAt = now
	s.state.DNSDeployments[depID] = dep
	return dep, s.Save()
}

// DNSPublishOutcome is what one publish of a DNS deployment's hostname
// learned: its publish-status fields and nothing else.
type DNSPublishOutcome struct {
	// At is when the publish ended.
	At time.Time
	// Hostname is the name the publish wrote. An outcome reaching a
	// deployment whose hostname changed while it ran is dropped, since it
	// says nothing about the name the deployment now publishes.
	Hostname string
	// Err is the publish's error, "" when every record was published. A
	// failed publish keeps the published addresses as they are.
	Err string
	// IPv4 and IPv6 are the addresses a successful publish wrote; "" keeps
	// the stored value.
	IPv4, IPv6 string
}

// RecordDNSPublish stores the outcome of one hostname publish on the
// deployment as it is stored now. A publish lasts as long as Cloudflare takes
// to answer, and an operator may save or delete the deployment meanwhile;
// writing back the copy the publish started from would undo that edit, or
// bring the deleted deployment back. Only the publish-status fields change
// here, a deployment deleted while it ran stays deleted, and one moved to
// another hostname or to the external engine, which Lattice never publishes
// for, keeps its status as it is.
func (s *Store) RecordDNSPublish(id string, out DNSPublishOutcome) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.state.DNSDeployments[id]
	if !ok || current.Hostname != out.Hostname || current.Engine == model.DNSEngineExternal {
		return nil
	}
	current.LastPublishedAt = out.At
	current.LastPublishError = out.Err
	if out.Err == "" {
		if out.IPv4 != "" {
			current.LastIPv4 = out.IPv4
		}
		if out.IPv6 != "" {
			current.LastIPv6 = out.IPv6
		}
	}
	current.UpdatedAt = time.Now().UTC()
	s.state.DNSDeployments[id] = current
	return s.Save()
}

// DNSDeployment returns a self-hosted DNS deployment by id.
func (s *Store) DNSDeployment(id string) (model.DNSDeployment, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dep, ok := s.state.DNSDeployments[id]
	return dep, ok
}

// DNSDeployments returns all self-hosted DNS deployments sorted by creation time.
func (s *Store) DNSDeployments() []model.DNSDeployment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.DNSDeployment, 0, len(s.state.DNSDeployments))
	for _, dep := range s.state.DNSDeployments {
		out = append(out, dep)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// DNSDeploymentsForNode returns all DNS deployments bound to a node.
func (s *Store) DNSDeploymentsForNode(nodeID string) []model.DNSDeployment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.DNSDeployment{}
	for _, dep := range s.state.DNSDeployments {
		if dep.NodeID == nodeID {
			out = append(out, dep)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// DeleteDNSDeployment removes a self-hosted DNS deployment.
func (s *Store) DeleteDNSDeployment(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.DNSDeployments[id]; !ok {
		return nil
	}
	delete(s.state.DNSDeployments, id)
	return s.Save()
}

// UpsertNetPolicy stores the operator-authored network policy for a node.
func (s *Store) UpsertNetPolicy(policy model.NetPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy.UpdatedAt = time.Now().UTC()
	if policy.CreatedAt.IsZero() {
		policy.CreatedAt = policy.UpdatedAt
	}
	policy.ID = policy.TargetNodeID
	s.state.NetPolicies[policy.TargetNodeID] = policy
	return s.Save()
}

// NetPolicy returns the policy for a target node.
func (s *Store) NetPolicy(nodeID string) (model.NetPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.state.NetPolicies[nodeID]
	return policy, ok
}

// NetPolicies returns all network policies sorted by target node id.
func (s *Store) NetPolicies() []model.NetPolicy {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.NetPolicy, 0, len(s.state.NetPolicies))
	for _, policy := range s.state.NetPolicies {
		out = append(out, policy)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TargetNodeID < out[j].TargetNodeID })
	return out
}

// DeleteNetPolicy removes the network policy for a target node.
func (s *Store) DeleteNetPolicy(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.NetPolicies[nodeID]; !ok {
		return nil
	}
	delete(s.state.NetPolicies, nodeID)
	return s.Save()
}

// ErrGuardVersionConflict is returned when an optimistic-concurrency upsert
// carries a stale Version. Security groups and node guard bindings require the
// caller to echo the current version so two operators cannot silently clobber
// each other's firewall edits (design-13, closing the NFTInputs upsert gap).
var ErrGuardVersionConflict = errors.New("guard record version conflict")

// UpsertSecurityGroup creates or updates a reusable security group. New
// records must carry Version 0; updates must echo the stored Version. The
// store bumps the version and returns the persisted record.
func (s *Store) UpsertSecurityGroup(group model.SecurityGroup) (model.SecurityGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.state.SecurityGroups[group.ID]; ok {
		if group.Version != existing.Version {
			return model.SecurityGroup{}, ErrGuardVersionConflict
		}
		group.CreatedAt = existing.CreatedAt
	} else {
		if group.Version != 0 {
			return model.SecurityGroup{}, ErrGuardVersionConflict
		}
		group.CreatedAt = now
	}
	group.Version++
	group.UpdatedAt = now
	s.state.SecurityGroups[group.ID] = cloneSecurityGroup(group)
	s.invalidateGuardBindingsForGroupLocked(group.ID)
	if err := s.Save(); err != nil {
		return model.SecurityGroup{}, err
	}
	return cloneSecurityGroup(group), nil
}

// SecurityGroup returns one stored security group by id.
func (s *Store) SecurityGroup(id string) (model.SecurityGroup, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	group, ok := s.state.SecurityGroups[id]
	return cloneSecurityGroup(group), ok
}

// SecurityGroups returns all stored security groups sorted by id.
func (s *Store) SecurityGroups() []model.SecurityGroup {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.SecurityGroup, 0, len(s.state.SecurityGroups))
	for _, group := range s.state.SecurityGroups {
		out = append(out, cloneSecurityGroup(group))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SecurityGroupInUseError is DeleteSecurityGroup's refusal: node bindings or
// node-group bindings still attach the group, and deleting it would leave
// their compiles failing. The ids are sorted.
type SecurityGroupInUseError struct {
	ID           string
	NodeIDs      []string
	NodeGroupIDs []string
}

func (e *SecurityGroupInUseError) Error() string {
	var parts []string
	if len(e.NodeIDs) > 0 {
		parts = append(parts, "node "+strings.Join(e.NodeIDs, ", "))
	}
	if len(e.NodeGroupIDs) > 0 {
		parts = append(parts, "node group "+strings.Join(e.NodeGroupIDs, ", "))
	}
	return fmt.Sprintf("security group %q is still attached to %s", e.ID, strings.Join(parts, " and "))
}

// DeleteSecurityGroup removes a stored security group. It refuses with a
// *SecurityGroupInUseError, under the lock that deletes, while a binding
// still attaches it, so a binding written between a caller's check and the
// delete cannot be left naming a group that is gone.
func (s *Store) DeleteSecurityGroup(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.SecurityGroups[id]; !ok {
		return nil
	}
	inUse := &SecurityGroupInUseError{ID: id}
	for nodeID, binding := range s.state.GuardBindings {
		if contains(binding.GroupIDs, id) {
			inUse.NodeIDs = append(inUse.NodeIDs, nodeID)
		}
	}
	for groupID, b := range s.state.NodeGroupGuardBindings {
		if contains(b.SecurityGroupIDs, id) {
			inUse.NodeGroupIDs = append(inUse.NodeGroupIDs, groupID)
		}
	}
	if len(inUse.NodeIDs) > 0 || len(inUse.NodeGroupIDs) > 0 {
		sort.Strings(inUse.NodeIDs)
		sort.Strings(inUse.NodeGroupIDs)
		return inUse
	}
	delete(s.state.SecurityGroups, id)
	s.invalidateGuardBindingsForGroupLocked(id)
	return s.Save()
}

// UpsertGuardZone creates or updates a named guard zone.
func (s *Store) UpsertGuardZone(zone model.GuardZone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	zone.UpdatedAt = time.Now().UTC()
	if existing, ok := s.state.GuardZones[zone.ID]; ok {
		zone.CreatedAt = existing.CreatedAt
	} else if zone.CreatedAt.IsZero() {
		zone.CreatedAt = zone.UpdatedAt
	}
	s.state.GuardZones[zone.ID] = cloneGuardZone(zone)
	s.invalidateGuardBindingsForZoneLocked(zone.ID)
	return s.Save()
}

// GuardZone returns one stored guard zone by id.
func (s *Store) GuardZone(id string) (model.GuardZone, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.state.GuardZones[id]
	return cloneGuardZone(zone), ok
}

// GuardZones returns all stored guard zones sorted by id.
func (s *Store) GuardZones() []model.GuardZone {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.GuardZone, 0, len(s.state.GuardZones))
	for _, zone := range s.state.GuardZones {
		out = append(out, cloneGuardZone(zone))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteGuardZone removes a stored guard zone.
func (s *Store) DeleteGuardZone(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.GuardZones[id]; !ok {
		return nil
	}
	delete(s.state.GuardZones, id)
	s.invalidateGuardBindingsForZoneLocked(id)
	return s.Save()
}

const guardPlanInvalidatedReason = "netguard dependency changed since the last plan; create a new plan before applying"

// invalidateGuardBindings*Locked closes the check-to-commit window for
// NetGuard plans. Every store mutation that can change compiled rules clears
// the affected plan anchor and bumps the binding version in the same critical
// section. CompleteNetGuardTaskResult can therefore use the binding version as
// a dependency revision, not merely as authoring concurrency metadata.
// Callers must hold s.mu and persist the surrounding mutation exactly once.
func (s *Store) invalidateGuardBindingLocked(nodeID string) {
	binding, ok := s.state.GuardBindings[nodeID]
	if !ok || binding.LastPlanSHA == "" {
		return
	}
	binding.LastPlanSHA = ""
	binding.LastError = guardPlanInvalidatedReason
	binding.Version++
	binding.UpdatedAt = time.Now().UTC()
	s.state.GuardBindings[nodeID] = binding
}

func (s *Store) invalidateGuardBindingsForGroupLocked(groupID string) {
	for nodeID, binding := range s.state.GuardBindings {
		if contains(binding.GroupIDs, groupID) {
			s.invalidateGuardBindingLocked(nodeID)
			continue
		}
		if node, ok := s.state.Nodes[nodeID]; ok && binding.Managed {
			for _, derived := range s.derivedGuardGroupsLocked(node, binding.GroupIDs) {
				if derived.SecurityGroupID == groupID {
					s.invalidateGuardBindingLocked(nodeID)
					break
				}
			}
		}
	}
}

func (s *Store) invalidateGuardBindingsForZoneLocked(zoneID string) {
	for nodeID, binding := range s.state.GuardBindings {
		if binding.LastPlanSHA == "" {
			continue
		}
		if contains(binding.ZoneIDs, zoneID) || guardRulesReferenceZone(s.bindingRulesLocked(nodeID, binding), zoneID) {
			s.invalidateGuardBindingLocked(nodeID)
		}
	}
}

// invalidateGuardBindingsForNodeLocked runs when a node's addresses change:
// every compile that names it, directly or as a member of a group remote,
// renders those addresses.
func (s *Store) invalidateGuardBindingsForNodeLocked(referencedNodeID string) {
	referenced, known := s.state.Nodes[referencedNodeID]
	for nodeID, binding := range s.state.GuardBindings {
		if binding.LastPlanSHA == "" {
			continue
		}
		rules := s.bindingRulesLocked(nodeID, binding)
		if guardRulesReferenceNode(rules, referencedNodeID) {
			s.invalidateGuardBindingLocked(nodeID)
			continue
		}
		if !known {
			continue
		}
		for _, rule := range rules {
			if rule.Remote.Kind != model.NetRefGroup {
				continue
			}
			if g, ok := s.state.Groups[rule.Remote.GroupID]; ok && groups.Contains(g, referenced) {
				s.invalidateGuardBindingLocked(nodeID)
				break
			}
		}
	}
}

func guardRulesReferenceZone(rules []model.GuardRule, zoneID string) bool {
	for _, rule := range rules {
		if rule.Remote.Kind == model.NetRefZone && rule.Remote.ZoneID == zoneID {
			return true
		}
	}
	return false
}

func guardRulesReferenceNode(rules []model.GuardRule, nodeID string) bool {
	for _, rule := range rules {
		if rule.Remote.Kind == model.NetRefNode && rule.Remote.NodeID == nodeID {
			return true
		}
	}
	return false
}

// UpsertNodeGuardBinding creates or updates a node's guard binding with the
// same optimistic-concurrency contract as UpsertSecurityGroup.
func (s *Store) UpsertNodeGuardBinding(binding model.NodeGuardBinding) (model.NodeGuardBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.state.GuardBindings[binding.NodeID]; ok {
		if binding.Version != existing.Version {
			return model.NodeGuardBinding{}, ErrGuardVersionConflict
		}
		binding.CreatedAt = existing.CreatedAt
	} else {
		if binding.Version != 0 {
			return model.NodeGuardBinding{}, ErrGuardVersionConflict
		}
		binding.CreatedAt = now
	}
	binding.Version++
	binding.UpdatedAt = now
	s.state.GuardBindings[binding.NodeID] = cloneNodeGuardBinding(binding)
	if err := s.Save(); err != nil {
		return model.NodeGuardBinding{}, err
	}
	return cloneNodeGuardBinding(binding), nil
}

// NodeGuardBinding returns the guard binding for a node.
func (s *Store) NodeGuardBinding(nodeID string) (model.NodeGuardBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	binding, ok := s.state.GuardBindings[nodeID]
	return cloneNodeGuardBinding(binding), ok
}

// NodeGuardBindings returns all guard bindings sorted by node id.
func (s *Store) NodeGuardBindings() []model.NodeGuardBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.NodeGuardBinding, 0, len(s.state.GuardBindings))
	for _, binding := range s.state.GuardBindings {
		out = append(out, cloneNodeGuardBinding(binding))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ErrGuardBindingManaged is returned when a delete would remove a binding
// that is still managed. The table that binding applied stays on the node, so
// dropping the record would leave a live guard table with no owner.
var ErrGuardBindingManaged = errors.New("guard binding is managed")

// DeleteNodeGuardBinding removes a node's guard binding and returns the record
// it removed, or ok=false when the node had none. It is the undo for an
// observe-only binding written by mistake. The managed check happens here,
// under the same lock as the delete, so a concurrent upsert that flips the
// binding to managed=true cannot slip between a caller's check and the
// removal: a managed binding is refused with ErrGuardBindingManaged and left
// in place.
func (s *Store) DeleteNodeGuardBinding(nodeID string) (model.NodeGuardBinding, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	binding, ok := s.state.GuardBindings[nodeID]
	if !ok {
		return model.NodeGuardBinding{}, false, nil
	}
	if binding.Managed {
		return model.NodeGuardBinding{}, true, ErrGuardBindingManaged
	}
	delete(s.state.GuardBindings, nodeID)
	if err := s.Save(); err != nil {
		return model.NodeGuardBinding{}, false, err
	}
	return cloneNodeGuardBinding(binding), true, nil
}

// UpsertGroup creates or updates a fleet group. The group's own ID is the key;
// callers mint it as "grp_<id>" (see internal/id). Slices are deep-copied on
// store so the caller cannot mutate persisted state through a retained header.
//
// Phase 1: group CRUD endpoints add slug/name uniqueness, parent-cycle, and
// nesting-depth validation here (or in a service layer above this method); this
// Phase-0 store write intentionally persists intent without those checks.
func (s *Store) UpsertGroup(g model.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g.UpdatedAt = time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = g.UpdatedAt
	}
	// Membership may move: clear the anchors the old members' compiles hold,
	// then the new members'.
	s.invalidateGuardBindingsForGroupEditLocked(g.ID)
	s.state.Groups[g.ID] = cloneGroup(g)
	s.invalidateGuardBindingsForGroupEditLocked(g.ID)
	return s.Save()
}

// Group returns a group by id (deep-copied).
func (s *Store) Group(id string) (model.Group, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.state.Groups[id]
	return cloneGroup(g), ok
}

// Groups returns all groups sorted by id. Callers that render the tree order by
// (ParentID, Order); id-sort here only guarantees a deterministic list.
func (s *Store) Groups() []model.Group {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Group, 0, len(s.state.Groups))
	for _, g := range s.state.Groups {
		out = append(out, cloneGroup(g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteGroup removes a group. It refuses with a *GroupInUseError when the
// group still has child groups (another group's ParentID points at it), when
// any outbound policy names it, as a target or as a rule's remote, or when
// any check definition names it among its sources or targets, so deletion
// cannot orphan a subtree or leave a policy or a check naming nothing. Phase 1
// surfaces this as an explicit reparent-to-root flow before delete. A missing
// id is a no-op (idempotent, matching the other Delete* methods).
func (s *Store) DeleteGroup(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Groups[id]; !ok {
		return nil
	}
	all := make([]model.Group, 0, len(s.state.Groups))
	for _, g := range s.state.Groups {
		all = append(all, g)
	}
	policies := make([]model.GroupNetPolicy, 0, len(s.state.GroupPolicies))
	for _, gp := range s.state.GroupPolicies {
		policies = append(policies, gp)
	}
	defs := make([]model.CheckDefinition, 0, len(s.state.CheckDefinitions))
	for _, def := range s.state.CheckDefinitions {
		defs = append(defs, def)
	}
	if err := groupInUse(id, all, policies, defs, s.guardUsesOfGroupLocked(id)); err != nil {
		return err
	}
	s.invalidateGuardBindingsForGroupEditLocked(id)
	delete(s.state.Groups, id)
	// An empty binding is not a use; it goes with its group.
	delete(s.state.NodeGroupGuardBindings, id)
	return s.Save()
}

// ErrGroupPolicyVersion is returned when an outbound policy save names a
// version other than the stored one: the policy changed, or was deleted,
// since the caller read it.
var ErrGroupPolicyVersion = errors.New("outbound policy changed since it was read")

// UpsertGroupPolicy creates or updates a group-scoped network policy without
// a version check. The policy ID is the key; callers mint it as "gnp_<id>"
// (see internal/id). Rules (and their Ports) are deep-copied on store.
func (s *Store) UpsertGroupPolicy(p model.GroupNetPolicy) error {
	_, err := s.SaveGroupPolicy(p, 0)
	return err
}

// SaveGroupPolicy stores an outbound policy and returns it as stored. With
// expected above zero the stored policy must exist at that version, or the
// save is refused with ErrGroupPolicyVersion and nothing is written; zero
// skips the check for clients that send no version. Every save moves the
// version on by one.
func (s *Store) SaveGroupPolicy(p model.GroupNetPolicy, expected int64) (model.GroupNetPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior, exists := s.state.GroupPolicies[p.ID]
	if expected > 0 && (!exists || prior.Version != expected) {
		return model.GroupNetPolicy{}, ErrGroupPolicyVersion
	}
	p.Version = prior.Version + 1
	p.UpdatedAt = time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = p.UpdatedAt
	}
	// Staged, so a save that fails to persist leaves the version the caller
	// read in place and its retry is not refused as stale.
	staged := s.state
	staged.GroupPolicies = make(map[string]model.GroupNetPolicy, len(s.state.GroupPolicies)+1)
	for id, gp := range s.state.GroupPolicies {
		staged.GroupPolicies[id] = gp
	}
	staged.GroupPolicies[p.ID] = cloneGroupPolicy(p)
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed {
		s.state = staged
	}
	if err != nil {
		return model.GroupNetPolicy{}, err
	}
	return cloneGroupPolicy(p), nil
}

// GroupPolicy returns a group policy by id (deep-copied).
func (s *Store) GroupPolicy(id string) (model.GroupNetPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.GroupPolicies[id]
	return cloneGroupPolicy(p), ok
}

// GroupPolicies returns all group policies sorted by id. Expansion (Phase 2)
// applies the (Priority, id, ruleIndex) precedence; id-sort here only
// guarantees a deterministic list.
func (s *Store) GroupPolicies() []model.GroupNetPolicy {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.GroupNetPolicy, 0, len(s.state.GroupPolicies))
	for _, p := range s.state.GroupPolicies {
		out = append(out, cloneGroupPolicy(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteGroupPolicy removes a group-scoped network policy. A missing id is a
// no-op (idempotent, matching the other Delete* methods).
func (s *Store) DeleteGroupPolicy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.GroupPolicies[id]; !ok {
		return nil
	}
	delete(s.state.GroupPolicies, id)
	return s.Save()
}

// cloneGroup deep-copies a group's mutable slices (Members and the optional
// Selector with its match sets) so persisted state and returned values never
// share a backing array with the caller. Nil slices stay nil so JSON omitempty
// round-trips unchanged.
func cloneGroup(g model.Group) model.Group {
	g.Members = append([]string(nil), g.Members...)
	if g.Selector != nil {
		sel := *g.Selector
		sel.MatchTagsAny = append([]string(nil), g.Selector.MatchTagsAny...)
		sel.MatchRoles = append([]string(nil), g.Selector.MatchRoles...)
		sel.MatchCountry = append([]string(nil), g.Selector.MatchCountry...)
		sel.MatchContinent = append([]string(nil), g.Selector.MatchContinent...)
		g.Selector = &sel
	}
	return g
}

// cloneGroupPolicy deep-copies a group policy's Rules (and each rule's Ports)
// so persisted state and returned values never share a backing array.
func cloneGroupPolicy(p model.GroupNetPolicy) model.GroupNetPolicy {
	if p.Scope != nil {
		scope := p.TargetScope()
		p.Scope = &scope
	}
	if p.Rules != nil {
		rules := make([]model.GroupNetRule, len(p.Rules))
		for i, r := range p.Rules {
			r.Ports = append([]int(nil), r.Ports...)
			rules[i] = r
		}
		p.Rules = rules
	}
	return p
}

// UpsertGeoRouting creates or updates a geo-routing record.
func (s *Store) UpsertGeoRouting(gr model.GeoRouting) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	gr.UpdatedAt = time.Now().UTC()
	if gr.CreatedAt.IsZero() {
		gr.CreatedAt = gr.UpdatedAt
	}
	s.state.GeoRouting[gr.ID] = gr
	return s.Save()
}

// GeoRouting returns a geo-routing record by id.
func (s *Store) GeoRouting(id string) (model.GeoRouting, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gr, ok := s.state.GeoRouting[id]
	return gr, ok
}

// GeoRoutings returns all geo-routing records sorted by creation time.
func (s *Store) GeoRoutings() []model.GeoRouting {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.GeoRouting, 0, len(s.state.GeoRouting))
	for _, gr := range s.state.GeoRouting {
		out = append(out, gr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// GeoRoutingsForNode returns geo-routing records that reference nodeID as a
// participating target or an authoritative DNS node (for re-render on change).
func (s *Store) GeoRoutingsForNode(nodeID string) []model.GeoRouting {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.GeoRouting{}
	for _, gr := range s.state.GeoRouting {
		if contains(gr.NodeIDs, nodeID) || contains(gr.DNSNodeIDs, nodeID) {
			out = append(out, gr)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteGeoRouting removes a geo-routing record.
func (s *Store) DeleteGeoRouting(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.GeoRouting[id]; !ok {
		return nil
	}
	delete(s.state.GeoRouting, id)
	return s.Save()
}

// UpsertAgentUpdatePolicy creates or updates the server-owned update intent for
// one node. NodeID is the stable key; policies carry no secrets.
func (s *Store) UpsertAgentUpdatePolicy(policy model.AgentUpdatePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy.UpdatedAt = time.Now().UTC()
	if policy.CreatedAt.IsZero() {
		policy.CreatedAt = policy.UpdatedAt
	}
	s.state.AgentUpdates[policy.NodeID] = policy
	return s.Save()
}

// MutateAgentUpdatePolicy changes one node's update policy under the store
// lock, so a writer that owns some fields cannot overwrite what another
// writer set between a separate read and upsert. Without a policy for the
// node, create decides whether mutate starts from one that holds only the
// node id or nothing is written. It reports whether mutate asked for the
// write and it was made.
func (s *Store) MutateAgentUpdatePolicy(nodeID string, create bool, mutate func(policy *model.AgentUpdatePolicy) bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.state.AgentUpdates[nodeID]
	if !ok {
		if !create {
			return false, nil
		}
		policy = model.AgentUpdatePolicy{NodeID: nodeID}
	}
	if !mutate(&policy) {
		return false, nil
	}
	policy.NodeID = nodeID
	policy.UpdatedAt = time.Now().UTC()
	if policy.CreatedAt.IsZero() {
		policy.CreatedAt = policy.UpdatedAt
	}
	s.state.AgentUpdates[nodeID] = policy
	return true, s.Save()
}

// AgentUpdatePolicy returns the update policy for one node.
func (s *Store) AgentUpdatePolicy(nodeID string) (model.AgentUpdatePolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.state.AgentUpdates[nodeID]
	return policy, ok
}

// AgentUpdatePolicies returns all update policies sorted by node id.
func (s *Store) AgentUpdatePolicies() []model.AgentUpdatePolicy {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.AgentUpdatePolicy, 0, len(s.state.AgentUpdates))
	for _, policy := range s.state.AgentUpdates {
		out = append(out, policy)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// DeleteAgentUpdatePolicy removes the update policy for one node.
func (s *Store) DeleteAgentUpdatePolicy(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.AgentUpdates[nodeID]; !ok {
		return nil
	}
	delete(s.state.AgentUpdates, nodeID)
	return s.Save()
}

// UpsertProxyInbound stores a central proxy inbound template.
func (s *Store) UpsertProxyInbound(in model.ProxyInbound) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	in.UpdatedAt = time.Now().UTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = in.UpdatedAt
	}
	s.state.ProxyInbounds[in.ID] = in
	return s.Save()
}

// ProxyInbound returns a proxy inbound template by id.
func (s *Store) ProxyInbound(id string) (model.ProxyInbound, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.state.ProxyInbounds[id]
	return in, ok
}

// ProxyInbounds returns all proxy inbound templates sorted by creation time.
func (s *Store) ProxyInbounds() []model.ProxyInbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ProxyInbound, 0, len(s.state.ProxyInbounds))
	for _, in := range s.state.ProxyInbounds {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// DeleteProxyInbound removes a central proxy inbound template.
func (s *Store) DeleteProxyInbound(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.ProxyInbounds[id]; !ok {
		return nil
	}
	delete(s.state.ProxyInbounds, id)
	return s.Save()
}

// UpsertProxyUser stores a central proxy subscriber identity.
func (s *Store) UpsertProxyUser(u model.ProxyUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u = normalizeProxyUserForStore(u, time.Now().UTC())
	s.state.ProxyUsers[u.ID] = u
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.UpsertProxyUser(u)
	}
	return s.Save()
}

func normalizeProxyUserForStore(u model.ProxyUser, now time.Time) model.ProxyUser {
	u.UpdatedAt = now
	if u.CreatedAt.IsZero() {
		u.CreatedAt = u.UpdatedAt
	}
	return u
}

// ProxyUser returns a proxy user by id.
func (s *Store) ProxyUser(id string) (model.ProxyUser, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.state.ProxyUsers[id]
	return u, ok
}

// ProxyUsers returns all proxy users sorted by creation time.
func (s *Store) ProxyUsers() []model.ProxyUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ProxyUser, 0, len(s.state.ProxyUsers))
	for _, u := range s.state.ProxyUsers {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// ProxyUsersForInbound returns users provisioned on an inbound. Empty
// InboundIDs means the user is eligible for every enabled inbound.
func (s *Store) ProxyUsersForInbound(inboundID string) []model.ProxyUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.ProxyUser{}
	for _, u := range s.state.ProxyUsers {
		if len(u.InboundIDs) == 0 || contains(u.InboundIDs, inboundID) {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// DeleteProxyUser removes a proxy subscriber identity.
func (s *Store) DeleteProxyUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.ProxyUsers[id]; !ok {
		return nil
	}
	delete(s.state.ProxyUsers, id)
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.DeleteProxyUser(id)
	}
	return s.Save()
}

// UpsertProxyNodeProfile stores the per-node proxy render profile.
func (s *Store) UpsertProxyNodeProfile(profile model.ProxyNodeProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	profile = normalizeProxyNodeProfileForStore(profile, time.Now().UTC())
	s.state.ProxyProfiles[profile.NodeID] = profile
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.UpsertProxyNodeProfile(profile)
	}
	return s.Save()
}

func normalizeProxyNodeProfileForStore(profile model.ProxyNodeProfile, now time.Time) model.ProxyNodeProfile {
	profile.UpdatedAt = now
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = profile.UpdatedAt
	}
	if profile.ID == "" {
		profile.ID = profile.NodeID
	}
	return profile
}

// ProxyNodeProfile returns a proxy node profile by node id.
func (s *Store) ProxyNodeProfile(nodeID string) (model.ProxyNodeProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	profile, ok := s.state.ProxyProfiles[nodeID]
	return profile, ok
}

// ProxyNodeProfiles returns all proxy node profiles sorted by node id.
func (s *Store) ProxyNodeProfiles() []model.ProxyNodeProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ProxyNodeProfile, 0, len(s.state.ProxyProfiles))
	for _, profile := range s.state.ProxyProfiles {
		out = append(out, profile)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// DeleteProxyNodeProfile removes a per-node proxy render profile.
func (s *Store) DeleteProxyNodeProfile(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.ProxyProfiles[nodeID]; !ok {
		return nil
	}
	delete(s.state.ProxyProfiles, nodeID)
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.DeleteProxyNodeProfile(nodeID)
	}
	return s.Save()
}

// UpsertProxyUsageSnapshot stores the last accounting snapshot for a node.
func (s *Store) UpsertProxyUsageSnapshot(snapshot model.ProxyUsageSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot = normalizeProxyUsageSnapshotForStore(snapshot, time.Now().UTC())
	s.state.ProxyUsage[snapshot.NodeID] = snapshot
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.UpsertProxyUsageSnapshot(snapshot)
	}
	return s.Save()
}

func normalizeProxyUsageSnapshotForStore(snapshot model.ProxyUsageSnapshot, now time.Time) model.ProxyUsageSnapshot {
	if snapshot.At.IsZero() {
		snapshot.At = now
	}
	return snapshot
}

func (s *Store) ApplyProxyUsageUpdate(users []model.ProxyUser, profile *model.ProxyNodeProfile, snapshot *model.ProxyUsageSnapshot) error {
	return s.ApplyProxyUsage(ProxyUsageUpdate{Users: users, Profile: profile, Snapshot: snapshot})
}

// ProxyUsageSnapshot returns the last accounting snapshot for a node.
func (s *Store) ProxyUsageSnapshot(nodeID string) (model.ProxyUsageSnapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot, ok := s.state.ProxyUsage[nodeID]
	return snapshot, ok
}

// ProxyUsageSnapshots returns all proxy accounting snapshots sorted by node id.
func (s *Store) ProxyUsageSnapshots() []model.ProxyUsageSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ProxyUsageSnapshot, 0, len(s.state.ProxyUsage))
	for _, snapshot := range s.state.ProxyUsage {
		out = append(out, snapshot)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// DeleteProxyUsageSnapshot removes a node's last accounting snapshot.
func (s *Store) DeleteProxyUsageSnapshot(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.ProxyUsage[nodeID]; !ok {
		return nil
	}
	delete(s.state.ProxyUsage, nodeID)
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.DeleteProxyUsageSnapshot(nodeID)
	}
	return s.Save()
}

// UpsertMonitor creates or updates a monitor.
func (s *Store) UpsertMonitor(m model.Monitor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.UpdatedAt = time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = m.UpdatedAt
	}
	s.state.Monitors[m.ID] = m
	return s.Save()
}

// Monitor returns a monitor by id.
func (s *Store) Monitor(id string) (model.Monitor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.state.Monitors[id]
	return m, ok
}

// Monitors returns all monitors sorted by creation time, then by id: the
// generated checks one sync creates share a creation time, and the map
// order must not decide their order.
func (s *Store) Monitors() []model.Monitor {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Monitor, 0, len(s.state.Monitors))
	for _, m := range s.state.Monitors {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// MonitorsForNode returns the enabled monitors a node should run.
func (s *Store) MonitorsForNode(nodeID string) []model.Monitor {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.Monitor{}
	for _, m := range s.state.Monitors {
		if !m.Enabled {
			continue
		}
		// A tls monitor is evaluated by the server, so it must never reach an
		// agent: an agent handed one would probe it as an unknown type and
		// report results the server would then treat as a node's verdict on a
		// certificate it never read.
		if m.Type == model.MonitorTypeTLS {
			continue
		}
		// A paused source keeps its assignment and history but is not
		// handed the monitor until it is resumed.
		if (m.AssignAll || contains(m.NodeIDs, nodeID)) && !contains(m.PausedNodeIDs, nodeID) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteMonitor removes a monitor and its result history. The hot store's
// rows go first: if that fails nothing has changed, and if the state write
// fails after it the monitor survives with an empty history, which a retry
// finishes deleting. Its incidents go only after the state write commits,
// so a failed write never leaves the monitor without its open incidents and
// owed recoveries; should that delete fail, the incident sweep closes what
// it finds open for a monitor that no longer exists.
func (s *Store) DeleteMonitor(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Monitors[id]; !ok {
		return nil
	}
	if s.runtimeBoltHot != nil {
		if err := s.runtimeBoltHot.DeleteMonitorResults(id); err != nil {
			return err
		}
	}
	delete(s.state.Monitors, id)
	delete(s.state.MonResults, id)
	s.deletePathDegradedMemLocked(func(p MonitorPair) bool { return p.MonitorID == id })
	for key := range s.monitorPersistedAt {
		if strings.HasPrefix(key, id+"\x00") {
			delete(s.monitorPersistedAt, key)
		}
	}
	committed, err := s.persistState(s.jsonPersistState())
	if committed {
		_ = s.deleteIncidentsLocked(func(inc Incident) bool { return inc.MonitorID == id })
	}
	return err
}

// UpsertLogSource creates or updates a log source definition.
func (s *Store) UpsertLogSource(ls model.LogSource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ls.UpdatedAt = time.Now().UTC()
	if ls.CreatedAt.IsZero() {
		ls.CreatedAt = ls.UpdatedAt
	}
	s.state.LogSources[ls.ID] = ls
	return s.Save()
}

// LogSource returns a log source by id.
func (s *Store) LogSource(id string) (model.LogSource, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ls, ok := s.state.LogSources[id]
	return ls, ok
}

// LogSources returns all log sources sorted by creation time.
func (s *Store) LogSources() []model.LogSource {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.LogSource, 0, len(s.state.LogSources))
	for _, ls := range s.state.LogSources {
		out = append(out, ls)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// LogSourcesForNode returns the enabled log sources a node should tail.
func (s *Store) LogSourcesForNode(nodeID string) []model.LogSource {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.LogSource{}
	for _, ls := range s.state.LogSources {
		if ls.Enabled && ls.NodeID == nodeID {
			out = append(out, ls)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DeleteLogSource removes a log source definition. The line store is purged
// separately by the caller via logstore.PurgeSource.
func (s *Store) DeleteLogSource(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.LogSources[id]; !ok {
		return nil
	}
	delete(s.state.LogSources, id)
	return s.Save()
}

// UpsertTraceSession creates or updates a trace session.
func (s *Store) UpsertTraceSession(ts model.TraceSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ts.StartedAt.IsZero() {
		ts.StartedAt = time.Now().UTC()
	}
	s.state.TraceSessions[ts.ID] = ts
	return s.Save()
}

// TraceSession returns one trace session by id.
func (s *Store) TraceSession(id string) (model.TraceSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.state.TraceSessions[id]
	return ts, ok
}

// TraceSessions returns every trace session, newest first.
func (s *Store) TraceSessions() []model.TraceSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.TraceSession, 0, len(s.state.TraceSessions))
	for _, ts := range s.state.TraceSessions {
		out = append(out, ts)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// ActiveTraceSessions returns sessions still capturing at now. Expiry is
// evaluated on read rather than by a sweeper so that a session cannot outlive
// its TTL just because a background job did not run; the agent enforces the
// same deadline independently.
func (s *Store) ActiveTraceSessions(now time.Time) []model.TraceSession {
	out := []model.TraceSession{}
	for _, ts := range s.TraceSessions() {
		if ts.Active(now) {
			out = append(out, ts)
		}
	}
	return out
}

// ExpireTraceSessions marks running sessions whose deadline has passed as
// expired and returns them. It is idempotent.
func (s *Store) ExpireTraceSessions(now time.Time) ([]model.TraceSession, error) {
	s.mu.Lock()
	changed := []model.TraceSession{}
	for id, ts := range s.state.TraceSessions {
		if ts.State != model.TraceSessionRunning || now.Before(ts.ExpiresAt) {
			continue
		}
		ts.State = model.TraceSessionExpired
		ts.EndedAt = now
		s.state.TraceSessions[id] = ts
		changed = append(changed, ts)
	}
	if len(changed) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	err := s.Save()
	s.mu.Unlock()
	return changed, err
}

// DeleteTraceSession removes a session record. Captured lines are purged
// separately through the trace store.
func (s *Store) DeleteTraceSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.TraceSessions[id]; !ok {
		return nil
	}
	delete(s.state.TraceSessions, id)
	return s.Save()
}

// AddTraceSessionCounters increments a trace session's counters atomically
// under the store lock if the session still exists. If the session was deleted
// concurrently, it does nothing and never resurrects the deleted session.
func (s *Store) AddTraceSessionCounters(id string, lines, records, dropped uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.state.TraceSessions[id]
	if !ok {
		return nil
	}
	ts.Lines += lines
	ts.Records += records
	ts.Dropped += dropped
	s.state.TraceSessions[id] = ts
	return s.Save()
}

// UpsertNotifyChannel creates or updates a notification channel.
func (s *Store) UpsertNotifyChannel(c model.NotifyChannel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.UpdatedAt = time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}
	s.state.NotifyChannels[c.ID] = c
	return s.Save()
}

// NotifyChannel returns one channel by id.
func (s *Store) NotifyChannel(id string) (model.NotifyChannel, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.NotifyChannels[id]
	return c, ok
}

// NotifyChannels returns all channels sorted by creation time.
func (s *Store) NotifyChannels() []model.NotifyChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.NotifyChannel, 0, len(s.state.NotifyChannels))
	for _, c := range s.state.NotifyChannels {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// EnabledNotifyChannels returns only channels that are enabled.
func (s *Store) EnabledNotifyChannels() []model.NotifyChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.NotifyChannel{}
	for _, c := range s.state.NotifyChannels {
		if c.Enabled {
			out = append(out, c)
		}
	}
	return out
}

// UpsertNotifyRule creates or updates a notification routing rule.
func (s *Store) UpsertNotifyRule(rule model.NotifyRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule.UpdatedAt = time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = rule.UpdatedAt
	}
	s.state.NotifyRules[rule.ID] = rule
	return s.Save()
}

// NotifyRule returns one notification rule by id.
func (s *Store) NotifyRule(id string) (model.NotifyRule, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule, ok := s.state.NotifyRules[id]
	return rule, ok
}

// NotifyRules returns all notification rules sorted by creation time.
func (s *Store) NotifyRules() []model.NotifyRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.NotifyRule, 0, len(s.state.NotifyRules))
	for _, rule := range s.state.NotifyRules {
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// EnabledNotifyRules returns enabled notification rules.
func (s *Store) EnabledNotifyRules() []model.NotifyRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []model.NotifyRule{}
	for _, rule := range s.state.NotifyRules {
		if rule.Enabled {
			out = append(out, rule)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// DeleteNotifyRule removes a notification routing rule.
func (s *Store) DeleteNotifyRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.NotifyRules[id]; !ok {
		return nil
	}
	delete(s.state.NotifyRules, id)
	delete(s.state.NotifyRuleOptions, id)
	return s.Save()
}

// DeleteNotifyChannel removes a channel.
func (s *Store) DeleteNotifyChannel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.NotifyChannels[id]; !ok {
		return nil
	}
	delete(s.state.NotifyChannels, id)
	for ruleID, rule := range s.state.NotifyRules {
		next := make([]string, 0, len(rule.ChannelIDs))
		changed := false
		for _, channelID := range rule.ChannelIDs {
			if channelID == id {
				changed = true
				continue
			}
			next = append(next, channelID)
		}
		if changed {
			rule.ChannelIDs = next
			rule.UpdatedAt = time.Now().UTC()
			s.state.NotifyRules[ruleID] = rule
		}
	}
	for ruleID, opts := range s.state.NotifyRuleOptions {
		if opts.FallbackChannelID != id {
			continue
		}
		opts.FallbackChannelID = ""
		if opts.zero() {
			delete(s.state.NotifyRuleOptions, ruleID)
		} else {
			s.state.NotifyRuleOptions[ruleID] = opts
		}
	}
	s.clearNotifyChannelOptionsLocked(id)
	if err := s.Save(); err != nil {
		return err
	}
	return s.deleteNotifyChannelHealthLocked(id)
}

// UpsertTunnel creates or updates a tunnel profile.
func (s *Store) UpsertTunnel(t model.TunnelProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.UpdatedAt = time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = t.UpdatedAt
	}
	s.state.Tunnels[t.ID] = t
	return s.Save()
}

// Tunnel returns a tunnel profile by id.
func (s *Store) Tunnel(id string) (model.TunnelProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tunnels[id]
	return t, ok
}

// Tunnels returns all tunnel profiles sorted by creation time.
func (s *Store) Tunnels() []model.TunnelProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.TunnelProfile, 0, len(s.state.Tunnels))
	for _, t := range s.state.Tunnels {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// DeleteTunnel removes a tunnel profile.
func (s *Store) DeleteTunnel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Tunnels[id]; !ok {
		return nil
	}
	delete(s.state.Tunnels, id)
	return s.Save()
}

func (s *Store) evictOldestSessionLocked() {
	var oldestID string
	var oldest time.Time
	first := true
	for id, sess := range s.state.Sessions {
		if first || sess.CreatedAt.Before(oldest) {
			oldestID = id
			oldest = sess.CreatedAt
			first = false
		}
	}
	if !first {
		delete(s.state.Sessions, oldestID)
	}
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
