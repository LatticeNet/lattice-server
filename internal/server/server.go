package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/audit"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/cftunnel"
	"github.com/LatticeNet/lattice-server/internal/ddns"
	"github.com/LatticeNet/lattice-server/internal/geoip"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/groups"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/logstore"
	"github.com/LatticeNet/lattice-server/internal/netguard"
	"github.com/LatticeNet/lattice-server/internal/network"
	"github.com/LatticeNet/lattice-server/internal/notify"
	"github.com/LatticeNet/lattice-server/internal/oidc"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/ratelimit"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/selfdns"
	"github.com/LatticeNet/lattice-server/internal/sshguard"
	"github.com/LatticeNet/lattice-server/internal/store"
	"github.com/LatticeNet/lattice-server/internal/telemetry"
	"github.com/LatticeNet/lattice-server/internal/tracestore"
	"github.com/LatticeNet/lattice-server/internal/wireguard"
)

type Options struct {
	// SubscriptionDecoy shapes the response every non-servable public
	// subscription request receives. Its zero value is an empty-bodied 404, which
	// a reverse proxy can replace with its own error page so /sub/<anything> and
	// an unknown path are indistinguishable.
	SubscriptionDecoy subscriptionDecoyOptions
	Store             *store.Store
	WebFS             fs.FS
	// LogStore is the dedicated bounded log-line database (logs.db). Nil disables
	// the log-ingestion feature: its endpoints return 503 and agents are told to
	// tail nothing. Injected by main (opened beside the state file with the same
	// cipher), mirroring Store.
	LogStore *logstore.Store
	// TraceStore is the sing-box connection trace database (trace.db). Nil
	// disables tracing: its endpoints return 503 and agents are told to collect
	// nothing. Injected by main beside LogStore with the same cipher.
	TraceStore *tracestore.Store
	// GraphStore is the rebuildable SQLite fact-graph projection (graph.db,
	// Design 34). Nil disables /api/agent/facts and /api/graph/*.
	GraphStore *graph.Store
	// SelfMonitor wires the control plane's own history (metrics.db): its
	// process and host, store writes, route groups, plugin calls and the
	// node metrics agents beat in. Its zero value keeps no history.
	SelfMonitor   SelfMonitorOptions
	AdminUsername string
	AdminPassword string
	Build         BuildInfo
	SecureCookies bool
	// TrustProxy enables reading the client address from proxy headers
	// (CF-Connecting-IP, then X-Forwarded-For read from the right). Headers
	// are believed only from an immediate peer in TrustedProxies, so a client
	// that reaches the server directly cannot choose its own address.
	TrustProxy bool
	// TrustedProxies lists the CIDRs or addresses of the reverse proxies whose
	// forwarding headers are believed under TrustProxy. Empty means loopback
	// plus the private-use and unique-local ranges, which covers a proxy
	// reaching the server through a Docker bridge. A non-empty list replaces
	// that default entirely, loopback included. A malformed entry fails New.
	TrustedProxies []string
	// RequireTOTP forces interactive user sessions to enable TOTP before they can
	// use non-setup APIs. Existing password/SSO login still issues a session so
	// the operator can enroll, but withAuth gates every other route until TOTP is
	// active. Bearer PATs are not interactive sessions and are unaffected.
	RequireTOTP bool
	// PluginDir is the root directory of installed plugin bundles. Empty disables
	// plugin loading entirely.
	PluginDir string
	// PluginBundleCacheDir is the private content-addressed extraction cache for
	// signed manifest v2 archives. V2 plugins fail closed when it is empty.
	PluginBundleCacheDir string
	// PluginTrust is the operator policy used to verify plugin signatures at load
	// time. The zero value is fail-closed: host-risk plugins require a trusted
	// publisher signature.
	PluginTrust plugin.TrustPolicy
	// PluginRuntimeDir, when set, enables the Tier-2 system runner: each system
	// plugin gets a confined 0700 working dir under this path and its verified
	// artifact is executed there (design-08). Empty keeps the noop runner (broker
	// armed, artifact NOT executed) — the deliberate default.
	PluginRuntimeDir string
	// PluginRuntimeEnv is the explicit environment-variable allowlist forwarded
	// to Tier-2 system plugins. Empty means plugins receive only the runner's
	// fixed safe PATH/HOME/TMPDIR.
	PluginRuntimeEnv []string
	// PluginRuntimePool controls persistent stdio-json-v2 worker capacity and
	// retirement. Nil uses the system runner's safe host defaults.
	PluginRuntimePool *plugin.SystemPoolConfig
	// PluginUIDs, when set, runs each system plugin child as its own uid
	// from this range (design 30, LATTICE_PLUGIN_UID_BASE). It needs
	// PluginRuntimeDir: New refuses one without the other. Nil keeps
	// children on the server's uid.
	PluginUIDs *plugin.PluginUIDRange
	// PublicURL is the externally-reachable base URL of this server (scheme +
	// host, no trailing slash), used to build the OIDC redirect URL. Required
	// for SSO login; empty disables the OIDC start/callback flow. It is also the
	// canonical source for the WebAuthn relying-party ID and origin (RPID = host,
	// RPOrigin = scheme://host[:port]); passkeys fail closed when it is empty.
	PublicURL string
	// ProbeSocket is the unix socket lattice-probe listens on
	// (LATTICE_PROBE_SOCKET). Empty means /run/lattice-probe/probe.sock; a
	// missing socket only makes the probe read as unavailable.
	ProbeSocket string
	// MetricsToken enables the /metrics endpoint when non-empty. The endpoint
	// accepts only Authorization: Bearer <token>; empty keeps it hidden so public
	// deployments do not expose fleet runtime counters by default.
	MetricsToken string
	// CoreDNSBinary optionally pins the CoreDNS executable that self-host DNS
	// apply scripts may install. Empty preserves the fail-closed precondition
	// that coredns already exists on the node.
	CoreDNSBinary selfdns.CoreDNSBinarySource
	// GeoResolver maps node public IPs to advisory coordinates for the Fleet Map.
	// Nil keeps automatic lookup disabled; manual NodeGeo remains available.
	GeoResolver geoip.Resolver
	// AgentReleaseRepo is the trusted GitHub repository used by the simplified
	// node-agent update UX. Empty uses LatticeNet/lattice-node-agent.
	AgentReleaseRepo string
	// AuditHeadShipping periodically POSTs the verified, locally anchored audit
	// WAL head to an operator-controlled HTTPS endpoint. Empty URL disables it.
	AuditHeadShipping AuditHeadShippingOptions
	// TaskExecutionDisabled is a server-side fleet kill switch. When true, new
	// tasks are not queued and agents receive no task leases. Already leased
	// task results are still accepted so in-flight work can report terminal state.
	TaskExecutionDisabled bool
	// ApprovalAutoRules is the operator's JSON-encoded auto-approve policy list
	// (LATTICE_APPROVAL_AUTO_RULES). Empty keeps approvals fully manual — the
	// default. Malformed input is logged and ignored, never fatal.
	ApprovalAutoRules string
	// RenewalReminderInterval controls the machine-renewal reminder scheduler.
	// Zero uses the production default. DisableRenewalScheduler is intended for
	// tests that need full control over reminder evaluation.
	RenewalReminderInterval time.Duration
	DisableRenewalScheduler bool
	Logger                  *log.Logger
	// Now replaces the clock (UTC time.Now) for tests. It is installed
	// before any background loop starts, which reads it from then on; a
	// test that assigned the clock after New would race those loops.
	Now func() time.Time
}

type BuildInfo struct {
	ServerVersion         string `json:"server_version"`
	ServerCommit          string `json:"server_commit"`
	ServerDate            string `json:"server_date"`
	DashboardRef          string `json:"dashboard_ref,omitempty"`
	DashboardBuilt        string `json:"dashboard_built,omitempty"`
	TaskExecutionDisabled bool   `json:"task_execution_disabled,omitempty"`
}

type Server struct {
	store         *store.Store
	logStore      *logstore.Store   // bounded log-line db (logs.db); nil disables log ingestion
	traceStore    *tracestore.Store // sing-box connection trace db (trace.db); nil disables tracing
	graphStore    *graph.Store      // rebuildable asset/fact graph (graph.db); nil disables graph routes
	webFS         fs.FS
	secureCookies bool
	trustProxy    bool
	// trustedProxies is the effective set parsed from TrustedProxies.
	trustedProxies []netip.Prefix
	requireTOTP    bool
	logger         *log.Logger
	loginLimiter   *ratelimit.Limiter
	// storageAuthLimiter bounds anonymous storage-token attempts. It is separate
	// from apiLimiter because the work it protects is key derivation, not a
	// handler, and it is sized like loginLimiter for the same reason.
	storageAuthLimiter *ratelimit.Limiter
	// webhookVerifyLimiter bounds how many secret GUESSES one address may make on
	// the inbound-webhook route, which has no session in front of it. It is
	// checked BEFORE the derivation, unlike storageAuthLimiter, which is charged
	// only on failure and so never gates the wrong-secret branch that runs the
	// derivation inside its own condition.
	//
	// It bounds guesses, not CPU. A request-rate budget cannot bound CPU: the
	// cost of one PBKDF2 derivation varies by more than an order of magnitude
	// across machines, so any rate that is harmless on a fast host is a saturated
	// core on a slow one. secretVerifySlots is what bounds the CPU.
	webhookVerifyLimiter *ratelimit.Limiter
	// secretVerifySlots caps how many password derivations may run AT ONCE,
	// machine-wide, across every route that derives for a caller who has proved
	// nothing yet. Today that is the inbound-webhook route and the
	// storage-token route.
	//
	// This is a semaphore rather than another rate limiter on purpose. CPU is
	// consumed by concurrent work, not by arrival rate, so a concurrency cap is
	// the only bound that holds regardless of how slow a derivation is on the
	// host: N permits is at most N cores of demand whether a derivation takes
	// 20ms or 500ms. It also survives the thing a per-address budget cannot,
	// namely address rotation, which under TrustProxy is a header the caller
	// writes.
	//
	// One semaphore for all such routes, not one each. The quantity being
	// bounded is how much of this machine may go to derivation for callers who
	// have proved nothing, and that is a property of the machine. Two
	// semaphores sized at half the cores each would add up to every core, which
	// is the bound this exists to prevent.
	secretVerifySlots chan struct{}
	// storageVerify keeps key derivation off the storage route's hot path. A
	// permit alone could not do that job: see storage_verify_cache.go.
	storageVerify *storageVerifyCache
	// webhookFireLimiter bounds *authenticated* webhook fires, keyed by webhook
	// id rather than by address. What it protects is not server CPU but the
	// operator's attention: a looping caller with a valid secret floods a phone
	// just as effectively as a hostile one, and it would sail past a per-IP
	// budget sized for brute force.
	webhookFireLimiter *ratelimit.Limiter
	totpLimiter        *ratelimit.Limiter
	agentLimiter       *ratelimit.Limiter
	// authFailAuditThrottle bounds audit emission for repeating authentication
	// failures (failed logins and agent auth). A shared global token bucket
	// caps the absolute emission rate so source-address rotation cannot turn
	// failure auditing into a disk-growth / lock-contention DoS.
	authFailAuditThrottle *auditFailureThrottle
	// shareRefusalAudit bounds audit emission for refused /sub/ requests,
	// which anyone can send; see share_refusal_audit.go.
	// shareResolvedRefusalAudit is the same bound for refusals after a token
	// resolved, on its own global bucket so free probes cannot spend it.
	// shareRefusalAudits counts the writes still in flight so a test can wait
	// for them, and shareRefusalAuditHook (tests only) runs before each write.
	shareRefusalAudit         *auditFailureThrottle
	shareResolvedRefusalAudit *auditFailureThrottle
	shareRefusalAudits        sync.WaitGroup
	shareRefusalAuditHook     func()
	// shareRenderFlights holds the share renders in flight, one per cache
	// key, so concurrent misses for one key run one render; see
	// share_render_flight.go. shareRenderJoinWaiter (tests only) is signalled
	// when a request joins a flight instead of starting one.
	// shareFetchStats counts successful link fetches per link per hour and
	// remembers which client families fetched each link; see
	// share_fetch_stats.go. shareFetchAudits counts its audit writes still in
	// flight.
	shareFetchStats     *shareFetchStats
	shareFetchAudits    sync.WaitGroup
	shareFetchAuditHook func()
	// shareFlushStop stops the minute flushers of the link audits (fetch
	// summaries and refusal summaries) before Close writes the last ones;
	// shareFlushers counts the flushers still running.
	shareFlushStop     chan struct{}
	shareFlushStopOnce sync.Once
	shareFlushers      sync.WaitGroup
	// shareRenderBudget bounds the plugin renders one link's cache misses
	// may start; see share_render_budget.go.
	shareRenderBudget *shareRenderBudget
	// vpnCoreGen advances on every committed vpn-core write; a plugin link
	// source refreshed before the current generation is due. See
	// share_fleet_changes.go. vpnCoreLinks paces the advances.
	vpnCoreGen            atomic.Uint64
	vpnCoreLinks          vpnCoreLinkChanges
	shareRenderMu         sync.Mutex
	shareRenderFlights    map[subscriptionCacheKey]*shareRenderFlight
	shareRenderJoinWaiter chan struct{}
	apiLimiter            *ratelimit.Limiter
	subLimiter            *ratelimit.Limiter
	// logIngestLimiter brakes per-source log ingest (keyed by source id) in
	// lines/sec so a chatty or hostile node cannot flood the store; over budget
	// returns 429 + Retry-After. Disk is independently bounded by the store caps.
	logIngestLimiter *ratelimit.Limiter
	proxyUsageMu     sync.Mutex
	// usageDayLast is the UTC day the last ingestion ran the retention sweep
	// for; guarded by proxyUsageMu.
	usageDayLast string
	// usageInboundHeldSince records, per node, when this process first held a
	// node's inbound counters back for want of a line read model. It bounds the
	// hold: the stored baseline's own timestamp cannot, because a held report
	// still advances it and a node that keeps reporting would extend the window
	// forever. Guarded by proxyUsageMu, and memory-only on purpose. Losing it on
	// restart costs at most one more bounded window, and discovery warms within
	// seconds of a restart anyway; persisting it would put a recording decision
	// behind a value no operator can see or correct.
	usageInboundHeldSince map[string]time.Time
	// lineUUIDMu serializes the line_hash_id -> line_uuid check-and-set so
	// concurrent read-model builds cannot allocate two UUIDs for one line
	// (design-15 D1).
	lineUUIDMu sync.Mutex
	// subStoreSync holds the debounced Sub-Store auto-sync trigger that fires
	// after committed vpn-core mutations (design-15 §7). Nil-safe: trigger and
	// fire paths both tolerate it.
	subStoreSync *subStoreSyncState
	// lineCache memoizes the unified Lines read model until an explicit
	// invalidation (lines_cache.go).
	lineCache lineReadModelCache
	// linemetaSyncFP tracks the last-queued discovery fingerprint per node so a
	// sidecar sync is queued only when the discovered line set actually changed.
	linemetaSyncMu sync.Mutex
	linemetaSyncFP map[string]string
	// linemetaRefusals is the last regression refusal the discovery path
	// logged per node, so the retry on every inventory post does not log it
	// again (linemeta_sync.go). Guarded by linemetaSyncMu.
	linemetaRefusals map[string]lineMetaRefusalLog
	// userLoginFail brakes FAILED password logins PER ACCOUNT (keyed on the
	// resolved user id), mirroring the per-user 2FA limiter in intent: an attacker
	// who already targets a known account cannot widen the password-guess budget by
	// rotating source IPs. Only failures consume budget; once exhausted the account
	// is locked out (even a correct password is rejected) until it refills. It is a
	// leaky token bucket guarded by its own mutex so it never charges successful
	// logins (which would erode a legitimate operator's budget).
	userLoginFailMu sync.Mutex
	userLoginFail   map[string]*loginFailBucket
	// now is an injectable clock (defaults to time.Now). Used for TOTP
	// verification and the per-user login brake so tests can advance time and
	// exercise replay/lockout protection deterministically.
	now func() time.Time
	// ddnsProvider builds a DNS provider from a profile; overridable in tests.
	ddnsProvider func(model.DDNSProfile) (ddns.Provider, error)
	// ddnsLookupHost resolves a CNAME profile's target for the save-time
	// warning; overridable in tests so they never reach real DNS.
	ddnsLookupHost func(ctx context.Context, host string) ([]string, error)
	// ddnsLookupTimeout bounds that lookup on its own, so a resolver that
	// hangs cannot use up the time the record reads after it are given.
	ddnsLookupTimeout time.Duration
	// ddnsRunLocks holds a *sync.Mutex per DDNS profile id. Every run of a
	// profile (the sweep, "Run now", a heartbeat's address change) holds it,
	// so two runs never both find a name empty and both create its record.
	ddnsRunLocks sync.Map
	// tlsMonitorTargets resolves a tls monitor target to the addresses the
	// probe may dial. Production uses the outbound address policy; a test
	// replaces it to reach its own loopback listener, which that policy
	// refuses by design.
	tlsMonitorTargets func(ctx context.Context, host, port string) ([]string, error)
	// emitNotify dispatches an event notification; overridable in tests.
	emitNotify func(title, body string)
	// emitNotifyTyped is the same seam with the event type stated rather than
	// guessed. classifyNotifyEvent below infers the type from the TITLE, so a
	// reworded notification silently changes who receives it; new callers say
	// what the event is and are unaffected by prose.
	emitNotifyTyped func(eventType, title, body string)
	// emitIncidentNotice is the seam the incident sweep sends through: a
	// typed event that also names the incidents it reports.
	emitIncidentNotice func(eventType, title, body string, incidentIDs []string)
	// nodeAlerts holds which offline spell each node was alerted for; see
	// notifyNodeLiveness.
	nodeAlerts nodeOfflineAlerts
	// alertDigest drains the digest lines a version before incident records
	// stored and never sent; see alert_digest.go.
	alertDigest alertDigest
	// incidentMu serialises every read-modify-write of an incident record
	// (incidents.go) and the outbox's decision to withdraw a held incident
	// message (notify_outbox.go); incidentPrunedAt is when resolved
	// incidents were last pruned. Taken after nodeAlerts.mu and before any
	// store lock.
	incidentMu       sync.Mutex
	incidentPrunedAt time.Time
	// agentHealth is each node's last loop health, in memory only; see
	// agent_health.go.
	agentHealth agentHealthBook
	// traceCollectors is each node's last trace collector status, in memory
	// only; see trace_collector.go.
	traceCollectors traceCollectorBook
	// agentPrefetch is each node's last agent update prefetch report and the
	// prefetch downloads in flight, in memory only; see
	// server_agent_prefetch.go.
	agentPrefetch agentPrefetchBook
	// agentArtifactBytes shares one decoded copy of a stored agent binary
	// among the downloads serving it; see serveAgentArtifact.
	agentArtifactBytes agentArtifactByteCache
	// monitorDrops rate-limits the log line for agent monitor results the
	// store refused; see server_monitor_results.go.
	monitorDrops monitorDropLog
	// monitorPaths holds the paths matrix cache and the history pruning
	// sweep's guard; see monitor_paths.go and monitor_settings.go.
	monitorPaths monitorPathState
	// pathDegraded is the degraded evaluator's state (design 29 D13,
	// monitor_degraded.go).
	pathDegraded pathDegradedState
	// beacon holds the measurement beacon's in-memory state: each agent's
	// latest report and egress address; see beacon.go.
	beacon beaconRuntime
	// monitorSaves holds a check or path set save from the packet budget
	// check to the write it guards, so two saves cannot both pass against
	// the same stored set (monitor_checks.go). Taken before latencySync.
	monitorSaves sync.Mutex
	// latencySync serializes latency probe syncs, so the background sweep
	// and a configuration save never plan against each other's half-written
	// monitors; see latency_probes.go.
	latencySync sync.Mutex
	// checkDefSync serializes every write of check definitions and their
	// monitors (saves, deletes, forgets, sweeps), so a plan and the write
	// that follows it see the same definitions. Taken after monitorSaves.
	checkDefSync sync.Mutex
	// latencySyncStop stops the latency probe sweep before Close returns, so
	// no sync writes the store or the audit log after shutdown;
	// latencySyncLoops counts the sweeps still running.
	latencySyncStop     chan struct{}
	latencySyncStopOnce sync.Once
	latencySyncLoops    sync.WaitGroup
	// selfmon records the control plane's own history into metrics.db; nil
	// when no metrics store is wired. selfmonStarted says its sampler runs.
	selfmon        *selfMonitor
	selfmonStarted bool
	// selfmonUnavailable is why there is no metrics store although a data
	// directory was configured; the self-monitoring reads answer 503 with it.
	selfmonUnavailable string
	// latencyEdges holds the provider edge names the control plane resolved
	// for the latency probes; see latency_edges.go.
	latencyEdges latencyEdgeCache
	// substoreCatalogue is the state the core keeps for the native
	// Sub-Store (design 28); see line_catalogue.go.
	substoreCatalogue substoreCatalogueState
	// notifyDeliveries counts deliveries still running, so Close can wait
	// for them.
	notifyDeliveries notifyInflight
	// outbox drains the stored notification outbox; see notify_outbox.go.
	// nodeGroupPlanHook (tests only) runs after the node-group batch plan
	// has made a node's plan and before the batch is written.
	nodeGroupPlanHook func(nodeID string)
	// heldWithdrawalHook (tests only) runs between the decision to withdraw
	// a held incident message and its record, with incidentMu held.
	outbox             notifyOutboxRunner
	heldWithdrawalHook func()
	// incidentOutboxReadHook (tests only) sees each outbox read that judges
	// which rules missed an incident's open (latestOpenReach).
	incidentOutboxReadHook func(store.NotifyDeliveryFilter)
	// notifySend delivers one message to one channel; overridable in tests,
	// since the real sender refuses the loopback listener a test runs.
	notifySend func(ctx context.Context, channel model.NotifyChannel, msg notify.Message) error
	// notifyRetryDelays is the wait before each retry; tests shorten it.
	notifyRetryDelays []time.Duration
	// plugins is the verified, registered plugin set established at startup.
	plugins []plugin.Loaded
	// subscriptionDecoy shapes the answer every non-servable subscription request
	// receives, so an operator can make it byte-identical to what their reverse
	// proxy returns for a path that does not exist.
	subscriptionDecoy subscriptionDecoyOptions
	// subscriptionCache holds rendered public subscription bodies for a short
	// time. It exists so a client poll does not re-enter a plugin - and boot a
	// JavaScript VM - on every fetch.
	subscriptionCache *subscriptionCache
	// identityLinkCache holds converted identity link documents, keyed by
	// the identity's content digest (identity_link.go); identityConvert*
	// run one convert per key and content version at a time;
	// identityFetches remembers each
	// identity link's last fetch since start. identityLinkConvert is a test
	// seam; production leaves it nil and calls the Sub-Store plugin.
	identityLinkCache      *subscriptionCache
	identityConvertMu      sync.Mutex
	identityConvertFlights map[identityConvertFlightKey]*shareRenderFlight
	identityFetches        identityLinkFetches
	identityLinkConvert    func(context.Context, []string, shareRenderVariant) (renderedSubscription, error)
	// pluginSchedules holds the plugin task schedules' locks and the runs in
	// flight (plugin_task_schedule.go); the schedules live in the store.
	pluginSchedules pluginTaskScheduler
	// traceRetentionKick asks the retention loop for a pass now, after an
	// evidence settings save lowered a cap or a TTL (evidence_settings.go).
	traceRetentionKick chan struct{}
	// evidenceSettingsMu runs one evidence settings save at a time, so the
	// stores end on the settings stored last (evidence_settings.go).
	evidenceSettingsMu sync.Mutex
	// traceRollupReads lets one /api/trace/rollups read run at a time, and
	// traceRollupBusyWait is how long another waits for it
	// (server_trace_rollups.go).
	traceRollupReads    chan struct{}
	traceRollupBusyWait time.Duration
	// cutoverMu runs one credential cutover rotate at a time
	// (vpn_cutover.go), so a repeated POST sees the plan the first left.
	cutoverMu sync.Mutex
	// subscriptionSnapshotPersist is a narrow persistence seam for exercising
	// fail-closed last-good transitions. Production always falls back to Store.
	subscriptionSnapshotPersist   func(model.SubscriptionSnapshot) (bool, error)
	subscriptionMutationPersist   func(string, time.Time) (bool, error)
	subscriptionFetch             func(context.Context, string, string) (model.SubscriptionSnapshot, error)
	subscriptionRefreshMu         sync.Mutex
	subscriptionRefreshFlights    map[subscriptionRefreshKey]*subscriptionRefreshFlight
	subscriptionPublicationStates map[subscriptionRefreshKey]*subscriptionPublicationState
	subscriptionPluginMutations   map[string]*subscriptionPluginMutationState
	subscriptionRefreshWaiter     chan<- struct{}
	subscriptionPluginGateWaiter  chan<- struct{}
	subscriptionGraphAuthorityMu  sync.Mutex
	subscriptionGraphAuthorities  map[string]*subscriptionGraphAuthorityState
	subscriptionGraphReadWaiter   chan<- struct{}
	subscriptionGraphWriteWaiter  chan<- struct{}
	subscriptionGraphPruneSkipped chan<- struct{}
	subscriptionRender            func(context.Context, model.SubscriptionShare, string, string, shareRenderVariant, model.SubscriptionSnapshot) (renderedSubscription, error)
	subscriptionBeforeCacheExtend func()
	subscriptionCacheLookupWaiter chan<- struct{}
	subscriptionCacheExtendWaiter chan<- struct{}

	// subStoreSvc is the state of the Sub-Store shares and plans services
	// (substore_svc.go).
	subStoreSvc subStoreSvcState

	// pluginRuntime tracks the in-memory runtime health for active plugins.
	pluginRuntime *plugin.RuntimeManager
	// pluginRPC is the server-owned inter-plugin RPC bus (design-09 §F). First
	// party in-core providers register services on it; plugins reach it through
	// the capability-scoped broker (HostServices.RPC).
	pluginRPC *plugin.RPCRegistry
	// pluginTrust is the operator policy used by both startup loading and
	// pre-install verification endpoints. It is intentionally not client supplied.
	pluginTrust plugin.TrustPolicy
	// oidc performs SSO flows (discovery cache + auth-code/PKCE + ID-token verify).
	oidc *oidc.Manager
	// publicURL is the external base URL used to build the OIDC redirect URI.
	publicURL string
	// metricsToken gates /metrics. Empty disables the route response entirely.
	metricsToken string
	// coreDNSBinary is copied into selfdns approval plans when configured. The
	// apply path parses the reviewed plan, not this mutable server field.
	coreDNSBinary selfdns.CoreDNSBinarySource
	// geoResolver is nil only when the operator explicitly disables automatic
	// lookup. The command default uses a no-token HTTPS provider; privacy-focused
	// deployments should set an internal provider or disable lookup.
	geoResolver geoip.Resolver
	// agentReleaseRepo is constrained to owner/repo and used only to construct
	// GitHub release URLs for the first-party node-agent update resolver.
	agentReleaseRepo    string
	agentReleaseCacheMu sync.Mutex
	agentReleaseCache   map[string]agentReleaseCacheEntry

	// probe reaches lattice-probe over its socket; probeLimits holds each
	// principal's runs in flight and in the last hour (vpncore_probe.go).
	probe       *probeClient
	probeLimits probeLimiter

	// auditHeadShipper owns optional automated off-box custody for the verified
	// audit WAL head. Nil means disabled.
	auditHeadShipper *auditHeadShipper
	// taskExecutionDisabled is the server-side fleet kill switch. It is process
	// config, not persisted policy; restart with the flag/env cleared to re-enable
	// queueing and leasing.
	taskExecutionDisabled bool
	// approvalAutoRules is the parsed auto-approve policy list. Nil (the
	// default) keeps every approval manual.
	approvalAutoRules []approvalAutoRule
	// approvalPolicyMu serialises policy evaluation so the daily cap's
	// count-then-decide cannot race across concurrent submissions.
	approvalPolicyMu sync.Mutex
	// terminalBroker owns short-lived interactive terminal sessions. Sessions are
	// intentionally in-memory only; a server restart forces operators to reopen.
	terminalBroker *terminalBroker
	// terminalHub splices a browser attach WebSocket to the agent-dialed stream
	// WebSocket for the same session (the streaming transport). It owns no
	// session metadata; terminalBroker remains authoritative for lifecycle.
	terminalHub *terminalHub
	// agentControlHub owns long-lived outbound agent control sockets. It is used
	// to push low-rate control-plane events such as terminal.open so idle agents
	// do not need subsecond terminal discovery polling.
	agentControlHub *agentControlHub
	// build is immutable process metadata exposed by /api/version and dashboard
	// About. It contains no secrets and is intentionally safe for unauthenticated
	// health/version probes.
	build BuildInfo
	// reminderInterval is the coarse scheduler tick for machine renewal checks.
	reminderInterval time.Duration
	// proxyDrift tracks, per proxy node, whether the applied proxy config still
	// matches what the server would render now. Drift means server-owned
	// eligibility (expiry/quota/disable) or intent changed since the last apply,
	// so the live node config still serves users who should no longer have
	// access. It is recomputed on the scheduler tick and after each apply, held
	// in memory only (re-derived on restart within one tick). It is an operator
	// signal toward a reviewed apply, not authoritative security state.
	proxyDriftMu sync.RWMutex
	proxyDrift   map[string]proxyDriftState

	// singboxInv is the live, in-memory mirror of on-box sing-box nodes that
	// agents discover via read-only `sb --json list` (the adoption bridge). It is
	// re-reported each agent interval and intentionally NOT persisted — a restart
	// simply repopulates it from the next round of reports.
	singboxInvMu sync.RWMutex
	singboxInv   map[string]model.SingBoxInventory
	// singboxClockNoted is when noteSingBoxInventoryClock last logged a node's
	// clock skew. Guarded by singboxClockMu.
	singboxClockMu    sync.Mutex
	singboxClockNoted map[string]time.Time
	// lineTemplateSyncMu serialises syncLineClientTemplates, and
	// lineTemplatePending holds, per line hash, a changed template seen at
	// one sync and not yet confirmed by the next (syncLineClientTemplates
	// says why). In memory only: a restart costs one more minute of lag.
	lineTemplateSyncMu  sync.Mutex
	lineTemplatePending map[string]store.LineClientTemplate
	// singboxDiscoverAudit tracks the last audited discovery fingerprint per
	// node so automatic inventory reports do not append an audit row, and
	// therefore rewrite the encrypted JSON store, on every agent poll.
	singboxDiscoverAuditMu sync.Mutex

	// Same rate gate as sing-box discovery, for usage reports. Every node
	// posts usage every ten seconds; auditing each one wrote roughly 285,000
	// events a day across the fleet, which pushed every audit query past its
	// scan cap and left less than a day of history reachable. A heartbeat is
	// not an event.
	proxyUsageAuditMu    sync.Mutex
	proxyUsageAudit      map[string]proxyUsageAuditState
	singboxDiscoverAudit map[string]singBoxDiscoveryAuditState
	// guardRealityAudit does the same for netguard reality reports, which
	// arrive on the same kind of unattended poll and had the same effect.
	guardRealityAuditMu sync.Mutex
	guardRealityAudit   map[string]guardRealityAuditState
	// ephemeralSockets follows how long each client socket has
	// stayed bound, to audit one that never goes away.
	ephemeralSockets ephemeralSocketTracker

	// agentRuntime is live proof of the startup flags reported by node-agent
	// heartbeats. It is intentionally in-memory: old agents omit it, new agents
	// refresh it every metrics interval, and a server restart repopulates it from
	// the next heartbeat without adding persistence coupling to lattice-sdk.
	agentRuntimeMu sync.RWMutex
	agentRuntime   map[string]agentRuntimeConfig
	// agentCapabilities is live, agent-reported feature negotiation. It is
	// intentionally in-memory and fail-closed: after a server restart a node
	// must heartbeat again before capability-gated tasks can be queued.
	agentCapabilitiesMu sync.RWMutex
	agentCapabilities   map[string]map[string]struct{}
	// witness is the control-plane witness status each witness node's agent
	// relays on its heartbeat (server_witness_status.go). Memory only, like
	// agentRuntime.
	witness witnessReports

	// pendingSingboxProbeNodeIDs maps a node ID to the task ID of the most recent
	// probe task. Entries are written and evicted exclusively by
	// handleSingBoxManageProbe (under pendingSingboxProbeMu); the result handler
	// never touches this map. On each new probe, the handler checks the stored
	// task status: Queued or Leased → 409; any other state → evict stale entry
	// and queue a fresh probe. This single-writer design eliminates the TOCTOU
	// where AddTaskResult (updating the store) and a concurrent pending-map clear
	// could race and delete a legitimately active entry.
	pendingSingboxProbeMu      sync.Mutex
	pendingSingboxProbeNodeIDs map[string]string // nodeID → probe task ID

	// stepUpGrants are short-lived, interactive-session-bound 2FA grants used to
	// reveal sensitive operational data or perform destructive proxy-line actions.
	// They are intentionally in-memory: a server restart expires them.
	stepUpMu     sync.Mutex
	stepUpGrants map[string]stepUpGrant

	// webauthnRP is the passkey relying party derived once from publicURL. It is
	// built lazily (webauthnOnce) so an invalid/absent external URL does not fail
	// server start; passkey endpoints surface the error as 503 instead.
	webauthnOnce sync.Once
	webauthnRP   *webauthn.WebAuthn
	webauthnErr  error
}

const (
	defaultTaskTimeoutSec          = 30
	networkApplyTaskTimeoutSec     = 90
	maxTaskTimeoutSec              = 10 * 60
	defaultTaskOutputLimit         = 64 * 1024
	maxTaskOutputLimit             = 256 * 1024
	maxTaskScriptBytes             = 64 * 1024
	apiErrorTaskExecutionDisabled  = "task_execution_disabled"
	requestIDHeader                = "X-Lattice-Request-ID"
	agentCapabilitiesHeader        = "X-Lattice-Agent-Capabilities"
	nodeTokenTouchInterval         = 15 * time.Minute
	maxAgentSourceAllowlistEntries = 64
	netGuardManagedSHACapability   = "netguard-managed-sha-v1"
	// maxNodeInventoryQualityLen / maxNodeInventoryNotesLen bound the operator's
	// free-form node inventory metadata. Notes mirrors MachineProfile.Notes.
	maxNodeInventoryQualityLen = 64
	maxNodeInventoryNotesLen   = 2048
	// maxTOTPChallengeAttempts burns a 2FA challenge after this many failed codes.
	maxTOTPChallengeAttempts = 5
)

var allowedTaskInterpreters = map[string]bool{
	"sh":      true,
	"bash":    true,
	"python3": true,
	"node":    true,
}

var errTaskExecutionDisabled = errors.New("task execution is disabled by server fleet kill switch")

type principal struct {
	rbac.Principal
	CSRFToken     string
	CorrelationID string
	sessionID     string
	viaBearer     bool
}

type requestIDContextKey struct{}

func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("store is required")
	}
	if opts.PluginRuntimePool != nil {
		if err := plugin.ValidateSystemPoolConfig(*opts.PluginRuntimePool); err != nil {
			return nil, fmt.Errorf("configure plugin runtime: %w", err)
		}
	}
	// Per-plugin uids apply only to the system runner. Without a runtime dir
	// no plugin child runs at all, and an operator who set the base believes
	// isolation is on, so the combination is refused rather than ignored.
	if opts.PluginUIDs != nil && strings.TrimSpace(opts.PluginRuntimeDir) == "" {
		return nil, errors.New("configure plugin runtime: LATTICE_PLUGIN_UID_BASE is set but LATTICE_PLUGIN_RUNTIME_DIR is not; per-plugin uids apply only to the system runner, so set the runtime dir or unset the base")
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	coreDNSBinary, err := opts.CoreDNSBinary.Normalize()
	if err != nil {
		return nil, err
	}
	agentReleaseRepo, err := normalizeAgentReleaseRepo(opts.AgentReleaseRepo)
	if err != nil {
		return nil, err
	}
	auditHeadShipper, err := newAuditHeadShipper(opts.Store, opts.Logger, opts.AuditHeadShipping)
	if err != nil {
		return nil, err
	}
	trustedProxies, err := parseTrustedProxies(opts.TrustedProxies)
	if err != nil {
		return nil, err
	}
	build := normalizeBuildInfo(opts.Build)
	build.TaskExecutionDisabled = opts.TaskExecutionDisabled
	approvalAutoRules, err := parseApprovalAutoRules(opts.ApprovalAutoRules)
	if err != nil {
		// Auto-approve is an operator opt-in; malformed policy must never block
		// startup, so fall back to the zero-rule (fully manual) default.
		opts.Logger.Printf("WARNING: ignoring approval auto-approve rules: %v", err)
		approvalAutoRules = nil
	}
	s := &Server{
		store:          opts.Store,
		logStore:       opts.LogStore,
		traceStore:     opts.TraceStore,
		graphStore:     opts.GraphStore,
		webFS:          opts.WebFS,
		secureCookies:  opts.SecureCookies,
		trustProxy:     opts.TrustProxy,
		trustedProxies: trustedProxies,
		requireTOTP:    opts.RequireTOTP,
		logger:         opts.Logger,
		// Login is intentionally strict: 5/min sustained, small burst, to slow
		// password guessing without locking out legitimate retries.
		loginLimiter: ratelimit.New(ratelimit.Config{Rate: 5.0 / 60.0, Burst: 5}),
		// Only failed and credential-less attempts are charged here, so a client
		// holding a working token is never throttled by it.
		storageAuthLimiter: ratelimit.New(ratelimit.Config{Rate: 5.0 / 60.0, Burst: 5}),
		// Charged on every attempt rather than only on failures, so it has to clear
		// real traffic: 120 a minute with a burst of 40. The per-webhook fire budget
		// caps accepted traffic at 10 a minute each, so even a host driving a dozen
		// webhooks stays under it, while 120 guesses a minute against 256 bits of
		// entropy is nothing.
		webhookVerifyLimiter: ratelimit.New(ratelimit.Config{Rate: 2, Burst: 40}),
		secretVerifySlots:    make(chan struct{}, secretVerifyConcurrency()),
		storageVerify:        newStorageVerifyCache(nil),
		// Ten fires a minute sustained, with a burst of ten to absorb a genuine
		// cluster of events without dropping any.
		webhookFireLimiter: ratelimit.New(ratelimit.Config{Rate: 10.0 / 60.0, Burst: 10}),
		// Second-factor guesses are throttled PER USER (keyed on user id, not IP)
		// so the guess budget cannot be widened by rotating source addresses.
		totpLimiter: ratelimit.New(ratelimit.Config{Rate: 5.0 / 3600.0, Burst: 5}),
		// Agents poll on an interval; allow generous but bounded throughput.
		agentLimiter: ratelimit.New(ratelimit.Config{Rate: 10, Burst: 40}),
		// Per-source failures dedup within a 1-minute window; a shared global
		// bucket (burst 20, 1/sec sustained) caps total failure-audit writes
		// so IP rotation cannot exceed a fixed rate. Both are generous for
		// legitimate failures and bound an unauthenticated flood.
		authFailAuditThrottle: newAuditFailureThrottle(time.Minute, 20, 1.0),
		// The keys are authenticated nodes with an open plan, so the global
		// budget only has to stay above a release's first serves fleet-wide.
		agentPrefetch:             agentPrefetchBook{serveAudits: newAuditFailureThrottle(time.Minute, 1024, 10.0)},
		shareRefusalAudit:         newShareRefusalAuditThrottle(),
		shareResolvedRefusalAudit: newShareRefusalAuditThrottle(),
		// General authenticated API surface.
		apiLimiter: ratelimit.New(ratelimit.Config{Rate: 30, Burst: 60}),
		// Public subscription URLs are token-authenticated, unauthenticated HTTP
		// endpoints. Keep a separate low-rate bucket so subscription probing cannot
		// consume the operator/API limiter or widen token-search throughput.
		subLimiter:       ratelimit.New(ratelimit.Config{Rate: 2, Burst: 20}),
		logIngestLimiter: ratelimit.New(ratelimit.Config{Rate: 5000, Burst: 10000}),
		subStoreSync:     &subStoreSyncState{},
		ddnsProvider: func(p model.DDNSProfile) (ddns.Provider, error) {
			return ddns.NewProvider(p, nil)
		},
		ddnsLookupHost:        net.DefaultResolver.LookupHost,
		ddnsLookupTimeout:     ddnsSaveLookupTimeout,
		oidc:                  oidc.NewManager(),
		publicURL:             strings.TrimRight(opts.PublicURL, "/"),
		metricsToken:          strings.TrimSpace(opts.MetricsToken),
		coreDNSBinary:         coreDNSBinary,
		geoResolver:           opts.GeoResolver,
		agentReleaseRepo:      agentReleaseRepo,
		probe:                 newProbeClient(opts.ProbeSocket),
		auditHeadShipper:      auditHeadShipper,
		taskExecutionDisabled: opts.TaskExecutionDisabled,
		approvalAutoRules:     approvalAutoRules,
		terminalBroker:        newTerminalBroker(),
		terminalHub:           newTerminalHub(),
		agentControlHub:       newAgentControlHub(),
		build:                 build,
		pluginTrust:           opts.PluginTrust,
		reminderInterval:      opts.RenewalReminderInterval,
		subscriptionCache:     newSubscriptionByteCache(subscriptionBodyCacheBytes, subscriptionCacheTTL),
		identityLinkCache:     newSubscriptionByteCache(identityLinkBodyCacheBytes, identityLinkCacheTTL),
		shareFetchStats:       newShareFetchStats(),
		shareFlushStop:        make(chan struct{}),
		latencySyncStop:       make(chan struct{}),
		subscriptionDecoy:     opts.SubscriptionDecoy,
		now:                   func() time.Time { return time.Now().UTC() },
		tlsMonitorTargets:     defaultTLSMonitorTargets,
		userLoginFail:         make(map[string]*loginFailBucket),
		proxyDrift:            make(map[string]proxyDriftState),
	}
	if opts.Now != nil {
		s.now = opts.Now
	}
	if s.reminderInterval <= 0 {
		s.reminderInterval = time.Hour
	}
	s.shareRenderBudget = newShareRenderBudget(func() time.Time { return s.now() })
	if s.taskExecutionDisabled {
		s.logger.Printf("WARNING: task execution fleet kill switch is enabled; new tasks will not queue and agents will receive no task leases")
	}
	if len(s.approvalAutoRules) > 0 {
		s.logger.Printf("approval auto-approve: %d rule(s) active", len(s.approvalAutoRules))
	}
	s.emitNotify = s.notifyEvent
	s.emitNotifyTyped = s.notifyEventTyped
	s.emitIncidentNotice = s.notifyIncidentEvent
	s.notifySend = defaultNotifySend
	s.notifyRetryDelays = notifyRetryDelays
	// Before anything can notify: answer what the previous process left in
	// the outbox, and take back the digest lines it had queued. The redriven
	// rows are sent when the background loops start below.
	s.restoreAlertDigest()
	redrive := s.reconcileNotifyOutbox()
	// Pages a version before incident records sent become incidents, so their
	// recoveries still go out.
	s.adoptLegacyAlerts(s.now())
	s.pluginRPC = plugin.NewRPCRegistry()
	// In-core providers are wired once at boot and never unregistered, so without a
	// lifecycle predicate a disabled plugin's backend kept serving — disable would only
	// hide the UI. A service is servable exactly while its owning plugin is active,
	// whether the engine behind it lives in core or in the plugin's own artifact.
	s.pluginRPC.SetOwnerActive(s.pluginIsActive)
	s.registerVPNCoreRPC()
	s.registerNetworkPluginRPC()
	s.registerSubStorePluginRPC()
	// Sub-Store S0 bind lane: latticenet.sub-store/bind (substore_bind_service.go).
	s.registerSubStoreBindRPC()
	// The plans service previews through the bind step (substore_bind_plans.go).
	s.subStoreSvc.previewer = substoreBindPlansPreviewer{s}
	// Derive vpn-core identities (VpnUser) from legacy ProxyUsers. Idempotent and
	// additive — existing identities are untouched and ProxyUser stays the
	// subscription-render substrate (design-12 S2).
	if err := s.migrateProxyUsersToVpnUsers(); err != nil {
		return nil, fmt.Errorf("migrate vpn user secrets: %w", err)
	}
	// Once per store, after the identities exist: what approval history says
	// each binding's node holds (identity-sub P3). The field is advisory, so
	// a failure is logged rather than fatal: its marker is written only with
	// a successful backfill, so the next boot tries again.
	if err := s.backfillLineUserAppliedCredentials(); err != nil {
		s.logger.Printf("vpn-core: %v; the next boot retries it", err)
	}
	// Before the scheduler's first run, so machines that already carry a
	// renewal date are reminded from the first evaluation.
	s.applyReminderDefaults()
	if dir := strings.TrimSpace(opts.PluginRuntimeDir); dir != "" {
		// Tier-2 system runner: execute verified system-plugin artifacts in a
		// confined per-plugin dir. Host mutation still flows through the in-core
		// plan->approve->apply pipeline; the runner only runs the artifact's
		// request/response actions. EnvAllowlist is empty (a safe fixed PATH is
		// always provided), so no host env leaks into a plugin.
		sysRunner, err := plugin.NewSystemRunner(plugin.SystemRunnerOptions{
			RuntimeDir:   dir,
			EnvAllowlist: opts.PluginRuntimeEnv,
			Logf:         s.logger.Printf,
			Pool:         opts.PluginRuntimePool,
			PoolObserver: pluginPoolTelemetry{},
			// What each plugin process used, read when it exits, for the
			// System page's plugins table (metrics.db).
			ProcessObserver: telemetry.ObservePluginProcess,
			PluginUIDs:      opts.PluginUIDs,
		})
		if err != nil {
			return nil, fmt.Errorf("configure plugin runtime: %w", err)
		}
		if opts.PluginUIDs != nil {
			s.logger.Printf("plugin runtime: plugin children run as per-plugin uids %s with no supplementary groups", opts.PluginUIDs)
		}
		s.pluginRuntime = plugin.NewRuntimeManagerWithOptions(plugin.RuntimeManagerOptions{
			Services: s.pluginHostServices(),
			Runners:  map[string]plugin.Runner{plugin.TypeSystem: sysRunner},
		})
		s.logger.Printf("plugin runtime: system runner enabled (runtime dir=%s)", dir)
	} else {
		s.pluginRuntime = plugin.NewRuntimeManager(s.pluginHostServices())
	}
	if err := s.ensureAdmin(opts.AdminUsername, opts.AdminPassword); err != nil {
		return nil, err
	}
	s.loadPlugins(opts.PluginDir, opts.PluginBundleCacheDir, opts.PluginTrust)
	s.initEvidenceSettings()
	s.initTraceRollups()
	s.selfmonUnavailable = opts.SelfMonitor.Unavailable
	s.selfmon = newSelfMonitor(opts.SelfMonitor, s.logger, s.now,
		func(id string) bool { _, ok := s.store.Node(id); return ok },
		func(id string) bool { _, ok := s.loadedPlugin(id); return ok })
	if !opts.DisableRenewalScheduler {
		s.startRenewalScheduler()
		// Before the sweeper and before serving: the mark reads the fleet's
		// LastSeen as the previous process left it, and the first beat that
		// lands after this would move it.
		if err := s.store.RecordServerStart(s.now()); err != nil {
			s.logger.Printf("node status history: record server start: %v", err)
		}
		s.startNodeLivenessSweeper()
		s.startTraceRetention()
		s.startTraceReattribution()
		s.startDDNSSweep()
		s.startTLSMonitorSweep()
		s.startShareRefusalAuditFlush()
		if redrive > 0 {
			s.wakeNotifyOutbox()
		}
		s.startShareFetchStatsFlush()
		s.startLineClientTemplateSync()
		// Before the sweeps: the path set becomes check definitions once
		// (design 32 R1), so the first sweep already plans them.
		if _, err := s.migratePathSet(s.now()); err != nil {
			s.logger.Printf("latency probes: %v", err)
		}
		s.startLatencyProbeSync()
		s.startMonitorHistoryPrune()
		s.startPathDegradedEvaluator()
		s.startPluginTaskScheduler()
		s.startStateWriteSummary()
		if s.selfmon != nil {
			s.selfmon.start()
			s.selfmonStarted = true
		}
	}
	if s.auditHeadShipper != nil {
		s.auditHeadShipper.start()
	}
	if !opts.DisableRenewalScheduler {
		// Grouped with the other background loops so a test server does not
		// grow a goroutine walking a WAL it never wrote.
		newAuditWALVerifier(opts.Store, opts.Logger, auditWALVerifyInterval).start()
	}
	s.startTerminalReaper()
	return s, nil
}

// loadPlugins verifies and registers plugin bundles at startup. This is the point
// at which the signature/digest/capability trust model becomes load-bearing.
// Verification failures are audited and skipped — one bad or untrusted bundle
// never blocks boot. Execution (host-API binding) is a later milestone.
func (s *Server) loadPlugins(dir, cacheDir string, policy plugin.TrustPolicy) {
	serverVersion, _ := plugin.ServerSemver(s.build.ServerVersion)
	loaded, outcomes, err := plugin.Loader{Dir: dir, CacheDir: cacheDir, Policy: policy, ServerVersion: serverVersion}.Load()
	if err != nil {
		s.logger.Printf("plugin loader: %v", err)
		return
	}
	s.plugins = loaded
	// Two passes, deliberately. The dependency gate below reads each plugin's
	// installed version out of the store, so every plugin's CURRENT version
	// must be recorded BEFORE any dependent's gate runs. Doing both in one loop
	// makes arming order-dependent: Loader returns plugins in directory order
	// (alphabetical), so a dependent like "sub-store" is processed before its
	// dependency "vpn-core", and its gate reads vpn-core's STALE prior record.
	// That is exactly how an in-place plugin upgrade left sub-store permanently
	// unarmed (every /api/plugins/call returning 502 in ~3ms) until an unrelated
	// restart happened to record the new version first. Record everything, then
	// arm.
	for _, pl := range loaded {
		status := model.PluginStatusVerified
		if existing, ok := s.store.PluginInstallation(pl.Manifest.ID); ok {
			status = existing.Status
		}
		if err := s.store.UpsertPluginInstallation(pluginInstallationFromLoaded(pl, status)); err != nil {
			s.logger.Printf("plugin lifecycle: failed to record %s: %v", pl.Manifest.ID, err)
		}
	}
	for _, pl := range loaded {
		inst, ok := s.store.PluginInstallation(pl.Manifest.ID)
		if !ok || inst.Status != model.PluginStatusActive {
			continue
		}
		if unmet := s.unmetActiveDependencies(pl.Manifest); len(unmet) > 0 {
			reason := "required dependencies not active: " + strings.Join(unmet, ", ")
			s.logger.Printf("plugin runtime: %s stays unarmed: %s", pl.Manifest.ID, reason)
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: reason, Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": plugin.RuntimeStateFailed}})
			continue
		}
		rt, err := s.pluginRuntime.Start(context.Background(), pl)
		if err != nil {
			s.logger.Printf("plugin runtime: failed to arm %s: %v", pl.Manifest.ID, err)
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": plugin.RuntimeStateFailed}})
		} else {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "allow", Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": rt.State, "reason": "startup"}})
		}
	}
	for _, o := range outcomes {
		if o.Loaded {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.loaded", Decision: "allow", Metadata: map[string]string{"plugin_id": o.PluginID, "bundle": filepath.Base(o.BundlePath)}})
		} else {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.rejected", Decision: "deny", Reason: o.Reason, Metadata: map[string]string{"bundle": filepath.Base(o.BundlePath)}})
		}
	}
	if len(outcomes) > 0 {
		s.logger.Printf("plugin loader: %d loaded, %d rejected (dir=%s)", len(loaded), len(outcomes)-len(loaded), dir)
	}
}

// unmetActiveDependencies lists a manifest's REQUIRED dependencies that are
// not satisfied by an active, in-range installation (design-18 E1). Load
// refuses absent/out-of-range dependency plugins outright; this gate covers
// the remaining gap: a dependency that is installed but not active cannot
// serve rpc:calls, so activation must refuse until it is.
func (s *Server) unmetActiveDependencies(manifest plugin.Manifest) []string {
	var unmet []string
	for _, dep := range manifest.Dependencies {
		if dep.Optional {
			continue
		}
		inst, ok := s.store.PluginInstallation(dep.ID)
		if !ok {
			unmet = append(unmet, dep.ID+" (not installed)")
			continue
		}
		if inst.Status != model.PluginStatusActive {
			unmet = append(unmet, dep.ID+" (not active)")
			continue
		}
		if !plugin.VersionInRange(inst.Version, dep.Version) {
			unmet = append(unmet, fmt.Sprintf("%s (installed %s, need %s)", dep.ID, inst.Version, dep.Version))
		}
	}
	return unmet
}

func pluginInstallationFromLoaded(pl plugin.Loaded, status string) model.PluginInstallation {
	return model.PluginInstallation{
		ID:             pl.Manifest.ID,
		Name:           pl.Manifest.Name,
		Type:           pl.Manifest.Type,
		Version:        pl.Manifest.Version,
		Entrypoint:     pl.Manifest.Entrypoint,
		Publisher:      pl.Manifest.Publisher,
		Capabilities:   append([]string(nil), pl.Capabilities...),
		ArtifactSHA256: pl.ArtifactDigest,
		BundlePath:     pl.BundlePath,
		Status:         status,
	}
}

type pluginView struct {
	ID           string                     `json:"id"`
	Name         string                     `json:"name"`
	Type         string                     `json:"type"`
	Version      string                     `json:"version,omitempty"`
	Publisher    string                     `json:"publisher,omitempty"`
	Capabilities []string                   `json:"capabilities"`
	Status       string                     `json:"status,omitempty"`
	Active       bool                       `json:"active"`
	UI           *plugin.ManifestUI         `json:"ui,omitempty"`
	Interfaces   []plugin.InterfaceContract `json:"interfaces,omitempty"`
	// CallTimeoutsMS is the gateway deadline of each callable method that is
	// not the 15 s default, by service and method, so the console's bridge
	// waits as long as the server does. Contributions view only.
	CallTimeoutsMS map[string]map[string]int64 `json:"call_timeouts_ms,omitempty"`
	UIRuntime      *pluginUIRuntimeView        `json:"ui_runtime,omitempty"`
}

type pluginUIRuntimeView struct {
	Mode          string `json:"mode"`
	EntryURL      string `json:"entry_url"`
	BridgeVersion string `json:"bridge_version"`
	AssetDigest   string `json:"asset_digest"`
}

type pluginCapabilityView struct {
	Name string `json:"name"`
	Risk string `json:"risk"`
}

type pluginVerifyResponse struct {
	Trusted      bool                   `json:"trusted"`
	Manifest     plugin.Manifest        `json:"manifest"`
	ArtifactHash string                 `json:"artifact_sha256"`
	Capabilities []pluginCapabilityView `json:"capabilities"`
}

type pluginInstallationView struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	Type           string                `json:"type"`
	Version        string                `json:"version,omitempty"`
	Entrypoint     string                `json:"entrypoint,omitempty"`
	Publisher      string                `json:"publisher,omitempty"`
	Capabilities   []string              `json:"capabilities"`
	ArtifactSHA256 string                `json:"artifact_sha256,omitempty"`
	Available      bool                  `json:"available"`
	Status         string                `json:"status"`
	Runtime        *plugin.RuntimeStatus `json:"runtime,omitempty"`
	VerifiedAt     time.Time             `json:"verified_at,omitzero"`
	InstalledAt    time.Time             `json:"installed_at,omitzero"`
	ActivatedAt    time.Time             `json:"activated_at,omitzero"`
	DisabledAt     time.Time             `json:"disabled_at,omitzero"`
	CreatedAt      time.Time             `json:"created_at"`
	UpdatedAt      time.Time             `json:"updated_at"`
}

// handlePlugins lists the verified, registered plugins (operator visibility into
// the trust-sensitive registry). No signatures/digests are returned.
func (s *Server) handlePlugins(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	views := make([]pluginView, 0, len(s.plugins))
	for _, pl := range s.plugins {
		status := ""
		if inst, ok := s.store.PluginInstallation(pl.Manifest.ID); ok {
			status = inst.Status
		}
		views = append(views, pluginView{
			ID:           pl.Manifest.ID,
			Name:         pl.Manifest.Name,
			Type:         pl.Manifest.Type,
			Version:      pl.Manifest.Version,
			Publisher:    pl.Manifest.Publisher,
			Capabilities: pl.Capabilities,
			Status:       status,
			Active:       status == model.PluginStatusActive,
			// Contributions are only surfaced for ACTIVE plugins, so the dashboard
			// shows a plugin's UI exactly when it is active (and hides it when
			// disabled). Declarative data only — never plugin code.
			UI:         contributionsIfActive(pl.Manifest.UI, status),
			Interfaces: pl.Manifest.Interfaces,
		})
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handlePluginLifecycle(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		installations := s.store.PluginInstallations()
		views := make([]pluginInstallationView, 0, len(installations))
		for _, inst := range installations {
			views = append(views, s.pluginInstallationPublicView(inst))
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		var req struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		req.ID = strings.TrimSpace(req.ID)
		req.Status = strings.TrimSpace(req.Status)
		if req.ID == "" || req.Status == "" {
			writeError(w, http.StatusBadRequest, errors.New("id and status are required"))
			return
		}
		if pluginStatusRequiresLoadedBundle(req.Status) && !s.pluginLoaded(req.ID) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("plugin bundle is not currently verified and loaded: %s", req.ID))
			return
		}
		if req.Status == model.PluginStatusActive {
			if loaded, ok := s.loadedPlugin(req.ID); ok {
				if unmet := s.unmetActiveDependencies(loaded.Manifest); len(unmet) > 0 {
					s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.status", Scope: "plugin:admin", Decision: "deny", Reason: "required dependencies not active: " + strings.Join(unmet, ", "), Metadata: map[string]string{"plugin_id": req.ID, "status": req.Status}})
					writeError(w, http.StatusConflict, fmt.Errorf("required dependencies not active: %s", strings.Join(unmet, ", ")))
					return
				}
			}
		}
		if err := s.store.SetPluginStatus(req.ID, req.Status); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if req.Status == model.PluginStatusActive {
			loaded, _ := s.loadedPlugin(req.ID)
			rt, err := s.pluginRuntime.Start(r.Context(), loaded)
			if err != nil {
				if !s.pluginRuntime.IsArmed(req.ID) {
					_, _ = s.pluginRuntime.Stop(req.ID, "activation failed")
					_ = s.store.SetPluginStatus(req.ID, model.PluginStatusDisabled)
				}
				s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Scope: "plugin:admin", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"plugin_id": req.ID, "state": plugin.RuntimeStateFailed}})
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Scope: "plugin:admin", Decision: "allow", Metadata: map[string]string{"plugin_id": req.ID, "state": rt.State}})
		}
		if req.Status == model.PluginStatusDisabled {
			rt, err := s.pluginRuntime.Stop(req.ID, "operator disabled plugin")
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Scope: "plugin:admin", Decision: "allow", Metadata: map[string]string{"plugin_id": req.ID, "state": rt.State}})
		}
		inst, _ := s.store.PluginInstallation(req.ID)
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.status", Scope: "plugin:admin", Metadata: map[string]string{"plugin_id": req.ID, "status": req.Status}})
		writeJSON(w, http.StatusOK, s.pluginInstallationPublicView(inst))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func pluginStatusRequiresLoadedBundle(status string) bool {
	return status == model.PluginStatusInstalled || status == model.PluginStatusActive
}

func (s *Server) pluginLoaded(id string) bool {
	_, ok := s.loadedPlugin(id)
	return ok
}

func (s *Server) loadedPlugin(id string) (plugin.Loaded, bool) {
	for _, pl := range s.plugins {
		if pl.Manifest.ID == id {
			return pl, true
		}
	}
	return plugin.Loaded{}, false
}

func (s *Server) pluginInstallationPublicView(p model.PluginInstallation) pluginInstallationView {
	var runtimeStatus *plugin.RuntimeStatus
	if s.pluginRuntime != nil {
		if rt, ok := s.pluginRuntime.Status(p.ID); ok {
			runtimeStatus = &rt
		}
	}
	return pluginInstallationView{
		ID:             p.ID,
		Name:           p.Name,
		Type:           p.Type,
		Version:        p.Version,
		Entrypoint:     p.Entrypoint,
		Publisher:      p.Publisher,
		Capabilities:   append([]string(nil), p.Capabilities...),
		ArtifactSHA256: p.ArtifactSHA256,
		Available:      s.pluginLoaded(p.ID),
		Status:         p.Status,
		Runtime:        runtimeStatus,
		VerifiedAt:     p.VerifiedAt,
		InstalledAt:    p.InstalledAt,
		ActivatedAt:    p.ActivatedAt,
		DisabledAt:     p.DisabledAt,
		CreatedAt:      p.CreatedAt,
		UpdatedAt:      p.UpdatedAt,
	}
}

// handlePluginVerify validates a candidate manifest+artifact against the
// operator trust policy without installing, registering, or executing anything.
// It is the safe preflight entrypoint for dashboards and future plugin stores.
func (s *Server) handlePluginVerify(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Manifest       json.RawMessage `json:"manifest"`
		ArtifactBase64 string          `json:"artifact_base64"`
	}
	if !decodeLimitedJSON(w, r, &req, 4<<20) {
		return
	}
	if len(req.Manifest) == 0 {
		err := errors.New("manifest is required")
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.verify", Scope: "plugin:verify", Decision: "deny", Reason: err.Error()})
		writeError(w, http.StatusBadRequest, err)
		return
	}
	artifact, err := decodePluginArtifact(req.ArtifactBase64)
	if err != nil {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.verify", Scope: "plugin:verify", Decision: "deny", Reason: err.Error()})
		writeError(w, http.StatusBadRequest, err)
		return
	}
	manifest, err := plugin.VerifyInstallManifest(req.Manifest, artifact, s.pluginTrust)
	if err != nil {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.verify", Scope: "plugin:verify", Decision: "deny", Reason: err.Error()})
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp := pluginVerifyResponse{
		Trusted:      true,
		Manifest:     pluginManifestPublicView(manifest),
		ArtifactHash: plugin.DigestSHA256(artifact),
		Capabilities: pluginCapabilitySummary(manifest),
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "plugin.verify", Scope: "plugin:verify", Decision: "allow", Metadata: map[string]string{"plugin_id": manifest.ID, "digest_sha256": resp.ArtifactHash}})
	writeJSON(w, http.StatusOK, resp)
}

func pluginManifestPublicView(m plugin.Manifest) plugin.Manifest {
	m.SignatureEd25519 = ""
	return m
}

func pluginCapabilitySummary(m plugin.Manifest) []pluginCapabilityView {
	caps := append([]string(nil), m.Capabilities...)
	sort.Strings(caps)
	out := make([]pluginCapabilityView, 0, len(caps))
	for _, cap := range caps {
		risk, _ := plugin.CapabilityRisk(cap)
		out = append(out, pluginCapabilityView{Name: cap, Risk: risk})
	}
	return out
}

func decodePluginArtifact(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("artifact_base64 is required")
	}
	if out, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return out, nil
	}
	out, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid artifact_base64: %w", err)
	}
	return out, nil
}

func (s *Server) Handler() http.Handler {
	mux := newRouteGroupMux()
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/login/totp", s.handleLoginTOTP)
	mux.HandleFunc("/api/auth/oidc", s.handleOIDCList)
	mux.HandleFunc("/api/auth/oidc/start", s.handleOIDCStart)
	mux.HandleFunc("/api/auth/oidc/callback", s.handleOIDCCallback)
	mux.HandleFunc("/api/auth/oidc/providers", s.withAuth("oidc:admin", s.handleOIDCProviders))
	mux.HandleFunc("/api/auth/oidc/providers/delete", s.withAuth("oidc:admin", s.handleDeleteOIDCProvider))
	mux.HandleFunc("/api/auth/oidc/providers/test", s.withAuth("oidc:admin", s.handleOIDCProviderTest))
	mux.HandleFunc("/api/users", s.withAuth("user:admin", s.handleUsers))
	mux.HandleFunc("/api/users/update", s.withAuth("user:admin", s.handleUserUpdate))
	mux.HandleFunc("/api/users/delete", s.withAuth("user:admin", s.handleDeleteUser))
	mux.HandleFunc("/api/logout", s.withAuth("", s.handleLogout))
	mux.HandleFunc("/api/me", s.withAuth("", s.handleMe))
	mux.HandleFunc("/api/auth/password", s.withAuth("", s.handlePasswordChange))
	mux.HandleFunc("/api/2fa/totp/enroll", s.withAuth("", s.handle2FAEnroll))
	mux.HandleFunc("/api/2fa/totp/activate", s.withAuth("", s.handle2FAActivate))
	mux.HandleFunc("/api/2fa/totp/disable", s.withAuth("", s.handle2FADisable))
	mux.HandleFunc("/api/security/step-up", s.withAuth("", s.handleSecurityStepUp))
	mux.HandleFunc("/api/security/step-up/webauthn/begin", s.withAuth("", s.handleWebAuthnStepUpBegin))
	mux.HandleFunc("/api/security/step-up/webauthn/finish", s.withAuth("", s.handleWebAuthnStepUpFinish))
	mux.HandleFunc("/api/security/webauthn/register/begin", s.withAuth("", s.handleWebAuthnRegisterBegin))
	mux.HandleFunc("/api/security/webauthn/register/finish", s.withAuth("", s.handleWebAuthnRegisterFinish))
	mux.HandleFunc("/api/security/webauthn/credentials", s.withAuth("", s.handleWebAuthnCredentials))
	mux.HandleFunc("/api/security/webauthn/credentials/rename", s.withAuth("", s.handleWebAuthnRename))
	mux.HandleFunc("/api/security/webauthn/credentials/delete", s.withAuth("", s.handleWebAuthnDelete))
	mux.HandleFunc("/api/auth/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	mux.HandleFunc("/api/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	mux.HandleFunc("/api/nodes", s.withAuth("node:read", s.handleNodes))
	mux.HandleFunc("/api/nodes/status-history", s.withAuth("node:read", s.handleNodeStatusHistory))
	mux.HandleFunc("/api/nodes/geo", s.withAuth("", s.handleNodesGeo))
	mux.HandleFunc("/api/nodes/geo/resolve", s.withAuth("", s.handleNodesGeoResolve))
	mux.HandleFunc("/api/nodes/agent-updates", s.withAuth("", s.handleAgentUpdatePolicies))
	mux.HandleFunc("/api/nodes/agent-updates/releases", s.withAuth("node:read", s.handleAgentUpdateReleaseInfo))
	mux.HandleFunc("/api/nodes/agent-updates/delete", s.withAuth("node:admin", s.handleDeleteAgentUpdatePolicy))
	mux.HandleFunc("/api/nodes/agent-updates/plan", s.withAuth("", s.handleAgentUpdatePlan))
	mux.HandleFunc("/api/nodes/agent-updates/artifacts", s.withAuth("", s.handleAgentArtifacts))
	mux.HandleFunc("/api/nodes/agent-updates/artifacts/import", s.withAuth("node:admin", s.handleAgentArtifactImport))
	mux.HandleFunc("/api/nodes/agent-updates/artifacts/delete", s.withAuth("node:admin", s.handleDeleteAgentArtifact))
	mux.HandleFunc("/api/nodes/agent-updates/mirrors", s.withAuth("", s.handleAgentMirrors))
	mux.HandleFunc("/api/nodes/agent-updates/mirrors/plan", s.withAuth("", s.handleAgentMirrorPlan))
	mux.HandleFunc("/api/nodes/beacon", s.withAuth("monitor:read", s.handleNodeBeacon))
	mux.HandleFunc("/api/nodes/beacon/plan", s.withAuth("", s.handleBeaconPlan))
	mux.HandleFunc("/api/nodes/beacon/rotate", s.withAuth("", s.handleBeaconRotate))
	mux.HandleFunc("/api/nodes/enroll-token", s.withAuth("node:admin", s.handleEnrollNode))
	mux.HandleFunc("/api/nodes/reconfigure-command", s.withAuth("node:admin", s.handleNodeReconfigureCommand))
	mux.HandleFunc("/api/nodes/rotate-token", s.withAuth("node:admin", s.handleRotateNodeToken))
	mux.HandleFunc("/api/nodes/disable", s.withAuth("node:admin", s.handleNodeDisable))
	mux.HandleFunc("/api/nodes/update", s.withAuth("node:admin", s.handleUpdateNode))
	mux.HandleFunc("/api/nodes/duplicates", s.withAuth("node:read", s.handleNodeDuplicates))
	// Which capabilities may act on which nodes. Scope is checked per method
	// inside the handler: reading needs node:read, changing scope needs node:admin.
	mux.HandleFunc("/api/nodes/capabilities", s.withAuth("", s.handleNodeCapabilities))
	// Fleet-wide: which capability gates are live, and what turning one on
	// would refuse. Scope is checked per method inside the handler.
	mux.HandleFunc("/api/capabilities", s.withAuth("", s.handleCapabilityPolicies))
	mux.HandleFunc("/api/nodes/delete", s.withAuth("node:admin", s.handleDeleteNode))
	mux.HandleFunc("/api/nodes/delete/plan", s.withAuth("node:admin", s.handleDeleteNodePlan))
	mux.HandleFunc("/api/nodes/debug", s.withAuth("", s.handleNodeDebugPolicy))
	mux.HandleFunc("/api/nodes/terminal-transport", s.withAuth("", s.handleNodeTerminalTransport))
	mux.HandleFunc("/api/nodes/ip-config", s.withAuth("", s.handleNodeIPConfig))
	// network is the node's effective network (design 32 D4): node:read on
	// the node, then each section under its own read scope, refused whole.
	mux.HandleFunc("/api/nodes/network", s.withAuth("", s.handleNodeNetwork))
	mux.HandleFunc("/api/tasks", s.withAuth("", s.handleTasks))
	mux.HandleFunc("/api/tasks/counts", s.withAuth("", s.handleTaskCounts))
	mux.HandleFunc("/api/tasks/cancel", s.withAuth("", s.handleCancelTask))
	mux.HandleFunc("/api/tasks/delete", s.withAuth("", s.handleDeleteTask))
	mux.HandleFunc("/api/tasks/rerun", s.withAuth("", s.handleRerunTask))
	mux.HandleFunc("/api/tasks/rerun-node", s.withAuth("", s.handleRerunTask))
	mux.HandleFunc("/api/tasks/reveal-script", s.withAuth("", s.handleRevealTaskScript))
	mux.HandleFunc("/api/task-results", s.withAuth("task:read", s.handleTaskResults))
	mux.HandleFunc("/api/terminal/sessions", s.withAuth("", s.handleTerminalSessions))
	mux.HandleFunc("/api/terminal/sessions/", s.withAuth("", s.handleTerminalSessionPath))
	mux.HandleFunc("/api/audit", s.withAuth("audit:read", s.handleAudit))
	mux.HandleFunc("/api/audit/verify", s.withAuth("audit:read", s.handleAuditVerify))
	mux.HandleFunc("/api/plugins", s.withAuth("audit:read", s.handlePlugins))
	mux.HandleFunc("/api/plugin-contributions", s.withAuth("", s.handlePluginContributions))
	mux.HandleFunc("/api/plugin-trust", s.withAuth("", s.handlePluginTrust))
	mux.HandleFunc("/api/plugins/lifecycle", s.withAuth("plugin:admin", s.handlePluginLifecycle))
	mux.HandleFunc("/api/plugins/verify", s.withAuth("plugin:verify", s.handlePluginVerify))
	mux.HandleFunc("/api/plugins/invoke", s.withAuth("plugin:admin", s.handlePluginInvoke))
	mux.HandleFunc("/api/plugins/call", s.withAuth("", s.handlePluginCall))
	mux.HandleFunc("/api/plugins/assets/", s.handlePluginAsset)
	// Platform ruling (2026-09): the console has two platform capabilities and
	// one evidence surface, matched to jobs rather than to API families.
	//
	// Store is the job "see what the control plane holds and for whom". One
	// store with two kinds, KV and Static, under /api/kv and /api/static for
	// entries and /api/storage/buckets for the inventory. Who writes: the
	// console (audited kv.put, static.put, kv.delete, static.delete), plugins
	// through the host call pinned to their own plugin:<id> bucket, the server
	// itself for line identity (vpnmeta/*), the agent release upload into the
	// reserved static bucket agent-releases, and a public KV binding holding a
	// write token. Reserved buckets are named in the inventory and refused for
	// writes through here; agent-releases lists its objects without the bytes.
	mux.HandleFunc("/api/kv", s.withAuth("", s.handleKV))
	mux.HandleFunc("/api/kv/delete", s.withAuth("kv:write", s.handleDeleteKV))
	mux.HandleFunc("/api/static", s.withAuth("", s.handleStatic))
	mux.HandleFunc("/api/static/delete", s.withAuth("static:write", s.handleDeleteStatic))
	mux.HandleFunc("/api/storage/buckets", s.withAuth("", s.handleStorageBuckets))
	// Publishing is the job "make these bytes reachable at a URL and say who
	// may fetch them", for three origins: kv (a route that still demands a
	// storage token on GET), static (anonymous public hosting of a bucket) and
	// plugin (a subscription share, bearer token in the URL, under the reserved
	// sub/ mount). The bindings and tokens below are the kv and static origins'
	// write path; /api/publishing/records is the one read across all origins
	// (see publishing.go). Workers was a fourth origin candidate and stays
	// deleted (a87, d52674a): nothing routes to a worker, and a scripted origin
	// returns only once a non-console caller for it is named.
	mux.HandleFunc("/api/storage/bindings", s.withAuth("", s.handleStorageBindings))
	mux.HandleFunc("/api/storage/bindings/delete", s.withAuth("", s.handleDeleteStorageBinding))
	mux.HandleFunc("/api/storage/tokens", s.withAuth("", s.handleStorageTokens))
	mux.HandleFunc("/api/storage/tokens/revoke", s.withAuth("", s.handleRevokeStorageToken))
	mux.HandleFunc("/api/publishing/records", s.withAuth("", s.handlePublishingRecords))
	// The notify scope split (2026-09): notify:send is dispatch only, so it
	// gates exactly one route here, the test-send. Everything that shapes
	// where fleet telemetry goes, channels, rules, and the inbound webhooks
	// that raise events, is notify:admin. Before the split one flat
	// notify:send covered both, so a token minted to send a message could
	// also register a channel to itself with a wildcard rule and receive
	// fleet-wide security telemetry (finding B's sibling by scope rather than
	// confinement). Compat is one-directional on purpose: notify:send-only
	// tokens keep dispatch and lose management, while "*" and "notify:*"
	// grants hold both, so the bootstrap admin and wildcard tokens are
	// unchanged.
	mux.HandleFunc("/api/notify/test", s.withAuth("notify:send", s.handleNotifyTest))
	mux.HandleFunc("/api/notify/channels", s.withAuth("notify:admin", s.handleNotifyChannels))
	mux.HandleFunc("/api/notify/channels/delete", s.withAuth("notify:admin", s.handleDeleteNotifyChannel))
	mux.HandleFunc("/api/notify/channels/test", s.withAuth("notify:admin", s.handleNotifyChannelTest))
	mux.HandleFunc("/api/notify/deliveries", s.withAuth("notify:admin", s.handleNotifyDeliveries))
	mux.HandleFunc("/api/notify/catalogue", s.withAuth("notify:admin", s.handleNotifyCatalogue))
	mux.HandleFunc("/api/notify/witness", s.withAuth("notify:admin", s.handleWitnessStatus))
	mux.HandleFunc("/api/notify/witness/plan", s.withAuth("notify:admin", s.handleWitnessPlan))
	mux.HandleFunc("/api/notify/rules", s.withAuth("notify:admin", s.handleNotifyRules))
	mux.HandleFunc("/api/notify/rules/delete", s.withAuth("notify:admin", s.handleDeleteNotifyRule))
	mux.HandleFunc("/api/notify/webhooks", s.withAuth("notify:admin", s.handleNotifyWebhooks))
	mux.HandleFunc("/api/notify/webhooks/delete", s.withAuth("notify:admin", s.handleDeleteNotifyWebhook))
	mux.HandleFunc("/api/notify/webhooks/rotate", s.withAuth("notify:admin", s.handleRotateNotifyWebhookSecret))
	mux.HandleFunc("/api/notify/webhooks/deliveries", s.withAuth("notify:admin", s.handleNotifyWebhookDeliveries))
	mux.HandleFunc("/api/notify/webhooks/test", s.withAuth("notify:admin", s.handleNotifyWebhookTest))
	// Public by design: the caller of an inbound webhook is a script or an
	// appliance holding one webhook secret, not a Lattice principal. It
	// authenticates itself against that secret inside the handler
	// (server_notify_webhook.go), which also carries the rate limiting and the
	// audit record that withAuth would otherwise have provided.
	mux.HandleFunc("/api/hooks/", s.handleInboundWebhook)
	mux.HandleFunc("/api/ddns", s.withAuth("ddns:admin", s.handleDDNS))
	mux.HandleFunc("/api/ddns/delete", s.withAuth("ddns:admin", s.handleDeleteDDNS))
	mux.HandleFunc("/api/ddns/run", s.withAuth("ddns:admin", s.handleRunDDNS))
	mux.HandleFunc("/api/dns/deployments", s.withAuth("dns:admin", s.handleDNSDeployments))
	mux.HandleFunc("/api/dns/deployments/delete", s.withAuth("dns:admin", s.handleDeleteDNSDeployment))
	mux.HandleFunc("/api/dns/plan", s.withAuth("dns:admin", s.handleDNSPlan))
	mux.HandleFunc("/api/dns/publish", s.withAuth("dns:admin", s.handleDNSPublish))
	mux.HandleFunc("/api/dns/measure-cert", s.withAuth("dns:admin", s.handleDNSMeasureCert))
	mux.HandleFunc("/api/geo-routing", s.withAuth("", s.handleGeoRoutings))
	mux.HandleFunc("/api/geo-routing/delete", s.withAuth("geo:admin", s.handleDeleteGeoRouting))
	mux.HandleFunc("/api/geo-routing/plan", s.withAuth("geo:read", s.handleGeoRoutingPlan))
	mux.HandleFunc("/api/proxy/inbounds", s.withAuth("", s.handleProxyInbounds))
	mux.HandleFunc("/api/proxy/inbounds/delete", s.withAuth("", s.handleDeleteProxyInbound))
	mux.HandleFunc("/api/proxy/users", s.withAuth("", s.handleProxyUsers))
	mux.HandleFunc("/api/proxy/users/reveal-credentials", s.withAuth("", s.handleRevealVPNUserCredentials))
	mux.HandleFunc("/api/proxy/users/delete", s.withAuth("", s.handleDeleteProxyUser))
	mux.HandleFunc("/api/vpn/users/", s.withAuth("", s.handleVpnUserLink))
	mux.HandleFunc("/api/vpn/cutover", s.withAuth("", s.handleVpnCutover))
	mux.HandleFunc("/api/vpn/cutover/", s.withAuth("", s.handleVpnCutover))
	mux.HandleFunc("/api/proxy/usage", s.withAuth("", s.handleProxyUsage))
	mux.HandleFunc("/api/proxy/profiles", s.withAuth("", s.handleProxyProfiles))
	mux.HandleFunc("/api/proxy/profiles/delete", s.withAuth("", s.handleDeleteProxyProfile))
	mux.HandleFunc("/api/proxy/discovered", s.withAuth("proxy:read", s.handleProxyDiscovered))
	mux.HandleFunc("/api/proxy/managed/probe", s.withAuth("", s.handleSingBoxManageProbe))
	mux.HandleFunc("/api/proxy/managed/add", s.withAuth("", s.handleSingBoxManageAdd))
	mux.HandleFunc("/api/proxy/managed/delete", s.withAuth("", s.handleSingBoxManageDelete))
	mux.HandleFunc("/api/proxy/managed/conncheck", s.withAuth("", s.handleSingBoxManageConncheck))
	mux.HandleFunc("/api/proxy/managed/users", s.withAuth("", s.handleSingBoxManageUsers))
	mux.HandleFunc("/api/proxy/managed/reveal-line", s.withAuth("", s.handleRevealSingBoxLine))
	mux.HandleFunc("/api/proxy/nodes/", s.withAuth("", s.handleProxyNodePlan))
	mux.HandleFunc("/api/machines", s.withAuth("", s.handleMachines))
	mux.HandleFunc("/api/machines/update", s.withAuth("inventory:admin", s.handleMachineUpdate))
	mux.HandleFunc("/api/machines/delete", s.withAuth("inventory:admin", s.handleDeleteMachine))
	mux.HandleFunc("/api/machines/renew", s.withAuth("inventory:admin", s.handleMachineRenew))
	mux.HandleFunc("/api/machines/reminders/run", s.withAuth("inventory:admin", s.handleMachineRemindersRun))
	mux.HandleFunc("/api/machines/reveal-link", s.withAuth("inventory:admin", s.handleMachineLinkReveal))
	// Every kind carries its own scope check, so any session may ask and sees
	// the rows it can read plus a count of the ones it cannot.
	mux.HandleFunc("/api/expiring", s.withAuth("", s.handleExpiring))
	mux.HandleFunc("/api/machine-vendors", s.withAuth("", s.handleMachineVendors))
	mux.HandleFunc("/api/machine-vendors/delete", s.withAuth("inventory:admin", s.handleDeleteMachineVendor))
	mux.HandleFunc("/api/monitors", s.withAuth("", s.handleMonitors))
	mux.HandleFunc("/api/monitors/delete", s.withAuth("monitor:admin", s.handleDeleteMonitor))
	mux.HandleFunc("/api/monitors/results", s.withAuth("monitor:read", s.handleMonitorResults))
	mux.HandleFunc("/api/monitors/update", s.withAuth("monitor:admin", s.handleMonitorUpdate))
	mux.HandleFunc("/api/monitors/series", s.withAuth("monitor:read", s.handleMonitorSeries))
	mux.HandleFunc("/api/monitors/paths", s.withAuth("monitor:read", s.handleMonitorPaths))
	mux.HandleFunc("/api/monitors/settings", s.withAuth("monitor:read", s.handleMonitorSettings))
	mux.HandleFunc("/api/monitors/settings/update", s.withAuth("monitor:admin", s.handleMonitorSettingsUpdate))
	mux.HandleFunc("/api/incidents", s.withAuth("monitor:read", s.handleIncidents))
	mux.HandleFunc("/api/incidents/ack", s.withAuth("monitor:admin", s.handleIncidentAck))
	mux.HandleFunc("/api/incidents/unack", s.withAuth("monitor:admin", s.handleIncidentUnack))
	mux.HandleFunc("/api/incidents/snooze", s.withAuth("monitor:admin", s.handleIncidentSnooze))
	mux.HandleFunc("/api/maintenance-windows", s.withAuth("monitor:read", s.handleMaintenanceWindows))
	mux.HandleFunc("/api/maintenance-windows/delete", s.withAuth("monitor:admin", s.handleDeleteMaintenanceWindow))
	mux.HandleFunc("/api/monitors/latency", s.withAuth("", s.handleLatencyProbes))
	mux.HandleFunc("/api/monitors/definitions", s.withAuth("", s.handleCheckDefinitions))
	mux.HandleFunc("/api/monitors/definitions/update", s.withAuth("monitor:admin", s.handleCheckDefinitionUpdate))
	mux.HandleFunc("/api/monitors/definitions/preview", s.withAuth("monitor:admin", s.handleCheckDefinitionPreview))
	mux.HandleFunc("/api/monitors/definitions/delete", s.withAuth("monitor:admin", s.handleCheckDefinitionDelete))
	mux.HandleFunc("/api/monitors/definitions/forget", s.withAuth("monitor:admin", s.handleCheckDefinitionForget))
	mux.HandleFunc("/api/monitors/latency/rollups", s.withAuth("monitor:read", s.handleLatencyRollups))
	mux.HandleFunc("/api/monitors/latency/series", s.withAuth("monitor:read", s.handleLatencySeries))
	// Evidence is the job "show me what the nodes actually did": the log store
	// (raw lines and file tails) and the trace store (sing-box connection
	// records and captured sessions), both host-owned and both gated by the
	// same log:read and log:admin scopes on purpose. Only node agents write,
	// through /api/agent/logs, /api/agent/debug-events and /api/agent/trace;
	// the plugin capability catalogue has no log scope, so a plugin cannot
	// forge a line into an audit-grade store. Plugins contribute links into
	// this surface, not data. A connections page that comes back empty says
	// whether anything was collected at all (collected_total on the page)
	// so the console can tell "nothing matched" from "nothing collected".
	mux.HandleFunc("/api/logs/sources", s.withAuth("", s.handleLogSources))
	mux.HandleFunc("/api/logs/sources/delete", s.withAuth("log:admin", s.handleDeleteLogSource))
	mux.HandleFunc("/api/logs/query", s.withAuth("log:read", s.handleLogQuery))
	mux.HandleFunc("/api/logs/stats", s.withAuth("log:read", s.handleLogStats))
	mux.HandleFunc("/api/trace/connections", s.withAuth("log:read", s.handleTraceConnections))
	mux.HandleFunc("/api/trace/lines", s.withAuth("log:read", s.handleTraceLines))
	mux.HandleFunc("/api/trace/sessions", s.withAuth("", s.handleTraceSessions))
	mux.HandleFunc("/api/trace/sessions/stop", s.withAuth("log:admin", s.handleTraceSessionStop))
	mux.HandleFunc("/api/trace/policy", s.withAuth("", s.handleTracePolicy))
	mux.HandleFunc("/api/trace/markers", s.withAuth("log:read", s.handleTraceMarkers))
	mux.HandleFunc("/api/trace/hops", s.withAuth("log:read", s.handleTraceHops))
	mux.HandleFunc("/api/trace/stats", s.withAuth("log:read", s.handleTraceStats))
	mux.HandleFunc("/api/trace/rollups", s.withAuth("log:read", s.handleTraceRollups))
	mux.HandleFunc("/api/evidence/settings", s.withAuth("", s.handleEvidenceSettings))
	mux.HandleFunc("/api/tokens", s.withAuth("token:admin", s.handleTokens))
	mux.HandleFunc("/api/tokens/revoke", s.withAuth("token:admin", s.handleRevokeToken))
	mux.HandleFunc("/api/tokens/delete", s.withAuth("token:admin", s.handleDeleteToken))
	mux.HandleFunc("/api/network/nft/plan", s.withAuth("network:plan", s.handleNFTPlan))
	mux.HandleFunc("/api/network/nft/inputs", s.withAuth("network:plan", s.handleNFTInputs))
	mux.HandleFunc("/api/network/nft/inputs/delete", s.withAuth("network:plan", s.handleDeleteNFTInputs))
	// design-17 S1: managed-line overlay rollout compiler + definition views.
	mux.HandleFunc("/api/network/lines/managed-rollout", s.withAuth("network:plan", s.handleManagedLineRollout))
	mux.HandleFunc("/api/network/lines/chains", s.withAuth("proxy:read", s.handleLineChains))
	mux.HandleFunc("/api/network/lines/chains/plan", s.withAuth("network:plan", s.handleLineChainPlan))
	mux.HandleFunc("/api/network/lines/chains/remove-plan", s.withAuth("network:plan", s.handleLineChainRemovePlan))
	mux.HandleFunc("/api/netpolicy", s.withAuth("", s.handleNetPolicy))
	mux.HandleFunc("/api/netpolicy/plan", s.withAuth("", s.handleNetPolicyPlan))
	mux.HandleFunc("/api/netpolicy/delete", s.withAuth("", s.handleDeleteNetPolicy))
	mux.HandleFunc("/api/netpolicy/convert", s.withAuth("", s.handleNetPolicyConvert))
	mux.HandleFunc("/api/netpolicy/graph", s.withAuth("", s.handleNetPolicyGraph))
	mux.HandleFunc("/api/groups", s.withAuth("", s.handleGroups))
	mux.HandleFunc("/api/groups/delete", s.withAuth("group:admin", s.handleDeleteGroup))
	mux.HandleFunc("/api/groups/reorder", s.withAuth("group:admin", s.handleReorderGroups))
	mux.HandleFunc("/api/groups/members", s.withAuth("group:admin", s.handleGroupMembers))
	mux.HandleFunc("/api/groups/preview", s.withAuth("group:read", s.handleGroupPreview))
	mux.HandleFunc("/api/groups/used-by", s.withAuth("group:read", s.handleGroupUsedBy))
	mux.HandleFunc("/api/groups/seed", s.withAuth("group:admin", s.handleGroupSeed))
	mux.HandleFunc("/api/group-policies", s.withAuth("", s.handleGroupPolicy))
	mux.HandleFunc("/api/group-policies/delete", s.withAuth("netpolicy:admin", s.handleDeleteGroupPolicy))
	mux.HandleFunc("/api/group-policies/plan", s.withAuth("netpolicy:admin", s.handleGroupPolicyPlan))
	mux.HandleFunc("/api/netpolicy/matrix", s.withAuth("netpolicy:read", s.handleNetPolicyMatrix))
	mux.HandleFunc("/api/netguard/groups", s.withAuth("netguard:read", s.handleNetGuardGroups))
	mux.HandleFunc("/api/netguard/groups/delete", s.withAuth("netguard:admin", s.handleDeleteSecurityGroup))
	mux.HandleFunc("/api/netguard/zones", s.withAuth("netguard:read", s.handleNetGuardZones))
	mux.HandleFunc("/api/netguard/zones/delete", s.withAuth("netguard:admin", s.handleDeleteGuardZone))
	mux.HandleFunc("/api/netguard/nodes", s.withAuth("netguard:read", s.handleNetGuardNodes))
	// The POST netguard handlers below keep their fine-grained per-node checks
	// (requireNodeScope with allowlist narrowing); the withAuth scope is the
	// defense-in-depth outer gate, set to the scope every code path of the
	// handler demands internally anyway. Their node_id travels in the body, so
	// withAuth's query-param node check stays a flat scope check. /reality must
	// stay unscoped here: it takes node_id as a query param, and an outer gate
	// would turn the handler's deliberate 404 existence-hiding for out-of-
	// allowlist nodes into a 403 (the handler does requireScope itself).
	mux.HandleFunc("/api/netguard/reality", s.withAuth("", s.handleNetGuardReality))
	mux.HandleFunc("/api/netguard/review", s.withAuth("netguard:read", s.handleNetGuardReview))
	mux.HandleFunc("/api/netguard/bindings", s.withAuth("netguard:admin", s.handleNetGuardBindings))
	mux.HandleFunc("/api/netguard/bindings/delete", s.withAuth("netguard:admin", s.handleDeleteNodeGuardBinding))
	mux.HandleFunc("/api/netguard/nodes/adopt", s.withAuth("netguard:admin", s.handleNetGuardAdopt))
	mux.HandleFunc("/api/netguard/plan", s.withAuth("netguard:admin", s.handleNetGuardPlan))
	mux.HandleFunc("/api/netguard/node-group-bindings", s.withAuth("netguard:read", s.handleNetGuardNodeGroupBindings))
	mux.HandleFunc("/api/netguard/node-group-bindings/delete", s.withAuth("netguard:admin", s.handleDeleteNetGuardNodeGroupBinding))
	mux.HandleFunc("/api/netguard/node-group-bindings/plan", s.withAuth("netguard:admin", s.handleNetGuardNodeGroupPlan))
	mux.HandleFunc("/api/sshguard/plan", s.withAuth("sshguard:admin", s.handleSSHGuardPlan))
	mux.HandleFunc("/api/sshguard/confirm", s.withAuth("sshguard:admin", s.handleSSHGuardConfirm))
	// knock is the non-secret half: does the control plane know this node's
	// sequence. Reachable with a bearer token so a plan can ask. knock/reveal is
	// the secret half and is refused to anything that is not an interactive
	// session; both check sshguard:read plus network:plan per node, which is what
	// reading the arm plan already costs.
	mux.HandleFunc("/api/sshguard/knock", s.withAuth("", s.handleSSHGuardKnockState))
	mux.HandleFunc("/api/sshguard/knock/reveal", s.withAuth("", s.handleSSHGuardRevealKnock))
	// status is the board's row: posture from the node's own sshd facts,
	// the knock gate from its reality report, and the arm/confirm history
	// as history. Same per-node scope pair as knock.
	mux.HandleFunc("/api/sshguard/status", s.withAuth("", s.handleSSHGuardStatus))
	mux.HandleFunc("/api/network/wireguard/plan", s.withAuth("wireguard:admin", s.handleWireGuardPlan))
	mux.HandleFunc("/api/tunnels", s.withAuth("tunnel:admin", s.handleTunnels))
	mux.HandleFunc("/api/tunnels/delete", s.withAuth("tunnel:admin", s.handleDeleteTunnel))
	mux.HandleFunc("/api/tunnels/plan", s.withAuth("tunnel:admin", s.handleTunnelPlan))
	mux.HandleFunc("/api/network/approvals", s.withAuth("", s.handleApprovals))
	mux.HandleFunc("/api/network/approvals/approve", s.withAuth("network:apply", s.handleApprove))
	mux.HandleFunc("/api/network/approvals/reject", s.withAuth("network:apply", s.handleRejectApproval))
	mux.HandleFunc("/api/network/approvals/dismiss", s.withAuth("network:apply", s.handleDismissApproval))
	mux.HandleFunc("/api/subscription-shares", s.withAuth("proxy:admin", s.handleSubscriptionShares))
	mux.HandleFunc("/api/subscription-shares/", s.withAuth("proxy:admin", s.handleSubscriptionShareItem))
	mux.HandleFunc("/sub/", s.withSubscriptionLimit(s.handleSubscriptionShare))
	mux.HandleFunc("/api/agent/hello", s.withAgentLimit(s.handleAgentHello))
	mux.HandleFunc("/api/agent/metrics", s.withAgentLimit(s.handleAgentMetrics))
	mux.HandleFunc("/api/agent/proxy-usage", s.withAgentLimit(s.handleAgentProxyUsage))
	mux.HandleFunc("/api/agent/singbox-inventory", s.withAgentLimit(s.handleAgentSingBoxInventory))
	mux.HandleFunc("/api/agent/guard-reality", s.withAgentLimit(s.handleAgentGuardReality))
	mux.HandleFunc("/api/agent/tasks", s.withAgentLimit(s.handleAgentTasks))
	mux.HandleFunc("/api/agent/task-result", s.withAgentLimit(s.handleAgentTaskResult))
	mux.HandleFunc("/api/agent/terminal/sessions", s.withAgentLimit(s.handleAgentTerminalSessions))
	mux.HandleFunc("/api/agent/terminal/sessions/", s.withAgentLimit(s.handleAgentTerminalSessionPath))
	mux.HandleFunc("/api/agent/terminal/stream", s.withAgentLimit(s.handleAgentTerminalStream))
	mux.HandleFunc("/api/agent/control/stream", s.withAgentLimit(s.handleAgentControlStream))
	mux.HandleFunc("/api/agent/config", s.withAgentLimit(s.handleAgentConfig))
	mux.HandleFunc("/api/agent/monitors", s.withAgentLimit(s.handleAgentMonitors))
	mux.HandleFunc("/api/agent/monitor-result", s.withAgentLimit(s.handleAgentMonitorResult))
	mux.HandleFunc("/api/agent/monitor-results", s.withAgentLimit(s.handleAgentMonitorResults))
	mux.HandleFunc("/api/agent/log-sources", s.withAgentLimit(s.handleAgentLogSources))
	mux.HandleFunc("/api/agent/logs", s.withAgentLimit(s.handleAgentLogs))
	mux.HandleFunc("/api/agent/trace-config", s.withAgentLimit(s.handleAgentTraceConfig))
	mux.HandleFunc("/api/agent/trace", s.withAgentLimit(s.handleAgentTrace))
	mux.HandleFunc("/api/agent/debug-events", s.withAgentLimit(s.handleAgentDebugEvents))
	mux.HandleFunc("/api/agent/event", s.withAgentLimit(s.handleAgentEvent))
	mux.HandleFunc(agentBinaryPathPrefix, s.withAgentLimit(s.handleAgentBinary))
	mux.HandleFunc(agentPrefetchPathPrefix, s.withAgentLimit(s.handleAgentPrefetchBinary))
	s.registerGraphRoutes(mux)
	// Self-monitoring (metrics.db): a node's long-term history is a node
	// read; the control plane's own internals need a full administrator,
	// which the handlers check (server_selfmon_api.go).
	mux.HandleFunc("/api/nodes/history", s.withAuth("node:read", s.handleNodeHistory))
	mux.HandleFunc("/api/system/health", s.withAuth("", s.handleSystemHealth))
	mux.HandleFunc("/api/system/series", s.withAuth("", s.handleSystemSeries))
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/api/version", s.handleVersion)
	// Public on purpose: it is an updater for a node that already runs the
	// agent, so it neither takes a credential nor hands one out.
	mux.HandleFunc(agentInstallScriptPath, s.handleAgentInstallScript)
	// Public on purpose as well: the lattice-knock client for operators whose
	// network cannot reach GitHub. No credential goes in or comes out.
	mux.HandleFunc(knockToolPathPrefix, s.handleKnockTool)
	mux.HandleFunc(agentInstallerPath, s.handleAgentInstaller)
	// Public on purpose too: the icons a Bark push shows, fetched without a
	// session (notify_icons.go). notifyIconsFirst also catches the paths the
	// mux would redirect.
	mux.HandleFunc(notifyIconPathPrefix, s.handleNotifyIcon)
	mux.Handle("/", s.staticHandler())
	return s.withRequestID(s.withRequestLog(s.securityHeaders(s.notifyIconsFirst(mux)), mux.groups))
}

// Close sends the alerts still queued for the next sweep, stops
// runtime-owned subprocesses and waits for their transports to be reaped,
// stops the outbox drainer after one last pass over what is due, and waits
// for notification deliveries already running, all within ctx, before the
// server process exits. A delivery waiting on a retry stays in the outbox and
// is redriven at the next start.
func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.sendOwedAlerts(s.now())
	// The link audit flushers stop first, so none of them writes after the
	// final flush below or after the store closes. Then the open hour's
	// link fetch counts and any folded refusals are written, and a
	// first-seen audit already handed to its goroutine lands too.
	// The latency probe sweep stops with them: a sync already running
	// finishes, and none starts after Close returns.
	s.shareFlushStopOnce.Do(func() {
		if s.shareFlushStop != nil {
			close(s.shareFlushStop)
		}
	})
	s.latencySyncStopOnce.Do(func() {
		if s.latencySyncStop != nil {
			close(s.latencySyncStop)
		}
	})
	waitWithin := func(wg *sync.WaitGroup) {
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	waitWithin(&s.shareFlushers)
	waitWithin(&s.latencySyncLoops)
	// The self-monitor writes the minute it was collecting, so a restart
	// loses no more than the seconds since that write.
	s.selfmon.close(ctx, s.selfmonStarted)
	s.flushShareFetchStats(s.now(), true)
	s.flushShareRefusalAudit(s.now())
	waitWithin(&s.shareFetchAudits)
	// Scheduled plugin runs are cancelled and waited for before the plugin
	// runtime closes under them.
	s.stopPluginTaskScheduler(ctx)
	// Sub-Store S0 catalogue lane: stop the depends_on asks before the
	// runtime they call (share_fleet_depends.go).
	s.substoreCatalogue.deps.close(ctx)
	var err error
	if s.pluginRuntime != nil {
		err = s.pluginRuntime.Close(ctx)
	}
	s.stopNotifyOutbox()
	s.drainNotifyOutboxForShutdown()
	if left := s.notifyDeliveries.wait(ctx); left > 0 {
		s.logger.Printf("notify: %d deliveries still running at shutdown", left)
	}
	return err
}

func (s *Server) ensureAdmin(username, password string) error {
	if s.store.UserCount() > 0 {
		return nil
	}
	username, err := normalizeBootstrapUsername(username)
	if err != nil {
		return err
	}
	if password == "" {
		generated, err := auth.NewRandomToken(24)
		if err != nil {
			return err
		}
		password = generated
		s.logger.Printf("bootstrap admin username: %s", username)
		s.logger.Printf("bootstrap admin password: %s", generated)
	}
	hash, err := auth.HashSecret(password)
	if err != nil {
		return err
	}
	return s.store.UpsertUser(model.User{
		ID:           "user_admin",
		Username:     username,
		PasswordHash: hash,
		Scopes:       []string{"*"},
		CreatedAt:    time.Now().UTC(),
	})
}

func normalizeBootstrapUsername(username string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	if len(username) > 128 {
		return "", errors.New("admin username must be at most 128 characters")
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("admin username must not contain control characters")
		}
	}
	return username, nil
}

func normalizeBuildInfo(info BuildInfo) BuildInfo {
	if info.ServerVersion == "" {
		info.ServerVersion = "dev"
	}
	if info.ServerCommit == "" {
		info.ServerCommit = "unknown"
	}
	if info.ServerDate == "" {
		info.ServerDate = "unknown"
	}
	if info.DashboardRef == "" {
		info.DashboardRef = "unknown"
	}
	return info
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, s.build)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.metricsToken == "" {
		http.NotFound(w, r)
		return
	}
	if !constantTokenEqual(bearerToken(r), s.metricsToken) {
		writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, telemetry.Prometheus())
}

func constantTokenEqual(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	status := "ok"
	code := http.StatusOK
	checks := map[string]string{}
	if err := s.store.ReadyCheck(); err != nil {
		status = "error"
		code = http.StatusServiceUnavailable
		checks["store"] = err.Error()
	} else {
		checks["store"] = "ok"
	}
	// Readiness reports what the last chain walk found. It used to run its own,
	// which meant every probe read the whole append-only log, holding the store
	// lock for six seconds on a million records. The walk now happens on a
	// timer; a probe that outran it, or a verifier that has stopped running,
	// says so instead of reporting a stale "ok".
	if walCheck, ok := s.auditWALReadiness(s.now()); !ok {
		status = "error"
		code = http.StatusServiceUnavailable
		checks["audit_wal"] = walCheck
	} else {
		checks["audit_wal"] = walCheck
	}
	writeJSON(w, code, map[string]any{"status": status, "checks": checks})
}

// auditWALReadiness turns the last chain walk into a readiness line, and says
// whether it counts as ready.
func (s *Server) auditWALReadiness(now time.Time) (string, bool) {
	last, ok := s.store.LastAuditWALVerification()
	if !ok {
		return "never verified", false
	}
	if !last.Enabled {
		return "disabled", true
	}
	if !last.OK {
		return last.Err, false
	}
	age := now.Sub(last.At)
	if age < 0 {
		// The record is stamped from the wall clock and the caller may be a
		// test clock or a machine mid-adjustment. A negative age is not a
		// finding; reporting "verified -3h ago" would be.
		age = 0
	}
	if age >= auditWALVerifyStaleAfter {
		// A verifier that has stopped is indistinguishable from a healthy one
		// unless the age is checked, and "ok" from a dead check is worse than
		// no check at all.
		return fmt.Sprintf("stale: last verified %s ago", age.Round(time.Second)), false
	}
	return fmt.Sprintf("ok (verified %s ago, %d records)", age.Round(time.Second), last.Count), true
}

func (s *Server) staticHandler() http.Handler {
	var fileServer http.Handler
	if s.webFS != nil {
		fileServer = http.FileServer(http.FS(s.webFS))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		host := requestHost(r.Host)
		if record, ok := s.publishingRecordForRequest(originKV, host, r.URL.Path); ok {
			s.serveKVBinding(w, r, record)
			return
		}
		if record, ok := s.publishingRecordForRequest(originStatic, host, r.URL.Path); ok {
			s.serveStaticBinding(w, r, record)
			return
		}
		if s.webFS == nil {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "." || name == "" {
			name = "index.html"
		}
		if _, err := fs.Stat(s.webFS, name); err != nil {
			name = "index.html"
			r.URL.Path = "/"
		}
		w.Header().Set("Cache-Control", staticCacheControl(name))
		fileServer.ServeHTTP(w, r)
	})
}

func staticCacheControl(name string) string {
	switch {
	case name == "index.html" || name == "theme-init.js":
		return "no-cache"
	case strings.HasPrefix(name, "assets/"):
		return "public, max-age=31536000, immutable"
	default:
		return "public, max-age=3600"
	}
}

// withAgentLimit applies per-source rate limiting to the unauthenticated-facing
// agent endpoints so a flood cannot exhaust CPU on token verification.
func (s *Server) withAgentLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		lw := &logResponseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			telemetry.ObserveAgentRequest(r.URL.Path, lw.status, time.Since(start))
		}()
		if !s.agentLimiter.Allow(s.clientIP(r)) {
			writeError(lw, http.StatusTooManyRequests, errors.New("rate limited"))
			return
		}
		next(lw, r)
	}
}

// withSubscriptionLimit applies a dedicated limiter to public subscription URLs.
// They intentionally bypass sessions/CSRF, so rate limiting must happen before
// any credential scan.
func (s *Server) withSubscriptionLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.subLimiter.Allow(s.clientIP(r)) {
			// A 429 here would tell a prober that this path is specially rate
			// limited, which is itself evidence that it exists. The limit still
			// applies; it just refuses in the same voice as everything else.
			// The audit is throttled and written after the answer, so a flood
			// neither buys a durable write per request nor waits on one.
			s.writeSubscriptionDecoy(w)
			s.auditShareRefusal(r, "rate limited", nil)
			return
		}
		next(w, r)
	}
}

func (s *Server) withAuth(scope string, next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.apiLimiter.Allow(s.clientIP(r)) {
			writeError(w, http.StatusTooManyRequests, errors.New("rate limited"))
			return
		}
		p, err := s.principalFromRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		if s.mfaRequiredForPrincipal(p) && !mfaSetupAllowedPath(r.URL.Path) {
			s.recordRequestAudit(r, model.AuditEvent{
				ID:            id.New("audit"),
				ActorID:       p.ActorID,
				Action:        r.Method + " " + r.URL.Path,
				Scope:         "mfa:required",
				Decision:      "deny",
				Reason:        "totp enrollment required",
				CorrelationID: p.CorrelationID,
			})
			writeError(w, http.StatusForbidden, apiError(model.APIErrorMFARequired, "two-factor enrollment required"))
			return
		}
		if scope != "" && !rbac.Allows(p.Principal, scope, r.URL.Query().Get("node_id")) {
			s.recordRequestAudit(r, model.AuditEvent{
				ID:            id.New("audit"),
				ActorID:       p.ActorID,
				TokenID:       p.TokenID,
				Action:        r.Method + " " + r.URL.Path,
				Scope:         scope,
				Decision:      "deny",
				Reason:        "missing scope or server allowlist denied",
				CorrelationID: p.CorrelationID,
			})
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		if !p.viaBearer && unsafeMethod(r.Method) {
			// Constant-time compare so a network attacker cannot recover the CSRF
			// token byte-by-byte via response timing. ConstantTimeCompare returns 0
			// on any length mismatch, so an empty or wrong-length header is rejected.
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Lattice-CSRF")), []byte(p.CSRFToken)) != 1 {
				// A CSRF failure needs a valid session cookie to reach this
				// point, so it cannot be generated anonymously and needs no
				// throttle - but it is exactly the trace of a cross-site
				// attempt against a logged-in operator, so it must be audited.
				s.recordRequestAudit(r, model.AuditEvent{
					ID:       id.New("audit"),
					ActorID:  p.ActorID,
					Action:   r.Method + " " + r.URL.Path,
					Scope:    "csrf",
					Decision: "deny",
					Reason:   "invalid csrf token",
				})
				writeError(w, http.StatusForbidden, errors.New("invalid csrf token"))
				return
			}
		}
		next(w, r, p)
	}
}

func mfaSetupAllowedPath(path string) bool {
	switch path {
	case "/api/me", "/api/logout", "/api/2fa/totp/enroll", "/api/2fa/totp/activate":
		return true
	default:
		return false
	}
}

func (s *Server) mfaRequiredForPrincipal(p principal) bool {
	if !s.requireTOTP || p.viaBearer || p.ActorID == "" {
		return false
	}
	user, ok := s.store.User(p.ActorID)
	return ok && !user.TOTPEnabled
}

func (s *Server) requireNodeScope(w http.ResponseWriter, p principal, scope, nodeID string) bool {
	if rbac.Allows(p.Principal, scope, nodeID) {
		return true
	}
	s.recordAudit(model.AuditEvent{
		ID:            id.New("audit"),
		ActorID:       p.ActorID,
		TokenID:       p.TokenID,
		NodeID:        nodeID,
		Action:        "authorize.node",
		Scope:         scope,
		Decision:      "deny",
		Reason:        "missing scope or server allowlist denied",
		CorrelationID: p.CorrelationID,
	})
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
	return false
}

func (s *Server) requireScope(w http.ResponseWriter, p principal, scope string) bool {
	if rbac.Allows(p.Principal, scope, "") {
		return true
	}
	s.recordAudit(model.AuditEvent{
		ID:            id.New("audit"),
		ActorID:       p.ActorID,
		TokenID:       p.TokenID,
		Action:        "authorize.scope",
		Scope:         scope,
		Decision:      "deny",
		Reason:        "missing scope",
		CorrelationID: p.CorrelationID,
	})
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
	return false
}

func (s *Server) requireAllNodeScopes(w http.ResponseWriter, p principal, scope string, nodeIDs []string) bool {
	if len(nodeIDs) == 0 {
		writeError(w, http.StatusBadRequest, errors.New("at least one node target is required"))
		return false
	}
	for _, nodeID := range nodeIDs {
		if strings.TrimSpace(nodeID) == "" {
			writeError(w, http.StatusBadRequest, errors.New("node target cannot be empty"))
			return false
		}
		if !s.requireNodeScope(w, p, scope, nodeID) {
			return false
		}
	}
	return true
}

// refuseConfinedFleetWrite refuses a node-restricted principal from a write
// whose blast radius is the whole fleet: no node id appears anywhere in the
// request, so rbac.Allows never consults the allowlist, and without this
// refusal the confinement quietly fails to apply on exactly the widest
// writes (multi-operator audit 2026-09-01: capability gates were finding A,
// notification routing B, SSO providers D, group policy definitions E).
// Reads stay open; per-node actions keep their per-node checks. Reports true
// when the request was refused and answered.
func (s *Server) refuseConfinedFleetWrite(w http.ResponseWriter, p principal, action, scope string) bool {
	if !principalHasNodeRestriction(p) {
		return false
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		Action:   action,
		Scope:    scope,
		Decision: "deny",
		Reason:   "fleet-wide write refused for a node-restricted token",
	})
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "this is a fleet-wide change with no node to confine it to; it requires a token without a server allowlist restriction"))
	return true
}

func principalHasNodeRestriction(p principal) bool {
	if len(p.ServerAllowlist) == 0 {
		return false
	}
	for _, nodeID := range p.ServerAllowlist {
		if nodeID == "*" {
			return false
		}
	}
	return true
}

func serverAllowlistSubset(parent, requested []string) bool {
	if len(parent) == 0 {
		return true
	}
	parentSet := map[string]bool{}
	for _, nodeID := range parent {
		if nodeID == "*" {
			return true
		}
		parentSet[nodeID] = true
	}
	if len(requested) == 0 {
		return false
	}
	for _, nodeID := range requested {
		if nodeID == "*" || !parentSet[nodeID] {
			return false
		}
	}
	return true
}

func taskTargetsAllowed(p principal, scope string, nodeIDs []string) bool {
	if len(nodeIDs) == 0 {
		return false
	}
	for _, nodeID := range nodeIDs {
		if !rbac.Allows(p.Principal, scope, nodeID) {
			return false
		}
	}
	return true
}

func (s *Server) principalFromRequest(r *http.Request) (principal, error) {
	if bearer := bearerToken(r); bearer != "" {
		tokenID, secret, ok := auth.SplitToken(bearer)
		if !ok {
			auth.DummyVerify(bearer)
			return principal{}, errors.New("invalid bearer token")
		}
		token, found := s.store.Token(tokenID)
		if !found || !token.RevokedAt.IsZero() {
			auth.DummyVerify(secret)
			return principal{}, errors.New("invalid bearer token")
		}
		if !auth.VerifySecret(token.TokenHash, secret) {
			return principal{}, errors.New("invalid bearer token")
		}
		return principal{
			Principal: rbac.Principal{
				ActorID:         token.ActorID,
				TokenID:         token.ID,
				Scopes:          token.Scopes,
				ServerAllowlist: token.ServerAllowlist,
			},
			CorrelationID: requestIDFromRequest(r),
			viaBearer:     true,
		}, nil
	}
	cookie, err := r.Cookie("lattice_session")
	if err != nil {
		return principal{}, errors.New("missing session")
	}
	session, ok := s.store.Session(cookie.Value)
	if !ok {
		return principal{}, errors.New("session expired")
	}
	user, ok := s.store.User(session.ActorID)
	if !ok {
		return principal{}, errors.New("user not found")
	}
	// Fail closed on a stale session: if the user's security epoch advanced after
	// this session was minted (2FA disable, password change, admin revoke), the
	// session is no longer trustworthy. Treat it as unauthenticated.
	if session.Epoch < user.SecurityEpoch {
		return principal{}, errors.New("session expired")
	}
	return principal{
		Principal: rbac.Principal{
			ActorID: user.ID,
			Scopes:  user.Scopes,
			// Carry the account's node confinement onto the session. Without
			// this the field would be settable and stored and then ignored on
			// every request a human makes, which is worse than not having it:
			// the console would show a confined operator who is not confined.
			ServerAllowlist: user.ServerAllowlist,
		},
		CSRFToken:     session.CSRFToken,
		CorrelationID: requestIDFromRequest(r),
		sessionID:     session.ID,
	}, nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.loginLimiter.Allow(s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many login attempts; slow down"))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	user, ok := s.store.UserByUsername(req.Username)
	if !ok {
		// Spend comparable CPU so response time does not reveal whether the
		// username exists. The per-user brake below is deliberately NOT consulted
		// here: doing so would leak account existence (a known account could be
		// locked out, an unknown one never could) and defeat the timing
		// equalization.
		auth.DummyVerify(req.Password)
		// Credential stuffing across invented usernames must leave a trace;
		// until now this branch returned before any audit call, so the whole
		// campaign was invisible. The attempted name (truncated) is the signal
		// that separates targeted probing from a typo. The known-user deny
		// branch below also records one audit event, so timing parity holds.
		s.auditLoginFailure(r, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "login",
			Decision: "deny",
			Reason:   "unknown username",
			Metadata: map[string]string{"username": auditTruncate(req.Username, 64)},
		})
		writeError(w, http.StatusUnauthorized, errors.New("invalid credentials"))
		return
	}
	// Always perform the verification work (timing parity with the unknown-user
	// path) before consulting the per-account brake.
	passwordOK := auth.VerifySecret(user.PasswordHash, req.Password)
	// Per-account failure brake (keyed on the resolved user id), mirroring the
	// per-user 2FA limiter in intent: an attacker who already targets a known
	// account cannot widen the password-guess budget by rotating source IPs. Only
	// FAILED attempts consume budget, so a legitimate operator's repeated correct
	// logins never erode it. Once the per-account budget is exhausted, the account
	// is locked out and even a correct password is rejected with 429 until the
	// window refills — a wrong-guess flood cannot be rescued by slipping in the
	// right password.
	if s.userLoginLocked(user.ID) {
		s.auditLoginFailure(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login", Decision: "deny", Reason: "per-user login attempt limit exceeded"})
		writeError(w, http.StatusTooManyRequests, errors.New("too many login attempts; slow down"))
		return
	}
	if !passwordOK {
		// The per-account lockout counter must advance on every failure; only
		// the audit write is throttled.
		s.recordUserLoginFailure(user.ID)
		s.auditLoginFailure(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login", Decision: "deny", Reason: "invalid credentials"})
		writeError(w, http.StatusUnauthorized, errors.New("invalid credentials"))
		return
	}
	if user.TOTPEnabled {
		s.issueTOTPChallenge(w, r, user)
		return
	}
	s.issueSession(w, r, user)
}

const (
	// userLoginFailBurst is the per-account failed-password budget before lockout.
	userLoginFailBurst = 5.0
	// userLoginFailRefill is the sustained refill rate (failures forgiven per
	// second) — 5 per minute, matching the per-IP login limiter, so a brief flurry
	// of typos clears quickly while a sustained guessing flood stays locked.
	userLoginFailRefill = 5.0 / 60.0
)

// loginFailBucket is a leaky token bucket counting recent FAILED password
// attempts for one account. failures rises by 1 per failure and leaks back
// toward zero at userLoginFailRefill; the account is locked while failures would
// exceed userLoginFailBurst.
type loginFailBucket struct {
	failures float64
	last     time.Time
}

// userLoginLocked reports whether the account is currently locked out due to too
// many recent failed password attempts. It is non-consuming: a successful login
// never erodes the budget, so a legitimate operator is unaffected.
func (s *Server) userLoginLocked(userID string) bool {
	now := s.now()
	s.userLoginFailMu.Lock()
	defer s.userLoginFailMu.Unlock()
	b := s.userLoginFail[userID]
	if b == nil {
		return false
	}
	leakBucketLocked(b, now)
	if b.failures <= 0 {
		delete(s.userLoginFail, userID)
		return false
	}
	// Locked once the accumulated failures have reached the burst budget. A
	// further failure would push strictly past it.
	return b.failures >= userLoginFailBurst
}

// recordUserLoginFailure charges one failed password attempt against the account.
func (s *Server) recordUserLoginFailure(userID string) {
	now := s.now()
	s.userLoginFailMu.Lock()
	defer s.userLoginFailMu.Unlock()
	b := s.userLoginFail[userID]
	if b == nil {
		b = &loginFailBucket{last: now}
		s.userLoginFail[userID] = b
	}
	leakBucketLocked(b, now)
	b.failures++
	// Cap so a long flood cannot build an unboundedly long lockout tail.
	if b.failures > userLoginFailBurst {
		b.failures = userLoginFailBurst
	}
}

// leakBucketLocked drains a bucket toward zero based on elapsed time. Caller holds
// the mutex.
func leakBucketLocked(b *loginFailBucket, now time.Time) {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.failures -= elapsed * userLoginFailRefill
		if b.failures < 0 {
			b.failures = 0
		}
		b.last = now
	}
}

const totpIssuer = "Lattice"

// startSession creates a session, persists it, sets the session cookie, and
// audits the login under the given action. Shared by password/2FA login (which
// then returns JSON) and OIDC login (which then redirects).
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user model.User, action string) (auth.Session, error) {
	return s.startSessionAudited(w, r, user, model.AuditEvent{Action: action})
}

// startSessionAudited is startSession with the login audit spelled out: ev
// names the action and may carry a reason and metadata; the event's id, actor
// and allow decision are filled in here, and it is recorded only once the
// session exists.
func (s *Server) startSessionAudited(w http.ResponseWriter, r *http.Request, user model.User, ev model.AuditEvent) (auth.Session, error) {
	session, err := auth.NewSession(user.ID, 12*time.Hour)
	if err != nil {
		return auth.Session{}, err
	}
	// Stamp the session with the user's current security epoch. A later
	// privilege-reducing event (2FA disable, password change, admin revoke) bumps
	// the user's epoch, and principalFromRequest then rejects this now-stale
	// session, invalidating it without enumerating session ids.
	session.Epoch = user.SecurityEpoch
	if err := s.store.PutSession(session); err != nil {
		return auth.Session{}, err
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure over direct TLS; behind a TLS proxy it follows -secure-cookies
		Name:     "lattice_session",
		Value:    session.ID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.cookieSecure(r),
		Expires:  session.ExpiresAt,
	})
	ev.ID, ev.ActorID, ev.Decision = id.New("audit"), user.ID, "allow"
	s.recordRequestAudit(r, ev)
	return session, nil
}

// issueSession completes an API login: starts a session and returns the CSRF
// token. Shared by password login and post-2FA login.
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, user model.User) {
	session, err := s.startSession(w, r, user, "login")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf_token":           session.CSRFToken,
		"actor_id":             user.ID,
		"mfa_required":         s.requireTOTP && !user.TOTPEnabled,
		"totp_policy_required": s.requireTOTP,
	})
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if p.viaBearer {
		writeError(w, http.StatusForbidden, errors.New("password changes require an interactive session"))
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, apiError(model.APIErrorBadRequest, "current_password and new_password are required"))
		return
	}
	user, ok := s.store.User(p.ActorID)
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("unknown user"))
		return
	}
	if s.userLoginLocked(user.ID) {
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "auth.password.change", Decision: "deny", Reason: "per-user password attempt limit exceeded"})
		writeError(w, http.StatusTooManyRequests, errors.New("too many password attempts; slow down"))
		return
	}
	if !auth.VerifySecret(user.PasswordHash, req.CurrentPassword) {
		s.recordUserLoginFailure(user.ID)
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "auth.password.change", Decision: "deny", Reason: "invalid current password"})
		writeError(w, http.StatusUnauthorized, errors.New("invalid current password"))
		return
	}
	if auth.VerifySecret(user.PasswordHash, req.NewPassword) {
		writeError(w, http.StatusBadRequest, apiError(model.APIErrorBadRequest, "new password must differ from the current password"))
		return
	}
	hash, err := auth.HashSecret(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, apiError(model.APIErrorBadRequest, err.Error()))
		return
	}
	user.PasswordHash = hash
	user.SecurityEpoch++
	if err := s.store.UpsertUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "auth.password.change", Decision: "allow"})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// issueTOTPChallenge gates a 2FA-enabled user: it stores a short-lived, IP-bound,
// single-use challenge and asks the client to complete the second factor instead
// of issuing a session.
func (s *Server) issueTOTPChallenge(w http.ResponseWriter, r *http.Request, user model.User) {
	challenge, err := auth.NewTOTPChallenge(user.ID, s.clientIP(r), 5*time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.store.PutTOTPChallenge(challenge); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login.totp_required", Decision: "observe"})
	writeJSON(w, http.StatusOK, map[string]any{"totp_required": true, "challenge_id": challenge.ID})
}

// handleLoginTOTP completes a login for a 2FA user by validating a TOTP code or a
// single-use recovery code against the pending challenge, then issuing a session.
// GET is the read-only companion for the post-SSO challenge (see
// handlePendingSSOSecondFactor).
func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.handlePendingSSOSecondFactor(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		s.handleCancelPendingSSOSecondFactor(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.loginLimiter.Allow(s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many login attempts; slow down"))
		return
	}
	var req struct {
		ChallengeID  string `json:"challenge_id"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	challenge, ok := s.store.TOTPChallenge(req.ChallengeID)
	if !ok || challenge.ClientIP != s.clientIP(r) {
		writeError(w, http.StatusUnauthorized, errors.New("invalid or expired challenge"))
		return
	}
	// A challenge the SSO→2FA continuation issued is answered only by the
	// browser that completed SSO: its cookie must carry this challenge id and
	// the binding secret the callback set (ssoChallengeFromCookie). The id
	// alone travels in the redirect URL and is not enough. A password-path
	// challenge has no cookie and ignores a stale one. [C14]
	ssoBrowser := false
	if challenge.SSOProviderID != "" {
		held, ok := s.ssoChallengeFromCookie(r)
		if !ok || subtle.ConstantTimeCompare([]byte(held.ID), []byte(challenge.ID)) != 1 {
			writeError(w, http.StatusUnauthorized, errors.New("invalid or expired challenge"))
			return
		}
		ssoBrowser = true
	}
	user, ok := s.store.User(challenge.UserID)
	if !ok || !user.TOTPEnabled {
		writeError(w, http.StatusUnauthorized, errors.New("invalid or expired challenge"))
		return
	}
	if challenge.Attempts >= maxTOTPChallengeAttempts {
		_ = s.store.ConsumeTOTPChallenge(challenge.ID)
		writeError(w, http.StatusTooManyRequests, errors.New("too many attempts; restart login"))
		return
	}
	authed, usedRecovery := false, false
	if req.Code != "" {
		if step, ok := auth.ValidateTOTPStep(user.TOTPSecret, req.Code, s.now()); ok {
			// Single-use: the matched step must be strictly newer than the highest
			// step already accepted for this user. AdvanceTOTPStep performs the
			// compare-and-set atomically under the store lock, so a replay of the
			// same code (or a concurrent duplicate submission) is rejected as an
			// invalid second factor. Recovery codes are handled separately below and
			// are unaffected.
			advanced, err := s.store.AdvanceTOTPStep(user.ID, step)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			authed = advanced
		}
	} else if req.RecoveryCode != "" {
		consumed, err := s.store.ConsumeRecoveryCode(user.ID, req.RecoveryCode)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		authed, usedRecovery = consumed, consumed
	}
	if !authed {
		// Throttle failed second factors PER USER (keyed on the user id, not the
		// source IP) so an attacker who already holds the password cannot widen the
		// guess budget by rotating IPs. The failed attempt also counts against the
		// challenge, which is burned at the per-challenge cap.
		_ = s.store.FailTOTPChallenge(challenge.ID, maxTOTPChallengeAttempts)
		if !s.totpLimiter.Allow("totp:" + user.ID) {
			_ = s.store.ConsumeTOTPChallenge(challenge.ID)
			s.emitNotify("🔐 2FA attempt limit", fmt.Sprintf("user %s hit the 2FA attempt limit (last attempt from %s)", user.Username, s.clientIP(r)))
			s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login.totp", Decision: "deny", Reason: "2fa attempt limit exceeded"})
			writeError(w, http.StatusTooManyRequests, errors.New("too many 2fa attempts; restart login"))
			return
		}
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login.totp", Decision: "deny", Reason: "invalid second factor"})
		writeError(w, http.StatusUnauthorized, errors.New("invalid second factor"))
		return
	}
	if err := s.store.ConsumeTOTPChallenge(challenge.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if usedRecovery {
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: user.ID, Action: "login.totp.recovery_used", Decision: "allow"})
	}
	// A recovery code finishes the sign-in but confirms no provider link: it
	// is a static, single-use fallback, and the trust a provider may later
	// stand in for is the authenticator itself.
	if ssoBrowser && !usedRecovery {
		s.confirmSSOSecondFactor(r, challenge, user)
	}
	s.clearTOTPChallengeCookie(w, r)
	s.issueSession(w, r, user)
}

// handle2FAEnroll begins TOTP enrollment for the current operator: it mints a
// secret and recovery codes (shown once) but leaves 2FA inactive until a code is
// verified via activate. Restricted to interactive sessions (not PAT bearers).
func (s *Server) handle2FAEnroll(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if p.viaBearer {
		writeError(w, http.StatusForbidden, errors.New("2fa management requires an interactive session"))
		return
	}
	user, ok := s.store.User(p.ActorID)
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("unknown user"))
		return
	}
	if user.TOTPEnabled {
		writeError(w, http.StatusConflict, errors.New("2fa already enabled; disable it first"))
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	recovery, err := auth.GenerateRecoveryCodes(10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	hashes := make([]string, 0, len(recovery))
	for _, c := range recovery {
		hashes = append(hashes, auth.HashRecoveryCode(c))
	}
	user.TOTPSecret = secret
	user.RecoveryCodeHashes = hashes
	user.TOTPEnabled = false
	if err := s.store.UpsertUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "2fa.enroll", Decision: "observe"})
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":         secret,
		"otpauth_uri":    auth.OTPAuthURI(totpIssuer, user.Username, secret),
		"recovery_codes": recovery,
	})
}

// handle2FAActivate verifies the first TOTP code and turns 2FA on.
func (s *Server) handle2FAActivate(w http.ResponseWriter, r *http.Request, p principal) {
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
	if user.TOTPSecret == "" {
		writeError(w, http.StatusBadRequest, errors.New("no pending enrollment; call enroll first"))
		return
	}
	if !auth.ValidateTOTP(user.TOTPSecret, req.Code, time.Now().UTC()) {
		writeError(w, http.StatusUnauthorized, errors.New("invalid code"))
		return
	}
	user.TOTPEnabled = true
	if err := s.store.UpsertUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "2fa.activate", Decision: "allow"})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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
	verified := auth.ValidateTOTP(user.TOTPSecret, req.Code, time.Now().UTC())
	if !verified {
		consumed, err := s.store.ConsumeRecoveryCode(user.ID, req.Code)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		verified = consumed
	}
	if !verified {
		writeError(w, http.StatusUnauthorized, errors.New("invalid code"))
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

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, p principal) {
	if p.sessionID != "" {
		if err := s.store.DeleteSession(p.sessionID); err != nil {
			s.logger.Printf("logout: delete session: %v", err)
		}
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "logout", Decision: "allow"})
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure over direct TLS; behind a TLS proxy it follows -secure-cookies
		Name:     "lattice_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.cookieSecure(r),
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, p principal) {
	totpEnabled := false
	mfaRequired := false
	username := ""
	if u, ok := s.store.User(p.ActorID); ok {
		totpEnabled = u.TOTPEnabled
		mfaRequired = !p.viaBearer && s.requireTOTP && !u.TOTPEnabled
		username = u.Username
	}
	serverAllowlist := append([]string{}, p.ServerAllowlist...)
	writeJSON(w, http.StatusOK, map[string]any{
		"actor_id":             p.ActorID,
		"username":             username,
		"token_id":             p.TokenID,
		"scopes":               p.Scopes,
		"server_allowlist":     serverAllowlist,
		"csrf_token":           p.CSRFToken,
		"totp_enabled":         totpEnabled,
		"mfa_required":         mfaRequired,
		"totp_policy_required": s.requireTOTP,
	})
}

type nodeView struct {
	ID                  string               `json:"id"`
	LatticeIdentityUUID string               `json:"lattice_identity_uuid,omitempty"`
	Name                string               `json:"name"`
	Comment             string               `json:"comment,omitempty"`
	Tags                []string             `json:"tags"`
	Role                string               `json:"role"`
	Inventory           *model.NodeInventory `json:"inventory,omitempty"`
	WireGuardIP         string               `json:"wireguard_ip"`
	WireGuardPublicKey  string               `json:"wireguard_public_key,omitempty"`
	WireGuardEndpoint   string               `json:"wireguard_endpoint,omitempty"`
	WireGuardPort       int                  `json:"wireguard_port,omitempty"`
	PublicIP            string               `json:"public_ip"`
	PublicIPv6          string               `json:"public_ipv6,omitempty"`
	InternalIP          string               `json:"internal_ip,omitempty"`
	InternalIPv6        string               `json:"internal_ipv6,omitempty"`
	AgentVersion        string               `json:"agent_version"`
	Online              bool                 `json:"online"`
	// Reachability distinguishes a node that stopped reporting from one that
	// never has. Online stays for existing consumers; both are derived from the
	// same fields at view time, so they cannot disagree.
	Reachability string `json:"reachability"`
	// Status is the one word every console surface renders for this node, with
	// the instant it entered that state and one sentence saying why. The rule
	// lives in node_status.go; Online and Reachability stay for consumers that
	// have not moved and are derived from the same fields.
	Status               string                   `json:"status"`
	StatusSince          time.Time                `json:"status_since,omitzero"`
	StatusReason         string                   `json:"status_reason"`
	Disabled             bool                     `json:"disabled,omitempty"`
	AgentSourceAllowlist []string                 `json:"agent_source_allowlist,omitempty"`
	TokenLastUsedAt      time.Time                `json:"token_last_used_at,omitzero"`
	LastSeen             time.Time                `json:"last_seen,omitzero"`
	Metrics              model.Metrics            `json:"metrics"`
	HostFacts            model.HostFacts          `json:"host_facts"`
	Geo                  *model.NodeGeo           `json:"geo,omitempty"`
	AgentDebug           model.AgentDebugPolicy   `json:"agent_debug"`
	AgentLaunch          *model.AgentLaunchConfig `json:"agent_launch,omitempty"`
	AgentRuntime         *agentRuntimeConfig      `json:"agent_runtime,omitempty"`
	LoopHealth           *agentLoopHealthView     `json:"loop_health,omitempty"`
	IPConfig             *model.NodeIPConfig      `json:"ip_config,omitempty"`
	GroupIDs             []string                 `json:"group_ids,omitempty"`
	// ProbeMethods are the monitor kinds the node's agent runs: what it
	// reported, or tcp and http for an agent that reports nothing.
	// ProbeRefusals are the kinds its host refuses, with why.
	ProbeMethods  []string          `json:"probe_methods"`
	ProbeRefusals map[string]string `json:"probe_refusals,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
}

type agentRuntimeConfig struct {
	AllowExec             bool      `json:"allow_exec"`
	AllowRootExec         bool      `json:"allow_root_exec"`
	NoExec                bool      `json:"no_exec"`
	AllowTerminal         bool      `json:"allow_terminal"`
	TerminalTransport     string    `json:"terminal_transport,omitempty"`
	TaskSandbox           string    `json:"task_sandbox,omitempty"`
	TaskSandboxFeatures   []string  `json:"task_sandbox_features,omitempty"`
	TaskSandboxWarning    string    `json:"task_sandbox_warning,omitempty"`
	SSHAlerts             bool      `json:"ssh_alerts"`
	SingBoxDiscover       bool      `json:"singbox_discover"`
	SingBoxBin            string    `json:"singbox_bin,omitempty"`
	ProxyUsageFile        string    `json:"proxy_usage_file,omitempty"`
	ProxyUsageURL         string    `json:"proxy_usage_url,omitempty"`
	ProxyUsageXrayAPI     string    `json:"proxy_usage_xray_api,omitempty"`
	ProxyUsageXrayBin     string    `json:"proxy_usage_xray_bin,omitempty"`
	ProxyUsageXrayPattern string    `json:"proxy_usage_xray_pattern,omitempty"`
	SingBoxStatsAPI       string    `json:"singbox_stats_api,omitempty"`
	ReportedAt            time.Time `json:"reported_at,omitzero"`
}

func (s *Server) toNodeView(n model.Node) nodeView {
	now := s.now()
	st := s.nodeStatusFor(n, now)
	return nodeView{
		Status: st.Status, StatusSince: st.Since, StatusReason: st.Reason,
		ID: n.ID, LatticeIdentityUUID: n.LatticeIdentityUUID, Name: n.Name, Comment: n.Comment, Tags: n.Tags, Role: n.Role, Inventory: n.Inventory,
		WireGuardIP: n.WireGuardIP, WireGuardPublicKey: n.WireGuardPublicKey,
		WireGuardEndpoint: n.WireGuardEndpoint, WireGuardPort: n.WireGuardPort,
		PublicIP: n.PublicIP, PublicIPv6: n.PublicIPv6, InternalIP: n.InternalIP, InternalIPv6: n.InternalIPv6, AgentVersion: n.AgentVersion,
		Online: n.Online, Reachability: nodeReachability(n), Disabled: n.Disabled, AgentSourceAllowlist: append([]string(nil), n.AgentSourceAllowlist...), TokenLastUsedAt: n.TokenLastUsedAt, LastSeen: n.LastSeen, Metrics: n.Metrics,
		HostFacts: n.HostFacts, Geo: n.Geo, AgentDebug: n.AgentDebug, AgentLaunch: n.AgentLaunch, AgentRuntime: s.agentRuntimeSnapshot(n.ID), LoopHealth: s.agentLoopHealthViewFor(n.ID, now), IPConfig: redactNodeIPConfig(n.IPConfig), GroupIDs: n.GroupIDs, CreatedAt: n.CreatedAt,
		ProbeMethods: model.EffectiveProbeMethods(n.ProbeMethods), ProbeRefusals: n.ProbeRefusals,
	}
}

// maxProbeRefusals bounds the refusals one agent may report: one per kind.
const maxProbeRefusals = 8

// normalizeProbeFacts keeps what an agent reported about the kinds it runs
// (design 29 M2a): known kinds, once each and sorted, and refusals of known
// kinds the agent does not also claim to run, each with a reason code.
// Anything else is dropped rather than refused: the report is the agent's
// own telemetry, and a newer agent may name a kind this server does not
// know.
func normalizeProbeFacts(methods []string, refusals map[string]string) ([]string, map[string]string) {
	methods = model.NormalizeProbeMethods(methods)
	var out map[string]string
	for kind, reason := range refusals {
		kind, reason = strings.TrimSpace(kind), strings.TrimSpace(reason)
		if !model.KnownProbeMethod(kind) || slices.Contains(methods, kind) || !probeReasonPattern.MatchString(reason) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		if len(out) < maxProbeRefusals {
			out[kind] = reason
		}
	}
	return methods, out
}

// probeReasonPattern is the shape of a reason code, as results carry them.
var probeReasonPattern = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func ensureNodeIdentityUUIDInPlace(n *model.Node) error {
	if strings.TrimSpace(n.LatticeIdentityUUID) != "" {
		n.LatticeIdentityUUID = strings.TrimSpace(n.LatticeIdentityUUID)
		return nil
	}
	uuid, err := newProxyUUID()
	if err != nil {
		return err
	}
	n.LatticeIdentityUUID = uuid
	return nil
}

func (s *Server) ensureNodeIdentityUUID(nodeID string) (string, error) {
	n, ok := s.store.Node(nodeID)
	if !ok {
		return "", fmt.Errorf("node %q not found", nodeID)
	}
	if existing := strings.TrimSpace(n.LatticeIdentityUUID); existing != "" {
		return existing, nil
	}
	if err := ensureNodeIdentityUUIDInPlace(&n); err != nil {
		return "", err
	}
	if err := s.upsertGraphNode(n); err != nil {
		return "", err
	}
	s.invalidateLineReadModel()
	return n.LatticeIdentityUUID, nil
}

// taskExecContext snapshots the agent posture to pin against one result.
// Returns nil when the node has not reported a posture, so a missing context
// stays distinguishable from a reported unprivileged one - guessing here would
// recreate the ambiguity this is meant to remove.
func (s *Server) taskExecContext(taskID, nodeID string) *store.TaskExecContext {
	runtime := s.agentRuntimeSnapshot(nodeID)
	if runtime == nil || runtime.ReportedAt.IsZero() {
		return nil
	}
	ctx := store.TaskExecContext{
		TaskID:       taskID,
		NodeID:       nodeID,
		Sandbox:      runtime.TaskSandbox,
		RootExec:     runtime.AllowRootExec,
		ExecDisabled: runtime.NoExec || !runtime.AllowExec,
		ReportedAt:   runtime.ReportedAt,
		RecordedAt:   s.now(),
	}
	for _, feature := range runtime.TaskSandboxFeatures {
		if feature == "non-root-agent" {
			ctx.NonRoot = true
			break
		}
	}
	return &ctx
}

func (s *Server) agentRuntimeSnapshot(nodeID string) *agentRuntimeConfig {
	s.agentRuntimeMu.RLock()
	defer s.agentRuntimeMu.RUnlock()
	if runtime, ok := s.agentRuntime[nodeID]; ok {
		cp := runtime
		return &cp
	}
	return nil
}

func (s *Server) replaceAgentCapabilities(nodeID string, capabilities []string) {
	_ = s.withSubscriptionGraphWriteErr(vpnCorePluginID, func() error {
		s.replaceAgentCapabilitiesUnlocked(nodeID, capabilities)
		return nil
	})
}

func (s *Server) replaceAgentCapabilitiesUnlocked(nodeID string, capabilities []string) {
	known := make(map[string]struct{}, 3)
	for _, capability := range capabilities {
		switch strings.TrimSpace(capability) {
		case netGuardManagedSHACapability:
			known[netGuardManagedSHACapability] = struct{}{}
		case lineChainDurableCapability:
			known[lineChainDurableCapability] = struct{}{}
		case singBoxUserDelByNameCapability:
			known[singBoxUserDelByNameCapability] = struct{}{}
		case witnessCapability:
			known[witnessCapability] = struct{}{}
		}
	}
	s.agentCapabilitiesMu.Lock()
	defer s.agentCapabilitiesMu.Unlock()
	if s.agentCapabilities == nil {
		s.agentCapabilities = make(map[string]map[string]struct{})
	}
	if len(known) == 0 {
		delete(s.agentCapabilities, nodeID)
		return
	}
	s.agentCapabilities[nodeID] = known
}

func (s *Server) agentHasCapability(nodeID, capability string) bool {
	s.agentCapabilitiesMu.RLock()
	defer s.agentCapabilitiesMu.RUnlock()
	_, ok := s.agentCapabilities[nodeID][capability]
	return ok
}

func normalizeNodeTags(tags []string) []string {
	cleaned := []string{}
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		cleaned = append(cleaned, tag)
	}
	sort.Strings(cleaned)
	return cleaned
}

// normalizeNodeInventory validates and canonicalizes operator-registered node
// inventory metadata. Quality/Notes are trimmed; over-long values and a
// PurityPercent outside 0-100 are rejected. If every field is empty/nil after
// trimming it returns (nil, nil) so an empty object clears the stored inventory
// rather than persisting a hollow record. Returned pointers never alias the
// input.
func normalizeNodeInventory(inv *model.NodeInventory) (*model.NodeInventory, error) {
	if inv == nil {
		return nil, nil
	}
	out := model.NodeInventory{
		Quality: strings.TrimSpace(inv.Quality),
		Notes:   strings.TrimSpace(inv.Notes),
	}
	if len(out.Quality) > maxNodeInventoryQualityLen {
		return nil, fmt.Errorf("inventory.quality must be at most %d characters", maxNodeInventoryQualityLen)
	}
	if len(out.Notes) > maxNodeInventoryNotesLen {
		return nil, fmt.Errorf("inventory.notes must be at most %d characters", maxNodeInventoryNotesLen)
	}
	if inv.PurityPercent != nil {
		p := *inv.PurityPercent
		if p < 0 || p > 100 {
			return nil, fmt.Errorf("inventory.purity_percent must be between 0 and 100")
		}
		out.PurityPercent = &p
	}
	if out.PurityPercent == nil && out.Quality == "" && out.Notes == "" {
		return nil, nil
	}
	return &out, nil
}

func normalizeAgentSourceAllowlist(values []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		normalized := ""
		if strings.Contains(value, "/") {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("invalid agent_source_allowlist entry %q", value)
			}
			normalized = prefix.Masked().String()
		} else {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, fmt.Errorf("invalid agent_source_allowlist entry %q", value)
			}
			normalized = addr.Unmap().String()
		}
		if seen[normalized] {
			continue
		}
		if len(out) >= maxAgentSourceAllowlistEntries {
			return nil, fmt.Errorf("agent_source_allowlist must contain at most %d entries", maxAgentSourceAllowlistEntries)
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	sort.Strings(out)
	return out, nil
}

func agentSourceAllowed(allowlist []string, source string) bool {
	if len(allowlist) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(source))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range allowlist {
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err == nil && prefix.Contains(addr) {
				return true
			}
			continue
		}
		allowed, err := netip.ParseAddr(entry)
		if err == nil && allowed.Unmap() == addr {
			return true
		}
	}
	return false
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	nodes := s.store.Nodes()
	// Resolve group membership once so each node view carries its group_ids
	// (server-computed; never client-authored). Groups are display-layer here.
	resolvedGroups := groups.ResolveAll(s.store.Groups(), nodes)
	views := make([]nodeView, 0, len(nodes))
	for _, n := range nodes {
		if rbac.Allows(p.Principal, "node:read", n.ID) {
			n.GroupIDs = groups.GroupIDsForNode(n.ID, resolvedGroups)
			views = append(views, s.toNodeView(n))
		}
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleEnrollNode(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID               string                  `json:"node_id"`
		Name                 string                  `json:"name"`
		Comment              string                  `json:"comment"`
		Tags                 []string                `json:"tags"`
		Role                 string                  `json:"role"`
		WireGuardIP          string                  `json:"wireguard_ip"`
		AgentSourceAllowlist []string                `json:"agent_source_allowlist"`
		Inventory            *model.NodeInventory    `json:"inventory"`
		AgentLaunch          model.AgentLaunchConfig `json:"agent_launch"`
		// GroupIDs assigns the freshly enrolled node into one or more existing
		// groups by appending it to each group's explicit Members (the canonical
		// membership). It is optional and idempotent; unknown group ids are
		// rejected before the node is created so enrollment has no partial effect.
		GroupIDs []string `json:"group_ids"`
		// AllowDuplicateName enrolls a second node under a name that is already
		// in use. It exists so the refusal below is a speed bump for the common
		// mistake rather than a wall, and it is recorded in the audit trail.
		AllowDuplicateName bool `json:"allow_duplicate_name"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.NodeID == "" {
		req.NodeID = id.New("node")
	}
	// The underscore namespace belongs to the control plane: a node enrolled
	// as "_server" would write its own flaps over the server's start and
	// stop marks and turn the whole fleet's history unknown.
	if store.ReservedNodeID(req.NodeID) {
		writeError(w, http.StatusBadRequest, fmt.Errorf("node id %q is reserved", req.NodeID))
		return
	}
	// Validate group assignments up front (before any mutation) so a bad group id
	// rejects the whole enroll rather than leaving an orphaned node behind.
	//
	// group_ids appends the enrolled node to each group's explicit Members,
	// which is the same canonical membership write handleGroupMembers guards.
	// This route is gated on node:admin, so it used to perform that write with
	// no group:admin at all: a node:admin holder joined its own node to
	// whatever policy a group carried. The unknown-group 400 below was also a
	// group existence oracle for a caller with no group:read, which is why the
	// scope check comes first and the lookup second.
	enrollGroupIDs := make([]string, 0, len(req.GroupIDs))
	if len(req.GroupIDs) > 0 {
		if !s.requireScope(w, p, "group:admin") {
			return
		}
		seen := make(map[string]bool, len(req.GroupIDs))
		for _, gid := range req.GroupIDs {
			gid = strings.TrimSpace(gid)
			if gid == "" || seen[gid] {
				continue
			}
			group, ok := s.store.Group(gid)
			if !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("group %q not found", gid))
				return
			}
			// Reach, not just scope: joining a group makes the new node a
			// concrete member of whatever policy that group carries, alongside
			// members the caller may not administer. The same refusal
			// handleGroupMembers writes for the same reason.
			if !s.requireReadableNodes(w, p, "group:admin", "this group assignment", group.Members) {
				return
			}
			seen[gid] = true
			enrollGroupIDs = append(enrollGroupIDs, gid)
		}
	}
	// withAuth's allowlist check keys on the ?node_id query param, which this POST
	// does not carry, so a RESTRICTED node:admin token (one with a non-empty
	// ServerAllowlist) would otherwise short-circuit past confinement and mint an
	// enroll token for ANY node id. Bind the enrolled node id to the principal's
	// allowlist explicitly. An unrestricted admin (no allowlist, or "*") is
	// unaffected. The check covers both an empty (server-generated) id and an
	// out-of-allowlist client-supplied id.
	if principalHasNodeRestriction(p) && !rbac.Allows(p.Principal, "node:admin", req.NodeID) {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "node.enroll",
			Scope:    "node:admin",
			NodeID:   req.NodeID,
			Decision: "deny",
			Reason:   "node id outside token server allowlist",
		})
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "node id outside token allowlist"))
		return
	}
	if req.Name == "" {
		req.Name = req.NodeID
	}
	// Refuse a name that is already taken, unless the caller says it means it.
	//
	// internal/server/server_nodes_dup.go deliberately reports rather than
	// blocks, because its other signals are heuristics that identical images
	// and shared NAT can trip. A name is different in kind: it is
	// operator-assigned and unique by intent, so a collision is never a
	// coincidence, and the thing an operator almost always wants instead
	// already exists.
	//
	// The failure this closes: a rebuilt machine gets re-enrolled as a NEW
	// record beside the old one, which then never reports again. Every count,
	// list and bulk action afterwards quietly means something other than what
	// the operator reads. It happened to [cd]-xuezhang-ca-NAT on 2026-08-20.
	if conflict := s.nodeNameConflict(req.NodeID, req.Name); conflict != nil && !req.AllowDuplicateName {
		writeJSON(w, http.StatusConflict, conflict)
		return
	}
	agentSourceAllowlist, err := normalizeAgentSourceAllowlist(req.AgentSourceAllowlist)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	inventory, err := normalizeNodeInventory(req.Inventory)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	launch := normalizeAgentLaunchConfig(req.AgentLaunch)
	launch.UpdatedAt = time.Now().UTC()
	token, err := auth.NewRandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	hash, err := auth.HashSecret(token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	n := model.Node{
		ID:                   req.NodeID,
		Name:                 req.Name,
		Comment:              strings.TrimSpace(req.Comment),
		TokenHash:            hash,
		Tags:                 normalizeNodeTags(req.Tags),
		Role:                 strings.TrimSpace(req.Role),
		Inventory:            inventory,
		WireGuardIP:          req.WireGuardIP,
		AgentSourceAllowlist: agentSourceAllowlist,
		AgentLaunch:          &launch,
		CreatedAt:            time.Now().UTC(),
	}
	if err := ensureNodeIdentityUUIDInPlace(&n); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.upsertGraphNode(n); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.invalidateLineReadModel()
	// Append the new node into each requested group's explicit Members — the same
	// canonical membership path handleGroupMembers uses. Idempotent: a node that
	// is already a member is left untouched.
	for _, gid := range enrollGroupIDs {
		g, ok := s.store.Group(gid)
		if !ok {
			continue // validated above; a concurrent delete just no-ops here
		}
		already := false
		for _, m := range g.Members {
			if m == n.ID {
				already = true
				break
			}
		}
		if already {
			continue
		}
		g.Members = append(g.Members, n.ID)
		if err := s.store.UpsertGroup(g); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "node.enroll", Scope: "node:admin", NodeID: req.NodeID})
	serverURL := s.agentEnrollServerURL()
	commands := s.agentEnrollCommands(serverURL, req.NodeID, token, launch)
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":       req.NodeID,
		"token":         token,
		"server_url":    serverURL,
		"command":       commands["linux"],
		"commands":      commands,
		"agent_launch":  launch,
		"agent_version": agentInstallerRef,
	})
}

func (s *Server) agentEnrollServerURL() string {
	if s.publicURL != "" {
		return s.publicURL
	}
	return "http://127.0.0.1:8088"
}

func (s *Server) agentEnrollCommand(serverURL, nodeID, token string) string {
	return s.agentEnrollCommands(serverURL, nodeID, token, model.AgentLaunchConfig{})["linux"]
}

func (s *Server) agentEnrollCommands(serverURL, nodeID, token string, launch model.AgentLaunchConfig) map[string]string {
	env := agentLaunchEnv(launch)
	manualFlags := agentLaunchFlags(launch)
	manual := fmt.Sprintf("lattice-agent -server %s -node-id %s -token %s%s",
		shellQuote(serverURL),
		shellQuote(nodeID),
		shellQuote(token),
		manualFlags,
	)
	download, installEnv := s.agentInstallerDownload()
	linux := fmt.Sprintf("%s && chmod +x lattice-agent-install.sh && env LATTICE_SERVER=%s LATTICE_NODE_ID=%s LATTICE_NODE_TOKEN=%s%s%s%s ./lattice-agent-install.sh",
		download,
		shellQuote(serverURL),
		shellQuote(nodeID),
		shellQuote(token),
		agentInstallVersionEnv(),
		installEnv,
		env,
	)
	return map[string]string{
		"linux":  linux,
		"manual": manual,
	}
}

func (s *Server) handleNodeReconfigureCommand(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID      string                  `json:"node_id"`
		AgentLaunch model.AgentLaunchConfig `json:"agent_launch"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	node, ok := s.store.Node(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	launch := normalizeAgentLaunchConfig(req.AgentLaunch)
	launch.UpdatedAt = time.Now().UTC()
	node.AgentLaunch = &launch
	if err := s.upsertGraphNode(node); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	serverURL := s.agentEnrollServerURL()
	commands := s.agentReconfigureCommands(serverURL, req.NodeID, launch)
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "node.reconfigure.command", Scope: "node:admin"})
	// agent_version names the release the command installs. The installer
	// always installs a binary, so a node that reports another version (a
	// newer prerelease, or an older release) moves to this one; the console
	// says so next to the command.
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":       req.NodeID,
		"server_url":    serverURL,
		"command":       commands["linux"],
		"commands":      commands,
		"agent_launch":  launch,
		"agent_version": agentInstallerRef,
	})
}

func (s *Server) agentReconfigureCommands(serverURL, nodeID string, launch model.AgentLaunchConfig) map[string]string {
	env := agentLaunchEnv(launch)
	download, installEnv := s.agentInstallerDownload()
	linux := fmt.Sprintf("%s && chmod +x lattice-agent-install.sh && set -a; for f in /opt/lattice/lattice-agent.env /opt/lattice/node-agent/agent.env /etc/lattice/agent.env; do [ -f \"$f\" ] && . \"$f\" && break; done; set +a; env LATTICE_SERVER=%s LATTICE_NODE_ID=%s%s%s%s ./lattice-agent-install.sh",
		download,
		shellQuote(serverURL),
		shellQuote(nodeID),
		agentInstallVersionEnv(),
		installEnv,
		env,
	)
	manual := fmt.Sprintf("lattice-agent -server %s -node-id %s%s",
		shellQuote(serverURL),
		shellQuote(nodeID),
		agentLaunchFlags(launch),
	)
	return map[string]string{"linux": linux, "manual": manual}
}

// agentInstallerRef is the stable lattice-node-agent release that enroll and
// reconfigure commands install. The installer is the copy this server carries
// (agentinstall, served at agentInstallerPath) when the server has a public
// HTTPS URL, and otherwise is fetched at this tag; either way it is told to
// download the binary of this tag. A branch ref here (main) once
// paired a July installer with whatever binary was latest. Move it with each
// stable agent cut; the site's release-pin check fails on a stale ref.
const agentInstallerRef = "v0.3.10"

func agentInstallScriptURL() string {
	return "https://raw.githubusercontent.com/LatticeNet/lattice-node-agent/" + agentInstallerRef + "/scripts/install.sh"
}

func agentInstallScriptDownloadCommand() string {
	return fmt.Sprintf("curl -fsSL --proto '=https' --tlsv1.2 %s -o lattice-agent-install.sh", shellQuote(agentInstallScriptURL()))
}

// agentInstallVersionEnv pins the binary the installer downloads to the
// installer's own release instead of the installer's "latest" default.
func agentInstallVersionEnv() string {
	return " LATTICE_AGENT_VERSION=" + shellQuote(agentInstallerRef)
}

func normalizeAgentLaunchConfig(in model.AgentLaunchConfig) model.AgentLaunchConfig {
	out := in
	if out.NoExec {
		out.AllowExec = false
		out.AllowRootExec = false
		out.AllowTerminal = false
	}
	switch strings.ToLower(strings.TrimSpace(out.TerminalTransport)) {
	case "stream":
		out.TerminalTransport = "stream"
	case "poll":
		out.TerminalTransport = "poll"
	default:
		out.TerminalTransport = ""
	}
	out.SingBoxBin = strings.TrimSpace(out.SingBoxBin)
	out.ProxyUsageFile = strings.TrimSpace(out.ProxyUsageFile)
	out.ProxyUsageURL = strings.TrimSpace(out.ProxyUsageURL)
	out.ProxyUsageXrayAPI = strings.TrimSpace(out.ProxyUsageXrayAPI)
	out.ProxyUsageXrayBin = strings.TrimSpace(out.ProxyUsageXrayBin)
	out.ProxyUsageXrayPattern = strings.TrimSpace(out.ProxyUsageXrayPattern)
	return out
}

const (
	maxAgentRuntimeField        = 96
	maxAgentRuntimeWarning      = 240
	maxAgentRuntimeFeature      = 64
	maxAgentRuntimeFeatureCount = 16
)

func normalizeAgentRuntimeConfig(in agentRuntimeConfig, now time.Time) agentRuntimeConfig {
	out := in
	if out.NoExec {
		out.AllowExec = false
		out.AllowRootExec = false
		out.AllowTerminal = false
	}
	switch strings.ToLower(strings.TrimSpace(out.TerminalTransport)) {
	case "stream":
		out.TerminalTransport = "stream"
	case "poll":
		out.TerminalTransport = "poll"
	default:
		out.TerminalTransport = ""
	}
	out.TaskSandbox = clampPrintable(out.TaskSandbox, maxAgentRuntimeField)
	out.TaskSandboxFeatures = normalizeStringList(out.TaskSandboxFeatures, maxAgentRuntimeFeature, maxAgentRuntimeFeatureCount)
	out.TaskSandboxWarning = clampPrintable(out.TaskSandboxWarning, maxAgentRuntimeWarning)
	out.SingBoxBin = strings.TrimSpace(out.SingBoxBin)
	out.ProxyUsageFile = strings.TrimSpace(out.ProxyUsageFile)
	out.ProxyUsageURL = strings.TrimSpace(out.ProxyUsageURL)
	out.ProxyUsageXrayAPI = strings.TrimSpace(out.ProxyUsageXrayAPI)
	out.ProxyUsageXrayBin = strings.TrimSpace(out.ProxyUsageXrayBin)
	out.ProxyUsageXrayPattern = strings.TrimSpace(out.ProxyUsageXrayPattern)
	if out.ReportedAt.IsZero() {
		out.ReportedAt = now.UTC()
	} else {
		out.ReportedAt = out.ReportedAt.UTC()
	}
	return out
}

func normalizeStringList(values []string, maxValueBytes, maxItems int) []string {
	if len(values) == 0 || maxValueBytes <= 0 || maxItems <= 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, min(len(values), maxItems))
	for _, value := range values {
		value = clampPrintable(value, maxValueBytes)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
		if len(out) >= maxItems {
			break
		}
	}
	sort.Strings(out)
	return out
}

func agentLaunchEnv(launch model.AgentLaunchConfig) string {
	env := []struct {
		key   string
		value string
	}{
		{"LATTICE_AGENT_ALLOW_EXEC", boolEnv(launch.AllowExec)},
		{"LATTICE_AGENT_ALLOW_ROOT_EXEC", boolEnv(launch.AllowRootExec)},
		{"LATTICE_NO_EXEC", boolEnv(launch.NoExec)},
		{"LATTICE_AGENT_ALLOW_TERMINAL", boolEnv(launch.AllowTerminal)},
		{"LATTICE_TERMINAL_TRANSPORT", launch.TerminalTransport},
		{"LATTICE_SSH_ALERTS", boolEnv(launch.SSHAlerts)},
		{"LATTICE_SINGBOX_DISCOVER", boolEnv(launch.SingBoxDiscover)},
		{"LATTICE_SINGBOX_BIN", launch.SingBoxBin},
		{"LATTICE_PROXY_USAGE_FILE", launch.ProxyUsageFile},
		{"LATTICE_PROXY_USAGE_URL", launch.ProxyUsageURL},
		{"LATTICE_PROXY_USAGE_XRAY_API", launch.ProxyUsageXrayAPI},
		{"LATTICE_PROXY_USAGE_XRAY_BIN", launch.ProxyUsageXrayBin},
		{"LATTICE_PROXY_USAGE_XRAY_PATTERN", launch.ProxyUsageXrayPattern},
		{"LATTICE_SINGBOX_STATS_API", launch.SingBoxStatsAPI},
	}
	parts := make([]string, 0, len(env))
	for _, item := range env {
		if item.value == "" {
			continue
		}
		parts = append(parts, item.key+"="+shellQuote(item.value))
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func agentLaunchFlags(launch model.AgentLaunchConfig) string {
	flags := []string{}
	if launch.AllowExec {
		flags = append(flags, "-allow-exec=true")
	}
	if launch.AllowRootExec {
		flags = append(flags, "-allow-root-exec=true")
	}
	if launch.NoExec {
		flags = append(flags, "-no-exec=true")
	}
	if launch.AllowTerminal {
		flags = append(flags, "-allow-terminal=true")
	}
	if launch.TerminalTransport != "" {
		flags = append(flags, "-terminal-transport "+shellQuote(launch.TerminalTransport))
	}
	if launch.SSHAlerts {
		flags = append(flags, "-ssh-alerts=true")
	}
	if launch.SingBoxDiscover {
		flags = append(flags, "-singbox-discover=true")
	}
	if launch.SingBoxBin != "" {
		flags = append(flags, "-singbox-bin "+shellQuote(launch.SingBoxBin))
	}
	if launch.ProxyUsageFile != "" {
		flags = append(flags, "-proxy-usage-file "+shellQuote(launch.ProxyUsageFile))
	}
	if launch.ProxyUsageURL != "" {
		flags = append(flags, "-proxy-usage-url "+shellQuote(launch.ProxyUsageURL))
	}
	if launch.ProxyUsageXrayAPI != "" {
		flags = append(flags, "-proxy-usage-xray-api "+shellQuote(launch.ProxyUsageXrayAPI))
	}
	if launch.ProxyUsageXrayBin != "" {
		flags = append(flags, "-proxy-usage-xray-bin "+shellQuote(launch.ProxyUsageXrayBin))
	}
	if launch.ProxyUsageXrayPattern != "" {
		flags = append(flags, "-proxy-usage-xray-pattern "+shellQuote(launch.ProxyUsageXrayPattern))
	}
	if len(flags) == 0 {
		return ""
	}
	return " " + strings.Join(flags, " ")
}

func boolEnv(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// handleRotateNodeToken issues a fresh token for an existing node, invalidating
// the old one. The new token is returned exactly once.
func (s *Server) handleRotateNodeToken(w http.ResponseWriter, r *http.Request, p principal) {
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
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	token, err := auth.NewRandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	hash, err := auth.HashSecret(token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	ok, err := s.store.RotateNodeToken(req.NodeID, hash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "node.token.rotate", Scope: "node:admin"})
	writeJSON(w, http.StatusOK, map[string]string{"node_id": req.NodeID, "token": token})
}

// handleNodeDisable revokes (or restores) a node's ability to authenticate.
func (s *Server) handleNodeDisable(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID   string `json:"node_id"`
		Disabled bool   `json:"disabled"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	ok, err := s.store.SetNodeDisabled(req.NodeID, req.Disabled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	action := "node.enable"
	if req.Disabled {
		action = "node.disable"
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: action, Scope: "node:admin"})
	// A disabled node takes no part in a check definition's sets.
	s.resyncCheckDefinitions("node")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "disabled": req.Disabled})
}

// handleUpdateNode sets operator-owned node identity (name/role/tags). These were
// previously settable only at enrollment; this makes them editable per node from
// the dashboard.
func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID               string               `json:"node_id"`
		Name                 string               `json:"name"`
		Role                 string               `json:"role"`
		Comment              string               `json:"comment"`
		Tags                 []string             `json:"tags"`
		AgentSourceAllowlist *[]string            `json:"agent_source_allowlist"`
		Inventory            *model.NodeInventory `json:"inventory"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	var agentSourceAllowlist *[]string
	if req.AgentSourceAllowlist != nil {
		normalized, err := normalizeAgentSourceAllowlist(*req.AgentSourceAllowlist)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		agentSourceAllowlist = &normalized
	}
	// Pointer-of-pointer carries the update intent: a nil outer pointer means the
	// client omitted inventory (leave stored value untouched); a non-nil outer
	// means replace, where a normalized-to-nil inner clears the inventory.
	var inventory **model.NodeInventory
	if req.Inventory != nil {
		normalized, err := normalizeNodeInventory(req.Inventory)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		inventory = &normalized
	}
	node, ok, err := s.store.UpdateNodeMeta(
		req.NodeID,
		strings.TrimSpace(req.Name),
		strings.TrimSpace(req.Role),
		strings.TrimSpace(req.Comment),
		req.Tags,
		agentSourceAllowlist,
		inventory,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "node.update", Scope: "node:admin"})
	// Tags and role decide group selector membership.
	s.resyncCheckDefinitions("node")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": node.Name, "role": node.Role, "comment": node.Comment, "tags": node.Tags, "agent_source_allowlist": append([]string{}, node.AgentSourceAllowlist...), "inventory": node.Inventory})
}

// handleTasks serves GET and POST /api/tasks.
//
// GET needs task:read and lists the tasks whose every target the caller may
// read, newest first. Each row's status is the view status (toTaskView):
// queued, leased, stalled, expired, finished, failed or cancelled, or pending
// on a row the plugin task host stored before its fix and never delivered
// (store.TaskPending). Each row also says how it was queued (origin) and,
// when the caller may read that approval, which approval queued it
// (approval_id), so the console can link a task to its plan.
//
// Query parameters, all optional:
//
//	status=a,b            keep rows whose status is in the comma list; a value
//	                      outside the eight above is a 400, never ignored
//	since=<RFC3339>       keep rows that last changed at or after the instant
//	                      (taskLastChangedAt: the latest of created, started,
//	                      finished and lease start, or the expiry instant of
//	                      an expired row); send UTC with Z, or encode an
//	                      offset's plus sign as %2B, since a bare "+" in a
//	                      query string decodes to a space and is a 400
//	node_id=<id>          keep rows that target the node
//	origin=a,b            keep rows queued by approval, rerun or direct (see
//	                      taskOrigin); anything else is a 400
//	approval_id=<id>      keep rows the approval queued, when the caller may
//	                      read that approval (the rule behind a row's
//	                      approval_id); an unreadable or unknown approval
//	                      answers an empty page; one id of at most 128
//	                      characters from A-Z, a-z, 0-9, _ and -, else a 400
//	limit=<n> offset=<n>  page the filtered rows (default 100, max 500)
//
// Without any of them the response is the bare array clients have always
// read. With any of them it is the {"tasks","total","limit","offset"}
// envelope, total counting the filtered rows before paging, so the Tasks page
// can ask for one page of what the operator filtered for instead of every
// task in the store. Filters only narrow the visible set: a node_id outside
// the caller's scope answers an empty page, exactly like a node with no
// tasks.
//
// POST queues a task, which needs task:run on every target.
func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "task:read") {
			return
		}
		if !taskQueryRequested(r) {
			writeJSON(w, http.StatusOK, s.taskRowViews(p, s.visibleTaskRows(p)))
			return
		}
		q := r.URL.Query()
		limit, err := boundedIntQuery(q.Get("limit"), defaultTaskQueryLimit, maxTaskQueryLimit, "limit")
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		offset, err := boundedIntQuery(q.Get("offset"), 0, 0, "offset")
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		filter, err := parseTaskListFilter(q)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		deadline := s.store.TaskQueueDeadline()
		var rows []taskRow
		// approval_id matches only an approval the caller may read, by the
		// same rule that decides whether a row shows approval_id. An
		// unreadable or unknown approval answers the empty page a real
		// approval with no tasks answers, so the filter cannot probe the
		// task-to-approval link the rows hide.
		if filter.approvalID == "" || s.readableApprovalIDs(p, []string{filter.approvalID})[filter.approvalID] {
			rows = s.visibleTaskRows(p)
		}
		filtered := make([]taskRow, 0, len(rows))
		for _, row := range rows {
			if filter.matches(row, deadline) {
				filtered = append(filtered, row)
			}
		}
		total := len(filtered)
		if offset > total {
			filtered = nil
		} else {
			filtered = filtered[offset:]
		}
		if len(filtered) > limit {
			filtered = filtered[:limit]
		}
		writeJSON(w, http.StatusOK, tasksQueryResponse{Tasks: s.taskRowViews(p, filtered), Total: total, Limit: limit, Offset: offset})
	case http.MethodPost:
		var req struct {
			Targets     []string `json:"targets"`
			Interpreter string   `json:"interpreter"`
			Script      string   `json:"script"`
			TimeoutSec  int      `json:"timeout_sec"`
			OutputLimit int      `json:"output_limit"`
			// Capability confines this task to nodes in scope for it. It can only
			// ever narrow the target set, never widen it: nothing can verify that
			// a free-text script "is" a sing-box script, so an operator declaring
			// one is making a promise about their own intent, which is safe to
			// honour as a restriction and worthless as a grant.
			Capability string `json:"capability,omitempty"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if len(req.Targets) == 0 || strings.TrimSpace(req.Script) == "" {
			writeError(w, http.StatusBadRequest, errors.New("targets and script are required"))
			return
		}
		if !s.requireAllNodeScopes(w, p, "task:run", req.Targets) {
			return
		}
		if req.Interpreter == "" {
			req.Interpreter = "sh"
		}
		if req.TimeoutSec == 0 {
			req.TimeoutSec = defaultTaskTimeoutSec
		}
		if req.OutputLimit == 0 {
			req.OutputLimit = defaultTaskOutputLimit
		}
		if err := validateTaskCreate(req.Interpreter, req.Script, req.TimeoutSec, req.OutputLimit); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		req.Capability = strings.TrimSpace(req.Capability)
		if req.Capability != "" {
			if _, ok := s.capabilitySpecFor(req.Capability); !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("unknown capability %q", req.Capability))
				return
			}
		}
		task := model.Task{
			ID:          id.New("task"),
			ActorID:     p.ActorID,
			TokenID:     p.TokenID,
			Targets:     req.Targets,
			Interpreter: req.Interpreter,
			Script:      req.Script,
			TimeoutSec:  req.TimeoutSec,
			OutputLimit: req.OutputLimit,
			Capability:  req.Capability,
			Status:      model.TaskQueued,
			CreatedAt:   time.Now().UTC(),
		}
		if err := s.queueTaskFor(req.Capability, task); err != nil {
			if errors.Is(err, errTaskExecutionDisabled) {
				s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.create", Scope: "task:run", Decision: "deny", Reason: err.Error()})
				writeTaskExecutionDisabled(w)
				return
			}
			// A refusal is the operator's own restriction doing its job, not a
			// server fault: 403 with every refused node and reason, so they can
			// drop targets or enrol them. Typed, so it also catches refusals
			// derived from the task's persisted confinement.
			var refusal *capabilityRefusalError
			if errors.As(err, &refusal) {
				s.recordPrincipalAudit(p, model.AuditEvent{
					ID: id.New("audit"), Action: "task.create", Scope: "task:run",
					Decision: "deny", Reason: err.Error(),
					Metadata: map[string]string{"capability": refusal.capability},
				})
				writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, err.Error()))
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		auditMeta := map[string]string{"task_id": task.ID}
		if req.Capability != "" {
			auditMeta["capability"] = req.Capability
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.create", Scope: "task:run", Metadata: auditMeta})
		writeJSON(w, http.StatusOK, s.toTaskView(task))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// handleCancelTask cancels a queued, leased or pending task. For a queued task
// that withdraws delivery; for a leased one it stops the wait (the lease gate
// refuses any late result); a pending one (store.TaskPending) was never
// delivered and is closed as cancelled. Terminal tasks are rejected.
func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID     string `json:"id"`
		NodeID string `json:"node_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	task, ok := s.store.Task(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "task not found"))
		return
	}
	if !s.requireAllNodeScopes(w, p, "task:run", task.Targets) {
		return
	}
	updated, err := s.store.CancelTask(req.ID)
	if err != nil {
		s.writeTaskStoreError(w, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.cancel", Scope: "task:run", Metadata: map[string]string{"task_id": req.ID}})
	writeJSON(w, http.StatusOK, s.toTaskView(updated))
}

// handleDeleteTask removes a task and its stored results from history.
func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID     string `json:"id"`
		NodeID string `json:"node_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	task, ok := s.store.Task(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "task not found"))
		return
	}
	if !s.requireAllNodeScopes(w, p, "task:run", task.Targets) {
		return
	}
	if err := s.store.DeleteTask(req.ID); err != nil {
		s.writeTaskStoreError(w, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.delete", Scope: "task:run", Metadata: map[string]string{"task_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleRerunTask queues a fresh task from a stored one. The script body never
// leaves the server (task views expose only its SHA/size), so rerun is a
// server-side re-create rather than a client round-trip.
func (s *Server) handleRerunTask(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID     string `json:"id"`
		NodeID string `json:"node_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	src, ok := s.store.Task(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "task not found"))
		return
	}
	targets := append([]string(nil), src.Targets...)
	rerunOfNode := ""
	if strings.TrimSpace(req.NodeID) != "" {
		rerunOfNode = strings.TrimSpace(req.NodeID)
		// Authorize on the requested node BEFORE testing membership. The old
		// order returned 400 "not a target" ahead of the scope check, so a
		// caller without task:run on that node could tell a foreign task's
		// target set (400) apart from a generic refusal (403) and probe task
		// ids. Authorizing first makes the 400 reachable only by a caller who
		// already holds the node, matching the check-first order that cancel
		// and delete use.
		if !s.requireAllNodeScopes(w, p, "task:run", []string{rerunOfNode}) {
			return
		}
		if !taskTargetContains(src.Targets, rerunOfNode) {
			writeError(w, http.StatusBadRequest, errors.New("node_id is not a target of the source task"))
			return
		}
		targets = []string{rerunOfNode}
	} else if !s.requireAllNodeScopes(w, p, "task:run", targets) {
		return
	}
	if s.store.TaskUsesLineChainProtocol(src.ID) {
		s.writeTaskStoreError(w, store.ErrTaskDurableProtected)
		return
	}
	if err := validateTaskCreate(src.Interpreter, src.Script, src.TimeoutSec, src.OutputLimit); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// A rerun copies the script verbatim. A firewall-writing plan applied
	// before NetGuard adopted a node would rebuild lattice_guard there without
	// the node's security groups, which the approve refuses for the same plan,
	// so the rerun refuses too. A rerun of a rerun is judged by the approval
	// of the task it all started from.
	guardApprovalID := src.ApprovalID
	if guardApprovalID == "" && src.RerunOfTaskID != "" {
		if root, ok := s.store.Task(src.RerunOfTaskID); ok {
			guardApprovalID = root.ApprovalID
		}
	}
	if approval, ok := s.store.Approval(guardApprovalID); guardApprovalID != "" && ok {
		if gw, writes := store.GuardWriteOf(approval); writes && gw.NetGuardSide() {
			writeError(w, http.StatusConflict, errors.New("a NetGuard apply is not rerun from its stored script, which would replace the table with an old compile; plan the node again"))
			return
		} else if writes {
			for _, nodeID := range targets {
				if s.nodeGuardManaged(nodeID) {
					writeError(w, http.StatusConflict, fmt.Errorf("node %s is managed by NetGuard, which is the only writer of its lattice_guard table; this task would replace it, so it cannot be rerun there", nodeID))
					return
				}
				if err := s.groupCoverageRefusal(p, nodeID); err != nil {
					writeError(w, http.StatusConflict, fmt.Errorf("node %s: %w; this task would replace its table, so it cannot be rerun there", nodeID, err))
					return
				}
				if err := s.guardWriterInFlightRefusal(nodeID, false, "this task cannot be rerun now"); err != nil {
					writeError(w, http.StatusConflict, err)
					return
				}
			}
		}
	}
	// The rerun re-answers admission with the same capability the original
	// was gated by: the persisted confinement when it has one, otherwise the
	// approval that authorized it, resolved now rather than copied, because
	// the whole point of gating at decision time is that a plan can outlive
	// the decision that produced it. Dropping this was a live gate bypass:
	// an approval-backed apply script could be re-dispatched to a node after
	// the node was excluded from the capability.
	capability := src.Capability
	if capability == "" && src.ApprovalID != "" {
		if approval, ok := s.store.Approval(src.ApprovalID); ok {
			capability = approval.Plugin
		}
	}
	task := model.Task{
		ID:            id.New("task"),
		ActorID:       p.ActorID,
		TokenID:       p.TokenID,
		Targets:       targets,
		Interpreter:   src.Interpreter,
		Script:        src.Script,
		TimeoutSec:    src.TimeoutSec,
		OutputLimit:   src.OutputLimit,
		Capability:    src.Capability,
		Status:        model.TaskQueued,
		RerunOfTaskID: rootTaskID(src),
		RerunOfNodeID: rerunOfNode,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.queueTaskFor(capability, task); err != nil {
		if errors.Is(err, errTaskExecutionDisabled) {
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.rerun", Scope: "task:run", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"rerun_of": src.ID}})
			writeTaskExecutionDisabled(w)
			return
		}
		var refusal *capabilityRefusalError
		if errors.As(err, &refusal) {
			s.recordPrincipalAudit(p, model.AuditEvent{
				ID: id.New("audit"), Action: "task.rerun", Scope: "task:run",
				Decision: "deny", Reason: err.Error(),
				Metadata: map[string]string{"rerun_of": src.ID, "capability": refusal.capability},
			})
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, err.Error()))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	metadata := map[string]string{"task_id": task.ID, "rerun_of": task.RerunOfTaskID}
	if rerunOfNode != "" {
		metadata["node_id"] = rerunOfNode
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "task.rerun", Scope: "task:run", Metadata: metadata})
	writeJSON(w, http.StatusOK, s.toTaskView(task))
}

func rootTaskID(t model.Task) string {
	if strings.TrimSpace(t.RerunOfTaskID) != "" {
		return t.RerunOfTaskID
	}
	return t.ID
}

func taskTargetContains(targets []string, nodeID string) bool {
	for _, target := range targets {
		if target == nodeID {
			return true
		}
	}
	return false
}

// writeTaskStoreError maps task store sentinel errors to HTTP responses.
func (s *Server) writeTaskStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrTaskNotFound):
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "task not found"))
	case errors.Is(err, store.ErrTaskNotCancelable):
		writeError(w, http.StatusConflict, apiError(model.APIErrorBadRequest, "only queued tasks can be cancelled"))
	case errors.Is(err, store.ErrTaskDurableProtected):
		writeError(w, http.StatusConflict, apiError(model.APIErrorBadRequest, "durable protocol task must be managed through its domain lifecycle"))
	default:
		writeError(w, http.StatusInternalServerError, err)
	}
}

func validateTaskCreate(interpreter, script string, timeoutSec, outputLimit int) error {
	if !allowedTaskInterpreters[interpreter] {
		return fmt.Errorf("interpreter %q is not allowlisted", interpreter)
	}
	if timeoutSec <= 0 || timeoutSec > maxTaskTimeoutSec {
		return fmt.Errorf("timeout_sec must be between 1 and %d", maxTaskTimeoutSec)
	}
	if outputLimit <= 0 || outputLimit > maxTaskOutputLimit {
		return fmt.Errorf("output_limit must be between 1 and %d", maxTaskOutputLimit)
	}
	if len([]byte(script)) > maxTaskScriptBytes {
		return fmt.Errorf("script exceeds %d bytes", maxTaskScriptBytes)
	}
	if command, kills := scriptFirstCommandKillsAgent(script); kills {
		return fmt.Errorf("script's first command %q stops the agent before it can report a result, so the task would be re-leased until it stalls; schedule the restart through a transient unit after the result is posted (systemd-run --on-active=3s systemctl restart lattice-agent), the way the agent update script does", command)
	}
	return nil
}

// agentKillingCommands are the exact commands that take the agent down on the
// two service managers the fleet runs. A task that opens with one of them can
// never post its result: the agent dies, the lease expires, the store hands
// the task back to the same node, and the node restarts every poll interval
// until someone notices (KI-20: 1,400 restarts in six days). Only the first
// command is judged, and only these spellings; a restart placed after the
// output, or deferred through systemd-run, is still allowed.
var agentKillingCommands = []string{
	"systemctl stop lattice-agent",
	"systemctl restart lattice-agent",
	"launchctl kickstart -k system/net.lattice.agent",
}

// scriptFirstCommandKillsAgent returns the script's first command and whether
// it is one of agentKillingCommands. Comments and blank lines (the shebang
// included) are skipped; the first command line is cut at the first shell
// separator, redirection or trailing comment, so "systemctl restart
// lattice-agent; sleep 8; …" and "systemctl stop lattice-agent >/tmp/log
// 2>&1" are both judged on the command that actually runs. The pattern has
// to match the leading words; anything after them (a flag such as
// --no-block, a second unit) leaves the agent just as dead. The unit may be
// written with or without its .service suffix, which systemd treats alike.
func scriptFirstCommandKillsAgent(script string) (string, bool) {
	first := ""
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		first = line
		break
	}
	if first == "" {
		return "", false
	}
	if cut := strings.IndexAny(first, ";&|#<>"); cut >= 0 {
		first = first[:cut]
	}
	fields := strings.Fields(first)
	command := strings.Join(fields, " ")
	for _, pattern := range agentKillingCommands {
		want := strings.Fields(pattern)
		if len(fields) < len(want) {
			continue
		}
		matched := true
		for i, token := range want {
			got := fields[i]
			if i == len(want)-1 {
				got = strings.TrimSuffix(got, ".service")
			}
			if got != token {
				matched = false
				break
			}
		}
		if matched {
			return command, true
		}
	}
	return command, false
}

// queueTask is the sole enforcement point for fleet-wide task policy: the exec
// kill-switch, and capability scope.
//
// Scope is checked here rather than only in each capability's handler because
// handlers are where a check gets forgotten. The per-handler checks upstream
// still earn their keep - they fail early, before any work, with a message
// aimed at what the operator was doing - but this is the one that cannot be
// skipped by a new caller who did not know to add it.
//
// The capability comes from the approval when the task has one, so
// approval-backed work needs no caller cooperation at all. Direct queues name
// themselves through queueTaskFor.
func (s *Server) queueTask(task model.Task) error {
	return s.queueTaskFor("", task)
}

// queueTaskFor queues a task on behalf of a named capability. An empty
// capability means "not a capability-scoped task", which is how everything
// behaved before this existed, so an un-migrated caller keeps working rather
// than silently losing its gate.
func (s *Server) queueTaskFor(capability string, task model.Task) error {
	if s.taskExecutionDisabled {
		return errTaskExecutionDisabled
	}
	if capability == "" {
		// The task's own persisted confinement (a rerun carries it forward).
		capability = task.Capability
	}
	if capability == "" && task.ApprovalID != "" {
		if approval, ok := s.store.Approval(task.ApprovalID); ok {
			capability = approval.Plugin
		}
	}
	if capability != "" {
		// Every refusal is collected: an operator dispatching to a dozen nodes
		// learns all the refused ones in one round trip, not one per retry.
		var refused []string
		for _, nodeID := range task.Targets {
			if decision := s.resolveNodeCapability(nodeID, capability); !decision.Allowed {
				refused = append(refused, fmt.Sprintf("%s: %s", nodeID, decision.Reason))
			}
		}
		if len(refused) > 0 {
			return &capabilityRefusalError{capability: capability, refused: refused}
		}
	}
	return s.store.CreateTask(task)
}

// capabilityRefusalError is a typed refusal so every dispatch path can answer
// 403 with the full node list instead of collapsing into a generic 500. The
// admission gate saying no is the operator's own restriction doing its job,
// never a server fault.
type capabilityRefusalError struct {
	capability string
	refused    []string
}

func (e *capabilityRefusalError) Error() string {
	return strings.Join(e.refused, "; ")
}

func writeTaskExecutionDisabled(w http.ResponseWriter) {
	writeError(w, http.StatusConflict, apiError(apiErrorTaskExecutionDisabled, errTaskExecutionDisabled.Error()))
}

type taskView struct {
	ID              string    `json:"id"`
	ActorID         string    `json:"actor_id"`
	TokenID         string    `json:"token_id"`
	Targets         []string  `json:"targets"`
	Interpreter     string    `json:"interpreter"`
	ScriptSHA256    string    `json:"script_sha256"`
	ScriptSizeBytes int       `json:"script_size_bytes"`
	TimeoutSec      int       `json:"timeout_sec"`
	OutputLimit     int       `json:"output_limit"`
	Status          string    `json:"status"`
	LeasedBy        string    `json:"leased_by,omitempty"`
	RerunOfTaskID   string    `json:"rerun_of_task_id,omitempty"`
	RerunOfNodeID   string    `json:"rerun_of_node_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       time.Time `json:"started_at,omitzero"`
	FinishedAt      time.Time `json:"finished_at,omitzero"`
	// Attempts, LeaseAgeSeconds and StalledReason summarise a single-target
	// task; TargetStates carries the same per node for every leased task, so
	// a fan-out row can say which node is on its third try. All omitted when
	// nothing has been leased, so older consumers see the shape they had.
	Attempts        int                       `json:"attempts,omitempty"`
	MaxAttempts     int                       `json:"max_attempts,omitempty"`
	LeaseAgeSeconds int64                     `json:"lease_age_seconds,omitempty"`
	StalledReason   string                    `json:"stalled_reason,omitempty"`
	TargetStates    map[string]taskTargetView `json:"target_states,omitempty"`
	// Origin is how the task was queued: approval, rerun or direct
	// (taskOrigin). The origin filter on GET /api/tasks matches it.
	Origin string `json:"origin"`
	// ApprovalID names the approval that queued the task. Only list rows
	// carry it, and only when the caller may read that approval
	// (taskRowViews), because the approvals read never confirms that a plan
	// the caller cannot read exists.
	ApprovalID string `json:"approval_id,omitempty"`
}

// taskTargetView is one target's progress inside a leased task.
type taskTargetView struct {
	Status          string `json:"status"`
	Attempts        int    `json:"attempts,omitempty"`
	MaxAttempts     int    `json:"max_attempts,omitempty"`
	LeaseAgeSeconds int64  `json:"lease_age_seconds,omitempty"`
	StalledReason   string `json:"stalled_reason,omitempty"`
}

// toTaskView presents a task the way an operator has to read it.
//
// The stored status stays what it is: a task nobody has answered really is
// still queued, and until the deadline passes the agent really will still be
// handed it. What the store cannot say is "we have stopped waiting" - so once
// the queue deadline has passed, and the store has therefore withdrawn
// delivery, this reports the task as expired rather than leaving it looking
// identical to one that is still doing work.
//
// Derived rather than persisted, so the answer here and the delivery gate in
// the store are the same rule (store.TaskPastQueueDeadline) rather than two
// that drift, and so nothing has to migrate rows written before the deadline
// existed.
func (s *Server) toTaskView(t model.Task) taskView {
	view := s.taskStateView(t)
	view.ScriptSHA256 = scriptSHA256(t.Script)
	return view
}

// taskStateView is toTaskView without the script digest. Hashing every
// script is most of the cost of reading the whole task list, so reads that
// only count or filter rows use this and hash just the rows they return.
func (s *Server) taskStateView(t model.Task) taskView {
	status := t.Status
	if (status == model.TaskQueued || status == model.TaskLeased) &&
		store.TaskPastQueueDeadline(t, s.now(), s.store.TaskQueueDeadline()) {
		status = store.TaskExpired
	}
	// A leased task with no live lease on any resultless target is not
	// running anywhere; "Running" would be a lie the operator waits on.
	var targetStates map[string]taskTargetView
	attempts, leaseAge, stalledReason := 0, int64(0), ""
	// Only a leased task has progress to read; asking the store for the
	// others would take its lock once per row of task history for nothing.
	if progress, ok := s.taskProgressIfLeased(t, status); ok {
		if progress.Stalled {
			status = store.TaskStalled
		}
		targetStates = make(map[string]taskTargetView, len(progress.Targets))
		for _, target := range uniqueStrings(t.Targets) {
			entry := progress.Targets[target]
			view := taskTargetView{Status: entry.Status, Attempts: entry.Attempts, StalledReason: entry.StalledReason}
			if entry.Attempts > 0 {
				view.MaxAttempts = store.MaxTaskLeaseAttempts
				view.LeaseAgeSeconds = int64(entry.LeaseAge / time.Second)
			}
			targetStates[target] = view
			// The first stalled reason in target order names the task's
			// problem; a fan-out with one dead node reads the same as a
			// single-target task with that node.
			if stalledReason == "" && entry.StalledReason != "" {
				stalledReason = entry.StalledReason
			}
		}
		if len(targetStates) == 1 {
			for _, view := range targetStates {
				attempts, leaseAge = view.Attempts, view.LeaseAgeSeconds
			}
		}
	}
	maxAttempts := 0
	if attempts > 0 {
		maxAttempts = store.MaxTaskLeaseAttempts
	}
	return taskView{
		Attempts:        attempts,
		MaxAttempts:     maxAttempts,
		LeaseAgeSeconds: leaseAge,
		StalledReason:   stalledReason,
		TargetStates:    targetStates,
		ID:              t.ID,
		ActorID:         t.ActorID,
		TokenID:         t.TokenID,
		Origin:          taskOrigin(t),
		Targets:         t.Targets,
		Interpreter:     t.Interpreter,
		ScriptSizeBytes: len([]byte(t.Script)),
		TimeoutSec:      t.TimeoutSec,
		OutputLimit:     t.OutputLimit,
		Status:          status,
		LeasedBy:        t.LeasedBy,
		RerunOfTaskID:   t.RerunOfTaskID,
		RerunOfNodeID:   t.RerunOfNodeID,
		CreatedAt:       t.CreatedAt,
		StartedAt:       t.StartedAt,
		FinishedAt:      t.FinishedAt,
	}
}

func (s *Server) taskProgressIfLeased(t model.Task, status string) (store.TaskProgress, bool) {
	if status != model.TaskLeased {
		return store.TaskProgress{}, false
	}
	return s.store.TaskProgress(t.ID, s.now())
}

func scriptSHA256(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

// taskResultsQueryResponse is the enveloped, paginated shape returned when the
// caller passes any filter/pagination parameter. Existing consumers that pass
// none still receive the bare array (dashboard unwrap() already accepts both).
type taskResultsQueryResponse struct {
	Results []taskResultView `json:"results"`
	Total   int              `json:"total"`
	Limit   int              `json:"limit"`
	Offset  int              `json:"offset"`
}

type tasksQueryResponse struct {
	Tasks  []taskView `json:"tasks"`
	Total  int        `json:"total"`
	Limit  int        `json:"limit"`
	Offset int        `json:"offset"`
}

func taskQueryRequested(r *http.Request) bool {
	q := r.URL.Query()
	for _, key := range []string{"status", "since", "node_id", "origin", "approval_id", "limit", "offset"} {
		if _, ok := q[key]; ok {
			return true
		}
	}
	return false
}

func taskViewTargetsNode(view taskView, nodeID string) bool {
	for _, target := range view.Targets {
		if target == nodeID {
			return true
		}
	}
	return false
}

func taskResultQueryRequested(r *http.Request) bool {
	q := r.URL.Query()
	for _, key := range []string{"task_id", "node_id", "limit", "offset", "omit_output"} {
		if _, ok := q[key]; ok {
			return true
		}
	}
	return false
}

// maxTaskResultIDs caps the task_id list on GET /api/task-results. One page of
// runs with their reruns fits well inside it, and 100 ids of 21 bytes keep the
// request line far below the 8 KB an nginx edge accepts by default.
const maxTaskResultIDs = 100

// parseTaskIDList reads the task_id comma list of GET /api/task-results.
// Blank entries are skipped, duplicates collapse, and more than
// maxTaskResultIDs distinct ids is an error rather than a silent truncation.
func parseTaskIDList(raw string) (map[string]bool, error) {
	var ids map[string]bool
	for _, taskID := range strings.Split(raw, ",") {
		taskID = strings.TrimSpace(taskID)
		if taskID == "" {
			continue
		}
		if ids == nil {
			ids = map[string]bool{}
		}
		ids[taskID] = true
		if len(ids) > maxTaskResultIDs {
			return nil, fmt.Errorf("task_id takes at most %d ids", maxTaskResultIDs)
		}
	}
	return ids, nil
}

// handleTaskResults serves GET /api/task-results: per-node execution results,
// newest finish first, for the nodes the caller holds task:read on. The store
// keeps the newest 2,000 results; older ones are gone from here and the task
// row's own status is what remains.
//
// Query parameters, all optional:
//
//	task_id=a,b           keep results of these tasks, at most 100 distinct ids
//	                      (maxTaskResultIDs); more is a 400, never truncated
//	node_id=<id>          keep results from one node
//	omit_output=1         send stdout_bytes and stderr_bytes instead of the
//	                      bodies, plus stderr_head: the first non-blank line
//	                      of stderr, at most 200 bytes, omitted when stderr
//	                      is empty (taskStderrHead)
//	limit=<n> offset=<n>  page the filtered rows (default 100, max 500)
//
// Without any of them the response is the bare array of every visible result.
// With any of them it is the {"results","total","limit","offset"} envelope,
// paged by limit whether or not omit_output is set: a poll asks for the
// results of the tasks on screen with task_id, or for a page, and total
// still counts every match.
func (s *Server) handleTaskResults(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	results := s.store.Results() // newest-first
	if !taskResultQueryRequested(r) {
		// Backward-compatible bare mode: the full visible array (bounded by the
		// store's result cap). Filtering/pagination is opt-in below.
		visible := make([]taskResultView, 0, len(results))
		for _, result := range results {
			if taskResultReadable(p, result) {
				visible = append(visible, s.withExecContext(toTaskResultView(result)))
			}
		}
		writeJSON(w, http.StatusOK, visible)
		return
	}
	q := r.URL.Query()
	limit, err := boundedIntQuery(q.Get("limit"), defaultTaskQueryLimit, maxTaskQueryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	offset, err := boundedIntQuery(q.Get("offset"), 0, 0, "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	taskIDs, err := parseTaskIDList(q.Get("task_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// omit_output strips stdout/stderr bodies from every row and reports their
	// sizes instead. It exists for pollers: a status subscription needs exit
	// codes and timing, not megabytes of probe output on every tick.
	omitOutput := q.Get("omit_output") == "1" || q.Get("omit_output") == "true"
	nodeID := strings.TrimSpace(q.Get("node_id"))
	matched := make([]model.TaskResult, 0, len(results))
	for _, result := range results {
		if !taskResultReadable(p, result) {
			continue
		}
		if taskIDs != nil && !taskIDs[result.TaskID] {
			continue
		}
		if nodeID != "" && result.NodeID != nodeID {
			continue
		}
		matched = append(matched, result)
	}
	total := len(matched)
	if offset > total {
		matched = nil
	} else {
		matched = matched[offset:]
	}
	if len(matched) > limit {
		matched = matched[:limit]
	}
	// The pinned execution context is a store read per row, so only the page
	// being returned pays for it.
	filtered := make([]taskResultView, 0, len(matched))
	for _, result := range matched {
		filtered = append(filtered, s.withExecContext(toTaskResultView(result)))
	}
	if omitOutput {
		for i := range filtered {
			filtered[i].StdoutBytes = len(filtered[i].Stdout)
			filtered[i].StderrBytes = len(filtered[i].Stderr)
			// Every row here passed taskResultReadable, the check that lets
			// this caller read the full stderr without omit_output, so the
			// head reveals nothing the caller could not already read.
			filtered[i].StderrHead = taskStderrHead(filtered[i].Stderr)
			filtered[i].Stdout = ""
			filtered[i].Stderr = ""
		}
	}
	writeJSON(w, http.StatusOK, taskResultsQueryResponse{Results: filtered, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) handleRevealTaskScript(w http.ResponseWriter, r *http.Request, p principal) {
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
	task, ok := s.store.Task(strings.TrimSpace(req.ID))
	if !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "task not found"))
		return
	}
	if approval, ok := s.store.Approval(task.ApprovalID); ok && isLineChainApproval(approval) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorForbidden, "line chain task scripts are available only to the targeted agent lease"))
		return
	}
	if !s.requireAllNodeScopes(w, p, "task:read", task.Targets) {
		return
	}
	// A script that carries another surface's credential also needs that
	// surface's own reveal scope (task_script_owner.go). Checked before the
	// reveal gate so a caller who cannot have the script is told why without
	// spending a step-up on it.
	if !s.requireTaskScriptOwners(w, p, task) {
		return
	}
	reveal, ok := s.requireSecretReveal(w, p, req.StepUpGrant, model.AuditEvent{Action: "task.script.reveal", Scope: "task:read", Metadata: map[string]string{"task_id": task.ID}})
	if !ok {
		return
	}
	s.recordSecretReveal(p, reveal, model.AuditEvent{ID: id.New("audit"), Action: "task.script.reveal", Scope: "task:read", Metadata: map[string]string{"task_id": task.ID}})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"id":                task.ID,
		"interpreter":       task.Interpreter,
		"script":            task.Script,
		"script_sha256":     scriptSHA256(task.Script),
		"script_size_bytes": len([]byte(task.Script)),
	})
}

// taskExecContextView is the agent posture pinned when this result was
// recorded. Absent for results predating the pin, and the console must treat
// absence as "unknown" rather than as any particular posture.
type taskExecContextView struct {
	Sandbox      string    `json:"sandbox,omitempty"`
	NonRoot      bool      `json:"non_root,omitempty"`
	RootExec     bool      `json:"root_exec,omitempty"`
	ExecDisabled bool      `json:"exec_disabled,omitempty"`
	ReportedAt   time.Time `json:"reported_at,omitzero"`
}

type taskResultView struct {
	TaskID   string `json:"task_id"`
	NodeID   string `json:"node_id"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	// Set only on omit_output rows: the size of the body that was not sent,
	// so a list can still say "12 KB of output" without carrying it, and
	// the first line of stderr (taskStderrHead) so a failed run can say why
	// in one line.
	StdoutBytes int       `json:"stdout_bytes,omitempty"`
	StderrBytes int       `json:"stderr_bytes,omitempty"`
	StderrHead  string    `json:"stderr_head,omitempty"`
	Error       string    `json:"error"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`

	ExecContext *taskExecContextView `json:"exec_context,omitempty"`
}

// withExecContext attaches the posture pinned for this result, if one was.
// Kept out of toTaskResultView because that is a pure mapping used where no
// store is at hand; this is the lookup.
func (s *Server) withExecContext(v taskResultView) taskResultView {
	ctx, ok := s.store.TaskExecContext(v.TaskID, v.NodeID)
	if !ok {
		return v
	}
	v.ExecContext = &taskExecContextView{
		Sandbox:      ctx.Sandbox,
		NonRoot:      ctx.NonRoot,
		RootExec:     ctx.RootExec,
		ExecDisabled: ctx.ExecDisabled,
		ReportedAt:   ctx.ReportedAt,
	}
	return v
}

func toTaskResultView(r model.TaskResult) taskResultView {
	return taskResultView{
		TaskID:     r.TaskID,
		NodeID:     r.NodeID,
		ExitCode:   r.ExitCode,
		Stdout:     r.Stdout,
		Stderr:     r.Stderr,
		Error:      r.Error,
		StartedAt:  r.StartedAt,
		FinishedAt: r.FinishedAt,
	}
}

// handleAudit serves GET /api/audit: the audit log newest first, limited to
// the events the caller may read (a node-confined principal sees only events
// on its nodes, never node-less ones; see auditVisibility).
//
// Without query parameters the response is the bare array of the newest 100
// visible events. With any of action, decision, node_id, actor_id, token_id,
// scope, correlation_id, q, at_from, at_to, exclude_action, exclude_decision,
// limit or offset it is the auditQueryResponse envelope: one page of matching
// events plus total, scanned and complete, so a client can say "412 of 412
// scanned" or "at least 50,000" instead of printing a partial count as the
// whole.
//
// exclude_action is a comma list of up to 16 action prefixes (an optional
// trailing "*" means the same prefix), each 1 to 128 characters from
// [A-Za-z0-9._:/-]. An event whose action starts with any of them is dropped
// inside the scan, before it is counted or paged, so total and the pages stay
// true to the question asked and scanned still counts every record examined.
// The Changes layer uses it to hide node.online and node.offline flips, which
// arrived about 44 a day on the 34-node fleet of 2026-09-30 and bury the
// changes an operator is looking for.
//
// exclude_decision is a comma list of decisions from auditDecisions (allow,
// deny, observe, warn, dismiss); any other value is a 400. It drops matching
// events inside the same scan, so the Changes layer can hide observe events
// (SSH logins, agent events, sing-box state, login prompts) without naming
// every action that records one.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	visible := auditVisibility(p)
	if !auditQueryRequested(r) {
		// Bare mode keeps its array shape (pinned by tests and existing
		// consumers): the newest defaultAuditLimit events. It stops the walk as
		// soon as it has them, so it costs a page no matter how long the log is.
		events := make([]model.AuditEvent, 0, defaultAuditLimit)
		scanned := 0
		if err := s.store.ScanAuditEventsDesc(func(ev model.AuditEvent) bool {
			scanned++
			if visible(ev) {
				events = append(events, ev)
			}
			// A principal confined to a few nodes may see nothing for a long
			// stretch of the log, so the walk is bounded by records examined as
			// well as by rows collected.
			return len(events) < defaultAuditLimit && scanned < auditScanCap
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, events)
		return
	}
	query, err := parseAuditQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	out, err := collectAuditPage(s.store.ScanAuditEventsDesc, visible, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// auditVisibility turns the RBAC rule into a per-event predicate so it can be
// applied during the walk instead of over a materialised copy of the log.
func auditVisibility(p principal) func(model.AuditEvent) bool {
	if !principalHasNodeRestriction(p) {
		return func(model.AuditEvent) bool { return true }
	}
	return func(ev model.AuditEvent) bool {
		if ev.NodeID == "" {
			return false
		}
		return rbac.Allows(p.Principal, "audit:read", ev.NodeID)
	}
}

const (
	defaultAuditLimit = 100
	maxAuditLimit     = 500
	// auditScanCap bounds how many records one query may examine. The log is
	// append-only and unbounded; without a bound a single unfiltered page view
	// walks every event ever recorded.
	auditScanCap = 200_000
	// Task list/result pagination defaults for the opt-in query mode.
	defaultTaskQueryLimit = 100
	maxTaskQueryLimit     = 500
)

type auditQueryResponse struct {
	Events []model.AuditEvent `json:"events"`
	Total  int                `json:"total"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
	// Scanned and Complete describe the walk behind Total. Complete is false
	// when the scan cap stopped it early, which makes Total a count over the
	// newest Scanned events rather than the whole log. Narrowing with at_from
	// makes it exact again.
	Scanned  int  `json:"scanned"`
	Complete bool `json:"complete"`
}

func auditQueryRequested(r *http.Request) bool {
	q := r.URL.Query()
	for _, key := range []string{"action", "decision", "node_id", "actor_id", "token_id", "scope", "correlation_id", "limit", "offset", "q", "at_from", "at_to", "exclude_action", "exclude_decision"} {
		if _, ok := q[key]; ok {
			return true
		}
	}
	return false
}

type auditQuerySpec struct {
	action        string
	decision      string
	nodeID        string
	actorID       string
	tokenID       string
	scope         string
	correlationID string
	atFrom        time.Time
	atTo          time.Time
	text          string
	exclude       []string // action prefixes whose events the query drops
	// skipDecisions are the decisions whose events the query drops.
	skipDecisions map[string]bool
	limit         int
	offset        int
}

func parseAuditQuery(r *http.Request) (auditQuerySpec, error) {
	q := r.URL.Query()
	limit, err := boundedIntQuery(q.Get("limit"), defaultAuditLimit, maxAuditLimit, "limit")
	if err != nil {
		return auditQuerySpec{}, err
	}
	offset, err := boundedIntQuery(q.Get("offset"), 0, 0, "offset")
	if err != nil {
		return auditQuerySpec{}, err
	}
	atFrom, err := parseAuditTime(q.Get("at_from"), "at_from")
	if err != nil {
		return auditQuerySpec{}, err
	}
	atTo, err := parseAuditTime(q.Get("at_to"), "at_to")
	if err != nil {
		return auditQuerySpec{}, err
	}
	exclude, err := parseAuditExcludeActions(q.Get("exclude_action"))
	if err != nil {
		return auditQuerySpec{}, err
	}
	skipDecisions, err := parseEnumList(q.Get("exclude_decision"), "exclude_decision", auditDecisions)
	if err != nil {
		return auditQuerySpec{}, err
	}
	return auditQuerySpec{
		action:        q.Get("action"),
		decision:      q.Get("decision"),
		nodeID:        q.Get("node_id"),
		actorID:       q.Get("actor_id"),
		tokenID:       q.Get("token_id"),
		scope:         q.Get("scope"),
		correlationID: q.Get("correlation_id"),
		atFrom:        atFrom,
		atTo:          atTo,
		text:          strings.ToLower(strings.TrimSpace(q.Get("q"))),
		exclude:       exclude,
		skipDecisions: skipDecisions,
		limit:         limit,
		offset:        offset,
	}, nil
}

func (q auditQuerySpec) matches(ev model.AuditEvent) bool {
	if !auditEventMatches(ev, q.action, q.decision, q.nodeID, q.actorID, q.tokenID, q.scope, q.correlationID) {
		return false
	}
	if !q.atFrom.IsZero() && ev.At.Before(q.atFrom) {
		return false
	}
	if !q.atTo.IsZero() && ev.At.After(q.atTo) {
		return false
	}
	if q.text != "" && !auditTextMatch(ev, q.text) {
		return false
	}
	for _, prefix := range q.exclude {
		if strings.HasPrefix(ev.Action, prefix) {
			return false
		}
	}
	if q.skipDecisions[ev.Decision] {
		return false
	}
	return true
}

// auditDecisions are the decisions the audit log records, which
// exclude_decision accepts: allow and deny on nearly every event, observe for
// events that report rather than decide (ssh.login, agent.event,
// singbox.service.state, the login and 2FA prompts), warn when a capability
// gate is switched off, and dismiss when an approval is dismissed.
// audit.Record writes an empty decision as allow.
var auditDecisions = []string{"allow", "deny", "observe", "warn", "dismiss"}

const (
	// maxAuditExcludeActions bounds exclude_action: every entry is a prefix
	// test on every scanned record, up to auditScanCap of them.
	maxAuditExcludeActions   = 16
	maxAuditActionPrefixSize = 128
)

// parseAuditExcludeActions reads exclude_action. Blank entries are skipped
// and duplicates collapse; an entry that is empty after its optional trailing
// "*", too long, or outside [A-Za-z0-9._:/-] is an error, as is a list of more
// than maxAuditExcludeActions distinct prefixes. A lone "*" is refused rather
// than read as "exclude everything".
func parseAuditExcludeActions(raw string) ([]string, error) {
	var prefixes []string
	seen := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		prefix := strings.TrimSuffix(entry, "*")
		if prefix == "" {
			return nil, errors.New("exclude_action entries must name an action prefix")
		}
		if len(prefix) > maxAuditActionPrefixSize {
			return nil, fmt.Errorf("exclude_action entries must be at most %d characters", maxAuditActionPrefixSize)
		}
		for _, c := range prefix {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:/-", c)) {
				return nil, fmt.Errorf("exclude_action entry %q may use only letters, digits and . _ : / -", entry)
			}
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
		if len(prefixes) > maxAuditExcludeActions {
			return nil, fmt.Errorf("exclude_action takes at most %d prefixes", maxAuditExcludeActions)
		}
	}
	return prefixes, nil
}

// collectAuditPage walks the log newest-first and keeps only the requested
// window, counting the rest. Total stays exact while memory stays at one page,
// which is the whole point: the previous shape filtered a materialised copy of
// every event ever recorded to return at most maxAuditLimit of them.
//
// Two bounds keep an unbounded log from turning a page view into a long scan.
// at_from stops the walk once it reaches events older than the window, which is
// exact because the log is walked in append order. Failing that, auditScanCap
// bounds the records examined, and the response says so rather than reporting a
// partial count as if it were the whole.
func collectAuditPage(scan func(func(model.AuditEvent) bool) error, visible func(model.AuditEvent) bool, q auditQuerySpec) (auditQueryResponse, error) {
	events := make([]model.AuditEvent, 0, q.limit)
	total := 0
	scanned := 0
	complete := true
	err := scan(func(ev model.AuditEvent) bool {
		if !q.atFrom.IsZero() && ev.At.Before(q.atFrom) {
			// Append order is time order, so everything past here is older
			// still. Stopping is exact, not an approximation.
			return false
		}
		scanned++
		if visible(ev) && q.matches(ev) {
			if total >= q.offset && len(events) < q.limit {
				events = append(events, ev)
			}
			total++
		}
		if scanned >= auditScanCap {
			complete = false
			return false
		}
		return true
	})
	if err != nil {
		return auditQueryResponse{}, err
	}
	return auditQueryResponse{
		Events:   events,
		Total:    total,
		Limit:    q.limit,
		Offset:   q.offset,
		Scanned:  scanned,
		Complete: complete,
	}, nil
}

func boundedIntQuery(raw string, fallback, max int, name string) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	if value < 0 || (name == "limit" && value == 0) {
		return 0, fmt.Errorf("%s is out of range", name)
	}
	if max > 0 && value > max {
		return 0, fmt.Errorf("%s must be <= %d", name, max)
	}
	return value, nil
}

func auditEventMatches(ev model.AuditEvent, action, decision, nodeID, actorID, tokenID, scope, correlationID string) bool {
	return auditFieldMatches(ev.Action, action) &&
		auditFieldMatches(ev.Decision, decision) &&
		auditFieldMatches(ev.NodeID, nodeID) &&
		auditFieldMatches(ev.ActorID, actorID) &&
		auditFieldMatches(ev.TokenID, tokenID) &&
		auditFieldMatches(ev.Scope, scope) &&
		auditFieldMatches(ev.CorrelationID, correlationID)
}

func auditFieldMatches(value, want string) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return true
	}
	// A trailing "*" enables namespace/prefix matching, e.g. action=task.* — so a
	// geek can explore by namespace instead of guessing exact action strings.
	if strings.HasSuffix(want, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(want, "*"))
	}
	return value == want
}

func parseAuditTime(raw, name string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be an RFC3339 timestamp", name)
	}
	return t, nil
}

// auditTextMatch is the free-text "q" search: a case-insensitive substring scan
// across every human-meaningful field, including reason and metadata values.
func auditTextMatch(ev model.AuditEvent, lowerQ string) bool {
	for _, f := range []string{ev.Action, ev.Decision, ev.NodeID, ev.ActorID, ev.TokenID, ev.Scope, ev.CorrelationID, ev.Reason} {
		if strings.Contains(strings.ToLower(f), lowerQ) {
			return true
		}
	}
	for k, v := range ev.Metadata {
		if strings.Contains(strings.ToLower(k), lowerQ) || strings.Contains(strings.ToLower(v), lowerQ) {
			return true
		}
	}
	return false
}

// handleAuditVerify validates the tamper-evident audit WAL chain and reports the
// result. A broken chain returns ok=false (200) so an operator can SEE the
// tampering rather than receive a generic error.
func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	res, enabled, err := s.store.AuditWALVerify()
	if !enabled {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	out := map[string]any{"enabled": true, "ok": err == nil, "count": res.Count, "head": res.Head, "anchored": res.Anchor != nil}
	if res.Anchor != nil {
		out["anchor_count"] = res.Anchor.Count
		out["anchor_head"] = res.Anchor.Head
		if res.Anchor.Pending != nil {
			out["anchor_pending"] = res.Anchor.Pending
		}
	}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleKV(w http.ResponseWriter, r *http.Request, p principal) {
	bucket := r.URL.Query().Get("bucket")
	if bucket == "" {
		bucket = "default"
	}
	if reservedLineSecretKVBucket(bucket) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorForbidden, "bucket is reserved for typed private state"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "kv:read") {
			return
		}
		writeJSON(w, http.StatusOK, s.store.KV(bucket))
	case http.MethodPost:
		if !s.requireScope(w, p, "kv:write") {
			return
		}
		var req struct {
			Bucket string `json:"bucket"`
			Key    string `json:"key"`
			Value  string `json:"value"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if req.Bucket == "" {
			req.Bucket = bucket
		}
		if reservedLineSecretKVBucket(req.Bucket) {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorForbidden, "bucket is reserved for typed private state"))
			return
		}
		if req.Key == "" {
			writeError(w, http.StatusBadRequest, errors.New("key is required"))
			return
		}
		if err := validateStorageName(req.Bucket); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("bucket: %w", err))
			return
		}
		if err := validateStorageName(req.Key); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("key: %w", err))
			return
		}
		entry := model.KVEntry{Bucket: req.Bucket, Key: req.Key, Value: req.Value}
		if err := s.store.PutKV(entry); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "kv.put", Scope: "kv:write", Metadata: map[string]string{"bucket": req.Bucket, "key": req.Key}})
		if stored, ok := s.store.KVEntry(entry.Bucket, entry.Key); ok {
			// The store's stamped times only; the body stays this caller's write.
			entry.UpdatedAt = stored.UpdatedAt
		}
		writeJSON(w, http.StatusOK, entry)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func reservedLineSecretKVBucket(bucket string) bool {
	bucket = strings.TrimSpace(bucket)
	return bucket == vpnCoreKVBucket || bucket == "managedline/def" ||
		bucket == "vpn_users" || bucket == "vpn_user_secrets" ||
		bucket == "managed_line_secrets" || bucket == pluginTaskScheduleKVBucket
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request, p principal) {
	bucket := r.URL.Query().Get("bucket")
	if bucket == "" {
		bucket = "default"
	}
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "static:read") {
			return
		}
		objects := s.store.Static(bucket)
		if reservedAgentArtifactBucket(bucket) {
			// The reserved bucket is still part of the store, and a reader who
			// may see every other bucket may see what this one holds. What
			// stays out of reach is the bytes: nodes install them as root and
			// fetch them under a task lease, so the listing carries the path,
			// type, size and time and nothing else. The console asked for
			// this bucket and was refused outright, which read as a fault
			// rather than as a policy.
			for i := range objects {
				objects[i].Content = ""
			}
		}
		writeJSON(w, http.StatusOK, objects)
	case http.MethodPost:
		if !s.requireScope(w, p, "static:write") {
			return
		}
		var req struct {
			Bucket      string `json:"bucket"`
			Path        string `json:"path"`
			Content     string `json:"content"`
			ContentType string `json:"content_type"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if req.Bucket == "" {
			req.Bucket = bucket
		}
		if reservedAgentArtifactBucket(req.Bucket) {
			writeError(w, http.StatusForbidden, errReservedAgentArtifactBucket())
			return
		}
		if err := validateStorageName(req.Bucket); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("bucket: %w", err))
			return
		}
		clean, err := cleanObjectPath(req.Path)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		obj := model.StaticObject{Bucket: req.Bucket, Path: clean, Content: req.Content, ContentType: req.ContentType}
		if err := s.store.PutStatic(obj); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "static.put", Scope: "static:write", Metadata: map[string]string{"bucket": req.Bucket, "path": clean}})
		if stored, ok := s.store.StaticObject(obj.Bucket, obj.Path); ok {
			// The store's stamped times only; the body stays this caller's write.
			obj.UpdatedAt = stored.UpdatedAt
		}
		writeJSON(w, http.StatusOK, obj)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// handleDeleteKV removes one entry. Reserved buckets are refused for the same
// reason writes into them are: the entry is typed private state owned by the
// server or a plugin, and the generic surface is not its authority.
func (s *Server) handleDeleteKV(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Bucket string `json:"bucket"`
		Key    string `json:"key"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.Bucket == "" {
		req.Bucket = "default"
	}
	if reservedLineSecretKVBucket(req.Bucket) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorForbidden, "bucket is reserved for typed private state"))
		return
	}
	if req.Key == "" {
		writeError(w, http.StatusBadRequest, errors.New("key is required"))
		return
	}
	if _, ok := s.store.KVEntry(req.Bucket, req.Key); !ok {
		writeError(w, http.StatusNotFound, errors.New("kv entry not found"))
		return
	}
	if err := s.store.DeleteKV(req.Bucket, req.Key); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "kv.delete", Scope: "kv:write", Metadata: map[string]string{"bucket": req.Bucket, "key": req.Key}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bucket": req.Bucket, "key": req.Key})
}

// handleDeleteStatic removes one object. The agent release bucket is refused
// here as it is for writes: deleting a release is an agent-update decision and
// goes through /api/nodes/agent-updates/artifacts.
func (s *Server) handleDeleteStatic(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Bucket string `json:"bucket"`
		Path   string `json:"path"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.Bucket == "" {
		req.Bucket = "default"
	}
	if reservedAgentArtifactBucket(req.Bucket) {
		writeError(w, http.StatusForbidden, errReservedAgentArtifactBucket())
		return
	}
	clean, err := cleanObjectPath(req.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if _, ok := s.store.StaticObject(req.Bucket, clean); !ok {
		writeError(w, http.StatusNotFound, errors.New("static object not found"))
		return
	}
	if err := s.store.DeleteStatic(req.Bucket, clean); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "static.delete", Scope: "static:write", Metadata: map[string]string{"bucket": req.Bucket, "path": clean}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bucket": req.Bucket, "path": clean})
}

// handleNotifyTest delivers a one-off test notification through a channel whose
// config is supplied inline. Gated by notify:send, the dispatch half of the
// notify split, because it makes an outbound request to a caller-specified
// destination without touching any stored channel or rule.
func (s *Server) handleNotifyTest(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Channel string            `json:"channel"`
		Config  map[string]string `json:"config"`
		Title   string            `json:"title"`
		Body    string            `json:"body"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	ch, err := buildChannel(req.Channel, req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Title == "" {
		req.Title = "Lattice test"
	}
	if req.Body == "" {
		req.Body = "Notification channel verified."
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	sendErr := ch.Send(ctx, s.presentNotifyMessage(ch.Kind(), notify.Message{Title: req.Title, Body: req.Body}, eventNotifyTest, store.NotifySourceOperator))
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "notify.test", Scope: "notify:send", Metadata: map[string]string{"channel": req.Channel, "ok": fmt.Sprintf("%t", sendErr == nil)}})
	if sendErr != nil {
		writeError(w, http.StatusBadGateway, sendErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": ch.Kind()})
}

// buildChannel constructs a notify.Channel from a kind and a flat config map.
func buildChannel(kind string, cfg map[string]string) (notify.Channel, error) {
	if cfg == nil {
		cfg = map[string]string{}
	}
	switch kind {
	case "telegram":
		if cfg["token"] == "" || cfg["chat_id"] == "" {
			return nil, errors.New("telegram requires config.token and config.chat_id")
		}
		return notify.Telegram{Token: cfg["token"], ChatID: cfg["chat_id"], BaseURL: cfg["base_url"]}, nil
	case "bark":
		if cfg["base_url"] == "" || cfg["key"] == "" {
			return nil, errors.New("bark requires config.base_url and config.key")
		}
		level := cfg["level"]
		if level != "" && !slices.Contains(notify.BarkLevels, level) {
			return nil, fmt.Errorf("bark config.level must be one of %s", strings.Join(notify.BarkLevels, ", "))
		}
		return notify.Bark{BaseURL: cfg["base_url"], Key: cfg["key"], Level: level, Group: cfg["group"], URL: cfg["url"]}, nil
	case "discord":
		if cfg["webhook_url"] == "" {
			return nil, errors.New("discord requires config.webhook_url")
		}
		return notify.Discord{WebhookURL: cfg["webhook_url"]}, nil
	case "webhook":
		if cfg["url"] == "" {
			return nil, errors.New("webhook requires config.url")
		}
		return notify.Webhook{URL: cfg["url"]}, nil
	default:
		return nil, fmt.Errorf("unknown notify channel %q", kind)
	}
}

func (s *Server) handleMonitors(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "monitor:read") {
			return
		}
		monitors := s.store.Monitors()
		visible := make([]model.Monitor, 0, len(monitors))
		for _, mon := range monitors {
			if monitorVisibleToPrincipal(p, "monitor:read", mon) {
				visible = append(visible, mon)
			}
		}
		latest, err := s.store.LatestMonitorResults()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		views := s.monitorViews(visible, s.now())
		for i, mon := range visible {
			views[i].Latest = monitorLatestViews(p, mon, latest[mon.ID])
		}
		s.narrowDefinitionMonitorViews(p, visible, views)
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		if !s.requireScope(w, p, "monitor:admin") {
			return
		}
		var req model.Monitor
		if !decodeClientJSON(w, r, &req) {
			return
		}
		s.monitorSaves.Lock()
		defer s.monitorSaves.Unlock()
		req.TargetNode = strings.TrimSpace(req.TargetNode)
		if strings.TrimSpace(req.Name) == "" {
			writeError(w, http.StatusBadRequest, fieldErrorf("name", "name and target (or target_node) are required"))
			return
		}
		if strings.TrimSpace(req.Target) == "" && req.TargetNode == "" {
			writeError(w, http.StatusBadRequest, fieldErrorf("target", "name and target (or target_node) are required"))
			return
		}
		req.Alert = strings.TrimSpace(req.Alert)
		degraded, err := validMonitorAlertFor(req.Type, req.Alert, req.Degraded)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		req.Degraded = degraded
		if req.Alert == "" {
			req.Alert = model.MonitorAlertDown
		}
		if err := validMonitorAlertAfter(req.AlertAfter); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// Sources are paused through an edit of a check that exists, and
		// only the control plane binds secrets to an origin.
		req.PausedNodeIDs = nil
		req.SecretsOrigin = ""
		switch req.Type {
		case model.MonitorTypeTCP, model.MonitorTypeHTTP, model.MonitorTypeICMP, model.MonitorTypeBeacon, model.MonitorTypeDNS:
			if !req.AssignAll && len(req.NodeIDs) == 0 {
				writeError(w, http.StatusBadRequest, fieldErrorf("node_ids", "set assign_all or provide node_ids"))
				return
			}
			if req.AssignAll && principalHasNodeRestriction(p) {
				writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "restricted token cannot assign monitor to all nodes"))
				return
			}
			if !req.AssignAll && !s.requireAllNodeScopes(w, p, "monitor:admin", req.NodeIDs) {
				return
			}
			// A check that names a node reveals that node's addresses and
			// measures it, so the caller must be able to read it.
			if req.TargetNode != "" && !latencyNodeVisible(p, req.TargetNode) {
				writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden: target_node is not a node this token may read"))
				return
			}
			req.ThresholdDays = 0
			if req.IntervalSec <= 0 {
				req.IntervalSec = 30
			}
			if req.TimeoutSec <= 0 {
				req.TimeoutSec = 5
			}
			targets := s.monitorTargetsAt(s.now())
			var err error
			if req.Type != model.MonitorTypeDNS {
				err = refuseDNSFields(req)
			}
			switch {
			case err != nil:
			case req.Type == model.MonitorTypeDNS:
				err = normalizeDNSMonitor(&req, true)
			case req.Type == model.MonitorTypeHTTP:
				err = normalizeHTTPMonitor(&req, true)
			case req.Type == model.MonitorTypeICMP:
				err = targets.normalizeICMPMonitor(&req)
			case req.Type == model.MonitorTypeBeacon:
				err = targets.normalizeBeaconMonitor(&req)
			default:
				err = targets.normalizeTCPMonitor(&req)
			}
			if err == nil {
				err = validMonitorTiming(req.IntervalSec, req.TimeoutSec)
			}
			if err == nil {
				err = fieldError("interval_sec", validMonitorRun(req))
			}
			if err == nil && model.MonitorKindSendsPackets(req.Type) {
				req.Enabled = true
				err = fieldError("interval_sec", targets.checkPacketBudget(s.store.Monitors(), req))
			}
			if err != nil && apiErrorField(err) == "" {
				// The kind's own target rules: the address, or the node it names.
				err = fieldError(map[bool]string{true: "target_node", false: "target"}[req.TargetNode != ""], err)
			}
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
		case model.MonitorTypeTLS:
			if req.TargetNode != "" || req.Packets != 0 || req.ExpectStatus != "" || len(req.Headers) > 0 {
				writeError(w, http.StatusBadRequest, fieldErrorf("type", "a tls check takes a host:port target and a warning window; target_node, packets, expect_status and headers do not apply"))
				return
			}
			if err := refuseDNSFields(req); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			// A tls monitor has no node to be restricted to, so a token that
			// may only touch some nodes may not create one.
			if principalHasNodeRestriction(p) {
				writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "restricted token cannot create a server-evaluated monitor"))
				return
			}
			normalized, err := normalizeTLSMonitor(req)
			if err != nil {
				writeError(w, http.StatusBadRequest, fieldError("target", err))
				return
			}
			req = normalized
		default:
			writeError(w, http.StatusBadRequest, fieldError("type", errors.New(monitorCreateKinds)))
			return
		}
		if err := validMonitorTiming(req.IntervalSec, req.TimeoutSec); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		req.ID = id.New("mon")
		req.Version = 1
		req.Enabled = true
		// Only the control plane marks a monitor as generated; a client
		// that sends the field would make a monitor nobody can delete.
		req.ManagedBy = ""
		if err := s.store.UpsertMonitor(req); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		meta := map[string]string{"monitor_id": req.ID, "type": req.Type, "alert": req.Alert}
		if req.TargetNode != "" {
			meta["target_node"] = req.TargetNode
		}
		if req.Degraded != nil {
			meta["degraded"] = degradedRuleSummary(req.Degraded)
		}
		if len(req.Headers) > 0 {
			meta["headers"] = monitorHeaderNames(req.Headers)
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "monitor.create", Scope: "monitor:admin", Metadata: meta})
		stored, ok := s.store.Monitor(req.ID)
		if !ok {
			stored = req
		}
		writeJSON(w, http.StatusOK, s.monitorViews([]model.Monitor{stored}, s.now())[0])
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteMonitor(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	mon, ok := s.store.Monitor(req.ID)
	if ok && !monitorManageableByPrincipal(p, mon) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
		return
	}
	if ok && store.MonitorOwnerOf(mon).Generated() {
		// A generated monitor would come back on the next sync; it is
		// changed through the configuration that generates it.
		writeError(w, http.StatusConflict, generatedMonitorRefusal(mon))
		return
	}
	if err := s.store.DeleteMonitor(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "monitor.delete", Scope: "monitor:admin", Metadata: map[string]string{"monitor_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMonitorResults(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	monitorID := r.URL.Query().Get("monitor_id")
	if monitorID == "" {
		writeError(w, http.StatusBadRequest, errors.New("monitor_id is required"))
		return
	}
	mon, ok := s.store.Monitor(monitorID)
	if ok && !monitorVisibleToPrincipal(p, "monitor:read", mon) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
		return
	}
	query := r.URL.Query()
	limit := defaultMonitorResultsLimit
	if raw := query.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxMonitorResultsLimit {
			writeError(w, http.StatusBadRequest, fmt.Errorf("limit must be 1 to %d", maxMonitorResultsLimit))
			return
		}
		limit = n
	}
	allow := func(nodeID string) bool { return rbac.Allows(p.Principal, "monitor:read", nodeID) }
	var visible []store.MonitorResultRecord
	var err error
	if query.Has("node_id") {
		// One pair's history. An empty node_id names a tls monitor's pair.
		nodeID := query.Get("node_id")
		if !allow(nodeID) {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
		visible, err = s.store.MonitorPairResults(monitorID, nodeID, limit)
	} else {
		visible, err = s.store.RecentMonitorResults(monitorID, limit, allow)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, visible)
}

// monitorLatestViews is the latest list for one monitor: the pairs still
// assigned to it that the caller may read. A node taken off a monitor keeps
// its rows until the monitor is deleted, but its last reading is no longer
// what the monitor is doing.
func monitorLatestViews(p principal, mon model.Monitor, pairs []store.MonitorLatest) []monitorLatestView {
	out := make([]monitorLatestView, 0, len(pairs))
	for _, pair := range pairs {
		if !monitorPairAssigned(mon, pair.NodeID) || !rbac.Allows(p.Principal, "monitor:read", pair.NodeID) {
			continue
		}
		out = append(out, toMonitorLatestView(pair))
	}
	return out
}

// monitorPairAssigned reports whether the monitor checks from nodeID now: an
// assigned source that is not paused, or the control plane for tls.
func monitorPairAssigned(mon model.Monitor, nodeID string) bool {
	if mon.Type == model.MonitorTypeTLS {
		return nodeID == ""
	}
	return nodeID != "" && (mon.AssignAll || slices.Contains(mon.NodeIDs, nodeID)) && !slices.Contains(mon.PausedNodeIDs, nodeID)
}

func monitorVisibleToPrincipal(p principal, scope string, mon model.Monitor) bool {
	target := mon.TargetNode
	if target == "" && store.MonitorOwnerOf(mon) == store.MonitorOwnerPathSet {
		// A generated check stored before checks carried their target
		// node names it in its id.
		target, _ = latencyGeneratedTarget(mon.ID)
	}
	if target != "" && !rbac.Allows(p.Principal, scope, target) {
		// A check that names a node carries that node's address and name;
		// a principal confined to the source must also be able to read
		// the target, as the path reads demand.
		return false
	}
	if mon.AssignAll {
		return rbac.Allows(p.Principal, scope, "")
	}
	if len(mon.NodeIDs) == 0 {
		return !principalHasNodeRestriction(p) && rbac.Allows(p.Principal, scope, "")
	}
	for _, nodeID := range mon.NodeIDs {
		if rbac.Allows(p.Principal, scope, nodeID) {
			return true
		}
	}
	return false
}

func monitorManageableByPrincipal(p principal, mon model.Monitor) bool {
	// A check that names a node is managed only by a caller who may read
	// that node, as creating it required: an edit's answer carries the
	// node's resolved address.
	if mon.TargetNode != "" && !latencyNodeVisible(p, mon.TargetNode) {
		return false
	}
	if mon.AssignAll {
		return !principalHasNodeRestriction(p) && rbac.Allows(p.Principal, "monitor:admin", "")
	}
	// A monitor with no node assignment is server-evaluated (tls): there is no
	// node scope to check, so it takes the same unrestricted-admin rule the
	// read path applies. Without this it could be created and never deleted.
	if len(mon.NodeIDs) == 0 {
		return !principalHasNodeRestriction(p) && rbac.Allows(p.Principal, "monitor:admin", "")
	}
	return taskTargetsAllowed(p, "monitor:admin", mon.NodeIDs)
}

// handleAgentMonitors returns the monitors an authenticated agent should run.
func (s *Server) handleAgentMonitors(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	node, ok := s.authenticateNode(r, nodeID, bearerToken(r))
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	writeJSON(w, http.StatusOK, s.agentMonitorsFor(node, s.store.MonitorsForNode(nodeID), s.now()))
}

// agentMonitorsFor is the monitor list one agent runs (design 29 D1): the
// enabled checks assigned to it and not paused, less the kinds its agent
// does not run (an older agent would report an unknown kind as a
// failure), with every node target resolved now. A check whose node cannot
// be resolved for its kind is left out until it can. Secret header values
// are included: this list goes only to the node the check is assigned to.
func (s *Server) agentMonitorsFor(node model.Node, assigned []model.Monitor, now time.Time) []model.Monitor {
	out := make([]model.Monitor, 0, len(assigned))
	var targets *monitorTargets
	for _, mon := range assigned {
		if monitorProbeGate(node, mon) != "" {
			continue
		}
		// A beacon check goes only to a source the target's applied plan
		// approved, to a target that can answer; the key it signs with
		// comes in the same pull's config.
		if mon.Type == model.MonitorTypeBeacon && (mon.TargetNode == "" || s.beaconMonitorGate(node, mon.TargetNode, now) != "") {
			continue
		}
		if mon.TargetNode != "" && store.MonitorOwnerOf(mon).Authored() {
			if targets == nil {
				t := s.monitorTargetsAt(now)
				targets = &t
			}
			resolved, ok := targets.resolved(mon)
			if !ok {
				continue
			}
			mon = resolved
		}
		out = append(out, mon)
	}
	return out
}

// monitorViews is the read form of monitors: node targets resolved as an
// agent would be handed them now, and secret header values removed.
func (s *Server) monitorViews(monitors []model.Monitor, now time.Time) []monitorView {
	views := toMonitorViews(monitors)
	var pathSet *checkPolicy
	for i, mon := range monitors {
		if store.MonitorOwnerOf(mon) != store.MonitorOwnerPathSet {
			continue
		}
		if pathSet == nil {
			cfg, _ := s.store.LatencyProbeConfig()
			p := pathSetPolicy(cfg)
			pathSet = &p
		}
		views[i].Alert, views[i].AlertAfter = pathSet.alert, pathSet.after
	}
	var targets *monitorTargets
	for i, mon := range monitors {
		if mon.TargetNode == "" || !store.MonitorOwnerOf(mon).Authored() {
			continue
		}
		if targets == nil {
			t := s.monitorTargetsAt(now)
			targets = &t
		}
		if resolved, ok := targets.resolved(mon); ok {
			views[i].Target = resolved.Target
		}
	}
	return views
}

// notifyChannelView is the secret-free projection of a notification channel.
// Config values (tokens, webhook URLs) are never returned; only the set of
// configured keys is exposed so an operator can see what is configured.
type notifyChannelView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	ConfigKeys []string  `json:"config_keys"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// Health is joined from the outbox's health record at read time; it is
	// never part of the stored channel.
	Health notifyChannelHealthView `json:"health"`
	// FallbackChannelID takes the critical messages this channel fails
	// (notify_channel_fallback.go); CriticalEventTypes names them, so the
	// console never keeps its own copy of the list.
	FallbackChannelID  string   `json:"fallback_channel_id,omitempty"`
	CriticalEventTypes []string `json:"critical_event_types"`
}

func toNotifyChannelView(c model.NotifyChannel, h store.NotifyChannelHealth, opts store.NotifyChannelOptions, now time.Time) notifyChannelView {
	keys := make([]string, 0, len(c.Config))
	for k := range c.Config {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return notifyChannelView{ID: c.ID, Name: c.Name, Kind: c.Kind, ConfigKeys: keys, Enabled: c.Enabled, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt, Health: toNotifyChannelHealthView(h, now),
		FallbackChannelID: opts.FallbackChannelID, CriticalEventTypes: notifyCriticalEventList()}
}

func (s *Server) handleNotifyChannels(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		// The list carries each channel's delivery health, which is notify
		// history, so it is guarded like the rest of that surface.
		if s.refuseConfinedNotifyRead(w, p, "notify.channel.list") {
			return
		}
		channels := s.store.NotifyChannels()
		health := s.store.NotifyChannelHealths()
		opts := s.store.NotifyChannelOptionsByChannel()
		now := s.now()
		views := make([]notifyChannelView, 0, len(channels))
		for _, c := range channels {
			views = append(views, toNotifyChannelView(c, health[c.ID], opts[c.ID], now))
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		// Channels route fleet-wide security telemetry to external endpoints;
		// a confined token registering its own webhook is a cross-node exfil
		// path, not channel administration.
		if s.refuseConfinedFleetWrite(w, p, "notify.channel.upsert", "notify:admin") {
			return
		}
		var req struct {
			ID      string            `json:"id"`
			Name    string            `json:"name"`
			Kind    string            `json:"kind"`
			Config  map[string]string `json:"config"`
			Enabled *bool             `json:"enabled"`
			// FallbackChannelID takes this channel's failed critical
			// messages; nil keeps the stored value, "" clears it.
			FallbackChannelID *string `json:"fallback_channel_id"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Name) == "" {
			writeError(w, http.StatusBadRequest, errors.New("name is required"))
			return
		}
		// Validate the channel config eagerly by constructing it.
		if _, err := buildChannel(req.Kind, req.Config); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		channelID := strings.TrimSpace(req.ID)
		if channelID == "" {
			channelID = id.New("notify")
		} else if err := validateNotifyID(channelID); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("id: %w", err))
			return
		}
		channel := model.NotifyChannel{
			ID:      channelID,
			Name:    req.Name,
			Kind:    req.Kind,
			Config:  req.Config,
			Enabled: req.Enabled == nil || *req.Enabled,
		}
		existingChannels := s.store.NotifyChannels()
		for _, existing := range existingChannels {
			if existing.ID == channel.ID {
				channel.CreatedAt = existing.CreatedAt
				break
			}
		}
		opts := s.store.NotifyChannelOptionsByChannel()[channel.ID]
		if req.FallbackChannelID != nil {
			opts.FallbackChannelID = strings.TrimSpace(*req.FallbackChannelID)
		}
		if err := validateNotifyChannelFallback(opts.FallbackChannelID, channel.ID, existingChannels); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.UpsertNotifyChannelWithOptions(channel, opts); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		action := "notify.channel.create"
		if req.ID != "" {
			action = "notify.channel.update"
		}
		metadata := map[string]string{"channel_id": channel.ID, "kind": channel.Kind}
		if opts.FallbackChannelID != "" {
			metadata["fallback_channel_id"] = opts.FallbackChannelID
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: action, Scope: "notify:admin", Metadata: metadata})
		if stored, ok := s.store.NotifyChannel(channel.ID); ok {
			// The store's stamped times only; the body stays this caller's write.
			channel.CreatedAt, channel.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
		}
		health, _ := s.store.NotifyChannelHealth(channel.ID)
		writeJSON(w, http.StatusOK, toNotifyChannelView(channel, health, opts, s.now()))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "notify.channel.delete", "notify:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if err := s.store.DeleteNotifyChannel(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "notify.channel.delete", Scope: "notify:admin", Metadata: map[string]string{"channel_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNotifyRules(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		rules := s.store.NotifyRules()
		opts := s.store.NotifyRuleOptionsByRule()
		views := make([]notifyRuleView, 0, len(rules))
		for _, rule := range rules {
			views = append(views, toNotifyRuleView(rule, opts[rule.ID]))
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": views})
	case http.MethodPost:
		if s.refuseConfinedFleetWrite(w, p, "notify.rule.upsert", "notify:admin") {
			return
		}
		var req struct {
			ID            string   `json:"id"`
			Name          string   `json:"name"`
			EventTypes    []string `json:"event_types"`
			ChannelIDs    []string `json:"channel_ids"`
			TitleTemplate string   `json:"title_template"`
			BodyTemplate  string   `json:"body_template"`
			Enabled       *bool    `json:"enabled"`
			// FallbackChannelID is absent to keep the rule's current fallback,
			// empty to clear it, or a channel id.
			FallbackChannelID *string `json:"fallback_channel_id"`
			notifyRuleOptionsRequest
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		channels := s.store.NotifyChannels()
		rule, err := normalizeNotifyRule(req.ID, req.Name, req.EventTypes, req.ChannelIDs, req.TitleTemplate, req.BodyTemplate, req.Enabled, channels)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if existingRules := s.store.NotifyRules(); rule.ID != "" {
			for _, existing := range existingRules {
				if existing.ID == rule.ID {
					rule.CreatedAt = existing.CreatedAt
					break
				}
			}
		}
		opts := s.store.NotifyRuleOptionsByRule()[rule.ID]
		if req.FallbackChannelID != nil {
			opts.FallbackChannelID = strings.TrimSpace(*req.FallbackChannelID)
		}
		if err := validateNotifyFallback(opts.FallbackChannelID, rule, channels); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if opts, err = applyNotifyRuleOptions(opts, req.notifyRuleOptionsRequest); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.UpsertNotifyRuleWithOptions(rule, opts); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		metadata := map[string]string{"rule_id": rule.ID}
		if opts.FallbackChannelID != "" {
			metadata["fallback_channel_id"] = opts.FallbackChannelID
		}
		if on, after, level := escalationPolicy(opts); on {
			metadata["escalation"] = fmt.Sprintf("after %s at %s", after, level)
		} else {
			metadata["escalation"] = "off"
		}
		if qh := opts.QuietHours; qh != nil {
			metadata["quiet_hours"] = qh.Start + "-" + qh.End + " " + qh.TimeZone
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "notify.rule.upsert", Scope: "notify:admin", Metadata: metadata})
		if stored, ok := s.store.NotifyRule(rule.ID); ok {
			// The store's stamped times only; the body stays this caller's write.
			rule.CreatedAt, rule.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
		}
		writeJSON(w, http.StatusOK, toNotifyRuleView(rule, opts))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteNotifyRule(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "notify.rule.delete", "notify:admin") {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeError(w, http.StatusBadRequest, errors.New("id is required"))
		return
	}
	if err := s.store.DeleteNotifyRule(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "notify.rule.delete", Scope: "notify:admin", Metadata: map[string]string{"rule_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// notifyEvent fans a message out to every enabled notification channel,
// asynchronously so it never blocks the triggering request.
func (s *Server) notifyEvent(title, body string) {
	s.notifyEventTyped(classifyNotifyEvent(title), title, body)
}

// notifyEventTyped is notifyEvent with the event type supplied instead of
// inferred. Callers that know what happened should use it. The deliveries are
// in the outbox when it returns; sending happens on the drainer.
func (s *Server) notifyEventTyped(eventType, title, body string) {
	s.enqueueNotifyEvent(eventType, title, body, notifyEnqueue{source: store.NotifySourceServer})
}

func notifyRuleMatches(rule model.NotifyRule, eventType string) bool {
	if len(rule.EventTypes) == 0 {
		return true
	}
	for _, candidate := range rule.EventTypes {
		if candidate == "*" || candidate == eventType {
			return true
		}
	}
	return false
}

// renderNotifyTemplate expands a rule's template.
//
// It delegates to the single-pass renderer rather than looping ReplaceAll over
// the variable map, which was both order-dependent (Go randomises map iteration,
// so identical inputs could render differently between runs) and self-feeding:
// each replacement scanned the output of the previous one, so a value that
// contained a placeholder was expanded as if the operator had written it.
//
// That began to matter once webhook data reached this renderer. Caller values
// are stripped of "{{" and "}}" individually, but two adjacent fields can still
// reconstruct a delimiter across the join, and the old loop would then expand
// it. Scanning the template once and never rescanning a substituted value
// removes the class rather than relying on every producer upstream.
func renderNotifyTemplate(tmpl, fallback string, vars map[string]string) string {
	return renderWebhookTemplate(tmpl, fallback, vars)
}

func classifyNotifyEvent(title string) string {
	switch {
	case strings.Contains(title, "Monitor recovered"):
		return EventMonitorRecovered
	case strings.Contains(title, "Monitor down"):
		return EventMonitorDown
	case strings.Contains(title, "SSH login after repeated failures"):
		return EventSSHCompromiseSuspected
	case strings.Contains(title, "SSH login"):
		return "ssh.login"
	case strings.HasPrefix(title, "Lattice proxy quota"):
		return "proxy.quota"
	case strings.HasPrefix(title, "Lattice proxy expiry"):
		return "proxy.expiry"
	case strings.HasPrefix(title, "Lattice renewal"):
		return "inventory.renewal"
	case strings.Contains(title, "2FA attempt limit"):
		return "auth.2fa_limit"
	default:
		return "generic"
	}
}

func normalizeNotifyRule(idValue, name string, eventTypes, channelIDs []string, titleTemplate, bodyTemplate string, enabled *bool, channels []model.NotifyChannel) (model.NotifyRule, error) {
	idValue = strings.TrimSpace(idValue)
	if idValue == "" {
		idValue = id.New("notify_rule")
	} else if err := validateNotifyID(idValue); err != nil {
		return model.NotifyRule{}, fmt.Errorf("id: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return model.NotifyRule{}, errors.New("name is required")
	}
	cleanEvents, err := normalizeNotifyEvents(eventTypes)
	if err != nil {
		return model.NotifyRule{}, err
	}
	existingChannels := map[string]bool{}
	for _, channel := range channels {
		existingChannels[channel.ID] = true
	}
	cleanChannels := []string{}
	seenChannels := map[string]bool{}
	for _, channelID := range channelIDs {
		channelID = strings.TrimSpace(channelID)
		if channelID == "" {
			continue
		}
		if !existingChannels[channelID] {
			return model.NotifyRule{}, fmt.Errorf("channel %q does not exist", channelID)
		}
		if !seenChannels[channelID] {
			seenChannels[channelID] = true
			cleanChannels = append(cleanChannels, channelID)
		}
	}
	if len(cleanChannels) == 0 {
		return model.NotifyRule{}, errors.New("at least one channel is required")
	}
	rule := model.NotifyRule{
		ID:            idValue,
		Name:          name,
		EventTypes:    cleanEvents,
		ChannelIDs:    cleanChannels,
		TitleTemplate: strings.TrimSpace(titleTemplate),
		BodyTemplate:  strings.TrimSpace(bodyTemplate),
		Enabled:       enabled == nil || *enabled,
	}
	return rule, nil
}

func normalizeNotifyEvents(eventTypes []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, eventType := range eventTypes {
		eventType = strings.TrimSpace(strings.ToLower(eventType))
		if eventType == "" {
			continue
		}
		if err := validateNotifyEventType(eventType); err != nil {
			return nil, err
		}
		if eventType == "*" {
			return []string{"*"}, nil
		}
		if !seen[eventType] {
			seen[eventType] = true
			out = append(out, eventType)
		}
	}
	if len(out) == 0 {
		return []string{"*"}, nil
	}
	sort.Strings(out)
	return out, nil
}

func validateNotifyEventType(eventType string) error {
	if eventType == "*" {
		return nil
	}
	if len(eventType) > 64 {
		return errors.New("event type is too long")
	}
	for _, r := range eventType {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-' {
			continue
		}
		return fmt.Errorf("invalid event type %q", eventType)
	}
	return nil
}

func validateNotifyID(value string) error {
	if value == "" || len(value) > 128 {
		return errors.New("invalid id")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return errors.New("id contains control characters")
		}
	}
	return nil
}

// Typed notification kinds for monitors, declared beside their emitter. They
// used to be inferred from an emoji title by classifyNotifyEvent, which still
// maps those titles for anything that sends them untyped.
const (
	EventMonitorDown      = "monitor.down"
	EventMonitorRecovered = "monitor.recovered"
)

// notifyMonitorTransition decides monitor.down and monitor.recovered for one
// (monitor, node) pair. priorFailStreak is the pair's failures in a row
// before current, as the store recorded it with current.
//
// monitor.down waits for two failures in a row: a single failed probe is a
// dropped packet or a busy target as often as an outage, and paging on it
// teaches the operator to ignore the page. monitor.recovered follows only a
// run that paged, so the phone's last message is always true. Both read the
// failure streak the store keeps per pair. The hot store writes it in the same
// transaction as the result, and the JSON fallback writes the second failure
// of a run at once, so a restart never repeats a page, and a run that paged
// before the restart still announces its recovery. A result the store held
// already (a retried batch) is never passed here.
//
// The result opens or resolves the pair's incident (incidents.go), and the
// sweep sends what that owes: an all-nodes monitor whose target goes down
// pages once, naming every node. The decision is stored with the incident, so
// a process that dies before the sweep still sends the page after the
// restart, and a retried result comes back as a duplicate that decides
// nothing.
func (s *Server) notifyMonitorTransition(nodeID string, current model.MonitorResult, priorFailStreak int) {
	if current.Success && priorFailStreak == 0 {
		return
	}
	mon, _ := s.store.Monitor(current.MonitorID)
	policy := s.monitorPolicy(mon)
	after := policy.after
	if !current.Success && priorFailStreak != after-1 {
		return
	}
	if !policy.pagesDown() {
		// Generated latency checks page only when the path set's policy
		// says so (off by default): a path from China drops probes
		// routinely, and twenty targets would page twenty times. A check
		// whose alert policy is off never pages; the incident sweep closes
		// what it had open when the policy changed.
		return
	}
	if mon.ID == "" {
		mon.ID = current.MonitorID
	}
	name, where := s.monitorNames(mon, nodeID)
	key := incidentKey(EventMonitorDown, nodeID, current.MonitorID)
	now := s.now()
	if current.Success {
		s.resolveIncident(key, now, incidentMessage{
			title:  fmt.Sprintf("Monitor recovered: %s on %s", name, where),
			detail: fmt.Sprintf("%s on %s is back up (%.1fms).", name, where, current.LatencyMs),
			line:   fmt.Sprintf("%s on %s: back up (%.1fms)", name, where, current.LatencyMs),
		})
		return
	}
	// Since is this server's clock at the second failure; the result's own
	// At is the agent's clock.
	s.openIncident(incidentSignal{
		kind: EventMonitorDown, nodeID: nodeID, monitorID: current.MonitorID,
		subject: name + " on " + where, since: now, sortKey: name + "\x00" + where,
		msg: monitorDownMessage(name, where, current.Error, after),
	}, now)
}

// monitorNames is how a monitor and where it runs read in a message. A node
// monitor names the node by its name. A server-evaluated monitor (tls) has no
// node, so it names the target it dialled.
func (s *Server) monitorNames(mon model.Monitor, nodeID string) (name, where string) {
	name = strings.TrimSpace(mon.Name)
	if name == "" {
		name = mon.ID
	}
	where = s.nodeDisplayName(nodeID)
	if nodeID == "" {
		where = strings.TrimSpace(mon.Target)
		if where == "" {
			where = "the control plane"
		}
	}
	return name, where
}

func monitorDownMessage(name, where, errText string, after int) incidentMessage {
	detail := strings.TrimSpace(errText)
	if detail == "" {
		detail = "probe failed"
	}
	return incidentMessage{
		title:  fmt.Sprintf("Monitor down: %s on %s", name, where),
		detail: fmt.Sprintf("%s on %s failed %s: %s", name, where, monitorFailCount(after), detail),
		line:   fmt.Sprintf("%s on %s: %s", name, where, detail),
	}
}

// monitorFailCount says how many failures in a row a page waited for.
func monitorFailCount(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice in a row"
	default:
		return fmt.Sprintf("%d times in a row", n)
	}
}

// handleAgentEvent ingests an out-of-band event from an authenticated agent
// (currently SSH login notifications) and turns it into an audit record plus a
// notification.
func (s *Server) handleAgentEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		agentAuthRequest
		Kind    string `json:"kind"`
		User    string `json:"user"`
		Address string `json:"address"`
		Method  string `json:"method"`
		Message string `json:"message"`
		// Pressure carries an aggregated authentication-pressure window. The
		// agent bounds it; the server clamps it again on receipt, because the
		// host reporting is the one this feature exists to watch.
		Pressure *sshPressurePayload `json:"pressure"`
	}
	if !decodeAgentJSON(w, r, &req) {
		return
	}
	if _, ok := s.authenticateAgentRequest(r, req.NodeID); !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	switch req.Kind {
	case "ssh_pressure":
		s.handleSSHPressure(req.NodeID, req.Pressure)
	case "ssh_login":
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "ssh.login", Decision: "observe", Metadata: map[string]string{"user": req.User, "address": req.Address, "method": req.Method}})
		s.emitNotify("🔐 SSH login", fmt.Sprintf("node %s: %s logged in from %s (%s)", req.NodeID, req.User, req.Address, req.Method))
	default:
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "agent.event", Decision: "observe", Metadata: map[string]string{"kind": req.Kind, "message": req.Message}})
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ddnsView is the secret-free projection of a DDNS profile returned to clients.
// Credentials (Cloudflare token, webhook headers) are never serialized.
type ddnsView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NodeID     string   `json:"node_id"`
	Provider   string   `json:"provider"`
	Domains    []string `json:"domains"`
	EnableIPv4 bool     `json:"enable_ipv4"`
	EnableIPv6 bool     `json:"enable_ipv6"`
	MaxRetries int      `json:"max_retries"`
	TTL        int      `json:"ttl"`
	// IntervalSeconds and the comment fields must be returned, not just
	// stored: the edit form reads the profile back to prefill itself, so a
	// field the view withholds is a field every edit silently resets.
	IntervalSeconds int       `json:"interval_seconds,omitempty"`
	RecordType      string    `json:"record_type,omitempty"`
	CNAMETarget     string    `json:"cname_target,omitempty"`
	CommentMode     string    `json:"comment_mode,omitempty"`
	RecordComment   string    `json:"record_comment,omitempty"`
	HasCredential   bool      `json:"has_credential"`
	WebhookURL      string    `json:"webhook_url,omitempty"`
	WebhookMethod   string    `json:"webhook_method,omitempty"`
	LastIPv4        string    `json:"last_ipv4,omitempty"`
	LastIPv6        string    `json:"last_ipv6,omitempty"`
	LastTarget      string    `json:"last_target,omitempty"`
	LastRunAt       time.Time `json:"last_run_at,omitzero"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	// Warnings come only with a save: things that will stop or mislead this
	// profile which the save itself does not refuse.
	Warnings []string `json:"warnings,omitempty"`
}

func toDDNSView(p model.DDNSProfile) ddnsView {
	return ddnsView{
		ID: p.ID, Name: p.Name, NodeID: p.NodeID, Provider: p.Provider, Domains: p.Domains,
		EnableIPv4: p.EnableIPv4, EnableIPv6: p.EnableIPv6, MaxRetries: p.MaxRetries, TTL: p.TTL,
		IntervalSeconds: p.IntervalSeconds,
		HasCredential:   p.CFAPIToken != "" || p.WebhookHeaders != "",
		WebhookURL:      p.WebhookURL, WebhookMethod: p.WebhookMethod,
		CommentMode: p.CommentMode, RecordComment: p.RecordComment,
		RecordType: p.RecordType, CNAMETarget: p.CNAMETarget, LastTarget: p.LastTarget,
		LastIPv4: p.LastIPv4, LastIPv6: p.LastIPv6, LastRunAt: p.LastRunAt, LastError: p.LastError,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}

func (s *Server) handleDDNS(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		profiles := s.store.DDNSProfiles()
		views := make([]ddnsView, 0, len(profiles))
		for _, pr := range profiles {
			if rbac.Allows(p.Principal, "ddns:admin", pr.NodeID) {
				views = append(views, toDDNSView(pr))
			}
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		var req model.DDNSProfile
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Name) == "" || req.NodeID == "" || len(req.Domains) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("name, node_id and at least one domain are required"))
			return
		}
		if !s.requireNodeScope(w, p, "ddns:admin", req.NodeID) {
			return
		}
		if !req.EnableIPv4 && !req.EnableIPv6 {
			req.EnableIPv4 = true
		}
		if err := ddns.ValidateCommentSettings(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		req.RecordType = strings.TrimSpace(req.RecordType)
		if ddns.IsCNAME(req) {
			req.CNAMETarget = ddns.NormalizeHost(req.CNAMETarget)
		}
		if err := ddns.ValidateRecordSettings(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// An id in the body means "edit this profile". Without this the handler
		// minted a fresh id on every POST, so a profile could be created and
		// then never changed: re-submitting it produced a duplicate instead of
		// an update, and the only way to fix a typo or rotate a token was to
		// delete and recreate.
		action := "ddns.create"
		if existingID := strings.TrimSpace(req.ID); existingID != "" {
			existing, ok := s.store.DDNSProfile(existingID)
			if !ok {
				writeError(w, http.StatusNotFound, errors.New("ddns profile not found"))
				return
			}
			// Re-pointing a profile at another node needs authority over the
			// node it is leaving as well as the one it is joining.
			if existing.NodeID != req.NodeID && !s.requireNodeScope(w, p, "ddns:admin", existing.NodeID) {
				return
			}
			req.ID = existing.ID
			req.CreatedAt = existing.CreatedAt
			// Credentials are redacted by toDDNSView, so an edit that leaves
			// them blank cannot mean "clear it" - the client never had the
			// value to send back. Blank keeps what is stored; a non-empty
			// value replaces it.
			if strings.TrimSpace(req.CFAPIToken) == "" {
				req.CFAPIToken = existing.CFAPIToken
			}
			if strings.TrimSpace(req.WebhookHeaders) == "" {
				req.WebhookHeaders = existing.WebhookHeaders
			}
			// Run status belongs to the runner, not to whoever is editing.
			req.LastIPv4, req.LastIPv6 = existing.LastIPv4, existing.LastIPv6
			req.LastTarget = existing.LastTarget
			req.LastRunAt, req.LastError = existing.LastRunAt, existing.LastError
			action = "ddns.update"
		} else {
			req.ID = id.New("ddns")
		}
		if err := s.ddnsCNAMEConflicts(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// Each record type keeps only its own status, so a profile switched
		// from one type to the other shows nothing as published until a run
		// has published it, and the sweep sees the address as unpublished.
		if ddns.IsCNAME(req) {
			req.LastIPv4, req.LastIPv6 = "", ""
		} else {
			req.LastTarget = ""
		}
		// Validate the provider configuration eagerly by constructing it.
		if _, err := s.ddnsProvider(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.UpsertDDNSProfile(req); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: action, Scope: "ddns:admin", Metadata: map[string]string{"ddns_id": req.ID, "provider": req.Provider, "record_type": ddnsRecordTypeLabel(req), "comment_mode": ddnsCommentModeLabel(req)}})
		if stored, ok := s.store.DDNSProfile(req.ID); ok {
			// The store's stamped times only; the body stays this caller's write.
			req.CreatedAt, req.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
		}
		view := toDDNSView(req)
		view.Warnings = s.ddnsSaveWarnings(r.Context(), req)
		writeJSON(w, http.StatusOK, view)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// ddnsCNAMEConflicts refuses a CNAME profile that other configuration makes
// unworkable: a chain into another CNAME profile, which can close into a
// loop, and a name a DNS deployment publishes A or AAAA records for, which a
// CNAME cannot share. The deployment side refuses the same pair, so neither
// save order gets there. This checks operator input and holds no lock, so two
// saves racing each other can still both pass.
func (s *Server) ddnsCNAMEConflicts(p model.DDNSProfile) error {
	if !ddns.IsCNAME(p) {
		return nil
	}
	if err := ddns.CNAMEChainError(p, s.store.DDNSProfiles()); err != nil {
		return err
	}
	for _, dep := range s.store.DNSDeployments() {
		if dep.Engine == model.DNSEngineExternal || dep.Hostname == "" {
			continue
		}
		for _, domain := range p.Domains {
			if ddns.NormalizeHost(domain) == ddns.NormalizeHost(dep.Hostname) {
				return fmt.Errorf("%s is the hostname the DNS deployment %q publishes A or AAAA records for; a name cannot hold a CNAME and other records", ddns.NormalizeHost(domain), dep.Name)
			}
		}
	}
	return nil
}

// cnameProfilePublishing returns the CNAME profile that publishes name, if
// any.
func (s *Server) cnameProfilePublishing(name string) (model.DDNSProfile, bool) {
	name = ddns.NormalizeHost(name)
	for _, p := range s.store.DDNSProfiles() {
		if !ddns.IsCNAME(p) {
			continue
		}
		for _, domain := range p.Domains {
			if ddns.NormalizeHost(domain) == name {
				return p, true
			}
		}
	}
	return model.DDNSProfile{}, false
}

// ddnsCommentModeLabel names a profile's comment mode for the audit trail,
// spelling the empty mode of an older profile as the default it behaves as.
func ddnsCommentModeLabel(p model.DDNSProfile) string {
	if mode := strings.TrimSpace(p.CommentMode); mode != "" {
		return mode
	}
	return model.DDNSCommentDefault
}

// ddnsRecordTypeLabel names a profile's record type for the audit trail,
// spelling the empty type of an older profile as the address type it is.
func ddnsRecordTypeLabel(p model.DDNSProfile) string {
	if ddns.IsCNAME(p) {
		return model.DDNSRecordCNAME
	}
	return model.DDNSRecordAddress
}

// ddnsSaveWarnings looks for what will stop or mislead a profile without
// refusing the save: a record already holding one of its names that the
// profile's records cannot share it with, a name Lattice cannot read back
// with the profile's credential, a node behind NAT, whose public IP is only
// where its traffic leaves, and a CNAME target that does not resolve.
//
// A CNAME profile gets no NAT warning: pointing at the provider's inbound
// hostname is the right setup for a node behind NAT.
//
// The target lookup and the record reads each get their own time budget: a
// resolver that hangs must not leave the reads an expired context and turn
// every name into "could not read the existing records".
func (s *Server) ddnsSaveWarnings(parent context.Context, profile model.DDNSProfile) []string {
	var warnings []string
	cname := ddns.IsCNAME(profile)
	if cname {
		lookupCtx, cancelLookup := context.WithTimeout(parent, s.ddnsLookupTimeout)
		addrs, err := s.ddnsLookupHost(lookupCtx, profile.CNAMETarget)
		cancelLookup()
		if err != nil || len(addrs) == 0 {
			reason := "it has no addresses"
			if err != nil {
				reason = err.Error()
			}
			warnings = append(warnings, fmt.Sprintf("%s does not resolve from the control plane (%s). The profile is saved, but its records will not reach the node until that name resolves.",
				profile.CNAMETarget, reason))
		}
	} else if inv, ok := s.singBoxInventory(profile.NodeID); ok {
		edge := strings.TrimSpace(inv.ProviderEdge)
		if edge != "" || strings.EqualFold(strings.TrimSpace(inv.Network), "nat") {
			reached := ""
			if edge != "" {
				reached = " and is reached through " + edge
			}
			warnings = append(warnings, fmt.Sprintf("%s is behind NAT%s. The public IP Lattice sees for it is only where its traffic leaves, so a record pointing there may not reach the node.",
				s.ddnsNodeName(profile.NodeID), reached))
		}
	}
	prov, err := s.ddnsProvider(profile)
	if err != nil {
		return warnings
	}
	inspector, ok := prov.(ddns.Inspector)
	if !ok {
		return warnings
	}
	ctx, cancel := context.WithTimeout(parent, ddnsSaveInspectTimeout)
	defer cancel()
	for _, domain := range profile.Domains {
		existing, err := inspector.RecordsAt(ctx, domain)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Lattice could not read the existing records for %s: %v", domain, err))
			continue
		}
		if cname {
			if blockers := ddns.CNAMEBlockers(existing); len(blockers) > 0 {
				warnings = append(warnings, ddns.CNAMEConflictSentence(domain, blockers))
			}
		} else if blocker, ok := ddns.BlockingRecord(existing); ok {
			warnings = append(warnings, ddns.ConflictSentence(domain, blocker))
		}
	}
	return warnings
}

// ddnsNodeName is the name a record comment and a warning call a node by.
func (s *Server) ddnsNodeName(nodeID string) string {
	if node, ok := s.store.Node(nodeID); ok && strings.TrimSpace(node.Name) != "" {
		return strings.TrimSpace(node.Name)
	}
	return nodeID
}

// ddnsRun is what a publish knows beyond the profile. refreshComment is set
// only for an operator's "Run now", the one run that rewrites a comment when
// no address moved.
func (s *Server) ddnsRun(profile model.DDNSProfile, refreshComment bool) ddns.Run {
	lattice := ""
	if parsed, err := url.Parse(s.publicURL); err == nil {
		lattice = parsed.Hostname()
	}
	return ddns.Run{
		NodeName:       s.ddnsNodeName(profile.NodeID),
		Lattice:        lattice,
		Now:            s.now().UTC(),
		RefreshComment: refreshComment,
	}
}

func (s *Server) handleDeleteDDNS(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID := ""
	if profile, ok := s.store.DDNSProfile(req.ID); ok {
		nodeID = profile.NodeID
		if !s.requireNodeScope(w, p, "ddns:admin", profile.NodeID) {
			return
		}
	}
	if err := s.store.DeleteDDNSProfile(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "ddns.delete", Scope: "ddns:admin", Metadata: map[string]string{"ddns_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

const (
	// ddnsSweepTick is how often the sweep wakes up. It is deliberately finer
	// than any profile's own interval so that a profile asking for five
	// minutes actually gets five, rather than five rounded up to whatever the
	// slowest profile wanted.
	ddnsSweepTick = time.Minute
	// ddnsDefaultInterval applies to a profile that does not set its own.
	ddnsDefaultInterval = 5 * time.Minute
	// ddnsSaveLookupTimeout bounds the save-time lookup of a CNAME target.
	ddnsSaveLookupTimeout = 5 * time.Second
	// ddnsSaveInspectTimeout bounds the save-time reads of the records
	// already on a profile's names.
	ddnsSaveInspectTimeout = 10 * time.Second
)

// ddnsDue reports whether a profile may be attempted again.
//
// The clock is LastRunAt, which only advances on an actual attempt, so a
// profile the sweep skips because nothing changed stays due and costs one
// comparison per tick. What the interval really spaces out is retries: a
// profile whose provider is rejecting the write records an attempt each time,
// and a datacenter machine set to twelve hours then retries twice a day
// instead of nearly three hundred times.
func ddnsDue(p model.DDNSProfile, now time.Time) bool {
	if p.LastRunAt.IsZero() {
		return true
	}
	interval := time.Duration(p.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = ddnsDefaultInterval
	}
	return !now.Before(p.LastRunAt.Add(interval))
}

// startDDNSSweep republishes profiles whose node address moved.
//
// Profiles used to run only when an operator pressed the button, which made
// them useless for the case DDNS exists for: a residential address changes on
// its own schedule and the record silently went stale until somebody noticed.
func (s *Server) startDDNSSweep() {
	go func() {
		for {
			time.Sleep(ddnsSweepTick)
			s.sweepDDNSOnce()
		}
	}()
}

// sweepDDNSOnce publishes one round and reports how many profiles it wrote.
func (s *Server) sweepDDNSOnce() int {
	written := 0
	now := s.now()
	for _, listed := range s.store.DDNSProfiles() {
		if !ddnsDue(listed, now) {
			continue
		}
		if s.sweepDDNSProfile(listed.ID, now) {
			written++
		}
	}
	return written
}

// lockDDNSProfile takes the run lock of one profile and returns its release.
// The lock outlives the profile; one mutex per profile id ever saved is a
// few bytes each.
func (s *Server) lockDDNSProfile(id string) func() {
	v, _ := s.ddnsRunLocks.LoadOrStore(id, new(sync.Mutex))
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// sweepDDNSProfile is the sweep's turn at one profile. It holds the profile's
// run lock and reads the profile again under it, so a run or an edit that
// finished while the sweep waited is what it decides on. It reports whether it
// ran the profile.
func (s *Server) sweepDDNSProfile(id string, now time.Time) bool {
	unlock := s.lockDDNSProfile(id)
	defer unlock()
	profile, ok := s.store.DDNSProfile(id)
	if !ok || !ddnsDue(profile, now) {
		return false
	}
	// A CNAME points at the provider's hostname, not at the node, so it runs
	// whether or not the node is still there.
	if ddns.IsCNAME(profile) {
		return s.sweepDDNSCNAME(profile, now)
	}
	node, ok := s.store.Node(profile.NodeID)
	if !ok {
		return false
	}
	v4, v6 := "", ""
	if profile.EnableIPv4 {
		v4 = strings.TrimSpace(node.PublicIP)
	}
	if profile.EnableIPv6 {
		v6 = strings.TrimSpace(node.PublicIPv6)
	}
	if v4 == "" && v6 == "" {
		return false
	}
	// Publish only what changed. Comparing against what this profile last
	// published keeps a stable fleet from spending provider rate limit on
	// rewrites of values that are already correct.
	//
	// A profile whose last run failed is always retried, because the
	// address is unchanged in exactly the case that matters: a credential
	// was wrong and has since been fixed, and nothing else would ever
	// prompt another attempt.
	unchanged := (v4 == "" || v4 == profile.LastIPv4) && (v6 == "" || v6 == profile.LastIPv6)
	if unchanged && profile.LastError == "" {
		return false
	}
	if err := s.runDDNSWithAudit(profile, v4, v6, s.recordAudit, false); err != nil {
		s.logger.Printf("ddns sweep: %s (%s): %v", profile.Name, profile.NodeID, err)
		return false
	}
	return true
}

// sweepDDNSCNAME is the scheduled check of a CNAME profile, which no address
// change ever triggers. Its interval is how often Lattice confirms the CNAME
// is still there and still points at the target, and it repairs one somebody
// retargeted or removed by hand. A profile found in sync, with nothing failed
// and nothing edited since its last run, only advances its clock: no write
// and no audit record every interval. It reports whether it ran the profile.
// The caller holds the profile's run lock.
func (s *Server) sweepDDNSCNAME(profile model.DDNSProfile, now time.Time) bool {
	if profile.LastError == "" && profile.LastTarget == profile.CNAMETarget {
		if prov, err := s.ddnsProvider(profile); err == nil {
			if inspector, ok := prov.(ddns.Inspector); ok {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				inSync, err := ddns.CNAMEInSync(ctx, inspector, profile)
				cancel()
				if err == nil && inSync {
					if err := s.store.RecordDDNSRun(profile.ID, store.DDNSRunOutcome{At: now.UTC(), CNAME: true, Target: profile.CNAMETarget}); err != nil {
						s.logger.Printf("ddns: persist profile %s: %v", profile.ID, err)
					}
					return false
				}
			}
		}
	}
	if err := s.runDDNSWithAudit(profile, "", "", s.recordAudit, false); err != nil {
		s.logger.Printf("ddns sweep: %s (%s): %v", profile.Name, profile.NodeID, err)
		return false
	}
	return true
}

// handleRunDDNS manually triggers a profile using its bound node's current
// public IP, synchronously, so an operator (or a test) gets the outcome inline.
func (s *Server) handleRunDDNS(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	profile, ok := s.store.DDNSProfile(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("ddns profile not found"))
		return
	}
	if !s.requireNodeScope(w, p, "ddns:admin", profile.NodeID) {
		return
	}
	// Wait for a run already in flight, then act on the profile as it is
	// stored after it: the sweep may have just published it, and an edit may
	// have moved it to another node.
	unlock := s.lockDDNSProfile(profile.ID)
	defer unlock()
	scoped := profile.NodeID
	if profile, ok = s.store.DDNSProfile(req.ID); !ok {
		writeError(w, http.StatusNotFound, errors.New("ddns profile not found"))
		return
	}
	if profile.NodeID != scoped && !s.requireNodeScope(w, p, "ddns:admin", profile.NodeID) {
		return
	}
	v4, v6 := "", ""
	// A CNAME does not publish the node's address, so it runs without the node.
	if !ddns.IsCNAME(profile) {
		node, ok := s.store.Node(profile.NodeID)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		v4, v6 = node.PublicIP, node.PublicIPv6
	}
	if err := s.runDDNSForPrincipal(p, profile, v4, v6); err != nil {
		status, answer := ddnsFailureAnswer(err)
		writeError(w, status, answer)
		return
	}
	updated, _ := s.store.DDNSProfile(req.ID)
	writeJSON(w, http.StatusOK, toDDNSView(updated))
}

// ddnsFailureAnswer is the status and error a failed DDNS run or hostname
// publish is answered with. When every part of the failure was written for
// the operator, the message is the run's error, the same text the profile or
// deployment stores as its last error: a record in the way is 409, a setting
// to change is 422, and the provider's refusal, quoted by its error codes and
// messages, is 502. A failure with any other part, a request that never got
// an answer or an answer that is not quoted, keeps the masked 502 every
// server-side failure gets. The stored last error still holds its full text,
// which only an admin scoped to the same node, the one who may run or publish
// it, can read.
func ddnsFailureAnswer(err error) (int, error) {
	switch ddns.Classify(err) {
	case ddns.FailureConflict:
		return http.StatusConflict, err
	case ddns.FailureConfig:
		return http.StatusUnprocessableEntity, err
	case ddns.FailureProvider:
		return http.StatusBadGateway, clientFacingError{err}
	default:
		return http.StatusBadGateway, err
	}
}

// resolvePublicIPs picks the public IPs to record for an agent request, per
// family. Precedence: (1) the agent-reported value (the authoritative source —
// agent-side discovery, validated upstream by validateAgentNetworkMetadata);
// (2) the observed connection source address, but ONLY if it is itself a
// routable public address; (3) the last-known stored value, again only if it is
// still routable. A non-routable observation (e.g. a reverse-proxy / Docker
// bridge gateway such as 172.18.0.1 when the server runs containerized behind
// nginx) is rejected and never persisted, so a proxied deployment cannot poison
// the node's public IP, the Fleet Map, or DDNS. The stored-value re-validation
// is self-healing: a previously-poisoned bridge IP is dropped to "" on the next
// report rather than preserved forever.
func (s *Server) resolvePublicIPs(r *http.Request, reportedV4, reportedV6, currentV4, currentV6 string) (v4, v6 string) {
	observed := net.ParseIP(s.clientIP(r))
	return s.pickPublicIP(observed, reportedV4, currentV4, true),
		s.pickPublicIP(observed, reportedV6, currentV6, false)
}

func (s *Server) pickPublicIP(observed net.IP, reported, current string, wantV4 bool) string {
	if reported = strings.TrimSpace(reported); reported != "" {
		// Already validated upstream for this family; trust the agent.
		return reported
	}
	if observed != nil && (observed.To4() != nil) == wantV4 {
		cand := observed.String()
		if err := validateReportedPublicIP(cand, wantV4, "observed source"); err == nil {
			return cand
		} else if s.logger != nil {
			s.logger.Printf("resolvePublicIPs: ignoring non-routable observed source %s (%v)", cand, err)
		}
	}
	// Preserve last-known only if it is still a routable public address; this
	// drops a value poisoned by an earlier unvalidated observation.
	if current = strings.TrimSpace(current); current != "" {
		if validateReportedPublicIP(current, wantV4, "stored public ip") == nil {
			return current
		}
	}
	return ""
}

// maybeTriggerDDNS runs every profile bound to a node when its public IP changed.
func (s *Server) maybeTriggerDDNS(nodeID, oldV4, oldV6, newV4, newV6 string) {
	changed := (newV4 != "" && newV4 != oldV4) || (newV6 != "" && newV6 != oldV6)
	if !changed {
		return
	}
	for _, listed := range s.store.DDNSProfilesForNode(nodeID) {
		// A CNAME points at the provider's hostname whatever the node's
		// address is; the sweep checks it on its own interval.
		if ddns.IsCNAME(listed) {
			continue
		}
		id := listed.ID
		go func() {
			unlock := s.lockDDNSProfile(id)
			defer unlock()
			// Read again under the lock: an edit while this waited may have
			// switched the profile to a CNAME or moved it off this node.
			profile, ok := s.store.DDNSProfile(id)
			if !ok || ddns.IsCNAME(profile) || profile.NodeID != nodeID {
				return
			}
			if err := s.runDDNS(profile, newV4, newV6); err != nil {
				s.logger.Printf("ddns: profile %s update failed: %v", profile.ID, err)
			}
		}()
	}
	for _, dep := range s.store.DNSDeploymentsForNode(nodeID) {
		dep := dep
		if dep.Hostname == "" || dep.Disabled {
			continue
		}
		// An external engine's hostname belongs to the operator's own DNS,
		// not to Lattice: a node-IP change must never rewrite it.
		if dep.Engine == model.DNSEngineExternal {
			continue
		}
		go func() {
			if err := s.publishDNSDeployment(dep, newV4, newV6); err != nil {
				s.logger.Printf("dns publish: deployment %s update failed: %v", dep.ID, err)
			}
		}()
	}
	// A changed node IP makes any geo-routing that targets or serves this node
	// stale: the rendered zone embeds node IPs. Flag dependents so the operator
	// re-plans and re-applies (the apply path is operator-initiated).
	s.touchGeoRoutingsForNode(nodeID)
}

// runDDNS applies a profile and records the run outcome on the profile.
func (s *Server) runDDNS(profile model.DDNSProfile, v4, v6 string) error {
	return s.runDDNSWithAudit(profile, v4, v6, s.recordAudit, false)
}

func (s *Server) runDDNSForPrincipal(p principal, profile model.DDNSProfile, v4, v6 string) error {
	return s.runDDNSWithAudit(profile, v4, v6, func(ev model.AuditEvent) {
		s.recordPrincipalAudit(p, ev)
	}, true)
}

// runDDNSWithAudit applies a profile, records the outcome on it and audits the
// run. byOperator is a run an operator asked for ("Run now"), whose outcome is
// written before the answer and which also rewrites each record's comment when
// no address moved, so a changed template applies at once; the sweep's
// outcomes are written only when they changed. The caller holds the profile's
// run lock.
//
// Only the run-status fields are recorded, onto the profile as stored when the
// run ends: the copy passed in is what the run published, and an edit saved
// while the provider answered is newer than it.
//
// A provider the profile cannot build (one stored by another path than the
// save handler, which refuses it) is the run's outcome too: the profile shows
// the same reason "Run now" answers with, and the sweep waits an interval
// before trying again instead of failing silently every tick.
func (s *Server) runDDNSWithAudit(profile model.DDNSProfile, v4, v6 string, record func(model.AuditEvent), byOperator bool) error {
	var applyErr error
	if prov, err := s.ddnsProvider(profile); err != nil {
		applyErr = err
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		applyErr = ddns.Apply(ctx, prov, profile, v4, v6, s.ddnsRun(profile, byOperator))
		cancel()
	}
	// One clock. The sweep gates the next attempt on LastRunAt, so recording it
	// from a different source than the gate reads makes the interval behave
	// unpredictably and the behaviour untestable.
	outcome := store.DDNSRunOutcome{At: s.now().UTC(), CNAME: ddns.IsCNAME(profile), WriteNow: byOperator}
	if applyErr != nil {
		// Record the failure and keep the previous addresses. Writing the
		// attempted value here would claim a publish that never landed: the
		// column reads as "what is in DNS now", and the sweep compares against
		// it to decide whether anything needs writing, so a failed attempt
		// recorded as published is both a lie to the operator and a way to skip
		// the retry. Apply joins per-record errors, so a partial success cannot
		// be told apart from a total one; the whole profile is retried instead.
		outcome.Err = applyErr.Error()
	} else if outcome.CNAME {
		outcome.Target = profile.CNAMETarget
	} else {
		outcome.IPv4, outcome.IPv6 = v4, v6
	}
	if err := s.store.RecordDDNSRun(profile.ID, outcome); err != nil {
		s.logger.Printf("ddns: persist profile %s: %v", profile.ID, err)
	}
	record(model.AuditEvent{ID: id.New("audit"), NodeID: profile.NodeID, Action: "ddns.run", Scope: "ddns:admin", Metadata: map[string]string{"ddns_id": profile.ID, "ok": fmt.Sprintf("%t", applyErr == nil)}})
	return applyErr
}

// tokenView is the safe projection of a token returned to clients: it never
// includes the hash or the secret.
type tokenView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	ActorID         string     `json:"actor_id"`
	Scopes          []string   `json:"scopes"`
	ServerAllowlist []string   `json:"server_allowlist"`
	CreatedAt       time.Time  `json:"created_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

func toTokenView(t model.Token) tokenView {
	v := tokenView{
		ID:              t.ID,
		Name:            t.Name,
		ActorID:         t.ActorID,
		Scopes:          t.Scopes,
		ServerAllowlist: t.ServerAllowlist,
		CreatedAt:       t.CreatedAt,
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
			views = append(views, toTokenView(t))
		}
		writeJSON(w, http.StatusOK, views)
	case http.MethodPost:
		var req struct {
			Name            string   `json:"name"`
			Scopes          []string `json:"scopes"`
			ServerAllowlist []string `json:"server_allowlist"`
			// StepUpGrant is required only to grant secrets:reveal.
			StepUpGrant string `json:"step_up_grant"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Name) == "" || len(req.Scopes) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("name and at least one scope are required"))
			return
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
		tok := model.Token{
			ID:              id.New("token"),
			Name:            req.Name,
			TokenHash:       hash,
			ActorID:         p.ActorID,
			Scopes:          req.Scopes,
			ServerAllowlist: req.ServerAllowlist,
			CreatedAt:       time.Now().UTC(),
		}
		if err := s.store.UpsertToken(tok); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		createMeta := map[string]string{"token_id": tok.ID}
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
			"view":  toTokenView(tok),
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
	writeJSON(w, http.StatusOK, toTokenView(tok))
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

func (s *Server) handleNFTPlan(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		// AcceptLockoutRisk mirrors the Network Guard and DNS plan contract.
		// This endpoint composes and commits the same single lattice_guard
		// input chain, so it carries the same lockout risk and gets the same
		// explicit, audited override.
		AcceptLockoutRisk bool `json:"accept_lockout_risk"`
		network.NFTPlan
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "network:plan", req.NodeID) {
		return
	}
	// This route composes lattice_guard from NFTInputs and the request, and
	// knows nothing of security groups. On a node NetGuard has adopted, the
	// plan would replace the node's firewall with the legacy baseline and
	// drop every bound group, so it is refused. An observe-only binding is
	// only the record the port plan wrote; the legacy path still owns that
	// node's table.
	if s.nodeGuardManaged(req.NodeID) {
		writeError(w, http.StatusConflict, errors.New("node is managed by NetGuard: plan its firewall with /api/netguard/plan; this legacy route would rebuild lattice_guard without the node's security groups"))
		return
	}
	if err := s.groupCoverageRefusal(p, req.NodeID); err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	planInput := req.NFTPlan
	source := "request"
	if !nftPlanRequestHasInputs(planInput) {
		source = "default"
		if stored, ok := s.store.NFTInputs(req.NodeID); ok {
			planInput = nftPlanFromStoredInputs(stored)
			source = "stored"
		}
	}
	ingressRules, err := s.composeNFTIngressPolicy(req.NodeID, &planInput, p)
	if err != nil {
		if errors.Is(err, errNFTIngressPolicyReadRequired) || errors.Is(err, errUnreadableNodes) {
			writeError(w, http.StatusForbidden, err)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// This endpoint replaces the node's whole lattice_guard input chain, and
	// that chain is policy drop. Whatever the composed plan does not accept is
	// dropped, so a plan that lists no management port severs the operator's
	// shell the moment it commits. That is true of every source this handler
	// accepts: a caller-supplied ruleset accepts only the ports the request
	// listed, and a node with no stored inputs falls through to an empty plan
	// that accepts nothing at all.
	//
	// netguard.Lint is the only check that catches it. The node-side apply
	// verifies with an outbound control-plane selfcheck, which a default-drop
	// input ruleset still permits, so the selfcheck passes, the dead-man
	// watchdog is disarmed, and the ruleset commits permanently. Run it here
	// for the same reason the Network Guard and DNS plan paths run it.
	findings := netguard.Lint(planInput, netguard.LintOptions{
		PublicURLConfigured: s.publicURL != "",
		Reality:             s.guardRealityForLint(req.NodeID),
	})
	if netguard.Blocking(findings) && !req.AcceptLockoutRisk {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    "plan blocked by lint findings",
			"findings": findings,
		})
		return
	}
	plan, err := network.GenerateNFTPlan(planInput)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	approval := model.Approval{
		ID:        id.New("approval"),
		NodeID:    req.NodeID,
		Plugin:    "nft",
		Action:    "apply-ruleset",
		Plan:      plan,
		Status:    model.ApprovalPending,
		ActorID:   p.ActorID,
		CreatedAt: time.Now().UTC(),
	}
	approval, err = s.submitApproval(r.Context(), approval)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	metadata := map[string]string{"approval_id": approval.ID, "source": source}
	if ingressRules > 0 {
		metadata["ingress_rules"] = strconv.Itoa(ingressRules)
	}
	if netguard.Blocking(findings) {
		metadata["lockout_risk_accepted"] = "true"
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID: id.New("audit"), NodeID: req.NodeID, Action: "network.nft.lockout_risk.accepted", Scope: "network:plan",
			Metadata: map[string]string{"node_id": req.NodeID, "approval_id": approval.ID},
		})
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "network.nft.plan", Scope: "network:plan", Metadata: metadata})
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval, "findings": findings})
}

// handleApprovals serves GET /api/network/approvals.
//
// Query parameters, all optional and ignored when empty:
//
//	include_dismissed=1   include dismissed tombstones (hidden by default)
//	include=plan          carry the plan body on every row; omitted otherwise
//	id=<approval id>      read one approval: {"approval": {...}} with the plan,
//	                      404 when unknown or outside the caller's scope
//	count=1               answer {"counts": {pending, approved, stale, applied,
//	                      rejected, dismissed, total}} and no records
//	status=a,b            keep rows whose status is in the comma list
//	plugin=<id>           keep rows for one plugin
//	node_id=<id>          keep rows for one node
//	since=<RFC3339>       keep rows whose updated_at is at or after the instant
//	limit=<n> offset=<n>  page the filtered rows (default 100, max 500)
//
// Without any of status, plugin, node_id, since, limit or offset the response
// is the bare array clients have always read. With any of them it is the
// {"approvals","total","limit","offset"} envelope. plugin, node_id and since
// narrow the counts too; status does not, since the breakdown is the answer.
// Every row carries plan_sha256, so a client that listed without plans can
// still bind an approve call to the plan it reviewed.
//
// The waiting explanation on an approved row is indexed across every approval
// the caller may read, not across the rows the query selected. Supersession is
// a relation between siblings, and both a filtered page and the id read can
// hold a retired approval without the newer one that replaced it.
func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if err := s.rejectLocallyStaleAgentUpdateApprovals(r, s.now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	q := r.URL.Query()
	if approvalID := strings.TrimSpace(q.Get("id")); approvalID != "" {
		approval, ok := s.store.Approval(approvalID)
		if !ok || !s.approvalVisibleToPrincipal(p, approval) {
			// One answer for missing and out of scope: the id path must not
			// confirm that a plan the caller cannot read exists.
			writeError(w, http.StatusNotFound, errors.New("approval not found"))
			return
		}
		view := s.approvalViewFor(approval)
		// The waiting explanation is a statement about this approval's place
		// among its siblings: a newer plan for the same node, plugin and
		// action retires it. Indexed from this row alone the relation cannot
		// exist, so a superseded approval read by id was reported as merely
		// unqueued, telling an operator to queue an apply for a plan that is
		// dead. Build the index from every approval the caller may read.
		view.Waiting = s.approvalWaitFor(p, approval)
		writeJSON(w, http.StatusOK, map[string]any{"approval": view})
		return
	}
	includePlan := false
	switch include := strings.TrimSpace(q.Get("include")); include {
	case "":
	case "plan":
		includePlan = true
	default:
		writeError(w, http.StatusBadRequest, fmt.Errorf("include must be plan, got %q", include))
		return
	}
	filter, err := parseApprovalListFilter(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	includeDismissed := requestBool(r, "include_dismissed")
	// Both flags are constant for the request, so they are read once here
	// rather than inside the loop: requestBool re-parses the whole query
	// string, and this listing exists to stay cheap at thousands of rows.
	countRequested := requestBool(r, "count")
	approvals := s.store.Approvals()
	visible := make([]model.Approval, 0, len(approvals))
	// scoped is every live approval this caller may read, before any query
	// filter. The waiting index is built from it rather than from the rows the
	// query selected, because supersession is a relation between siblings: a
	// page narrowed by status, plugin or limit can hold a superseded approval
	// without the newer one that replaced it. Dismissed rows are left out
	// because a tombstone supersedes nothing and explains nothing.
	scoped := make([]model.Approval, 0, len(approvals))
	for _, approval := range approvals {
		dismissed := approval.Status == approvalStatusDismissed
		if dismissed && !includeDismissed && !countRequested {
			continue
		}
		if !s.approvalVisibleToPrincipal(p, approval) {
			continue
		}
		if !dismissed {
			scoped = append(scoped, approval)
		}
		if !filter.matchesRecord(approval) {
			continue
		}
		visible = append(visible, approval)
	}
	if countRequested {
		writeJSON(w, http.StatusOK, map[string]any{"counts": countApprovals(visible)})
		return
	}
	project := func(rows []model.Approval) []approvalView {
		views := toApprovalViews(rows)
		// Only an approved row has a wait to explain, and the index costs a
		// walk of every node and task. A page with none of them pays nothing.
		if approvalsIncludeApproved(rows) {
			views = s.annotateApprovalWaitingWith(views, rows, s.newApprovalWaitContext(scoped))
		}
		views = s.annotateApprovalRejections(views)
		views = s.annotateAgentPrefetch(views, rows)
		if !includePlan {
			views = withoutPlans(views)
		}
		return views
	}
	if !approvalQueryRequested(r) {
		writeJSON(w, http.StatusOK, project(visible))
		return
	}
	limit, err := boundedIntQuery(q.Get("limit"), defaultTaskQueryLimit, maxTaskQueryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	offset, err := boundedIntQuery(q.Get("offset"), 0, 0, "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	filtered := make([]model.Approval, 0, len(visible))
	for _, approval := range visible {
		if filter.matchesStatus(approval) {
			filtered = append(filtered, approval)
		}
	}
	total := len(filtered)
	if offset > total {
		filtered = nil
	} else {
		filtered = filtered[offset:]
	}
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	writeJSON(w, http.StatusOK, approvalsQueryResponse{
		Approvals: project(filtered),
		Total:     total,
		Limit:     limit,
		Offset:    offset,
	})
}

type approvalsQueryResponse struct {
	Approvals []approvalView `json:"approvals"`
	Total     int            `json:"total"`
	Limit     int            `json:"limit"`
	Offset    int            `json:"offset"`
}

// approvalListFilter is the parsed row filter of GET /api/network/approvals.
// The status list is kept apart from the record filters because the count
// mode reports a status breakdown and must not be narrowed by one.
type approvalListFilter struct {
	statuses map[string]bool
	plugin   string
	nodeID   string
	since    time.Time
}

func parseApprovalListFilter(q url.Values) (approvalListFilter, error) {
	f := approvalListFilter{
		plugin: strings.TrimSpace(q.Get("plugin")),
		nodeID: strings.TrimSpace(q.Get("node_id")),
	}
	for _, status := range strings.Split(q.Get("status"), ",") {
		status = strings.TrimSpace(status)
		if status == "" {
			continue
		}
		if f.statuses == nil {
			f.statuses = map[string]bool{}
		}
		f.statuses[status] = true
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		since, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return f, fmt.Errorf("since must be an RFC3339 timestamp")
		}
		f.since = since
	}
	return f, nil
}

// matchesRecord applies plugin, node_id and since; since is inclusive on
// updated_at and compares instants, so the caller's zone does not matter.
func (f approvalListFilter) matchesRecord(a model.Approval) bool {
	if f.plugin != "" && a.Plugin != f.plugin {
		return false
	}
	if f.nodeID != "" && a.NodeID != f.nodeID {
		return false
	}
	if !f.since.IsZero() && a.UpdatedAt.Before(f.since) {
		return false
	}
	return true
}

func (f approvalListFilter) matchesStatus(a model.Approval) bool {
	return f.statuses == nil || f.statuses[a.Status]
}

// countApprovals is the overview's breakdown: one bucket per status plus
// stale, which is a flag rather than a status and so overlaps the buckets.
// total is the number of rows, not the sum of every key.
func countApprovals(approvals []model.Approval) map[string]int {
	counts := map[string]int{
		model.ApprovalPending: 0, model.ApprovalApproved: 0, "stale": 0,
		model.ApprovalApplied: 0, model.ApprovalRejected: 0, approvalStatusDismissed: 0,
		"total": len(approvals),
	}
	for _, a := range approvals {
		counts[a.Status]++
		if stale, _ := approvalStaleMetadata(a); stale {
			counts["stale"]++
		}
	}
	return counts
}

func approvalQueryRequested(r *http.Request) bool {
	q := r.URL.Query()
	for _, key := range []string{"status", "node_id", "plugin", "since", "limit", "offset"} {
		if _, ok := q[key]; ok {
			return true
		}
	}
	return false
}

const approvalStatusDismissed = "dismissed"

func requestBool(r *http.Request, key string) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// approvalPlanReach reports the nodes beyond approval.NodeID whose data the
// stored plan bytes carry, grouped by the scope required to read them.
//
// This exists because closing the plan endpoints was only half the job. A plan
// endpoint now refuses to compile a mesh or a ruleset for a principal that
// cannot read every node involved, and then stores those exact bytes in
// approval.Plan, which GET /api/network/approvals hands back. Filtering the
// read path on approval.NodeID alone meant the refusal could be walked around
// by reading the approval a better-scoped operator had already created.
//
// The set is recomputed from current state rather than recorded at plan time,
// because model.Approval has no field to record it in and that type lives in
// another repository. The approximation is deliberate and errs toward refusing:
// for a mesh the current membership is the same set the plan endpoint would use
// now, and for a policy the current rules are. The residual is a plan whose
// policy was edited after planning, where the stored bytes may still name a
// node the current rules no longer do. Recording the set at plan time is the
// real fix and needs an SDK field.
func (s *Server) approvalPlanReach(approval model.Approval) []planReach {
	switch {
	case isBeaconApproval(approval):
		// The plan names every source with its addresses, and under NetGuard
		// carries the node's whole compiled table.
		plan, err := beaconPlanOf(approval)
		if err != nil {
			return nil
		}
		sources := make([]string, 0, len(plan.Sources))
		for _, src := range plan.Sources {
			if src.NodeID != approval.NodeID {
				sources = append(sources, src.NodeID)
			}
		}
		reach := []planReach{{scope: "monitor:read", nodes: sources}}
		if plan.NetGuard != nil {
			// The sources' addresses are in the companion's allow set too;
			// they are read under monitor:read above, not twice.
			netguardNodes := []string{}
			for _, id := range unionNodes(s.store.NetGuardRuleRemoteNodes(approval.NodeID), s.nodesAddressedIn(plan.NetGuard.Ruleset, approval.NodeID)) {
				if !slices.Contains(sources, id) {
					netguardNodes = append(netguardNodes, id)
				}
			}
			reach = append(reach, planReach{scope: "netguard:read", nodes: netguardNodes})
		}
		return reach
	case approval.Plugin == "wireguard" && approval.Action == "apply-config":
		// The plan is a mesh config: every member's public key, mesh IP and
		// endpoint is in the bytes.
		members := make([]string, 0)
		for _, n := range s.store.Nodes() {
			if n.ID == approval.NodeID || n.WireGuardPublicKey == "" || n.WireGuardIP == "" {
				continue
			}
			members = append(members, n.ID)
		}
		return []planReach{{scope: "wireguard:read", nodes: members}}
	case approval.Plugin == "nftpolicy":
		// The plan is a compiled ruleset: every remote node named by a rule has
		// its WireGuard IP and public addresses in the bytes.
		return []planReach{{scope: "netpolicy:read", nodes: unionNodes(s.netPolicyRemoteNodes(approval.NodeID, ""), s.nodesAddressedIn(approval.Plan, approval.NodeID))}}
	case isNetGuardApproval(approval):
		// A NetGuard ruleset pins every node remote, and every member of a
		// node group remote, to its addresses (compileInputSnapshotFor
		// refuses the plan to a caller who cannot read them).
		return []planReach{{scope: "netguard:read", nodes: unionNodes(s.store.NetGuardRuleRemoteNodes(approval.NodeID), s.nodesAddressedIn(approval.Plan, approval.NodeID))}}
	case approvalWritesLegacyGuard(approval):
		// The legacy firewall route and a self-host DNS ruleset fold the
		// node's outbound document's ingress rules into the table, remote
		// addresses included (composeNFTIngressPolicy).
		return []planReach{{scope: "netpolicy:read", nodes: unionNodes(s.netPolicyRemoteNodes(approval.NodeID, model.NetDirIngress), s.nodesAddressedIn(approval.Plan, approval.NodeID))}}
	case isLineChainApproval(approval):
		// The plan names the target node's line: host, port, SNI and key
		// fingerprints.
		var plan lineChainPlan
		if err := json.Unmarshal([]byte(approval.Plan), &plan); err != nil || plan.TargetNodeID == "" || plan.TargetNodeID == approval.NodeID {
			return nil
		}
		return []planReach{{scope: "network:plan", nodes: []string{plan.TargetNodeID}}}
	}
	return nil
}

// planReach is one scope an approval's plan reaches other nodes under, and
// those nodes.
type planReach struct {
	scope string
	nodes []string
}

// planAddressRe finds the IPv4 and IPv6 literals in a plan's text, with an
// optional prefix length.
var planAddressRe = regexp.MustCompile(`[0-9A-Fa-f:.]*[0-9A-Fa-f][0-9A-Fa-f:.]*(?:/[0-9]{1,3})?`)

// nodesAddressedIn lists the nodes other than self whose own address, public
// or WireGuard, the plan's text pins as a host (bare, /32 or /128). A
// firewall plan's reach is what its bytes carry, which can outlive the rule
// that put an address there: a node that left a group remote after the plan
// was made is still in it. Current state alone would miss that node.
func (s *Server) nodesAddressedIn(plan, self string) []string {
	byAddr := map[netip.Addr][]string{}
	for _, n := range s.store.Nodes() {
		if n.ID == self {
			continue
		}
		for _, raw := range []string{n.PublicIP, n.WireGuardIP} {
			raw = strings.TrimSpace(raw)
			if prefix, err := netip.ParsePrefix(raw); err == nil {
				raw = prefix.Addr().String()
			}
			if addr, err := netip.ParseAddr(raw); err == nil {
				byAddr[addr.Unmap()] = append(byAddr[addr.Unmap()], n.ID)
			}
		}
	}
	if len(byAddr) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, token := range planAddressRe.FindAllString(plan, -1) {
		host, bits, hasBits := strings.Cut(token, "/")
		addr, err := netip.ParseAddr(host)
		if err != nil || (hasBits && bits != strconv.Itoa(addr.BitLen())) {
			continue
		}
		for _, id := range byAddr[addr.Unmap()] {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

// unionNodes is a and b without repeats, a's order first.
func unionNodes(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, id := range b {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// netPolicyRemoteNodes is every node other than nodeID that a rule of its
// outbound document names, in the given direction or any when empty.
func (s *Server) netPolicyRemoteNodes(nodeID, direction string) []string {
	policy, ok := s.store.NetPolicy(nodeID)
	if !ok {
		return nil
	}
	remotes := make([]string, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		if rule.Remote.Kind != model.NetRefNode || (direction != "" && !strings.EqualFold(rule.Direction, direction)) {
			continue
		}
		remoteID := strings.TrimSpace(rule.Remote.NodeID)
		if remoteID == "" || remoteID == nodeID {
			continue
		}
		remotes = append(remotes, remoteID)
	}
	return remotes
}

func (s *Server) approvalVisibleToPrincipal(p principal, approval model.Approval) bool {
	if !s.approvalPrimaryScopeAllows(p, approval) {
		return false
	}
	return s.approvalNodeReachAllows(p, approval)
}

// approvalNodeReachAllows reports whether p may read every node an approval's
// plan is built from: the targets beyond NodeID, and the plan's own reach.
//
// Split out of approvalVisibleToPrincipal so the listing and the three decision
// verbs enforce one implementation. They had diverged, and the decision verbs
// answer with the full plan text, so the divergence was a disclosure.
//
// The primary read scope is deliberately NOT part of this: which scope may read
// a plugin's plans and which may decide them are different questions with
// different answers, and the decision path spells its own authority as
// network:apply plus approvalDecisionExtraScope, adding the read scope only
// for a plan that names identities (approvalPlanNamesIdentities). What both
// paths must agree on is the set of nodes.
func (s *Server) approvalNodeReachAllows(p principal, approval model.Approval) bool {
	// A multi-target plugin operation records its first target in NodeID and
	// the rest in Targets. Filtering on NodeID alone disclosed the identities
	// of the other targets, and the plan compiled for them, to a principal
	// scoped to the first one only.
	for _, target := range approval.Targets {
		if strings.TrimSpace(target) == "" || target == approval.NodeID {
			continue
		}
		if !rbac.Allows(p.Principal, "network:plan", target) {
			return false
		}
	}
	// Filtered, not refused, and deliberately: this is a list. A caller who
	// cannot read one approval sees a shorter list, which is a correct answer.
	// The refuse-instead-of-filter rule applies to artefacts, not listings.
	for _, reach := range s.approvalPlanReach(approval) {
		if deniedNodeCount(p.Principal, reach.scope, reach.nodes) > 0 {
			return false
		}
	}
	return true
}

func (s *Server) approvalPrimaryScopeAllows(p principal, approval model.Approval) bool {
	switch approval.Plugin {
	case "nftpolicy":
		return rbac.Allows(p.Principal, "netpolicy:admin", approval.NodeID)
	case agentUpdatePlugin:
		return rbac.Allows(p.Principal, "node:admin", approval.NodeID) &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case "selfdns":
		return rbac.Allows(p.Principal, "dns:admin", approval.NodeID) &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case proxyCorePlugin:
		return !principalHasNodeRestriction(p) &&
			rbac.Allows(p.Principal, "proxy:read", "") &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case singBoxLineUserPlugin, singBoxManagedLinePlugin:
		// A line-user plan names identities by email: the user it adds,
		// updates or removes, and on a managed line every user its render
		// already leaves out by policy. A managed-line rollout names the user
		// its fragment grants. Identities are global proxy objects that only
		// an unrestricted principal holding the vpn-core read scope may list
		// (requireGlobalProxyScope, and the gateway for vpncore:read), so
		// reading either plan asks for the same, as a proxycore plan does.
		// Under the default below, bare network:plan on the node was enough.
		//
		// The admin scope counts too. Deciding either plan requires it
		// (approvalDecisionExtraScope), and authoring a line-user plan does,
		// and a holder must be able to read what it files and decides, for
		// the reason sshguard:admin implies sshguard:read.
		return !principalHasNodeRestriction(p) &&
			(rbac.Allows(p.Principal, "proxy:read", "") || rbac.Allows(p.Principal, "proxy:admin", "")) &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case "cftunnel":
		return rbac.Allows(p.Principal, "tunnel:admin", approval.NodeID)
	case subStorePlanApprovalPlugin:
		// A Sub-Store plan names shares, identities and lines across the
		// fleet, the material the share API keeps behind the global proxy
		// scopes (substore_svc_plans.go).
		return !principalHasNodeRestriction(p) &&
			(rbac.Allows(p.Principal, "proxy:read", "") || rbac.Allows(p.Principal, "proxy:admin", "")) &&
			rbac.Allows(p.Principal, "network:plan", "")
	case witnessPlugin:
		// A witness plan names a stored notification channel and a prefix
		// of its key's hash, and it hands that key to a node. Authoring and
		// deciding one both need notify:admin, and channels are fleet-wide,
		// so reading one needs it unconfined as well.
		return !principalHasNodeRestriction(p) &&
			rbac.Allows(p.Principal, "notify:admin", "") &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case model.AgentMirrorsApprovalPlugin:
		// An agent.mirrors plan changes what every node downloads from and
		// names every node whose order changes, so only a principal that
		// administers agents across the whole fleet reads it.
		return !principalHasNodeRestriction(p) &&
			rbac.Allows(p.Principal, "node:admin", "") &&
			rbac.Allows(p.Principal, "network:plan", "")
	case model.BeaconApprovalPlugin:
		// A node.beacon plan names the beacon's sources and their addresses
		// and, under NetGuard, the node's whole ruleset; it carries no key.
		return rbac.Allows(p.Principal, "monitor:read", approval.NodeID) &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	case sshGuardPlugin:
		// An SSH Guard plan carries the node's knock sequence in plaintext,
		// inside the knockd block a reviewer is meant to read. The sequence is
		// a credential: it is drawn from crypto/rand precisely so that knowing
		// a node id tells you nothing about it.
		//
		// Authoring one requires sshguard:admin and deciding one requires it
		// too, so reading one must require the domain as well. Without this it
		// fell to the default below and bare network:plan on the node was
		// enough to read the secret, which is the same asymmetry that let
		// network:apply dispatch a netguard change it could not write, except
		// that this one leaks rather than acts.
		return rbac.Allows(p.Principal, "sshguard:read", approval.NodeID) &&
			rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	default:
		return rbac.Allows(p.Principal, "network:plan", approval.NodeID)
	}
}

func approvalApplyTaskTimeoutSec(plugin string) int {
	switch plugin {
	case agentUpdatePlugin:
		// 600s, and it must stay at or under ten minutes. The download leg
		// needs minutes for the 14 MB binary on a slow uplink, so this wants
		// to be generous, but no agent runs a task for longer than ten
		// minutes. Agents from v0.3.10-alpha.1 clamp a larger value to 600 s
		// (node-agent c8de23e). Older agents treat it as out of range and
		// fall back to their 30 s default instead: the previous value here
		// was 900, so every agent update on those agents ran with a 30 second
		// deadline and every node slower than ~400 KiB/s failed with "context
		// deadline exceeded". Raising 300 to 900 to rescue cd-hs-sh is what
		// broke it.
		//
		// 600 is therefore the ceiling for every agent, and it has to hold
		// for the older ones: a node only receives the clamp by completing an
		// update under this deadline.
		return 600
	case sshGuardPlugin:
		// An arm may install knockd, which means an apt-get update plus an
		// install on whatever uplink the node has, and it waits up to ten
		// seconds for sshd to bind the new port before it will gate anything.
		// The default of 30s cannot cover that: the hardening-only profiles
		// fit inside it only because they do neither.
		//
		// 600 and not more, for the reason spelled out above: an agent from
		// v0.3.10-alpha.1 clamps a longer timeout to 600 s and an older one
		// falls back to 30 s, so asking for more gains nothing on the first
		// and asks for less on the second.
		return 600
	case "nft", "nftpolicy", "selfdns":
		return networkApplyTaskTimeoutSec
	case witnessPlugin:
		return witnessApplyTaskTimeoutSec
	default:
		return defaultTaskTimeoutSec
	}
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		tunnels := s.store.Tunnels()
		visible := make([]model.TunnelProfile, 0, len(tunnels))
		for _, tun := range tunnels {
			if rbac.Allows(p.Principal, "tunnel:admin", tun.NodeID) {
				visible = append(visible, tun)
			}
		}
		writeJSON(w, http.StatusOK, toTunnelViews(visible))
	case http.MethodPost:
		var req model.TunnelProfile
		if !decodeClientJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Name) == "" || req.NodeID == "" || req.TunnelID == "" || len(req.Ingress) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("name, node_id, tunnel_id and at least one ingress rule are required"))
			return
		}
		if !s.requireNodeScope(w, p, "tunnel:admin", req.NodeID) {
			return
		}
		req.ID = id.New("tunnel")
		// Validate the ingress by generating the config eagerly.
		if _, err := cftunnel.GenerateConfig(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.UpsertTunnel(req); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "tunnel.create", Scope: "tunnel:admin", Metadata: map[string]string{"tunnel_id": req.ID}})
		if stored, ok := s.store.Tunnel(req.ID); ok {
			// The store's stamped times only; the body stays this caller's write.
			req.CreatedAt, req.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
		}
		writeJSON(w, http.StatusOK, req)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleDeleteTunnel(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID := ""
	if profile, ok := s.store.Tunnel(req.ID); ok {
		nodeID = profile.NodeID
		if !s.requireNodeScope(w, p, "tunnel:admin", profile.NodeID) {
			return
		}
	}
	if err := s.store.DeleteTunnel(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "tunnel.delete", Scope: "tunnel:admin", Metadata: map[string]string{"tunnel_id": req.ID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleTunnelPlan renders a tunnel profile to a cloudflared config.yml and
// records it as a pending approval for the bound node.
func (s *Server) handleTunnelPlan(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	profile, ok := s.store.Tunnel(req.ID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("tunnel profile not found"))
		return
	}
	if !s.requireNodeScope(w, p, "tunnel:admin", profile.NodeID) {
		return
	}
	config, err := cftunnel.GenerateConfig(profile)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	approval := model.Approval{
		ID:        id.New("approval"),
		NodeID:    profile.NodeID,
		Plugin:    "cftunnel",
		Action:    "apply-config",
		Plan:      config,
		Status:    model.ApprovalPending,
		ActorID:   p.ActorID,
		CreatedAt: time.Now().UTC(),
	}
	approval, err = s.submitApproval(r.Context(), approval)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: profile.NodeID, Action: "tunnel.plan", Scope: "tunnel:admin", Metadata: map[string]string{"approval_id": approval.ID, "tunnel_id": profile.ID}})
	writeJSON(w, http.StatusOK, approval)
}

// handleWireGuardPlan computes a node's WireGuard mesh config from the current
// cluster state and records it as a pending approval. The node's private key is
// never involved; the plan carries a placeholder substituted at apply time.
func (s *Server) handleWireGuardPlan(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID     string `json:"node_id"`
		ListenPort int    `json:"listen_port"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	// Scope first, then existence. The other order answered "does node X
	// exist" with a 404-against-403 difference before any check ran.
	if !s.requireNodeScope(w, p, "wireguard:admin", req.NodeID) {
		return
	}
	if !s.requireNodeScope(w, p, "network:plan", req.NodeID) {
		return
	}
	target, ok := s.store.Node(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	// A plan is compiled from every node in the store, and the config it
	// returns carries each peer's public key, mesh IP and endpoint. `overview`
	// meanwhile hides nodes this session cannot read, so without this check the
	// same operator is refused that data by one endpoint and handed it by
	// another, and the read filter is decoration rather than a boundary.
	//
	// Refused rather than filtered: a mesh config that silently omits peers is
	// a broken config, and an asymmetric mesh is a worse outcome than a clear
	// error. requireReadableNodes owns the count-only wording, so this handler
	// cannot invent a message that names a peer.
	nodes := s.store.Nodes()
	meshMembers := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.ID == target.ID || n.WireGuardPublicKey == "" || n.WireGuardIP == "" {
			continue
		}
		meshMembers = append(meshMembers, n.ID)
	}
	if !s.requireReadableNodes(w, p, "wireguard:read", "planning this mesh", meshMembers) {
		return
	}
	iface, peers, err := wireguard.BuildMesh(nodes, target, req.ListenPort)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	config, err := wireguard.GenerateConfig(iface, peers)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	approval := model.Approval{
		ID:        id.New("approval"),
		NodeID:    req.NodeID,
		Plugin:    "wireguard",
		Action:    "apply-config",
		Plan:      config,
		Status:    model.ApprovalPending,
		ActorID:   p.ActorID,
		CreatedAt: time.Now().UTC(),
	}
	approval, err = s.submitApproval(r.Context(), approval)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "network.wireguard.plan", Scope: "wireguard:admin,network:plan", Metadata: map[string]string{"approval_id": approval.ID, "peers": fmt.Sprintf("%d", len(peers))}})
	writeJSON(w, http.StatusOK, approval)
}

// applyScriptFor builds the bounded shell that applies an approved plan on the
// agent, branching by plugin. The free function is kept for tests and legacy
// callers; production approval queues call the Server method so plugin scripts
// can use server configuration such as PublicURL.
func applyScriptFor(approval model.Approval) string {
	return applyScriptForWithServer(approval, "")
}

func (s *Server) applyScriptFor(approval model.Approval) string {
	if approval.Plugin == proxyCorePlugin {
		script, err := s.proxyCoreApplyScript(approval)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice proxycore: invalid approval: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return script
	}
	if approval.Plugin == singBoxLineUserPlugin {
		return s.lineUserApplyScript(approval)
	}
	if approval.Plugin == singBoxLineMetaPlugin {
		return s.lineMetaApplyScript(approval)
	}
	if approval.Plugin == witnessPlugin {
		script, err := s.witnessApplyScript(approval)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice witness: invalid approval: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return script
	}
	return applyScriptForWithServer(approval, s.publicURL)
}

func applyScriptForWithServer(approval model.Approval, serverURL string) string {
	switch approval.Plugin {
	case "cftunnel":
		return "set -e\n" +
			"mkdir -p /etc/cloudflared\n" +
			heredocWrite("/etc/cloudflared/config.yml", "LATTICE_CF_EOF", approval.Plan) +
			"cloudflared --config /etc/cloudflared/config.yml ingress validate\n" +
			"systemctl reload cloudflared 2>/dev/null || systemctl restart cloudflared 2>/dev/null || echo 'config written; start cloudflared manually'\n"
	case "wireguard":
		return wireguardApplyScript(approval.Plan, serverURL)
	case "nftpolicy":
		payload, err := nftPolicyApprovalPayload(approval, serverURL)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice nftpolicy: invalid approval action: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return nftPolicyApplyScript(approval.Plan, payload.PublicURL, payload.DomainSets)
	case "nft":
		if approval.Action == netGuardApprovalAction {
			return netGuardApplyScript(approval.Plan, serverURL)
		}
		return nftGuardApplyScript(approval.Plan, serverURL)
	case sshGuardPlugin:
		script, err := sshguard.ApplyScriptFromPlan(approval.Plan)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice sshguard: invalid approval plan: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return script
	case "selfdns":
		script, err := selfdns.ApplyScriptFromPlan(approval.Plan)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice selfdns: invalid approval plan: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return script
	case proxyCorePlugin:
		return "set -e\n" +
			"echo " + shellQuote("lattice proxycore: server-backed apply context required; re-approve through /api/network/approvals/approve") + " >&2\n" +
			"exit 1\n"
	case witnessPlugin:
		// The configure script carries a key only the server can read.
		return "set -e\n" +
			"echo " + shellQuote("lattice witness: server-backed apply context required; re-approve through /api/network/approvals/approve") + " >&2\n" +
			"exit 1\n"
	case agentUpdatePlugin:
		script, err := agentUpdateApplyScript(approval, serverURL)
		if err != nil {
			return "set -e\n" +
				"echo " + shellQuote("lattice agentupdate: invalid approval payload: "+err.Error()) + " >&2\n" +
				"exit 1\n"
		}
		return script
	default:
		// The task runner narrows PATH to /usr/bin:/bin:/usr/local/bin, which
		// has no sbin directory, so a bare `nft` is "command not found" on a
		// node whose /usr/sbin is not merged into /usr/bin (legend-sg,
		// nftables 1.0.6, 2026-09-04). Widen it here rather than spelling
		// out one path: the sshguard package hard-codes /usr/sbin/nft, and
		// the watchdog's `sh -c` child needs the same PATH.
		return "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
			heredocWrite("/tmp/lattice-nft-plan.nft", "LATTICE_NFT_EOF", approval.Plan) +
			"nft -c -f /tmp/lattice-nft-plan.nft\n"
	}
}

const (
	nftPolicyApplyAction       = "apply-ruleset"
	nftPolicyApplyActionPrefix = nftPolicyApplyAction + ":"
)

type nftPolicyDomainSetBinding struct {
	Host string `json:"host"`
	Set4 string `json:"set4"`
	Set6 string `json:"set6"`
}

type nftPolicyApplyPayload struct {
	PublicURL  string                      `json:"public_url"`
	DomainSets []nftPolicyDomainSetBinding `json:"domain_sets,omitempty"`
}

func nftPolicyApprovalAction(serverURL string, domainSets ...nftPolicyDomainSetBinding) string {
	serverURL = strings.TrimRight(serverURL, "/")
	if serverURL == "" && len(domainSets) == 0 {
		return nftPolicyApplyAction
	}
	if len(domainSets) == 0 {
		return nftPolicyApplyActionPrefix + base64.RawURLEncoding.EncodeToString([]byte(serverURL))
	}
	payload := nftPolicyApplyPayload{PublicURL: serverURL, DomainSets: normalizeNftPolicyDomainSetBindings(domainSets)}
	data, _ := json.Marshal(payload)
	return nftPolicyApplyActionPrefix + base64.RawURLEncoding.EncodeToString(data)
}

func normalizeNftPolicyDomainSetBindings(domainSets []nftPolicyDomainSetBinding) []nftPolicyDomainSetBinding {
	seen := map[string]nftPolicyDomainSetBinding{}
	for _, set := range domainSets {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(set.Host), "."))
		set4 := strings.TrimSpace(set.Set4)
		set6 := strings.TrimSpace(set.Set6)
		if host == "" || (set4 == "" && set6 == "") {
			continue
		}
		key := host + "\x00" + set4 + "\x00" + set6
		seen[key] = nftPolicyDomainSetBinding{Host: host, Set4: set4, Set6: set6}
	}
	out := make([]nftPolicyDomainSetBinding, 0, len(seen))
	for _, set := range seen {
		out = append(out, set)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host == out[j].Host {
			return out[i].Set4 < out[j].Set4
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func nftPolicyApprovalDisplayAction(action string) string {
	if action == nftPolicyApplyAction || strings.HasPrefix(action, nftPolicyApplyActionPrefix) {
		return nftPolicyApplyAction
	}
	return action
}

func nftPolicyApprovalServerURL(approval model.Approval, fallback string) (string, error) {
	payload, err := nftPolicyApprovalPayload(approval, fallback)
	if err != nil {
		return "", err
	}
	return payload.PublicURL, nil
}

func nftPolicyApprovalPayload(approval model.Approval, fallback string) (nftPolicyApplyPayload, error) {
	fallback = strings.TrimRight(fallback, "/")
	if approval.Plugin != "nftpolicy" {
		return nftPolicyApplyPayload{PublicURL: fallback}, nil
	}
	if approval.Action == nftPolicyApplyAction {
		return nftPolicyApplyPayload{PublicURL: fallback}, nil
	}
	if !strings.HasPrefix(approval.Action, nftPolicyApplyActionPrefix) {
		return nftPolicyApplyPayload{}, fmt.Errorf("unexpected action %q", approval.Action)
	}
	encoded := strings.TrimPrefix(approval.Action, nftPolicyApplyActionPrefix)
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nftPolicyApplyPayload{}, err
	}
	payload := nftPolicyApplyPayload{}
	if len(decoded) > 0 && decoded[0] == '{' {
		if err := json.Unmarshal(decoded, &payload); err != nil {
			return nftPolicyApplyPayload{}, err
		}
		payload.PublicURL = strings.TrimRight(payload.PublicURL, "/")
	} else {
		payload.PublicURL = strings.TrimRight(string(decoded), "/")
	}
	if payload.PublicURL == "" {
		payload.PublicURL = fallback
	}
	if payload.PublicURL == "" {
		return nftPolicyApplyPayload{}, errors.New("empty bound server url")
	}
	domainSets, err := validateNftPolicyDomainSetBindings(payload.DomainSets)
	if err != nil {
		return nftPolicyApplyPayload{}, err
	}
	payload.DomainSets = domainSets
	return payload, nil
}

func validateNftPolicyDomainSetBindings(domainSets []nftPolicyDomainSetBinding) ([]nftPolicyDomainSetBinding, error) {
	out := make([]nftPolicyDomainSetBinding, 0, len(domainSets))
	for _, set := range normalizeNftPolicyDomainSetBindings(domainSets) {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(set.Host), "."))
		if host == "" || len(host) > 253 || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
			return nil, fmt.Errorf("invalid domain set host %q", set.Host)
		}
		if _, err := normalizeControlPlaneHost(host); err != nil {
			return nil, err
		}
		if set.Set4 == "" && set.Set6 == "" {
			return nil, fmt.Errorf("domain set %q has no nft set", host)
		}
		if set.Set4 != "" && !nftPolicySetNameRe.MatchString(set.Set4) {
			return nil, fmt.Errorf("invalid nft set %q", set.Set4)
		}
		if set.Set6 != "" && !nftPolicySetNameRe.MatchString(set.Set6) {
			return nil, fmt.Errorf("invalid nft set %q", set.Set6)
		}
		out = append(out, nftPolicyDomainSetBinding{Host: host, Set4: set.Set4, Set6: set.Set6})
	}
	return out, nil
}

// nftTableRollbackSnapshot writes a rollback file that restores exactly one
// table. It replays as `add table; delete table; <table as it was listed>`,
// so a rollback removes whatever the apply created and puts back the table
// that was there before, or leaves none if there was none. The add/delete pair
// rather than `destroy` because nftables 1.0.6 does not parse destroy.
//
// It deliberately does not snapshot the whole ruleset. A `flush ruleset`
// replay would drop and re-create Docker's iptables-nft tables, SSH Guard's
// lattice_knock and dns_hijack_local on the nodes that carry them, and reset
// the knock allow set's timeouts, all for a failure in a table none of them
// share.
func nftTableRollbackSnapshot(table, dst string) string {
	return "{ echo 'add table inet " + table + "'; echo 'delete table inet " + table + "'; nft list table inet " + table + " 2>/dev/null || true; } > " + dst + "\n"
}

// guardBootUnit reloads /etc/lattice/guard.nft at boot. Without it a reboot
// silently drops table inet lattice_guard while the binding still says
// applied and the node reports no managed table.
const guardBootUnit = "lattice-guard-firewall"

// guardBootPersistenceScript installs and enables guardBootUnit. The unit is
// ordered the way Debian's own nftables.service is: DefaultDependencies=no
// and Before=network-pre.target, so the table exists before any interface
// comes up and long before network-online. It is also After=nftables.service,
// because Debian's stock /etc/nftables.conf opens with `flush ruleset` and
// would wipe the guard table if it loaded second; the four fleet nodes that
// carry an `inet filter` table are running exactly that file.
//
// SSH Guard's boot unit is the model for the oneshot shape; the ordering here
// is stricter because the guard chain is policy drop and must be in place
// before the uplink is.
func guardBootPersistenceScript() string {
	unit := "[Unit]\n" +
		"Description=Lattice guard firewall (restores table inet lattice_guard at boot)\n" +
		"DefaultDependencies=no\n" +
		"After=nftables.service\n" +
		"Wants=network-pre.target\n" +
		"Before=network-pre.target shutdown.target\n" +
		"Conflicts=shutdown.target\n\n" +
		"[Service]\n" +
		"Type=oneshot\n" +
		"RemainAfterExit=yes\n" +
		"ExecStart=/usr/sbin/nft -f /etc/lattice/guard.nft\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n"
	return "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n" +
		heredocWrite("/etc/systemd/system/"+guardBootUnit+".service", "LATTICE_GUARD_UNIT", unit) +
		"  systemctl daemon-reload\n" +
		"  systemctl enable " + guardBootUnit + ".service >/dev/null\n" +
		"else\n" +
		"  echo 'lattice nft: systemd not found; the guard table will not survive a reboot' >&2\n" +
		"fi\n"
}

func nftGuardApplyScript(plan, serverURL string) string {
	return nftGuardApplyScriptWithManagedSHA(plan, serverURL, false)
}

// nftApplyPathLine puts the sbin directories on PATH before the apply script
// runs its first `nft`. The task runner hands scripts
// PATH=/usr/bin:/bin:/usr/local/bin, so on a node without usr-merge the
// script died at `nft -c -f "$CANDIDATE"` with "command not found" (exit 127)
// before it changed anything; safe, but no apply could ever succeed there.
// Exported so the watchdog's `setsid sh -c` rollback finds nft too.
const nftApplyPathLine = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"

func netGuardApplyScript(plan, serverURL string) string {
	return nftGuardApplyScriptWithManagedSHA(plan, serverURL, true)
}

func nftGuardApplyScriptWithManagedSHA(plan, serverURL string, reportManagedSHA bool) string {
	serverURL = strings.TrimRight(serverURL, "/")
	selfcheck := "echo 'lattice nft: control-plane selfcheck skipped because public_url is unset' >&2\n"
	done := "echo 'lattice nft: applied; control-plane selfcheck skipped'\n"
	managedSHA := ""
	if serverURL != "" {
		selfcheck = "AGENT_BIN=${LATTICE_AGENT_BIN:-lattice-agent}\n" +
			"\"$AGENT_BIN\" --selfcheck-controlplane -server " + shellQuote(serverURL) + "\n"
		done = "echo 'lattice nft: applied and verified'\n"
	}
	if reportManagedSHA {
		managedSHA = "AGENT_BIN=${LATTICE_AGENT_BIN:-lattice-agent}\n" +
			"MANAGED_SHA=$(\"$AGENT_BIN\" --guard-managed-sha)\n" +
			"echo \"lattice netguard: managed_sha=$MANAGED_SHA\"\n"
	}
	return "set -e\n" +
		nftApplyPathLine +
		"umask 077\n" +
		"mkdir -p /etc/lattice\n" +
		"CANDIDATE=/etc/lattice/guard.nft.new\n" +
		"ACTIVE=/etc/lattice/guard.nft\n" +
		"ROLLBACK=/etc/lattice/guard.rollback.nft\n" +
		heredocWrite("$CANDIDATE", "LATTICE_NFT_GUARD_EOF", plan) +
		"nft -c -f \"$CANDIDATE\"\n" +
		nftTableRollbackSnapshot("lattice_guard", "\"$ROLLBACK\"") +
		nftRollbackWatchdogScript("nft", "lattice nft: watchdog rollback fired", "lattice nft: rolling back guard ruleset") +
		"trap 'rollback; cleanup_watchdog' ERR\n" +
		"start_watchdog\n" +
		"nft -f \"$CANDIDATE\"\n" +
		selfcheck +
		managedSHA +
		"assert_watchdog_clean\n" +
		"trap - ERR\n" +
		"cleanup_watchdog\n" +
		"mv \"$CANDIDATE\" \"$ACTIVE\"\n" +
		guardBootPersistenceScript() +
		done
}

func nftPolicyApplyScript(plan, serverURL string, domainSets []nftPolicyDomainSetBinding) string {
	serverURL = strings.TrimRight(serverURL, "/")
	domainRefresh := nftPolicyDomainRefreshCleanupScript()
	domainSetUpdate := nftPolicyDomainSetUpdateScripts(domainSets)
	if host, ok := controlPlaneDomainSetHost(serverURL); ok {
		domainSetUpdate = nftPolicyDomainSetUpdateScript(nftPolicyDomainSetBinding{Host: host, Set4: "lattice_control4", Set6: "lattice_control6"}) + domainSetUpdate
	}
	if domainSetUpdate != "" {
		domainRefresh = nftPolicyDomainRefreshInstallScript(domainSetUpdate)
	}
	return "set -e\n" +
		nftApplyPathLine +
		"umask 077\n" +
		"mkdir -p /etc/lattice\n" +
		"CANDIDATE=/etc/lattice/policy.nft.new\n" +
		"ACTIVE=/etc/lattice/policy.nft\n" +
		"ROLLBACK=/etc/lattice/policy.rollback.nft\n" +
		heredocWrite("$CANDIDATE", "LATTICE_NFT_POLICY_EOF", plan) +
		"nft -c -f \"$CANDIDATE\"\n" +
		nftTableRollbackSnapshot("lattice_policy", "\"$ROLLBACK\"") +
		nftRollbackWatchdogScript("nftpolicy", "lattice nftpolicy: watchdog rollback fired", "lattice nftpolicy: rolling back ruleset") +
		"trap 'rollback; cleanup_watchdog' ERR\n" +
		"start_watchdog\n" +
		"nft -f \"$CANDIDATE\"\n" +
		"AGENT_BIN=${LATTICE_AGENT_BIN:-lattice-agent}\n" +
		domainSetUpdate +
		"\"$AGENT_BIN\" --selfcheck-controlplane -server " + shellQuote(serverURL) + "\n" +
		domainRefresh +
		"assert_watchdog_clean\n" +
		"trap - ERR\n" +
		"cleanup_watchdog\n" +
		"mv \"$CANDIDATE\" \"$ACTIVE\"\n" +
		"echo 'lattice nftpolicy: applied and verified'\n"
}

// applyWatchdogWindowSec is the dead-man window every host-mutating apply arms
// before committing. If the operator's own control path is severed by the
// change, the detached watchdog restores the snapshot after this many seconds.
// It is a single named constant so the nft, nftpolicy, selfdns, and wireguard
// paths cannot drift apart.
const applyWatchdogWindowSec = 60

// wireguardApplyScript gives WireGuard the same dead-man protection the nft
// paths have had: validate the candidate, snapshot the live config, arm a
// detached watchdog, commit, verify the control plane is still reachable, then
// disarm. A bad wg0.conf used to strand a node with no way back (the interface
// carrying the agent's own route could go down and nothing would restore it).
//
// Peer-only changes take a `wg syncconf` fast path so established tunnels do
// not flap; interface-level changes (address, listen port, MTU) still require
// a full down/up, which is why the candidate is compared block-by-block first.
func wireguardApplyScript(plan, serverURL string) string {
	serverURL = strings.TrimRight(serverURL, "/")
	selfcheck := "echo 'lattice wireguard: control-plane selfcheck skipped because public_url is unset' >&2\n"
	done := "echo \"lattice wireguard: applied via $MODE; control-plane selfcheck skipped\"\n"
	if serverURL != "" {
		selfcheck = "AGENT_BIN=${LATTICE_AGENT_BIN:-lattice-agent}\n" +
			"\"$AGENT_BIN\" --selfcheck-controlplane -server " + shellQuote(serverURL) + "\n"
		done = "echo \"lattice wireguard: applied via $MODE and verified\"\n"
	}
	return "set -e\n" +
		"umask 077\n" +
		"mkdir -p /etc/wireguard\n" +
		"KEY_FILE=${LATTICE_WG_KEY:-/etc/wireguard/lattice.key}\n" +
		"if [ ! -f \"$KEY_FILE\" ]; then echo \"missing wireguard private key at $KEY_FILE\" >&2; exit 1; fi\n" +
		"PRIV=$(cat \"$KEY_FILE\")\n" +
		"CANDIDATE=/etc/wireguard/wg0.conf.new\n" +
		"ACTIVE=/etc/wireguard/wg0.conf\n" +
		"ROLLBACK=/etc/wireguard/wg0.rollback.conf\n" +
		"STRIPPED=/etc/wireguard/wg0.stripped.conf\n" +
		heredocWrite("$CANDIDATE", "LATTICE_WG_EOF", plan) +
		"sed -i \"s|" + wireguard.PrivateKeyPlaceholder + "|$PRIV|\" \"$CANDIDATE\"\n" +
		// Parse the candidate before it can touch the kernel. This is the
		// wg-quick analogue of `nft -c`.
		"wg-quick strip \"$CANDIDATE\" > /dev/null\n" +
		"HAD_ACTIVE=0\n" +
		"if [ -f \"$ACTIVE\" ]; then cp \"$ACTIVE\" \"$ROLLBACK\"; HAD_ACTIVE=1; else rm -f \"$ROLLBACK\"; fi\n" +
		"iface_block() { awk 'BEGIN{p=1} /^[[:space:]]*\\[Peer\\]/{p=0} p{print}' \"$1\"; }\n" +
		wireguardRollbackWatchdogScript() +
		// $STRIPPED carries the substituted private key. Clear it on every exit
		// path, not just the happy one, so a failed syncconf cannot leave key
		// material behind.
		"trap 'rollback; cleanup_watchdog; rm -f \"$STRIPPED\"' ERR\n" +
		"start_watchdog\n" +
		"MODE=restart\n" +
		"if [ \"$HAD_ACTIVE\" = 1 ] && wg show wg0 >/dev/null 2>&1 && " +
		"[ \"$(iface_block \"$ACTIVE\")\" = \"$(iface_block \"$CANDIDATE\")\" ]; then\n" +
		"  MODE=syncconf\n" +
		"fi\n" +
		"mv \"$CANDIDATE\" \"$ACTIVE\"\n" +
		"if [ \"$MODE\" = syncconf ]; then\n" +
		"  wg-quick strip \"$ACTIVE\" > \"$STRIPPED\"\n" +
		"  wg syncconf wg0 \"$STRIPPED\"\n" +
		"  rm -f \"$STRIPPED\"\n" +
		"else\n" +
		"  wg-quick down wg0 2>/dev/null || true\n" +
		"  wg-quick up wg0\n" +
		"fi\n" +
		selfcheck +
		"assert_watchdog_clean\n" +
		"trap - ERR\n" +
		"cleanup_watchdog\n" +
		"rm -f \"$ROLLBACK\"\n" +
		done
}

// wireguardRollbackWatchdogScript mirrors nftRollbackWatchdogScript, but its
// rollback restores the previous wg0.conf and re-establishes the interface (or
// tears it down when there was no prior config), because `nft -f` has no
// meaning for WireGuard state.
func wireguardRollbackWatchdogScript() string {
	window := strconv.Itoa(applyWatchdogWindowSec)
	const fired = "lattice wireguard: watchdog rollback fired"
	const rolling = "lattice wireguard: rolling back wg0 configuration"
	// restoreBody runs both in-process (rollback) and inside the detached
	// watchdog child, which receives the paths as positional parameters.
	restore := "if [ -f \"$1\" ]; then cp \"$1\" \"$2\" 2>/dev/null || true; " +
		"wg-quick down wg0 2>/dev/null || true; wg-quick up wg0 2>/dev/null || true; " +
		"else wg-quick down wg0 2>/dev/null || true; rm -f \"$2\"; fi"
	return "WATCHDOG=\n" +
		"WATCHDOG_FIRED=/tmp/lattice-wireguard-watchdog.$$\n" +
		"cleanup_watchdog() {\n" +
		"  if [ -n \"$WATCHDOG\" ]; then\n" +
		"    kill \"$WATCHDOG\" 2>/dev/null || true\n" +
		"    wait \"$WATCHDOG\" 2>/dev/null || true\n" +
		"  fi\n" +
		"  rm -f \"$WATCHDOG_FIRED\"\n" +
		"}\n" +
		"rollback() {\n" +
		"  echo '" + rolling + "' >&2\n" +
		"  sh -c '" + restore + "' sh \"$ROLLBACK\" \"$ACTIVE\"\n" +
		"}\n" +
		"start_watchdog() {\n" +
		"  if command -v setsid >/dev/null 2>&1; then\n" +
		"    setsid sh -c 'sleep " + window + "; echo \"" + fired + "\" >&2; touch \"$1\" 2>/dev/null || true; " +
		"echo \"" + rolling + "\" >&2; " + restoreShiftedBody(restore) + "' sh \"$WATCHDOG_FIRED\" \"$ROLLBACK\" \"$ACTIVE\" &\n" +
		"  else\n" +
		"    ( sleep " + window + "; echo '" + fired + "' >&2; touch \"$WATCHDOG_FIRED\" 2>/dev/null || true; rollback ) &\n" +
		"  fi\n" +
		"  WATCHDOG=$!\n" +
		"}\n" +
		"assert_watchdog_clean() {\n" +
		"  if [ -f \"$WATCHDOG_FIRED\" ]; then\n" +
		"    echo '" + fired + " before commit; refusing to mark apply verified' >&2\n" +
		"    false\n" +
		"  fi\n" +
		"}\n"
}

// restoreShiftedBody rewrites the restore body's positional parameters for the
// detached watchdog child, whose $1 is the fired-marker path, so $ROLLBACK and
// $ACTIVE land on $2 and $3.
func restoreShiftedBody(restore string) string {
	shifted := strings.ReplaceAll(restore, "\"$2\"", "\"$3\"")
	return strings.ReplaceAll(shifted, "\"$1\"", "\"$2\"")
}

// nftRollbackWatchdogScript arms the dead-man rollback. Both the trap and the
// detached watchdog replay $ROLLBACK verbatim, so the file decides the blast
// radius: it is written by nftTableRollbackSnapshot and touches one table.
func nftRollbackWatchdogScript(name, firedMessage, rollbackMessage string) string {
	return "WATCHDOG=\n" +
		"WATCHDOG_FIRED=/tmp/lattice-" + name + "-watchdog.$$\n" +
		"cleanup_watchdog() {\n" +
		"  if [ -n \"$WATCHDOG\" ]; then\n" +
		"    kill \"$WATCHDOG\" 2>/dev/null || true\n" +
		"    wait \"$WATCHDOG\" 2>/dev/null || true\n" +
		"  fi\n" +
		"  rm -f \"$WATCHDOG_FIRED\"\n" +
		"}\n" +
		"rollback() {\n" +
		"  echo '" + rollbackMessage + "' >&2\n" +
		"  nft -f \"$ROLLBACK\" 2>/dev/null || true\n" +
		"}\n" +
		"start_watchdog() {\n" +
		"  if command -v setsid >/dev/null 2>&1; then\n" +
		"    setsid sh -c 'sleep " + strconv.Itoa(applyWatchdogWindowSec) + "; echo \"" + firedMessage + "\" >&2; touch \"$1\" 2>/dev/null || true; echo \"" + rollbackMessage + "\" >&2; nft -f \"$2\" 2>/dev/null || true' sh \"$WATCHDOG_FIRED\" \"$ROLLBACK\" &\n" +
		"  else\n" +
		"    ( sleep " + strconv.Itoa(applyWatchdogWindowSec) + "; echo '" + firedMessage + "' >&2; touch \"$WATCHDOG_FIRED\" 2>/dev/null || true; rollback ) &\n" +
		"  fi\n" +
		"  WATCHDOG=$!\n" +
		"}\n" +
		"assert_watchdog_clean() {\n" +
		"  if [ -f \"$WATCHDOG_FIRED\" ]; then\n" +
		"    echo '" + firedMessage + " before commit; refusing to mark apply verified' >&2\n" +
		"    false\n" +
		"  fi\n" +
		"}\n"
}

func controlPlaneDomainSetHost(serverURL string) (string, bool) {
	u, err := url.Parse(strings.TrimRight(serverURL, "/"))
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return "", false
	}
	host, err = normalizeControlPlaneHost(host)
	if err != nil {
		return "", false
	}
	return host, true
}

func nftPolicyDomainSetUpdateScripts(domainSets []nftPolicyDomainSetBinding) string {
	var b strings.Builder
	for _, set := range domainSets {
		b.WriteString(nftPolicyDomainSetUpdateScript(set))
	}
	return b.String()
}

func nftPolicyDomainSetUpdateScript(set nftPolicyDomainSetBinding) string {
	cmd := "\"$AGENT_BIN\" --update-nft-domain-set -host " + shellQuote(set.Host) + " -family inet -table lattice_policy"
	if set.Set4 != "" {
		cmd += " -set " + set.Set4
	}
	if set.Set6 != "" {
		cmd += " -set6 " + set.Set6
	}
	return cmd + "\n"
}

func nftPolicyDomainRefreshInstallScript(updateCommands string) string {
	const (
		refreshScript = "/etc/lattice/nftpolicy-domain-refresh.sh"
		servicePath   = "/etc/systemd/system/lattice-nftpolicy-domain-refresh.service"
		timerPath     = "/etc/systemd/system/lattice-nftpolicy-domain-refresh.timer"
		cronPath      = "/etc/cron.d/lattice-nftpolicy-domain-refresh"
		systemdCheck  = "command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]"
	)
	script := "#!/bin/sh\n" +
		"set -e\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
		"AGENT_BIN=${LATTICE_AGENT_BIN:-lattice-agent}\n" +
		updateCommands
	service := "[Unit]\n" +
		"Description=Lattice nftpolicy domain set refresh\n" +
		"Documentation=https://github.com/LatticeNet/lattice\n\n" +
		"[Service]\n" +
		"Type=oneshot\n" +
		"ExecStart=" + refreshScript + "\n"
	timer := "[Unit]\n" +
		"Description=Run Lattice nftpolicy domain set refresh\n\n" +
		"[Timer]\n" +
		"OnBootSec=30s\n" +
		"OnUnitActiveSec=60s\n" +
		"AccuracySec=10s\n" +
		"Persistent=true\n" +
		"Unit=lattice-nftpolicy-domain-refresh.service\n\n" +
		"[Install]\n" +
		"WantedBy=timers.target\n"
	cron := "SHELL=/bin/sh\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
		"* * * * * root " + refreshScript + " >/dev/null 2>&1\n"
	return "if " + systemdCheck + "; then\n" +
		"  systemctl disable --now lattice-nftpolicy-domain-refresh.timer 2>/dev/null || true\n" +
		"  rm -f " + shellQuote(cronPath) + "\n" +
		"fi\n" +
		heredocWrite(refreshScript, "LATTICE_NFT_DOMAIN_REFRESH_EOF", script) +
		"chmod 0700 " + shellQuote(refreshScript) + "\n" +
		"if " + systemdCheck + "; then\n" +
		heredocWrite(servicePath, "LATTICE_NFT_DOMAIN_REFRESH_SERVICE_EOF", service) +
		heredocWrite(timerPath, "LATTICE_NFT_DOMAIN_REFRESH_TIMER_EOF", timer) +
		"  chmod 0644 " + shellQuote(servicePath) + " " + shellQuote(timerPath) + "\n" +
		"  systemctl daemon-reload\n" +
		"  systemctl enable --now lattice-nftpolicy-domain-refresh.timer\n" +
		"  echo 'lattice nftpolicy: periodic domain refresh timer installed'\n" +
		"else\n" +
		"  rm -f " + shellQuote(servicePath) + " " + shellQuote(timerPath) + "\n" +
		"  if [ -d /etc/cron.d ]; then\n" +
		heredocWrite(cronPath, "LATTICE_NFT_DOMAIN_REFRESH_CRON_EOF", cron) +
		"    chmod 0644 " + shellQuote(cronPath) + "\n" +
		"    echo 'lattice nftpolicy: periodic domain refresh cron installed'\n" +
		"  else\n" +
		"    rm -f " + shellQuote(cronPath) + "\n" +
		"    echo 'lattice nftpolicy: no systemd runtime or /etc/cron.d; periodic domain refresh scheduler skipped' >&2\n" +
		"  fi\n" +
		"fi\n"
}

func nftPolicyDomainRefreshCleanupScript() string {
	const (
		cronPath     = "/etc/cron.d/lattice-nftpolicy-domain-refresh"
		systemdCheck = "command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]"
	)
	return "if " + systemdCheck + "; then\n" +
		"  systemctl disable --now lattice-nftpolicy-domain-refresh.timer 2>/dev/null || true\n" +
		"fi\n" +
		"rm -f /etc/systemd/system/lattice-nftpolicy-domain-refresh.service /etc/systemd/system/lattice-nftpolicy-domain-refresh.timer " + shellQuote(cronPath) + "\n" +
		"if " + systemdCheck + "; then\n" +
		"  systemctl daemon-reload 2>/dev/null || true\n" +
		"fi\n" +
		"rm -f /etc/lattice/nftpolicy-domain-refresh.sh\n"
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func heredocWrite(dst, prefix, content string) string {
	delimiter := heredocDelimiter(prefix, content)
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return fmt.Sprintf("cat > %s <<'%s'\n%s%s\n", dst, delimiter, content, delimiter)
}

func heredocDelimiter(prefix, content string) string {
	sum := sha256.Sum256([]byte(prefix + "\x00" + content))
	base := prefix + "_" + hex.EncodeToString(sum[:])[:24]
	delimiter := base
	for i := 0; containsHeredocLine(content, delimiter); i++ {
		delimiter = fmt.Sprintf("%s_%d", base, i)
	}
	return delimiter
}

func containsHeredocLine(content, delimiter string) bool {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		if line == delimiter {
			return true
		}
	}
	return false
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ApprovalID string `json:"approval_id"`
		QueueApply bool   `json:"queue_apply"`
		// PlanSHA256 binds high-risk pending approvals to the exact plan the
		// reviewer saw. It must match the stored plan's hash, so a plan that
		// changed between review and approval is rejected (TOCTOU / plan-swap
		// defense). The client computes it over the Plan text it received from
		// /api/network/approvals.
		PlanSHA256 string `json:"plan_sha256,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.PlanSHA256 = strings.TrimSpace(req.PlanSHA256)
	approval, ok := s.store.Approval(req.ApprovalID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("approval not found"))
		return
	}
	if !s.requireApprovalDecisionScopes(w, p, approval) {
		return
	}
	updated, err := s.approveApprovalCore(r.Context(), p, approval, req.QueueApply, req.PlanSHA256)
	if err != nil {
		var decisionErr *approvalDecisionError
		if errors.As(err, &decisionErr) {
			if decisionErr.taskExecutionDisabled {
				writeTaskExecutionDisabled(w)
				return
			}
			writeError(w, decisionErr.status, decisionErr.err)
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, toApprovalView(updated))
}

// approvalDecisionError pairs a failed approval decision with the HTTP
// response the manual endpoint would have produced, so non-HTTP callers (the
// auto-approve policy engine) share one decision path without losing response
// fidelity at the endpoint.
type approvalDecisionError struct {
	status int
	err    error
	// taskExecutionDisabled selects the dedicated kill-switch response body.
	taskExecutionDisabled bool
}

func (e *approvalDecisionError) Error() string { return e.err.Error() }

// approveApprovalCore is the single decision path behind both the manual
// approve endpoint and auto-approve policies. It re-validates the reviewed
// plan (the plan_sha256 binding), re-checks plugin-specific freshness, marks
// the approval approved, and optionally queues the apply task. Keeping one
// implementation matters most for the hash binding: an approval must only
// ever transition for the exact stored plan bytes, whichever entry point
// drove the decision.
func (s *Server) approveApprovalCore(ctx context.Context, p principal, approval model.Approval, queueApply bool, planSHA256 string) (model.Approval, error) {
	// Scope is re-checked at the decision, not only when the plan was written.
	//
	// A plan can outlive the decision that produced it: a node excluded from a
	// capability last week may still have a pending approval from before, and
	// approving it would apply exactly the change the exclusion exists to
	// prevent. The plan-time gate cannot see that, because it ran before.
	//
	// It also covers the two paths that never reach queueTask: netguard and
	// line chain commit their task inside a store transaction, so this is the
	// only place their scope can be enforced.
	if approval.Status == model.ApprovalPending && approval.NodeID != "" {
		if decision := s.resolveNodeCapability(approval.NodeID, approval.Plugin); !decision.Allowed {
			return approval, &approvalDecisionError{
				status: http.StatusForbidden,
				err:    fmt.Errorf("%s: %s", approval.NodeID, decision.Reason),
			}
		}
	}
	lineChainScript := ""
	if approval.Status != model.ApprovalPending {
		// Already-decided approvals stay idempotent, matching the manual
		// endpoint's retry semantics. A previous transition may have crossed the
		// rename commit point without confirming the parent directory; never turn
		// that uncertain outcome into a success response until durability is
		// explicitly re-confirmed.
		if err := s.store.ConfirmDurability(); err != nil {
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
		if isLineChainApproval(approval) && approval.Status == model.ApprovalApproved {
			taskID := ""
			for _, task := range s.store.Tasks() {
				if task.ApprovalID == approval.ID {
					taskID = task.ID
					break
				}
			}
			if taskID == "" {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: errors.New("approved line chain task is missing")}
			}
			storedAudit, ok := s.store.AuditEventByID(lineChainAuditID("approve", approval.ID, taskID))
			if !ok {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: errors.New("approved line chain audit is missing")}
			}
			if err := s.appendRequiredLineChainAudit(storedAudit); err != nil {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
			}
		}
		if isLineChainApproval(approval) && approval.Status == model.ApprovalRejected {
			if err := s.repairLineChainAuditEvidence(); err != nil {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
			}
		}
		return approval, nil
	}
	if approvalRequiresPlanHash(approval) && planSHA256 == "" {
		return approval, &approvalDecisionError{status: http.StatusBadRequest, err: apiError(model.APIErrorBadRequest, "plan_sha256 is required for this approval")}
	}
	if planSHA256 != "" {
		sum := sha256.Sum256([]byte(approval.Plan))
		if !strings.EqualFold(planSHA256, hex.EncodeToString(sum[:])) {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, "plan changed since review; re-review before approving")}
		}
	}
	if approval.Plugin == "nftpolicy" {
		if err := s.requireCurrentNetPolicyApproval(approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	if isNetGuardApproval(approval) {
		if err := s.requireCurrentNetGuardApproval(approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	// NetGuard is the only writer of lattice_guard on a node it manages. A
	// legacy Network Guard plan made before the node was adopted, or one an
	// auto-approve rule decides, would replace the adopted firewall with the
	// legacy baseline; this path serves both, so it refuses here as well as
	// at the plan route.
	if approval.Plugin == "nft" && approvalWritesLegacyGuard(approval) {
		if s.nodeGuardManaged(approval.NodeID) {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, "node is managed by NetGuard, which is the only writer of its lattice_guard table; plan its firewall with /api/netguard/plan")}
		}
		if err := s.groupCoverageRefusal(p, approval.NodeID); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	if approval.Plugin == "selfdns" {
		if err := s.requireSelfDNSFirewallOwner(p, approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	// One apply of each side at a time on a node (KI-29): an apply replaces
	// the whole lattice_guard table, so a decision here must not queue one
	// behind an unfinished apply of the other side.
	if w, ok := store.GuardWriteOf(approval); ok {
		if err := s.guardWriterInFlightRefusal(approval.NodeID, w.NetGuardSide(), "this plan cannot be approved now"); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorBadRequest, err.Error())}
		}
	}
	if approval.Plugin == proxyCorePlugin {
		if err := s.requireCurrentProxyCoreApproval(approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	// A line-user or managed-line approval approved without its apply task is
	// stranded: nothing queues one later, and approve is a no-op on an
	// approval that is no longer pending, which is the dead end dd75324 fixed
	// for queue_apply=true. A stranded rollout also keeps its definition
	// planned, so the next rollout skips that node. Refused here, before any
	// state changes, for the manual endpoint and for an auto-approve rule
	// with queue=false alike; such a rule leaves the approval pending.
	if !queueApply && (approval.Plugin == singBoxLineUserPlugin || approval.Plugin == singBoxManagedLinePlugin) {
		return approval, &approvalDecisionError{status: http.StatusBadRequest, err: apiError(model.APIErrorBadRequest,
			approval.Plugin+" approvals must queue their apply task: approve with queue_apply, since an approval approved without one can never be applied")}
	}
	// checkGrant judges the user's policy as of this approval, and the apply
	// script is rendered from it below. If the node is offline the task waits
	// with that script, and the user can expire or cross its quota before sb
	// runs; the usage alerts cover that window, as they cover any user already
	// on the node. The same holds for the managed-line check after this one.
	if approval.Plugin == singBoxLineUserPlugin {
		if _, _, _, _, _, err := s.validateLineUserApproval(approval, true); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	if approval.Plugin == singBoxManagedLinePlugin {
		if _, _, _, err := s.validateManagedLineApproval(approval, true); err != nil {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
	}
	if isLineChainApproval(approval) {
		if !queueApply {
			return approval, &approvalDecisionError{status: http.StatusBadRequest, err: apiError(model.APIErrorBadRequest, "line chain approvals must atomically queue their apply task")}
		}
		_, script, err := s.validateLineChainApprovalForQueue(approval)
		if err != nil {
			reason := "line chain inputs changed during approval; fresh plan required"
			failedAudit := lineChainFailedAudit(p, approval, "", "line_chain_inputs_changed", reason)
			var committed bool
			_, rejectErr := s.withSubscriptionGraphWrite(vpnCorePluginID, func() ([]byte, error) {
				var storeErr error
				committed, storeErr = s.store.RejectLineChainApprovalStale(approval.ID, "line_chain_inputs_changed", reason, failedAudit)
				return nil, storeErr
			})
			if rejectErr != nil {
				if committed {
					s.logger.Printf("line chain approval stale transition committed with degraded durability: %v", rejectErr)
				}
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: rejectErr}
			}
			if err := s.appendRequiredLineChainAudit(failedAudit); err != nil {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
			}
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
		lineChainScript = script
	}
	if approval.Plugin == agentUpdatePlugin {
		if err := s.requireCurrentAgentUpdateApproval(approval); err != nil {
			if errors.Is(err, errAgentUpdateApprovalStale) {
				if rejectErr := s.rejectAgentUpdateApprovalWithReason(approval, err.Error(), s.now()); rejectErr != nil {
					return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: rejectErr}
				}
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorBadRequest, err.Error())}
		}
	}
	if isWitnessApproval(approval) {
		// The configure script carries a key read when the approval is
		// decided, and nothing renders one later: approved without its task,
		// a witness approval could never be applied, and approve is a no-op
		// once it is no longer pending.
		if !queueApply {
			return approval, &approvalDecisionError{status: http.StatusBadRequest, err: apiError(model.APIErrorBadRequest,
				witnessPlugin+" approvals must queue their apply task: approve with queue_apply, since an approval approved without one can never be applied")}
		}
		if err := s.requireCurrentWitnessApproval(approval); err != nil {
			if rejectErr := s.rejectApprovalWithReason(approval, err.Error()); rejectErr != nil {
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: rejectErr}
			}
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
		}
		if approval.Action == witnessConfigureAction && !s.agentHasCapability(approval.NodeID, witnessCapability) {
			return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorBadRequest,
				"node agent has not advertised "+witnessCapability+"; update or reconnect the agent before applying")}
		}
	}
	if queueApply && isNetGuardApproval(approval) && !s.agentHasCapability(approval.NodeID, netGuardManagedSHACapability) {
		return approval, &approvalDecisionError{
			status: http.StatusConflict,
			err: apiError(model.APIErrorBadRequest,
				"node agent has not advertised netguard-managed-sha-v1; update or reconnect the agent before applying"),
		}
	}
	// A Sub-Store plan is core's own: it applies by calling the plugin's
	// apply_revision, not by a node task (substore_svc_plans.go). It is
	// decided before the task kill switch on purpose: the switch stops node
	// tasks, a revision publish queues none, and a record edit that needs
	// no plan publishes with the switch on, so a reviewed one does too.
	if isSubStorePlanApproval(approval) {
		return s.subStorePlanApprove(ctx, p, approval, queueApply)
	}
	// An agent.mirrors plan's effect is the control plane's own state: the
	// next update plan for each node reads the new registry.
	if isAgentMirrorsApproval(approval) {
		return s.agentMirrorsApprove(ctx, p, approval)
	}
	// A node.beacon plan's effect is the control plane's own state, which
	// reaches the node through its config pull; only its NetGuard
	// companion, when there is one, is a node task (beacon_plan.go).
	if isBeaconApproval(approval) {
		return s.beaconApprove(ctx, p, approval, queueApply)
	}
	if queueApply && s.taskExecutionDisabled {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   approval.NodeID,
			Action:   "network." + approval.Plugin + ".approve",
			Scope:    approvalDecisionAuditScope(approval),
			Decision: "deny",
			Reason:   errTaskExecutionDisabled.Error(),
			Metadata: map[string]string{"approval_id": approval.ID},
		})
		return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(apiErrorTaskExecutionDisabled, errTaskExecutionDisabled.Error()), taskExecutionDisabled: true}
	}
	// A plugin operation (§9.3) is applied by its own artifact, not by a core apply
	// script. This is the generic branch the spec asks for: no per-plugin case, no
	// script the server had to know how to write. The plugin compiled the plan; the
	// operator approved the exact bytes of it; the plugin now executes it under a
	// one-time grant bound to that approval, and every task it enqueues is checked
	// against the approved target set. The line chain, managed line and line-user
	// plans fill Service and Method too, to bind their typed columns, but core
	// writes their apply scripts below and no loaded plugin carries their ids, so
	// the plugin executor would only refuse them. The script reveal gate asks the
	// same question (approvalRunsAsPluginOperation), so the two cannot drift.
	if approvalRunsAsPluginOperation(approval) {
		approval.Status = model.ApprovalApproved
		approval.ApprovedBy = p.ActorID
		if err := s.store.UpsertApproval(approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
		if queueApply {
			if err := s.executePluginOperation(ctx, p, approval); err != nil {
				// The approval stays approved-but-unexecuted rather than half-applied:
				// re-checks fail closed (plugin disabled, upgraded, re-signed, targets
				// no longer authorized), and the operator re-plans.
				s.recordPrincipalAudit(p, model.AuditEvent{
					ID: id.New("audit"), NodeID: approval.NodeID,
					Action: "plugin.operation.execute", Scope: approvalDecisionAuditScope(approval),
					Decision: "deny", Reason: err.Error(),
					Metadata: map[string]string{"approval_id": approval.ID, "plugin_id": approval.Plugin},
				})
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
		}
		return approval, nil
	}

	applyScript := ""
	if queueApply {
		switch approval.Plugin {
		case "selfdns":
			var err error
			applyScript, err = selfdns.ApplyScriptFromPlan(approval.Plan)
			if err != nil {
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, "selfdns plan is no longer applyable; re-plan before approving")}
			}
			if err := s.requireSelfDNSDeploymentForApproval(approval); err != nil {
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
		case proxyCorePlugin:
			var err error
			applyScript, err = s.proxyCoreApplyScript(approval)
			if err != nil {
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
		case agentUpdatePlugin:
			var err error
			applyScript, err = agentUpdateApplyScript(approval, s.publicURL)
			if err != nil {
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorBadRequest, err.Error())}
			}
		case singBoxManagedLinePlugin:
			// The script self-validates at render time; a stale plan yields a
			// script that fails closed on the box instead of mutating it.
			applyScript = s.managedLineApplyScript(approval)
		case lineChainPlugin:
			applyScript = lineChainScript
		case witnessPlugin:
			var err error
			applyScript, err = s.witnessApplyScript(approval)
			if err != nil {
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
		default:
			applyScript = s.applyScriptFor(approval)
		}
	}
	approval.Status = model.ApprovalApproved
	approval.ApprovedBy = p.ActorID
	var task model.Task
	if queueApply {
		timeoutSec := approvalApplyTaskTimeoutSec(approval.Plugin)
		task = model.Task{
			ID:          id.New("task"),
			ApprovalID:  approval.ID,
			ActorID:     p.ActorID,
			TokenID:     p.TokenID,
			Targets:     []string{approval.NodeID},
			Interpreter: "sh",
			Script:      applyScript,
			TimeoutSec:  timeoutSec,
			OutputLimit: 65536,
			Status:      model.TaskQueued,
			CreatedAt:   time.Now().UTC(),
		}
	}
	if isNetGuardApproval(approval) {
		var queuedTask *model.Task
		if queueApply {
			queuedTask = &task
		}
		committed, err := s.store.ApproveNetGuard(approval, queuedTask)
		if committed {
			if err != nil {
				s.logger.Printf("netguard approval and task committed with degraded durability: %v", err)
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
			}
		} else if errors.Is(err, store.ErrGuardVersionConflict) || errors.Is(err, store.ErrTaskTransitionConflict) {
			return approval, &approvalDecisionError{
				status: http.StatusConflict,
				err:    apiError(model.APIErrorApprovalStale, "netguard intent changed while queueing; re-plan before approving"),
			}
		} else {
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
	} else if isLineChainApproval(approval) {
		approveAudit := lineChainApproveAudit(p, approval, task.ID)
		approveAudit.At = task.CreatedAt
		failedAudit := lineChainFailedAudit(p, approval, task.ID, "line_chain_inputs_changed", "line chain inputs changed while queueing; fresh plan required")
		var committed bool
		_, err := s.withSubscriptionGraphWrite(vpnCorePluginID, func() ([]byte, error) {
			var storeErr error
			_, committed, storeErr = s.store.ApproveLineChain(approval, task, approveAudit, failedAudit)
			return nil, storeErr
		})
		if committed && err != nil {
			if errors.Is(err, store.ErrLineChainRevisionConflict) || errors.Is(err, store.ErrLineChainCycle) || errors.Is(err, store.ErrTaskTransitionConflict) {
				if appendErr := s.appendRequiredLineChainAudit(failedAudit); appendErr != nil {
					return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: appendErr}
				}
				return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, err.Error())}
			}
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
		if !committed {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrLineChainRevisionConflict) || errors.Is(err, store.ErrLineChainCycle) || errors.Is(err, store.ErrTaskTransitionConflict) {
				status = http.StatusConflict
			}
			return approval, &approvalDecisionError{status: status, err: apiError(model.APIErrorApprovalStale, "line chain inputs changed while queueing; re-plan before approving")}
		}
		approval, _ = s.store.Approval(approval.ID)
		if err := s.appendRequiredLineChainAudit(approveAudit); err != nil {
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
	} else {
		if err := s.store.UpsertApproval(approval); err != nil {
			return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
		if queueApply {
			if err := s.queueTask(task); err != nil {
				if errors.Is(err, errTaskExecutionDisabled) {
					s.recordPrincipalAudit(p, model.AuditEvent{
						ID:       id.New("audit"),
						NodeID:   approval.NodeID,
						Action:   "network." + approval.Plugin + ".approve",
						Scope:    approvalDecisionAuditScope(approval),
						Decision: "deny",
						Reason:   err.Error(),
						Metadata: map[string]string{"approval_id": approval.ID},
					})
					return approval, &approvalDecisionError{status: http.StatusConflict, err: apiError(apiErrorTaskExecutionDisabled, errTaskExecutionDisabled.Error()), taskExecutionDisabled: true}
				}
				return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
			}
			if approval.Plugin == "selfdns" {
				if err := s.markSelfDNSApplying(approval); err != nil {
					return approval, &approvalDecisionError{status: http.StatusInternalServerError, err: err}
				}
			}
		}
	}
	if !isLineChainApproval(approval) {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: approval.NodeID, Action: "network." + approval.Plugin + ".approve", Scope: approvalDecisionAuditScope(approval), Metadata: map[string]string{"approval_id": approval.ID}})
	}
	return approval, nil
}

func (s *Server) handleRejectApproval(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ApprovalID string `json:"approval_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	approval, ok := s.store.Approval(strings.TrimSpace(req.ApprovalID))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("approval not found"))
		return
	}
	if !s.requireApprovalDecisionScopes(w, p, approval) {
		return
	}
	if approval.Status == model.ApprovalPending {
		// Written before the status flips, so a failure here leaves the
		// approval pending and retryable, while a failure after it leaves a
		// record the view ignores on a non-rejected row.
		if err := s.store.SetApprovalRejection(store.ApprovalRejection{
			ApprovalID: approval.ID, ActorID: p.ActorID, At: s.now(),
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if isLineChainApproval(approval) {
			reason := "line chain approval rejected by operator"
			failedAudit := lineChainFailedAudit(p, approval, "", "approval_rejected", reason)
			var committed bool
			_, err := s.withSubscriptionGraphWrite(vpnCorePluginID, func() ([]byte, error) {
				var storeErr error
				committed, storeErr = s.store.RejectLineChainApproval(approval.ID, reason, failedAudit)
				return nil, storeErr
			})
			if err != nil {
				if committed {
					s.logger.Printf("line chain rejection committed with degraded durability: %v", err)
				}
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			approval, _ = s.store.Approval(approval.ID)
			if err := s.appendRequiredLineChainAudit(failedAudit); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, http.StatusOK, s.approvalViewFor(approval))
			return
		}
		approval.Status = model.ApprovalRejected
		approval.UpdatedAt = s.now()
		if err := s.store.UpsertApproval(approval); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   approval.NodeID,
			Action:   "network." + approval.Plugin + ".reject",
			Scope:    approvalDecisionAuditScope(approval),
			Decision: "deny",
			Metadata: map[string]string{"approval_id": approval.ID},
		})
	} else if isLineChainApproval(approval) && approval.Status == model.ApprovalRejected {
		if err := s.repairLineChainAuditEvidence(); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, s.approvalViewFor(approval))
}

func (s *Server) handleDismissApproval(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ApprovalID string `json:"approval_id"`
		// Note is the operator's reason, kept on the approval and in the audit
		// event. A dismissal without one is a record that says something was
		// retired and not why, which is the state this endpoint exists to end.
		Note string `json:"note,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	approval, found := s.store.Approval(strings.TrimSpace(req.ApprovalID))
	if !found {
		writeError(w, http.StatusNotFound, errors.New("approval not found"))
		return
	}
	if !s.requireApprovalDecisionScopes(w, p, approval) {
		return
	}
	if approval.Status == approvalStatusDismissed {
		writeJSON(w, http.StatusOK, toApprovalView(approval))
		return
	}
	if approval.Plugin != agentUpdatePlugin && !isSSHGuardApproval(approval) {
		writeError(w, http.StatusBadRequest, apiError(model.APIErrorBadRequest, "only stale agent update or SSH Guard approvals can be dismissed"))
		return
	}
	if s.hasActiveTaskForApproval(approval.ID) {
		writeError(w, http.StatusConflict, apiError(model.APIErrorBadRequest, "approval has an active apply task and cannot be dismissed"))
		return
	}
	staleCode := agentUpdateApprovalStaleCode
	var reason string
	var ok bool
	if isSSHGuardApproval(approval) {
		staleCode = sshGuardApprovalStaleCode
		reason, ok = s.dismissibleSSHGuardApprovalReason(approval, strings.TrimSpace(req.Note))
	} else {
		reason, ok = s.dismissibleAgentUpdateApprovalReason(approval)
	}
	if !ok {
		// Staleness is not the only dead end. An approval that was approved and
		// never queued, whose node is gone or switched off, or whose plan a newer
		// one replaced, will also never apply, and rejecting an already-approved
		// approval is a no-op, so dismissal is its only exit. The console offers
		// that exit exactly where approvalWaitView.Dismissible says yes, and this
		// is the rule that field reports.
		if wait, waiting := s.approvalWaitReasonFor(approval); waiting && wait.Dismissible {
			staleCode = wait.Code
			reason, ok = approvalWaitDismissalReason(wait, strings.TrimSpace(req.Note)), true
		}
	}
	if !ok {
		writeError(w, http.StatusConflict, apiError(model.APIErrorApprovalStale, "approval is not stale; reject or approve it explicitly"))
		return
	}
	approval.Status = approvalStatusDismissed
	approval.Reason = reason
	approval.UpdatedAt = s.now()
	if err := s.store.UpsertApproval(approval); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   approval.NodeID,
		Action:   "network." + approval.Plugin + ".dismiss",
		Scope:    approvalDecisionAuditScope(approval),
		Decision: "dismiss",
		Metadata: map[string]string{"approval_id": approval.ID, "stale_code": staleCode, "note": approval.Reason},
	})
	writeJSON(w, http.StatusOK, toApprovalView(approval))
}

func (s *Server) requireApprovalDecisionScopes(w http.ResponseWriter, p principal, approval model.Approval) bool {
	if !s.requireNodeScope(w, p, "network:apply", approval.NodeID) {
		return false
	}
	extra := approvalDecisionExtraScope(approval)
	if extra != "" && !s.requireNodeScope(w, p, extra, approval.NodeID) {
		return false
	}
	// Deciding an approval also hands its full plan back: approve, reject and
	// dismiss all answer with toApprovalView, whose Plan is the stored text. So
	// the decision path has to clear the read gate the listing clears, and it
	// did not: it authorized approval.NodeID alone while
	// approvalVisibleToPrincipal additionally requires network:plan on every
	// target and read scope over the whole plan reach.
	//
	// The gap made reject a read primitive for a plan the same principal is
	// refused on the plan endpoint and in the listing. It is worse than a plain
	// leak because rejecting an already-decided approval mutates nothing, so
	// the disclosure carries no side effect to notice.
	//
	// The listing is the correct set and is not narrowed to match: it is the
	// one that already reasons about targets and plan reach.
	//
	// A plan that names proxy identities must also clear the listing's
	// primary read scope; see approvalPlanNamesIdentities.
	if approvalPlanNamesIdentities(approval) && !s.requireApprovalPrimaryRead(w, p, approval) {
		return false
	}
	return s.requireApprovalNodeReach(w, p, approval)
}

// approvalPlanNamesIdentities reports whether an approval's plan names proxy
// identities by email: the user a line-user plan or a managed-line rollout
// grants, and the users a proxycore or managed line-user render already
// leaves out by policy. Identities are global objects that only an
// unrestricted principal holding the vpn-core read scope may list, so the
// read gate for these plans asks for that (approvalPrimaryScopeAllows), and
// so must the decision verbs, which answer with the plan.
//
// Without it a principal confined to the node with network:apply and
// vpncore:admin there could reject a line-user approval by id and read the
// emails the listing hides from it, and rejecting an approval already decided
// changes nothing, so the read had no side effect to notice.
//
// Requiring the read for these plans keeps every decider that can review
// them. A line-user or proxycore plan is authored only by a principal that
// passes its read gate, and approving any of the three needs plan_sha256,
// which a decider gets by reading the plan behind that gate. What it removes
// is deciding, by id, a plan the caller may not read: the blind reject, and
// an approve with a hash obtained elsewhere.
//
// The other plugins are deliberately left out. The only part of their read
// gate a decider may lack is network:plan on the node, their plans carry
// nothing outside what the decider's own scopes and the node reach check
// already cover, and deciders that hold network:apply and the domain scope
// without network:plan are relied on
// (TestAgentUpdateApprovalDecisionRequiresNodeAdmin,
// TestNetGuardApprovalDecisionRequiresNetGuardAdmin).
func approvalPlanNamesIdentities(approval model.Approval) bool {
	switch approval.Plugin {
	case proxyCorePlugin, singBoxLineUserPlugin, singBoxManagedLinePlugin, subStorePlanApprovalPlugin:
		return true
	default:
		return false
	}
}

// requireApprovalPrimaryRead refuses a decision on an approval whose plan the
// caller may not read under approvalPrimaryScopeAllows, the gate the listing
// and the single read apply. The refusal names no part of the plan.
func (s *Server) requireApprovalPrimaryRead(w http.ResponseWriter, p principal, approval model.Approval) bool {
	if s.approvalPrimaryScopeAllows(p, approval) {
		return true
	}
	s.recordAudit(model.AuditEvent{
		ID:            id.New("audit"),
		ActorID:       p.ActorID,
		TokenID:       p.TokenID,
		NodeID:        approval.NodeID,
		Action:        "authorize.approval",
		Scope:         "network:plan",
		Decision:      "deny",
		Reason:        "the caller may not read this approval's plan, so it may not decide it",
		Metadata:      map[string]string{"approval_id": approval.ID, "plugin": approval.Plugin},
		CorrelationID: p.CorrelationID,
	})
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied,
		"deciding this approval requires reading its plan, which this session may not do"))
	return false
}

// requireApprovalNodeReach refuses a decision on an approval whose plan covers
// nodes the caller cannot read, counting them without naming any. Naming them
// would reintroduce the oracle the count-only refusals close; see
// unreadableNodesError.
func (s *Server) requireApprovalNodeReach(w http.ResponseWriter, p principal, approval model.Approval) bool {
	if s.approvalNodeReachAllows(p, approval) {
		return true
	}
	denied := s.deniedApprovalNodeCount(p, approval)
	s.recordAudit(model.AuditEvent{
		ID:            id.New("audit"),
		ActorID:       p.ActorID,
		TokenID:       p.TokenID,
		NodeID:        approval.NodeID,
		Action:        "authorize.approval",
		Scope:         "network:plan",
		Decision:      "deny",
		Reason:        fmt.Sprintf("%d node(s) in the approval are outside the session server allowlist", denied),
		CorrelationID: p.CorrelationID,
	})
	writeError(w, http.StatusForbidden, fmt.Errorf(
		"deciding this approval would disclose a plan covering %d node(s) this session cannot read: %w",
		denied, errUnreadableNodes))
	return false
}

// deniedApprovalNodeCount counts the distinct nodes in an approval's targets and
// plan reach that p cannot read. Used only for the refusal count and the audit
// reason; it never reaches a caller as identities.
func (s *Server) deniedApprovalNodeCount(p principal, approval model.Approval) int {
	denied := 0
	for _, target := range approval.Targets {
		if strings.TrimSpace(target) == "" || target == approval.NodeID {
			continue
		}
		if !rbac.Allows(p.Principal, "network:plan", target) {
			denied++
		}
	}
	for _, reach := range s.approvalPlanReach(approval) {
		denied += deniedNodeCount(p.Principal, reach.scope, reach.nodes)
	}
	if denied == 0 {
		return 1
	}
	return denied
}

func approvalDecisionExtraScope(approval model.Approval) string {
	// netguard is keyed on the action, not just the plugin, because plugin
	// "nft" carries two different approvals with different authoring gates.
	// handleNetGuardPlan requires netguard:admin to author a ruleset
	// (server_netguard.go), so deciding one must require it too; without this
	// case a holder of bare network:apply could dispatch a firewall change they
	// were not allowed to write. The legacy handleNFTPlan action
	// ("apply-ruleset") is deliberately NOT covered: it only requires
	// network:plan to author, so demanding netguard:admin to decide would add a
	// gate that path never had. Whether legacy nft apply should carry an admin
	// scope of its own is a separate policy question.
	if isNetGuardApproval(approval) {
		return "netguard:admin"
	}
	// SSH Guard can take a node off the network for its operator, so deciding
	// one requires the same scope that authoring it does.
	//
	// Keyed on the PLUGIN, unlike netguard above. netguard has to look at the
	// action because plugin "nft" carries two approvals with genuinely
	// different authoring gates. Nothing under sshguard is meant to be cheaper
	// to decide than to write, so an action this function does not recognise is
	// a future action nobody has classified yet, and the safe answer for that
	// is the domain scope rather than the bare apply scope.
	if approval.Plugin == sshGuardPlugin {
		return "sshguard:admin"
	}
	switch approval.Plugin {
	case "nftpolicy":
		return "netpolicy:admin"
	case agentUpdatePlugin, model.AgentMirrorsApprovalPlugin:
		return "node:admin"
	case "selfdns":
		return "dns:admin"
	case proxyCorePlugin:
		return "proxy:admin"
	case singBoxLineUserPlugin, singBoxLineMetaPlugin:
		return "vpncore:admin"
	case singBoxManagedLinePlugin:
		// A rollout's fragment adds a user to a new line, which grants that
		// user access as a line-user plan_add does, and its plan names the
		// user by email. Only a vpn-core admin may read it
		// (approvalPrimaryScopeAllows), so only one may decide it; under bare
		// network:apply a decider could approve a grant it was not allowed
		// to read.
		return "vpncore:admin"
	case "cftunnel":
		return "tunnel:admin"
	case witnessPlugin:
		// Approving hands a stored channel's device key to a node.
		return "notify:admin"
	case model.BeaconApprovalPlugin:
		// Approving opens or closes a port on the node; beaconApprove also
		// asks for node:admin, and netguard:admin when NetGuard rules ride
		// along.
		return "monitor:admin"
	case subStorePlanApprovalPlugin:
		// Approving changes what existing share holders receive, which the
		// share API guards with proxy:admin.
		return "proxy:admin"
	default:
		return ""
	}
}

func approvalDecisionAuditScope(approval model.Approval) string {
	if extra := approvalDecisionExtraScope(approval); extra != "" {
		return "network:apply," + extra
	}
	return "network:apply"
}

func approvalRequiresPlanHash(approval model.Approval) bool {
	switch approval.Plugin {
	case "nft", "nftpolicy", "wireguard", "cftunnel", "selfdns", "proxycore", "agentupdate", sshGuardPlugin, witnessPlugin:
		return true
	default:
		// Approvals are the host-mutation gate. Unknown future plugins carrying a
		// reviewable plan should fail closed until they make an explicit choice.
		return strings.TrimSpace(approval.Plan) != ""
	}
}

func (s *Server) requireCurrentNetPolicyApproval(approval model.Approval) error {
	policy, ok := s.store.NetPolicy(approval.NodeID)
	if !ok {
		return fmt.Errorf("netpolicy %q not found; re-plan before approving", approval.NodeID)
	}
	planSHA := approvalPlanSHA(approval)
	if policy.GroupDerived {
		currentSHA, err := s.currentGroupDerivedPolicyPlanSHA(approval.NodeID)
		if err != nil {
			return err
		}
		if !strings.EqualFold(currentSHA, planSHA) {
			return errors.New("group policy membership or rules changed since this plan was created; re-plan before approving")
		}
		return nil
	}
	if policy.LastPlanSHA == "" || !strings.EqualFold(policy.LastPlanSHA, planSHA) {
		return errors.New("netpolicy changed since this plan was created; re-plan before approving")
	}
	return nil
}

func approvalPlanSHA(approval model.Approval) string {
	sum := sha256.Sum256([]byte(approval.Plan))
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleAgentHello(w http.ResponseWriter, r *http.Request) {
	var req agentAuthRequest
	if !decodeAgentJSON(w, r, &req) {
		return
	}
	n, ok := s.authenticateAgentRequest(r, req.NodeID)
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	if err := validateAgentNetworkMetadata(req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	oldNodeIdentity := n.LatticeIdentityUUID
	if err := ensureNodeIdentityUUIDInPlace(&n); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	oldV4, oldV6 := n.PublicIP, n.PublicIPv6
	v4, v6 := s.resolvePublicIPs(r, req.PublicIP, req.PublicIPv6, n.PublicIP, n.PublicIPv6)
	n.AgentVersion = req.Version
	n.PublicIP = v4
	n.PublicIPv6 = v6
	if ip := strings.TrimSpace(req.InternalIP); ip != "" && net.ParseIP(ip) != nil {
		n.InternalIP = ip
	}
	if ip := strings.TrimSpace(req.InternalIPv6); ip != "" && net.ParseIP(ip) != nil {
		n.InternalIPv6 = ip
	}
	n.WireGuardIP = req.WireGuardIP
	if req.WGPublicKey != "" {
		n.WireGuardPublicKey = req.WGPublicKey
	}
	if req.WGEndpoint != "" {
		n.WireGuardEndpoint = req.WGEndpoint
	}
	if req.WGPort != 0 {
		n.WireGuardPort = req.WGPort
	}
	if hostFacts, ok := normalizeHostFacts(req.HostFacts, s.now()); ok {
		n.HostFacts = hostFacts
	}
	n.ProbeMethods, n.ProbeRefusals = normalizeProbeFacts(req.ProbeMethods, req.ProbeRefusals)
	// The beacon report is replaced on every hello, as probe_methods are.
	if facts := normalizeBeaconFacts(req.Beacon, s.now()); facts != nil {
		s.beacon.noteFacts(n.ID, *facts)
		n.Beacon = beaconFactsDurable(facts)
	} else {
		n.Beacon = nil
		s.beacon.forgetFacts(n.ID)
	}
	n.LastSeen = time.Now().UTC()
	cameOnline := !n.Online
	if cameOnline {
		n.OnlineSince = n.LastSeen
	}
	n.Online = true
	if err := s.upsertGraphNode(n); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if cameOnline {
		ev := store.NodeStatusEvent{At: n.LastSeen, To: store.NodeStatusOnline, Cause: store.NodeStatusCauseBeat}
		if err := s.store.AppendNodeStatusEvent(req.NodeID, ev); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordNodeOnline(req.NodeID)
	}
	s.replaceAgentCapabilities(req.NodeID, req.Capabilities)
	if oldV4 != n.PublicIP || oldV6 != n.PublicIPv6 || oldNodeIdentity != n.LatticeIdentityUUID {
		s.invalidateLineReadModel()
	}
	if err := s.reconcileAgentUpdateHeartbeat(r, req.NodeID, req.Version, n.LastSeen); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.maybeTriggerDDNS(req.NodeID, oldV4, oldV6, v4, v6)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAgentMetrics(w http.ResponseWriter, r *http.Request) {
	var req struct {
		agentAuthRequest
		Metrics      model.Metrics       `json:"metrics"`
		AgentRuntime *agentRuntimeConfig `json:"agent_runtime"`
		// LoopHealth is node-agent 0.3.10's account of its work loop; kept
		// in memory beside agentRuntime, never persisted per beat.
		LoopHealth *model.AgentHealth `json:"loop_health"`
		// TraceCollector is node-agent 0.3.10-alpha.4's account of its trace
		// collector; kept in memory like LoopHealth.
		TraceCollector *model.CollectorStatus `json:"trace_collector"`
		// Witness is the control-plane witness's status file, sent only by
		// the node that runs one.
		Witness *witnessReport `json:"witness"`
		// Prefetch is the agent's progress on the update binary the config
		// pull named (design 31, S4); kept in memory like LoopHealth.
		Prefetch *model.AgentPrefetchFacts `json:"prefetch"`
	}
	if !decodeAgentJSON(w, r, &req) {
		return
	}
	old, ok := s.authenticateAgentRequest(r, req.NodeID)
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	if err := validateAgentNetworkMetadata(req.agentAuthRequest); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	v4, v6 := s.resolvePublicIPs(r, req.PublicIP, req.PublicIPv6, old.PublicIP, old.PublicIPv6)
	inV4, inV6 := "", ""
	if ip := strings.TrimSpace(req.InternalIP); net.ParseIP(ip) != nil {
		inV4 = ip
	}
	if ip := strings.TrimSpace(req.InternalIPv6); net.ParseIP(ip) != nil {
		inV6 = ip
	}
	hostFacts, _ := normalizeHostFacts(req.HostFacts, s.now())
	cameOnline, err := s.store.UpdateMetrics(req.NodeID, req.Metrics, req.Version, v4, v6, inV4, inV6, req.WireGuardIP, hostFacts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if cameOnline {
		s.recordNodeOnline(req.NodeID)
	}
	s.selfmon.observeBeat(req.NodeID, req.Metrics, s.now())
	s.replaceAgentCapabilities(req.NodeID, req.Capabilities)
	// The facts are written only when they changed; a failed write is
	// logged, never a failed beat, and the next beat tries again.
	if methods, refusals := normalizeProbeFacts(req.ProbeMethods, req.ProbeRefusals); !slices.Equal(methods, old.ProbeMethods) || !maps.Equal(refusals, old.ProbeRefusals) {
		if err := s.store.SetNodeProbeFacts(req.NodeID, methods, refusals); err != nil {
			s.logger.Printf("agent probe facts for node %s not stored: %v", req.NodeID, err)
		}
	}
	s.noteBeaconFacts(req.NodeID, old.Beacon, req.Beacon)
	if old.PublicIP != v4 || old.PublicIPv6 != v6 {
		s.invalidateLineReadModel()
	}
	if err := s.reconcileAgentUpdateHeartbeat(r, req.NodeID, req.Version, s.now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if req.AgentRuntime != nil {
		runtime := normalizeAgentRuntimeConfig(*req.AgentRuntime, s.now())
		s.agentRuntimeMu.Lock()
		if s.agentRuntime == nil {
			s.agentRuntime = map[string]agentRuntimeConfig{}
		}
		s.agentRuntime[req.NodeID] = runtime
		s.agentRuntimeMu.Unlock()
	}
	s.noteAgentHealth(req.NodeID, req.LoopHealth, req.Metrics.CollectedAt)
	s.noteTraceCollector(req.NodeID, req.TraceCollector, req.Metrics.CollectedAt)
	s.noteAgentPrefetch(req.NodeID, req.Prefetch)
	s.noteWitnessReport(req.NodeID, req.Witness)
	s.maybeTriggerDDNS(req.NodeID, old.PublicIP, old.PublicIPv6, v4, v6)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAgentTasks(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	// Token must arrive in the Authorization header only. Accepting it from the
	// query string would leak the credential into access logs and proxy caches.
	token := bearerToken(r)
	if _, ok := s.authenticateNode(r, nodeID, token); !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	if s.taskExecutionDisabled {
		w.Header().Set("X-Lattice-Task-Execution-Disabled", "1")
		writeJSON(w, http.StatusOK, []agentTaskView{})
		return
	}
	// Lease-time capability proof belongs to this exact polling process. An old
	// replacement process omits the header and cannot inherit a newer process's
	// last heartbeat capability from server memory. The store still applies the
	// approval and current plan-anchor checks atomically with the lease mutation.
	netGuardCapable := requestHasAgentCapability(r, netGuardManagedSHACapability)
	lineChainCapable := requestHasAgentCapability(r, lineChainDurableCapability)
	var deliveries []store.TaskDelivery
	_, err := s.withSubscriptionGraphWrite(vpnCorePluginID, func() ([]byte, error) {
		var leaseErr error
		deliveries, leaseErr = s.store.LeaseTaskDeliveriesWithLineChainValidator(nodeID, 3, netGuardCapable, lineChainCapable, s.validateLineChainFirstLease)
		return nil, leaseErr
	})
	if auditErr := s.repairLineChainAuditEvidence(); auditErr != nil {
		writeError(w, http.StatusInternalServerError, auditErr)
		return
	}
	if err != nil {
		if !onlyGenericAgentTaskDeliveries(deliveries) {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Generic tasks have no same-lease durable redelivery protocol. Preserve
		// their historical one-shot response after the rename commit so a parent
		// fsync warning cannot strand them; readiness remains degraded and the
		// warning is explicit in server logs.
		s.logger.Printf("generic task leases committed with degraded durability and delivered one-shot: %v", err)
	}
	s.auditGuardSupersessions()
	views := make([]agentTaskView, 0, len(deliveries))
	for _, delivery := range deliveries {
		views = append(views, toAgentTaskView(delivery.Task, delivery.DurableResult, delivery.DurableProtocol))
	}
	writeJSON(w, http.StatusOK, views)
}

func onlyGenericAgentTaskDeliveries(deliveries []store.TaskDelivery) bool {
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

func requestHasAgentCapability(r *http.Request, capability string) bool {
	for _, value := range r.Header.Values(agentCapabilitiesHeader) {
		for _, candidate := range strings.Split(value, ",") {
			if strings.TrimSpace(candidate) == capability {
				return true
			}
		}
	}
	return false
}

type agentTaskView struct {
	ID              string `json:"id"`
	LeaseID         string `json:"lease_id"`
	Interpreter     string `json:"interpreter"`
	Script          string `json:"script"`
	TimeoutSec      int    `json:"timeout_sec"`
	OutputLimit     int    `json:"output_limit"`
	DurableResult   bool   `json:"durable_result,omitempty"`
	DurableProtocol string `json:"durable_protocol,omitempty"`
}

func toAgentTaskView(t model.Task, durableResult bool, durableProtocol ...string) agentTaskView {
	protocol := ""
	if len(durableProtocol) > 0 {
		protocol = durableProtocol[0]
	}
	return agentTaskView{
		ID:              t.ID,
		LeaseID:         t.LeaseID,
		Interpreter:     t.Interpreter,
		Script:          t.Script,
		TimeoutSec:      t.TimeoutSec,
		OutputLimit:     t.OutputLimit,
		DurableResult:   durableResult,
		DurableProtocol: protocol,
	}
}

func (s *Server) handleAgentTaskResult(w http.ResponseWriter, r *http.Request) {
	var req struct {
		agentAuthRequest
		Result model.TaskResult `json:"result"`
	}
	if !decodeAgentJSON(w, r, &req) {
		return
	}
	if _, ok := s.authenticateAgentRequest(r, req.NodeID); !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	req.Result.NodeID = req.NodeID
	task, taskOK := s.store.Task(req.Result.TaskID)
	approval, netGuardResult := s.store.Approval(task.ApprovalID)
	netGuardResult = taskOK && netGuardResult && isNetGuardApproval(approval)
	lineChainResult := taskOK && isLineChainApproval(approval)
	if (netGuardResult || lineChainResult) && req.Result.FinishedAt.IsZero() {
		writeError(w, http.StatusBadRequest, apiError(model.APIErrorBadRequest, "durable task result finished_at is required for replay identity"))
		return
	}
	// Only NetGuard opts into the durable replay protocol: its task, approval,
	// binding and receipt are one atomic store transition. Generic task follow-up
	// handlers remain outside this protocol because they are heterogeneous and
	// not all crash-idempotent.
	if netGuardResult || lineChainResult {
		matches, found, err := s.store.ConfirmTaskResultReplay(req.Result)
		if found {
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			if !matches {
				writeError(w, http.StatusConflict, apiError(model.APIErrorBadRequest, "task result conflicts with the recorded terminal result"))
				return
			}
			if lineChainResult {
				if err := s.ensureLineChainTerminalAudit(approval, task, req.Result); err != nil {
					writeError(w, http.StatusInternalServerError, err)
					return
				}
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
	}
	if !s.requireTaskLease(w, r, req.NodeID, req.Result) {
		return
	}
	if err := s.validateTaskResultOutput(req.Result); err != nil {
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   req.NodeID,
			Action:   "task.result",
			Decision: "deny",
			Reason:   "task output limit exceeded",
			Metadata: map[string]string{"task_id": req.Result.TaskID},
		})
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !taskOK {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorInvalidTaskLease, "invalid task lease"))
		return
	}
	if netGuardResult {
		if err := s.handleNetGuardTaskResult(r, approval, task, req.Result); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrTaskNotFound) || errors.Is(err, store.ErrTaskLeaseMismatch) {
				status = http.StatusForbidden
			} else if errors.Is(err, store.ErrGuardVersionConflict) || errors.Is(err, store.ErrTaskTransitionConflict) {
				status = http.StatusConflict
			}
			s.recordRequestAudit(r, model.AuditEvent{
				ID: id.New("audit"), NodeID: req.NodeID, Action: "task.result",
				Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"task_id": req.Result.TaskID},
			})
			writeError(w, status, err)
			return
		}
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "task.result", Decision: "allow", Metadata: map[string]string{"task_id": req.Result.TaskID}})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if lineChainResult {
		if err := s.handleLineChainTaskResult(approval, task, req.Result); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrTaskLeaseMismatch) {
				status = http.StatusForbidden
			}
			if errors.Is(err, store.ErrTaskTransitionConflict) {
				status = http.StatusConflict
			}
			writeError(w, status, err)
			return
		}
		if err := s.ensureLineChainTerminalAudit(approval, task, req.Result); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if req.Result.FinishedAt.IsZero() {
		req.Result.FinishedAt = time.Now().UTC()
	}
	// Pin how this agent was configured, alongside the result it produced. The
	// live posture map is in-memory and moves with every agent restart, so it is
	// no basis for reading a result from last week - and the difference decides
	// whether an empty field in that output means "measured nothing" or "could
	// not measure".
	if err := s.store.AddTaskResultWithContext(req.Result, s.taskExecContext(req.Result.TaskID, req.NodeID)); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.handleApprovalTaskResult(r, task, req.Result); err != nil {
		s.logger.Printf("approval task result update failed: %v", err)
	}
	s.handleSingBoxProbeTaskResult(r, task, req.Result)
	s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: "task.result", Decision: "allow", Metadata: map[string]string{"task_id": req.Result.TaskID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleApprovalTaskResult(r *http.Request, task model.Task, result model.TaskResult) error {
	if task.ApprovalID == "" {
		return nil
	}
	approval, ok := s.store.Approval(task.ApprovalID)
	if !ok {
		return nil
	}
	if approval.Plugin == "selfdns" {
		return s.handleSelfDNSTaskResult(r, approval, task, result)
	}
	if approval.Plugin == proxyCorePlugin {
		return s.handleProxyCoreTaskResult(r, approval, task, result)
	}
	if approval.Plugin == singBoxLineUserPlugin {
		return s.handleLineUserTaskResult(r, approval, task, result)
	}
	if approval.Plugin == singBoxLineMetaPlugin {
		return s.handleLineMetaTaskResult(r, approval, task, result)
	}
	if approval.Plugin == singBoxManagedLinePlugin {
		return s.handleManagedLineTaskResult(r, approval, task, result)
	}
	if approval.Plugin == agentUpdatePlugin {
		return s.handleAgentUpdateTaskResult(r, approval, result)
	}
	if isSSHGuardApproval(approval) {
		return s.handleSSHGuardTaskResult(r, approval, task, result)
	}
	if isWitnessApproval(approval) {
		return s.handleWitnessTaskResult(r, approval, task, result)
	}
	if isBeaconApproval(approval) {
		return s.handleBeaconTaskResult(r, approval, task, result)
	}
	if isPluginOperationApproval(approval) {
		return s.handlePluginOperationTaskResult(r, approval, task, result)
	}
	if approval.Plugin != "nftpolicy" {
		return nil
	}
	policy, ok := s.store.NetPolicy(approval.NodeID)
	if !ok {
		return fmt.Errorf("netpolicy %q not found for approval %s", approval.NodeID, approval.ID)
	}
	planSHA := approvalPlanSHA(approval)
	metadata := map[string]string{
		"approval_id": approval.ID,
		"task_id":     task.ID,
		"plan_sha":    planSHA,
	}
	if policy.LastPlanSHA == "" || !strings.EqualFold(policy.LastPlanSHA, planSHA) {
		reason := "task result belongs to a stale netpolicy plan; re-plan before applying current policy"
		policy.LastError = reason
		if err := s.store.UpsertNetPolicy(policy); err != nil {
			return fmt.Errorf("mark stale netpolicy result: %w", err)
		}
		if err := s.rejectApprovalWithReason(approval, reason); err != nil {
			return fmt.Errorf("mark stale netpolicy approval rejected: %w", err)
		}
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   approval.NodeID,
			Action:   "network.policy.failed",
			Decision: "deny",
			Reason:   reason,
			Metadata: metadata,
		})
		return nil
	}
	if result.Error == "" && result.ExitCode == 0 {
		if result.FinishedAt.IsZero() {
			result.FinishedAt = time.Now().UTC()
		}
		policy.LastAppliedAt = result.FinishedAt
		policy.LastError = ""
		approval.Status = model.ApprovalApplied
		approval.Reason = ""
		approval.UpdatedAt = time.Now().UTC()
		if err := s.store.UpsertApproval(approval); err != nil {
			return fmt.Errorf("mark approval applied: %w", err)
		}
		if err := s.store.UpsertNetPolicy(policy); err != nil {
			return fmt.Errorf("mark netpolicy applied: %w", err)
		}
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   approval.NodeID,
			Action:   "network.policy.applied",
			Decision: "allow",
			Metadata: metadata,
		})
		return nil
	}
	reason := taskFailureSummary(result)
	policy.LastError = reason
	if err := s.store.UpsertNetPolicy(policy); err != nil {
		return fmt.Errorf("mark netpolicy failed: %w", err)
	}
	if err := s.rejectApprovalWithReason(approval, reason); err != nil {
		return fmt.Errorf("mark netpolicy approval rejected: %w", err)
	}
	s.recordRequestAudit(r, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   approval.NodeID,
		Action:   "network.policy.failed",
		Decision: "deny",
		Reason:   reason,
		Metadata: metadata,
	})
	return nil
}

func taskFailureSummary(result model.TaskResult) string {
	parts := make([]string, 0, 4)
	if msg := normalizeTaskResultText(result.Error); msg != "" {
		parts = append(parts, "error="+taskResultTail(msg, 320))
	}
	if result.ExitCode != 0 {
		parts = append(parts, fmt.Sprintf("exit_code=%d", result.ExitCode))
	}
	if msg := normalizeTaskResultText(result.Stderr); msg != "" {
		parts = append(parts, "stderr="+taskResultTail(msg, 640))
	}
	if msg := normalizeTaskResultText(result.Stdout); msg != "" {
		parts = append(parts, "stdout="+taskResultTail(msg, 640))
	}
	if len(parts) == 0 {
		return "task failed"
	}
	return truncateMetadataValue(strings.Join(parts, "; "), 1600)
}

func normalizeTaskResultText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' {
			return -1
		}
		return r
	}, value)
	return strings.Join(strings.Fields(value), " ")
}

func taskResultTail(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 || value == "" {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return "..." + string(runes[len(runes)-max:])
}

func (s *Server) rejectApprovalWithReason(approval model.Approval, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "approval task failed"
	}
	approval.Status = model.ApprovalRejected
	approval.Reason = truncateMetadataValue(reason, 240)
	approval.UpdatedAt = s.now()
	return s.store.UpsertApproval(approval)
}

func truncateMetadataValue(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max]) + "..."
}

func (s *Server) requireTaskLease(w http.ResponseWriter, r *http.Request, nodeID string, result model.TaskResult) bool {
	task, ok := s.store.Task(result.TaskID)
	if !ok {
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   nodeID,
			Action:   "task.result",
			Decision: "deny",
			Reason:   "invalid task lease",
			Metadata: map[string]string{"task_id": result.TaskID},
		})
		writeError(w, http.StatusForbidden, apiError(model.APIErrorInvalidTaskLease, "invalid task lease"))
		return false
	}
	validLease := false
	if lease, ok := task.TargetLeases[nodeID]; ok && lease.LeaseID != "" {
		validLease = result.LeaseID != "" && lease.LeaseID == result.LeaseID
	} else {
		validLease = task.LeasedBy == nodeID && task.LeaseID != "" && result.LeaseID != "" && task.LeaseID == result.LeaseID
	}
	if task.Status != model.TaskLeased || !validLease {
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   nodeID,
			Action:   "task.result",
			Decision: "deny",
			Reason:   "invalid task lease",
			Metadata: map[string]string{"task_id": result.TaskID},
		})
		writeError(w, http.StatusForbidden, apiError(model.APIErrorInvalidTaskLease, "invalid task lease"))
		return false
	}
	return true
}

func (s *Server) validateTaskResultOutput(result model.TaskResult) error {
	task, ok := s.store.Task(result.TaskID)
	if !ok {
		return errors.New("task not found")
	}
	limit := task.OutputLimit
	if limit <= 0 {
		limit = defaultTaskOutputLimit
	}
	if limit > maxTaskOutputLimit {
		limit = maxTaskOutputLimit
	}
	for field, value := range map[string]string{
		"stdout": result.Stdout,
		"stderr": result.Stderr,
		"error":  result.Error,
	} {
		if len([]byte(value)) > limit {
			return apiErrorf(model.APIErrorTaskOutputLimitExceeded, "%s exceeds task output limit", field)
		}
	}
	return nil
}

type agentAuthRequest struct {
	NodeID       string          `json:"node_id"`
	Version      string          `json:"version"`
	Capabilities []string        `json:"capabilities"`
	PublicIP     string          `json:"public_ip"`
	PublicIPv6   string          `json:"public_ipv6"`
	InternalIP   string          `json:"internal_ip"`
	InternalIPv6 string          `json:"internal_ipv6"`
	WireGuardIP  string          `json:"wireguard_ip"`
	WGPublicKey  string          `json:"wireguard_public_key"`
	WGEndpoint   string          `json:"wireguard_endpoint"`
	WGPort       int             `json:"wireguard_port"`
	HostFacts    model.HostFacts `json:"host_facts"`
	// ProbeMethods and ProbeRefusals are the monitor kinds the agent runs
	// and the ones its host refuses (design 29 M2a); absent from agents
	// that predate them.
	ProbeMethods  []string          `json:"probe_methods"`
	ProbeRefusals map[string]string `json:"probe_refusals"`
	// Beacon is the agent's report about its beacon responder (design 29
	// D12); absent from agents that predate it.
	Beacon *model.BeaconFacts `json:"beacon"`
}

var blockedReportedPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func validateAgentNetworkMetadata(req agentAuthRequest) error {
	if err := validateReportedPublicIP(req.PublicIP, true, "public_ip"); err != nil {
		return err
	}
	if err := validateReportedPublicIP(req.PublicIPv6, false, "public_ipv6"); err != nil {
		return err
	}
	if err := validateWireGuardIP(req.WireGuardIP); err != nil {
		return err
	}
	if req.WGPublicKey != "" && !wireguard.ValidatePublicKey(req.WGPublicKey) {
		return errors.New("invalid wireguard_public_key")
	}
	if err := wireguard.ValidateEndpoint(req.WGEndpoint); err != nil {
		return err
	}
	if req.WGPort < 0 || req.WGPort > 65535 {
		return fmt.Errorf("invalid wireguard_port %d", req.WGPort)
	}
	return nil
}

const (
	maxHostFactShort = 96
	maxHostFactLong  = 192
	maxHostCPUCores  = 4096
	maxHostMemory    = uint64(16) << 50 // 16 PiB: reject obviously corrupt node-reported facts.
)

func normalizeHostFacts(in model.HostFacts, now time.Time) (model.HostFacts, bool) {
	if hostFactsEmpty(in) {
		return model.HostFacts{}, false
	}
	out := model.HostFacts{
		Hostname:        clampPrintable(in.Hostname, maxHostFactShort),
		OS:              clampPrintable(in.OS, maxHostFactShort),
		Platform:        clampPrintable(in.Platform, maxHostFactShort),
		PlatformVersion: clampPrintable(in.PlatformVersion, maxHostFactShort),
		KernelVersion:   clampPrintable(in.KernelVersion, maxHostFactShort),
		Arch:            clampPrintable(in.Arch, maxHostFactShort),
		CPUModel:        clampPrintable(in.CPUModel, maxHostFactLong),
		Virtualization:  clampPrintable(in.Virtualization, maxHostFactShort),
	}
	if in.CPUCores > 0 && in.CPUCores <= maxHostCPUCores {
		out.CPUCores = in.CPUCores
	}
	if in.MemoryTotal <= maxHostMemory {
		out.MemoryTotal = in.MemoryTotal
	}
	if in.SwapTotal <= maxHostMemory {
		out.SwapTotal = in.SwapTotal
	}
	if !in.BootTime.IsZero() && !in.BootTime.After(now.Add(5*time.Minute)) {
		out.BootTime = in.BootTime.UTC()
	}
	// Server receipt time wins over the node clock for freshness display.
	out.ReportedAt = now.UTC()
	return out, true
}

func hostFactsEmpty(f model.HostFacts) bool {
	return f.Hostname == "" && f.OS == "" && f.Platform == "" &&
		f.PlatformVersion == "" && f.KernelVersion == "" && f.Arch == "" &&
		f.CPUCores == 0 && f.CPUModel == "" && f.MemoryTotal == 0 &&
		f.SwapTotal == 0 && f.Virtualization == "" && f.BootTime.IsZero() &&
		f.ReportedAt.IsZero()
}

func clampPrintable(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func validateReportedPublicIP(value string, wantIPv4 bool, field string) error {
	if value == "" {
		return nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", field, err)
	}
	if wantIPv4 && !addr.Is4() {
		return fmt.Errorf("%s must be IPv4", field)
	}
	if !wantIPv4 && !addr.Is6() {
		return fmt.Errorf("%s must be IPv6", field)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%s is not a routable public address", field)
	}
	for _, prefix := range blockedReportedPublicPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%s is reserved for special use", field)
		}
	}
	return nil
}

func validateWireGuardIP(value string) error {
	if value == "" {
		return nil
	}
	if strings.ContainsAny(value, " \t\n\r") {
		return errors.New("invalid wireguard_ip")
	}
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return fmt.Errorf("invalid wireguard_ip: %w", err)
		}
		return nil
	}
	if net.ParseIP(value) == nil {
		return errors.New("invalid wireguard_ip")
	}
	return nil
}

// dummyVerifyNodeToken is the equal-cost refusal authenticateNode spends on a
// node id it will not verify for real. It is a variable so the timing test can
// count the calls instead of trusting a wall-clock comparison alone.
var dummyVerifyNodeToken = auth.DummyVerify

func (s *Server) authenticateNode(r *http.Request, nodeID, token string) (model.Node, bool) {
	if nodeID == "" || token == "" {
		return model.Node{}, false
	}
	n, ok := s.store.Node(nodeID)
	if !ok {
		// Equal-cost refusal, matching the PAT and login paths: without it an
		// unknown id answers in microseconds while a known id with a wrong
		// token pays the full key derivation, and response timing enumerates
		// which node ids exist.
		dummyVerifyNodeToken(token)
		s.auditAgentAuthFailure(r, nodeID, "unknown node")
		return model.Node{}, false
	}
	if n.Disabled {
		// Same equal-cost rule as the unknown branch: a caller holding a valid
		// id should not learn the node's operational state from timing.
		dummyVerifyNodeToken(token)
		s.auditAgentAuthFailure(r, nodeID, "node disabled")
		return model.Node{}, false
	}
	sourceIP := s.clientIP(r)
	if !agentSourceAllowed(n.AgentSourceAllowlist, sourceIP) {
		dummyVerifyNodeToken(token)
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   nodeID,
			Action:   "agent.auth",
			Decision: "deny",
			Reason:   "agent source ip denied",
			Metadata: map[string]string{"source_ip": sourceIP},
		})
		return model.Node{}, false
	}
	touchedAt := s.now().UTC()
	if !verifyAgentNodeSecret(nodeID, sourceIP, n.TokenHash, token, touchedAt) {
		s.auditAgentAuthFailure(r, nodeID, "invalid node token")
		return model.Node{}, false
	}
	if touched, err := s.store.TouchNodeToken(nodeID, touchedAt, nodeTokenTouchInterval); err != nil {
		s.logger.Printf("node token touch failed: node_id=%s: %v", nodeID, err)
	} else if touched {
		n.TokenLastUsedAt = touchedAt
	}
	return n, true
}

func (s *Server) authenticateAgentRequest(r *http.Request, nodeID string) (model.Node, bool) {
	// Agent credentials are accepted only from Authorization. JSON body tokens
	// are easy to leak through logs, traces, and failed request captures.
	return s.authenticateNode(r, nodeID, bearerToken(r))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
		// Sever window.opener both ways. Every window.open in the console
		// already passes noopener, and the OIDC hand-off is a top-level
		// navigation rather than a popup, so nothing here depends on a cross-
		// origin window reference. What this buys is that a page the operator
		// reaches from the console - or one that reaches the console - cannot
		// hold a handle to this browsing context, which is the precondition for
		// several cross-window attacks the CSP does not address.
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		// The console needs no powerful browser features. Denying them outright
		// means a future view (or a plugin's iframe, which inherits this) cannot
		// quietly start asking an operator for their camera or location.
		w.Header().Set("Permissions-Policy",
			"accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), "+
				"fullscreen=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), "+
				"midi=(), payment=(), publickey-credentials-get=(self), screen-wake-lock=(), usb=(), xr-spatial-tracking=()")
		// Deliberately no Cross-Origin-Resource-Policy. Plugin UIs run in a
		// sandbox without allow-same-origin, so their documents carry an opaque
		// origin; a `same-origin` CORP would fail the check for their own
		// scripts and styles and break every plugin UI. The isolation those
		// frames need already comes from the sandbox.
		//
		// HSTS is only meaningful (and only safe) over HTTPS, which the
		// operator asserts with -secure-cookies. Direct TLS alone does not turn
		// it on: a year of HSTS would lock browsers out of a self-signed console.
		if s.secureCookies {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := w.Header().Get(requestIDHeader)
		if requestID == "" {
			requestID = id.New("req")
			w.Header().Set(requestIDHeader, requestID)
		}
		r = r.WithContext(context.WithValue(r.Context(), requestIDContextKey{}, requestID))
		next.ServeHTTP(w, r)
	})
}

func requestIDFromRequest(r *http.Request) string {
	requestID, _ := r.Context().Value(requestIDContextKey{}).(string)
	return requestID
}

// logResponseWriter records the status code and byte count of a response so the
// request-logging middleware can report them. It forwards Flush so streaming
// handlers keep working.
type logResponseWriter struct {
	http.ResponseWriter
	status   int
	bytes    int
	wrote    bool
	hijacked bool
}

func (w *logResponseWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *logResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

func (w *logResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the connection through this
// wrapper, for a handler that needs a write deadline longer than the server's.
func (w *logResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Hijack forwards to the underlying ResponseWriter so WebSocket upgrades (the
// terminal stream/attach routes) keep working. Without it this logging wrapper
// would mask the connection's http.Hijacker and every upgrade would fail.
func (w *logResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

// withRequestLog logs HTTP requests with method, path, status, response size,
// latency, client IP, and request id. It is quiet by default: only requests
// slower than the threshold (or 5xx) are logged, so it is safe to leave enabled
// in production. Tunables (read at startup):
//
//	LATTICE_ACCESS_LOG=1            log every request (verbose)
//	LATTICE_SLOW_REQUEST_MS=<n>     slow-request threshold in ms (default 1000)
func (s *Server) withRequestLog(next http.Handler, groups routeGroups) http.Handler {
	logAll := os.Getenv("LATTICE_ACCESS_LOG") == "1"
	slowMS := 1000
	if v := strings.TrimSpace(os.Getenv("LATTICE_SLOW_REQUEST_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			slowMS = n
		}
	}
	slow := time.Duration(slowMS) * time.Millisecond
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		observabilityPath := telemetry.RequestPathForObservability(r)
		lw := &logResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(lw, r)
		dur := time.Since(start)
		slowRequest := dur >= slow
		telemetry.ObserveHTTPRequest(observabilityPath, lw.status, dur, slowRequest)
		// A hijacked connection (a terminal or control stream) lives for
		// hours; its "duration" is a session length, not a latency.
		if !lw.hijacked {
			telemetry.ObserveRoute(groups.group(observabilityPath), lw.status, dur)
		}
		if !logAll && dur < slow && lw.status < 500 {
			return
		}
		tag := "request"
		if slowRequest {
			tag = "SLOW request"
		}
		s.logger.Printf("%s: %s %s -> %d %dB %s (ip=%s id=%s)",
			tag, r.Method, observabilityPath, lw.status, lw.bytes,
			dur.Round(time.Millisecond), s.clientIP(r), requestIDFromRequest(r))
	})
}

const redactedSubscriptionRequestLogPath = telemetry.RedactedSubscriptionPath

// recordAudit writes an audit event and, unlike a bare best-effort call, logs
// when the sink fails so audit gaps are visible instead of silent.
func (s *Server) recordAudit(ev model.AuditEvent) {
	err := audit.Record(s.store, ev)
	telemetry.ObserveAuditAppend(err)
	if err != nil {
		s.logger.Printf("audit: failed to record %q: %v", ev.Action, err)
	}
}

func (s *Server) recordPrincipalAudit(p principal, ev model.AuditEvent) {
	if ev.ActorID == "" {
		ev.ActorID = p.ActorID
	}
	if ev.TokenID == "" {
		ev.TokenID = p.TokenID
	}
	if ev.CorrelationID == "" {
		ev.CorrelationID = p.CorrelationID
	}
	s.recordAudit(ev)
}

func (s *Server) recordRequestAudit(r *http.Request, ev model.AuditEvent) {
	if ev.CorrelationID == "" {
		ev.CorrelationID = requestIDFromRequest(r)
	}
	// Every request-scoped audit record carries the client address. Without
	// it a lockout or denial is visible but not attributable ("locked out,
	// but from where?"), which is the single most damaging omission for a
	// security console. Proxy headers are honored only under TrustProxy
	// (see clientIP), so the value is not spoofable in direct exposure.
	if ev.Metadata == nil {
		ev.Metadata = map[string]string{}
	}
	if _, ok := ev.Metadata["source_ip"]; !ok {
		ev.Metadata["source_ip"] = s.clientIP(r)
	}
	s.recordAudit(ev)
}

// auditTruncate bounds attacker-controlled strings before they enter the
// append-only audit store. It cuts at a rune boundary, at most max bytes in,
// so a multi-byte character at the bound is dropped whole rather than split
// into an invalid UTF-8 tail.
func auditTruncate(v string, max int) string {
	if len(v) <= max {
		return v
	}
	cut := max
	for back := 0; cut > 0 && back < utf8.UTFMax-1 && !utf8.RuneStart(v[cut]); back++ {
		cut--
	}
	return v[:cut]
}

// auditBucketedIP collapses a client address to a throttle key that source
// rotation cannot cheaply expand: IPv4 as-is, IPv6 to its /64 (a single
// delegation), so an attacker cannot mint unbounded keys by hopping within one
// prefix. Unparseable inputs fall back to the raw string.
func auditBucketedIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// auditLoginFailure records a login-deny audit event through the shared
// failure throttle, keyed by bucketed source address ALONE (never by username
// or by whether the account exists). Because every login-deny branch - unknown
// username, wrong password, account lockout - shares one key, they are always
// in the same throttle state, so throttling cannot reintroduce a
// username-existence timing oracle (a flood makes all branches skip the write
// together, not the unknown-user one selectively). The caller must still
// perform any unconditional state work (e.g. recordUserLoginFailure) outside
// this call; only the audit write is gated.
func (s *Server) auditLoginFailure(r *http.Request, ev model.AuditEvent) {
	emit, suppressed, dropped := s.authFailAuditThrottle.Allow("login|"+auditBucketedIP(s.clientIP(r)), s.now())
	if !emit {
		return
	}
	if ev.Metadata == nil {
		ev.Metadata = map[string]string{}
	}
	if suppressed > 0 {
		ev.Metadata["suppressed_repeats"] = strconv.Itoa(suppressed)
	}
	if dropped > 0 {
		ev.Metadata["global_suppressed"] = strconv.Itoa(dropped)
	}
	s.recordRequestAudit(r, ev)
}

// auditAgentAuthFailure records failed agent authentication. The throttle is
// keyed by bucketed source address alone (not the reason): keying per reason
// would let an attacker prime one reason slot and then probe node ids by
// timing the throttled vs. audited paths. The reason still rides on the
// emitted event; the node id never enters the key so a request-supplied id
// cannot widen the budget.
func (s *Server) auditAgentAuthFailure(r *http.Request, nodeID, reason string) {
	sourceIP := s.clientIP(r)
	emit, suppressed, dropped := s.authFailAuditThrottle.Allow("agentauth|"+auditBucketedIP(sourceIP), s.now())
	if !emit {
		return
	}
	meta := map[string]string{"source_ip": sourceIP}
	if suppressed > 0 {
		meta["suppressed_repeats"] = strconv.Itoa(suppressed)
	}
	if dropped > 0 {
		meta["global_suppressed"] = strconv.Itoa(dropped)
	}
	s.recordRequestAudit(r, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   auditTruncate(nodeID, 64),
		Action:   "agent.auth",
		Decision: "deny",
		Reason:   reason,
		Metadata: meta,
	})
}

// webhookVerifyConcurrency sizes the derivation semaphore from the machine
// rather than from a guessed request rate.
//
// Half the available parallelism, floor of two: webhook authentication is
// allowed to use some of the box under load but never all of it, so a flood
// degrades webhook latency instead of starving the rest of the control plane.
// Deriving it from GOMAXPROCS is what makes the bound hold on a two-core VM and
// on a sixteen-core host without retuning a constant per deployment.
func secretVerifyConcurrency() int {
	if n := runtime.GOMAXPROCS(0) / 2; n > 2 {
		return n
	}
	return 2
}

// acquireSecretVerify takes a derivation permit, or reports that the machine is
// already spending all it is willing to spend on unauthenticated derivation.
//
// Non-blocking on purpose: a caller arriving while every permit is held is
// refused rather than queued, because queueing here is how a flood turns into
// unbounded goroutines. The returned function releases the permit and must wrap
// the derivation alone; holding it across the rest of a request would cap
// concurrent requests instead of concurrent derivation.
func (s *Server) acquireSecretVerify() (func(), bool) {
	select {
	case s.secretVerifySlots <- struct{}{}:
		return func() { <-s.secretVerifySlots }, true
	default:
		return nil, false
	}
}

// clientIP resolves the address used as a rate-limit key, for audit
// attribution, and for challenge and allowlist binding. Proxy headers are
// honored only when TrustProxy is set and the immediate peer is a trusted
// proxy; see resolveClientIP.
func (s *Server) clientIP(r *http.Request) string {
	return resolveClientIP(r.RemoteAddr, r.Header, s.trustProxy, s.trustedProxies)
}

func unsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	}
	return ""
}

// errInvalidBody is the generic client-facing 400 for malformed request bodies.
// Raw encoding/json decoder strings are not echoed to the caller (they leak
// internal type/field detail); the request id still allows server-side
// correlation.
func errInvalidBody() error {
	return apiError(model.APIErrorBadRequest, "invalid request body")
}

const defaultJSONBodyLimit = 1 << 20

// decodeClientJSON is the default for dashboard/operator/public API request
// bodies. It rejects unknown fields and trailing JSON values, uses a fixed body
// cap, and returns only a generic error to callers. Agent ingestion uses
// decodeAgentJSON instead because agents must remain forward-compatible with a
// newer agent sending fields an older server does not yet understand. [C9/C10]
func decodeClientJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	return decodeJSONBody(w, r, dest, defaultJSONBodyLimit, true)
}

// decodeAgentJSON is deliberately forward-compatible: unknown fields are
// tolerated so a new agent can talk to an older server. It still enforces the
// same body cap and rejects malformed/trailing values.
func decodeAgentJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	return decodeJSONBody(w, r, dest, defaultJSONBodyLimit, false)
}

func decodeLimitedJSON(w http.ResponseWriter, r *http.Request, dest any, limit int64) bool {
	return decodeJSONBody(w, r, dest, limit, true)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dest any, limit int64, strict bool) bool {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dest); err != nil {
		writeError(w, http.StatusBadRequest, errInvalidBody())
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err == io.EOF {
		return true
	} else if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidBody())
		return false
	}
	writeError(w, http.StatusBadRequest, errInvalidBody())
	return false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	requestID := w.Header().Get(requestIDHeader)
	if requestID == "" {
		requestID = id.New("req")
		w.Header().Set(requestIDHeader, requestID)
	}
	writeJSON(w, status, model.APIErrorResponse{
		Error: model.APIError{
			Code:      publicAPIErrorCode(status, err),
			Message:   apiErrorMessage(status, err),
			RequestID: requestID,
			Field:     apiErrorField(err),
		},
	})
}

type codedAPIError struct {
	code string
	err  error
}

func (e codedAPIError) Error() string {
	return e.err.Error()
}

func (e codedAPIError) Unwrap() error {
	return e.err
}

func (e codedAPIError) APIErrorCode() string {
	return e.code
}

func apiError(code, message string) error {
	return codedAPIError{code: code, err: errors.New(message)}
}

func apiErrorf(code, format string, args ...any) error {
	return codedAPIError{code: code, err: fmt.Errorf(format, args...)}
}

func publicAPIErrorCode(status int, err error) string {
	var coded interface{ APIErrorCode() string }
	if errors.As(err, &coded) && coded.APIErrorCode() != "" {
		return coded.APIErrorCode()
	}
	return apiErrorCode(status)
}

func apiErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return model.APIErrorBadRequest
	case http.StatusUnauthorized:
		return model.APIErrorUnauthorized
	case http.StatusForbidden:
		return model.APIErrorForbidden
	case http.StatusNotFound:
		return model.APIErrorNotFound
	case http.StatusMethodNotAllowed:
		return model.APIErrorMethodNotAllowed
	case http.StatusTooManyRequests:
		return model.APIErrorRateLimited
	case http.StatusBadGateway:
		return model.APIErrorBadGateway
	case http.StatusInternalServerError:
		return model.APIErrorInternal
	default:
		if status >= 500 {
			return model.APIErrorInternal
		}
		return model.APIErrorRequestFailed
	}
}

// clientFacingError marks a server-side error whose message was written for
// the operator: it names a limit the operator can act on, or quotes what an
// upstream provider said, not an internal fault. apiErrorMessage sends its
// text even with a 5xx status and keeps masking every other 5xx, whose text
// can carry internal detail.
type clientFacingError struct{ err error }

func (e clientFacingError) Error() string { return e.err.Error() }

func (e clientFacingError) Unwrap() error { return e.err }

func apiErrorMessage(status int, err error) string {
	if status < 500 {
		return err.Error()
	}
	var visible clientFacingError
	if errors.As(err, &visible) {
		return visible.Error()
	}
	if status == http.StatusBadGateway {
		return "upstream service error"
	}
	return "internal server error"
}

// validateStorageName rejects names that would collide or corrupt the composite
// "bucket/key" keys used by the KV and static stores. A slash in either half
// would let one record masquerade as another; control characters are refused
// defensively.
func validateStorageName(value string) error {
	if value == "" {
		return errors.New("must not be empty")
	}
	if len(value) > 256 {
		return errors.New("must be at most 256 characters")
	}
	if strings.ContainsAny(value, "/\\") {
		return errors.New("must not contain slashes")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return errors.New("must not contain control characters")
		}
	}
	return nil
}

func cleanObjectPath(value string) (string, error) {
	if value == "" {
		return "", errors.New("path is required")
	}
	value = strings.ReplaceAll(value, "\\", "/")
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return "", errors.New("invalid object path")
		}
	}
	clean := strings.TrimPrefix(path.Clean("/"+value), "/")
	if clean == "." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", errors.New("invalid object path")
	}
	return clean, nil
}
