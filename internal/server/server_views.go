package server

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/sshguard"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Explicit, secret-free response projections for resources whose handlers
// previously serialized the raw model struct. None of these models carries a
// secret today; the view types ensure that a sensitive field added to the model
// later does not auto-serialize to clients until it is deliberately exposed. [D4]

type approvalView struct {
	ID     string `json:"id"`
	NodeID string `json:"node_id"`
	Plugin string `json:"plugin"`
	Action string `json:"action"`
	// Plan is the reviewable plan text. The listing omits it unless asked
	// (include=plan) because on a fleet with a thousand applied approvals it
	// is nearly all of the bytes; the per-id read and the decision responses
	// always carry it. PlanSHA256 is always present so a client can tell a
	// plan changed, and can bind an approve call to it, without the body.
	Plan       string `json:"plan,omitempty"`
	PlanSHA256 string `json:"plan_sha256"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Stale      bool   `json:"stale,omitempty"`
	StaleCode  string `json:"stale_code,omitempty"`
	ActorID    string `json:"actor_id"`
	// TokenID and TokenName are the API token that proposed the plan.
	TokenID    string    `json:"token_id,omitempty"`
	TokenName  string    `json:"token_name,omitempty"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	// RejectedBy and RejectedAt name the principal who rejected this approval
	// and when. Present only when a person or token said no; a rejected
	// approval without them was failed by its own task on the node, and Reason
	// carries that failure. The console used to infer the same split from
	// ApprovedBy being empty, which was a guess dressed as a fact.
	RejectedBy string     `json:"rejected_by,omitempty"`
	RejectedAt *time.Time `json:"rejected_at,omitempty"`

	// Operation binding (§9.3), surfaced so an operator reviews what will actually run:
	// which plugin version, which artifact, which nodes. Non-secret by construction —
	// the plan preview is where the plugin redacts anything sensitive.
	PluginVersion  string   `json:"plugin_version,omitempty"`
	ArtifactDigest string   `json:"artifact_digest,omitempty"`
	Service        string   `json:"service,omitempty"`
	Method         string   `json:"method,omitempty"`
	Targets        []string `json:"targets,omitempty"`

	// Waiting explains why an approved approval has not applied. Additive and
	// omitted for every other status, so a client that predates it sees the
	// shape it already had. Only the listing endpoint fills it in; see
	// server_approval_waiting.go for why the console cannot derive it.
	Waiting *approvalWaitView `json:"waiting,omitempty"`

	// Prefetch is the node's progress on this agent update's binary, which
	// the agent fetches in the background while the approval is open
	// (design 31, S4). Present only on an open agent update approval whose
	// node reported it recently, so an operator can see that a node already
	// holds the whole file before approving.
	Prefetch *agentPrefetchView `json:"prefetch,omitempty"`
}

// systemActorID is the recorded creator for approvals the server proposed
// itself (line-metadata discovery syncs, auto-planned agent updates). Early
// deployments stamped these "system" or left the actor empty; the view
// normalises both so readers see one honest identity and stored rows stay
// untouched.
const systemActorID = "lattice-server"

func approvalActorView(actor string) string {
	if actor == "" || actor == "system" {
		return systemActorID
	}
	return actor
}

func toApprovalView(a model.Approval) approvalView {
	action := a.Action
	if a.Plugin == "nftpolicy" {
		action = nftPolicyApprovalDisplayAction(a.Action)
	}
	if a.Plugin == "selfdns" {
		action = selfDNSApprovalDisplayAction(a.Action)
	}
	if a.Plugin == proxyCorePlugin {
		action = proxyCoreApprovalDisplayAction(a.Action)
	}
	if a.Plugin == agentUpdatePlugin {
		action = agentUpdateApprovalDisplayAction(a.Action)
	}
	stale, staleCode := approvalStaleMetadata(a)
	plan := approvalShownPlan(a)
	return approvalView{
		ID: a.ID, NodeID: a.NodeID, Plugin: a.Plugin, Action: action,
		// Reason is derived at read time (never migrated into stored rows) so
		// pre-reason approvals also answer a human-readable sentence.
		Plan: plan, PlanSHA256: approvalPlanSHA256(plan), Status: a.Status, Reason: approvalDisplayReason(a), Stale: stale, StaleCode: staleCode, ActorID: approvalActorView(a.ActorID),
		TokenID: a.TokenID, TokenName: a.TokenName,
		ApprovedBy: a.ApprovedBy, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
		PluginVersion: a.PluginVersion, ArtifactDigest: a.ArtifactDigest,
		Service: a.Service, Method: a.Method, Targets: a.Targets,
	}
}

// approvalShownPlan is the plan as every reader gets it: the stored text,
// without the ports of a knock sequence. The knock reveal endpoint is the one
// place that shows those.
func approvalShownPlan(a model.Approval) string {
	if a.Plugin != sshGuardPlugin {
		return a.Plan
	}
	return sshguard.MaskKnockSequence(a.Plan)
}

// approvalPlanMatches reports whether digest is the plan's: of the text the
// reviewer was shown or of the stored text. The plan of an approval is never
// rewritten, so both name the same bytes to apply.
func approvalPlanMatches(a model.Approval, digest string) bool {
	return strings.EqualFold(digest, approvalPlanSHA256(approvalShownPlan(a))) || strings.EqualFold(digest, approvalPlanSHA256(a.Plan))
}

// approvalPlanSHA256 is the hex sha256 of a plan text. A view carries the hash
// of the text it shows, which the approve endpoint accepts as plan_sha256.
func approvalPlanSHA256(plan string) string {
	sum := sha256.Sum256([]byte(plan))
	return hex.EncodeToString(sum[:])
}

// withoutPlans strips the plan body from listing rows. The hash stays.
func withoutPlans(views []approvalView) []approvalView {
	for i := range views {
		views[i].Plan = ""
	}
	return views
}

func approvalStaleMetadata(a model.Approval) (bool, string) {
	if a.Plugin == agentUpdatePlugin && strings.HasPrefix(a.Reason, errAgentUpdateApprovalStale.Error()) {
		return true, agentUpdateApprovalStaleCode
	}
	if sshGuardApprovalSuperseded(a) {
		// The code names why the row was retired, which the reason prose only
		// implies. Stale stays false: the console lights its freshness marker
		// on that flag, and a dismissed record is history, not a pending
		// decision gone stale.
		return false, sshGuardApprovalStaleCode
	}
	return false, ""
}

func toApprovalViews(in []model.Approval) []approvalView {
	out := make([]approvalView, 0, len(in))
	for _, a := range in {
		out = append(out, toApprovalView(a))
	}
	return out
}

// annotateApprovalRejections fills RejectedBy and RejectedAt from the store's
// rejection records. Only rejected rows are looked up: a record can exist for
// a row whose status write failed after it, and must not surface there.
func (s *Server) annotateApprovalRejections(views []approvalView) []approvalView {
	for i := range views {
		if views[i].Status != model.ApprovalRejected {
			continue
		}
		record, ok := s.store.ApprovalRejection(views[i].ID)
		if !ok {
			continue
		}
		at := record.At
		views[i].RejectedBy = record.ActorID
		views[i].RejectedAt = &at
	}
	return views
}

// approvalViewFor is the single-row form of the listing's projection.
func (s *Server) approvalViewFor(a model.Approval) approvalView {
	view := s.annotateApprovalRejections([]approvalView{toApprovalView(a)})[0]
	view.Prefetch = s.agentPrefetchViewFor(a)
	return view
}

type monitorView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Target      string   `json:"target"`
	IntervalSec int      `json:"interval_sec"`
	TimeoutSec  int      `json:"timeout_sec"`
	AssignAll   bool     `json:"assign_all"`
	NodeIDs     []string `json:"node_ids,omitempty"`
	// ThresholdDays is the tls certificate warning window in days; zero for
	// every other monitor type.
	ThresholdDays int  `json:"threshold_days,omitempty"`
	Enabled       bool `json:"enabled"`
	// TargetNode names the node the target is resolved from; Target is
	// then the resolution in force now (design 29 M2a).
	TargetNode string `json:"target_node,omitempty"`
	// Packets are an icmp check's echoes per run.
	Packets int `json:"packets,omitempty"`
	// ExpectStatus is an http check's passing status set.
	ExpectStatus string `json:"expect_status,omitempty"`
	// Headers are an http check's request headers. A secret one carries
	// its name, secret and set, never its value.
	Headers []model.MonitorHeader `json:"headers,omitempty"`
	// SecretsOrigin is the origin the secret headers are bound to.
	SecretsOrigin string `json:"secrets_origin,omitempty"`
	// DNSName, DNSType, DNSExpect and DNSExpectRcode are a dns check's
	// question and judgement (design 32 S5a).
	DNSName        string   `json:"dns_name,omitempty"`
	DNSType        string   `json:"dns_type,omitempty"`
	DNSExpect      []string `json:"dns_expect,omitempty"`
	DNSExpectRcode string   `json:"dns_expect_rcode,omitempty"`
	// ManagedBy names the configuration that generates the monitor
	// ("latency"); empty for a monitor an operator made. The console hides
	// generated monitors from the operator's list and its failing count.
	ManagedBy string `json:"managed_by,omitempty"`
	// CheckDefinitionID names the check definition the monitor was
	// expanded from (design 32 D1), empty for any other owner, so a
	// console finds the definition without reading managed_by.
	CheckDefinitionID string `json:"check_definition_id,omitempty"`
	// PausedNodeIDs are sources that keep their history but do not run the
	// monitor now. Their pairs are left out of Latest.
	PausedNodeIDs []string `json:"paused_node_ids,omitempty"`
	// Alert is the alert policy in force, "down", "down_and_degraded" or
	// "off" (a generated check's is the path set's), and AlertAfter the
	// failed runs in a row that page and read as down.
	Alert      string `json:"alert"`
	AlertAfter int    `json:"alert_after"`
	// Degraded is an operator check's stored degraded thresholds, absent
	// when every one is the default (design 29 D13).
	Degraded *model.MonitorDegradedRule `json:"degraded,omitempty"`
	// Version is what an edit names (POST /api/monitors/update).
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Latest is each assigned node's newest result that the caller may see,
	// sorted by node id; empty, never absent, when there are none. The list
	// answers "what is each monitor doing now" in one read instead of one
	// history read per monitor.
	Latest []monitorLatestView `json:"latest"`
}

// monitorLatestView is one node's newest result for a monitor, and the run
// it ends. A tls monitor's has an empty node_id: the control plane dialled
// it. fail_streak counts the failures in a row ending here (zero after a
// success); since is when the current run of successes or failures began.
// A received_at well after at marks a result that waited in an agent's
// buffer.
type monitorLatestView struct {
	NodeID       string    `json:"node_id"`
	At           time.Time `json:"at"`
	Success      bool      `json:"success"`
	LatencyMs    float64   `json:"latency_ms"`
	Error        string    `json:"error,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	ReceivedAt   time.Time `json:"received_at,omitzero"`
	FailStreak   int       `json:"fail_streak"`
	Since        time.Time `json:"since"`
	// Sent, Lost and RTTsMs are a multi-packet run's echoes (icmp).
	Sent   int       `json:"sent,omitempty"`
	Lost   int       `json:"lost,omitempty"`
	RTTsMs []float64 `json:"rtts_ms,omitempty"`
	// DNSRcode and DNSAnswers are what a dns run got back.
	DNSRcode   string   `json:"dns_rcode,omitempty"`
	DNSAnswers []string `json:"dns_answers,omitempty"`
	// Reason is set when the newest run measured nothing (icmp not
	// permitted, a refused destination, an agent too old for the kind):
	// the pair reads unknown, and the fields above are its last real
	// outcome, or the unknown run itself when it never had one.
	Reason   string    `json:"reason,omitempty"`
	ReasonAt time.Time `json:"reason_at,omitzero"`
}

func toMonitorLatestView(l store.MonitorLatest) monitorLatestView {
	v := monitorLatestView{
		NodeID: l.NodeID, At: l.At, Success: l.Success, LatencyMs: l.LatencyMs,
		Error: l.Error, CertNotAfter: l.CertNotAfter, ReceivedAt: l.ReceivedAt,
		FailStreak: l.FailStreak, Since: l.Since,
		Sent: l.Sent, Lost: l.Lost, RTTsMs: l.RTTsMs,
		DNSRcode: l.DNSRcode, DNSAnswers: l.DNSAnswers,
	}
	if l.Unknown != nil {
		v.Reason, v.ReasonAt = l.Unknown.Reason, l.Unknown.At
	}
	return v
}

// monitorAlertOf is the policy an authored check follows, an empty one read
// as the default. A generated path's is the path set's, which monitorViews
// fills in; any other generated check never pages.
func monitorAlertOf(m model.Monitor) string {
	if !store.MonitorOwnerOf(m).Authored() {
		return model.MonitorAlertOff
	}
	return model.EffectiveMonitorAlert(m.Alert, false)
}

func toMonitorViews(in []model.Monitor) []monitorView {
	out := make([]monitorView, 0, len(in))
	for _, m := range in {
		definitionID, _ := store.MonitorDefinitionID(m)
		out = append(out, monitorView{
			CheckDefinitionID: definitionID,
			ID:                m.ID, Name: m.Name, Type: m.Type, Target: m.Target,
			IntervalSec: m.IntervalSec, TimeoutSec: m.TimeoutSec, AssignAll: m.AssignAll,
			NodeIDs: m.NodeIDs, ThresholdDays: m.ThresholdDays,
			TargetNode: m.TargetNode, Packets: m.Packets, ExpectStatus: m.ExpectStatus,
			Headers: redactMonitorHeaders(m.Headers), SecretsOrigin: m.SecretsOrigin,
			DNSName: m.DNSName, DNSType: m.DNSType, DNSExpect: m.DNSExpect, DNSExpectRcode: m.DNSExpectRcode,
			Enabled: m.Enabled, ManagedBy: m.ManagedBy, PausedNodeIDs: m.PausedNodeIDs,
			Alert: monitorAlertOf(m), AlertAfter: store.MonitorAlertAfter(m), Degraded: m.Degraded, Version: m.Version,
			CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt,
			Latest: []monitorLatestView{},
		})
	}
	return out
}

type tunnelView struct {
	ID              string                `json:"id"`
	Name            string                `json:"name"`
	NodeID          string                `json:"node_id"`
	TunnelID        string                `json:"tunnel_id"`
	CredentialsFile string                `json:"credentials_file,omitempty"`
	Ingress         []model.TunnelIngress `json:"ingress"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
}

func toTunnelViews(in []model.TunnelProfile) []tunnelView {
	out := make([]tunnelView, 0, len(in))
	for _, t := range in {
		out = append(out, tunnelView{
			ID: t.ID, Name: t.Name, NodeID: t.NodeID, TunnelID: t.TunnelID,
			CredentialsFile: t.CredentialsFile, Ingress: t.Ingress,
			CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
		})
	}
	return out
}
