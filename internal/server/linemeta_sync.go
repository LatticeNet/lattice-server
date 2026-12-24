package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// design-15 D2/§4: sidecar delivery wiring. The renderer and the reviewed task
// shape landed with linemeta.go; this file connects them to the approval
// pipeline. A sync (manual via lines.sync_metadata, or queued automatically
// when a node's discovered line set changes) creates a pending approval whose
// Plan IS the metadata document — it carries no secrets, so review shows the
// operator the exact bytes that will land on the box. The apply script
// re-verifies the plan hash at execution and fails closed on any drift.
const (
	// singBoxLineMetaPlugin routes metadata approvals through
	// lineMetaApplyScript / handleLineMetaTaskResult.
	singBoxLineMetaPlugin     = "singbox-linemeta"
	lineMetaApplyActionPrefix = "apply-metadata:"
	lineMetaRetiredReason     = "nothing left to change: the last approved line metadata plan of this node says the same"
)

func lineMetaSHA(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func lineMetaSemanticSHA(payload []byte) string {
	// updated_at is observability, not sidecar intent. Excluding it keeps the
	// approval identity stable when an operator re-renders unchanged metadata.
	semantic := payload
	var doc map[string]json.RawMessage
	if json.Unmarshal(payload, &doc) == nil && string(doc["schema"]) == `"`+lineMetadataSchemaV2+`"` {
		delete(doc, "updated_at")
		if normalized, err := json.Marshal(doc); err == nil {
			semantic = normalized
		}
	}
	sum := sha256.Sum256(semantic)
	return hex.EncodeToString(sum[:])
}

// lineMetaContentSHA is lineMetaSemanticSHA without the downstream_node labels.
// The discovery path compares plans by it, so a plan that would change only a
// label is not worth filing.
func lineMetaContentSHA(payload []byte) string {
	var doc map[string]any
	if json.Unmarshal(payload, &doc) != nil {
		return lineMetaSemanticSHA(payload)
	}
	inbounds, _ := doc["inbounds"].([]any)
	for _, entry := range inbounds {
		inbound, _ := entry.(map[string]any)
		if chain, ok := inbound["chain"].(map[string]any); ok {
			delete(chain, "downstream_node")
		}
	}
	normalized, err := json.Marshal(doc)
	if err != nil {
		return lineMetaSemanticSHA(payload)
	}
	return lineMetaSemanticSHA(normalized)
}

// vpnCoreLinesSyncMetadata queues one sidecar apply for review. It is
// idempotent in both directions: an identical pending approval (same node, same
// metadata bytes) is returned instead of duplicated, and a render that matches
// what the node already has applied queues nothing at all.
func (s *Server) vpnCoreLinesSyncMetadata(p principal, request []byte) ([]byte, error) {
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.Unmarshal(request, &req); err != nil {
		return nil, fmt.Errorf("vpn-core/lines sync_metadata: invalid request: %w", err)
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return nil, errors.New("vpn-core/lines sync_metadata: node_id is required")
	}
	return s.queueLineMetaSync(p, nodeID)
}

// queueLineMetaSync renders the node's sidecar and records a pending approval
// for it (or returns the identical pending one). The operator still approves
// every byte — queuing never applies.
func (s *Server) queueLineMetaSync(p principal, nodeID string) ([]byte, error) {
	s.linemetaSyncMu.Lock()
	defer s.linemetaSyncMu.Unlock()
	return s.queueLineMetaSyncLocked(p, nodeID)
}

// queueLineMetaSyncLocked requires linemetaSyncMu. Serializing the scan and
// write guarantees at most one pending metadata approval per node even when a
// manual sync races discovery.
func (s *Server) queueLineMetaSyncLocked(p principal, nodeID string) ([]byte, error) {
	doc, err := s.renderLineMetadataDoc(nodeID)
	if err != nil {
		return nil, err
	}
	approvals := s.store.Approvals()
	// The plan this node has on disk, or will have. It is what decides whether
	// a fresh render is worth an operator's attention at all.
	last := s.lastLineMetaPlan(approvals, nodeID)
	var pending *model.Approval
	for _, ap := range approvals {
		if ap.Plugin != singBoxLineMetaPlugin || ap.NodeID != nodeID || ap.Status != model.ApprovalPending {
			continue
		}
		if pending == nil {
			candidate := ap
			pending = &candidate
			continue
		}
		ap.Status = model.ApprovalRejected
		ap.Reason = "superseded by a newer line metadata plan"
		ap.UpdatedAt = s.now().UTC()
		if err := s.store.UpsertApproval(ap); err != nil {
			return nil, fmt.Errorf("reject superseded linemeta approval %s: %w", ap.ID, err)
		}
	}
	// A manual sync renders the fleet as it is known now and compares every
	// field. Discovery runs while the nodes report one after the other, so its
	// plan must not depend on which of them already have.
	automatic := p.ActorID == systemActorID
	contentSHA := lineMetaSemanticSHA
	if automatic {
		contentSHA = lineMetaContentSHA
		s.nameLineMetaExits(&doc, last)
	}
	payload, err := doc.encode()
	if err != nil {
		return nil, err
	}
	action := lineMetaApplyActionPrefix + lineMetaSHA(payload)
	freshSHA := contentSHA(payload)
	if automatic && pending != nil && last != nil && contentSHA([]byte(pending.Plan)) == contentSHA([]byte(last.Plan)) {
		if pending, err = s.retireLineMetaPlan(*pending); err != nil {
			return nil, err
		}
	}
	// A plan that would erase something the box already has is never worth
	// filing, whatever produced it. An inventory posted while the node could
	// not read its own sidecar has no downstream_line_uuid, and a manual sync
	// that runs before the exits have posted names no downstream_node; either
	// plan is strictly worse than the one already applied. Approving it would
	// write the loss to the box.
	//
	// The guard is deliberately here rather than at the render. "Is the fleet
	// view complete" cannot be decided: no node can be proven to have finished
	// posting. "Is this plan strictly worse than what is on the box" is decided
	// from the last plan already loaded above, and it holds against every
	// cause of loss rather than the one cause we happen to have diagnosed.
	//
	// Refusing is safe on both call sites. The discovery path leaves its
	// fingerprint uncommitted, so the next inventory post retries with a
	// warmer view, and logs the refusal once per change rather than per retry;
	// the operator path gets told which field would have gone.
	if last != nil {
		if lost := lineMetaPlanRegression([]byte(last.Plan), payload); lost != "" {
			return nil, &lineMetaRegressionError{nodeID: nodeID, lost: lost}
		}
	}
	// Nothing to change on the node: the render is the last plan.
	settled := automatic && last != nil && contentSHA([]byte(last.Plan)) == freshSHA
	if settled && pending != nil {
		if pending, err = s.retireLineMetaPlan(*pending); err != nil {
			return nil, err
		}
	}
	if pending != nil {
		changed := contentSHA([]byte(pending.Plan)) != freshSHA
		// The guard above saw the fresh render. The waiting bytes can still lack
		// a label the last plan has.
		worse := last != nil && lineMetaPlanRegression([]byte(last.Plan), []byte(pending.Plan)) != ""
		// Re-persist even an identical pending record. A previous Save may have
		// failed after mutating the in-memory store, and retry must make it durable.
		stored, ok, err := s.store.MutateApproval(pending.ID, func(ap *model.Approval) bool {
			if ap.Status != model.ApprovalPending {
				return false
			}
			// Keep the already-reviewed bytes when the content is the same.
			if changed || worse {
				ap.Action, ap.Plan = action, string(payload)
			}
			if changed {
				ap.ApprovedBy = "" // nobody has decided on this content
			}
			// Discovery takes a plan over only to change the node. An identical
			// one keeps its requester and the reason of a failed run, and an
			// operator's request to push the last plan again stays theirs.
			if !automatic || changed {
				ap.Reason = ""
			}
			if !automatic || (changed && !settled) {
				ap.ActorID = p.ActorID
				*ap = s.attributeToken(p, *ap)
			}
			ap.UpdatedAt = time.Time{}
			return true
		})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("linemeta approval %s was decided during the sync", pending.ID)
		}
		if automatic && lineMetaPlanUndecided(stored) {
			stored = s.evaluateApprovalAutoRules(context.Background(), stored)
		}
		return json.Marshal(struct {
			Approval model.Approval `json:"approval"`
			Queued   bool           `json:"queued"`
		}{Approval: stored, Queued: changed})
	}
	// Nothing is pending, so this render would open a fresh review. Only do that
	// when it would actually change the box.
	//
	// The semantic hash already exists to ignore updated_at, but it was only
	// consulted against a PENDING approval. Once that approval was applied the
	// comparison had nothing left to compare against, so the next render queued
	// a brand new approval whose plan differed from the applied one by the
	// updated_at line alone. The discovery fingerprint that would have
	// suppressed the re-render lives in memory, so every server restart cleared
	// it and re-queued one no-op approval per node. Twenty-three nodes meant
	// twenty-three approvals reappearing after every deploy, none of which
	// described a real change.
	// Only the automatic path is suppressed. An operator who explicitly asks for
	// a sync may be repairing a box whose sidecar drifted from what the control
	// plane believes it applied, and answering "nothing to do" would take that
	// repair away.
	if settled {
		return json.Marshal(struct {
			Approval model.Approval `json:"approval"`
			Queued   bool           `json:"queued"`
		}{Approval: *last, Queued: false})
	}
	if automatic {
		if rejected := s.rejectedLineMetaPlan(approvals, nodeID, freshSHA); rejected != nil {
			return json.Marshal(struct {
				Approval model.Approval `json:"approval"`
				Queued   bool           `json:"queued"`
			}{Approval: *rejected, Queued: false})
		}
	}
	now := s.now().UTC()
	approval := model.Approval{
		ID:        id.New("approval"),
		NodeID:    nodeID,
		Plugin:    singBoxLineMetaPlugin,
		Action:    action,
		Plan:      string(payload),
		Status:    model.ApprovalPending,
		ActorID:   p.ActorID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	// The plugin-RPC dispatch layer carries no request context; policy
	// evaluation here is synchronous and not request-bound.
	if _, err := s.submitApproval(withPrincipal(context.Background(), p), approval); err != nil {
		return nil, err
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID: id.New("audit"), NodeID: nodeID, Action: "linemeta.sync", Scope: "proxy:admin",
		Metadata: map[string]string{"approval_id": approval.ID, "metadata_sha256": strings.TrimPrefix(action, lineMetaApplyActionPrefix)},
	})
	return json.Marshal(struct {
		Approval model.Approval `json:"approval"`
		Queued   bool           `json:"queued"`
	}{Approval: approval, Queued: true})
}

// lineMetaPlanUndecided reports whether discovery filed the pending plan and
// neither a rule nor a person has approved it yet. A plan that was approved and
// failed on the node is pending too, and waits for a person.
func lineMetaPlanUndecided(ap model.Approval) bool {
	return ap.Status == model.ApprovalPending && ap.ActorID == systemActorID && ap.ApprovedBy == ""
}

// retireLineMetaPlan rejects a pending plan of discovery that has nothing left
// to change on the node, and returns the plan that is still pending: nil, or
// the one passed in when a person asked for it, since that is how a node whose
// file drifted is written again.
func (s *Server) retireLineMetaPlan(pending model.Approval) (*model.Approval, error) {
	if pending.ActorID != systemActorID {
		return &pending, nil
	}
	_, retired, err := s.store.MutateApproval(pending.ID, func(ap *model.Approval) bool {
		if ap.Status != model.ApprovalPending {
			return false
		}
		ap.Status = model.ApprovalRejected
		ap.Reason = lineMetaRetiredReason
		ap.UpdatedAt = time.Time{}
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("retire linemeta approval %s: %w", pending.ID, err)
	}
	if !retired {
		return nil, fmt.Errorf("linemeta approval %s was decided during the sync", pending.ID)
	}
	s.logger.Printf("linemeta: retired approval %s for %s: %s", pending.ID, pending.NodeID, lineMetaRetiredReason)
	return nil, nil
}

// rejectedLineMetaPlan returns the plan of this content that a person rejected,
// or nil when there is none or the node has been given a plan of other content
// since. Discovery files nothing while it holds; a manual sync still does. The
// store records a rejection only when a principal made it, so a plan the server
// retired is not one.
func (s *Server) rejectedLineMetaPlan(approvals []model.Approval, nodeID, contentSHA string) *model.Approval {
	var rejected *model.Approval
	var rejectedAt, otherAt time.Time
	for _, ap := range approvals {
		if ap.Plugin != singBoxLineMetaPlugin || ap.NodeID != nodeID {
			continue
		}
		if lineMetaContentSHA([]byte(ap.Plan)) != contentSHA {
			if ap.CreatedAt.After(otherAt) {
				otherAt = ap.CreatedAt
			}
			continue
		}
		if ap.Status != model.ApprovalRejected {
			continue
		}
		if record, ok := s.store.ApprovalRejection(ap.ID); ok && record.At.After(rejectedAt) {
			rejected, rejectedAt = &ap, record.At
		}
	}
	if otherAt.After(rejectedAt) {
		return nil
	}
	return rejected
}

// lineMetaPlanAwaitsRule reports whether the node has an undecided plan that an
// auto-approve rule matches and did not approve, because of its daily cap or a
// refusal of the decision path.
func (s *Server) lineMetaPlanAwaitsRule(nodeID string) bool {
	return slices.ContainsFunc(s.store.OpenPluginApprovals(singBoxLineMetaPlugin)[nodeID], func(ap model.Approval) bool {
		return lineMetaPlanUndecided(ap) &&
			slices.ContainsFunc(s.approvalAutoRules, func(rule approvalAutoRule) bool { return rule.matches(ap) })
	})
}

// lastLineMetaPlan returns the plan the node will have once everything already
// approved has run: the newest approved plan whose task is still to run, else
// the newest of the others. An approved plan without a queued, leased or
// finished task never reached the node and does not count.
func (s *Server) lastLineMetaPlan(approvals []model.Approval, nodeID string) *model.Approval {
	var last *model.Approval
	lastToRun := false
	var taskStatus map[string]string // approval id -> status of its newest task
	for _, ap := range approvals {
		if ap.Plugin != singBoxLineMetaPlugin || ap.NodeID != nodeID {
			continue
		}
		toRun := false
		switch ap.Status {
		case model.ApprovalApplied:
		case model.ApprovalApproved:
			if taskStatus == nil {
				taskStatus = map[string]string{}
				for _, task := range s.store.Tasks() { // newest first
					if _, seen := taskStatus[task.ApprovalID]; !seen {
						taskStatus[task.ApprovalID] = task.Status
					}
				}
			}
			switch taskStatus[ap.ID] {
			case model.TaskQueued, model.TaskLeased:
				toRun = true
			case model.TaskFinished:
			default:
				continue
			}
		default:
			continue
		}
		if last == nil || (toRun && !lastToRun) || (toRun == lastToRun && ap.UpdatedAt.After(last.UpdatedAt)) {
			last, lastToRun = &ap, toRun
		}
	}
	return last
}

// lineMetaPlanRegression reports what a fresh plan would take away from the
// plan a node has already applied, or "" when it takes nothing away. It is a
// one-way test: a plan that adds or changes a value is fine, and only a value
// going from present to absent is refused.
//
// An entry disappearing entirely is NOT a regression, because removing a line
// is a legitimate thing to do and an operator must be able to. Every entry
// disappearing at once is, since that is a node with no lines in the read model
// rather than a node whose lines were all deleted; requiring a manual sync for
// the rare real case is the right trade.
//
// An applied plan that cannot be parsed yields "": there is nothing to compare
// against, and refusing every sync on a node with one corrupt approval would be
// worse than the loss this prevents.
func lineMetaPlanRegression(applied, fresh []byte) string {
	var was, now lineMetadataDocV2
	if json.Unmarshal(applied, &was) != nil || json.Unmarshal(fresh, &now) != nil {
		return ""
	}
	if len(was.Inbounds) > 0 && len(now.Inbounds) == 0 {
		return fmt.Sprintf("all %d inbound entries", len(was.Inbounds))
	}
	if was.NodeUUID != "" && now.NodeUUID == "" {
		return "node_uuid"
	}
	byTag := make(map[string]lineMetadataInboundV2, len(now.Inbounds))
	for _, ib := range now.Inbounds {
		byTag[ib.Tag] = ib
	}
	for _, before := range was.Inbounds {
		after, ok := byTag[before.Tag]
		if !ok {
			continue // the line is gone, which is a removal and not a loss
		}
		switch {
		case before.LineUUID != "" && after.LineUUID == "":
			return "line_uuid on " + before.Tag
		case before.LineHashID != "" && after.LineHashID == "":
			return "line_hash_id on " + before.Tag
		case before.Chain != nil && after.Chain == nil:
			return "the chain block on " + before.Tag
		}
		if before.Chain == nil || after.Chain == nil {
			continue
		}
		if before.Chain.DownstreamNode != "" && after.Chain.DownstreamNode == "" {
			return "chain.downstream_node on " + before.Tag
		}
		if hadDS := before.Chain.DownstreamLineUUID != nil && *before.Chain.DownstreamLineUUID != ""; hadDS {
			if after.Chain.DownstreamLineUUID == nil || *after.Chain.DownstreamLineUUID == "" {
				return "chain.downstream_line_uuid on " + before.Tag
			}
		}
	}
	return ""
}

// maybeQueueLineMetaSyncOnDiscovery queues a metadata sync when the node's
// discovered line set changed since the last queued report (tracked by its own
// fingerprint map, independent of the 6h audit throttle). Queueing is
// system-actor, idempotent, and still requires operator approval — discovery
// itself never mutates a node. A plan a rule left waiting is looked at again on
// the first post of the next UTC day, when the daily caps start over.
func (s *Server) maybeQueueLineMetaSyncOnDiscovery(nodeID string, inv model.SingBoxInventory) {
	if len(inv.Nodes) == 0 || inv.Status == "error" {
		return
	}
	fingerprint := singBoxDiscoveryFingerprint(inv)
	s.linemetaSyncMu.Lock()
	defer s.linemetaSyncMu.Unlock()
	if s.linemetaSyncFP == nil {
		s.linemetaSyncFP = map[string]string{}
	}
	waitingToday := fingerprint + "@" + s.now().UTC().Format(time.DateOnly)
	if prev := s.linemetaSyncFP[nodeID]; prev == fingerprint || prev == waitingToday {
		return // unchanged inventory: nothing new to describe on-box
	}
	if _, err := s.queueLineMetaSyncLocked(principal{Principal: rbac.Principal{ActorID: systemActorID}}, nodeID); err != nil {
		var refusal *lineMetaRegressionError
		if errors.As(err, &refusal) {
			s.logLineMetaRefusalLocked(nodeID, refusal)
			return
		}
		s.logger.Printf("linemeta: queue sync for %s: %v", nodeID, err)
		return
	}
	if _, refused := s.linemetaRefusals[nodeID]; refused {
		delete(s.linemetaRefusals, nodeID)
		s.logger.Printf("linemeta: queue sync for %s: no longer refused", nodeID)
	}
	// Commit only after UpsertApproval succeeded. A persistence failure leaves
	// the fingerprint unchanged so the next discovery can retry.
	if s.lineMetaPlanAwaitsRule(nodeID) {
		fingerprint = waitingToday
	}
	s.linemetaSyncFP[nodeID] = fingerprint
}

// lineMetaRefusalRelog is how long an unchanged refusal stays quiet. The
// discovery path retries on every inventory post (about every 10 s per node),
// and before this each retry logged the same line: seven refused nodes wrote
// 420 lines in 10 minutes.
const lineMetaRefusalRelog = time.Hour

// lineMetaRegressionError is the refusal to queue a plan that would drop
// something the applied plan has (queueLineMetaSyncLocked). The operator path
// returns it as is; the discovery path logs it through
// logLineMetaRefusalLocked.
type lineMetaRegressionError struct {
	nodeID string
	lost   string
}

func (e *lineMetaRegressionError) Error() string {
	return fmt.Sprintf("linemeta sync for %s would drop %s from the applied plan; "+
		"refusing to queue a sidecar that is worse than the one on the box", e.nodeID, e.lost)
}

// lineMetaRefusalLog is the refusal last logged for one node.
type lineMetaRefusalLog struct {
	lost     string
	loggedAt time.Time
	// quiet counts the identical refusals since loggedAt that were not logged.
	quiet int
}

// logLineMetaRefusalLocked logs a refusal when it is new for the node, names
// a different field than the last one logged, or was last logged at least
// lineMetaRefusalRelog ago; otherwise it only counts it. Requires
// linemetaSyncMu. One entry per node, dropped when the node queues again or is
// deleted.
func (s *Server) logLineMetaRefusalLocked(nodeID string, refusal *lineMetaRegressionError) {
	now := s.now()
	last, seen := s.linemetaRefusals[nodeID]
	same := seen && last.lost == refusal.lost
	if same && now.Sub(last.loggedAt) < lineMetaRefusalRelog {
		last.quiet++
		s.linemetaRefusals[nodeID] = last
		return
	}
	if same && last.quiet > 0 {
		s.logger.Printf("linemeta: queue sync for %s: %v (%d more since %s)",
			nodeID, refusal, last.quiet, last.loggedAt.UTC().Format(time.RFC3339))
	} else {
		s.logger.Printf("linemeta: queue sync for %s: %v", nodeID, refusal)
	}
	if s.linemetaRefusals == nil {
		s.linemetaRefusals = map[string]lineMetaRefusalLog{}
	}
	s.linemetaRefusals[nodeID] = lineMetaRefusalLog{lost: refusal.lost, loggedAt: now}
}

// forgetLineMetaSync drops a node's discovery fingerprint and its refusal log
// entry, for a node that is deleted or that the next post must compare again.
func (s *Server) forgetLineMetaSync(nodeID string) {
	s.linemetaSyncMu.Lock()
	defer s.linemetaSyncMu.Unlock()
	delete(s.linemetaSyncFP, nodeID)
	delete(s.linemetaRefusals, nodeID)
}

// lineMetaApplyScript renders the atomic on-box sidecar write for an approved
// plan, re-verifying that the plan bytes are exactly the approved ones.
func (s *Server) lineMetaApplyScript(approval model.Approval) string {
	fail := func(err error) string {
		return "set -e\n" +
			"echo " + shellQuote("lattice linemeta: "+err.Error()) + " >&2\n" +
			"exit 1\n"
	}
	if !strings.HasPrefix(approval.Action, lineMetaApplyActionPrefix) {
		return fail(fmt.Errorf("invalid approval action %q", approval.Action))
	}
	want := strings.TrimPrefix(approval.Action, lineMetaApplyActionPrefix)
	if lineMetaSHA([]byte(approval.Plan)) != want {
		return fail(errors.New("plan bytes changed since approval; re-queue the sync"))
	}
	return lineMetadataApplyScript([]byte(approval.Plan))
}

// handleLineMetaTaskResult reconciles a metadata approval once the agent
// reports back, mirroring the line-user ladder.
func (s *Server) handleLineMetaTaskResult(r *http.Request, approval model.Approval, task model.Task, result model.TaskResult) error {
	metadata := map[string]string{
		"approval_id": approval.ID, "task_id": task.ID, "plugin_id": approval.Plugin,
	}
	if result.Error != "" || result.ExitCode != 0 {
		reason := result.Error
		if reason == "" {
			reason = fmt.Sprintf("linemeta task exited %d", result.ExitCode)
		}
		// Execution failure is not a decision: return the approval to pending
		// with the reason, so the operator can fix the cause and re-approve.
		// Leaving it approved stranded the plan forever — the approve endpoint
		// is intentionally a no-op on non-pending approvals.
		approval.Status = model.ApprovalPending
		approval.Reason = "execution failed: " + reason
		approval.UpdatedAt = time.Now().UTC()
		if err := s.store.UpsertApproval(approval); err != nil {
			return fmt.Errorf("return failed linemeta approval to pending: %w", err)
		}
		// A newer plan may have been approved since this one: let the next post
		// decide whether it is still worth a review.
		s.forgetLineMetaSync(approval.NodeID)
		s.recordRequestAudit(r, model.AuditEvent{
			ID: id.New("audit"), NodeID: approval.NodeID, Action: "linemeta.sync.failed",
			Decision: "deny", Reason: reason, Metadata: metadata,
		})
		return nil
	}
	approval.Status = model.ApprovalApplied
	approval.Reason = ""
	approval.UpdatedAt = time.Now().UTC()
	if err := s.store.UpsertApproval(approval); err != nil {
		return fmt.Errorf("mark linemeta approval applied: %w", err)
	}
	s.recordRequestAudit(r, model.AuditEvent{
		ID: id.New("audit"), NodeID: approval.NodeID, Action: "linemeta.sync.applied",
		Decision: "allow", Metadata: metadata,
	})
	return nil
}
