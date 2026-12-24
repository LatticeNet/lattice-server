package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Plans that change one service of a node. A proposal takes service:write on the
// node, so a token can make one; it stores what was asked for in the service
// ledger and files a pending approval. Only a person at the console approves it
// (approvalNeedsSession), and only then a script runs on the node.
//
//	POST /api/services/trial     run a new version from /run for a while
//	POST /api/services/promote   keep the version of a trial
//	POST /api/services/revert    end a trial early
//	POST /api/services/publish   lead a hostname to a service (server_service_publish.go)

const (
	scopeServiceWrite = "service:write"

	apiErrorNodeNotEligible = "node_not_eligible"
	apiErrorProtectedUnit   = "protected_unit"
	apiErrorTrialExists     = "trial_exists"
	apiErrorTrialNotActive  = "trial_not_active"
	apiErrorProposalOpen    = "proposal_open"
)

// serviceNodeRefusal says why no service of the node can be changed, or nil. The
// proposal and the approval both ask, because days can lie between them.
func (s *Server) serviceNodeRefusal(nodeID string) error {
	refuse := func(why string) error { return apiErrorf(apiErrorNodeNotEligible, "%s: %s", nodeID, why) }
	node, ok := s.store.Node(nodeID)
	runtime := s.agentRuntimeSnapshot(nodeID)
	switch {
	case !ok:
		return refuse("the node does not exist")
	case node.Disabled, node.Lifecycle != "" && node.Lifecycle != "active":
		return refuse("the node is not active")
	case node.AgentLevel != "" && node.AgentLevel != model.AgentLevelOpen:
		return refuse("its agent runs at the level " + node.AgentLevel + " and takes no orders")
	case node.AgentFrozen:
		return refuse("its agent is frozen on the node")
	case node.HostFacts.OS != "linux", node.HostFacts.InitSystem != "" && node.HostFacts.InitSystem != model.InitSystemSystemd:
		return refuse("it is not a Linux system with systemd")
	case runtime == nil, !runtime.AllowExec, runtime.NoExec:
		return refuse("its agent does not run tasks, or has not said yet that it does")
	case s.workCutOff(nodeID):
		return refuse("orders are stopped for it")
	}
	return nil
}

// serviceProposer lets a caller propose a change on the node, and answers who may
// not. Whoever may not reach a node learns nothing about whether it exists.
func (s *Server) serviceProposer(w http.ResponseWriter, r *http.Request, p principal, nodeID string) bool {
	if !s.requireNodeScope(w, p, scopeServiceWrite, nodeID) {
		return false
	}
	if _, ok := s.store.Node(nodeID); !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "node not found"))
		return false
	}
	if !s.requireNodeCapability(w, nodeID, servicePlugin) {
		return false
	}
	if err := s.serviceNodeRefusal(nodeID); err != nil {
		writeError(w, http.StatusConflict, err)
		return false
	}
	return true
}

func writeServiceProblem(w http.ResponseWriter, err error) {
	var field *services.FieldProblem
	switch {
	case errors.As(err, &field):
		writeError(w, http.StatusBadRequest, fieldErrorf(field.Field, "%s", field.Error()))
	case errors.Is(err, services.ErrTrialUnit):
		writeError(w, http.StatusConflict, apiError(apiErrorProtectedUnit, err.Error()))
	default:
		writeError(w, http.StatusBadRequest, err)
	}
}

// errLedgerMoved refuses a proposal whose service got another one meanwhile.
var errLedgerMoved = errors.New("another change of this service was proposed at the same time; look at it first")

// proposalClosed reports that nothing will come of an approval any more.
func (s *Server) proposalClosed(approvalID string) bool {
	a, ok := s.store.Approval(approvalID)
	switch {
	case !ok:
		return true
	case a.Status == model.ApprovalPending:
		return false
	case a.Status == model.ApprovalApproved:
		queued, leased := s.store.ApprovalTaskState(approvalID)
		return !queued && !leased
	}
	return true
}

// fileServicePlan files the approval of a change that is in the ledger already, so
// that a plan never waits without what it was made of.
func (s *Server) fileServicePlan(w http.ResponseWriter, r *http.Request, p principal, a model.Approval, summary string, result model.ServiceProposalResult) {
	a.Plugin, a.Status, a.ActorID, a.CreatedAt = servicePlugin, model.ApprovalPending, principalLabel(p), s.now().UTC()
	a.Reason = cmp.Or(a.Reason, summary)
	stored, err := s.submitApproval(r.Context(), a)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	meta := map[string]string{"approval_id": stored.ID}
	if result.TrialID != "" {
		meta["trial_id"] = result.TrialID
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: a.NodeID, Action: a.Action + ".propose", Scope: scopeServiceWrite, Decision: "allow", Metadata: meta})
	result.ApprovalID, result.Status, result.PlanSHA256, result.Summary, result.Approval = stored.ID, stored.Status, approvalPlanSHA(stored), summary, &stored
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleServiceTrial(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req model.ServiceTrialProposalRequest
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = s.store.ResolveNodeID(strings.TrimSpace(req.NodeID))
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, fieldErrorf("node_id", "node_id is required"))
		return
	}
	if !s.serviceProposer(w, r, p, req.NodeID) {
		return
	}
	spec, err := services.NormalizeTrial(req)
	if err != nil {
		writeServiceProblem(w, err)
		return
	}
	trial := store.ServiceTrial{ID: id.New("trial"), NodeID: spec.NodeID, Service: "systemd/" + spec.Unit, ApprovalID: id.New("approval"),
		Status: store.TrialPendingApproval, Spec: spec, CreatedAt: s.now().UTC().Truncate(time.Second)}
	last, exists := s.store.ServiceLedger().Trials[trial.Key()]
	if exists {
		view, err := s.trialNow(r.Context(), last)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if view.Running() {
			writeError(w, http.StatusConflict, apiErrorf(apiErrorTrialExists, "trial %s of %s is %s; end it or reject its approval first", last.ID, spec.Unit, view.Status))
			return
		}
	}
	if err := s.serviceHost().UpdateServiceLedger(func(l *store.ServiceLedger) error {
		if l.Trials[trial.Key()].ID != last.ID {
			return errLedgerMoved
		}
		l.Trials[trial.Key()] = trial
		return nil
	}); err != nil {
		writeProposalError(w, err)
		return
	}
	s.fileServicePlan(w, r, p, model.Approval{ID: trial.ApprovalID, NodeID: trial.NodeID, Action: serviceTrialAction, Plan: services.TrialPlan(trial), Reason: spec.Reason},
		fmt.Sprintf("Try a new version of %s for %d seconds", spec.Unit, spec.TrialSec), model.ServiceProposalResult{TrialID: trial.ID})
}

func writeProposalError(w http.ResponseWriter, err error) {
	if errors.Is(err, errLedgerMoved) {
		writeError(w, http.StatusConflict, apiError(apiErrorProposalOpen, err.Error()))
		return
	}
	writeError(w, http.StatusInternalServerError, err)
}

// activeTrial finds the trial that a caller names, and answers when there is none
// that runs.
func (s *Server) activeTrial(w http.ResponseWriter, r *http.Request, p principal, serviceID, trialID string) (trial store.ServiceTrial, ok bool) {
	rawNodeID, key, ok := services.SplitID(serviceID)
	if !ok {
		writeError(w, http.StatusBadRequest, fieldErrorf("id", "not the id of a service"))
		return trial, false
	}
	nodeID := s.store.ResolveNodeID(rawNodeID)
	if !s.serviceProposer(w, r, p, nodeID) {
		return trial, false
	}
	trial, ok = s.store.ServiceLedger().Trials[nodeID+"/"+key]
	if !ok || trial.ID != strings.TrimSpace(trialID) {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "the service has no such trial"))
		return trial, false
	}
	view, err := s.trialNow(r.Context(), trial)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return trial, false
	}
	if view.Status != store.TrialActive {
		writeError(w, http.StatusConflict, apiErrorf(apiErrorTrialNotActive, "the trial is %s", view.Status))
		return trial, false
	}
	for _, open := range []*store.TrialDecision{trial.Promote, trial.Revert} {
		if open != nil && !s.proposalClosed(open.ApprovalID) {
			writeError(w, http.StatusConflict, apiErrorf(apiErrorProposalOpen, "approval %s already decides about this trial", open.ApprovalID))
			return trial, false
		}
	}
	return trial, true
}

func (s *Server) handleServicePromote(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req model.ServicePromoteProposalRequest
	if !decodeClientJSON(w, r, &req) {
		return
	}
	trial, ok := s.activeTrial(w, r, p, req.ID, req.TrialID)
	if !ok {
		return
	}
	name := &req.Name
	if strings.TrimSpace(req.Name) == "" {
		name = nil // as the service is called now
	}
	if err := checkServiceText(name, &req.Note); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	decision := &store.TrialDecision{ApprovalID: id.New("approval"), Name: strings.TrimSpace(req.Name), Note: req.Note}
	s.proposeDecision(w, r, p, trial, servicePromoteAction, req.Reason, "Keep the version of "+trial.Spec.Unit+" that is on trial", func(t *store.ServiceTrial) string {
		t.Promote = decision
		return services.PromotePlan(*t)
	}, decision.ApprovalID)
}

func (s *Server) handleServiceRevert(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req model.ServiceRevertProposalRequest
	if !decodeClientJSON(w, r, &req) {
		return
	}
	trial, ok := s.activeTrial(w, r, p, req.ID, req.TrialID)
	if !ok {
		return
	}
	decision := &store.TrialDecision{ApprovalID: id.New("approval")}
	s.proposeDecision(w, r, p, trial, serviceRevertAction, req.Reason, "End the trial of "+trial.Spec.Unit+" now", func(t *store.ServiceTrial) string {
		t.Revert = decision
		return services.RevertPlan(*t)
	}, decision.ApprovalID)
}

// proposeDecision files a plan that ends a trial. set notes the proposal on the
// trial and makes the plan.
func (s *Server) proposeDecision(w http.ResponseWriter, r *http.Request, p principal, trial store.ServiceTrial, action, reason, summary string, set func(*store.ServiceTrial) string, approvalID string) {
	if err := services.CheckReason(&reason); err != nil {
		writeServiceProblem(w, err)
		return
	}
	plan := ""
	if err := s.changeTrial(trial, func(t *store.ServiceTrial) error {
		if t.Status != trial.Status {
			return errLedgerMoved
		}
		plan = set(t)
		return nil
	}); err != nil {
		writeProposalError(w, err)
		return
	}
	s.fileServicePlan(w, r, p, model.Approval{ID: approvalID, NodeID: trial.NodeID, Action: action, Plan: plan, Reason: reason}, summary, model.ServiceProposalResult{TrialID: trial.ID})
}

// changeTrial changes a trial that is still the last one of its service.
func (s *Server) changeTrial(trial store.ServiceTrial, change func(*store.ServiceTrial) error) error {
	return s.serviceHost().UpdateServiceLedger(func(l *store.ServiceLedger) error {
		t, ok := l.Trials[trial.Key()]
		if !ok || t.ID != trial.ID {
			return errLedgerMoved
		}
		if err := change(&t); err != nil {
			return err
		}
		l.Trials[t.Key()] = t
		return nil
	})
}

// trialNow reads what the node says about a trial and weighs it.
func (s *Server) trialNow(ctx context.Context, t store.ServiceTrial) (services.Trial, error) {
	seen, err := services.TrialSeen(ctx, s.serviceHost(), services.EntityKind+":"+t.Key())
	return s.viewTrial(t, seen), err
}

func (s *Server) viewTrial(t store.ServiceTrial, seen services.TrialReport) services.Trial {
	closed := t.Status == store.TrialPendingApproval && s.proposalClosed(t.ApprovalID)
	return services.ViewTrial(t, seen, closed, s.now())
}

// addServiceTrial adds the last trial to the row of a service.
func (s *Server) addServiceTrial(ledger store.ServiceLedger, svc *services.Service) {
	if t, ok := ledger.Trials[services.LedgerKey(svc.ID)]; ok {
		view := s.viewTrial(t, svc.TrialReport)
		svc.Trial = &view
	}
}

// trialOf finds the trial that an approval is about.
func trialOf(l store.ServiceLedger, a model.Approval) (store.ServiceTrial, bool) {
	for _, t := range l.Trials {
		if a.Action == serviceTrialAction && t.ApprovalID == a.ID ||
			a.Action == servicePromoteAction && t.Promote != nil && t.Promote.ApprovalID == a.ID ||
			a.Action == serviceRevertAction && t.Revert != nil && t.Revert.ApprovalID == a.ID {
			return t, true
		}
	}
	return store.ServiceTrial{}, false
}

var errServicePlanStale = errors.New("what this plan was made of has changed; propose it again")

// servicePlanNow makes the plan and the script of an approval again.
func (s *Server) servicePlanNow(a model.Approval) (plan, script string, err error) {
	if a.Action == servicePublishAction {
		return s.publishPlanNow(a)
	}
	t, ok := trialOf(s.store.ServiceLedger(), a)
	if !ok || t.NodeID != a.NodeID {
		return "", "", errServicePlanStale
	}
	switch a.Action {
	case serviceTrialAction:
		return services.TrialPlan(t), services.TrialScript(t), nil
	case servicePromoteAction:
		return services.PromotePlan(t), services.PromoteScript(t), nil
	}
	return services.RevertPlan(t), services.RevertScript(t), nil
}

// serviceApplyScript is the script of a plan, and only of the plan that is stored.
func (s *Server) serviceApplyScript(a model.Approval) (string, error) {
	plan, script, err := s.servicePlanNow(a)
	if err == nil && plan != a.Plan {
		err = errServicePlanStale
	}
	return script, err
}

// requireServiceApproval refuses to approve a plan for a service that cannot be
// carried out as it was shown. A plan that never can be again is rejected with it.
func (s *Server) requireServiceApproval(ctx context.Context, a model.Approval, queueApply bool) error {
	if !queueApply {
		return &approvalDecisionError{status: http.StatusBadRequest, err: apiError(model.APIErrorBadRequest,
			"service approvals must queue their apply task: approve with queue_apply, since an approval approved without one can never be applied")}
	}
	if err := s.serviceNodeRefusal(a.NodeID); err != nil {
		return &approvalDecisionError{status: http.StatusConflict, err: err}
	}
	stale := func(why error) error {
		if err := s.rejectApprovalWithReason(a, why.Error()); err != nil {
			return &approvalDecisionError{status: http.StatusInternalServerError, err: err}
		}
		return &approvalDecisionError{status: http.StatusConflict, err: apiError(model.APIErrorApprovalStale, why.Error())}
	}
	if _, err := s.serviceApplyScript(a); err != nil {
		return stale(err)
	}
	if a.Action == servicePublishAction {
		if err := s.requirePublishable(ctx, a); err != nil {
			return &approvalDecisionError{status: http.StatusConflict, err: err}
		}
		return nil
	}
	t, _ := trialOf(s.store.ServiceLedger(), a)
	if a.Action == serviceTrialAction {
		if t.Status != store.TrialPendingApproval {
			return stale(errServicePlanStale)
		}
		return nil
	}
	view, err := s.trialNow(ctx, t)
	if err != nil {
		return &approvalDecisionError{status: http.StatusInternalServerError, err: err}
	}
	if view.Status != store.TrialActive || a.Action == servicePromoteAction && !s.now().Before(t.ExpiresAt) {
		return stale(errors.New("the trial is over: the node went back to what ran before"))
	}
	return nil
}

// handleServiceTaskResult notes what came of an approved plan for a service.
func (s *Server) handleServiceTaskResult(r *http.Request, a model.Approval, task model.Task, result model.TaskResult) error {
	if a.Status != model.ApprovalApproved {
		return nil
	}
	done := result.Error == "" && result.ExitCode == 0
	if a.Action == servicePublishAction {
		return s.handleServicePublishTaskResult(r, a, task, result, done)
	}
	t, ok := trialOf(s.store.ServiceLedger(), a)
	if !ok {
		return fmt.Errorf("approval %s belongs to no trial", a.ID)
	}
	var err error
	switch {
	case a.Action == serviceTrialAction:
		err = s.changeTrial(t, func(t *store.ServiceTrial) error {
			if !done {
				t.Status, t.RevertReason = store.TrialFailed, services.ReasonApplyFailed
				return nil
			}
			// The node measures how long the trial runs already, so its clock may be wrong.
			end := s.now().UTC()
			if at := result.FinishedAt.UTC(); !at.IsZero() && at.Before(end) {
				end = at
			}
			if began, ended, ok := services.TrialArmed(result.Stdout); ok {
				end = end.Add(-time.Duration(ended-began) * time.Second)
			}
			t.Status, t.StartedAt = store.TrialActive, end
			t.ExpiresAt = end.Add(time.Duration(t.Spec.TrialSec) * time.Second)
			return nil
		})
	case !done: // what became of the trial is what the node reports next
	case a.Action == servicePromoteAction:
		err = s.promoteTrial(r, a, t)
	default:
		err = s.changeTrial(t, func(t *store.ServiceTrial) error {
			t.Status, t.RevertReason = store.TrialReverted, services.ReasonOperator
			return nil
		})
	}
	if err != nil {
		return fmt.Errorf("note the result of %s: %w", a.Action, err)
	}
	return s.closeServiceApproval(r, a, task, result, "")
}

// promoteTrial declares the service in the same write that ends its trial.
func (s *Server) promoteTrial(r *http.Request, a model.Approval, t store.ServiceTrial) error {
	vouch, err := services.Vouch(r.Context(), s.serviceHost(), services.EntityKind+":"+t.Key(), services.PromotedSnapshot(t))
	if err != nil {
		return err
	}
	var signed store.ServiceDeclaration
	if err := s.serviceHost().UpdateServiceLedger(func(l *store.ServiceLedger) error {
		now, ok := l.Trials[t.Key()]
		if !ok || now.ID != t.ID {
			return errLedgerMoved
		}
		now.Status, now.RevertReason = store.TrialPromoted, ""
		l.Trials[t.Key()] = now
		signed = vouch(l, t.Promote.Name, t.Promote.Note, a.ApprovedBy, s.now().UTC())
		return nil
	}); err != nil {
		return err
	}
	s.auditVouched(r, a, signed)
	return nil
}

func (s *Server) auditVouched(r *http.Request, a model.Approval, d store.ServiceDeclaration) {
	s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: d.NodeID, ActorID: a.ApprovedBy, Action: "service.declare", Scope: approvalDecisionAuditScope(a), Decision: "allow",
		Metadata: map[string]string{"service": services.EntityKind + ":" + d.Key(), "name": d.Name, "by": a.Action, "approval_id": a.ID}})
}

// closeServiceApproval marks an approval applied, or rejected with why. Without why
// the result of the task decides.
func (s *Server) closeServiceApproval(r *http.Request, a model.Approval, task model.Task, result model.TaskResult, why string) error {
	if why == "" && (result.Error != "" || result.ExitCode != 0) {
		why = taskFailureSummary(result)
	}
	ev := model.AuditEvent{ID: id.New("audit"), NodeID: a.NodeID, Action: a.Action + ".applied", Decision: "allow", Metadata: map[string]string{"approval_id": a.ID, "task_id": task.ID}}
	var err error
	if why != "" {
		ev.Action, ev.Decision, ev.Reason = a.Action+".failed", "deny", why
		err = s.rejectApprovalWithReason(a, why)
	} else {
		a.Status = model.ApprovalApplied
		err = s.store.UpsertApproval(a)
	}
	if err != nil {
		return fmt.Errorf("close approval %s: %w", a.ID, err)
	}
	s.recordRequestAudit(r, ev)
	return nil
}
