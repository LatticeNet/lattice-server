package server

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The cut-off stops the control plane from giving nodes work, for one node or
// for the fleet. While it is on for a node, no task is leased or queued there,
// no terminal opens, open terminals are closed, and the node's agent is handed
// no log source, trace policy, debug policy, address script, fallback server or
// binary to prefetch. The fleet's also ends every session but the caller's and
// refuses API tokens with a scope that reaches root.
//
// Everything a node reports is still accepted, and nothing that runs on it is
// touched. Nobody can change a stopped node's address and beacon settings, and it
// keeps the ones it has. The checks belong to the fleet: they can be changed
// under a node's switch and not under the fleet's. A task that a node already
// started is not recalled; its result is accepted. A task that waits in the queue stays there, and lifting
// the cut-off cancels it, unless whoever lifts it asks to keep what waited.

const (
	apiErrorCutoffActive = "cutoff_active"

	cutoffScopeFleet = "fleet"
	cutoffScopeNode  = "node"

	eventCutoffOn  = "security.cutoff"
	eventCutoffOff = "security.cutoff_lifted"
)

// cutoffSwitchView is one switch as the API shows it.
type cutoffSwitchView struct {
	NodeID string `json:"node_id,omitempty"`
	cutoff.Switch
	// WaitingTasks is how many tasks wait behind the switch.
	WaitingTasks *int `json:"waiting_tasks"`
}

type cutoffView struct {
	Fleet *cutoffSwitchView  `json:"fleet"`
	Nodes []cutoffSwitchView `json:"nodes"`
}

// liftEffects is what became of the tasks that waited behind a lifted switch.
type liftEffects struct {
	TasksCancelled *int `json:"tasks_cancelled"`
	TasksReleased  *int `json:"tasks_released"`
}

// cutoffEffects is what turning a switch on ended.
type cutoffEffects struct {
	TerminalsClosed int `json:"terminals_closed"`
	SessionsEnded   int `json:"sessions_ended"`
}

func (s *Server) cutoffViewFor(p principal) cutoffView {
	out := cutoffView{Nodes: []cutoffSwitchView{}}
	if sw, on := s.cutoff.Fleet(); on {
		out.Fleet = &cutoffSwitchView{Switch: sw, WaitingTasks: new(s.store.CountWaitingTasks(""))}
	}
	for nodeID, sw := range s.cutoff.Nodes() {
		if rbac.Allows(p.Principal, "node:read", nodeID) {
			out.Nodes = append(out.Nodes, cutoffSwitchView{NodeID: nodeID, Switch: sw, WaitingTasks: new(s.store.CountWaitingTasks(nodeID))})
		}
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].NodeID < out.Nodes[j].NodeID })
	return out
}

// handleCutoff is /api/security/cutoff. GET shows the switches, POST turns one
// on, DELETE turns one off. Turning one on needs node:admin and never a second
// factor, because it must be quick. Asking for one that is on already changes
// nothing, unless a grant comes with it: then it ends the sessions and terminals
// again. Turning one off needs a session, and its second factor when the account
// has one.
func (s *Server) handleCutoff(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method == http.MethodGet {
		if s.requireScope(w, p, "node:read") {
			writeJSON(w, http.StatusOK, s.cutoffViewFor(p))
		}
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Scope       string `json:"scope"`
		NodeID      string `json:"node_id"`
		Reason      string `json:"reason"`
		KeepWaiting bool   `json:"keep_waiting"`
		StepUpGrant string `json:"step_up_grant"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	action := "security.cutoff.engage"
	if r.Method == http.MethodDelete {
		action = "security.cutoff.lift"
	}
	switch req.Scope {
	case cutoffScopeFleet:
		if req.NodeID != "" {
			writeError(w, http.StatusBadRequest, fieldErrorf("node_id", "node_id does not go with scope fleet"))
			return
		}
		if !s.requireScope(w, p, "node:admin") || s.refuseConfinedFleetWrite(w, p, action, "node:admin") {
			return
		}
	case cutoffScopeNode:
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, fieldErrorf("node_id", "node_id is required with scope node"))
			return
		}
		if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
			return
		}
		req.NodeID = s.store.ResolveNodeID(req.NodeID)
		if _, ok := s.store.Node(req.NodeID); !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
	default:
		writeError(w, http.StatusBadRequest, fieldErrorf("scope", "scope must be fleet or node"))
		return
	}
	if r.Method == http.MethodDelete {
		s.liftCutoff(w, p, req.NodeID, req.KeepWaiting, req.StepUpGrant)
		return
	}
	sw := cutoff.Switch{Source: cutoff.SourceAPI, Reason: cutoff.CleanReason(req.Reason), ActorID: p.ActorID, At: s.now().UTC()}
	if sw.Reason == "" {
		sw.Reason = "no reason given"
	}
	granted := s.stepUpGrantCovers(p, strings.TrimSpace(req.StepUpGrant), orderStepUpTTL)
	first, saveErr := false, error(nil)
	if granted || !s.cutoffHeld(req.NodeID) {
		first, saveErr = s.cutoff.Engage(req.NodeID, sw)
	}
	var effects cutoffEffects
	var endErr error
	if first || granted {
		effects, endErr = s.applyCutoff(p, req.NodeID, sw, first)
	} else {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: req.NodeID, Action: action, Scope: "node:admin", Decision: "observe", Reason: "the switch is on already"})
	}
	if err := errors.Join(saveErr, endErr); err != nil {
		s.logger.Printf("cut-off: on, but not fully written: %v", err)
		writeError(w, http.StatusInternalServerError, clientFacingError{errors.New("orders are stopped, but this could not be written to disk and may end with a restart; use the cutoff file in the data directory as well")})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		cutoffView
		cutoffEffects
	}{s.cutoffViewFor(p), effects})
}

// cutoffHeld reports whether the node's own switch is on, or the fleet's when
// nodeID is empty.
func (s *Server) cutoffHeld(nodeID string) bool {
	if nodeID == "" {
		_, on := s.cutoff.Fleet()
		return on
	}
	_, on := s.cutoff.Nodes()[nodeID]
	return on
}

// liftCutoff turns a switch off. What waited behind it is cancelled unless keep
// says otherwise: work queued before somebody stopped all orders is what they
// wanted to look at. The tasks go first, while the switch still holds them.
func (s *Server) liftCutoff(w http.ResponseWriter, p principal, nodeID string, keep bool, grant string) {
	ev := model.AuditEvent{NodeID: nodeID, Action: "security.cutoff.lift", Scope: "node:admin"}
	if p.viaBearer || p.sessionID == "" {
		ev.ID, ev.Decision, ev.Reason = id.New("audit"), "deny", "no interactive session"
		s.recordPrincipalAudit(p, ev)
		writeError(w, http.StatusForbidden, apiError(apiErrorStepUpRequired, "allowing orders again requires an interactive session"))
		return
	}
	if !s.requireOrderStepUp(w, p, grant, ev) {
		return
	}
	previous, on := s.cutoff.Fleet()
	if nodeID != "" {
		previous, on = s.cutoff.Nodes()[nodeID]
	} else if previous.Source == cutoff.SourceFile {
		writeError(w, http.StatusConflict, apiError(apiErrorCutoffActive, cutoff.ErrHeldByFile.Error()))
		return
	}
	var cancelled []string
	var err error
	if on && !keep {
		if cancelled, err = s.cancelWaitingTasks(nodeID); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	wasOn, err := s.cutoff.Lift(nodeID)
	if errors.Is(err, cutoff.ErrHeldByFile) {
		writeError(w, http.StatusConflict, apiError(apiErrorCutoffActive, err.Error()))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	released := 0
	if wasOn && keep {
		released = s.store.CountRunnableTasks(nodeID)
	}
	if wasOn {
		s.announceCutoffLifted(p, nodeID, previous, cancelled, released)
	}
	writeJSON(w, http.StatusOK, struct {
		cutoffView
		liftEffects
	}{s.cutoffViewFor(p), liftEffects{TasksCancelled: new(len(cancelled)), TasksReleased: &released}})
}

// cancelWaitingTasks cancels what waits for the node, or for any node when
// nodeID is empty.
func (s *Server) cancelWaitingTasks(nodeID string) ([]string, error) {
	ids, err := s.store.CancelWaitingTasks(nodeID, "waited while orders were stopped, and was cancelled when they were allowed again")
	return ids, errors.Join(err, s.repairLineChainAuditEvidence())
}

// applyCutoff ends what a new cut-off must end, and records and announces it.
// p is the caller, who keeps their session; it is empty for the start option
// and the file. Only the first one is announced.
func (s *Server) applyCutoff(p principal, nodeID string, sw cutoff.Switch, first bool) (cutoffEffects, error) {
	effects := cutoffEffects{TerminalsClosed: s.closeTerminals(nodeID, "closed because orders were stopped")}
	var err error
	if nodeID == "" {
		effects.SessionsEnded, err = s.store.DeleteSessionsExcept(p.sessionID)
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "security.cutoff.engage", Scope: "node:admin", Decision: "allow", Reason: sw.Reason,
		Metadata: map[string]string{"source": sw.Source, "terminals_closed": fmt.Sprint(effects.TerminalsClosed), "sessions_ended": fmt.Sprint(effects.SessionsEnded)}})
	if first {
		s.emitNotifyTyped(eventCutoffOn, "Orders stopped: "+s.cutoffLabel(nodeID),
			fmt.Sprintf("The control plane gives %s no orders until somebody allows them again. Services keep running and reports are accepted.\nReason: %s", s.cutoffLabel(nodeID), sw.Reason))
	}
	return effects, err
}

func (s *Server) announceCutoffLifted(p principal, nodeID string, previous cutoff.Switch, cancelled []string, released int) {
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "security.cutoff.lift", Scope: "node:admin", Decision: "allow",
		Metadata: map[string]string{"source": previous.Source, "engaged_reason": previous.Reason,
			"tasks_cancelled": fmt.Sprint(len(cancelled)), "tasks_released": fmt.Sprint(released), "cancelled_task_ids": latencyIDList(cancelled)}})
	body := fmt.Sprintf("The control plane may give %s orders again.", s.cutoffLabel(nodeID))
	if sw, on := s.cutoff.Node(nodeID); on {
		body = fmt.Sprintf("One switch is off, but another still stops orders for %s: %s", s.cutoffLabel(nodeID), sw.Reason)
	}
	switch {
	case len(cancelled) > 0:
		body += fmt.Sprintf("\nTasks that waited and are cancelled: %d.", len(cancelled))
	case released > 0:
		body += fmt.Sprintf("\nTasks that waited and run now: %d.", released)
	}
	s.emitNotifyTyped(eventCutoffOff, "Orders allowed again: "+s.cutoffLabel(nodeID), body)
}

func (s *Server) cutoffLabel(nodeID string) string {
	if nodeID == "" {
		return "the fleet"
	}
	node, known := s.store.Node(nodeID)
	return approvalNodeLabel(nodeID, node, known)
}

// startCutoff applies the start option and the file before the server answers
// its first request, then watches the file.
func (s *Server) startCutoff(atStart bool) {
	var cancelled []string
	s.cutoff.Release = func() error {
		ids, err := s.cancelWaitingTasks("")
		cancelled = append(cancelled, ids...)
		if err != nil {
			s.logger.Printf("cut-off: orders stay stopped, the tasks that waited could not be cancelled: %v", err)
		}
		return err
	}
	s.store.SetLeaseHold(s.cutoff.HeldOutside)
	changed := func(sw cutoff.Switch, on bool) {
		if !on {
			s.announceCutoffLifted(principal{}, "", sw, cancelled, 0)
			cancelled = nil
			return
		}
		_, stored := s.store.CutoffFleet()
		if _, err := s.applyCutoff(principal{}, "", sw, !stored); err != nil {
			s.logger.Printf("cut-off: end sessions: %v", err)
		}
	}
	if atStart {
		s.logger.Printf("WARNING: task execution is disabled by a start option: the fleet cut-off is on")
		changed(s.cutoff.EngageAtStart(s.now().UTC()), true)
	}
	if sw, on, moved := s.cutoff.CheckFile(s.now().UTC()); moved {
		s.logger.Printf("WARNING: the cutoff file is present in the data directory: the fleet cut-off is on")
		changed(sw, on)
	}
	if lifted, err := s.cutoff.Settle(); err != nil {
		s.logger.Printf("cut-off: note that the start option and the file are gone: %v", err)
	} else if lifted {
		changed(cutoff.Switch{Source: cutoff.SourceStart, Reason: "the start option or the file was removed while the server was stopped"}, false)
	}
	s.cutoff.Watch(func() time.Time { return s.now().UTC() }, changed)
}

// refuseTokenUnderCutoff answers an API token with a scope that reaches root
// while the fleet cut-off is on, and reports whether it did.
func (s *Server) refuseTokenUnderCutoff(w http.ResponseWriter, r *http.Request, p principal) bool {
	if !p.viaBearer || !rbac.AnyRootScope(p.Scopes) && !rbac.Covers(p.Scopes, "node:admin") {
		return false
	}
	if _, on := s.cutoff.Fleet(); !on {
		return false
	}
	if emit, _, _ := s.authFailAuditThrottle.Allow("cutoff-token|"+p.TokenID, s.now()); emit {
		s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), ActorID: p.ActorID, TokenID: p.TokenID, Action: r.Method + " " + r.URL.Path,
			Decision: "deny", Reason: "orders are stopped for the fleet", CorrelationID: p.CorrelationID})
	}
	writeError(w, http.StatusForbidden, apiError(apiErrorCutoffActive, "orders are stopped for the fleet: this token is refused until they are allowed again"))
	return true
}

// frozenByCutoff puts next out of reach of a write while orders are stopped for
// the fleet. It is for settings that every node picks up by itself, the checks
// it runs: nodes keep what they had.
func (s *Server) frozenByCutoff(next func(http.ResponseWriter, *http.Request, principal)) func(http.ResponseWriter, *http.Request, principal) {
	return func(w http.ResponseWriter, r *http.Request, p principal) {
		if unsafeMethod(r.Method) && s.refuseFrozenSetting(w, p, "", r.Method+" "+r.URL.Path, nil) {
			return
		}
		next(w, r, p)
	}
}

// refuseFrozenSetting answers a change of what the node was told while orders
// are stopped for it, or for the fleet when nodeID is empty.
func (s *Server) refuseFrozenSetting(w http.ResponseWriter, p principal, nodeID, action string, metadata map[string]string) bool {
	if !s.workCutOff(nodeID) {
		return false
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: action, Decision: "deny", Reason: "orders are stopped", Metadata: metadata})
	writeError(w, http.StatusConflict, apiError(apiErrorCutoffActive, "orders are stopped: nodes keep the settings they have until orders are allowed again"))
	return true
}

// workCutOff reports whether the node, or the fleet when nodeID is empty, gets
// no work.
func (s *Server) workCutOff(nodeID string) bool {
	_, on := s.cutoff.Node(nodeID)
	return on
}

// cutOffAgentConfig is the agent config under a cut-off. It keeps what the
// node needs to go on reporting as it does: its identity, its address settings
// other than a script, its beacon. Everything that has the agent do more is
// left out, which also withdraws what it was given before.
func (s *Server) cutOffAgentConfig(node model.Node, now time.Time) model.AgentConfig {
	return model.AgentConfig{
		CanonicalNodeID:     node.ID,
		LatticeIdentityUUID: node.LatticeIdentityUUID,
		Debug:               model.AgentDebugConfig{MaxLineBytes: defaultAgentDebugMaxLineBytes, MaxBatchLines: defaultAgentDebugMaxBatchLines},
		TerminalTransport:   normalizeNodeTerminalTransport(node.TerminalTransport),
		IPConfig:            s.agentIPConfig(node.ID, node.IPConfig),
		Beacon:              s.agentBeaconConfig(node, now),
		AgentUpdate:         &model.AgentUpdateConfig{Keep: s.agentPrefetchPlanFor(node, false).config.Keep},
	}
}

// closeTerminals ends every open terminal of the node, or of the fleet when
// nodeID is empty.
func (s *Server) closeTerminals(nodeID, reason string) int {
	ids := s.terminalBroker.closeActive(nodeID, reason, s.now())
	s.terminalHub.closeSessions(ids, reason)
	return len(ids)
}

var _ cutoff.Store = (*store.Store)(nil)
