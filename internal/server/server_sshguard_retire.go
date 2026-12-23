package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// registerSSHGuardRoutes wires the SSH Guard surface.
func (s *Server) registerSSHGuardRoutes(mux graph.RouteMux) {
	mux.HandleFunc("/api/sshguard/plan", s.withAuth("sshguard:admin", s.handleSSHGuardPlan))
	mux.HandleFunc("/api/sshguard/confirm", s.withAuth("sshguard:admin", s.handleSSHGuardConfirm))
	mux.HandleFunc("/api/sshguard/retire", s.withAuth("sshguard:admin", s.handleSSHGuardRetire))
	mux.HandleFunc("/api/sshguard/unretire", s.withAuth("sshguard:admin", s.handleSSHGuardUnretire))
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
}

const maxSSHGuardRetireNote = 500

// sshGuardRetiredView says who gave the gate up, when and why.
type sshGuardRetiredView struct {
	Note string    `json:"note"`
	By   string    `json:"by"`
	At   time.Time `json:"at"`
}

// sshGuardRetired returns the retirement of a node's gate while it holds: until
// an arm authored after it has put a gate on the node again.
func (s *Server) sshGuardRetired(nodeID string, gate sshGuardKnockState) (store.SSHGuardRetirement, bool) {
	ret, ok := s.store.SSHGuardRetirement(nodeID)
	return ret, ok && !gate.ArmedAt.After(ret.At)
}

func sshGuardRetiredWhy(note string) string {
	return "The gate was given up on purpose: " + note
}

// handleSSHGuardRetire records that a gate Lattice installed was replaced or is
// not wanted any more. It is bookkeeping: nothing is sent to the node, and a
// gate that is still there stays.
func (s *Server) handleSSHGuardRetire(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		NodeID string `json:"node_id"`
		Note   string `json:"note"`
	}
	if !s.sshGuardRetireRequest(w, r, p, &req, &req.NodeID) {
		return
	}
	note := strings.TrimSpace(req.Note)
	if note == "" || len(note) > maxSSHGuardRetireNote {
		writeError(w, http.StatusBadRequest, fmt.Errorf("note is required, at most %d characters", maxSSHGuardRetireNote))
		return
	}
	// Held so that an evaluation which read the gate as missing just before
	// cannot open the incident again after it is closed below.
	s.attention.mu.Lock()
	defer s.attention.mu.Unlock()
	gate := s.sshGuardKnockStateFor(req.NodeID)
	if !gate.Settled {
		writeError(w, http.StatusConflict, errors.New("no confirmed SSH Guard gate is on record for this node, so there is nothing to retire"))
		return
	}
	if _, retired := s.sshGuardRetired(req.NodeID, gate); retired {
		writeError(w, http.StatusConflict, errors.New("this node's gate is already retired"))
		return
	}
	now := s.now().UTC()
	if err := s.store.PutSSHGuardRetirement(store.SSHGuardRetirement{NodeID: req.NodeID, Note: note, By: principalLabel(p), At: now}); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID: id.New("audit"), NodeID: req.NodeID, Action: "sshguard.retire", Scope: "sshguard:admin",
		Metadata: map[string]string{"note": note, "arm_approval_id": gate.ApprovalID},
	})
	s.retireLostGate(req.NodeID, note, now)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": s.sshGuardNodeStatusFor(req.NodeID, now)})
}

func (s *Server) handleSSHGuardUnretire(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		NodeID string `json:"node_id"`
	}
	if !s.sshGuardRetireRequest(w, r, p, &req, &req.NodeID) {
		return
	}
	found, err := s.store.DeleteSSHGuardRetirement(req.NodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !found {
		writeError(w, http.StatusConflict, errors.New("this node's gate is not retired"))
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID: id.New("audit"), NodeID: req.NodeID, Action: "sshguard.unretire", Scope: "sshguard:admin",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": s.sshGuardNodeStatusFor(req.NodeID, s.now().UTC())})
}

// sshGuardRetireRequest decodes req and checks that p may confirm on the node it
// names, which nodeID points at.
func (s *Server) sshGuardRetireRequest(w http.ResponseWriter, r *http.Request, p principal, req any, nodeID *string) bool {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return false
	}
	if !decodeClientJSON(w, r, req) {
		return false
	}
	if *nodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return false
	}
	if !s.requireNodeScope(w, p, "sshguard:admin", *nodeID) || !s.requireNodeScope(w, p, "network:plan", *nodeID) {
		return false
	}
	if _, ok := s.store.Node(*nodeID); !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return false
	}
	return true
}
