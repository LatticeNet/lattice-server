package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The bridge between the attention domain, which decides what is wrong on the
// nodes, and the incident evaluator, which decides what the phone is told.

const (
	EventServiceFailed      = attention.KindServiceFailed
	EventServiceFixed       = attention.KindServiceFixed
	EventServiceCrashLoop   = attention.KindServiceCrashLoop
	EventServiceStable      = attention.KindServiceStable
	EventControlLost        = attention.KindControlLost
	EventControlRestored    = attention.KindControlRestored
	EventCertRenewalFailing = attention.KindCertRenewalFailing
	EventCertRenewed        = attention.KindCertRenewed
	EventLedgerDrift        = attention.KindLedgerDrift
	EventLedgerBalanced     = attention.KindLedgerBalanced
	EventExposureUnexpected = attention.KindExposureUnexpected
	EventExposureClosed     = attention.KindExposureClosed
)

// attentionKnockGate names the SSH gate for the files that may not import the
// domain.
const attentionKnockGate = attention.ControlKnockGate

const (
	// attentionEvery is the shortest time between two evaluations. Each liveness
	// sweep evaluates, three times for each report of the services: an evaluation
	// that misses a report has to count from the start.
	attentionEvery = 15 * time.Second
	// servicesReportedEvery is how often agents report their units and containers.
	servicesReportedEvery = time.Minute
	attentionReadTimeout  = 10 * time.Second
	// absentCoreAge is how old an incident has to be before the absence of the
	// core means that it was removed.
	absentCoreAge = 24 * time.Hour
)

// attentionState is what the sweeps that open and send incidents keep.
type attentionState struct {
	// mu covers a whole evaluation. Taken before incidentMu.
	mu          sync.Mutex
	watch       attention.Watch
	evaluatedAt time.Time
	// prunedAt is when resolved incidents were last pruned; under incidentMu.
	prunedAt time.Time
	// uses are the certificate uses the watch remembers since the last evaluation.
	// A reader of them does not wait for the next one to end.
	uses atomic.Pointer[map[string]services.EarlierUse]
}

// evaluateAttention compares one snapshot of the fleet with the open incidents,
// at every liveness sweep. No request calls it.
func (s *Server) evaluateAttention(now time.Time) {
	st := &s.attention
	st.mu.Lock()
	defer st.mu.Unlock()
	if since := now.Sub(st.evaluatedAt); since >= 0 && since < attentionEvery {
		return
	}
	st.evaluatedAt = now
	s.evaluateAttentionAt(now, now, "")
}

// replayAttention lets a batch that waited on its node be stored, and evaluates
// the node as it was then, before another batch or a sweep can come between. A
// problem that the batch confirms is as old as the problem and not as the message.
// A sweep takes the rows for expired, so what they say would be lost.
func (s *Server) replayAttention(nodeID string, store func() time.Time) {
	s.attention.mu.Lock()
	defer s.attention.mu.Unlock()
	if at := store(); !at.IsZero() {
		s.evaluateAttentionAt(at, s.now(), nodeID)
	}
}

// evaluateAttentionAt evaluates the fleet as it was at an instant and writes what
// it finds now. With a node, only what concerns that node counts: an earlier
// instant says nothing new about the others. The caller holds attention.mu.
func (s *Server) evaluateAttentionAt(at, now time.Time, replayed string) {
	st := &s.attention
	// A disabled node is refused at the door, and one that withholds its
	// services reports none: their last reports prove nothing.
	withheld := map[string]bool{}
	nodes := slices.DeleteFunc(s.store.Nodes(), func(n model.Node) bool {
		if !n.Disabled && agentlevel.Withholds(n, model.AgentWithheldServices) {
			withheld[n.ID] = true
		}
		return n.Disabled || withheld[n.ID]
	})
	var snap graph.NodeSnapshot
	if s.graphStore != nil {
		ctx, cancel := context.WithTimeout(context.Background(), attentionReadTimeout)
		defer cancel()
		var err error
		if snap, err = s.serviceHost().NodeSnapshotAt(ctx, at, attention.NodeIDs(nodes), attention.EntityKinds...); err != nil {
			s.logger.Printf("attention: %v", err)
			return
		}
	}
	active := s.store.ActiveIncidents()
	if replayed != "" {
		// The past cannot end what began after it.
		active = slices.DeleteFunc(active, func(inc store.Incident) bool { return inc.NodeID != replayed || inc.Since.After(at) })
	}
	ledger := s.store.ServiceLedger()
	out := st.watch.Evaluate(attention.Input{
		Now: at, Nodes: nodes, Withheld: withheld, Snapshot: snap,
		Controls: s.attentionControls(nodes, now),
		Active:   active,
		Ledger:   ledger, Networks: s.meshAddresses(nodes, ledger),
	})
	uses := st.watch.Uses()
	st.uses.Store(&uses)
	for _, e := range out.Endings {
		msg := incidentMessage{title: e.Title, detail: e.Detail, line: e.Line}
		switch {
		case e.Silent:
			s.supersedeIncident(e.Key, now, msg)
		case e.Retired:
			s.retireIncident(e.Key, now, msg)
		default:
			s.resolveIncident(e.Key, now, msg)
		}
	}
	for _, p := range out.Problems {
		if replayed != "" && p.NodeID != replayed {
			continue
		}
		s.openIncident(incidentSignal{
			kind: p.Kind, nodeID: p.NodeID, subject: p.SubjectName, since: p.Since,
			msg: incidentMessage{title: p.Title, detail: p.Detail, line: p.Line},
			facts: &incidentFacts{
				subjectKey: attention.SubjectKey(p.NodeID, p.SubjectID), subjectKind: p.SubjectKind, subjectID: p.SubjectID,
				critical: p.Critical, affects: p.Affects, advice: p.Advice, result: p.Result, restarts: p.Restarts, daysLeft: p.DaysLeft,
			},
		}, now)
	}
	if replayed == "" {
		s.settleRetiredCores(out.Cores, now)
	}
}

// meshAddresses names the addresses of the nodes with a baseline or a
// declaration that belong to a tailnet or a WireGuard interface, from the
// interfaces in their firewall reports. A name stays right when the report is
// old, so its age does not matter.
func (s *Server) meshAddresses(nodes []model.Node, ledger store.ServiceLedger) map[string]map[string]string {
	signed := map[string]bool{}
	for nodeID := range ledger.Baselines {
		signed[nodeID] = true
	}
	for _, d := range ledger.Declarations {
		signed[d.NodeID] = true
	}
	out := map[string]map[string]string{}
	for _, n := range nodes {
		if !signed[n.ID] {
			continue
		}
		names := map[string]string{}
		if n.WireGuardIP != "" {
			names[strings.TrimSpace(n.WireGuardIP)] = attention.NetworkWireGuard
		}
		report, _ := s.store.GuardRealitySnapshot(n.ID)
		for _, iface := range report.Reality.Interfaces {
			network := ""
			switch {
			case strings.HasPrefix(iface.Name, "tailscale"):
				network = attention.NetworkTailnet
			case strings.HasPrefix(iface.Name, "wg"):
				network = attention.NetworkWireGuard
			default:
				continue
			}
			for _, addr := range iface.Addresses {
				host, _, _ := strings.Cut(addr, "/")
				names[host] = network
			}
		}
		out[n.ID] = names
	}
	return out
}

// settleRetiredCores ends service.down for a sing-box core that was disabled or
// removed on purpose. The probe keeps saying down, so the liveness record
// remembers the retirement. The mark comes first: without it, the next start
// would take the record for a page it still has to answer (adoptLegacyAlerts).
//
// A core that is merely absent may have died a moment ago, and that is what the
// probe pages for. Its absence closes an incident the operator was told about,
// after a day, and never holds one back.
func (s *Server) settleRetiredCores(cores map[string]attention.CoreState, now time.Time) {
	for nodeID, state := range cores {
		key := incidentKey(EventServiceDown, nodeID, "", "")
		switch state {
		case attention.CorePresent:
			if _, err := s.store.ResumeSingBoxEpisode(nodeID, now); err != nil {
				s.logger.Printf("attention: resume the sing-box episode of %s: %v", nodeID, err)
			}
			continue
		case attention.CoreAbsent:
			if inc, ok := s.store.ActiveIncident(key); !ok || inc.Notified != store.IncidentNotifiedOpen || inc.OwedOpen || now.Sub(inc.OpenedAt) <= absentCoreAge {
				continue
			}
		}
		if _, err := s.store.RetireSingBoxEpisode(nodeID, now); err != nil {
			s.logger.Printf("attention: retire the sing-box episode of %s: %v", nodeID, err)
			continue
		}
		name := s.nodeDisplayName(nodeID)
		s.retireIncident(key, now, incidentMessage{
			title:  "sing-box on " + name + " is retired",
			detail: name + " (" + nodeID + "): sing-box is disabled or no longer on the node, so its down state is closed.",
			line:   name + ": retired",
		})
	}
}

// singBoxFacts names the unit and what it carries on a service.down incident.
func singBoxFacts(nodeID string, rt *model.SingBoxRuntime) *incidentFacts {
	return &incidentFacts{
		subjectKind: attention.SubjectService, subjectID: "service:" + nodeID + "/systemd/sing-box.service",
		critical: true, restarts: rt.RestartCount,
		affects: store.IncidentAffects{Status: store.AffectsNamed, Items: []store.IncidentAffected{
			{Kind: store.AffectedCapability, Name: "proxy connections", ID: "sing-box"},
		}},
	}
}

// attentionControls says for every node which protection Lattice applied is on
// it, from the approvals and bindings and the node's own firewall report.
func (s *Server) attentionControls(nodes []model.Node, now time.Time) []attention.Control {
	approvals := map[string][]model.Approval{}
	for _, a := range s.store.Approvals() {
		if a.Plugin == sshGuardPlugin {
			approvals[a.NodeID] = append(approvals[a.NodeID], a)
		}
	}
	out := make([]attention.Control, 0, 2*len(nodes))
	for _, n := range nodes {
		report, reported := s.store.GuardRealitySnapshot(n.ID)
		state := func(present bool) attention.ControlState {
			switch {
			case !reported || now.Sub(report.ReceivedAt) > attention.ControlReportTTL || !guardReportSawFirewall(report.Reality):
				return attention.ControlUnknown
			case present:
				return attention.ControlPresent
			}
			return attention.ControlMissing
		}

		gate := attention.Control{NodeID: n.ID, Name: attention.ControlKnockGate, ReportedAt: report.ReceivedAt}
		armed := s.sshGuardKnockStateIn(n.ID, approvals[n.ID])
		if ret, ok := s.sshGuardRetired(n.ID, armed); ok {
			gate.State, gate.RetiredWhy = attention.ControlRetired, sshGuardRetiredWhy(ret.Note)
		} else if armed.Settled {
			gate.State = state(sshGuardKnockGate(&report.Reality))
		}

		firewall := attention.Control{NodeID: n.ID, Name: attention.ControlInboundFirewall, ReportedAt: report.ReceivedAt}
		if binding, ok := s.store.NodeGuardBinding(n.ID); !ok || !binding.Managed {
			firewall.State, firewall.RetiredWhy = attention.ControlRetired, "Lattice no longer manages the inbound firewall of this node."
		} else if binding.AppliedTableSHA != "" || !binding.LastAppliedAt.IsZero() {
			firewall.State = state(report.Reality.ManagedSHA != "")
		}
		out = append(out, gate, firewall)
	}
	return out
}

// guardReportSawFirewall tells a machine without tables from one where the look
// failed: when nft cannot be run or times out, the agent reports the same empty
// list and leaves the version of nft out.
func guardReportSawFirewall(reality model.GuardNodeReality) bool {
	return strings.TrimSpace(reality.NFTVersion) != "" || reality.ManagedSHA != "" || len(reality.ForeignTables) > 0
}

// retireLostGate closes the incident of a gate the operator just gave up.
func (s *Server) retireLostGate(nodeID, note string, now time.Time) {
	subject := attention.SubjectKey(nodeID, attention.ControlID(nodeID, attention.ControlKnockGate))
	key := incidentKey(EventControlLost, nodeID, "", subject)
	inc, ok := s.store.ActiveIncident(key)
	if !ok {
		return
	}
	e := attention.Retire(inc, sshGuardRetiredWhy(note))
	s.retireIncident(key, now, incidentMessage{title: e.Title, detail: e.Detail, line: e.Line})
}

// handleCleanup answers GET /api/cleanup: what is left over on the nodes the
// caller may read.
func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	s.attention.mu.Lock()
	inUse := s.attention.watch.InUse()
	s.attention.mu.Unlock()
	items, err := attention.Cleanup(r.Context(), s.serviceHost(), s.now(), inUse, func(nodeID string) bool {
		return rbac.Allows(p.Principal, "node:read", nodeID)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
