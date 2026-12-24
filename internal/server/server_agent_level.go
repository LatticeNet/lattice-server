package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// A node sets its own level and says with every hello and heartbeat what that
// level withholds (internal/agentlevel). The control plane shows it, leaves
// withheld items out of every judgement, and tells the operator when a node
// begins to withhold more than they accepted.

const (
	EventPolicyChanged = "policy.changed"
	EventPolicySettled = "policy.settled"

	// pathReasonSourceWithheld: the path's source node runs no checks.
	pathReasonSourceWithheld = "source_withheld"
	netGuardDriftWithheld    = "withheld"
)

// agentLevelView is the level on the node view. WithheldUnaccepted is what the
// node withholds beyond the operator's last acceptance.
type agentLevelView struct {
	AgentLevel         string   `json:"agent_level,omitempty"`
	AgentWithheld      []string `json:"agent_withheld,omitempty"`
	AgentFrozen        bool     `json:"agent_frozen,omitempty"`
	WithheldUnaccepted []string `json:"agent_withheld_unaccepted,omitempty"`
}

func (s *Server) agentLevelViewOf(n model.Node) agentLevelView {
	accepted, _ := s.store.AcceptedAgentLevel(n.ID)
	return agentLevelView{
		AgentLevel: n.AgentLevel, AgentWithheld: n.AgentWithheld, AgentFrozen: n.AgentFrozen,
		WithheldUnaccepted: agentlevel.Beyond(n, accepted),
	}
}

// takeAgentLevel stores the level a report carries, returns the node with it,
// and takes out of the report what the node withholds, so nothing after it can
// store that. An agent older than levels carries none.
func (s *Server) takeAgentLevel(n model.Node, req *agentAuthRequest) (model.Node, error) {
	req.AgentLevelReport = agentlevel.Clean(req.AgentLevelReport)
	changed := agentlevel.Changed(n, req.AgentLevelReport)
	n = agentlevel.Apply(n, req.AgentLevelReport)
	if agentlevel.Withholds(n, model.AgentWithheldAddresses) {
		req.PublicIP, req.PublicIPv6, req.InternalIP, req.InternalIPv6 = "", "", "", ""
		req.WireGuardIP, req.WGEndpoint = "", ""
	}
	req.HostFacts = agentlevel.Facts(n, req.HostFacts)
	if err := s.store.SetNodeAgentLevel(n.ID, req.AgentLevelReport, s.now()); err != nil {
		return n, err
	}
	if changed {
		s.invalidateLineReadModel()
	}
	return n, nil
}

// agentPublicIPs is resolvePublicIPs for a node that lets its address be known.
// The address a report came from is one too, so a node that withholds its
// addresses has none here.
func (s *Server) agentPublicIPs(r *http.Request, n model.Node, req agentAuthRequest) (v4, v6 string) {
	if agentlevel.Withholds(n, model.AgentWithheldAddresses) {
		return "", ""
	}
	return s.resolvePublicIPs(r, req.PublicIP, req.PublicIPv6, n.PublicIP, n.PublicIPv6)
}

// withholdsSource reports whether an audit record about a node's own report
// must leave out where the report came from.
func (s *Server) withholdsSource(r *http.Request, nodeID string) bool {
	if nodeID == "" || !strings.HasPrefix(r.URL.Path, "/api/agent/") {
		return false
	}
	n, ok := s.store.Node(nodeID)
	return ok && agentlevel.Withholds(n, model.AgentWithheldAddresses)
}

// handleAcceptAgentLevel is POST /api/nodes/agent-level/accept: the operator
// accepts what the node withholds now. It names those items, so an acceptance
// never covers one that appeared after the operator looked.
func (s *Server) handleAcceptAgentLevel(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID   string   `json:"node_id"`
		Withheld []string `json:"withheld"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, fieldErrorf("node_id", "node_id is required"))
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
	accepted := agentlevel.Accepted{Withheld: agentlevel.Clean(model.AgentLevelReport{Withheld: req.Withheld}).Withheld, ActorID: p.ActorID, At: s.now().UTC()}
	if left := agentlevel.Beyond(node, accepted); len(left) > 0 {
		writeError(w, http.StatusConflict, versionConflict(fmt.Errorf("the node also withholds %s; read it again", strings.Join(left, ", "))))
		return
	}
	// Only what the node withholds now: one that comes back and is withheld
	// again later is news again.
	accepted.Withheld = append([]string{}, node.AgentWithheld...)
	if err := s.store.AcceptAgentLevel(node.ID, accepted); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: node.ID, Action: "node.agent_level.accept", Scope: "node:admin", Decision: "allow",
		Metadata: map[string]string{"level": node.AgentLevel, "withheld": strings.Join(accepted.Withheld, ",")}})
	writeJSON(w, http.StatusOK, s.toNodeView(p, node))
}

// evaluateAgentLevels opens policy.changed for a node that withholds more than
// the operator accepted and ends it when that is no longer so.
func (s *Server) evaluateAgentLevels(now time.Time) {
	for _, n := range s.store.Nodes() {
		if n.Disabled {
			continue
		}
		key := incidentKey(EventPolicyChanged, n.ID, "", "")
		name := nodeLabel(n)
		accepted, _ := s.store.AcceptedAgentLevel(n.ID)
		beyond := agentlevel.Beyond(n, accepted)
		if len(beyond) == 0 {
			s.resolveIncident(key, now, incidentMessage{
				title:  "Reporting of " + name + " is as accepted",
				detail: fmt.Sprintf("%s (%s) withholds nothing beyond what you accepted.", name, n.ID),
				line:   name + ": as accepted",
			})
			continue
		}
		level := n.AgentLevel
		if level == "" {
			level = "unnamed"
		}
		s.openIncident(incidentSignal{kind: EventPolicyChanged, nodeID: n.ID, subject: name, since: now, msg: incidentMessage{
			title:  "Node reports less: " + name,
			detail: fmt.Sprintf("%s (%s) set its level to %s and now withholds: %s. If you did this, accept it on the node's page.", name, n.ID, level, strings.Join(beyond, ", ")),
			line:   fmt.Sprintf("%s: level %s", name, level),
		}}, now)
	}
}

// incidentEvidence names the item each kind of node incident is judged from.
var incidentEvidence = map[string]string{
	EventServiceDown:        model.AgentWithheldInventory,
	EventMonitorDown:        model.AgentWithheldMonitors,
	EventPathDegraded:       model.AgentWithheldMonitors,
	EventAgentStalled:       model.AgentWithheldConfig,
	EventServiceFailed:      model.AgentWithheldServices,
	EventServiceCrashLoop:   model.AgentWithheldServices,
	EventCertRenewalFailing: model.AgentWithheldServices,
	EventControlLost:        model.AgentWithheldGuardReality,
}

// withheldIncidentClosing says whether an open incident must close because its
// node withholds the evidence, or withheld it since the incident opened: neither
// a recovery nor a worsening of what was seen then will come.
func (s *Server) withheldIncidentClosing(inc store.Incident, n model.Node) (incidentMessage, bool) {
	item, ok := incidentEvidence[inc.Kind]
	if !ok || n.ID == "" || s.store.EvidenceCounts(n.ID, item, inc.OpenedAt) {
		return incidentMessage{}, false
	}
	return incidentMessage{
		title:  "No longer reported: " + inc.Subject,
		detail: fmt.Sprintf("%s withheld %s by its own setting, so this is closed without a recovery.", nodeLabel(n), item),
		line:   inc.Subject + ": no longer reported",
	}, true
}

// maxAgentVersion is how much of a reported agent version is kept.
const maxAgentVersion = 64

// allowAgentRequest takes one request from the budget of the source address and
// one from that of the node token. The token stands for the node whatever
// address it calls from, and nobody without it can use up the node's budget.
func (s *Server) allowAgentRequest(r *http.Request) bool {
	if !s.agentLimiter.Allow(s.clientIP(r)) {
		return false
	}
	token := bearerToken(r)
	if token == "" {
		return true
	}
	sum := sha256.Sum256([]byte(token))
	return s.agentLimiter.Allow("token:" + string(sum[:]))
}
