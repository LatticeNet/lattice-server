package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/burst"
	"github.com/LatticeNet/lattice-server/internal/id"
)

// Events a node reports out of band. The text in them comes from the node, and
// partly from whoever tried to log in there, so every field is made one short
// printable line before it is stored or sent. A node gets five login messages
// in ten minutes; the rest of that time becomes one summary. The audit log takes
// a number of rows of each kind of report in the same time, then one row that
// counts the rest of that kind. No kind takes from the room of another.

const (
	loginNoticeLimit  = 5
	loginNoticeWindow = 10 * time.Minute
	maxEventMessage   = 512

	// Audit rows per node and window: for logins, for logins after repeated
	// failures, and for each other kind of report.
	loginAuditLimit   = 100
	suspectAuditLimit = 30
	nodeAuditLimit    = 30
	// maxSummaryNames is how many left-out logins a summary row names.
	maxSummaryNames = 20
)

// loginNotices holds one gate for logins and one for logins after failures, so
// the first can never use up the second's messages. The other three are the
// gates for the audit rows of a node's reports, with a window for each node and
// kind.
type loginNotices struct {
	logins, suspects                       burst.Gate
	loginAudits, suspectAudits, nodeAudits burst.Gate
}

func (n *loginNotices) limit() {
	n.logins.Limit, n.logins.Window = loginNoticeLimit, loginNoticeWindow
	n.suspects.Limit, n.suspects.Window = loginNoticeLimit, loginNoticeWindow
	n.loginAudits.Limit, n.loginAudits.Window, n.loginAudits.Details = loginAuditLimit, loginNoticeWindow, maxSummaryNames
	n.suspectAudits.Limit, n.suspectAudits.Window, n.suspectAudits.Details = suspectAuditLimit, loginNoticeWindow, maxSummaryNames
	n.nodeAudits.Limit, n.nodeAudits.Window = nodeAuditLimit, loginNoticeWindow
}

// auditGate is the budget of a kind of report, and what a summary says about a
// row that is left out.
func (n *loginNotices) auditGate(ev model.AuditEvent) (gate *burst.Gate, detail string) {
	switch ev.Action {
	case "ssh.login":
		gate = &n.loginAudits
	case EventSSHCompromiseSuspected:
		gate = &n.suspectAudits
	default:
		return &n.nodeAudits, ""
	}
	return gate, ev.Metadata["user"] + " from " + ev.Metadata["address"]
}

// recordNodeReport audits something the node itself reported, within its budget.
func (s *Server) recordNodeReport(ev model.AuditEvent) {
	gate, detail := s.loginNotices.auditGate(ev)
	if gate.Allow(ev.NodeID+"\x00"+ev.Action, detail, s.now()) {
		s.recordAudit(ev)
	}
}

// isNodeReport tells the rows that count against a node's budget: what it sends
// to the agent endpoints. What an order led to is not among them, a failed apply
// and every step of an agent update included: the order bounds it. Nor is a
// refused sign-in or download, which may come from somebody else and has a limit
// of its own. A result that no order asked for is one.
func isNodeReport(r *http.Request, ev model.AuditEvent) bool {
	switch {
	case ev.NodeID == "" || !strings.HasPrefix(r.URL.Path, "/api/agent/"):
		return false
	case ev.Action == "agent.auth" || ev.Action == "agent.binary.serve" || strings.HasPrefix(ev.Action, "agent.update."):
		return false
	}
	return r.URL.Path != "/api/agent/task-result" || ev.Action == "task.result" && ev.Decision == "deny"
}

func (s *Server) recordSSHLogin(r *http.Request, nodeID, user, address, method string) {
	user, _ = clipField(user)
	address, _ = clipField(address)
	method, _ = clipField(method)
	s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "ssh.login", Decision: "observe", Metadata: map[string]string{"user": user, "address": address, "method": method}})
	if s.loginNotices.logins.Allow(nodeID, user+" from "+address, s.now()) {
		s.emitNotify("🔐 SSH login", fmt.Sprintf("node %s: %s logged in from %s (%s)", nodeID, user, address, method))
	}
}

func (s *Server) recordAgentEvent(r *http.Request, nodeID, kind, message string) {
	kind, _ = clipField(kind)
	s.recordRequestAudit(r, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "agent.event", Decision: "observe", Metadata: map[string]string{"kind": kind, "message": auditTruncate(cleanField(message), maxEventMessage)}})
}

// sendLoginSummaries sends one message for each window that held some back:
// those that are over, or all of them before the server stops, and writes one
// audit row for each budget that was used up.
func (s *Server) sendLoginSummaries(all bool) {
	for _, gate := range []*burst.Gate{&s.loginNotices.loginAudits, &s.loginNotices.suspectAudits, &s.loginNotices.nodeAudits} {
		for _, sum := range gate.Due(s.now(), all) {
			nodeID, action, _ := strings.Cut(sum.Key, "\x00")
			metadata := map[string]string{"action": action, "held_back": fmt.Sprint(sum.Held), "window": loginNoticeWindow.String()}
			if names := strings.Join(sum.Details, "; "); names != "" {
				metadata["left_out"] = names
				metadata["not_named"] = fmt.Sprint(sum.Unnamed)
			}
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "node.audit_summary", Decision: "observe",
				Reason: "the node reported more of this kind than its audit budget", Metadata: metadata})
		}
	}
	body := func(what string, sum burst.Summary) string {
		return fmt.Sprintf("node %s: %d more %s within ten minutes, among them %s.", sum.Key, sum.Held, what, strings.Join(sum.Details, "; "))
	}
	for _, sum := range s.loginNotices.logins.Due(s.now(), all) {
		s.emitNotify("🔐 SSH login summary", body("SSH logins", sum))
	}
	for _, sum := range s.loginNotices.suspects.Due(s.now(), all) {
		s.emitNotifyTyped(EventSSHCompromiseSuspected, "SSH login after repeated failures, summary", body("logins after repeated failures", sum))
	}
}
