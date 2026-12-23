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
// nodeAuditLimit rows of a node's own reports in the same time, then one row
// that counts the rest.

const (
	loginNoticeLimit  = 5
	loginNoticeWindow = 10 * time.Minute
	maxEventMessage   = 512
	nodeAuditLimit    = 100
)

// loginNotices holds one gate for logins and one for logins after failures, so
// the first can never use up the second's messages. audits is the gate for the
// audit rows of a node's reports.
type loginNotices struct{ logins, suspects, audits burst.Gate }

func (n *loginNotices) limit() {
	n.logins.Limit, n.logins.Window = loginNoticeLimit, loginNoticeWindow
	n.suspects.Limit, n.suspects.Window = loginNoticeLimit, loginNoticeWindow
	n.audits.Limit, n.audits.Window = nodeAuditLimit, loginNoticeWindow
}

// recordNodeReport audits something the node itself reported, within its budget.
func (s *Server) recordNodeReport(ev model.AuditEvent) {
	if s.loginNotices.audits.Allow(ev.NodeID, ev.Action, s.now()) {
		s.recordAudit(ev)
	}
}

// isNodeReport tells the rows that count against a node's budget: what it sends
// to the agent endpoints. The result of an order is not among them, since an
// order allows it once, nor is a refused sign-in or download: those may come
// from somebody else and have a limit of their own.
func isNodeReport(r *http.Request, ev model.AuditEvent) bool {
	switch {
	case ev.NodeID == "" || !strings.HasPrefix(r.URL.Path, "/api/agent/"):
		return false
	case ev.Action == "agent.auth" || ev.Action == "agent.binary.serve":
		return false
	}
	return r.URL.Path != "/api/agent/task-result" || ev.Decision == "deny"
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
	for _, sum := range s.loginNotices.audits.Due(s.now(), all) {
		s.recordAudit(model.AuditEvent{ID: id.New("audit"), NodeID: sum.Key, Action: "node.audit_summary", Decision: "observe",
			Reason:   "the node reported more than its audit budget",
			Metadata: map[string]string{"held_back": fmt.Sprint(sum.Held), "actions": strings.Join(sum.Details, ", "), "window": loginNoticeWindow.String()}})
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
