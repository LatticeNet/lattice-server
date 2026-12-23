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
// in ten minutes; the rest of that time becomes one summary. Every event is
// audited either way.

const (
	loginNoticeLimit  = 5
	loginNoticeWindow = 10 * time.Minute
	maxEventMessage   = 512
)

// loginNotices holds one gate for logins and one for logins after failures, so
// the first can never use up the second's messages.
type loginNotices struct{ logins, suspects burst.Gate }

func (n *loginNotices) limit() {
	n.logins.Limit, n.logins.Window = loginNoticeLimit, loginNoticeWindow
	n.suspects.Limit, n.suspects.Window = loginNoticeLimit, loginNoticeWindow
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
// those that are over, or all of them before the server stops.
func (s *Server) sendLoginSummaries(all bool) {
	body := func(what string, sum burst.Summary) string {
		return fmt.Sprintf("node %s: %d more %s within ten minutes, among them %s. The audit log has every one.", sum.Key, sum.Held, what, strings.Join(sum.Details, "; "))
	}
	for _, sum := range s.loginNotices.logins.Due(s.now(), all) {
		s.emitNotify("🔐 SSH login summary", body("SSH logins", sum))
	}
	for _, sum := range s.loginNotices.suspects.Due(s.now(), all) {
		s.emitNotifyTyped(EventSSHCompromiseSuspected, "SSH login after repeated failures, summary", body("logins after repeated failures", sum))
	}
}
