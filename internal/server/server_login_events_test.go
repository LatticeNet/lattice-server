package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/LatticeNet/lattice-sdk/model"
)

func auditsOf(events []model.AuditEvent, action string) []model.AuditEvent {
	var out []model.AuditEvent
	for _, ev := range events {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

func TestAgentEventFieldsAreShortPrintableLines(t *testing.T) {
	srv, handler, st := newDDNSServer(t)
	notes := &captureNotify{}
	srv.emitNotify = notes.hook()
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	long := strings.Repeat("ü", 200_000)
	for _, body := range []map[string]any{
		{"node_id": nodeID, "kind": "ssh_login", "user": "root\nnode other\x1b[31m\u202e" + long, "address": "203.0.113.5\r\n", "method": long},
		{"node_id": nodeID, "kind": "odd\n" + long, "message": "line one\nline two\x00" + long},
	} {
		if rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", string(mustJSON(t, body)), token); rec.Code != http.StatusOK {
			t.Fatalf("event: %d", rec.Code)
		}
	}
	events := append(auditsOf(st.AuditEvents(), "ssh.login"), auditsOf(st.AuditEvents(), "agent.event")...)
	if len(events) != 2 {
		t.Fatalf("%d audit events, want 2", len(events))
	}
	for _, ev := range events {
		for key, value := range ev.Metadata {
			if len(value) > maxEventMessage || strings.ContainsAny(value, "\n\r\x00\x1b\u202e") || !utf8.ValidString(value) {
				t.Errorf("%s %s is not one short printable line: %d bytes", ev.Action, key, len(value))
			}
		}
	}
	notes.mu.Lock()
	defer notes.mu.Unlock()
	if len(notes.bodies) != 1 || len(notes.bodies[0]) > 1024 || strings.Contains(notes.bodies[0], "\n") {
		t.Fatalf("message of %d bytes", len(notes.bodies[0]))
	}
}

func TestLoginMessagesOfANodeAreBounded(t *testing.T) {
	srv, handler, st := newDDNSServer(t)
	notes := &captureNotify{}
	srv.emitNotify = notes.hook()
	var suspects []string
	srv.emitNotifyTyped = func(eventType, title, _ string) { suspects = append(suspects, eventType+" "+title) }
	cookies, csrf := loginSession(t, handler)
	nodeID, token := enrollNode(t, handler, cookies, csrf)
	for i := 0; i < 20; i++ {
		body := fmt.Sprintf(`{"node_id":%q,"kind":"ssh_login","user":"u%d","address":"203.0.113.5","method":"password"}`, nodeID, i)
		if rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", body, token); rec.Code != http.StatusOK {
			t.Fatalf("event: %d", rec.Code)
		}
	}
	// Logins after failures have messages of their own left.
	srv.handleSSHPressure(nodeID, &sshPressurePayload{SuspectSuccess: []sshSuspectSuccess{{Address: "203.0.113.9", User: "root", PriorFailures: 9}}})
	if len(suspects) != 1 {
		t.Fatalf("a login after failures sent %v", suspects)
	}
	if n := len(auditsOf(st.AuditEvents(), "ssh.login")); n != 20 {
		t.Fatalf("%d logins audited, want 20", n)
	}
	srv.sendLoginSummaries(false)
	count := func() int { notes.mu.Lock(); defer notes.mu.Unlock(); return len(notes.titles) }
	if n := count(); n != loginNoticeLimit {
		t.Fatalf("%d messages before the window ended, want %d", n, loginNoticeLimit)
	}
	serverClock(t, srv).advance(loginNoticeWindow + time.Second)
	srv.sendLoginSummaries(false)
	srv.sendLoginSummaries(false)
	if n := count(); n != loginNoticeLimit+1 {
		t.Fatalf("%d messages after the window ended, want one summary more", n)
	}
	notes.mu.Lock()
	defer notes.mu.Unlock()
	last := notes.bodies[len(notes.bodies)-1]
	if !strings.Contains(last, "15 more SSH logins") || !strings.Contains(last, "u5 from 203.0.113.5") || classifyNotifyEvent(notes.titles[len(notes.titles)-1]) != eventSSHLogin {
		t.Fatalf("summary %q", last)
	}
}
