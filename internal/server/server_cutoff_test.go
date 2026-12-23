package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/logstore"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
)

type cutoffFixture struct {
	srv     *Server
	st      *store.Store
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
	tokens  map[string]string // node id to node token
	file    string
	events  []string
}

func newCutoffFixture(t *testing.T, opts Options) *cutoffFixture {
	t.Helper()
	dir := t.TempDir()
	f := &cutoffFixture{tokens: map[string]string{}, file: filepath.Join(dir, cutoff.FileName)}
	var err error
	if f.st, err = store.Open(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	logs, err := logstore.Open(filepath.Join(dir, "logs.db"), secret.Disabled(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logs.Close() })
	opts.Store, opts.LogStore, opts.AdminPassword, opts.CutoffFile = f.st, logs, testAdminPass, f.file
	opts.DisableRenewalScheduler, opts.Logger = true, log.New(io.Discard, "", 0)
	if f.srv, err = newClockedServer(t, opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.srv.cutoff.Close)
	f.srv.emitNotifyTyped = func(eventType, title, _ string) { f.events = append(f.events, eventType+" "+title) }
	f.handler = f.srv.Handler()
	f.cookies, f.csrf = loginSession(t, f.handler)
	for _, nodeID := range []string{"node-a", "node-b"} {
		f.tokens[nodeID] = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, nodeID, nodeID)
		if err := f.st.UpsertLogSource(model.LogSource{ID: "log-" + nodeID, NodeID: nodeID, Name: "app", Path: "/var/log/app.log", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		node, _ := f.st.Node(nodeID)
		node.AgentDebug = model.AgentDebugPolicy{Enabled: true, Collect: true}
		node.IPConfig = &model.NodeIPConfig{Mode: model.NodeIPModeScript, Script: "echo 192.0.2.1"}
		if err := f.st.UpsertNode(node); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *cutoffFixture) call(t *testing.T, method, path, body string) *http.Response {
	t.Helper()
	res := doJSON(t, f.handler, method, path, body, f.cookies, f.csrf)
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func (f *cutoffFixture) want(t *testing.T, res *http.Response, status int, code string) {
	t.Helper()
	if res.StatusCode != status {
		raw, _ := io.ReadAll(res.Body)
		t.Fatalf("got %d, want %d: %s", res.StatusCode, status, raw)
	}
	if code != "" {
		if got := errorCodeFromHTTPResponse(t, res); got != code {
			t.Fatalf("code %q, want %q", got, code)
		}
	}
}

func (f *cutoffFixture) agentGet(t *testing.T, path, nodeID string, into any) {
	t.Helper()
	res := doBearerJSON(t, f.handler, http.MethodGet, path+"?node_id="+nodeID, "", f.tokens[nodeID])
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s for %s: %d", path, nodeID, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(into); err != nil {
		t.Fatal(err)
	}
}

// assertWork checks everything a node is handed.
func (f *cutoffFixture) assertWork(t *testing.T, nodeID string, want bool) {
	t.Helper()
	taskID := "task-" + nodeID + time.Now().Format("150405.000000000")
	if err := f.st.CreateTask(model.Task{ID: taskID, Targets: []string{nodeID}, Interpreter: "sh", Script: "true", TimeoutSec: 5, OutputLimit: 1024, Status: model.TaskQueued, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	var leased []agentTaskView
	f.agentGet(t, "/api/agent/tasks", nodeID, &leased)
	if (len(leased) > 0) != want {
		t.Fatalf("%s leased %d tasks, want work=%t", nodeID, len(leased), want)
	}
	var cfg model.AgentConfig
	f.agentGet(t, "/api/agent/config", nodeID, &cfg)
	if cfg.CanonicalNodeID != nodeID || cfg.Debug.Enabled != want || (cfg.IPConfig != nil) != want || (len(cfg.FallbackServers) > 0) != want {
		t.Fatalf("%s config %+v, want work=%t", nodeID, cfg, want)
	}
	var sources struct {
		Sources []model.LogSource `json:"sources"`
	}
	f.agentGet(t, "/api/agent/log-sources", nodeID, &sources)
	if (len(sources.Sources) > 0) != want {
		t.Fatalf("%s got %d log sources, want work=%t", nodeID, len(sources.Sources), want)
	}
	// Reports are accepted either way.
	res := doBearerJSON(t, f.handler, http.MethodPost, "/api/agent/metrics", `{"node_id":"`+nodeID+`","metrics":{}}`, f.tokens[nodeID])
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a report from %s: %d", nodeID, res.StatusCode)
	}
}

func TestNodeCutoffStopsOneNode(t *testing.T) {
	t.Setenv("LATTICE_FALLBACK_SERVERS", "https://fallback.example")
	f := newCutoffFixture(t, Options{})
	f.assertWork(t, "node-a", true)
	var opened model.TerminalSession
	res := f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`)
	if err := json.NewDecoder(res.Body).Decode(&opened); err != nil {
		t.Fatal(err)
	}
	res = f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"node","node_id":"node-a","reason":"looks odd"}`)
	f.want(t, res, http.StatusOK, "")
	var answer struct {
		cutoffView
		cutoffEffects
	}
	if err := json.NewDecoder(res.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	if answer.Fleet != nil || len(answer.Nodes) != 1 || answer.Nodes[0].NodeID != "node-a" || answer.Nodes[0].Reason != "looks odd" || answer.TerminalsClosed != 1 || answer.SessionsEnded != 0 {
		t.Fatalf("answer %+v", answer)
	}

	f.assertWork(t, "node-a", false)
	f.assertWork(t, "node-b", true)
	if session, _ := f.srv.terminalBroker.get(opened.ID, f.srv.now()); session.Status != model.TerminalClosed {
		t.Fatalf("the open terminal is %s", session.Status)
	}
	var polled struct {
		Inputs []model.TerminalInput `json:"inputs"`
	}
	f.agentGet(t, "/api/agent/terminal/sessions/"+opened.ID+"/inputs", "node-a", &polled)
	if len(polled.Inputs) != 1 || polled.Inputs[0].Kind != "close" {
		t.Fatalf("a polling agent sees %+v, want one close", polled.Inputs)
	}
	f.want(t, f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`), http.StatusConflict, apiErrorCutoffActive)
	f.want(t, f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-b"}`), http.StatusOK, "")
	f.want(t, f.call(t, http.MethodPost, "/api/tasks", `{"targets":["node-b","node-a"],"script":"true"}`), http.StatusConflict, apiErrorTaskExecutionDisabled)
	f.want(t, f.call(t, http.MethodPost, "/api/tasks", `{"targets":["node-b"],"script":"true"}`), http.StatusOK, "")
	if err := f.st.UpsertApproval(model.Approval{ID: "ap", NodeID: "node-a", Plugin: "manualtask", Action: "apply", Status: model.ApprovalPending}); err != nil {
		t.Fatal(err)
	}
	f.want(t, f.call(t, http.MethodPost, "/api/network/approvals/approve", `{"approval_id":"ap","queue_apply":true}`), http.StatusConflict, apiErrorTaskExecutionDisabled)
	if _, err := (&pluginTaskHost{server: f.srv}).Enqueue(t.Context(), plugin.HostTaskRequest{PluginID: "p", NodeID: "node-a", Interpreter: "sh", Script: "true"}); err == nil {
		t.Fatal("a plugin queued work for a node that is cut off")
	}

	f.want(t, f.call(t, http.MethodDelete, "/api/security/cutoff", `{"scope":"node","node_id":"node-a"}`), http.StatusOK, "")
	f.assertWork(t, "node-a", true)
	if len(f.events) != 2 || !strings.HasPrefix(f.events[0], eventCutoffOn+" ") || !strings.HasPrefix(f.events[1], eventCutoffOff+" ") {
		t.Fatalf("messages %v", f.events)
	}
	on := auditByActionAndScope(t, f.st, "security.cutoff.engage", "node:admin")
	off := auditByActionAndScope(t, f.st, "security.cutoff.lift", "node:admin")
	if on.NodeID != "node-a" || on.Reason != "looks odd" || off.NodeID != "node-a" || off.Decision != "allow" {
		t.Fatalf("audit on %+v off %+v", on, off)
	}
}

func TestFleetCutoffEndsOtherSessionsAndRefusesRootTokens(t *testing.T) {
	t.Setenv("LATTICE_FALLBACK_SERVERS", "https://fallback.example")
	f := newCutoffFixture(t, Options{})
	other, _ := loginSession(t, f.handler)
	root := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "task:run"}, nil)
	reader := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, nil)

	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"fleet","reason":"drill"}`), http.StatusOK, "")
	f.assertWork(t, "node-a", false)
	f.assertWork(t, "node-b", false)
	res := doJSON(t, f.handler, http.MethodGet, "/api/me", "", other, "")
	f.want(t, res, http.StatusUnauthorized, "")
	f.want(t, f.call(t, http.MethodGet, "/api/me", ""), http.StatusOK, "")
	f.want(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/nodes", "", root), http.StatusForbidden, apiErrorCutoffActive)
	f.want(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/nodes", "", reader), http.StatusOK, "")
	// The way back in: signing in still works.
	again, csrf := loginSession(t, f.handler)
	f.want(t, doJSON(t, f.handler, http.MethodDelete, "/api/security/cutoff", `{"scope":"fleet"}`, again, csrf), http.StatusOK, "")
	f.assertWork(t, "node-a", true)
	f.want(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/nodes", "", root), http.StatusOK, "")
}

func TestCutoffSurvivesARestart(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusOK, "")
	reopened, err := store.Open(filepath.Join(filepath.Dir(f.file), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sw, on := reopened.CutoffFleet(); !on || sw.Source != cutoff.SourceAPI {
		t.Fatalf("after a restart: %+v %t", sw, on)
	}
}

func TestLiftingACutoffNeedsTheSecondFactor(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	enableAdminTOTP(t, f.st)
	// Turning it on does not.
	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusOK, "")
	f.want(t, f.call(t, http.MethodDelete, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusForbidden, apiErrorStepUpRequired)
	if !f.srv.workCutOff("node-a") {
		t.Fatal("lifted without a second factor")
	}
	grant := adminStepUp(t, f.srv, f.st, f.cookies[0].Value)
	f.want(t, f.call(t, http.MethodDelete, "/api/security/cutoff", `{"scope":"fleet","step_up_grant":"`+grant+`"}`), http.StatusOK, "")
}

func TestCutoffAuthority(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	confined := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:admin", "node:read"}, []string{"node-a"})
	reader := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, nil)
	post := func(token, body string) *http.Response {
		return doBearerJSON(t, f.handler, http.MethodPost, "/api/security/cutoff", body, token)
	}
	f.want(t, post(reader, `{"scope":"node","node_id":"node-a"}`), http.StatusForbidden, "")
	f.want(t, post(confined, `{"scope":"fleet"}`), http.StatusForbidden, "")
	f.want(t, post(confined, `{"scope":"node","node_id":"node-b"}`), http.StatusForbidden, "")
	f.want(t, post(confined, `{"scope":"node","node_id":"node-a"}`), http.StatusOK, "")
	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"node","node_id":"node-b"}`), http.StatusOK, "")
	// A token may turn one on and never off.
	f.want(t, doBearerJSON(t, f.handler, http.MethodDelete, "/api/security/cutoff", `{"scope":"node","node_id":"node-a"}`, confined), http.StatusForbidden, apiErrorStepUpRequired)
	view := decodeBody[cutoffView](t, doBearerJSON(t, f.handler, http.MethodGet, "/api/security/cutoff", "", confined))
	if len(view.Nodes) != 1 || view.Nodes[0].NodeID != "node-a" {
		t.Fatalf("a confined token sees %+v", view.Nodes)
	}
	for _, body := range []string{`{}`, `{"scope":"node"}`, `{"scope":"fleet","node_id":"node-a"}`} {
		f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", body), http.StatusBadRequest, "")
	}
	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"node","node_id":"nowhere"}`), http.StatusNotFound, "")
}

func TestStartOptionAndFileAreTheSameSwitch(t *testing.T) {
	f := newCutoffFixture(t, Options{TaskExecutionDisabled: true})
	if !f.srv.workCutOff("node-a") {
		t.Fatal("the start option did not turn the cut-off on")
	}
	f.want(t, f.call(t, http.MethodDelete, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusOK, "")
	if f.srv.workCutOff("node-a") {
		t.Fatal("the start option was not lifted")
	}
	if err := os.WriteFile(f.file, []byte("by hand"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * cutoff.PollInterval)
	for !f.srv.workCutOff("node-a") {
		if time.Now().After(deadline) {
			t.Fatal("the file was not noticed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The file ends the sessions too, so sign in again.
	for time.Now().Before(deadline) && f.call(t, http.MethodGet, "/api/me", "").StatusCode == http.StatusOK {
		time.Sleep(20 * time.Millisecond)
	}
	f.cookies, f.csrf = loginSession(t, f.handler)
	f.want(t, f.call(t, http.MethodDelete, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusConflict, apiErrorCutoffActive)
	view := decodeBody[cutoffView](t, f.call(t, http.MethodGet, "/api/security/cutoff", ""))
	if view.Fleet == nil || view.Fleet.Source != cutoff.SourceFile || view.Fleet.Reason != "by hand" {
		t.Fatalf("view %+v", view.Fleet)
	}
}

// A streaming terminal is a splice of two sockets that never asks the broker
// again, so the cut-off has to end the sockets.
func TestCutoffEndsAStreamingTerminal(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	ts := httptest.NewServer(f.handler)
	defer ts.Close()
	var opened model.TerminalSession
	if err := json.NewDecoder(f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`).Body).Decode(&opened); err != nil {
		t.Fatal(err)
	}
	base := "ws" + strings.TrimPrefix(ts.URL, "http")
	browserHeader := http.Header{"Cookie": {"lattice_session=" + f.cookies[0].Value}, "Origin": {ts.URL}}
	browser, _, err := websocket.DefaultDialer.Dial(base+"/api/terminal/sessions/"+opened.ID+"/attach", browserHeader)
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()
	dialAgent := func() (*websocket.Conn, *http.Response, error) {
		return websocket.DefaultDialer.Dial(base+"/api/agent/terminal/stream?node_id=node-a&session_id="+opened.ID,
			http.Header{"Authorization": {"Bearer " + f.tokens["node-a"]}})
	}
	agent, _, err := dialAgent()
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if err := browser.WriteMessage(websocket.BinaryMessage, []byte("ls")); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, data, err := agent.ReadMessage(); err != nil || string(data) != "ls" {
		t.Fatalf("the bridge is not up: %q %v", data, err)
	}

	f.want(t, f.call(t, http.MethodPost, "/api/security/cutoff", `{"scope":"fleet"}`), http.StatusOK, "")
	if _, _, err := agent.ReadMessage(); err == nil {
		t.Fatal("the agent's socket is still open")
	}
	_ = browser.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := browser.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("the browser got %v, want a normal close", err)
	}
	// The agent ends the shell when its next dial finds no session.
	if _, res, err := dialAgent(); err == nil || res == nil || res.StatusCode != http.StatusNotFound {
		t.Fatalf("a new dial was not refused: %v", err)
	}
}

func TestSessionsEndExceptTheCallers(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var keep auth.Session
	for i := 0; i < 3; i++ {
		session, err := auth.NewSession("user", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutSession(session); err != nil {
			t.Fatal(err)
		}
		keep = session
	}
	if n, err := st.DeleteSessionsExcept(keep.ID); n != 2 || err != nil {
		t.Fatalf("ended %d, %v", n, err)
	}
	if _, ok := st.Session(keep.ID); !ok {
		t.Fatal("the caller's session ended")
	}
}
