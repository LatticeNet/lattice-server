package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// fieldsLostToThePreviousServer are the parts of the state that a server from
// before they existed drops with its first write. Whoever adds a part here has
// to say in the release notes what a rollback does to it.
//
// The previous one, v0.3.1-alpha.13, knows every part but the service ledger, and
// carries that one along (see TestTheLedgerSurvivesThePreviousServer).
var fieldsLostToThePreviousServer = []string{}

// TestStateSurvivesThePreviousServer takes a state of this server through a
// write of the previous one and back. LATTICE_PREVIOUS_SERVER names a binary of
// that server to run in earnest; without it the test drops the fields above, as
// that server does.
func TestStateSurvivesThePreviousServer(t *testing.T) {
	dir := t.TempDir()
	statePath, hotPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "hot.db")
	open := func() (*store.Store, *Server) {
		t.Helper()
		key, err := secret.Resolve(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.OpenWithCipher(statePath, key.Cipher)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.EnableRuntimeBoltHotStore(hotPath); err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{Store: st, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Logger: log.New(io.Discard, "", 0)})
		if err != nil {
			t.Fatal(err)
		}
		return st, srv
	}

	// A state with everything this server adds in it.
	st, srv := open()
	handler := srv.Handler()
	cookies, csrf := loginSession(t, handler)
	post := func(path, body string) map[string]any {
		t.Helper()
		res := doJSON(t, handler, http.MethodPost, path, body, cookies, csrf)
		var out map[string]any
		decodeOK(t, res, path, &out)
		return out
	}
	token := func(out map[string]any) string { s, _ := out["token"].(string); return s }
	limited := token(post("/api/tokens", `{"name":"limited","scopes":["node:read"],"ttl_hours":24,"allowed_networks":["203.0.113.0/24"]}`))
	plain := token(post("/api/tokens", `{"name":"plain","scopes":["*"],"ttl_hours":48}`))
	nodeToken := map[string]string{}
	report := func(nodeID, level string) {
		t.Helper()
		rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/hello", `{"node_id":"`+nodeID+`","version":"0.4.0","frozen":true,"level":"`+level+`"}`, nodeToken[nodeID])
		if rec.Code != http.StatusOK {
			t.Fatalf("hello: %d %s", rec.Code, rec.Body)
		}
	}
	for _, id := range []string{"node-a", "node-b", "node-c"} {
		nodeToken[id] = enrollNamedNodeToken(t, handler, cookies, csrf, id, id)
		report(id, model.AgentLevelPrivate)
	}
	if err := st.AcceptAgentLevel("node-a", agentlevel.Accepted{Withheld: model.AgentWithheldAt(model.AgentLevelPrivate), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	report("node-c", model.AgentLevelOpen)
	srv.evaluateAgentLevels(srv.now()) // node-b: policy.changed is open
	post("/api/security/cutoff", `{"scope":"node","node_id":"node-c","reason":"test"}`)
	from := func(address, token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
		req.RemoteAddr = address + ":4000"
		req.Header.Set("Authorization", "Bearer "+token)
		return serveReq(handler, req).Code
	}
	if in, out := from("203.0.113.9", limited), from("198.51.100.9", limited); in != http.StatusOK || out != http.StatusUnauthorized {
		t.Fatalf("the limited token: %d inside, %d outside its networks", in, out)
	}
	tokensBefore := map[string]model.Token{}
	for _, tok := range st.Tokens() {
		tokensBefore[tok.ID] = tok
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	before := readState(t, statePath)

	if binary := os.Getenv("LATTICE_PREVIOUS_SERVER"); binary != "" {
		runPreviousServer(t, binary, statePath, hotPath, func(call previousCall) {
			for what, got := range map[string]bool{
				"plain token":          call(http.MethodGet, "/api/nodes", "", plain) == http.StatusOK,
				"limited token":        call(http.MethodGet, "/api/nodes", "", limited) == http.StatusUnauthorized, // it is called from loopback
				"incidents":            call(http.MethodGet, "/api/incidents", "", plain) == http.StatusOK,
				"notify catalogue":     call(http.MethodGet, "/api/notify/catalogue", "", plain) == http.StatusOK,
				"hello of a new agent": call(http.MethodPost, "/api/agent/hello", `{"node_id":"node-a","version":"0.4.0","frozen":true,"level":"private","withheld":["tasks"]}`, nodeToken["node-a"]) == http.StatusOK,
				"a write":              call(http.MethodPost, "/api/tokens", `{"name":"written before","scopes":["node:read"],"ttl_hours":24}`, plain) == http.StatusOK,
			} {
				if !got {
					t.Errorf("previous server: %s", what)
				}
			}
		})
	} else {
		after := readState(t, statePath)
		for _, path := range fieldsLostToThePreviousServer {
			dropField(after, strings.Split(path, "."))
		}
		if err := os.WriteFile(statePath, mustJSON(t, after), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lost := map[string]bool{}
	collectLost(before, readState(t, statePath), "", lost)
	var got []string
	for path := range lost {
		got = append(got, path)
	}
	slices.Sort(got)
	if !slices.Equal(got, fieldsLostToThePreviousServer) {
		t.Errorf("lost: %v\nwant: %v", got, fieldsLostToThePreviousServer)
	}

	// Back on this server.
	st, srv = open()
	defer func() { _ = st.Close() }()
	handler = srv.Handler()
	for id, was := range tokensBefore {
		if is, ok := findToken(st, id); !ok || !is.ExpiresAt.Equal(was.ExpiresAt) || is.TokenHash != was.TokenHash || !slices.Equal(is.Scopes, was.Scopes) {
			t.Errorf("token %s: %+v, was %+v", was.Name, is, was)
		}
	}
	if got := from("198.51.100.9", plain); got != http.StatusOK {
		t.Errorf("the plain token: %d", got)
	}
	if in, out := from("203.0.113.9", limited), from("198.51.100.9", limited); in != http.StatusOK || out != http.StatusUnauthorized {
		t.Errorf("the limited token: %d inside, %d outside its networks", in, out)
	}
	res := doJSON(t, handler, http.MethodGet, "/api/nodes", "", cookies, "")
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("the session: %d", res.StatusCode)
	}
	if !srv.workCutOff("node-c") {
		t.Error("the cut-off is gone")
	}
	report("node-a", model.AgentLevelPrivate)
	n, _ := st.Node("node-a")
	if n.AgentLevel != model.AgentLevelPrivate || n.PublicIP != "" || n.Geo != nil {
		t.Errorf("a private node after its next report: %+v", n)
	}
	srv.evaluateAgentLevels(srv.now())
	srv.evaluateIncidents(srv.now())
	if _, ok := st.ActiveIncident(incidentKey(EventPolicyChanged, "node-a", "", "")); ok {
		t.Error("what was accepted is asked for again")
	}
	if _, err := os.Stat(filepath.Join(dir, cutoff.FileName)); err == nil {
		t.Error("a cut-off file appeared")
	}
}

func findToken(st *store.Store, id string) (model.Token, bool) {
	for _, tok := range st.Tokens() {
		if tok.ID == id {
			return tok, true
		}
	}
	return model.Token{}, false
}

func readState(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func dropField(in any, path []string) {
	m, ok := in.(map[string]any)
	if !ok {
		return
	}
	switch {
	case len(path) == 1:
		delete(m, path[0])
	case path[0] == "*":
		for _, v := range m {
			dropField(v, path[1:])
		}
	default:
		dropField(m[path[0]], path[1:])
	}
}

// collectLost names the keys of before that after does not have, two levels
// below the top, where the records of the collections have their fields.
func collectLost(before, after map[string]any, prefix string, lost map[string]bool) {
	for key, was := range before {
		is, ok := after[key]
		if !ok {
			lost[prefix+key] = true
			continue
		}
		wasMap, a := was.(map[string]any)
		isMap, b := is.(map[string]any)
		if !a || !b || strings.Count(prefix, ".") >= 2 {
			continue
		}
		next := prefix + key + "."
		if strings.Count(prefix, ".") == 1 {
			next = prefix + "*."
		}
		collectLost(wasMap, isMap, next, lost)
	}
}

// previousCall sends a request to the previous server and returns the status.
type previousCall func(method, path, body, token string) int

// runPreviousServer runs the binary on the state, uses it and stops it.
func runPreviousServer(t *testing.T, binary, statePath, hotPath string, use func(previousCall)) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, binary, "-listen", address, "-data", statePath, "-runtime-bolt-hot-store", hotPath, "-web", t.TempDir(), "-geoip-lookup-url", "off") // #nosec G204 -- a test runs the binary its caller names
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, token string) int {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	for call(http.MethodGet, "/api/version", "", "") == 0 {
		if ctx.Err() != nil {
			_ = cmd.Wait()
			t.Fatalf("the previous server did not start:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	use(call)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("previous server: %v", err)
	}
	if s := out.String(); strings.Contains(s, "panic") || t.Failed() {
		t.Logf("previous server said:\n%s", s)
	}
}
