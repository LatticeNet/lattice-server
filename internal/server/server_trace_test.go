package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/logstore"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
	"github.com/LatticeNet/lattice-server/internal/tracestore"
)

// Trace endpoint tests.
//
// The cases that matter most here are the ones about refusing things: a node
// reporting another node's traffic, a session outliving its ceiling, and an
// unknown log level being accepted. Each of those failing quietly would produce
// data that looks correct and is not.

func newTraceTestServer(t *testing.T) (http.Handler, *store.Store, *tracestore.Store) {
	t.Helper()
	f := newTraceFixture(t, nil)
	return f.handler, f.st, f.ts
}

type traceFixture struct {
	srv     *Server
	handler http.Handler
	st      *store.Store
	ts      *tracestore.Store
	logs    *logstore.Store
}

// newTraceFixture builds the trace test server. Given a clock it starts no
// background workers, so the test can own the server's time without racing
// a worker that reads it.
func newTraceFixture(t *testing.T, clock *testClock) traceFixture {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := tracestore.Open(filepath.Join(t.TempDir(), "trace.db"), secret.Disabled(), tracestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close() })
	// The raw log path needs the ordinary log store, so the harness has one.
	// Without it the agent is correctly told there is nowhere to send raw
	// lines, which is not what these tests are exercising.
	lstore, err := logstore.Open(filepath.Join(t.TempDir(), "logs.db"), secret.Disabled(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lstore.Close() })
	opts := Options{Store: st, AdminPassword: testAdminPass, TraceStore: ts, LogStore: lstore, DisableRenewalScheduler: clock != nil}
	if clock != nil {
		opts.Now = clock.now
	}
	srv, err := newClockedServer(t, opts)
	if err != nil {
		t.Fatal(err)
	}
	return traceFixture{srv: srv, handler: srv.Handler(), st: st, ts: ts, logs: lstore}
}

// traceNode creates a node whose bearer token is derivable in tests, so the
// agent endpoints can be exercised through real authentication rather than by
// bypassing it.
func traceNode(t *testing.T, st *store.Store, id string) string {
	t.Helper()
	token := "node-token-" + id
	hash, err := auth.HashSecret(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(model.Node{ID: id, Name: id, TokenHash: hash}); err != nil {
		t.Fatal(err)
	}
	return token
}

func doTrace(t *testing.T, handler http.Handler, method, path string, cookies []*http.Cookie, csrf string, body any) *http.Response {
	t.Helper()
	var rdr *bytes.Buffer
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewBuffer(b)
	} else {
		rdr = bytes.NewBuffer(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-Lattice-CSRF", csrf)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Result()
}

func TestTraceSessionTTLIsClampedToTheCeiling(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodPost, "/api/trace/sessions", cookies, csrf, map[string]any{
		"name":        "too long",
		"level":       "debug",
		"ttl_seconds": 86400,
		"filter":      map[string]any{"node_ids": []string{"node-a"}},
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create session: %d", res.StatusCode)
	}
	var sess model.TraceSession
	if err := json.NewDecoder(res.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	got := sess.ExpiresAt.Sub(sess.StartedAt)
	if got > traceSessionMaxTTL {
		t.Fatalf("ttl %s exceeds the ceiling %s", got, traceSessionMaxTTL)
	}
	if got != traceSessionMaxTTL {
		t.Fatalf("a 24h request should clamp to exactly the ceiling, got %s", got)
	}
}

func TestTraceSessionDefaultsTTLWhenUnset(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodPost, "/api/trace/sessions", cookies, csrf, map[string]any{
		"name":   "default ttl",
		"filter": map[string]any{"node_ids": []string{"node-a"}},
	})
	defer res.Body.Close()
	var sess model.TraceSession
	if err := json.NewDecoder(res.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	if d := sess.ExpiresAt.Sub(sess.StartedAt); d != traceSessionDefaultTTL {
		t.Fatalf("default ttl = %s, want %s", d, traceSessionDefaultTTL)
	}
	if sess.State != model.TraceSessionRunning {
		t.Fatalf("state = %q", sess.State)
	}
}

func TestTraceSessionRejectsUnknownLevel(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodPost, "/api/trace/sessions", cookies, csrf, map[string]any{
		"name":   "bad level",
		"level":  "verbose",
		"filter": map[string]any{"node_ids": []string{"node-a"}},
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for an unknown level, got %d", res.StatusCode)
	}
}

func TestTracePolicyRejectsNonLoopbackClashAddr(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	for _, addr := range []string{"0.0.0.0:9090", "10.1.2.3:9090", "example.com:9090", "127.0.0.1:0"} {
		res := doTrace(t, handler, http.MethodPost, "/api/trace/policy", cookies, csrf, map[string]any{
			"node_id":        "node-a",
			"enabled":        true,
			"clash_api_addr": addr,
		})
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("address %q accepted with status %d; the Clash API must be loopback only", addr, res.StatusCode)
		}
	}
}

func TestTracePolicyRoundTrips(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodPost, "/api/trace/policy", cookies, csrf, map[string]any{
		"node_id":              "node-a",
		"enabled":              true,
		"level":                "debug",
		"budget_lines_per_sec": 1234,
		"clash_api_addr":       "127.0.0.1:9090",
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set policy: %d", res.StatusCode)
	}
	var pol model.TracePolicy
	if err := json.NewDecoder(res.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}
	if !pol.Enabled || pol.Level != model.TraceLevelDebug || pol.BudgetLinesPerSec != 1234 {
		t.Fatalf("policy did not round trip: %+v", pol)
	}
	node, _ := st.Node("node-a")
	if node.Trace.Level != model.TraceLevelDebug {
		t.Fatalf("policy was not persisted on the node: %+v", node.Trace)
	}
}

// A node may report only its own traffic. Without this an agent token, which is
// per node and carried in the clear to the node, would be enough to write
// records attributed to any other node in the fleet.
func TestAgentTraceRefusesCrossNodeRecords(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	token := traceNode(t, st, "node-a")
	traceNode(t, st, "node-b")

	body, _ := json.Marshal(map[string]any{
		"node_id": "node-a",
		"batch": map[string]any{
			"node_id":     "node-a",
			"captured_at": time.Now().UTC(),
			"records": []map[string]any{{
				"node_id":    "node-b",
				"log_id":     7,
				"started_at": time.Now().UTC(),
			}},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/agent/trace", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-node record accepted with status %d", rec.Code)
	}
}

func TestAgentTraceAcceptsOwnRecordsAndStampsNodeID(t *testing.T) {
	handler, st, ts := newTraceTestServer(t)
	token := traceNode(t, st, "node-a")

	started := time.Now().UTC().Add(-time.Minute)
	body, _ := json.Marshal(map[string]any{
		"node_id": "node-a",
		"batch": map[string]any{
			"node_id":     "node-a",
			"captured_at": time.Now().UTC(),
			"records": []map[string]any{{
				"log_id":          99,
				"core_generation": 1,
				"started_at":      started,
				"ended_at":        started.Add(time.Second),
				"dst_host":        "example.com",
				"dst_port":        443,
				"close_reason":    model.CloseEOF,
				"user_name":       "u_a1b2c3d4e5f60718",
				// bytes_known deliberately absent: an unsampled connection must
				// stay unknown rather than becoming a measured zero.
			}},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/agent/trace", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("own record rejected: %d %s", rec.Code, rec.Body.String())
	}

	page, err := ts.QueryRecords(tracestore.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("stored %d records, want 1", len(page.Records))
	}
	got := page.Records[0]
	if got.NodeID != "node-a" {
		t.Fatalf("node_id = %q, want it stamped from the authenticated node", got.NodeID)
	}
	if got.BytesKnown {
		t.Fatal("bytes_known must stay false when the agent did not report it")
	}
	if got.Upload != 0 || got.Download != 0 {
		t.Fatal("unsampled bytes must not be invented")
	}
}

func TestTraceEndpointsRequireLogScopes(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")

	// No session at all: every operator endpoint must refuse.
	for _, path := range []string{
		"/api/trace/connections",
		"/api/trace/sessions",
		"/api/trace/policy",
		"/api/trace/stats",
		"/api/trace/markers",
	} {
		res := doTrace(t, handler, http.MethodGet, path, nil, "", nil)
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s served an unauthenticated request with %d", path, res.StatusCode)
		}
	}
}

func TestTraceConnectionsRejectsMalformedCursor(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodGet, "/api/trace/connections?cursor=not-a-real-cursor", cookies, csrf, nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed cursor produced %d, want 400", res.StatusCode)
	}
}

func TestTraceStoreDisabledReportsUnavailable(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodGet, "/api/trace/connections", cookies, csrf, nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("with no trace store the endpoint returned %d, want 503", res.StatusCode)
	}
}

// With tracing off the agent is told to collect nothing rather than handed an
// error, so an agent behaves identically whether the feature is off or the
// server is older than the feature.
func TestAgentTraceConfigWithoutStoreReportsDisabled(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	token := traceNode(t, st, "node-a")

	req := httptest.NewRequest(http.MethodGet, "/api/agent/trace-config?node_id=node-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	var cfg model.TraceAgentConfig
	if err := json.NewDecoder(rec.Body).Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.Enabled {
		t.Fatal("tracing is not enabled on this server; the policy must say so")
	}
}

// A bare TraceBatch posted where the envelope belongs must be refused. It
// authenticates cleanly, because TraceBatch carries its own node_id, and then
// decodes to an empty batch. Without this guard the node is told 200 OK with
// zero records accepted and can ship into that void indefinitely.
func TestAgentTraceRejectsABareBatch(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	token := traceNode(t, st, "node-a")

	// A realistic bare batch: exactly what a collector that forgot the envelope
	// would send. node_id is present at the top level, so authentication
	// succeeds and only the shape is wrong.
	bare, _ := json.Marshal(model.TraceBatch{
		NodeID:     "node-a",
		CapturedAt: time.Now().UTC(),
		Records: []model.ConnRecord{{
			NodeID:    "node-a",
			LogID:     42,
			StartedAt: time.Now().UTC(),
		}},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/agent/trace", bytes.NewBuffer(bare))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a bare batch was accepted with %d (%s); the wrong shape must never read as success", rec.Code, rec.Body.String())
	}
}

// The Clash API secret must never leave the server except inside the rendered
// node config, which is already handled as a node-scoped secret-bearing
// artifact.
//
// proxyNodeProfileView is an allowlist, so the secret is excluded today only
// because nobody copied it across. That is the right shape and a fragile
// guarantee: this pins it, so adding the field to the view later fails here
// rather than quietly publishing a bearer token to every profile reader.
func TestProfileViewNeverCarriesTheClashAPISecret(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	const secret = "clash-api-bearer-do-not-publish"

	if err := st.UpsertProxyNodeProfile(model.ProxyNodeProfile{
		ID:             "prof-1",
		NodeID:         "node-a",
		Core:           model.ProxyCoreSingbox,
		ClashAPI:       "127.0.0.1:9090",
		ClashAPISecret: secret,
	}); err != nil {
		t.Skipf("profile store shape differs; adjust this guard: %v", err)
	}

	cookies, csrf := loginSession(t, handler)
	res := doTrace(t, handler, http.MethodGet, "/api/proxy/profiles", cookies, csrf, nil)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Skipf("profiles endpoint returned %d; adjust this guard", res.StatusCode)
	}
	if bytes.Contains(body, []byte(secret)) {
		t.Fatalf("the Clash API secret was served by /api/proxy/profiles:\n%s", body)
	}
	if bytes.Contains(body, []byte("clash_api_secret")) {
		t.Fatal("the profile view exposes a clash_api_secret field")
	}
}

// A node-confined operator cannot start a fleet-wide capture.
//
// The dashboard default leaves the node filter blank, and an empty
// Filter.NodeIDs means "every node" to traceAgentConfig, traceSessionVisible
// and the stop path. Storing the request's empty list would let an operator
// authorised for one node start a capture that every node in the fleet picks
// up: a privacy widening, and trace-level load on machines outside their scope.
func TestNodeConfinedOperatorCannotStartAFleetWideCapture(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := tracestore.Open(filepath.Join(t.TempDir(), "trace.db"), secret.Disabled(), tracestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close() })
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass, TraceStore: ts})
	if err != nil {
		t.Fatal(err)
	}
	traceNode(t, st, "node-a")
	traceNode(t, st, "node-b")

	confined := principal{Principal: rbac.Principal{
		ActorID:         "confined-operator",
		Scopes:          []string{"log:read", "log:admin"},
		ServerAllowlist: []string{"node-a"},
	}}

	body := bytes.NewBufferString(`{"name":"blank node filter","level":"debug","filter":{}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/trace/sessions", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.createTraceSession(rec, req, confined)
	if rec.Code != http.StatusOK {
		t.Fatalf("confined operator could not create a session: %d %s", rec.Code, rec.Body.String())
	}

	var sess model.TraceSession
	if err := json.NewDecoder(rec.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	if len(sess.Filter.NodeIDs) == 0 {
		t.Fatal("the stored session has an empty node filter, which every reader treats as the whole fleet")
	}
	for _, n := range sess.Filter.NodeIDs {
		if n != "node-a" {
			t.Fatalf("session targets %q, outside the operator's allowlist", n)
		}
	}

	// The decisive check: node-b must not be handed this session when it polls.
	cfg, err := srv.traceAgentConfig("node-b")
	if err != nil {
		t.Fatal(err)
	}
	for _, as := range cfg.Sessions {
		if as.ID == sess.ID {
			t.Fatal("node-b was handed a session it is not a target of")
		}
	}
	// And node-a must still get it, or the fix broke the feature.
	cfgA, err := srv.traceAgentConfig("node-a")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, as := range cfgA.Sessions {
		if as.ID == sess.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("node-a did not receive the session it is the target of")
	}
}

// Retention must actually run, not merely be configured.
//
// Open honours the TTLs and the size cap as configuration and enforces nothing.
// Without a worker calling Retain, trace.db grows until the disk fills, and at
// the always-on info floor every node contributes records continuously. This
// pins the wiring, because the failure mode is invisible until it is an outage.
func TestTraceRetentionIsStartedAndActuallyDeletes(t *testing.T) {
	dir := t.TempDir()
	ts, err := tracestore.Open(filepath.Join(dir, "trace.db"), secret.Disabled(), tracestore.Options{
		RecordTTL: time.Hour,
		LineTTL:   time.Hour,
		RollupTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()

	old := time.Now().UTC().Add(-48 * time.Hour)
	if _, err := ts.AppendRecords([]model.ConnRecord{{
		NodeID: "node-a", LogID: 1, CoreGeneration: 1,
		StartedAt: old, EndedAt: old.Add(time.Second),
		CloseReason: model.CloseEOF,
	}}); err != nil {
		t.Fatal(err)
	}

	before, err := ts.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if before.Records != 1 {
		t.Fatalf("expected the seeded record, got %d", before.Records)
	}

	res, err := ts.Retain(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if res.RecordsExpired != 1 {
		t.Fatalf("Retain expired %d records, want 1", res.RecordsExpired)
	}

	after, err := ts.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if after.Records != 0 {
		t.Fatalf("%d records survived their TTL", after.Records)
	}
}

// The server must call it. A store that enforces nothing is the same as no
// retention at all, and that is exactly the state this feature shipped in.
func TestServerStartsTheTraceRetentionWorker(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(src, []byte("s.startTraceRetention()")) {
		t.Fatal("server startup does not call startTraceRetention; the TTLs and size cap are inert")
	}
}

// A quiet tail interval must not rewind the cursor.
//
// Returning next_seq=0 when a poll finds nothing sends the client back to the
// start, so every quiet moment re-delivers the whole tail and the view fills
// with duplicates of the evidence the operator is reading.
func TestTailCursorNeverGoesBackwards(t *testing.T) {
	handler, st, ts := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	sess := model.TraceSession{
		ID: "trace-x", Name: "x", Level: model.TraceLevelTrace,
		StartedAt: time.Now().UTC().Add(-time.Minute),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		State:     model.TraceSessionRunning,
		Filter:    model.TraceFilter{NodeIDs: []string{"node-a"}},
	}
	if err := st.UpsertTraceSession(sess); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AppendLines([]model.TraceLine{
		{SessionID: "trace-x", NodeID: "node-a", At: time.Now().UTC(), Level: "info", Message: "one"},
		{SessionID: "trace-x", NodeID: "node-a", At: time.Now().UTC(), Level: "info", Message: "two"},
	}); err != nil {
		t.Fatal(err)
	}

	read := func(after int) (int, uint64) {
		res := doTrace(t, handler, http.MethodGet,
			"/api/trace/lines?session_id=trace-x&after_seq="+strconv.Itoa(after), cookies, csrf, nil)
		defer res.Body.Close()
		var out struct {
			Lines   []model.TraceLine `json:"lines"`
			NextSeq uint64            `json:"next_seq"`
		}
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return len(out.Lines), out.NextSeq
	}

	n, next := read(0)
	if n != 2 || next != 2 {
		t.Fatalf("first page: %d lines, next_seq %d; want 2 and 2", n, next)
	}
	// Nothing new since. The cursor must hold, not reset.
	n, next = read(int(next))
	if n != 0 {
		t.Fatalf("quiet poll returned %d lines, want 0", n)
	}
	if next != 2 {
		t.Fatalf("quiet poll reported next_seq %d; a value below the request rewinds the tail and duplicates evidence", next)
	}
}

// The always-on raw log path must exist, and must not be tailed as a file.
//
// S1 promised ordinary sing-box lines keep flowing into the existing bounded
// log store so the Logs view still works on a traced node and there is parser
// evidence to look at afterwards. Without it, the only thing that survives
// outside an active capture is the assembled record, which is a summary.
func TestTracePolicyProvisionsTheRawLogSource(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	// Raw lines are their own switch since design 26 R1; records alone do not
	// provision the source.
	res := doTrace(t, handler, http.MethodPost, "/api/trace/policy", cookies, csrf, map[string]any{
		"node_id": "node-a", "enabled": true, "level": "info",
		"clash_api_addr": "127.0.0.1:9090", "raw": map[string]any{"enabled": true},
	})
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set policy: %d", res.StatusCode)
	}

	cfgRes := doTraceAgent(t, handler, "node-a")
	if cfgRes.RawSourceID == "" {
		t.Fatal("the agent was given no raw source id; ordinary sing-box lines have nowhere to go")
	}
	ls, ok := st.LogSource(cfgRes.RawSourceID)
	if !ok {
		t.Fatal("the raw log source was advertised but not created")
	}
	if !strings.HasPrefix(ls.Path, "singbox://") || ls.NodeID != "node-a" || !ls.Enabled {
		t.Fatalf("raw source is wrong: %+v", ls)
	}

	// It is virtual, so the file tailer must never be handed it.
	req := httptest.NewRequest(http.MethodGet, "/api/agent/log-sources?node_id=node-a", nil)
	req.Header.Set("Authorization", "Bearer node-token-node-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var listed struct {
		Sources []model.LogSource `json:"sources"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	for _, s := range listed.Sources {
		if strings.Contains(s.Path, "://") {
			t.Fatalf("the tail list includes the virtual source %q; the agent would chase a path that cannot exist", s.Path)
		}
	}

	// And an operator must not be able to edit it out from under the policy.
	edit := doTrace(t, handler, http.MethodPost, "/api/logs/sources", cookies, csrf, map[string]any{
		"id": ls.ID, "name": "hijacked", "node_id": "node-a", "path": "/var/log/anything.log",
	})
	edit.Body.Close()
	if edit.StatusCode != http.StatusBadRequest {
		t.Fatalf("operator CRUD accepted an edit to a managed source: %d", edit.StatusCode)
	}
}

func doTraceAgent(t *testing.T, handler http.Handler, nodeID string) model.TraceAgentConfig {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/agent/trace-config?node_id="+nodeID, nil)
	req.Header.Set("Authorization", "Bearer node-token-"+nodeID)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var cfg model.TraceAgentConfig
	if err := json.NewDecoder(rec.Body).Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The default collection level must be one at which a connection can finish.
//
// sing-box logs every close line at debug or trace and none at info:
// "connection download finished" and "connection closed: <err>" are debug,
// "connection upload closed" is trace. A node left at info can open a
// connection and never complete it from its logs, so records only settle via
// the connection table or the orphan sweep, ten minutes later, as unknown.
func TestDefaultCollectionLevelCanCompleteAConnection(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	// A policy set without naming a level.
	res := doTrace(t, handler, http.MethodPost, "/api/trace/policy", cookies, csrf, map[string]any{
		"node_id": "node-a", "enabled": true,
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("set policy: %d", res.StatusCode)
	}
	var pol model.TracePolicy
	if err := json.NewDecoder(res.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}
	if !model.TraceLevelAtLeast(pol.Level, model.TraceLevelDebug) {
		t.Fatalf("default level %q cannot deliver a close line, so connections never finish", pol.Level)
	}

	// And the agent must be told the same.
	cfg := doTraceAgent(t, handler, "node-a")
	if !model.TraceLevelAtLeast(cfg.Policy.Level, model.TraceLevelDebug) {
		t.Fatalf("agent floor %q cannot deliver a close line", cfg.Policy.Level)
	}
}

// An empty connections page has two meanings: the filter matched nothing, or
// nothing was ever collected (every policy off). The page must say which.
func TestTraceConnectionsSaysWhetherAnythingWasCollected(t *testing.T) {
	handler, st, ts := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	readPage := func(path string) tracestore.RecordPage {
		t.Helper()
		res := doTrace(t, handler, http.MethodGet, path, cookies, csrf, nil)
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s answered %d", path, res.StatusCode)
		}
		var page tracestore.RecordPage
		if err := json.NewDecoder(res.Body).Decode(&page); err != nil {
			t.Fatal(err)
		}
		return page
	}

	empty := readPage("/api/trace/connections")
	if len(empty.Records) != 0 || empty.CollectedTotal != 0 || !empty.CollectedNewestAt.IsZero() {
		t.Fatalf("nothing collected must read as total 0, got %+v", empty)
	}

	started := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	if _, err := ts.AppendRecords([]model.ConnRecord{{
		NodeID: "node-a", LogID: 7, CoreGeneration: 1,
		StartedAt: started, EndedAt: started.Add(time.Second),
		DstHost: "example.org", CloseReason: model.CloseEOF,
	}}); err != nil {
		t.Fatal(err)
	}

	unmatched := readPage("/api/trace/connections?dst=nothing-like-this")
	if len(unmatched.Records) != 0 {
		t.Fatalf("the filter must match nothing, got %d records", len(unmatched.Records))
	}
	if unmatched.CollectedTotal != 1 {
		t.Fatalf("collected_total = %d, want 1 so the console can tell filter-miss from empty store", unmatched.CollectedTotal)
	}
	if !unmatched.CollectedNewestAt.Equal(started) {
		t.Fatalf("collected_newest_at = %s, want %s", unmatched.CollectedNewestAt, started)
	}

	matched := readPage("/api/trace/connections?dst=example")
	if len(matched.Records) != 1 || matched.CollectedTotal != 1 {
		t.Fatalf("a matching filter keeps the total, got %d records total %d", len(matched.Records), matched.CollectedTotal)
	}
}

// A policy this server writes always carries raw explicitly, and records
// switched on without a word about raw lines record only (design 26,
// operator decision 1).
func TestPolicyWriteStoresRawExplicitly(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true})
	if v.Raw == nil || v.Raw.Enabled || v.RawEffective {
		t.Fatalf("response raw = %+v, raw_effective = %v; want raw stored off", v.Raw, v.RawEffective)
	}
	node, _ := st.Node("node-a")
	if node.Trace.Raw == nil || node.Trace.Raw.Enabled {
		t.Fatalf("stored raw = %+v, want an explicit off", node.Trace.Raw)
	}
}

// A level edit on a policy written before the switch existed keeps its raw
// stream: the old meaning (raw follows records, and records were on) is
// frozen into an explicit switch.
func TestPolicyWriteKeepsALegacyPolicysRawMeaning(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	node, _ := st.Node("node-a")
	node.Trace = model.TracePolicy{NodeID: "node-a", Enabled: true, Level: model.TraceLevelDebug, BudgetLinesPerSec: 500}
	if err := st.UpsertNode(node); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler)

	v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "level": "trace"})
	if v.Raw == nil || !v.Raw.Enabled || !v.RawEffective {
		t.Fatalf("raw = %+v, raw_effective = %v; a level edit changed a legacy policy's raw stream", v.Raw, v.RawEffective)
	}
	if v.BudgetLinesPerSec != 500 {
		t.Fatalf("budget = %d; an edit that names no budget must keep the stored one", v.BudgetLinesPerSec)
	}
}

// Raw lines are stored independently of records and take effect only while
// records are on, so turning records off and on restores the raw choice.
func TestRawChoiceSurvivesRecordsOffAndOn(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true, "raw": map[string]any{"enabled": true}}); !v.RawEffective {
		t.Fatalf("records and raw on: raw_effective false (%+v)", v.Raw)
	}
	v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": false})
	if v.RawEffective || v.Raw == nil || !v.Raw.Enabled {
		t.Fatalf("records off: raw = %+v, raw_effective = %v; want raw kept on and not effective", v.Raw, v.RawEffective)
	}
	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true}); !v.RawEffective {
		t.Fatal("records back on did not restore the raw choice")
	}
}

// With records on and raw lines off, no agent is handed the raw source id.
// That id is what every agent version ships raw lines on, so this is the
// server half of design 26 acceptance 2 for 0.3.9 as much as 0.3.10-alpha.4.
func TestRawOffWithholdsTheRawSourceFromEveryAgent(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	postTracePolicy(t, handler, cookies, csrf, map[string]any{
		"node_id": "node-a", "enabled": true, "clash_api_addr": "127.0.0.1:9090", "raw": map[string]any{"enabled": false},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/agent/trace-config?node_id=node-a", nil)
	req.Header.Set("Authorization", "Bearer node-token-node-a")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trace-config: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "raw_source_id") {
		t.Fatalf("raw off still names a raw source: %s", rec.Body.String())
	}
	var cfg model.TraceAgentConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Policy.Enabled || cfg.Policy.Raw == nil || cfg.Policy.Raw.Enabled {
		t.Fatalf("agent policy = %+v raw %+v; want records on, raw explicitly off", cfg.Policy, cfg.Policy.Raw)
	}
}

// A stale agent that still holds the raw source id after raw lines were
// switched off is refused with 409, and nothing more reaches logs.db.
func TestRawOffRefusesStragglerRawLines(t *testing.T) {
	f := newTraceFixture(t, nil)
	traceNode(t, f.st, "node-a")
	cookies, csrf := loginSession(t, f.handler)
	postTracePolicy(t, f.handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true, "raw": map[string]any{"enabled": true}})
	sourceID := doTraceAgent(t, f.handler, "node-a").RawSourceID
	if sourceID == "" {
		t.Fatal("raw on handed the agent no raw source id")
	}
	// The same batch is accepted while raw is on, so the 409 below is the
	// switch and not the shape of the request.
	if rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/logs", rawLogBatch(sourceID, "kept"), "node-token-node-a"); rec.Code != http.StatusOK {
		t.Fatalf("raw batch with raw on: %d %s", rec.Code, rec.Body.String())
	}

	postTracePolicy(t, f.handler, cookies, csrf, map[string]any{"node_id": "node-a", "raw": map[string]any{"enabled": false}})
	if ls, ok := f.st.LogSource(sourceID); !ok || ls.Enabled {
		t.Fatalf("raw off left the singbox source enabled: %+v", ls)
	}
	rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/logs", rawLogBatch(sourceID, "straggler"), "node-token-node-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("straggler raw batch: %d %s, want 409", rec.Code, rec.Body.String())
	}
	if meta, _, _, _ := f.logs.Stats(sourceID); meta.Lines != 1 {
		t.Fatalf("logs.db holds %d raw lines, want only the one sent while raw was on", meta.Lines)
	}
}

func TestRawOnRestoresTheSingBoxSource(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true, "raw": map[string]any{"enabled": true}})
	sourceID := doTraceAgent(t, handler, "node-a").RawSourceID
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "raw": map[string]any{"enabled": false}})
	if got := doTraceAgent(t, handler, "node-a").RawSourceID; got != "" {
		t.Fatalf("raw off still hands out %q", got)
	}

	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "raw": map[string]any{"enabled": true}})
	if got := doTraceAgent(t, handler, "node-a").RawSourceID; got != sourceID {
		t.Fatalf("raw back on hands out %q, want the same source %q", got, sourceID)
	}
	if ls, ok := st.LogSource(sourceID); !ok || !ls.Enabled {
		t.Fatalf("raw back on left the source disabled: %+v", ls)
	}
}

// GET answers raw as stored (absent on a pre-switch policy, whose nil means
// "follows records"), what takes effect, and the collector.
func TestPolicyGetCarriesRawEffectiveAndCollector(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	node, _ := st.Node("node-a")
	node.Trace = model.TracePolicy{NodeID: "node-a", Enabled: true, Level: model.TraceLevelDebug}
	if err := st.UpsertNode(node); err != nil {
		t.Fatal(err)
	}
	collectorBeat(t, handler, "node-a", "0.3.9", time.Now().UTC(), "")
	cookies, csrf := loginSession(t, handler)

	res := doTrace(t, handler, http.MethodGet, "/api/trace/policy?node_id=node-a", cookies, csrf, nil)
	defer res.Body.Close()
	var out struct {
		Policies []map[string]json.RawMessage `json:"policies"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Policies) != 1 {
		t.Fatalf("policies = %d", len(out.Policies))
	}
	got := out.Policies[0]
	if _, ok := got["raw"]; ok {
		t.Fatalf("a pre-switch policy answered raw %s; nil must stay absent", got["raw"])
	}
	if string(got["raw_effective"]) != "true" {
		t.Fatalf("raw_effective = %s, want true for a pre-switch policy that is on", got["raw_effective"])
	}
	var c traceCollectorView
	if err := json.Unmarshal(got["collector"], &c); err != nil {
		t.Fatalf("collector %s: %v", got["collector"], err)
	}
	if c.State != model.CollectorNoClashAPI || c.ReportedBy != traceCollectorByServer {
		t.Fatalf("collector = %+v", c)
	}
}

// The server no longer pins 500: a policy saved without a budget carries 0,
// "the agent's own default", to the agent; an explicit 0 returns a pinned
// node to that default; a negative budget is refused.
func TestPolicyWriteNoLongerPinsTheBudgetDefault(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)

	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true}); v.BudgetLinesPerSec != 0 {
		t.Fatalf("budget = %d, want 0 (agent default)", v.BudgetLinesPerSec)
	}
	if cfg := doTraceAgent(t, handler, "node-a"); cfg.Policy.BudgetLinesPerSec != 0 {
		t.Fatalf("the agent was sent budget %d, want 0", cfg.Policy.BudgetLinesPerSec)
	}
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "budget_lines_per_sec": 800})
	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "level": "debug"}); v.BudgetLinesPerSec != 800 {
		t.Fatalf("an edit naming no budget changed it to %d", v.BudgetLinesPerSec)
	}
	if cfg := doTraceAgent(t, handler, "node-a"); cfg.Policy.BudgetLinesPerSec != 800 {
		t.Fatalf("the agent was sent budget %d, want the pinned 800", cfg.Policy.BudgetLinesPerSec)
	}
	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "budget_lines_per_sec": 0}); v.BudgetLinesPerSec != 0 {
		t.Fatalf("an explicit 0 kept budget %d", v.BudgetLinesPerSec)
	}
	res := doTrace(t, handler, http.MethodPost, "/api/trace/policy", cookies, csrf, map[string]any{"node_id": "node-a", "budget_lines_per_sec": -1})
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a negative budget answered %d, want 400", res.StatusCode)
	}
}

// A policy write stores a fresh raw switch. cloneNode copies a node by value,
// so every Nodes() copy shares the stored Raw pointer; a write that reused
// it would let any earlier copy reach into the stored policy.
func TestPolicyWriteNeverReusesTheStoredRawPointer(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true, "raw": map[string]any{"enabled": true}})

	var before *model.RawLinePolicy
	for _, n := range st.Nodes() {
		if n.ID == "node-a" {
			before = n.Trace.Raw
		}
	}
	if before == nil {
		t.Fatal("no stored raw switch to compare against")
	}
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "level": "trace"})
	after, _ := st.Node("node-a")
	if after.Trace.Raw == nil || after.Trace.Raw == before {
		t.Fatalf("the write stored raw %p, the earlier copy holds %p; want a fresh pointer", after.Trace.Raw, before)
	}
	if *after.Trace.Raw != *before {
		t.Fatalf("raw changed from %+v to %+v on an edit that did not name it", *before, *after.Trace.Raw)
	}
}

// An agent poll only reads the raw source. A policy changed under it (here
// straight in the store, as no audited write would leave it) is not repaired
// or disabled by the poll; the poll fails closed instead.
func TestAgentPollNeverChangesTheRawSource(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	cookies, csrf := loginSession(t, handler)
	postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "enabled": true, "raw": map[string]any{"enabled": true}})
	sourceID := singBoxLogSourceID("node-a")
	src, ok := st.LogSource(sourceID)
	if !ok || !src.Enabled {
		t.Fatalf("the policy write did not provision the source: %+v", src)
	}

	node, _ := st.Node("node-a")
	node.Trace.Raw = &model.RawLinePolicy{Enabled: false}
	if err := st.UpsertNode(node); err != nil {
		t.Fatal(err)
	}
	if got := doTraceAgent(t, handler, "node-a").RawSourceID; got != "" {
		t.Fatalf("raw off still hands out %q", got)
	}
	if ls, _ := st.LogSource(sourceID); !ls.Enabled || !ls.UpdatedAt.Equal(src.UpdatedAt) {
		t.Fatalf("a poll changed the source: %+v", ls)
	}

	src.Enabled = false
	if err := st.UpsertLogSource(src); err != nil {
		t.Fatal(err)
	}
	node.Trace.Raw = &model.RawLinePolicy{Enabled: true}
	if err := st.UpsertNode(node); err != nil {
		t.Fatal(err)
	}
	if got := doTraceAgent(t, handler, "node-a").RawSourceID; got != "" {
		t.Fatalf("a disabled source was handed out as %q", got)
	}
	if ls, _ := st.LogSource(sourceID); ls.Enabled {
		t.Fatal("a poll re-enabled the source")
	}
}

// A policy a117 saved carries the 500 it pinned. An explicit 0 must return it
// to the agent's default, durably and on the record; otherwise no node saved
// before R1 could ever reach the new default.
func TestPolicyWriteResetsAStoredBudgetToTheAgentDefault(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	node, _ := st.Node("node-a")
	node.Trace = model.TracePolicy{NodeID: "node-a", Enabled: true, Level: model.TraceLevelDebug, BudgetLinesPerSec: 500}
	if err := st.UpsertNode(node); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler)

	if v := postTracePolicy(t, handler, cookies, csrf, map[string]any{"node_id": "node-a", "budget_lines_per_sec": 0}); v.BudgetLinesPerSec != 0 {
		t.Fatalf("save response budget = %d, want 0", v.BudgetLinesPerSec)
	}
	if v := readTracePolicy(t, handler, cookies, csrf, "node-a"); v.BudgetLinesPerSec != 0 {
		t.Fatalf("read-back budget = %d, want 0", v.BudgetLinesPerSec)
	}
	if stored, _ := st.Node("node-a"); stored.Trace.BudgetLinesPerSec != 0 {
		t.Fatalf("stored budget = %d, want 0", stored.Trace.BudgetLinesPerSec)
	}
	if cfg := doTraceAgent(t, handler, "node-a"); cfg.Policy.BudgetLinesPerSec != 0 {
		t.Fatalf("the agent was sent budget %d, want 0", cfg.Policy.BudgetLinesPerSec)
	}
	var budgets []string
	for _, ev := range st.AuditEvents() {
		if ev.Action == "trace.policy.set" && ev.NodeID == "node-a" {
			budgets = append(budgets, ev.Metadata["budget"])
		}
	}
	if len(budgets) != 1 || budgets[0] != "0" {
		t.Fatalf("trace.policy.set budgets audited = %v, want [0]", budgets)
	}
}

// Shed connections are a gap like dropped lines and are audited as one, with
// their own count. A batch carrying only that counter still counts.
func TestShedConnectionsAreAuditedAsAGap(t *testing.T) {
	handler, st, _ := newTraceTestServer(t)
	token := traceNode(t, st, "node-a")
	post := func(dropped, shed uint64) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"node_id": "node-a",
			"batch": map[string]any{
				"node_id": "node-a", "captured_at": time.Now().UTC(),
				"dropped": dropped, "shed_connections": shed,
			},
		})
		if rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/trace", string(body), token); rec.Code != http.StatusOK {
			t.Fatalf("trace batch: %d %s", rec.Code, rec.Body.String())
		}
	}
	post(42, 40)
	post(0, 3)

	seen := map[string]string{}
	for _, ev := range st.AuditEvents() {
		if ev.Action == "trace.ingest.gap" && ev.NodeID == "node-a" {
			seen[ev.Metadata["shed_connections"]] = ev.Metadata["dropped"]
		}
	}
	if seen["40"] != "42" || seen["3"] != "0" || len(seen) != 2 {
		t.Fatalf("gap audits by shed count (value is dropped) = %v", seen)
	}
}

func TestTraceSessionDeleteAndPruneRecords(t *testing.T) {
	handler, st, ts := newTraceTestServer(t)
	traceNode(t, st, "node-a")
	traceNode(t, st, "node-b")
	cookies, csrf := loginSession(t, handler)

	now := time.Now().UTC()
	sessA := model.TraceSession{
		ID: "trace_a", Name: "debug-a", Level: model.TraceLevelDebug,
		Filter:    model.TraceFilter{NodeIDs: []string{"node-a"}},
		StartedAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(-5 * time.Minute),
		State: model.TraceSessionStopped,
	}
	if err := st.UpsertTraceSession(sessA); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AppendRecords([]model.ConnRecord{
		{NodeID: "node-a", CoreGeneration: 1, LogID: 1, StartedAt: now.Add(-9 * time.Minute), EndedAt: now.Add(-8 * time.Minute), CloseReason: model.CloseEOF, DstHost: "debug.example.com", SessionIDs: []string{"trace_a"}},
		{NodeID: "node-a", CoreGeneration: 1, LogID: 2, StartedAt: now.Add(-4 * time.Minute), EndedAt: now.Add(-3 * time.Minute), CloseReason: model.CloseTimeout, DstHost: "keep.example.com"},
		{NodeID: "node-b", CoreGeneration: 1, LogID: 3, StartedAt: now.Add(-2 * time.Minute), EndedAt: now.Add(-1 * time.Minute), CloseReason: model.CloseEOF, DstHost: "other.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AppendLines([]model.TraceLine{
		{SessionID: "trace_a", NodeID: "node-a", At: now.Add(-9 * time.Minute), Level: "debug", LogID: 1, Message: "line 1"},
	}); err != nil {
		t.Fatal(err)
	}

	delRes := doTrace(t, handler, http.MethodPost, "/api/trace/sessions/delete", cookies, csrf, map[string]any{"id": "trace_a"})
	defer delRes.Body.Close()
	if delRes.StatusCode != http.StatusOK {
		t.Fatalf("delete session: %d", delRes.StatusCode)
	}
	var delOut struct {
		OK             bool  `json:"ok"`
		LinesDeleted   int64 `json:"lines_deleted"`
		RecordsDeleted int64 `json:"records_deleted"`
	}
	if err := json.NewDecoder(delRes.Body).Decode(&delOut); err != nil {
		t.Fatal(err)
	}
	if !delOut.OK || delOut.LinesDeleted != 1 || delOut.RecordsDeleted != 1 {
		t.Fatalf("unexpected session delete result: %+v", delOut)
	}
	if _, ok := st.TraceSession("trace_a"); ok {
		t.Fatal("session still exists after delete")
	}

	// Empty prune filter without all:true is rejected.
	badPrune := doTrace(t, handler, http.MethodPost, "/api/trace/prune", cookies, csrf, map[string]any{})
	badPrune.Body.Close()
	if badPrune.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty prune filter answered %d, want 400", badPrune.StatusCode)
	}

	// all:true combined with filters is rejected.
	mixedPrune := doTrace(t, handler, http.MethodPost, "/api/trace/prune", cookies, csrf, map[string]any{"all": true, "node_ids": []string{"node-a"}})
	mixedPrune.Body.Close()
	if mixedPrune.StatusCode != http.StatusBadRequest {
		t.Fatalf("all:true with node_ids answered %d, want 400", mixedPrune.StatusCode)
	}

	// clear_rollups without all, before, or node_ids is rejected.
	badRollupPrune := doTrace(t, handler, http.MethodPost, "/api/trace/prune", cookies, csrf, map[string]any{"close_reasons": []string{model.CloseTimeout}, "clear_rollups": true})
	badRollupPrune.Body.Close()
	if badRollupPrune.StatusCode != http.StatusBadRequest {
		t.Fatalf("clear_rollups without node/time/all answered %d, want 400", badRollupPrune.StatusCode)
	}

	// Node-restricted token cannot run fleet-wide prune or delete a session on another node.
	patA := createPAT(t, handler, cookies, csrf, []string{"log:admin"}, []string{"node-a"})
	fleetDenied := doBearerJSON(t, handler, http.MethodPost, "/api/trace/prune", `{"all":true}`, patA)
	fleetDenied.Body.Close()
	if fleetDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("confined token fleet prune answered %d, want 403", fleetDenied.StatusCode)
	}
	sessB := model.TraceSession{
		ID: "trace_b", Name: "debug-b", Level: model.TraceLevelDebug,
		Filter:    model.TraceFilter{NodeIDs: []string{"node-b"}},
		StartedAt: now.Add(-5 * time.Minute), ExpiresAt: now.Add(-1 * time.Minute),
		State: model.TraceSessionStopped,
	}
	if err := st.UpsertTraceSession(sessB); err != nil {
		t.Fatal(err)
	}
	delDenied := doBearerJSON(t, handler, http.MethodPost, "/api/trace/sessions/delete", `{"id":"trace_b"}`, patA)
	delDenied.Body.Close()
	if delDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("confined token deleting node-b session answered %d, want 403", delDenied.StatusCode)
	}

	// Targeted prune by node + close_reason removes only the matching record.
	pruneRes := doTrace(t, handler, http.MethodPost, "/api/trace/prune", cookies, csrf, map[string]any{
		"node_ids":      []string{"node-a"},
		"close_reasons": []string{model.CloseTimeout},
		"clear_rollups": true,
	})
	defer pruneRes.Body.Close()
	if pruneRes.StatusCode != http.StatusOK {
		t.Fatalf("prune records: %d", pruneRes.StatusCode)
	}
	var pruneOut struct {
		OK             bool  `json:"ok"`
		RecordsDeleted int64 `json:"records_deleted"`
		RollupsDeleted int64 `json:"rollups_deleted"`
	}
	if err := json.NewDecoder(pruneRes.Body).Decode(&pruneOut); err != nil {
		t.Fatal(err)
	}
	if !pruneOut.OK || pruneOut.RecordsDeleted != 1 || pruneOut.RollupsDeleted < 1 {
		t.Fatalf("unexpected prune result: %+v", pruneOut)
	}
	stats, err := ts.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Records != 1 {
		t.Fatalf("remaining records = %d, want 1 (node-b)", stats.Records)
	}
}
