package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

type levelFixture struct {
	srv     *Server
	clock   *testClock
	st      *store.Store
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
	token   string
}

const levelNodeAddress = "93.184.216.34"

func newLevelFixture(t *testing.T) *levelFixture {
	t.Helper()
	return newLevelFixtureWith(t, newWallClock(), nil)
}

func newLevelFixtureWith(t *testing.T, clock *testClock, gs *graph.Store) *levelFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &levelFixture{st: st, clock: clock}
	if f.srv, err = newClockedServer(t, Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Now: clock.now, Logger: log.New(io.Discard, "", 0)}); err != nil {
		t.Fatal(err)
	}
	f.handler = f.srv.Handler()
	f.cookies, f.csrf = loginSession(t, f.handler)
	f.token = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, "node-a", "Node A")
	return f
}

// report posts as the node, from its own address.
func (f *levelFixture) report(t *testing.T, path string, body map[string]any) {
	t.Helper()
	body["node_id"] = "node-a"
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(mustJSON(t, body))))
	req.RemoteAddr = levelNodeAddress + ":4000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	if rec := serveReq(f.handler, req); rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
}

func (f *levelFixture) node(t *testing.T) (model.Node, nodeView) {
	t.Helper()
	res := doJSON(t, f.handler, http.MethodGet, "/api/nodes", "", f.cookies, "")
	views := decodeBody[[]nodeView](t, res)
	n, _ := f.st.Node("node-a")
	return n, views[0]
}

func openHello() map[string]any {
	return map[string]any{
		"version": "0.3.13", "public_ip": levelNodeAddress, "internal_ip": "10.0.0.5",
		"host_facts": map[string]any{"os": "darwin", "hostname": "laptop", "kernel_version": "27"},
	}
}

func TestAgentOlderThanLevelsReportsAsBefore(t *testing.T) {
	f := newLevelFixture(t)
	f.report(t, "/api/agent/hello", openHello())
	f.report(t, "/api/agent/metrics", map[string]any{"version": "0.3.13", "metrics": map[string]any{"cpu_percent": 7}})
	n, view := f.node(t)
	if n.PublicIP != levelNodeAddress || n.InternalIP != "10.0.0.5" || n.HostFacts.Hostname != "laptop" || n.Metrics.CPUPercent != 7 {
		t.Fatalf("node %+v", n)
	}
	if view.AgentLevel != "" || len(view.AgentWithheld) != 0 || len(view.WithheldUnaccepted) != 0 {
		t.Fatalf("view %+v", view.agentLevelView)
	}
	f.srv.evaluateAgentLevels(f.srv.now())
	if len(f.st.ActiveIncidents()) != 0 {
		t.Fatalf("incidents %+v", f.st.ActiveIncidents())
	}
}

func TestPrivateNodeLeavesNoAddressBehind(t *testing.T) {
	f := newLevelFixture(t)
	f.report(t, "/api/agent/hello", openHello())
	n, _ := f.st.Node("node-a")
	n.Geo = &model.NodeGeo{Source: "auto", Country: "DE", IP: levelNodeAddress}
	if err := f.st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetBeaconEgress("node-a", levelNodeAddress); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range f.st.AuditEvents() {
		seen[ev.ID] = true
	}

	// A node that lies about it is held to its level as well.
	hello := openHello()
	hello["level"] = "private"
	f.report(t, "/api/agent/hello", hello)
	beat := openHello()
	beat["level"], beat["metrics"] = "private", map[string]any{"cpu_percent": 7}
	f.report(t, "/api/agent/metrics", beat)
	f.report(t, "/api/agent/event", map[string]any{"kind": "note", "message": "m"})

	n, view := f.node(t)
	raw, _ := json.Marshal(n)
	if strings.Contains(string(raw), levelNodeAddress) || strings.Contains(string(raw), "10.0.0.5") || strings.Contains(string(raw), "laptop") || n.Geo != nil {
		t.Fatalf("stored on a private node: %s", raw)
	}
	if f.st.BeaconEgress("node-a") != "" {
		t.Fatal("the egress address stayed")
	}
	if n.HostFacts.OS != "darwin" || n.AgentVersion != "0.3.13" || n.Metrics.CPUPercent != 0 || !n.Online {
		t.Fatalf("a private node still tells its version and OS family: %+v", n)
	}
	if view.AgentLevel != "private" || !slices.Equal(view.AgentWithheld, model.AgentWithheldAt("private")) || view.Status != NodeStatusOnline {
		t.Fatalf("view level %q status %q withheld %v", view.AgentLevel, view.Status, view.AgentWithheld)
	}
	audited := 0
	for _, ev := range f.st.AuditEvents() {
		if seen[ev.ID] || ev.NodeID != "node-a" {
			continue
		}
		audited++
		if ev.Metadata["source_ip"] != "" {
			t.Errorf("%s recorded the source address %s", ev.Action, ev.Metadata["source_ip"])
		}
	}
	if audited == 0 {
		t.Fatal("the event was not audited, so this proves nothing about addresses")
	}

	// Back to open: everything is reported again.
	f.report(t, "/api/agent/hello", openHello())
	if n, _ := f.st.Node("node-a"); n.PublicIP != levelNodeAddress || n.AgentLevel != "" {
		t.Fatalf("after going back: %+v", n)
	}
}

func TestPrivateNodeIsOfflineOnlyAfterMissedHeartbeats(t *testing.T) {
	f := newLevelFixture(t)
	f.report(t, "/api/agent/metrics", map[string]any{"level": "private", "version": "0.4.0"})
	clock := f.clock
	at := func(age time.Duration) string {
		n, _ := f.st.Node("node-a")
		clock.set(n.LastSeen.Add(age))
		if _, err := f.st.MarkStaleNodesOffline(nodeOfflineThreshold, f.srv.now(), "test"); err != nil {
			t.Fatal(err)
		}
		n, _ = f.st.Node("node-a")
		return f.srv.nodeStatusFor(n, f.srv.now()).Status
	}
	if got := at(model.AgentPrivateHeartbeat + time.Minute); got != NodeStatusOnline {
		t.Fatalf("one heartbeat late: %s", got)
	}
	if got := at(3 * model.AgentPrivateHeartbeat); got != NodeStatusOffline {
		t.Fatalf("after two missed heartbeats: %s", got)
	}
}

func TestWithholdingMoreRaisesPolicyChangedUntilAccepted(t *testing.T) {
	f := newLevelFixture(t)
	now := f.srv.now()
	active := func() []store.Incident {
		f.srv.evaluateAgentLevels(now)
		return f.st.ActiveIncidents()
	}
	accept := func(withheld []string) *http.Response {
		return doJSON(t, f.handler, http.MethodPost, "/api/nodes/agent-level/accept",
			string(mustJSON(t, map[string]any{"node_id": "node-a", "withheld": withheld})), f.cookies, f.csrf)
	}
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": "observe"})
	got := active()
	if len(got) != 1 || got[0].Kind != EventPolicyChanged || got[0].Severity != incidentSeverityWarning || !strings.Contains(got[0].Detail, "terminal") {
		t.Fatalf("incidents %+v", got)
	}
	res := accept(model.AgentWithheldAt("observe"))
	view := decodeBody[nodeView](t, res)
	if res.StatusCode != http.StatusOK || len(view.WithheldUnaccepted) != 0 {
		t.Fatalf("accept: %d %+v", res.StatusCode, view.agentLevelView)
	}
	if got := active(); len(got) != 0 {
		t.Fatalf("after accepting: %+v", got)
	}
	// Less than accepted is no news; more is.
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": "open"})
	if got := active(); len(got) != 0 {
		t.Fatalf("reporting more raised %+v", got)
	}
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": "private"})
	if got := active(); len(got) != 1 {
		t.Fatalf("private after observe: %+v", got)
	}
	// Accepting the list the operator saw before does not cover the rest.
	stale := accept(model.AgentWithheldAt("observe"))
	defer stale.Body.Close()
	if stale.StatusCode != http.StatusConflict {
		t.Fatalf("a stale acceptance: %d, want 409", stale.StatusCode)
	}
}

func TestWithheldItemsAreNotJudged(t *testing.T) {
	f := newLevelFixture(t)
	now := f.srv.now()
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0"})
	for kind := range incidentEvidence {
		f.srv.openIncident(incidentSignal{kind: kind, nodeID: "node-a", subject: "Node A", since: now, msg: incidentMessage{title: kind, detail: kind, line: kind}}, now)
	}
	// Monitor incidents need their monitor; every other kind is open now.
	f.srv.evaluateIncidents(now)
	if len(f.st.ActiveIncidents()) < len(incidentEvidence)-2 {
		t.Fatalf("only %d incidents are open", len(f.st.ActiveIncidents()))
	}
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": "private"})
	f.srv.evaluateIncidents(now)
	if got := f.st.ActiveIncidents(); len(got) != 0 {
		t.Fatalf("still open on a private node: %+v", got)
	}
	n, _ := f.st.Node("node-a")
	if reason := monitorProbeGate(n, model.Monitor{Type: model.MonitorTypeTCP}); reason != pathReasonSourceWithheld {
		t.Fatalf("a private node would be handed a check: %q", reason)
	}
	summary := f.srv.guardRealitySummaryForNode("node-a", "Node A", now)
	if summary.DriftState != netGuardDriftWithheld || summary.SnapshotStatus != netGuardDriftWithheld {
		t.Fatalf("firewall summary %+v", summary)
	}
}

func TestAcceptedAgentLevelFollowsTheNode(t *testing.T) {
	f := newLevelFixture(t)
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": "observe"})
	res := doJSON(t, f.handler, http.MethodPost, "/api/nodes/agent-level/accept", string(mustJSON(t, map[string]any{"node_id": "node-a", "withheld": model.AgentWithheldAt("observe")})), f.cookies, f.csrf)
	res.Body.Close()
	const newID = "node_0123456789abcdef0123456789abcdef"
	if _, err := f.st.RekeyNode("node-a", newID); err != nil {
		t.Fatal(err)
	}
	if accepted, ok := f.st.AcceptedAgentLevel(newID); !ok || len(accepted.Withheld) == 0 {
		t.Fatalf("the new id lost the acceptance: %+v", accepted)
	}
	if _, _, err := f.st.DeleteNode(newID); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.st.AcceptedAgentLevel(newID); ok {
		t.Fatal("the acceptance outlived its node")
	}
}
