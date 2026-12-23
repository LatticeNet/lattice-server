package server

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// evidenceFixture is a node with every kind of report in, each of them saying
// that something is broken where it can say so.
func newEvidenceFixture(t *testing.T) *levelFixture {
	t.Helper()
	clock := newWallClock()
	gs, err := graph.Open(filepath.Join(t.TempDir(), "graph.db"), clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gs.Close() })
	f := newLevelFixtureWith(t, clock, gs)
	if err := f.st.UpsertMonitor(model.Monitor{ID: "mon-a", Name: "a", Type: model.MonitorTypeTCP, Target: "192.0.2.1:443", IntervalSec: 60, Enabled: true, NodeIDs: []string{"node-a"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: "node-a", Managed: true, AppliedTableSHA: strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *levelFixture) reportEverything(t *testing.T) {
	t.Helper()
	now := f.srv.now()
	hello := openHello()
	hello["beacon"] = map[string]any{"responder": true, "state": model.BeaconAgentListening}
	f.report(t, "/api/agent/hello", hello)
	f.report(t, "/api/agent/metrics", map[string]any{
		"version": "0.3.13", "public_ip": levelNodeAddress, "beacon": hello["beacon"],
		"metrics":         map[string]any{"cpu_percent": 7, "collected_at": now},
		"agent_runtime":   map[string]any{"allow_terminal": true, "allow_exec": true, "singbox_discover": true},
		"loop_health":     map[string]any{"started_at": now.Add(-time.Hour), "cycle_completed_at": now, "steps": map[string]any{}},
		"trace_collector": map[string]any{"state": model.CollectorStreamFailing},
		"prefetch":        map[string]any{"approval_id": "approval-1", "sha256": fmt.Sprintf("%064d", 1), "bytes": 1, "size": 2, "state": model.AgentPrefetchFetching},
	})
	f.reportDown(t)
	f.report(t, "/api/agent/guard-reality", map[string]any{"reality": map[string]any{"managed_sha": strings.Repeat("a", 64), "nft_version": "1.0", "collected_at": now}})
	f.reportFailure(t)
	f.report(t, "/api/agent/proxy-usage", map[string]any{"snapshot": map[string]any{
		"at": now, "core_uptime_sec": 5, "user_bytes": map[string]any{}, "collector_source": "singbox-stats",
		"collector_status": "error", "collector_error": "refused", "collector_checked_at": now}})
	id := "service:node-a/systemd/app.service"
	f.report(t, "/api/agent/facts", map[string]any{"collector": "units", "schema": model.GraphSchemaV1, "hash": "h1", "ttl_sec": 300,
		"entities": []model.GraphEntity{{ID: id, Kind: "service", Name: "app.service", Labels: map[string]string{"supervisor": "systemd", "unit": "app.service"}}},
		"edges":    []model.GraphEdge{{From: id, To: "node:node-a", Rel: "runs_on"}},
		"facts":    []model.GraphFact{{Entity: id, Key: "service.state", Value: []byte(`{"active":"failed","sub":"failed"}`)}}})
}

func (f *levelFixture) reportDown(t *testing.T) {
	t.Helper()
	f.report(t, "/api/agent/singbox-inventory", map[string]any{"inventory": map[string]any{"status": "ok",
		"nodes":   []map[string]any{{"name": "line", "protocol": "vless", "port": "443"}},
		"runtime": map[string]any{"running": false, "active_state": "failed", "probed_at": f.srv.now()}}})
}

func (f *levelFixture) reportFailure(t *testing.T) {
	t.Helper()
	f.report(t, "/api/agent/monitor-result", map[string]any{"result": map[string]any{"monitor_id": "mon-a", "at": f.srv.now(), "success": false, "error": "refused"}})
}

// level sends the smallest hello and heartbeat an agent of that level can send.
func (f *levelFixture) level(t *testing.T, level string) {
	t.Helper()
	f.clock.advance(2 * time.Second)
	f.report(t, "/api/agent/hello", map[string]any{"version": "0.4.0", "level": level})
	f.report(t, "/api/agent/metrics", map[string]any{"version": "0.4.0", "level": level})
}

func (f *levelFixture) usageCollector() string {
	_, _, _, collectors, _ := f.srv.buildUsage()
	for _, c := range collectors {
		if c.NodeID == "node-a" {
			return c.Status
		}
	}
	return ""
}

// inUse says, for each name a node can withhold, whether the server still
// answers from the node's last report of it. A nil entry has a reason beside it.
func (f *levelFixture) inUse() map[string]func() bool {
	node := func() model.Node { n, _ := f.st.Node("node-a"); return n }
	return map[string]func() bool{
		// Settings and orders: the node reports nothing about them, and what
		// tasks and logins left behind is history with its own time.
		model.AgentWithheldDebug: nil, model.AgentWithheldFallbacks: nil, model.AgentWithheldIPResolvers: nil,
		model.AgentWithheldIPScript: nil, model.AgentWithheldLogSources: nil, model.AgentWithheldTasks: nil,
		model.AgentWithheldLogins: nil,

		model.AgentWithheldAddresses: func() bool { return node().PublicIP != "" },
		model.AgentWithheldBeacon:    func() bool { return f.srv.beaconFactsOf(node()) != nil },
		model.AgentWithheldConfig: func() bool {
			return f.srv.agentLoopHealthViewFor("node-a", f.srv.now()) != nil || f.srv.agentRuntimeSnapshot("node-a") != nil
		},
		model.AgentWithheldGuardReality: func() bool { return f.srv.guardRealityForLint("node-a") != nil },
		model.AgentWithheldHostFacts:    func() bool { return node().HostFacts.KernelVersion != "" },
		model.AgentWithheldHostname:     func() bool { return node().HostFacts.Hostname != "" },
		model.AgentWithheldInventory: func() bool {
			_, known := f.srv.singBoxInventory("node-a")
			state, _, _ := f.srv.singBoxServiceState("node-a")
			return known || state != serviceStateUnknown || len(f.srv.singBoxDownNodes()) > 0 || len(f.srv.liveSingBoxInventories(f.srv.now())) > 0
		},
		model.AgentWithheldMetrics: func() bool { return node().Metrics.CPUPercent != 0 },
		model.AgentWithheldMonitors: func() bool {
			latest, err := f.st.LatestMonitorResults()
			return err != nil || len(latest["mon-a"]) > 0
		},
		model.AgentWithheldPrefetch: func() bool { return len(f.srv.agentPrefetch.records) > 0 },
		model.AgentWithheldServices: func() bool {
			roster, err := services.Roster(context.Background(), f.srv.serviceHost(), func(string) bool { return true })
			return err != nil || len(roster) > 0
		},
		model.AgentWithheldTerminal: func() bool { return f.srv.sshGuardNodeReality("node-a").TerminalAvailable },
		model.AgentWithheldTrace: func() bool {
			return f.srv.traceCollectorViewFor(node(), traceCaptureCoverage{}, f.srv.now()) != nil
		},
		model.AgentWithheldUsage: func() bool { return f.usageCollector() == usageCollectorStateError },
	}
}

func TestNothingWithheldIsAnsweredFromTheReportBefore(t *testing.T) {
	f := newEvidenceFixture(t)
	probes := f.inUse()
	for _, name := range model.AgentWithheldAt(model.AgentLevelPrivate) {
		if _, ok := probes[name]; !ok {
			t.Errorf("%s: nobody decided what becomes of its last report", name)
		}
	}
	check := func(when string, want bool, except ...string) {
		t.Helper()
		for name, probe := range probes {
			if probe != nil && !slices.Contains(except, name) && probe() != want {
				t.Errorf("%s: %s in use = %v, want %v", when, name, !want, want)
			}
		}
	}
	f.reportEverything(t)
	check("open", true)
	f.level(t, model.AgentLevelPrivate)
	check("private", false)
	if got := f.usageCollector(); got != usageCollectorStateWithheld {
		t.Errorf("usage collector of a private node: %q", got)
	}
	// Open again, and nothing but a heartbeat has arrived: what was said
	// before is still not evidence. The address comes with any request.
	f.level(t, model.AgentLevelOpen)
	check("open again", false, model.AgentWithheldAddresses)
	f.clock.advance(time.Second)
	f.reportEverything(t)
	check("reported again", true)
}

func TestObserveKeepsWhatItStillReports(t *testing.T) {
	f := newEvidenceFixture(t)
	f.reportEverything(t)
	f.level(t, model.AgentLevelObserve)
	for name, probe := range f.inUse() {
		withheld := slices.Contains(model.AgentWithheldAt(model.AgentLevelObserve), name)
		if probe != nil && name != model.AgentWithheldMetrics && probe() == withheld {
			t.Errorf("%s in use = %v on an observe node", name, withheld)
		}
	}
}

func TestLoopHealthFromBeforeDoesNotDegradeAPrivateNode(t *testing.T) {
	f := newEvidenceFixture(t)
	f.reportEverything(t)
	f.level(t, model.AgentLevelPrivate)
	clock := f.clock
	clock.advance(3 * time.Minute)
	n, _ := f.st.Node("node-a")
	if got := f.srv.nodeStatusFor(n, f.srv.now()); got.Status != NodeStatusOnline {
		t.Fatalf("status %s: %s", got.Status, got.Reason)
	}
}

func TestPendingIncidentsEndWithTheirEvidence(t *testing.T) {
	f := newEvidenceFixture(t)
	f.reportEverything(t)
	if got := f.srv.pendingIncidents(f.srv.now()); len(got) < 2 {
		t.Fatalf("one failure and a core that is down leave %+v pending", got)
	}
	f.level(t, model.AgentLevelPrivate)
	if got := f.srv.pendingIncidents(f.srv.now()); len(got) != 0 {
		t.Fatalf("pending on a private node: %+v", got)
	}
	f.level(t, model.AgentLevelOpen)
	if got := f.srv.pendingIncidents(f.srv.now()); len(got) != 0 {
		t.Fatalf("pending from before: %+v", got)
	}
}

// A run of failures does not go on over the time a node withheld its checks: it
// would open too early, or never again when it had opened before.
func TestAFailureRunStartsAgainAfterWithholding(t *testing.T) {
	f := newEvidenceFixture(t)
	clock := f.clock
	fail := func(times int) {
		for range times {
			clock.advance(time.Second)
			f.reportFailure(t)
		}
	}
	open := func() bool {
		f.srv.evaluateIncidents(f.srv.now())
		_, ok := f.st.ActiveIncident(incidentKey(EventMonitorDown, "node-a", "mon-a", ""))
		return ok
	}
	f.report(t, "/api/agent/hello", openHello())
	fail(1)
	f.level(t, model.AgentLevelPrivate)
	f.level(t, model.AgentLevelOpen)
	if fail(1); open() {
		t.Fatal("one failure after the node came back opened an incident")
	}
	if fail(2); !open() {
		t.Fatal("a check that keeps failing opened no incident")
	}
	f.level(t, model.AgentLevelPrivate)
	if open() {
		t.Fatal("the incident stayed open on a private node")
	}
	f.level(t, model.AgentLevelOpen)
	if fail(3); !open() {
		t.Fatal("a check that still fails after the node came back opened no incident")
	}
}

func TestFirewallDriftOfAWithholdingNode(t *testing.T) {
	f := newEvidenceFixture(t)
	f.reportEverything(t)
	p := principal{Principal: rbac.Principal{ActorID: "op", Scopes: []string{"*"}}}
	drift := func() []string {
		n, _ := f.st.Node("node-a")
		view := f.srv.nodeNetworkFor(p, n, false)
		return []string{view.Inbound.DriftState, view.Tables[0].DriftState, f.srv.guardRealitySummaryForNode("node-a", "", f.srv.now()).DriftState}
	}
	want := func(state string) {
		t.Helper()
		if got := drift(); !slices.Equal(got, []string{state, state, state}) {
			t.Fatalf("drift %v, want %s everywhere", got, state)
		}
	}
	want(netGuardDriftDetected)
	f.level(t, model.AgentLevelPrivate)
	want(netGuardDriftWithheld)
	if got := f.srv.dnsExternalDrift(model.DNSDeployment{NodeID: "node-a"}, f.srv.now()); got.Status != dnsDriftWithheld {
		t.Fatalf("dns drift %+v", got)
	}
	f.level(t, model.AgentLevelOpen)
	want(netGuardDriftUnknown)
}

func TestSubscriptionKeepsALineOfANodeThatBecamePrivate(t *testing.T) {
	f := newEvidenceFixture(t)
	f.reportEverything(t)
	if f.srv.singBoxDownNodes()["node-a"] != serviceStateDown {
		t.Fatal("a core reported down is not left out")
	}
	f.level(t, model.AgentLevelPrivate)
	if got := f.srv.singBoxDownNodes(); len(got) != 0 {
		t.Fatalf("left out by a report from before: %v", got)
	}
	// Reported down after the return: left out again, as a new episode.
	f.level(t, model.AgentLevelOpen)
	f.clock.advance(time.Second)
	back := f.srv.now()
	f.reportDown(t)
	rec, ok := f.st.SingBoxLivenessRecord("node-a")
	if !ok || f.srv.singBoxDownNodes()["node-a"] != serviceStateDown || rec.ProblemSince.Before(back) {
		t.Fatalf("after the return: %+v", rec)
	}
}
