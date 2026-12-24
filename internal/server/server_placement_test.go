package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/placement"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const placementGiB = 1 << 30

// host makes a node one that something can run on: linux, online, and with an
// agent that takes tasks.
func (f *meteredFixture) host(nodeID string, change func(*model.Node)) {
	f.t.Helper()
	n, ok := f.store.Node(nodeID)
	if !ok {
		f.t.Fatalf("no node %s", nodeID)
	}
	n.Online, n.LastSeen, n.PublicIP = true, f.clock.now(), "203.0.113.10"
	n.HostFacts = model.HostFacts{OS: "linux", InitSystem: "systemd", Arch: "amd64", CPUCores: 4}
	n.Metrics = model.Metrics{CPUPercent: 100, MemoryTotal: 8 * placementGiB, MemoryUsed: 7 * placementGiB, DiskTotal: 100 * placementGiB, DiskUsed: 10 * placementGiB, CollectedAt: f.clock.now()}
	if change != nil {
		change(&n)
	}
	if err := f.store.UpsertNode(n); err != nil {
		f.t.Fatal(err)
	}
	f.srv.agentRuntimeMu.Lock()
	defer f.srv.agentRuntimeMu.Unlock()
	if f.srv.agentRuntime == nil {
		f.srv.agentRuntime = map[string]agentRuntimeConfig{}
	}
	f.srv.agentRuntime[nodeID] = agentRuntimeConfig{AllowExec: true, ReportedAt: f.clock.now()}
}

// history writes minutes of metrics that end now.
func (f *meteredFixture) history(minutes int, sample func(minute int) map[string]float64, nodeIDs ...string) {
	f.t.Helper()
	start := f.clock.now().Add(-time.Duration(minutes) * time.Minute)
	for i := range minutes {
		var batch []metricsdb.Sample
		for _, nodeID := range nodeIDs {
			for name, v := range sample(i) {
				var g metricsdb.Gauge
				g.Observe(v)
				batch = append(batch, metricsdb.Sample{Owner: selfMonOwnerNodePrefix + nodeID, Name: name, Kind: metricsdb.KindGauge, Gauge: g})
			}
		}
		if _, err := f.db.Write(start.Add(time.Duration(i)*time.Minute), batch); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *meteredFixture) placement(token, query string) (out placement.Report, raw string) {
	f.t.Helper()
	res := doBearerJSON(f.t, f.handler, http.MethodGet, "/api/placement"+query, "", token)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		f.t.Fatalf("placement%s = %d %s %v", query, res.StatusCode, body, err)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		f.t.Fatal(err)
	}
	return out, string(body)
}

func steady(cpu, held float64) func(int) map[string]float64 {
	return func(int) map[string]float64 {
		return map[string]float64{seriesNodeCPU: cpu, seriesNodeMemAnonSwap: held, seriesNodeRx: 3 * 1024, seriesNodeTx: 1024}
	}
}

func TestPlacementRanksByWhatIsFreeForADay(t *testing.T) {
	f := newMeteredFixture(t, "node-a", "node-b", "node-c")
	for _, id := range []string{"node-a", "node-b", "node-c"} {
		f.host(id, nil)
	}
	f.host("node-c", func(n *model.Node) { n.AgentLevel = model.AgentLevelObserve })
	// node-a is idle but for a minute at 100 percent, and node-b always half busy.
	f.history(6*60, func(i int) map[string]float64 {
		out := steady(2, placementGiB)(i)
		if i == 200 {
			out[seriesNodeCPU] = 100
		}
		return out
	}, "node-a")
	token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "inventory:read"}, nil)
	got, _ := f.placement(token, "")
	if got.Window != "24h" || !got.AsOf.Equal(f.clock.now()) || len(got.Nodes) != 3 {
		t.Fatalf("report = %+v", got)
	}
	a, b, c := got.Nodes[0], got.Nodes[1], got.Nodes[2]
	if a.NodeID != "node-a" || a.Basis != "sustained_24h" || a.FreeCPUCores != 3.92 || a.FreeMem != 7*placementGiB || a.FreeDisk != 90*placementGiB || a.Excluded {
		t.Errorf("node-a = %+v", a)
	}
	if b.NodeID != "node-b" || b.Basis != "instant" || b.FreeCPUCores != 0 || b.FreeMem != placementGiB {
		t.Errorf("node-b = %+v", b)
	}
	if c.NodeID != "node-c" || !c.Excluded || c.Reason != "observe_level" {
		t.Errorf("node-c = %+v", c)
	}
	if got, _ := f.placement(token, "?window=7d&min_mem_mb=2048"); got.Nodes[0].Basis != "sustained_7d" || got.Nodes[1].Reason != "insufficient_memory" {
		t.Errorf("a week = %+v", got.Nodes)
	}

	res := doBearerJSON(t, f.handler, http.MethodGet, "/api/placement?min_cpu_cores=many", "", token)
	defer res.Body.Close()
	var refused model.APIErrorResponse
	if err := json.NewDecoder(res.Body).Decode(&refused); err != nil || res.StatusCode != http.StatusBadRequest || refused.Error.Field != "min_cpu_cores" {
		t.Errorf("a malformed value = %d %+v %v", res.StatusCode, refused, err)
	}
	if got := f.status(createPAT(t, f.handler, f.cookies, f.csrf, []string{"monitor:read"}, nil), "/api/placement"); got != http.StatusForbidden {
		t.Errorf("without node:read = %d", got)
	}
}

func TestPlacementTellsCostAndVolumeOnlyWithInventory(t *testing.T) {
	f := newMeteredFixture(t, "node-a", "node-b")
	for _, id := range []string{"node-a", "node-b"} {
		f.host(id, func(n *model.Node) { n.Geo = &model.NodeGeo{Country: "DE", Region: "Hesse"} })
		if err := f.store.UpsertMachineProfile(model.MachineProfile{ID: "m-" + id, NodeID: id, Region: "secret-" + id, PriceCents: 2400, Currency: "USD", RenewalCycle: "monthly",
			NextRenewal: time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), TrafficLimitBytes: 200 << 20, TrafficResetDay: 24}); err != nil {
			t.Fatal(err)
		}
	}
	// 4 KiB a second since midnight, which is 9 hours and half a minute ago.
	f.history(10*60, steady(2, placementGiB), "node-a")
	// The proxies of node-a counted less, and those of node-b more than its interfaces.
	for id, bytes := range map[string]int64{"node-a": 1 << 10, "node-b": 300 << 20} {
		if err := f.store.ApplyProxyUsage(store.ProxyUsageUpdate{DayNode: &store.UsageDayNode{NodeID: id, Day: store.UsageDay(f.clock.now()),
			Lines: map[string]store.UsageDayLine{"in": {Uplink: bytes / 2, Downlink: bytes / 2}}}}); err != nil {
			t.Fatal(err)
		}
	}
	owner := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "inventory:read"}, nil)
	reader := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, nil)
	confined := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "inventory:read"}, []string{"node-a"})

	full, raw := f.placement(owner, "?region=SECRET-node-a&min_traffic_gb=0.05")
	a, b := full.Nodes[0], full.Nodes[1]
	if a.NodeID != "node-a" || a.Excluded || a.Region != "secret-node-a" || a.Cost != (placement.Cost{State: "ok", MonthlyCents: 2400, Currency: "USD", NextRenewal: "2027-01-15"}) ||
		a.Traffic.State != "ok" || a.Traffic.Limit != 200<<20 || a.Traffic.ResetDay != 24 {
		t.Errorf("node-a = %s", raw)
	}
	if want := int64(200<<20 - 4096*(9*3600+30)); a.Traffic.Left == nil || (*a.Traffic.Left-want)*(*a.Traffic.Left-want) > (4096*60)*(4096*60) {
		t.Errorf("node-a has %v left, want about %d", a.Traffic.Left, want)
	}
	if !slices.Equal(b.Reasons, []string{"region_mismatch", "insufficient_traffic"}) || b.Traffic.Left == nil || *b.Traffic.Left != 0 {
		t.Errorf("node-b = %+v", b)
	}

	// Without the scope the region an operator entered cannot be guessed either.
	for _, query := range []string{"", "?region=secret-node-a", "?region=hesse&min_traffic_gb=1"} {
		got, raw := f.placement(reader, query)
		if strings.Contains(raw, "secret") || strings.Contains(raw, "2400") || strings.Contains(raw, "2027") {
			t.Errorf("%s tells %s", query, raw)
		}
		for _, row := range got.Nodes {
			refused := row.Cost == placement.Cost{State: "refused", Scope: "inventory:read"} && row.Traffic == placement.Traffic{State: "refused", Scope: "inventory:read"}
			want := map[string][]string{"": nil, "?region=secret-node-a": {"region_mismatch"}, "?region=hesse&min_traffic_gb=1": {"traffic_unknown"}}[query]
			if !refused || row.Region != "Hesse" || !slices.Equal(row.Reasons, want) {
				t.Errorf("%s: %+v", query, row)
			}
		}
	}
	if got, raw := f.placement(confined, ""); len(got.Nodes) != 1 || strings.Contains(raw, "node-b") {
		t.Errorf("a confined token gets %s", raw)
	}
}

// Nothing is told from the history of a node that withholds its metrics now, and
// a server without history goes by the last heartbeat.
func TestPlacementWithoutHistory(t *testing.T) {
	f := newMeteredFixture(t, "node-a")
	f.host("node-a", nil)
	level := func(withheld ...string) {
		t.Helper()
		if err := f.store.SetNodeAgentLevel("node-a", model.AgentLevelReport{Level: model.AgentLevelOpen, Withheld: withheld}, f.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	level(model.AgentWithheldMetrics)
	f.history(60, steady(2, placementGiB), "node-a")
	if err := f.store.UpsertMachineProfile(model.MachineProfile{ID: "m", NodeID: "node-a", TrafficLimitBytes: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "inventory:read"}, nil)
	got, _ := f.placement(token, "")
	if row := got.Nodes[0]; row.Basis != "instant" || row.FreeMem != 0 || !slices.Equal(row.Reasons, []string{"metrics_withheld", "metrics_missing"}) || row.Traffic.State != "not_known" {
		t.Errorf("row = %+v", row)
	}
	level()
	f.host("node-a", nil)
	f.srv.selfmon = nil
	got, _ = f.placement(token, "")
	if row := got.Nodes[0]; row.Basis != "instant" || row.FreeMem != placementGiB || row.Excluded || row.Traffic.State != "not_known" {
		t.Errorf("row = %+v", row)
	}
}

// BenchmarkPlacement is the poll of the console, every 30 seconds: 44 nodes with
// two days of history by the minute and a monthly volume.
func BenchmarkPlacement(b *testing.B) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	st, err := store.Open("")
	if err != nil {
		b.Fatal(err)
	}
	db, err := metricsdb.Open(filepath.Join(b.TempDir(), "metrics.db"), metricsdb.Options{Now: clock})
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	srv, err := New(Options{Store: st, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Now: clock, Logger: log.New(io.Discard, "", 0), SelfMonitor: SelfMonitorOptions{DB: db}})
	if err != nil {
		b.Fatal(err)
	}
	names := []string{seriesNodeCPU, seriesNodeMem, seriesNodeMemAnonSwap, seriesNodeDisk, seriesNodeLoad1, seriesNodeRx, seriesNodeTx, seriesNodeBeatGap}
	var batch []metricsdb.Sample
	for i := range 44 {
		id := fmt.Sprintf("node-%02d", i)
		if err := st.UpsertNode(model.Node{ID: id, Name: id, Metrics: model.Metrics{MemoryTotal: 8 * placementGiB, CollectedAt: now}}); err != nil {
			b.Fatal(err)
		}
		if err := st.UpsertMachineProfile(model.MachineProfile{ID: "m-" + id, NodeID: id, TrafficLimitBytes: 1 << 40, TrafficResetDay: 23}); err != nil {
			b.Fatal(err)
		}
		for _, name := range names {
			g := metricsdb.Gauge{}
			g.Observe(float64(i))
			batch = append(batch, metricsdb.Sample{Owner: selfMonOwnerNodePrefix + id, Name: name, Kind: metricsdb.KindGauge, Gauge: g})
		}
	}
	for minute := 2 * 24 * 60; minute > 0; minute-- {
		if _, err := db.Write(now.Add(-time.Duration(minute)*time.Minute), batch); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		answer(b, srv.handlePlacement, "/api/placement")
	}
}
