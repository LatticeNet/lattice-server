package placement

import (
	"errors"
	"math"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
)

const gib = 1 << 30

// roomy is a node on which anything can run, with 8 GiB and 4 cores of which a
// quarter is in use.
func roomy(id string) Machine {
	left := int64(500 * gib)
	return Machine{
		Node: model.Node{
			ID: id, Name: "name-" + id, Online: true, PublicIP: "203.0.113.7", WireGuardIP: "10.66.0.7", Geo: &model.NodeGeo{Country: "DE", Region: "Hesse"},
			HostFacts: model.HostFacts{OS: "linux", InitSystem: "systemd", Arch: "amd64", CPUCores: 4},
			Metrics:   model.Metrics{MemoryTotal: 8 * gib, DiskTotal: 100 * gib, DiskUsed: 40 * gib, CollectedAt: time.Unix(1, 0)},
		},
		RunsTasks: true, Load: Load{Basis: "sustained_24h", CPUPercent: 25, MemBytes: 2 * gib},
		Region: "eu-central", Traffic: Traffic{State: StateOK, Left: &left}, Cost: Cost{State: StateNone},
	}
}

func TestEveryReasonAndItsOrder(t *testing.T) {
	change := func(f func(*Machine)) Machine { m := roomy("n"); f(&m); return m }
	all := []struct {
		reason string
		m      Machine
		q      Query
	}{
		{ReasonDisabled, change(func(m *Machine) { m.Node.Disabled = true }), Query{}},
		{ReasonDisabled, change(func(m *Machine) { m.Node.Lifecycle = model.NodeLifecycleDraining }), Query{}},
		{ReasonPrivateLevel, change(func(m *Machine) { m.Node.AgentLevel = model.AgentLevelPrivate }), Query{}},
		{ReasonObserveLevel, change(func(m *Machine) { m.Node.AgentLevel = model.AgentLevelObserve }), Query{}},
		{ReasonFrozen, change(func(m *Machine) { m.Node.AgentFrozen = true }), Query{}},
		{ReasonOffline, change(func(m *Machine) { m.Node.Online = false }), Query{}},
		{ReasonNoExec, change(func(m *Machine) { m.RunsTasks = false }), Query{}},
		{ReasonUnsupportedOS, change(func(m *Machine) { m.Node.HostFacts.OS = "darwin" }), Query{}},
		{ReasonUnsupportedOS, change(func(m *Machine) { m.Node.HostFacts.InitSystem = "procd" }), Query{}},
		{ReasonMetricsWithheld, change(func(m *Machine) { m.Node.AgentWithheld = []string{model.AgentWithheldMetrics} }), Query{}},
		{ReasonMetricsMissing, change(func(m *Machine) { m.Node.HostFacts.CPUCores = 0 }), Query{}},
		{ReasonMetricsMissing, change(func(m *Machine) { m.Node.Metrics.CollectedAt = time.Time{} }), Query{}},
		{ReasonArch, roomy("n"), Query{Arch: "arm64"}},
		{ReasonRegion, roomy("n"), Query{Region: "ap-northeast"}},
		{ReasonReachability, roomy("n"), Query{Reachability: []string{"wireguard", "public_v6"}}},
		{ReasonMemory, roomy("n"), Query{MinMemMB: 6*1024 + 1}},
		{ReasonCPU, roomy("n"), Query{MinCPUCores: 3.01}},
		{ReasonDisk, roomy("n"), Query{MinDiskGB: 60.1}},
		{ReasonTrafficUnknown, change(func(m *Machine) { m.Traffic = Traffic{State: StateNone} }), Query{MinTrafficGB: 1}},
		{ReasonInsufficientTraffic, roomy("n"), Query{MinTrafficGB: 501}},
	}
	for _, tc := range all {
		row := Rank(tc.q, time.Time{}, []Machine{tc.m}).Nodes[0]
		if !row.Excluded || row.Reason != tc.reason || !slices.Equal(row.Reasons, []string{tc.reason}) {
			t.Errorf("%s: %q %q", tc.reason, row.Reason, row.Reasons)
		}
	}
	fits := Query{MinMemMB: 6 * 1024, MinCPUCores: 3, MinDiskGB: 60, MinTrafficGB: 500, Arch: "amd64", Region: "EU-Central", Reachability: []string{"public_v4", "direct", "wireguard"}}
	for _, region := range []string{"EU-Central", "hesse", "de"} {
		fits.Region = region
		if row := Rank(fits, time.Time{}, []Machine{roomy("n")}).Nodes[0]; row.Excluded || row.Reasons != nil || row.FreeCPUCores != 3 || row.FreeMem != 6*gib || row.FreeDisk != 60*gib {
			t.Errorf("what fits exactly: %+v", row)
		}
	}

	// One with everything wrong has all reasons, in the documented order.
	worst := Machine{Node: model.Node{Disabled: true, AgentLevel: model.AgentLevelPrivate, AgentFrozen: true, AgentWithheld: []string{model.AgentWithheldMetrics}}, Traffic: Traffic{State: StateRefused}}
	got := Rank(Query{MinMemMB: 1, MinCPUCores: 1, MinDiskGB: 1, MinTrafficGB: 1, Arch: "a", Region: "r", Reachability: []string{"direct"}}, time.Time{}, []Machine{worst}).Nodes[0]
	want := []string{"disabled", "private_level", "frozen", "offline", "no_exec", "unsupported_os", "metrics_withheld", "metrics_missing",
		"arch_mismatch", "region_mismatch", "reachability_mismatch", "insufficient_memory", "insufficient_cpu", "insufficient_disk", "traffic_unknown"}
	if !slices.Equal(got.Reasons, want) {
		t.Errorf("reasons = %q\nwant      %q", got.Reasons, want)
	}
}

func TestTheOrderOfTheRanking(t *testing.T) {
	with := func(id string, f func(*Machine)) Machine { m := roomy(id); f(&m); return m }
	free := func(memGiB uint64) func(*Machine) { return func(m *Machine) { m.Load.MemBytes = (8 - memGiB) * gib } }
	machines := []Machine{
		with("blocked-large", func(m *Machine) { m.Node.Online = false; free(8)(m) }),
		with("small-arm", func(m *Machine) { m.Node.HostFacts.Arch = "arm64"; free(1)(m) }),
		with("large-arm", func(m *Machine) { m.Node.HostFacts.Arch = "arm64"; free(7)(m) }),
		with("b", free(5)), with("a", free(5)),
		with("more-disk", func(m *Machine) { free(5)(m); m.Node.Metrics.DiskUsed = 0 }),
		with("more-cpu", func(m *Machine) { free(5)(m); m.Load.CPUPercent = 0 }),
		with("most-memory", free(6)),
		with("blocked-arm", func(m *Machine) { m.Node.AgentFrozen = true; m.Node.HostFacts.Arch = "arm64"; free(1)(m) }),
	}
	var got []string
	for _, row := range Rank(Query{Arch: "amd64"}, time.Time{}, machines).Nodes {
		got = append(got, row.NodeID)
	}
	want := []string{"most-memory", "more-cpu", "more-disk", "a", "b", "large-arm", "small-arm", "blocked-large", "blocked-arm"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %q\nwant    %q", got, want)
	}
}

func TestReachability(t *testing.T) {
	nat := []model.PortForwardingRule{{ID: "ssh", Protocol: "tcp", ExternalPort: 20022, InternalPort: 22}}
	for name, tc := range map[string]struct {
		node model.Node
		want Reachability
	}{
		"nothing is known":        {model.Node{}, Reachability{}},
		"nobody stated anything":  {model.Node{PublicIP: "203.0.113.7", PublicIPv6: "2001:db8::7"}, Reachability{Mode: "direct", PublicV4: true, PublicV6: true}},
		"behind a NAT with ports": {model.Node{PublicIP: "203.0.113.7", PublicIPv6: "2001:db8::7", Reachability: &model.NodeReachability{Mode: "nat_port_mapped", PortForwardings: nat}}, Reachability{Mode: "nat_port_mapped", PublicV6: true, PortForward: true}},
		"behind one without":      {model.Node{PublicIP: "203.0.113.7", PublicIPv6: "2001:db8::7", WireGuardIP: "10.66.0.7", Reachability: &model.NodeReachability{Mode: "cgnat_cellular"}}, Reachability{Mode: "cgnat_cellular", WireGuard: true}},
	} {
		if got := reachabilityOf(tc.node); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestParseQuery(t *testing.T) {
	parse := func(raw string) (Query, error) {
		values, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ParseQuery(values)
	}
	if q, err := parse("min_mem_mb="); err != nil || !reflect.DeepEqual(q, Query{Window: "24h"}) {
		t.Errorf("nothing asked: %+v %v", q, err)
	}
	q, err := parse("min_mem_mb=2048&min_cpu_cores=1.5&min_disk_gb=20&min_traffic_gb=100&arch=arm64&region=eu&reachability=public_v4,wireguard&window=7d")
	if want := (Query{2048, 1.5, 20, 100, "arm64", "eu", []string{"public_v4", "wireguard"}, "7d"}); err != nil || !reflect.DeepEqual(q, want) {
		t.Errorf("query = %+v %v", q, err)
	}
	for raw, field := range map[string]string{
		"min_mem_mb=1.5": "min_mem_mb", "min_mem_mb=-1": "min_mem_mb", "min_mem_mb=2GB": "min_mem_mb", "min_mem_mb=99999999999999999999": "min_mem_mb",
		"min_cpu_cores=-0.5": "min_cpu_cores", "min_cpu_cores=NaN": "min_cpu_cores", "min_disk_gb=Inf": "min_disk_gb", "min_traffic_gb=x": "min_traffic_gb",
		"reachability=direct,": "reachability", "reachability=ipv4": "reachability", "window=30d": "window",
	} {
		var bad *QueryError
		if _, err := parse(raw); !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func buckets(step time.Duration, values ...float64) (out []metricsdb.TimedPoint) {
	for i, v := range values {
		var g metricsdb.Gauge
		g.Observe(v)
		out = append(out, metricsdb.TimedPoint{At: time.Unix(0, 0).UTC().Add(time.Duration(i) * step), Point: metricsdb.Point{Kind: metricsdb.KindGauge, Gauge: g}})
	}
	return out
}

func TestTheLoadOfAWindow(t *testing.T) {
	flat := func(v float64, n int) []float64 { return slices.Repeat([]float64{v}, n) }
	last := model.Metrics{MemoryTotal: 1000, MemoryUsed: 700, CPUPercent: 100}
	spike := append(flat(10, 287), 55)
	job := append(flat(10, 268), flat(80, 20)...) // more than a twentieth of the day
	for name, tc := range map[string]struct {
		h    History
		want Load
	}{
		"a spike":                {History{CPU: buckets(time.Minute, spike...), MemHeld: buckets(time.Minute, flat(200, 288)...)}, Load{"sustained_24h", 10, 200}},
		"a daily job":            {History{CPU: buckets(time.Minute, job...), MemHeld: buckets(time.Minute, flat(200, 288)...)}, Load{"sustained_24h", 80, 200}},
		"only older percentages": {History{CPU: buckets(time.Minute, flat(10, 6)...), MemPercent: buckets(time.Minute, flat(30, 6)...)}, Load{"sustained_24h", 10, 300}},
		"some of each": {History{CPU: buckets(time.Minute, flat(10, 6)...), MemPercent: buckets(time.Minute, 90, 90, 90, 30, 30, 30), MemHeld: buckets(time.Minute, 100, 100, 100)},
			Load{"sustained_24h", 10, 300}},
		"too little history": {History{CPU: buckets(time.Minute, flat(10, 5)...), MemHeld: buckets(time.Minute, flat(200, 5)...)}, Load{BasisInstant, 100, 700}},
		"none":               {History{}, Load{BasisInstant, 100, 700}},
	} {
		if got := LoadOf(tc.h, "24h", last); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
	last.MemoryAnonSwap = 400
	if got := LoadOf(History{}, "7d", last); got.MemBytes != 400 {
		t.Errorf("what programs hold = %+v", got)
	}
}

func TestTheMonthOfTheVolume(t *testing.T) {
	day := func(s string) time.Time {
		at, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for _, tc := range []struct {
		now   string
		reset int
		want  string
	}{
		{"2026-12-24", 0, "2026-12-01"}, {"2026-12-24", 1, "2026-12-01"}, {"2026-12-24", 24, "2026-12-24"}, {"2026-12-24", 25, "2026-11-25"},
		{"2027-01-10", 15, "2026-12-15"}, {"2027-02-28", 31, "2027-02-28"}, {"2027-02-27", 31, "2027-01-31"}, {"2027-03-01", 31, "2027-02-28"}, {"2028-03-01", 30, "2028-02-29"},
	} {
		if got := CycleStart(day(tc.now).Add(time.Hour), tc.reset); !got.Equal(day(tc.want)) {
			t.Errorf("on %s with day %d since %s, want %s", tc.now, tc.reset, got.Format(time.DateOnly), tc.want)
		}
	}

	h := History{Step: time.Hour, Received: buckets(time.Hour, 10, 10, 10), Sent: buckets(time.Hour, 1, 1, 1)}
	start := time.Unix(0, 0)
	if got := h.Volume(start.Add(30*time.Minute), start.Add(150*time.Minute)); got != 11*2*3600 {
		t.Errorf("volume = %d", got)
	}
	if got := (History{Step: time.Hour, Received: buckets(time.Hour, math.MaxFloat64)}).Volume(start, start.Add(time.Hour)); got <= 0 {
		t.Errorf("an absurd rate gives %d", got)
	}
}
