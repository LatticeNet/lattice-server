package server

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
	"github.com/LatticeNet/lattice-server/internal/ratelimit"
	"github.com/LatticeNet/lattice-server/internal/store"
	"github.com/LatticeNet/lattice-server/internal/telemetry"
)

// meteredFixture is a server with a graph and a metrics store, on a clock that
// stands still.
type meteredFixture struct {
	*servicesFixture
	srv *Server
	db  *metricsdb.DB
}

func newMeteredFixture(t *testing.T, nodeIDs ...string) *meteredFixture {
	t.Helper()
	telemetry.ResetForTest()
	clock := &testClock{at: time.Date(2026, 12, 24, 9, 0, 30, 0, time.UTC)}
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gs, err := graph.Open(filepath.Join(dir, "graph.db"), clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gs.Close() })
	db, err := metricsdb.Open(filepath.Join(dir, "metrics.db"), metricsdb.Options{Now: clock.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv, err := newClockedServer(t, Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Now: clock.now,
		Logger: log.New(io.Discard, "", 0), SelfMonitor: SelfMonitorOptions{DB: db, DataDir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	srv.agentLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	srv.apiLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	f := &meteredFixture{&servicesFixture{t: t, handler: srv.Handler(), store: st, clock: clock, tokens: map[string]string{}}, srv, db}
	f.cookies, f.csrf = loginSession(t, f.handler)
	for _, id := range nodeIDs {
		f.tokens[id] = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, id, "name-"+id)
	}
	return f
}

func (f *meteredFixture) usage(nodeID, body string) (status int, answer string) {
	f.t.Helper()
	rec := doAgentRaw(f.t, f.handler, http.MethodPost, "/api/agent/usage", fmt.Sprintf(`{"node_id":%q,"collected_at":"2026-12-24T09:00:00Z","window_sec":300,%s}`, nodeID, body), f.tokens[nodeID])
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func (f *meteredFixture) flush() {
	f.clock.advance(time.Minute)
	f.srv.selfmon.flushDue(f.clock.now(), false)
}

func (f *meteredFixture) status(token, path string) int {
	f.t.Helper()
	res := doBearerJSON(f.t, f.handler, http.MethodGet, path, "", token)
	defer res.Body.Close()
	return res.StatusCode
}

func usagePath(id string) string { return "/api/services/usage?range=24h&id=" + url.QueryEscape(id) }

const usageOfWeb = `"kernel_net":{"udp_in_errors":1,"udp_rcvbuf_errors":12,"udp_sndbuf_errors":3,"tcp_retrans_segs":43,"listen_overflows":5,"listen_drops":6},
	"services":[{"local_key":"systemd/web.service","cpu_percent":0.5,"mem_bytes":28311552,"io_bps":1024.5},{"local_key":"systemd/idle.service","cpu_percent":0,"mem_bytes":4096}]`

func TestUsageReportsBecomeHistoryAndReadings(t *testing.T) {
	f := newMeteredFixture(t, "node-a", "node-b")
	f.report("node-a", "units", running("web.service"), running("idle.service"), running("new.service"))
	if code, answer := f.usage("node-a", usageOfWeb); code != http.StatusOK || answer != `{"ok":true,"services":2}` {
		t.Fatalf("usage = %d %s", code, answer)
	}
	at := f.clock.now()

	list := f.list("")
	web, idle := serviceNamed(t, list, "web.service"), serviceNamed(t, list, "idle.service")
	if u := web.Usage; u == nil || u.CPUPercent != 0.5 || u.MemBytes != 28311552 || u.IOBps != 1024.5 || !u.At.Equal(at) {
		t.Errorf("web uses %+v", u)
	}
	if u := idle.Usage; u == nil || u.MemBytes != 4096 || u.IOBps != 0 {
		t.Errorf("idle uses %+v", u)
	}
	if u := serviceNamed(t, list, "new.service").Usage; u != nil {
		t.Errorf("a service without a reading uses %+v", u)
	}
	var page servicePage
	f.get(itemPath(web.ID), &page)
	if page.Service.Usage == nil || *page.Service.Usage != *web.Usage {
		t.Errorf("the page says %+v", page.Service.Usage)
	}

	f.flush()
	var history metricsQueryView
	f.get(usagePath(web.ID), &history)
	units := map[string]string{}
	for _, s := range history.Series {
		units[s.Name] = s.Unit
	}
	if len(units) != 3 || units["systemd/web.service#cpu"] != "percent" || units["systemd/web.service#mem"] != "bytes" || units["systemd/web.service#io"] != "bytes_per_second" {
		t.Errorf("series = %v", units)
	}
	f.get(usagePath(idle.ID), &history)
	if len(history.Series) != 2 {
		t.Errorf("a service without I/O has %d series", len(history.Series))
	}
	f.get(usagePath("service:node-a/systemd/new.service"), &history)
	if len(history.Series) != 0 {
		t.Errorf("a service without a reading has %d series", len(history.Series))
	}
	points, _, err := f.db.Aggregate("node/node-a", nil, at.Add(-time.Hour), f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]float64{seriesKnetUDPInErr: 1, seriesKnetUDPRcvbufErr: 12, seriesKnetUDPSndbufErr: 3, seriesKnetTCPRetrans: 43, seriesKnetListenOverflows: 5, seriesKnetListenDrops: 6} {
		if got := points[name].Gauge.Avg(); got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}

	// An old reading says nothing about now. Its history stays.
	f.clock.advance(usageShownFor)
	if u := serviceNamed(t, f.list(""), "web.service").Usage; u != nil {
		t.Errorf("an old reading is shown: %+v", u)
	}

	// Who may read the history.
	reader := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, []string{"node-b"})
	for path, want := range map[string]int{
		usagePath(web.ID): http.StatusNotFound, usagePath("service:nobody/systemd/web.service"): http.StatusNotFound,
		usagePath("service:node-b/systemd/web.service"): http.StatusNotFound, usagePath("web"): http.StatusNotFound,
	} {
		if got := f.status(reader, path); got != want {
			t.Errorf("%s = %d, want %d", path, got, want)
		}
	}
	admin := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, nil)
	if got := f.status(admin, strings.Replace(usagePath(web.ID), "24h", "2w", 1)); got != http.StatusBadRequest {
		t.Errorf("an unknown range = %d", got)
	}

	// The node takes all of it along.
	f.usage("node-a", usageOfWeb)
	if n, err := f.srv.selfmon.forgetNode("node-a"); err != nil || n != 6+5 {
		t.Errorf("forgot %d series, %v", n, err)
	}
	f.flush()
	if owners, _ := f.db.Owners(); len(owners) == 0 || strings.Contains(fmt.Sprint(owners), "node-a") {
		t.Errorf("owners = %v", owners)
	}
	if _, ok := f.srv.selfmon.serviceUsage("node-a", "systemd/web.service", f.clock.now()); ok {
		t.Error("a deleted node has a reading")
	}
}

func TestUsageReportsAreBounded(t *testing.T) {
	f := newMeteredFixture(t, "node-a")
	many := []string{}
	for i := range maxUsageServices + 10 {
		many = append(many, fmt.Sprintf(`{"local_key":"systemd/u%d.service","cpu_percent":1,"mem_bytes":1,"io_bps":1}`, i))
	}
	for name, tc := range map[string]struct {
		body   string
		status int
		kept   int
	}{
		"more services than are kept": {`"services":[` + strings.Join(many, ",") + `]`, http.StatusOK, maxUsageServices},
		"keys no service can have": {`"services":[{"local_key":"","cpu_percent":1,"mem_bytes":1},{"local_key":"a b","cpu_percent":1,"mem_bytes":1},{"local_key":"` + strings.Repeat("x", 161) + `","cpu_percent":1,"mem_bytes":1},
			{"local_key":"systemd/neg.service","cpu_percent":-1,"mem_bytes":1}]`, http.StatusOK, 0},
		"an unknown field": {`"extra":1`, http.StatusBadRequest, -1},
		"too large":        {`"services":[{"local_key":"` + strings.Repeat("x", maxUsageBodyBytes) + `"}]`, http.StatusBadRequest, -1},
	} {
		code, answer := f.usage("node-a", tc.body)
		if code != tc.status || tc.kept >= 0 && answer != fmt.Sprintf(`{"ok":true,"services":%d}`, tc.kept) {
			t.Errorf("%s: %d %.200s", name, code, answer)
		}
	}
	f.flush()
	owners, err := f.db.Owners()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range owners {
		if o.Owner == "svc/node-a" && o.Series != 3*maxUsageServices {
			t.Errorf("the services of a node have %d series", o.Series)
		}
	}
	f.tokens["node-a"] = "wrong"
	if code, _ := f.usage("node-a", usageOfWeb); code != http.StatusUnauthorized {
		t.Errorf("with a wrong token: %d", code)
	}
}

func TestUsageThatANodeWithholdsIsNotKept(t *testing.T) {
	for _, tc := range []struct {
		withheld         string
		kernel, services bool
	}{{model.AgentWithheldMetrics, false, false}, {model.AgentWithheldServices, true, false}} {
		f := newMeteredFixture(t, "node-a")
		if err := f.store.SetNodeAgentLevel("node-a", model.AgentLevelReport{Level: model.AgentLevelOpen, Withheld: []string{tc.withheld}}, f.clock.now()); err != nil {
			t.Fatal(err)
		}
		if code, answer := f.usage("node-a", usageOfWeb); code != http.StatusOK {
			t.Fatalf("usage = %d %s", code, answer)
		}
		f.flush()
		owners, err := f.db.Owners()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, o := range owners {
			got[o.Owner] = true
		}
		if got["node/node-a"] != tc.kernel || got["svc/node-a"] != tc.services {
			t.Errorf("withholding %s: %v", tc.withheld, got)
		}
	}
}

func TestMemoryIsWhatProgramsHold(t *testing.T) {
	f := newMeteredFixture(t, "node-a")
	f.srv.selfmon.observeBeat("node-a", model.Metrics{MemoryTotal: 1000, MemoryUsed: 300, MemoryAnonSwap: 1200, CollectedAt: f.clock.now()}, f.clock.now())
	f.flush()
	points, _, err := f.db.Aggregate("node/node-a", nil, f.clock.now().Add(-time.Hour), f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if mem, held := points[seriesNodeMem].Gauge.Avg(), points[seriesNodeMemAnonSwap].Gauge.Avg(); mem != 100 || held != 1200 {
		t.Errorf("mem = %v%%, held = %v", mem, held)
	}
}

func TestUsageWithoutAMetricsStore(t *testing.T) {
	f := newServicesFixture(t, "node-a")
	f.report("node-a", "units", running("web.service"))
	rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/usage", `{"node_id":"node-a","collected_at":"2026-12-24T09:00:00Z","window_sec":300,`+usageOfWeb+`}`, f.tokens["node-a"])
	if rec.Code != http.StatusOK {
		t.Errorf("usage = %d", rec.Code)
	}
	if u := serviceNamed(t, f.list(""), "web.service").Usage; u != nil {
		t.Errorf("web uses %+v", u)
	}
	res := doJSON(t, f.handler, http.MethodGet, usagePath("service:node-a/systemd/web.service"), "", f.cookies, f.csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("history = %d, want 503", res.StatusCode)
	}
}
