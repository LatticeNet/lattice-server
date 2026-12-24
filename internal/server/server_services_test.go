package server

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

type servicesFixture struct {
	t       *testing.T
	handler http.Handler
	store   *store.Store
	clock   *testClock
	cookies []*http.Cookie
	csrf    string
	tokens  map[string]string
	posted  int           // batches so far; no two of them were captured at one instant
	skew    time.Duration // of the clocks of the nodes
}

func newServicesFixture(t *testing.T, nodeIDs ...string) *servicesFixture {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	clock := newWallClock()
	gs, err := graph.Open(filepath.Join(t.TempDir(), "graph.db"), clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gs.Close() })
	srv, err := newClockedServer(t, Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Now: clock.now})
	if err != nil {
		t.Fatal(err)
	}
	f := &servicesFixture{t: t, handler: srv.Handler(), store: st, clock: clock, tokens: map[string]string{}}
	f.cookies, f.csrf = loginSession(t, f.handler)
	for _, id := range nodeIDs {
		f.tokens[id] = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, id, "name-"+id)
	}
	return f
}

// observed is one service as an agent reports it.
type observed struct {
	path   string // the id after "service:<node>/"
	name   string
	labels map[string]string
	state  string
	listen string
	links  []model.GraphEdge
	// forwards is the service.forwards of an agent that sends it.
	forwards string
	// enabled is the state of the unit file, "enabled" when empty.
	enabled string
	typ     string
}

func unit(name, exe, active, sub string, ports ...string) observed {
	if ports == nil {
		ports = []string{}
	}
	listen, _ := json.Marshal(map[string]any{"ports": ports})
	return observed{
		path: "systemd/" + name, name: name,
		labels: map[string]string{"supervisor": "systemd", "unit": name, "origin": "local", "exe": exe},
		state:  fmt.Sprintf(`{"active":%q,"sub":%q}`, active, sub),
		listen: string(listen),
	}
}

func composeService(project, service, image, active, sub string, ports ...string) observed {
	o := unit("", "", active, sub, ports...)
	o.path, o.name = "compose/"+project+"/"+service, project+"-"+service+"-1"
	o.labels = map[string]string{"supervisor": "compose", "image": image, "compose_project": project, "compose_service": service}
	return o
}

func (f *servicesFixture) report(nodeID, collector string, list ...observed) {
	f.t.Helper()
	f.post(f.batch(nodeID, collector, list...))
}

func (f *servicesFixture) batch(nodeID, collector string, list ...observed) model.FactBatch {
	b := model.FactBatch{NodeID: nodeID, Collector: collector, Schema: model.GraphSchemaV1, TTLSec: 300}
	for _, o := range list {
		id := "service:" + nodeID + "/" + o.path
		b.Entities = append(b.Entities, model.GraphEntity{ID: id, Kind: "service", Name: o.name, Labels: o.labels})
		b.Edges = append(b.Edges, model.GraphEdge{From: id, To: "node:" + nodeID, Rel: "runs_on"})
		for _, l := range o.links {
			b.Edges = append(b.Edges, model.GraphEdge{From: id, To: "service:" + nodeID + "/" + l.To, Rel: l.Rel, Seq: l.Seq, Attrs: l.Attrs})
		}
		if o.forwards != "" {
			b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "service.forwards", Value: json.RawMessage(o.forwards)})
		}
		b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "service.state", Value: json.RawMessage(o.state)})
		if o.listen != "" {
			b.Facts = append(b.Facts,
				model.GraphFact{Entity: id, Key: "service.listen", Value: json.RawMessage(o.listen)},
				model.GraphFact{Entity: id, Key: "service.spec", Value: json.RawMessage(fmt.Sprintf(`{"supervisor":%q,"enabled":%q,"type":%q}`, o.labels["supervisor"], cmp.Or(o.enabled, "enabled"), cmp.Or(o.typ, "simple")))})
		}
	}
	return b
}

// post sends a batch with the hash an agent would give it: the server takes a
// hash it knows as "nothing changed". Its capture time is not part of the hash.
func (f *servicesFixture) post(b model.FactBatch) (hash string) {
	f.t.Helper()
	b.Hash = fmt.Sprintf("%x", sha256.Sum256(mustJSON(f.t, b)))
	f.posted++
	b.ObservedAt = f.clock.now().Add(f.skew + time.Duration(f.posted)*time.Millisecond)
	return f.deliver(b)
}

// deliver sends a batch as it is.
func (f *servicesFixture) deliver(b model.FactBatch) (hash string) {
	f.t.Helper()
	nodeID, collector := b.NodeID, b.Collector
	rec := doAgentRaw(f.t, f.handler, http.MethodPost, "/api/agent/facts", string(mustJSON(f.t, b)), f.tokens[nodeID])
	if rec.Code != http.StatusOK {
		f.t.Fatalf("POST facts %s/%s = %d %s", nodeID, collector, rec.Code, rec.Body)
	}
	return b.Hash
}

func (f *servicesFixture) get(path string, into any) {
	f.t.Helper()
	decodeOK(f.t, doJSON(f.t, f.handler, http.MethodGet, path, "", f.cookies, f.csrf), path, into)
}

func decodeOK(t *testing.T, res *http.Response, what string, into any) {
	t.Helper()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s = %d", what, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(into); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func (f *servicesFixture) list(query string) services.Report {
	f.t.Helper()
	var out services.Report
	f.get("/api/services"+query, &out)
	return out
}

func serviceNames(r services.Report) []string {
	names := []string{}
	for _, s := range r.Services {
		names = append(names, s.Name)
	}
	return names
}

func serviceNamed(t *testing.T, r services.Report, name string) services.Service {
	t.Helper()
	for _, s := range r.Services {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no service %q in %v", name, serviceNames(r))
	return services.Service{}
}

func TestServicesFromBothCollectors(t *testing.T) {
	f := newServicesFixture(t, "node-a", "node-b")
	nginx := unit("nginx.service", "nginx", "active", "running", "tcp/0.0.0.0:80", "tcp/[::]:443")
	nginx.links = []model.GraphEdge{{Rel: "proxies_to", To: "compose/shop/web"}}
	crash := unit("worker.service", "python3", "activating", "auto-restart")
	crash.state = `{"active":"activating","sub":"auto-restart","result":"exit-code","restarts":140084,"since":"2026-12-22T01:02:03Z"}`
	loose := unit("croc", "croc", "active", "session", "tcp/0.0.0.0:9009-9013")
	loose.path, loose.labels = "process/0/croc", map[string]string{"supervisor": "process", "uid": "0", "exe": "croc"}
	f.report("node-a", "units", nginx, crash, loose,
		unit("lattice-agent.service", "lattice-agent", "active", "running"),
		unit("backup.service", "backup", "failed", "failed"),
		unit("old.service", "", "inactive", "dead"),
		unit("systemd-journald.service", "systemd-journald", "active", "running"))
	f.report("node-a", "containers", composeService("shop", "web", "example/web:2", "active", "running", "tcp/127.0.0.1:8080"))

	if _, err := f.store.UpsertWorkloadUnit(model.WorkloadUnit{ID: "wl_nginx", Name: "nginx", ServiceUnitName: "nginx", Placement: model.PlacementSpec{NodeID: "node-a"}}); err != nil {
		t.Fatal(err)
	}

	all := f.list("")
	want := services.Totals{Services: 7, Running: 4, Failed: 1, Flapping: 1, Stopped: 1, Loose: 1, System: 1, Undeclared: 7}
	if all.Totals != want || len(all.Services) != 7 {
		t.Fatalf("totals = %+v with %v, want %+v", all.Totals, serviceNames(all), want)
	}
	got := serviceNamed(t, all, "nginx.service")
	if got.NodeName != "name-node-a" || got.Kind != "nginx" || got.Category != "web" || got.Health != services.HealthRunning ||
		got.Exposure != services.ExposurePublic || got.Enabled != "enabled" || got.Origin != "local" || len(got.Ports) != 2 ||
		got.Ownership != services.OwnershipObserved || got.WorkloadID != "wl_nginx" ||
		!slices.Equal(got.Links, []services.Link{{Rel: "proxies_to", To: "service:node-a/compose/shop/web"}}) {
		t.Fatalf("nginx = %+v", got)
	}
	if web := serviceNamed(t, all, "shop-web-1"); web.Title != "shop-web-1" || web.Category != "other" || web.Exposure != services.ExposureLocal ||
		web.Image != "example/web:2" || web.ComposeProject != "shop" || web.Ownership != services.OwnershipObserved {
		t.Fatalf("container = %+v", web)
	}
	if w := serviceNamed(t, all, "worker.service"); w.Health != services.HealthFlapping || w.Restarts != 140084 || w.Result != "exit-code" || w.Exposure != services.ExposureNone {
		t.Fatalf("worker = %+v", w)
	}
	if agent := serviceNamed(t, all, "lattice-agent.service"); agent.System || agent.Title != "Lattice agent" {
		t.Fatalf("agent = %+v", agent)
	}

	for query, names := range map[string][]string{
		"?q=:9011":                        {"croc"},
		"?q=9011":                         {"croc"},
		"?q=:9014":                        {},
		"?q=example/WEB":                  {"shop-web-1"},
		"?health=failed":                  {"backup.service"},
		"?category=lattice":               {"lattice-agent.service"},
		"?supervisor=compose":             {"shop-web-1"},
		"?system=1&q=journald":            {"systemd-journald.service"},
		"?q=journald":                     {},
		"?node_id=node-a&health=flapping": {"worker.service"},
	} {
		r := f.list(query)
		if !slices.Equal(serviceNames(r), names) {
			t.Errorf("%s = %v, want %v", query, serviceNames(r), names)
		}
		if r.Totals != want {
			t.Errorf("%s changed the totals to %+v", query, r.Totals)
		}
	}
	if b := f.list("?node_id=node-b"); len(b.Services) != 0 || b.Totals != (services.Totals{}) || len(b.Coverage) != 1 {
		t.Fatalf("node-b = %+v", b)
	}
	if res := doJSON(t, f.handler, http.MethodGet, "/api/services?node_id=absent", "", f.cookies, f.csrf); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown node = %d", res.StatusCode)
	}
	if res := doBearerJSON(t, f.handler, http.MethodGet, "/api/services", "", createPAT(t, f.handler, f.cookies, f.csrf, []string{"kv:read"}, nil)); res.StatusCode != http.StatusForbidden {
		t.Fatalf("without node:read = %d", res.StatusCode)
	}
}

func TestServicesExpireBySource(t *testing.T) {
	f := newServicesFixture(t, "node-a", "node-b")
	front := unit("nginx.service", "nginx", "active", "running", "tcp/*:80")
	front.links = []model.GraphEdge{{Rel: "proxies_to", To: "compose/shop/web"}}
	web := composeService("shop", "web", "example/web", "active", "running", "tcp/127.0.0.1:8080")
	f.report("node-a", "units", front)
	f.report("node-a", "containers", web)

	// Docker stops answering: only units report from here on.
	f.clock.advance(200 * time.Second)
	f.report("node-a", "units", front)
	f.clock.advance(200 * time.Second)

	r := f.list("")
	if got := serviceNamed(t, r, "nginx.service"); got.Health != services.HealthRunning {
		t.Fatalf("a silent Docker changed a unit: %+v", got)
	}
	got := serviceNamed(t, r, "shop-web-1")
	if got.Health != services.HealthUnknown || got.Exposure != services.ExposureUnknown || got.Active != "" || len(got.Ports) != 0 || got.ExpiresAt == nil {
		t.Fatalf("expired container = %+v", got)
	}
	if r.Totals != (services.Totals{Services: 2, Running: 1, Unknown: 1, Undeclared: 2}) {
		t.Fatalf("totals = %+v", r.Totals)
	}
	type row struct {
		node, source, status string
		services             int
	}
	rows := []row{}
	for _, c := range r.Coverage {
		if (c.ObservedAt == nil) != (c.Status == services.CoverageNever) {
			t.Errorf("coverage %+v: observed_at does not fit the status", c)
		}
		rows = append(rows, row{c.NodeID, c.Source, c.Status, c.Services})
	}
	if want := []row{
		{"node-a", "units", "fresh", 1},
		{"node-a", "containers", "stale", 1},
		{"node-b", "units", "never", 0},
	}; !slices.Equal(rows, want) {
		t.Fatalf("coverage = %+v, want %+v", rows, want)
	}

	// A new units batch leaves the rows of containers where they are.
	f.report("node-a", "units", front, unit("extra.service", "extra", "active", "running"))
	if r := f.list(""); len(r.Services) != 3 {
		t.Fatalf("after a units batch: %v", serviceNames(r))
	}
	f.clock.advance(301 * time.Second)
	if got := serviceNamed(t, f.list(""), "nginx.service"); got.Health != services.HealthUnknown || len(got.Links) != 0 {
		t.Fatalf("expired unit = %+v", got)
	}
}

// oldServices is what agents before the units collector send.
func oldServices(names ...string) []observed {
	var out []observed
	for _, name := range names {
		out = append(out, observed{
			path: name, name: name, labels: map[string]string{"service_kind": "service", "process": name, "exe_base": name},
			state: `{"state":"listening","kind":"service","ports":["tcp/127.0.0.1:5353"]}`,
		})
	}
	return out
}

func TestServicesOfAnOldAgentUntilItIsUpgraded(t *testing.T) {
	f := newServicesFixture(t, "node-a")
	f.report("node-a", "services", oldServices("dnsproxy", "systemd-resolved")...)
	r := f.list("")
	got := serviceNamed(t, r, "dnsproxy")
	if got.Health != services.HealthRunning || got.Kind != "dnsproxy" || !slices.Equal(got.Ports, []string{"tcp/127.0.0.1:5353"}) || got.Exposure != services.ExposureLocal {
		t.Fatalf("old agent = %+v", got)
	}
	if r.Totals != (services.Totals{Services: 1, Running: 1, System: 1, Undeclared: 1}) || r.Coverage[0].Status != services.CoverageNever {
		t.Fatalf("old agent: totals %+v coverage %+v", r.Totals, r.Coverage)
	}

	f.report("node-a", "units", unit("dnsproxy.service", "dnsproxy", "active", "running", "udp/*:53"))
	if r := f.list("?system=1"); !slices.Equal(serviceNames(r), []string{"dnsproxy.service"}) {
		t.Fatalf("after the upgrade: %v", serviceNames(r))
	}
}

func TestServicesBeyondTheGraphQueryCap(t *testing.T) {
	nodes := []string{"node-a", "node-b", "node-c"}
	f := newServicesFixture(t, nodes...)
	for _, node := range nodes {
		var list []observed
		for i := range 400 {
			list = append(list, unit(fmt.Sprintf("job-%03d.service", i), "job", "active", "running", fmt.Sprintf("tcp/127.0.0.1:%d", 10000+i)))
		}
		f.report(node, "units", list...)
	}
	r := f.list("")
	if len(r.Services) != 1200 || r.Totals.Running != 1200 {
		t.Fatalf("%d services, totals %+v", len(r.Services), r.Totals)
	}
	if last := r.Services[1199]; last.NodeID != "node-c" || last.Name != "job-399.service" || len(last.Ports) != 1 {
		t.Fatalf("last = %+v", last)
	}
	var discovered []DiscoveredWorkloadCandidate
	f.get("/api/cloud/discover", &discovered)
	if len(discovered) != 1200 {
		t.Fatalf("discover = %d", len(discovered))
	}
}

func TestServicesCoverageIsPartialWhenTheAgentCutItsList(t *testing.T) {
	f := newServicesFixture(t, "node-a", "node-b")
	jobs := func(n int) []observed {
		var list []observed
		for i := range n {
			list = append(list, unit(fmt.Sprintf("job-%03d.service", i), "job", "active", "running"))
		}
		return list
	}
	f.report("node-a", "units", jobs(500)...)
	f.report("node-a", "containers", composeService("shop", "web", "example/web", "active", "running"))
	f.report("node-b", "units", jobs(499)...)
	statuses := func() []string {
		var out []string
		for _, c := range f.list("").Coverage {
			out = append(out, c.NodeID+" "+c.Source+" "+c.Status)
		}
		return out
	}
	if got, want := statuses(), []string{"node-a units partial", "node-a containers fresh", "node-b units fresh"}; !slices.Equal(got, want) {
		t.Fatalf("coverage = %v, want %v", got, want)
	}
	f.clock.advance(301 * time.Second)
	if got := statuses()[0]; got != "node-a units stale" {
		t.Fatalf("an expired cut list = %q", got)
	}
}

func TestServicesReplicas(t *testing.T) {
	f := newServicesFixture(t, "node-a")
	web := composeService("shop", "web", "example/web", "active", "running")
	web.state = `{"active":"active","sub":"running","result":"exit-code","exit_code":137,"count":2,"replicas":3}`
	f.report("node-a", "containers", web)
	got := serviceNamed(t, f.list(""), "shop-web-1")
	if got.Health != services.HealthRunning || got.Count != 2 || got.Replicas != 3 || got.Result != "exit-code" || got.ExitCode != 137 {
		t.Fatalf("a service with a dead replica = %+v", got)
	}
}

func TestServicesNodeRestrictedToken(t *testing.T) {
	f := newServicesFixture(t, "node-a", "node-b")
	f.report("node-a", "units", unit("nginx.service", "nginx", "active", "running"))
	f.report("node-b", "units", unit("hidden.service", "hidden", "failed", "failed"), unit("cron.service", "cron", "active", "running"))
	f.report("node-b", "containers", composeService("secret", "db", "postgres", "active", "running"))
	token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, []string{"node-a"})

	for _, query := range []string{"", "?system=1", "?q=hidden", "?node_id=node-a"} {
		var r services.Report
		decodeOK(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/services"+query, "", token), query, &r)
		for _, s := range r.Services {
			if s.NodeID != "node-a" {
				t.Errorf("%q shows %s", query, s.ID)
			}
		}
		if len(r.Coverage) != 1 || r.Coverage[0].NodeID != "node-a" {
			t.Errorf("%q coverage = %+v", query, r.Coverage)
		}
		if r.Totals != (services.Totals{Services: 1, Running: 1, Undeclared: 1}) {
			t.Errorf("%q totals = %+v", query, r.Totals)
		}
	}
	if res := doBearerJSON(t, f.handler, http.MethodGet, "/api/services?node_id=node-b", "", token); res.StatusCode != http.StatusForbidden {
		t.Errorf("another node by id = %d", res.StatusCode)
	}
}

func TestCloudDiscoverAndAdopt(t *testing.T) {
	f := newServicesFixture(t, "node-a")
	f.report("node-a", "units",
		unit("nginx.service", "nginx", "active", "running"),
		unit("backup.service", "backup", "failed", "failed"),
		unit("push.service", "bark-server_linux_amd64", "active", "running"),
		unit("cron.service", "cron", "active", "running"))
	f.report("node-a", "containers", composeService("shop", "web", "example/web", "active", "running"))
	if _, err := f.store.UpsertWorkloadUnit(model.WorkloadUnit{ID: "wl_bark", Name: "bark", ServiceUnitName: "bark-server_lin", Placement: model.PlacementSpec{NodeID: "node-a"}}); err != nil {
		t.Fatal(err)
	}

	discover := func() map[string]DiscoveredWorkloadCandidate {
		var list []DiscoveredWorkloadCandidate
		f.get("/api/cloud/discover", &list)
		if last := list[len(list)-1]; !last.AlreadyAdopted {
			t.Fatalf("adopted services do not come last: %+v", list)
		}
		out := map[string]DiscoveredWorkloadCandidate{}
		for _, c := range list {
			out[c.ServiceName] = c
		}
		return out
	}
	got := discover()
	want := map[string]DiscoveredWorkloadCandidate{
		"nginx.service":  {SuggestedKind: "native_pages", State: "running", EntityID: "service:node-a/systemd/nginx.service"},
		"backup.service": {SuggestedKind: "systemd", State: "failed", EntityID: "service:node-a/systemd/backup.service"},
		"push.service":   {SuggestedKind: "systemd", State: "running", EntityID: "service:node-a/systemd/push.service", AlreadyAdopted: true, AdoptedID: "wl_bark"},
		"shop/web":       {SuggestedKind: "docker_compose", State: "running", EntityID: "service:node-a/compose/shop/web"},
	}
	for name, w := range want {
		w.ServiceName, w.NodeID, w.NodeName = name, "node-a", "name-node-a"
		if got[name] != w {
			t.Errorf("%s = %+v, want %+v", name, got[name], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("discover = %+v", got)
	}

	// The console sends service_name and suggested_kind back to adopt.
	for _, name := range []string{"nginx.service", "shop/web"} {
		var adopted model.WorkloadUnit
		body := mustJSON(t, map[string]string{"node_id": "node-a", "service_unit_name": name, "kind": got[name].SuggestedKind})
		decodeOK(t, doJSON(t, f.handler, http.MethodPost, "/api/cloud/adopt", string(body), f.cookies, f.csrf), "adopt "+name, &adopted)
		if !adopted.LastAppliedAt.IsZero() {
			t.Errorf("adopting %s claims it was applied at %s", name, adopted.LastAppliedAt)
		}
		if c := discover()[name]; c.AdoptedID != adopted.ID {
			t.Errorf("after adopting: %+v", c)
		}
	}
}

func TestServicesAdoptByLocalName(t *testing.T) {
	f := newServicesFixture(t, "node-a")
	f.report("node-a", "units", unit("nginx.service", "nginx", "active", "running"))
	f.report("node-a", "containers",
		composeService("shop", "web", "example/web", "active", "running"),
		composeService("blog", "web", "example/web", "active", "running"))

	before := serviceNamed(t, f.list(""), "shop-web-1")
	if before.LocalName != "shop/web" || before.Ownership != services.OwnershipObserved {
		t.Fatalf("before adopting: %+v", before)
	}
	if got := serviceNamed(t, f.list(""), "nginx.service").LocalName; got != "nginx.service" {
		t.Fatalf("local name of a unit = %q", got)
	}

	var adopted model.WorkloadUnit
	body := mustJSON(t, map[string]string{"node_id": "node-a", "service_unit_name": before.LocalName, "kind": model.WorkloadKindDockerCompose})
	decodeOK(t, doJSON(t, f.handler, http.MethodPost, "/api/cloud/adopt", string(body), f.cookies, f.csrf), "adopt", &adopted)
	var again model.WorkloadUnit
	decodeOK(t, doJSON(t, f.handler, http.MethodPost, "/api/cloud/adopt", string(body), f.cookies, f.csrf), "adopt again", &again)
	if again.ID != adopted.ID || len(f.store.WorkloadUnits()) != 1 {
		t.Errorf("adopting twice: %s and %s, %d records", adopted.ID, again.ID, len(f.store.WorkloadUnits()))
	}
	for _, svc := range f.list("").Services {
		wantOwnership, wantID := services.OwnershipObserved, ""
		if svc.Name == "shop-web-1" {
			wantID = adopted.ID // named, and signed by nobody
		}
		if svc.Ownership != wantOwnership || svc.WorkloadID != wantID {
			t.Errorf("%s: ownership=%q workload=%q, want %q %q", svc.Name, svc.Ownership, svc.WorkloadID, wantOwnership, wantID)
		}
	}
}

func TestDNSDiscover(t *testing.T) {
	f := newServicesFixture(t, "node-a", "node-b", "node-c", "node-d")
	f.report("node-a", "units",
		unit("dnsproxy-server.service", "dnsproxy", "active", "running", "tcp/0.0.0.0:853-854", "tcp/[::]:853", "udp/*:53"),
		unit("nginx.service", "nginx", "active", "running", "tcp/*:443"))
	f.report("node-b", "units", unit("unbound.service", "unbound", "active", "running"))
	f.report("node-c", "units", unit("coredns.service", "coredns", "inactive", "dead"))
	f.report("node-d", "units", unit("systemd-resolved.service", "systemd-resolved", "active", "running", "udp/127.0.0.53%lo:53"))
	if err := f.store.UpsertDNSDeployment(model.DNSDeployment{ID: "dns-b", Name: "b", NodeID: "node-b"}); err != nil {
		t.Fatal(err)
	}

	var out struct {
		Candidates []DiscoveredDNSCandidate `json:"candidates"`
	}
	f.get("/api/dns/discover", &out)
	if len(out.Candidates) != 2 {
		t.Fatalf("candidates = %+v", out.Candidates)
	}
	a, b := out.Candidates[0], out.Candidates[1]
	if a.NodeID != "node-a" || a.EngineProcess != "dnsproxy" || a.AlreadyRegistered ||
		!slices.Equal(a.DetectedListeners, []model.DNSListener{{Protocol: "udp", Port: 53}, {Protocol: "tcp", Port: 853}, {Protocol: "tcp", Port: 854}}) {
		t.Errorf("node-a = %+v", a)
	}
	// No listener was observed, so none is reported, as [] and not null.
	if b.NodeID != "node-b" || b.EngineProcess != "unbound" || b.DeploymentID != "dns-b" || !b.AlreadyRegistered || b.DetectedListeners == nil || len(b.DetectedListeners) != 0 {
		t.Errorf("node-b = %+v", b)
	}
}
