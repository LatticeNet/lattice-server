package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	fleetFront = "service:node-00/systemd/job-000.service"
	fleetCore  = "service:node-00/container/core"
)

// pageFleet is attentionFleet, 44 nodes with 100 signed services each, with what
// the page of a service adds: a firewall on every node, a check from every node to
// every other one with its result, ten lines on each node that lead to the next
// one, the costs, and on node-00 a unit that forwards to all others and a sing-box
// container.
func pageFleet(tb testing.TB) *Server {
	tb.Helper()
	srv, now := attentionFleet(tb)
	must := func(err error) {
		tb.Helper()
		if err != nil {
			tb.Fatal(err)
		}
	}
	address := func(n int) string { return fmt.Sprintf("203.0.113.%d", n+1) }
	rules := []model.GuardRule{}
	for i := range 40 {
		rules = append(rules, model.GuardRule{ID: fmt.Sprintf("r%d", i), Action: model.NetRuleAllow, Direction: model.NetDirIngress, Protocol: model.NetProtoTCP,
			Ports: []model.GuardPortRange{{From: 7000 + i, To: 7100 + i}}, Remote: model.NetEndpoint{Kind: model.NetRefAny}})
	}
	_, err := srv.store.UpsertSecurityGroup(model.SecurityGroup{ID: "all", Name: "All", Rules: rules})
	must(err)
	inventories := map[string]model.SingBoxInventory{}
	for n := range 44 {
		nodeID := fmt.Sprintf("node-%02d", n)
		node, _ := srv.store.Node(nodeID)
		node.PublicIP = address(n)
		must(srv.store.UpsertNode(node))
		_, err := srv.store.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: nodeID, Managed: true, GroupIDs: []string{"all"}})
		must(err)
		must(srv.store.UpsertMachineProfile(model.MachineProfile{ID: "m-" + nodeID, NodeID: nodeID, PriceCents: 500, RenewalCycle: "monthly", NextRenewal: now}))
		inv := model.SingBoxInventory{NodeID: nodeID, At: now, Status: "ok"}
		for i := range 10 {
			inv.Nodes = append(inv.Nodes, model.SingBoxNode{Name: fmt.Sprintf("line-%d", i), Protocol: "vless", Network: "tcp", Address: address(n), Port: fmt.Sprint(20000 + i),
				OutboundRef: "next", OutboundServer: address((n + 1) % 44), OutboundPort: fmt.Sprint(20000 + i), OutboundType: "vless"})
		}
		inventories[nodeID] = inv
	}
	srv.singboxInvMu.Lock()
	srv.singboxInv = inventories
	srv.singboxInvMu.Unlock()
	for target := range 44 {
		mon := model.Monitor{ID: fmt.Sprintf("mon-%02d", target), Name: "port", Type: model.MonitorTypeTCP, Target: address(target) + ":7001", AssignAll: true, Enabled: true, IntervalSec: 60, TimeoutSec: 5}
		must(srv.store.UpsertMonitor(mon))
		for source := range 44 {
			_, err := srv.store.AddMonitorResult(model.MonitorResult{MonitorID: mon.ID, NodeID: fmt.Sprintf("node-%02d", source), At: now, Success: true})
			must(err)
		}
	}
	incidents := []store.Incident{}
	for i := range 100 {
		nodeID := fmt.Sprintf("node-%02d", i%44)
		incidents = append(incidents, store.Incident{ID: fmt.Sprintf("inc-%d", i), Key: fmt.Sprintf("service.failed/%s/systemd/job-%03d.service", nodeID, i), Kind: EventServiceFailed,
			NodeID: nodeID, State: store.IncidentStateOpen, OpenedAt: now, Since: now})
	}
	must(srv.store.PutIncidents(incidents...))

	units, err := srv.graphStore.NodeSnapshot(tb.Context(), []string{"node-00"}, services.EntityKind)
	must(err)
	front := model.FactBatch{NodeID: "node-00", Collector: "units", Schema: model.GraphSchemaV1, Hash: "fronts", TTLSec: 86400, ObservedAt: now.Add(time.Second)}
	for _, e := range units.Entities {
		front.Entities = append(front.Entities, model.GraphEntity{ID: e.ID, Kind: e.Kind, Name: e.Name, Labels: e.Labels})
		if e.ID != fleetFront {
			front.Edges = append(front.Edges, model.GraphEdge{From: fleetFront, To: e.ID, Rel: "proxies_to", Seq: len(front.Edges) + 1,
				Attrs: map[string]string{"server_name": e.Name + ".example.org", "listen": "443", "target_port": "7001"}})
		}
	}
	for _, f := range units.Facts {
		if f.Entity == fleetFront && f.Key == "service.listen" {
			f.Value = []byte(`{"ports":["tcp/0.0.0.0:7001","tcp/0.0.0.0:443","tcp/[::]:443"]}`)
		}
		front.Facts = append(front.Facts, model.GraphFact{Entity: f.Entity, Key: f.Key, Value: f.Value})
	}
	core := model.FactBatch{NodeID: "node-00", Collector: "containers", Schema: model.GraphSchemaV1, Hash: "core", TTLSec: 86400, ObservedAt: now.Add(time.Second),
		Entities: []model.GraphEntity{{ID: fleetCore, Kind: services.EntityKind, Name: "core", Labels: map[string]string{"supervisor": "container", "image": "ghcr.io/sagernet/sing-box:1"}}},
		Facts: []model.GraphFact{
			{Entity: fleetCore, Key: "service.state", Value: []byte(`{"active":"active","sub":"running"}`)},
			{Entity: fleetCore, Key: "service.spec", Value: []byte(`{"supervisor":"container"}`)},
			{Entity: fleetCore, Key: "service.listen", Value: []byte(`{"ports":["tcp/0.0.0.0:20000-20009"]}`)}}}
	for _, batch := range []model.FactBatch{front, core} {
		_, err := srv.graphStore.IngestFactBatch(tb.Context(), batch)
		must(err)
	}
	return srv
}

// answer calls a handler as the operator and fails on anything but 200.
func answer(tb testing.TB, handle func(http.ResponseWriter, *http.Request, principal), path string) *httptest.ResponseRecorder {
	tb.Helper()
	rec := httptest.NewRecorder()
	handle(rec, httptest.NewRequest(http.MethodGet, path, nil), principal{Principal: rbac.Principal{ActorID: "operator", Scopes: []string{"*"}}})
	if rec.Code != http.StatusOK {
		tb.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
	}
	return rec
}

// The limit of these benchmarks, 100 ms for one page, is held in CI's perf job,
// which runs without the race detector. The control plane has two cores.
func benchmarkPage(b *testing.B, id string) {
	srv := pageFleet(b)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	for b.Loop() {
		srv.invalidateLineReadModel() // as after a report from any node
		answer(b, srv.handleServiceItem, itemPath(id))
	}
}

func BenchmarkServiceItem(b *testing.B)        { benchmarkPage(b, fleetFront) }
func BenchmarkServiceItemSingBox(b *testing.B) { benchmarkPage(b, fleetCore) }

func BenchmarkServiceIndex(b *testing.B) {
	srv := pageFleet(b)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	for b.Loop() {
		answer(b, srv.handleServiceIndex, "/api/services/index")
	}
}

// What the benchmarks measure has something in every section that costs time.
func TestTheFleetOfThePageBenchmarksIsComplete(t *testing.T) {
	srv := pageFleet(t)
	f := &attentionFixture{servicesFixture: &servicesFixture{t: t}}
	front, _ := f.read200(fleetFront, answer(t, srv.handleServiceItem, itemPath(fleetFront)).Result())
	if len(front.Reaches.Items) != 99 || len(front.ReachedBy.Paths) != 99 || len(front.Firewall.Listeners[0].Rules) != 2 || len(front.Checks.Items) != 1 ||
		len(front.Certificates.Items) != 1 || front.SSHGate.State != "none" || front.Machine.Cost.State != "ok" || len(front.Incidents.Items) != 1 {
		t.Errorf("the front: %d reached, %d paths, %+v %+v %+v %+v %+v", len(front.Reaches.Items), len(front.ReachedBy.Paths), front.Firewall, front.Checks, front.Certificates, front.SSHGate, front.Incidents)
	}
	core, _ := f.read200(fleetCore, answer(t, srv.handleServiceItem, itemPath(fleetCore)).Result())
	if len(core.ReachedBy.Machines) != 1 || core.ReachedBy.Machines[0].Lines != 10 || len(core.Reaches.Items) != 1 {
		t.Errorf("sing-box: %+v %+v", core.ReachedBy, core.Reaches)
	}
}
