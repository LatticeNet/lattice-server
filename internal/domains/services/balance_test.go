package services

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

var testNow = time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)

// running is an enabled local unit that listens on ports.
func running(ports ...string) Service {
	return Service{ID: "service:n1/systemd/web.service", NodeID: "n1", Name: "web.service", LocalName: "web.service", Unit: "web.service",
		Supervisor: "systemd", Origin: "local", Enabled: "enabled", Exe: "web", Health: HealthRunning, Active: "active", Ports: ports, known: true, ObservedAt: testNow}
}

func container(image string) Service {
	s := running("tcp/0.0.0.0:80")
	s.ID, s.Supervisor, s.Origin, s.Enabled, s.Exe, s.Unit, s.Image = "service:n1/compose/shop/web", "compose", "", "", "", "", image
	return s
}

func declared(s Service) store.ServiceDeclaration {
	snap, _ := s.snapshot()
	return store.ServiceDeclaration{NodeID: s.NodeID, Service: s.localKey(), State: store.ServiceDeclared, Snapshot: snap}
}

func TestBalance(t *testing.T) {
	web := running("tcp/127.0.0.1:7001")
	change := func(s Service, by func(*Service)) Service { by(&s); return s }
	stop := func(s *Service) { s.Health, s.Active, s.Exe, s.Ports = HealthStopped, "inactive", "", []string{} }
	for _, tc := range []struct {
		name     string
		declared Service
		observed Service
		retired  bool
		want     string
		fields   []string
	}{
		{name: "the same", declared: web, observed: web, want: BalanceOK},
		{name: "another port", declared: web, observed: running("tcp/127.0.0.1:7002"), want: BalanceDrifted, fields: []string{"listen"}},
		{name: "the port on another address", declared: web, observed: running("tcp/0.0.0.0:7001"), want: BalanceDrifted, fields: []string{"listen"}},
		{name: "udp instead of tcp", declared: web, observed: running("udp/127.0.0.1:7001"), want: BalanceDrifted, fields: []string{"listen"}},
		{name: "another order and other ranges", declared: running("tcp/*:1-9", "udp/*:53"), observed: running("udp/*:53", "tcp/*:5-9", "tcp/*:1-4"), want: BalanceOK},
		{name: "one port less of a pool", declared: running("tcp/*:20000-20999"), observed: running("tcp/*:20000-20498", "tcp/*:20500-20999"), want: BalanceDrifted, fields: []string{"listen"}},
		{name: "high udp", declared: web, observed: change(web, func(s *Service) { s.UDPHigh = []string{"udp/*:40000"} }), want: BalanceOK},
		{name: "stopped", declared: web, observed: change(web, stop), want: BalanceOK},
		{name: "stopped and disabled", declared: web, observed: change(web, func(s *Service) { stop(s); s.Enabled = "disabled" }), want: BalanceDrifted, fields: []string{"enabled"}},
		{name: "still starting", declared: web, observed: change(web, func(s *Service) { s.Active, s.Ports = "activating", nil }), want: BalanceOK},
		{name: "unit file deleted", declared: web, observed: change(web, func(s *Service) { s.Origin, s.Enabled = "", "" }), want: BalanceDrifted, fields: []string{"origin", "enabled"}},
		{name: "another program", declared: web, observed: change(web, func(s *Service) { s.Exe = "sh" }), want: BalanceDrifted, fields: []string{"exe"}},
		{name: "stale", declared: web, observed: change(web, func(s *Service) { s.known, s.Health, s.Ports = false, HealthUnknown, nil }), want: BalanceUnknown},
		{name: "cut ports", declared: web, observed: change(web, func(s *Service) { s.Ports, s.Truncated = nil, true }), want: BalanceUnknown},
		{name: "cut ports and another program", declared: web, observed: change(web, func(s *Service) { s.Ports, s.Truncated, s.Exe = nil, true, "sh" }), want: BalanceDrifted, fields: []string{"exe"}},
		{name: "signed with cut ports", declared: change(web, func(s *Service) { s.Truncated = true }), observed: web, want: BalanceUnknown},
		{name: "a new tag", declared: container("shop/web:1"), observed: container("shop/web:2"), want: BalanceDrifted, fields: []string{"image"}},
		{name: "the tag was pulled again", declared: container("shop/web:1"), observed: container("sha256:" + strings.Repeat("a", 64)), want: BalanceUnknown},
		{name: "retired and stopped", declared: web, observed: change(web, stop), retired: true, want: BalanceOK},
		{name: "retired and running", declared: web, observed: web, retired: true, want: BalanceReturned},
		{name: "retired and stale", declared: web, observed: change(web, func(s *Service) { s.Health = HealthUnknown }), retired: true, want: BalanceUnknown},
	} {
		d, s := declared(tc.declared), tc.observed
		if tc.retired {
			d.State = store.ServiceRetired
		}
		s.weigh(d)
		var fields []string
		for _, diff := range s.Drift {
			fields = append(fields, diff.Field)
		}
		if s.Balance != tc.want || !slices.Equal(fields, tc.fields) {
			t.Errorf("%s: %s %v, want %s %v", tc.name, s.Balance, fields, tc.want, tc.fields)
		}
	}
}

// node has whole lists of both sources with one unit on it.
func node(status string) (nodes []model.Node, snap graph.NodeSnapshot, all []Service) {
	nodes = []model.Node{{ID: "n1", Name: "n1"}}
	for _, collector := range []string{SourceUnits, SourceContainers} {
		snap.Sources = append(snap.Sources, graph.SourceRecord{NodeID: "n1", Collector: collector, Status: status, ObservedAt: testNow, ExpiresAt: testNow.Add(5 * time.Minute)})
	}
	agent := running()
	agent.ID, agent.LocalName, agent.Unit = "service:n1/systemd/lattice-agent.service", "lattice-agent.service", "lattice-agent.service"
	return nodes, snap, []Service{agent}
}

func TestAbsentIsGoneOnlyWhenAListProvesIt(t *testing.T) {
	packaged := running()
	packaged.Origin = "package"
	idle := packaged
	idle.Enabled = "static"
	for _, tc := range []struct {
		name    string
		signed  Service
		retired bool
		change  func(snap *graph.NodeSnapshot, all *[]Service)
		want    string
	}{
		{name: "whole list", signed: running(), want: BalanceGone},
		{name: "a container", signed: container("x"), want: BalanceGone},
		{name: "an enabled packaged unit", signed: packaged, want: BalanceGone},
		{name: "a packaged unit that agents list only while it runs", signed: idle, want: BalanceUnknown},
		{name: "stale", signed: running(), want: BalanceUnknown, change: func(snap *graph.NodeSnapshot, _ *[]Service) { snap.Sources[0].Status = graph.StatusUnknown }},
		{name: "docker is stale, the unit is not", signed: running(), want: BalanceGone, change: func(snap *graph.NodeSnapshot, _ *[]Service) { snap.Sources[1].Status = graph.StatusUnknown }},
		{name: "never reported", signed: container("x"), want: BalanceUnknown, change: func(snap *graph.NodeSnapshot, _ *[]Service) { snap.Sources = snap.Sources[:1] }},
		{name: "cut", signed: running(), want: BalanceUnknown, change: func(snap *graph.NodeSnapshot, _ *[]Service) {
			snap.Entities = slices.Repeat([]graph.EntityRecord{{Source: "agent:n1/units"}}, MaxReported)
		}},
		{name: "a list without any unit", signed: running(), want: BalanceUnknown, change: func(_ *graph.NodeSnapshot, all *[]Service) { *all = nil }},
		{name: "retired", signed: running(), retired: true, want: BalanceOK},
	} {
		nodes, snap, all := node(graph.StatusFresh)
		if tc.change != nil {
			tc.change(&snap, &all)
		}
		d := declared(tc.signed)
		if tc.retired {
			d.State = store.ServiceRetired
		}
		absent := Weigh(nodes, snap, all, store.ServiceLedger{Declarations: map[string]store.ServiceDeclaration{d.Key(): d}})
		if len(absent) != 1 || absent[0].Balance != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, absent, tc.want)
		}
	}
}

func TestUnexpectedPorts(t *testing.T) {
	web := running("tcp/0.0.0.0:80", "tcp/10.0.0.4:5432", "tcp/127.0.0.1:9000")
	holder := running("tcp/*:9090")
	holder.ID, holder.Unit = "service:n1/systemd/init.scope", "init.scope"
	cockpit := running("tcp/*:9090")
	cockpit.ID = "service:n1/systemd/cockpit.service"
	loose := running("tcp/0.0.0.0:4444")
	loose.ID, loose.Supervisor = "service:n1/process/0/nc", "process"
	nginx := running("tcp/*:443", "tcp/*:8443")
	nginx.ID, nginx.expects = "service:n1/systemd/nginx.service", []int{80, 443}
	rpc := running("tcp/*:111", "tcp/*:2049")
	rpc.ID = "service:n1/systemd/rpc.service"

	d := declared(web)
	cut := declared(rpc)
	cut.Service, cut.Snapshot.Listen = "systemd/pool.service", nil
	ledger := store.ServiceLedger{
		Declarations: map[string]store.ServiceDeclaration{d.Key(): d, cut.Key(): cut},
		Baselines: map[string]store.ServiceBaseline{"n1": {NodeID: "n1", SystemListen: map[string][]string{
			"systemd/init.scope": {"tcp/*:9090"}, "systemd/rpc.service": {"tcp/*:111"}}}},
	}
	with := func(s Service, ports ...string) Service { s.Ports = ports; return s }
	pool := with(web, "tcp/*:1-1000")
	pool.ID = "service:n1/systemd/pool.service"
	truncated := with(web, "tcp/*:1")
	truncated.Truncated = true
	stopped := with(web)
	stopped.Health = HealthStopped
	for _, tc := range []struct {
		name    string
		s       Service
		want    []string
		settled bool
	}{
		{"as signed", web, nil, true},
		{"a new port", with(web, "tcp/0.0.0.0:80", "tcp/0.0.0.0:81"), []string{"tcp/0.0.0.0:81"}, true},
		{"half of a range", with(web, "tcp/0.0.0.0:79-81"), []string{"tcp/0.0.0.0:79", "tcp/0.0.0.0:81"}, true},
		{"the port over udp", with(web, "udp/0.0.0.0:80"), []string{"udp/0.0.0.0:80"}, true},
		{"the port on another public address", with(web, "tcp/[::]:80"), nil, true},
		{"a private port made public", with(web, "tcp/0.0.0.0:5432"), []string{"tcp/0.0.0.0:5432"}, true},
		{"a loopback port made private", with(web, "tcp/10.0.0.4:9000"), []string{"tcp/10.0.0.4:9000"}, true},
		{"a new loopback port", with(web, "tcp/127.0.0.1:1", "tcp/[::1]:2"), nil, true},
		{"a process nobody signed", loose, []string{"tcp/0.0.0.0:4444"}, true},
		{"what the catalogue names, and more", nginx, []string{"tcp/*:8443"}, true},
		{"a part of the system on a new port", rpc, []string{"tcp/*:2049"}, true},
		{"a socket systemd held when it was signed", holder, nil, true},
		{"the unit that socket belongs to", cockpit, nil, true},
		{"systemd holds a signed port", with(holder, "tcp/*:80"), nil, true},
		{"signed with cut ports", pool, nil, false},
		{"cut", truncated, nil, false},
		{"stopped", stopped, nil, true},
	} {
		named, ok := NamedPorts(ledger, "n1")
		got, settled := named.Unexpected(&tc.s)
		if !ok || !slices.Equal(got, tc.want) || settled != tc.settled {
			t.Errorf("%s: %v settled=%v, want %v %v", tc.name, got, settled, tc.want, tc.settled)
		}
	}
	if _, ok := NamedPorts(ledger, "n2"); ok {
		t.Error("a node without a baseline is watched")
	}
}

func TestMatchRecords(t *testing.T) {
	unit := func(name, exe string) Service {
		s := running()
		s.ID, s.Name, s.LocalName, s.Unit, s.Exe = "service:n1/systemd/"+name, name, name, name, exe
		return s
	}
	other := func(id, local, supervisor string) Service {
		s := running()
		s.ID, s.LocalName, s.Unit, s.Supervisor = "service:n1/"+id, local, "", supervisor
		return s
	}
	user := func(uid string) Service {
		s := unit("sync.service", "")
		s.ID, s.LocalName, s.Supervisor = "service:n1/systemd-user/"+uid+"/sync.service", uid+"/sync.service", "systemd-user"
		return s
	}
	record := func(id, node, name string) model.WorkloadUnit {
		return model.WorkloadUnit{ID: id, ServiceUnitName: name, Placement: model.PlacementSpec{NodeID: node}, CreatedAt: testNow}
	}
	stale, job := unit("stale.service", "stale"), unit("renew.service", "")
	stale.known = false
	job.Origin, job.Oneshot = "package", true
	roster := func() []Service {
		return []Service{unit("nginx.service", "nginx"), unit("nginx-debug.service", "nginx"), unit("push.service", "bark-server_linux_amd64"),
			unit("realm-1.service", "realm"), unit("realm-2.service", "realm"), other("compose/shop/web", "shop/web", "compose"),
			unit("cache.service", "cached"), other("container/cache", "cache", "container"), user("0"), user("1000"), stale, job}
	}
	records := []model.WorkloadUnit{
		record("w-nginx", "n1", "nginx"), // the unit decides although two units run that program
		record("w-bark", "alias-of-n1", "bark-server_lin"),
		record("w-realm", "n1", "realm"),
		record("w-web", "n1", "shop/web"),
		record("w-cache", "n1", "cache"), // the container, not cache.service
		record("w-sync", "n1", "1000/sync.service"),
		record("w-xray", "n1", "xray"),
		record("w-stale", "n1", "stale.service"),
		record("w-job", "n1", "renew.service"),
		record("w-zz-second", "n1", "nginx.service"),
		record("w-done", "n1", "cache.service"),
		record("w-empty", "n1", " "), record("w-nowhere", "n9", "nginx"),
	}
	ledger := store.ServiceLedger{Migrated: map[string]string{"w-done": "n1/systemd/cache.service"}}
	resolve := func(id string) string {
		if id == "alias-of-n1" {
			return "n1"
		}
		return id
	}
	check := func(when string, status string, want map[string]string) {
		t.Helper()
		nodes, snap, _ := node(status)
		got := map[string]string{}
		for _, m := range matchRecords(nodes, snap, roster(), ledger, records, resolve) {
			got[m.record.ID] = m.reason
			if m.service != nil {
				got[m.record.ID] = m.service.localKey()
			}
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: %s = %q, want %q", when, id, got[id], w)
			}
		}
		if len(got) != len(records)-1 {
			t.Errorf("%s: %d of %d records answered", when, len(got), len(records)-1)
		}
	}
	check("whole lists", graph.StatusFresh, map[string]string{
		"w-nginx": "systemd/nginx.service", "w-bark": "systemd/push.service", "w-realm": PendingAmbiguous, "w-web": "compose/shop/web",
		"w-cache": "container/cache", "w-sync": "systemd-user/1000/sync.service", "w-xray": PendingNoMatch, "w-stale": PendingNotFresh,
		"w-job": PendingJob, "w-zz-second": PendingDuplicate, "w-empty": PendingNoName, "w-nowhere": PendingNoNode,
	})
	// "nginx" may name something that is not on the lists right now.
	check("lists that prove nothing", graph.StatusUnknown, map[string]string{"w-nginx": PendingNotFresh, "w-xray": PendingNotFresh, "w-web": "compose/shop/web"})
}
