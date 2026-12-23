package services

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

var testNow = time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)

// running is an enabled local unit that listens on ports, and did before.
func running(ports ...string) Service {
	return Service{ID: "service:n1/systemd/web.service", NodeID: "n1", Name: "web.service", LocalName: "web.service", Unit: "web.service",
		Supervisor: "systemd", Origin: "local", Enabled: "enabled", Exe: "web", Health: HealthRunning, Active: "active", Ports: ports, Since: "2026-12-01T00:00:00Z", twice: true, wasUp: true, hadPorts: ports}
}

func container(image string) Service {
	s := running("tcp/0.0.0.0:80")
	s.ID, s.Supervisor, s.Origin, s.Enabled, s.Exe, s.Unit, s.Image = "service:n1/compose/shop/web", "compose", "", "", "", "", image
	return s
}

func declared(s Service) store.ServiceDeclaration {
	return store.ServiceDeclaration{NodeID: s.NodeID, Service: s.localKey(), State: store.ServiceDeclared, Snapshot: s.propose(store.ServiceLedger{}).ServiceSnapshot}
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
		reason   string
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
		{name: "stale", declared: web, observed: change(web, func(s *Service) { s.gap, s.Health, s.Ports = ReasonNodeSilent, HealthUnknown, nil }), want: BalanceUnknown, reason: ReasonNodeSilent},
		{name: "cut ports", declared: web, observed: change(web, func(s *Service) { s.Ports, s.gap = nil, ReasonListenCut }), want: BalanceUnknown, reason: ReasonListenCut},
		{name: "cut ports and another program", declared: web, observed: change(web, func(s *Service) { s.Ports, s.gap, s.Exe = nil, ReasonListenCut, "sh" }), want: BalanceUnknown, reason: ReasonListenCut},
		{name: "another port on a cut list", declared: web, observed: change(running("tcp/*:1"), func(s *Service) { s.listCut = true }), want: BalanceUnknown, reason: ReasonListCut},
		{name: "a new tag", declared: container("shop/web:1"), observed: container("shop/web:2"), want: BalanceDrifted, fields: []string{"image"}},
		{name: "the tag was pulled again", declared: container("shop/web:1"), observed: container("sha256:" + strings.Repeat("a", 64)), want: BalanceUnknown, reason: ReasonImageByID},
		{name: "retired and stopped", declared: web, observed: change(web, stop), retired: true, want: BalanceOK},
		{name: "retired and running", declared: web, observed: web, retired: true, want: BalanceReturned},
		{name: "retired and stale", declared: web, observed: change(web, func(s *Service) { s.gap = ReasonNodeSilent }), retired: true, want: BalanceUnknown, reason: ReasonNodeSilent},
		{name: "retired and running on a cut list", declared: web, observed: change(web, func(s *Service) { s.listCut = true }), retired: true, want: BalanceUnknown, reason: ReasonListCut},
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
		if s.Balance != tc.want || s.BalanceReason != tc.reason || !slices.Equal(fields, tc.fields) {
			t.Errorf("%s: %s %q %v, want %s %q %v", tc.name, s.Balance, s.BalanceReason, fields, tc.want, tc.reason, tc.fields)
		}
	}
}

// node has whole lists of both sources with one unit on it.
func node(status string) (nodes []model.Node, snap graph.NodeSnapshot) {
	nodes = []model.Node{{ID: "n1", Name: "n1"}}
	for _, collector := range []string{SourceUnits, SourceContainers} {
		snap.Sources = append(snap.Sources, graph.SourceRecord{Count: graph.Count{Seq: 2, Row: 2}, NodeID: "n1", Collector: collector, Status: status, ObservedAt: testNow, CapturedAt: testNow, ExpiresAt: testNow.Add(5 * time.Minute)})
	}
	snap.Entities = []graph.EntityRecord{{ID: "service:n1/systemd/lattice-agent.service", Kind: EntityKind, Source: "agent:n1/units", Labels: map[string]string{"supervisor": "systemd"}}}
	return nodes, snap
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
		change  func(snap *graph.NodeSnapshot)
		want    string
		reason  string
	}{
		{name: "whole list", signed: running(), want: BalanceGone},
		{name: "a container", signed: container("x"), want: BalanceGone},
		{name: "an enabled packaged unit", signed: packaged, want: BalanceGone},
		{name: "a packaged unit that agents list only while it runs", signed: idle, want: BalanceUnknown, reason: ReasonNotListedNow},
		{name: "stale", signed: running(), want: BalanceUnknown, reason: ReasonSourceSilent, change: func(snap *graph.NodeSnapshot) { snap.Sources[0].Status = graph.StatusUnknown }},
		{name: "docker is stale, the unit is not", signed: running(), want: BalanceGone, change: func(snap *graph.NodeSnapshot) { snap.Sources[1].Status = graph.StatusUnknown }},
		{name: "never reported", signed: container("x"), want: BalanceUnknown, reason: ReasonSourceSilent, change: func(snap *graph.NodeSnapshot) { snap.Sources = snap.Sources[:1] }},
		{name: "the node is silent", signed: running(), want: BalanceUnknown, reason: ReasonNodeSilent, change: func(snap *graph.NodeSnapshot) { snap.Sources = nil }},
		{name: "cut", signed: running(), want: BalanceUnknown, reason: ReasonListCut, change: func(snap *graph.NodeSnapshot) {
			snap.Entities = slices.Repeat([]graph.EntityRecord{{Source: "agent:n1/units"}}, MaxReported)
		}},
		{name: "a list without any unit", signed: running(), want: BalanceUnknown, reason: ReasonNoUnitsListed, change: func(snap *graph.NodeSnapshot) { snap.Entities = nil }},
		{name: "retired", signed: running(), retired: true, want: BalanceOK},
		{name: "retired, and the node is silent", signed: running(), retired: true, want: BalanceUnknown, reason: ReasonNodeSilent, change: func(snap *graph.NodeSnapshot) { snap.Sources = nil }},
	} {
		nodes, snap := node(graph.StatusFresh)
		if tc.change != nil {
			tc.change(&snap)
		}
		d := declared(tc.signed)
		if tc.retired {
			d.State = store.ServiceRetired
		}
		absent := Weigh(nodes, snap, nil, store.ServiceLedger{Declarations: map[string]store.ServiceDeclaration{d.Key(): d}})
		if len(absent) != 1 || absent[0].Balance != tc.want || absent[0].BalanceReason != tc.reason {
			t.Errorf("%s: %+v, want %s %s", tc.name, absent, tc.want, tc.reason)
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
	ledger := store.ServiceLedger{
		Declarations: map[string]store.ServiceDeclaration{d.Key(): d},
		Baselines: map[string]store.ServiceBaseline{"n1": {NodeID: "n1", SystemListen: map[string][]string{
			"systemd/init.scope": {"tcp/*:9090"}, "systemd/rpc.service": {"tcp/*:111"}}}},
	}
	with := func(s Service, ports ...string) Service { s.Ports = ports; return s }
	truncated, onCutList := with(web, "tcp/*:1"), with(web, "tcp/*:1")
	truncated.gap, onCutList.listCut = ReasonListenCut, true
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
		{"on a cut list", onCutList, nil, false},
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
		return model.WorkloadUnit{ID: id, ServiceUnitName: name, Origin: model.WorkloadOriginAdopted, Placement: model.PlacementSpec{NodeID: node}, CreatedAt: testNow}
	}
	stale, job := unit("stale.service", "stale"), unit("renew.service", "")
	stale.gap = ReasonFieldMissing
	job.Origin, job.Oneshot = "package", true
	off := unit("off.service", "")
	off.Health = HealthStopped
	roster := func() []Service {
		return []Service{unit("nginx.service", "nginx"), unit("nginx-debug.service", "nginx"), unit("push.service", "bark-server_linux_amd64"),
			unit("realm-1.service", "realm"), unit("realm-2.service", "realm"), other("compose/shop/web", "shop/web", "compose"),
			unit("cache.service", "cached"), other("container/cache", "cache", "container"), user("0"), user("1000"), stale, job, off}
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
		record("w-off", "n1", "off.service"),
		record("w-cached", "n1", "cache.service"),
		record("w-zz-second", "n1", "nginx.service"),
		record("w-empty", "n1", " "), record("w-nowhere", "n9", "nginx"),
	}
	resolve := func(id string) string {
		if id == "alias-of-n1" {
			return "n1"
		}
		return id
	}
	want := map[string]string{
		"w-nginx": "systemd/nginx.service", "w-bark": "systemd/push.service", "w-web": "compose/shop/web",
		"w-cache": "container/cache", "w-sync": "systemd-user/1000/sync.service", "w-stale": "systemd/stale.service",
		"w-job": "systemd/renew.service", "w-off": "systemd/off.service", "w-cached": "systemd/cache.service", "w-zz-second": "systemd/nginx.service",
		"w-realm": "", "w-xray": "", "w-empty": "", "w-nowhere": "", // several, and none
	}
	list := roster()
	all := make([]*Service, len(list))
	for i := range list {
		all[i] = &list[i]
	}
	got := map[string]string{}
	for _, m := range matchRecords(all, records, resolve) {
		got[m.record.ID] = ""
		if m.service != nil {
			got[m.record.ID] = m.service.localKey()
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestStarting(t *testing.T) {
	up := func(twice, wasUp bool, since time.Duration, had, has []string) Service {
		s := running()
		s.Scan.Captured, s.twice, s.wasUp, s.hadPorts, s.Ports, s.Since = testNow, twice, wasUp, had, has, ""
		if since != 0 {
			s.Since = testNow.Add(-since).Format(time.RFC3339)
		}
		return s
	}
	down := func(health, active string, wasUp bool) Service {
		s := up(true, wasUp, 0, nil, nil)
		s.Health, s.Active = health, active
		return s
	}
	stoppedTwice := down(HealthStopped, "inactive", false)
	stoppedTwice.wasStopped = true
	web, more := []string{"tcp/*:80"}, []string{"tcp/*:80", "tcp/*:443"}
	for _, tc := range []struct {
		name     string
		s        Service
		declared []string
		want     bool
	}{
		{"runs for long", up(true, true, time.Hour, web, web), nil, false},
		{"runs for long without a port", up(true, true, time.Hour, nil, nil), nil, false},
		{"runs for long and lost a port", up(true, true, time.Hour, web, web), more, false},
		{"a data port beside its own", up(true, true, time.Hour, web, more), nil, false},
		{"its first port, late", up(true, true, time.Hour, nil, web), nil, true},
		{"its only port is back, and declared", up(true, true, time.Hour, nil, web), web, false},
		{"one report only", up(false, false, time.Hour, nil, web), nil, true},
		{"started, no port", up(true, true, time.Minute, nil, nil), nil, true},
		{"started, all ports there", up(true, true, time.Minute, web, web), nil, false},
		{"started, one more port", up(true, true, time.Minute, web, more), nil, true},
		{"started, one more port, and declared", up(true, true, time.Minute, web, more), more, false},
		{"started, a declared port is missing", up(true, true, time.Minute, web, web), more, true},
		{"a container that was down before", up(true, false, 0, nil, nil), nil, true},
		{"a container that ran before", up(true, true, 0, nil, nil), nil, false},
		{"on its way up", down(HealthRunning, "activating", false), nil, true},
		{"on its way down", down(HealthStopped, "deactivating", true), nil, true},
		{"just stopped", down(HealthStopped, "inactive", true), nil, true},
		{"stopped after it was stopping", down(HealthStopped, "inactive", false), nil, true},
		{"stopped", stoppedTwice, nil, false},
		{"tried again and again", down(HealthFlapping, "activating", false), nil, false},
	} {
		if got := tc.s.starting(tc.declared); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A port is signed when two reports have it, and given up when two do not.
func TestWhichPortsASignatureKeeps(t *testing.T) {
	for _, tc := range []struct{ name, had, has, declared, listen, once string }{
		{"new in one report", "80", "80 81", "", "80", "81"},
		{"new in both", "80 81", "80 81", "80", "80-81", ""},
		{"declared, back", "80", "80 81", "80 81", "80-81", ""},
		{"declared, missing once", "80 81", "80", "80 81", "80-81", ""},
		{"declared, missing twice", "80", "80", "80 81", "80", ""},
		{"not declared, missing once", "80 81", "80", "80", "80", ""},
		{"declared, and another one once", "80", "80 82", "80 81", "80", "82"},
	} {
		list := func(ports string) (out []string) {
			for _, p := range strings.Fields(ports) {
				out = append(out, "tcp/*:"+p)
			}
			return out
		}
		s := Service{hadPorts: list(tc.had), Ports: list(tc.has)}
		if listen, once := s.signs(list(tc.declared)); !slices.Equal(listen, list(tc.listen)) || !slices.Equal(once, list(tc.once)) {
			t.Errorf("%s: %v %v", tc.name, listen, once)
		}
	}
}
