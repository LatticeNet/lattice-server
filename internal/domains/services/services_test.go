package services

import (
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

func TestCatalogueNamesWhatTheFleetRuns(t *testing.T) {
	for _, tc := range []struct {
		supervisor, unit, exe, image string
		kind                         string
		system                       bool
	}{
		{unit: "lattice-agent.service", exe: "lattice-agent", kind: "lattice-agent"},
		{unit: "lattice-witness.service", exe: "lattice-agent", kind: "lattice-witness"},
		{unit: "lattice-sshguard-firewall.service", kind: "lattice-sshguard"},
		{unit: "lattice-selfdns.service", exe: "coredns", kind: "lattice-selfdns"},
		{supervisor: "compose", image: "ghcr.io/latticenet/lattice-server:alpha-7a3", kind: "lattice-server"},
		{unit: "xray-manual.service", exe: "xray", kind: "xray"},
		{unit: "frpc_huoshan_shanghai.service", kind: "frpc"},
		{unit: "AdGuardHome.service", exe: "AdGuardHome", kind: "adguardhome"},
		{unit: "node_exporter-9100.service", kind: "node-exporter"},
		{unit: "prometheus-9090.service", kind: "prometheus"},
		{unit: "tikv-20160.service", kind: "tikv"},
		{unit: "curvtrail-egress-gw.service", kind: "curvtrail"},
		{supervisor: "compose", image: "transit-worker:x", kind: "transit-worker"},
		{unit: "transit-worker@2.service", exe: "node", kind: "transit-worker"},
		{supervisor: "container", image: "postgres@sha256:00", kind: "postgres"},
		{supervisor: "container", image: "docker.io/library/redis:7", kind: "redis"},
		{supervisor: "container", image: "localhost:5000/refwarden", kind: "refwarden"},
		{supervisor: "container", image: "nginx/nginx-prometheus-exporter:1", kind: ""},
		{unit: "docker.service", exe: "dockerd", kind: "docker"},
		{unit: "nginx.service", exe: "nginx", kind: "nginx"},

		{unit: "ssh.service", exe: "sshd", kind: "sshd"},
		{unit: "sshd@3-192.0.2.1:22-198.51.100.7:5123.service", exe: "sshd", kind: "ssh-session", system: true},
		{supervisor: "process", exe: "sshd-session", kind: "ssh-session", system: true},
		{supervisor: "process", exe: "bash", kind: "shell", system: true},
		{supervisor: "process", exe: "tmux", kind: "shell", system: true},
		{supervisor: "process", exe: "croc", kind: "croc"},
		{supervisor: "systemd", unit: "nightly-report.service", exe: "bash", kind: ""}, // a script is not a login shell

		{unit: "systemd-journald.service", kind: "systemd", system: true},
		{unit: "systemd-nspawn@build.service", kind: "nspawn"},
		{unit: "init.scope", exe: "systemd", kind: "systemd", system: true},
		{unit: "user@1000.service", kind: "systemd", system: true},
		{unit: "dbus.service", kind: "dbus", system: true},
		{unit: "cron.service", kind: "cron", system: true},
		{unit: "getty@tty1.service", kind: "getty", system: true},
		{unit: "polkit.service", kind: "polkit", system: true},
		{unit: "qemu-guest-agent.service", kind: "guest-agent", system: true},
		{unit: "acpid.service", kind: "hardware", system: true},
		{unit: "chronyd.service", kind: "time-sync", system: true},
		{unit: "rsyslog.service", kind: "system-log", system: true},
		{unit: "realmd.service", kind: ""},
	} {
		got, _ := lookup(tc.supervisor, tc.unit, tc.exe, tc.image)
		if got.Kind != tc.kind || got.System != tc.system {
			t.Errorf("lookup(%q, %q, %q, %q) = %q system=%v, want %q system=%v",
				tc.supervisor, tc.unit, tc.exe, tc.image, got.Kind, got.System, tc.kind, tc.system)
		}
	}
}

func TestCatalogueEntriesAreComplete(t *testing.T) {
	for _, e := range catalogue {
		if e.Kind == "" || e.Title == "" || e.Category == "" || len(e.Unit)+len(e.Exe)+len(e.Image) == 0 {
			t.Errorf("incomplete entry %+v", e)
		}
		if e.System != (e.Category == "system") {
			t.Errorf("%s: system=%v in category %q", e.Kind, e.System, e.Category)
		}
	}
}

func TestHealth(t *testing.T) {
	for _, tc := range []struct{ active, sub, want string }{
		{"active", "running", HealthRunning},
		{"active", "exited", HealthRunning},
		{"failed", "failed", HealthFailed},
		{"activating", "auto-restart", HealthFlapping},
		{"activating", "auto-restart-queued", HealthFlapping},
		{"activating", "restarting", HealthFlapping},
		{"activating", "start", HealthRunning},
		{"reloading", "reload", HealthRunning},
		{"deactivating", "stop-sigterm", HealthStopped},
		{"inactive", "dead", HealthStopped},
		{"inactive", "exited", HealthStopped},
		{"", "", HealthUnknown},
	} {
		if got := healthOf(tc.active, tc.sub); got != tc.want {
			t.Errorf("healthOf(%q, %q) = %s, want %s", tc.active, tc.sub, got, tc.want)
		}
	}
}

func TestExposureIsTheWidestListener(t *testing.T) {
	for _, tc := range []struct {
		want  string
		ports []string
	}{
		{ExposureNone, nil},
		{ExposureLocal, []string{"tcp/127.0.0.1:7001", "udp/127.0.0.53%lo:53", "tcp/[::1]:7001"}},
		{ExposurePrivate, []string{"tcp/127.0.0.1:7001", "tcp/10.0.0.4:5432"}},
		{ExposurePrivate, []string{"tcp/100.101.102.103:22"}},
		{ExposurePrivate, []string{"tcp/[fd7a:115c:a1e0::1]:22"}},
		{ExposurePrivate, []string{"udp/[fe80::1%eth0]:546"}},
		{ExposurePublic, []string{"tcp/127.0.0.1:7001", "tcp/0.0.0.0:20000-20999"}},
		{ExposurePublic, []string{"udp/*:443"}},
		{ExposurePublic, []string{"tcp/[::]:22"}},
		{ExposurePublic, []string{"tcp/8.8.8.8:53"}},
		{ExposurePublic, []string{"tcp/[2001:4860:4860::8888]:53"}},
	} {
		if got := exposureOf(tc.ports); got != tc.want {
			t.Errorf("exposureOf(%v) = %s, want %s", tc.ports, got, tc.want)
		}
	}
}

func TestParseListenerRefusesWhatIsNotAListener(t *testing.T) {
	for _, raw := range []string{"", "tcp", "tcp/127.0.0.1", "tcp/127.0.0.1:x", "tcp/127.0.0.1:0", "tcp/*:20-10", "tcp/*:1-70000"} {
		if l, ok := ParseListener(raw); ok {
			t.Errorf("ParseListener(%q) = %+v", raw, l)
		}
	}
}

func TestTextFindsPortsInsideRanges(t *testing.T) {
	svc := Service{Name: "pool-7001", Image: "example/web:8080", Ports: []string{"tcp/127.0.0.1:20000-20999"}, UDPHigh: []string{"udp/*:37443"}}
	for text, want := range map[string]bool{
		"20500": true, ":20500": true, ":20000": true, ":20999": true, ":21000": false, ":19999": false,
		":37443": true, "7001": true, ":7001": false, ":8080": false, "absent": false, "": true,
	} {
		if got := matchesText(svc, text); got != want {
			t.Errorf("matchesText(%q) = %v, want %v", text, got, want)
		}
	}
	if !(Query{Text: " POOL "}).matches(svc) {
		t.Error("text search is case sensitive")
	}
}

func TestBind(t *testing.T) {
	unit := func(id, unit, exe string) Service {
		return Service{ID: id, NodeID: "n1", Name: unit, LocalName: unit, Unit: unit, Exe: exe, Supervisor: "systemd"}
	}
	workload := func(id, node, name string) model.WorkloadUnit {
		return model.WorkloadUnit{ID: id, ServiceUnitName: name, Placement: model.PlacementSpec{NodeID: node}}
	}
	all := []Service{
		unit("nginx", "nginx.service", "nginx"),
		unit("nginx-debug", "nginx-debug.service", "nginx"),
		unit("bark", "push.service", "bark-server_linux_amd64"),
		unit("dns", "dnsproxy-server.service", "dnsproxy"),
		unit("realm-1", "realm-1.service", "realm"),
		unit("realm-2", "realm-2.service", "realm"),
		{ID: "web", NodeID: "n1", Name: "shop-web-1", LocalName: "shop/web", Supervisor: "compose"},
		unit("cache-unit", "cache.service", "cached"),
		{ID: "cache", NodeID: "n1", Name: "cache", LocalName: localName("cache", nil), Supervisor: "container"},
		{ID: "sync-0", NodeID: "n1", Name: "sync.service", Unit: "sync.service", LocalName: localName("sync.service", map[string]string{"unit": "sync.service", "uid": "0"})},
		{ID: "sync-1000", NodeID: "n1", Name: "sync.service", Unit: "sync.service", LocalName: localName("sync.service", map[string]string{"unit": "sync.service", "uid": "1000"})},
		{ID: "other-node", NodeID: "n2", Name: "xray.service", Unit: "xray.service", Exe: "xray"},
	}
	bind(all, []model.WorkloadUnit{
		workload("w-nginx", "n1", "nginx"),                   // the unit decides although two units run that executable
		workload("w-bark", "alias-of-n1", "bark-server_lin"), // a name the kernel cut
		workload("w-dns", "n1", "dnsproxy-server.service"),
		workload("w-realm", "n1", "realm"), // two candidates: no guess
		workload("w-web", "n1", "shop/web"),
		workload("w-cache", "n1", "cache"), // the container, not cache.service
		workload("w-sync", "n1", "1000/sync.service"),
		workload("w-xray", "n1", "xray"), // runs on another node only
		workload("w-empty", "n1", ""),
	}, func(id string) string {
		if id == "alias-of-n1" {
			return "n1"
		}
		return id
	})
	want := map[string]string{"nginx": "w-nginx", "bark": "w-bark", "dns": "w-dns", "web": "w-web", "cache": "w-cache", "sync-1000": "w-sync"}
	for _, s := range all {
		if s.WorkloadID != want[s.ID] || (s.WorkloadID != "") != (s.Ownership == OwnershipDeclared) {
			t.Errorf("%s: workload=%q ownership=%q, want workload %q", s.ID, s.WorkloadID, s.Ownership, want[s.ID])
		}
	}
}

func TestCoverageOfANodeThatWithholdsItsServices(t *testing.T) {
	got := CoverageOf([]model.Node{{ID: "n", AgentWithheld: []string{model.AgentWithheldServices}}}, graph.NodeSnapshot{})
	if len(got) != 1 || got[0].Status != CoverageWithheld {
		t.Fatalf("coverage %+v", got)
	}
}
