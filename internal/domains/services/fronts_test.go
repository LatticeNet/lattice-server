package services

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-server/internal/graph"
)

// wholeHost is a machine with nginx on 80 and 443 and two services behind it, as an
// agent reports it that read all rules, or one that did not.
func wholeHost(whole bool, edges []graph.EdgeRecord, forwards string) oneHost {
	h := oneHost{units: []string{"nginx.service", "app.service", "other.service"}, edges: edges, forwards: map[string]string{"nginx.service": forwards},
		ports: map[string]string{"nginx.service": `"tcp/0.0.0.0:80","tcp/0.0.0.0:443"`, "other.service": `"tcp/127.0.0.1:7002"`}}
	if whole {
		h.labels = map[string]map[string]string{"nginx.service": {"fronts": "whole"}}
	}
	return h
}

func away(listen, name, to, proto string) string {
	return fmt.Sprintf(`{"listen":%q,"server_name":%q,"target":%q,"proto":%q}`, listen, name, to, proto)
}

// loosely marks the ends that no rule settles.
func loosely(list []Onward) string {
	out := ends(list)
	if slices.ContainsFunc(list, func(o Onward) bool { return o.Loose }) {
		out += " ?"
	}
	return out
}

func TestAllRulesOfAFrontSettleWhereANameGoes(t *testing.T) {
	proxies := func(to, name, listen string, port int) graph.EdgeRecord {
		return rule("nginx.service", relProxiesTo, to, name, listen, port)
	}
	edges := []graph.EdgeRecord{
		proxies("app.service", "a.example.org", "443", 7001), proxies("app.service", "a.example.org", "[::]:443", 7001), proxies("app.service", "b.example.org", "443", 7001),
		proxies("other.service", "*.example.org", "443", 7002), proxies("app.service", "*.deep.example.org", "443", 7001), proxies("app.service", "www.example.*", "443", 7001),
	}
	first := slices.Delete(slices.Clone(edges), 1, 2) // an older agent sends the first port alone
	// A block that only redirects, and one with files of its own.
	const self = "service:n/systemd/nginx.service"
	forwards := strings.Join([]string{away("80", "a.example.org", "", "http"), away("443", "files.example.org", "", "http"), away("80", "", "", "http")}, ",")
	for _, c := range []struct{ host, whole, before string }{
		{"a.example.org", "app.service", "app.service"},
		{"b.example.org", "app.service", "app.service"},
		{"c.example.org", "other.service", "not_known rule_by_wildcard ?"},
		{"x.deep.example.org", "app.service", "not_known rule_by_wildcard ?"},
		{"www.example.org", "other.service", "not_known rule_by_wildcard ?"}, // a wildcard at the beginning goes first
		{"www.example.net", "app.service", "not_known rule_by_wildcard ?"},
		{"*.example.org", "other.service", "not_known rule_by_wildcard ?"}, // the rules below it have rows of their own
		{"files.example.org", "nginx.service", "not_known rule_by_wildcard ?"},
		{"a.example.net", "machine no_rule", "machine no_rule ?"},
		{"example.org", "machine no_rule", "machine no_rule ?"},
	} {
		if got := loosely(wholeHost(true, edges, forwards).ground(t).Named("n", c.host, recordA)); got != c.whole {
			t.Errorf("%s with all rules: %q, want %q", c.host, got, c.whole)
		}
		if got := loosely(wholeHost(false, first, "").ground(t).Named("n", c.host, recordA)); got != c.before {
			t.Errorf("%s from an older agent: %q, want %q", c.host, got, c.before)
		}
		// The same through a tunnel to the port of nginx.
		want := strings.Replace(c.whole, "machine no_rule", "nginx.service", 1)
		if got := loosely(wholeHost(true, edges, forwards).ground(t).At("n", netip.Addr{}, 443, c.host, Hop{})); got != want {
			t.Errorf("%s through a tunnel: %q, want %q", c.host, got, want)
		}
	}
	g := wholeHost(true, edges, forwards).ground(t)
	if on := g.Named("n", "files.example.org", recordA); on[0].ServiceID != self || on[0].Hops[0].Listen != "443" {
		t.Errorf("files = %+v", on)
	}
	if !slices.Contains(g.Names(), "files.example.org") {
		t.Errorf("names = %q", g.Names())
	}
	// Two address families are one rule.
	paths := wholeHost(true, edges, forwards).one(t, "app.service").ReachedBy.Paths
	if got := written(paths)[1]; len(paths) != 4 || got != "a.example.org > edge-1? > nginx@443 > app.service:7001" {
		t.Errorf("paths = %q", written(paths))
	}
}

func TestARuleThatNobodyCanEvaluateStaysOpen(t *testing.T) {
	for _, c := range []struct{ name, target, want string }{
		{"~^a", "127.0.0.1:7001", "not_known rule_unnamed ?"},
		{"", "127.0.0.1:7001", "not_known rule_unnamed ?"}, // the agent does not say which one is the default
		{"~^a", "", "machine no_rule"},                     // it leads nowhere else
	} {
		if got := loosely(wholeHost(true, nil, away("443", c.name, c.target, "http")).ground(t).Named("n", "a.example.org", recordA)); got != c.want {
			t.Errorf("%q to %q: %q, want %q", c.name, c.target, got, c.want)
		}
	}
	// A front that is not read whole can take the name as well.
	h := wholeHost(true, []graph.EdgeRecord{rule("nginx.service", relProxiesTo, "app.service", "a.example.org", "443", 7001)}, "")
	h.units = append(h.units, "caddy.service")
	if got := loosely(h.ground(t).Named("n", "b.example.org", recordA)); got != "machine no_rule ?" {
		t.Errorf("beside a Caddy that was not read: %q", got)
	}
	if got := h.one(t, "app.service").ReachedBy.NotVisible; !slices.Contains(got, "other_fronts") {
		t.Errorf("not visible = %q", got)
	}
	h.labels["caddy.service"] = map[string]string{"fronts": "whole"}
	if got := loosely(h.ground(t).Named("n", "b.example.org", recordA)); got != "machine no_rule" {
		t.Errorf("beside a Caddy that was read: %q", got)
	}
	if got := h.one(t, "app.service").ReachedBy.NotVisible; slices.Contains(got, "other_fronts") {
		t.Errorf("not visible = %q", got)
	}
}

func TestAFrontThatIsNotReadIsNeverCalledRead(t *testing.T) {
	edges := []graph.EdgeRecord{rule("nginx.service", relProxiesTo, "app.service", "a.example.org", "443", 7001)}
	for _, c := range []struct{ unit, ports, health, end, reads string }{
		{"traefik.service", `"tcp/0.0.0.0:8443"`, "", "machine no_rule ?", "other_fronts"},
		{"envoy.service", `"tcp/127.0.0.1:9901"`, "", "machine no_rule ?", "other_fronts"},
		{"apache2.service", `"tcp/*:8080"`, "", "machine no_rule ?", "other_fronts"},
		{"httpd.service", `"tcp/*:8080"`, "", "machine no_rule ?", "other_fronts"},
		{"traefik.service", `"tcp/0.0.0.0:8443"`, "inactive", "machine no_rule", ""},
		{"nobody-knows.service", `"tcp/0.0.0.0:8443"`, "", "machine no_rule", "other_fronts"},
		{"nobody-knows.service", `"tcp/127.0.0.1:8443","udp/0.0.0.0:8443"`, "", "machine no_rule", ""},
	} {
		h := wholeHost(true, edges, "")
		h.units = []string{"nginx.service", "app.service", c.unit}
		h.ports[c.unit], h.health = c.ports, map[string]string{c.unit: c.health}
		if got := loosely(h.ground(t).Named("n", "b.example.org", recordA)); got != c.end {
			t.Errorf("beside %s on %s: %q, want %q", c.unit, c.ports, got, c.end)
		}
		if got := h.one(t, "app.service").ReachedBy.NotVisible; slices.Contains(got, "other_fronts") != (c.reads != "") {
			t.Errorf("beside %s on %s: not visible %q", c.unit, c.ports, got)
		}
	}
	// Rules that cannot be read are not all rules.
	h := wholeHost(true, edges, `{"listen":443}`)
	if got := loosely(h.ground(t).Named("n", "b.example.org", recordA)); got != "machine no_rule ?" {
		t.Errorf("with unreadable rules: %q", got)
	}
	if got := h.one(t, "app.service").ReachedBy.NotVisible; !slices.Contains(got, "other_fronts") {
		t.Errorf("with unreadable rules: not visible %q", got)
	}
}

// An agent decides how many rules there are, and each of these leads to all others.
func TestRulesThatLeadInACircleAreBounded(t *testing.T) {
	const name = "a.example.org"
	for _, c := range []struct {
		rules int
		want  string
	}{{1, "not_known loop ?"}, {20, "not_known loop ?"}, {40, "not_known loop ?"}, {150, "not_known too_many_ways ?"}} {
		var rules, two []string
		for i := range c.rules {
			rules = append(rules, away("443", name, fmt.Sprintf("127.0.0.%d:443", i+1), "http"))
			two = append(two, away("443", name, fmt.Sprintf("127.0.0.%d:80", i+1), "http"), away("80", name, fmt.Sprintf("127.0.0.%d:443", i+1), "http"))
		}
		g := wholeHost(true, nil, strings.Join(rules, ",")).ground(t)
		start := time.Now()
		direct, tunnel := loosely(g.Named("n", name, recordA)), loosely(g.At("n", netip.Addr{}, 443, name, Hop{}))
		took := time.Since(start)
		if direct != c.want || tunnel != c.want {
			t.Errorf("%d rules: %q and %q through a tunnel, want %q", c.rules, direct, tunnel, c.want)
		}
		// Between two ports.
		g = wholeHost(true, nil, strings.Join(two, ",")).ground(t)
		start = time.Now()
		if on := g.Named("n", name, recordA); len(on) > maxFollowed || on[0].End != StateNotKnown {
			t.Errorf("%d rules between two ports: %d ends, %+v", c.rules, len(on), on[0])
		}
		if took += time.Since(start); took > time.Second {
			t.Errorf("%d rules took %s", c.rules, took)
		}
		t.Logf("%d rules took %s", c.rules, took)
	}
}

func TestAWildcardOfCaddyIsOneLabel(t *testing.T) {
	h := oneHost{units: []string{"caddy.service", "app.service"}, ports: map[string]string{"caddy.service": `"tcp/*:443"`},
		labels: map[string]map[string]string{"caddy.service": {"fronts": "whole"}},
		edges:  []graph.EdgeRecord{rule("caddy.service", relProxiesTo, "app.service", "*.example.org", "443", 7001)}}
	g := h.ground(t)
	if one, two := loosely(g.Named("n", "a.example.org", recordA)), loosely(g.Named("n", "a.b.example.org", recordA)); one != "app.service" || two != "machine no_rule" {
		t.Errorf("one label %q, two %q", one, two)
	}
	h.edges = append(h.edges, rule("caddy.service", relProxiesTo, "app.service", "", "443", 7001)) // for every host
	if got := loosely(h.ground(t).Named("n", "a.b.example.org", recordA)); got != "app.service" {
		t.Errorf("a site without a host: %q", got)
	}
}

func TestTargetsWithoutAnEdge(t *testing.T) {
	const name = "a.example.org"
	for _, c := range []struct{ target, want string }{
		{"127.0.0.1:7009", "nowhere nobody_listens"},
		{"localhost:7009", "nowhere nobody_listens"},
		{"[::1]:7009", "nowhere nobody_listens"},
		{"127.0.0.1:7002", "other.service"}, // it listens now
		{"198.51.100.7:8080", "outside host_elsewhere"},
		{"backend.example.com:8080", "outside host_elsewhere"},
		{"unix", "not_known unix_socket ?"},
		{"unknown", "not_known field_missing ?"},
		{"127.0.0.1:443", "not_known loop ?"}, // itself
	} {
		h := wholeHost(true, nil, away("443", name, c.target, "http"))
		g := h.ground(t)
		for what, on := range map[string][]Onward{"from outside": g.Named("n", name, recordA), "through a tunnel": g.At("n", netip.Addr{}, 443, name, Hop{})} {
			if got := loosely(on); got != c.want || on[0].Hops[0].Label != "nginx" {
				t.Errorf("%s %s: %q %+v, want %q", c.target, what, got, on, c.want)
			}
		}
		h.labels = nil // the rule proves itself
		if got := loosely(h.ground(t).Named("n", name, recordA)); got != c.want {
			t.Errorf("%s without the label: %q, want %q", c.target, got, c.want)
		}
	}

	// A list with a gap does not prove that nobody listens.
	h := wholeHost(true, nil, away("443", name, "127.0.0.1:7009", "http"))
	h.units = append(h.units, "docker.service") // whose containers are not listed
	if got := h.ground(t).Named("n", name, recordA); got[0].End != StateNotKnown || got[0].Reason != ReasonSourceSilent {
		t.Errorf("with a gap = %+v", got)
	}

	// Two ports with one rule are one end, and a block with two targets has two.
	rules := []string{away("80", name, "127.0.0.1:7009", "http"), away("443", name, "127.0.0.1:7009", "http"), away("443", name, "198.51.100.7:8080", "http"), away("443", "", "127.0.0.1:53", "udp")}
	h = wholeHost(true, []graph.EdgeRecord{rule("nginx.service", relProxiesTo, "app.service", name, "443", 7001)}, strings.Join(rules, ","))
	if got := loosely(h.ground(t).Named("n", name, recordA)); got != "nowhere nobody_listens, outside host_elsewhere, app.service" {
		t.Errorf("three targets = %q", got)
	}
	items := h.one(t, "nginx.service").Reaches.Items
	if len(items) != 2 || items[0].Kind != HopOutside || items[0].Label != "198.51.100.7" || items[0].Port != 8080 || items[0].How != HowConfigured || items[0].At == nil || items[1].Label != "app.service" {
		t.Errorf("reaches %+v", items)
	}
}

func TestAFrontBehindAFrontWithoutAnEdge(t *testing.T) {
	h := oneHost{units: []string{"outer.service", "nginx.service", "app.service"}, ports: map[string]string{"outer.service": `"tcp/0.0.0.0:443"`, "nginx.service": `"tcp/127.0.0.1:8080"`},
		labels:   map[string]map[string]string{"outer.service": {"fronts": "whole"}, "nginx.service": {"fronts": "whole"}},
		edges:    []graph.EdgeRecord{rule("outer.service", relProxiesTo, "nginx.service", "*.example.org", "443", 8080)},
		forwards: map[string]string{"nginx.service": away("127.0.0.1:8080", "a.example.org", "198.51.100.7:80", "http") + "," + away("127.0.0.1:8080", "b.example.org", "", "http")}}
	g := h.ground(t)
	for host, want := range map[string]string{"a.example.org": "outside host_elsewhere", "b.example.org": "nginx.service", "c.example.org": "nginx.service"} {
		on := g.Named("n", host, recordA)
		if got := loosely(on); got != want || len(on[0].Hops) < 2 {
			t.Errorf("%s: %q %+v, want %q", host, got, on, want)
		}
	}
}

func TestATunnelWithAFileOnTheMachine(t *testing.T) {
	const id = "6f1c0000-0000-4000-8000-000000000001"
	h := oneHost{units: []string{"cloudflared.service", "nginx.service", "app.service", "web.service"},
		ports:  map[string]string{"cloudflared.service": `"tcp/127.0.0.1:20241"`, "nginx.service": `"tcp/127.0.0.1:8080"`, "web.service": `"tcp/127.0.0.1:7002"`},
		labels: map[string]map[string]string{"cloudflared.service": {"fronts": "whole"}, "nginx.service": {"fronts": "whole"}},
		edges: []graph.EdgeRecord{
			rule("cloudflared.service", relProxiesTo, "app.service", "a.example.org", "", 7001),
			rule("cloudflared.service", relProxiesTo, "nginx.service", "*.example.org", "", 8080),
			rule("nginx.service", relProxiesTo, "web.service", "b.example.org", "8080", 7002),
		},
		forwards: map[string]string{"cloudflared.service": away("", "dead.example.org", "localhost:7009", "http") + "," + away("", "ssh.example.org", "10.66.0.20:22", "tcp") + "," +
			away("", "off.example.org", "", "") + "," + away("", "", "", "")}}
	g := h.ground(t)
	if !g.TunnelFile("n", id) {
		t.Fatal("the file is not known")
	}
	for host, want := range map[string]string{
		"a.example.org": "app.service", "b.example.org": "web.service", "c.example.org": "nginx.service",
		"dead.example.org": "nowhere nobody_listens", "ssh.example.org": "outside host_elsewhere", "off.example.org": "nowhere tunnel_answers", "a.example.net": "nowhere tunnel_no_rule",
	} {
		on := g.Tunnelled("n", id, host)
		if got := loosely(on); got != want || on[0].Hops[0].ID != "service:n/systemd/cloudflared.service" {
			t.Errorf("%s: %q %+v, want %q", host, got, on, want)
		}
	}
	// A request that arrives at an address does not pass the tunnel.
	if got := loosely(g.Named("n", "a.example.org", recordA)); got != "machine no_rule" {
		t.Errorf("from outside: %q", got)
	}

	known := func(change func(*oneHost)) bool {
		h := h
		h.units = slices.Clone(h.units)
		h.labels = map[string]map[string]string{"cloudflared.service": {"fronts": "whole"}}
		change(&h)
		return h.ground(t).TunnelFile("n", id)
	}
	for what, c := range map[string]struct {
		change func(*oneHost)
		want   bool
	}{
		"an older agent":   {func(h *oneHost) { h.labels = nil }, false},
		"its own tunnel":   {func(h *oneHost) { h.labels["cloudflared.service"]["tunnel"] = strings.ToUpper(id) }, true},
		"another tunnel":   {func(h *oneHost) { h.labels["cloudflared.service"]["tunnel"] = "x" }, false},
		"two connectors":   {func(h *oneHost) { h.units = append(h.units, "cloudflared-b.service") }, false},
		"it does not run":  {func(h *oneHost) { h.health = map[string]string{"cloudflared.service": "inactive"} }, false},
		"no second, no id": {func(*oneHost) {}, true},
		"two, and it is it": {func(h *oneHost) {
			h.units = append(h.units, "cloudflared-b.service")
			h.labels["cloudflared.service"]["tunnel"] = id
		}, true},
	} {
		if got := known(c.change); got != c.want {
			t.Errorf("%s: known = %t", what, got)
		}
	}
}

func TestWhoConnectsToWhom(t *testing.T) {
	connects := func(from, to string, port int) graph.EdgeRecord {
		e := rule(from, RelConnectsTo, to, "", "", port)
		delete(e.Attrs, "listen")
		return e
	}
	h := oneHost{units: []string{"nginx.service", "app.service", "db.service"}, ports: map[string]string{"nginx.service": `"tcp/0.0.0.0:443"`, "db.service": `"tcp/127.0.0.1:5432"`},
		edges: []graph.EdgeRecord{
			rule("nginx.service", relProxiesTo, "app.service", "a.example.org", "443", 7001),
			connects("nginx.service", "app.service", 7001), connects("app.service", "db.service", 5432), connects("app.service", "app.service", 7001),
		}}
	if got := written(h.one(t, "app.service").ReachedBy.Paths); !slices.Equal(got, []string{"a.example.org > edge-1? > nginx@443 > app.service:7001"}) {
		t.Errorf("app is reached by %q", got)
	}
	db := h.one(t, "db.service").ReachedBy
	if got := written(db.Paths); db.State != StateOK || !slices.Equal(got, []string{"edge-1 > app.service > db.service:5432"}) {
		t.Fatalf("db is reached by %q", got)
	}
	if hops := db.Paths[0].Hops; hops[1].How != HowSeen || hops[2].How != HowSeen || !hops[2].At.Equal(oneNow) {
		t.Errorf("hops = %+v", hops)
	}
	for unit, want := range map[string]string{"nginx.service": "app.service 7001 configured", "app.service": "db.service 5432 seen", "db.service": ""} {
		got := ""
		for _, i := range h.one(t, unit).Reaches.Items {
			got += fmt.Sprintf("%s %d %s", i.Label, i.Port, i.How)
		}
		if got != want {
			t.Errorf("%s reaches %q, want %q", unit, got, want)
		}
	}
	// A connection is no rule: it leads no name to a service.
	if g := h.ground(t); g.Behind("service:n/systemd/db.service") {
		t.Error("a connection counts as a front")
	}
}

func TestTheTimeOfAHandshake(t *testing.T) {
	for _, c := range []struct {
		what, at, within string
		want             time.Time
		seconds          int
	}{
		{"an older agent", "", "", oneNow, 21600},
		{"a round of 20 seconds", "2026-12-24T07:30:00Z", "20", oneNow.Add(-90 * time.Minute), 20},
		{"another zone", "2026-12-24T08:30:00+01:00", "20", oneNow.Add(-90 * time.Minute), 20},
		{"no duration", "2026-12-24T07:30:00Z", "", oneNow.Add(-90 * time.Minute), 0},
		{"a clock that is ahead", "2026-12-24T12:00:00Z", "20", oneNow, 20},
		{"no time", "yesterday", "20", oneNow, 21600},
		{"no number", "2026-12-24T07:30:00Z", "-5", oneNow, 21600},
	} {
		e := graph.EdgeRecord{From: "service:n/systemd/app.service", Rel: RelSecuredBy, To: "cert:n/lineage/certbot/x", ObservedAt: oneNow, Attrs: map[string]string{"port": "443", "current": "true"}}
		if c.at != "" {
			e.Attrs["at"] = c.at
		}
		if c.within != "" {
			e.Attrs["within_s"] = c.within
		}
		h := oneHost{units: []string{"app.service"}, ports: map[string]string{"app.service": `"tcp/0.0.0.0:443"`}, certs: []graph.EdgeRecord{e}}
		items := h.one(t, "app.service").Certificates.Items
		if len(items) != 1 || !items[0].At.Equal(c.want) || items[0].WithinS != c.seconds {
			t.Errorf("%s: %+v", c.what, items)
		}
		on := h.ground(t).Named("n", "a.example.org", recordA)
		if hop := on[0].Hops[0]; on[0].End != HopService || !hop.At.Equal(c.want) || hop.WithinS != c.seconds {
			t.Errorf("%s: hop %+v", c.what, hop)
		}
	}
}

func TestWhichPortsOfAContainerDockerForwards(t *testing.T) {
	const published, host = "tcp/0.0.0.0:8081", "tcp/0.0.0.0:9090"
	for _, c := range []struct {
		what            string
		s               Service
		published, host bool
	}{
		{"an older agent", Service{Supervisor: SupervisorCompose}, true, true},
		{"one published", Service{Supervisor: SupervisorCompose, Published: []string{published}}, true, false},
		{"in a range", Service{Supervisor: SupervisorContainer, Published: []string{"tcp/0.0.0.0:8080-8089"}}, true, false},
		{"none published", Service{Supervisor: SupervisorContainer, Published: []string{}}, false, false},
		{"on another way to write every address", Service{Supervisor: SupervisorContainer, Published: []string{"tcp/*:8081", "tcp/[::]:9090"}}, true, true},
		{"over UDP", Service{Supervisor: SupervisorContainer, Published: []string{"udp/0.0.0.0:8081"}}, false, false},
		{"no container", Service{Supervisor: "systemd"}, false, false},
	} {
		if a, b := c.s.PastInput(published), c.s.PastInput(host); a != c.published || b != c.host {
			t.Errorf("%s: %t %t", c.what, a, b)
		}
	}
}
