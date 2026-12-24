package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

// What an agent sends from S4 part 5 on, beside what one before it sends.

const pageTunnel = "service:node-a/systemd/cloudflared.service"

// change reports the units of a node again with one of them changed.
func (f *namesFixture) change(nodeID, name string, change func(*observed)) {
	f.t.Helper()
	units := slices.Clone(f.lists[nodeID+"/units"])
	i := slices.IndexFunc(units, func(o observed) bool { return o.name == name })
	if i < 0 {
		f.t.Fatalf("no %s on %s", name, nodeID)
	}
	units[i].labels = maps.Clone(units[i].labels)
	change(&units[i])
	f.units(nodeID, units...)
	f.minute()
}

func frontEdge(rel, to, name, listen, port string, seq int) model.GraphEdge {
	attrs := map[string]string{"target_port": port}
	if name != "" {
		attrs["server_name"] = name
	}
	if listen != "" {
		attrs["listen"] = listen
	}
	return model.GraphEdge{To: to, Rel: rel, Seq: seq, Attrs: attrs}
}

func forwardRules(rules ...string) string { return `{"rules":[` + strings.Join(rules, ",") + `]}` }

func forwardRule(name, listen, target string) string {
	return fmt.Sprintf(`{"listen":%q,"server_name":%q,"target":%q,"proto":"http"}`, listen, name, target)
}

func (f *namesFixture) namesOf(id string) services.Section {
	f.t.Helper()
	page, raw := f.page(id)
	checkSections(f.t, id, raw)
	return *page.ReachedBy.Names
}

func TestAFrontReadWholeSettlesTheNamesOfItsMachine(t *testing.T) {
	f := newNamesFixture(t)
	f.change("node-a", "nginx.service", func(o *observed) {
		o.links = []model.GraphEdge{frontEdge("proxies_to", "systemd/bark-server.service", "a.example.org", "443", "7001", 1), frontEdge("proxies_to", "systemd-user/1000/notes.service", "*.example.org", "443", "7100", 2)}
	})
	for _, name := range []string{"a.example.org", "b.example.org", "example.org"} {
		f.record("A", name, "203.0.113.10", false)
	}
	f.behindTunnel("t.example.org", "https://localhost:443")
	f.read()
	f.leads("b.example.org", "not_known rule_by_wildcard")
	f.leads("t.example.org", "not_known rule_by_wildcard")
	for _, id := range []string{pageBark, pageUser} {
		if got := f.namesOf(id); got != services.NotKnown("unfollowed") {
			t.Errorf("names of %s from an older agent = %+v", id, got)
		}
	}

	f.change("node-a", "nginx.service", func(o *observed) { o.labels["fronts"] = "whole" })
	f.leads("a.example.org", "service "+pageBark)
	f.leads("b.example.org", "service "+pageUser)
	f.leads("t.example.org", "service "+pageUser)
	f.leads("example.org", "machine no_rule")
	for _, id := range []string{pageBark, pageUser, pageNginx, pageSSH} {
		if got := f.namesOf(id); got != (services.Section{State: "ok"}) {
			t.Errorf("names of %s = %+v", id, got)
		}
	}
	// realm and cloudflared were not read whole.
	if page, _ := f.page(pageBark); !slices.Contains(page.ReachedBy.NotVisible, "other_fronts") {
		t.Errorf("not visible = %q", page.ReachedBy.NotVisible)
	}
	f.change("node-a", "realm.service", func(o *observed) { o.labels["fronts"] = "whole" })
	f.change("node-a", "cloudflared.service", func(o *observed) { o.labels["fronts"] = "whole" })
	if page, _ := f.page(pageBark); !slices.Contains(page.ReachedBy.NotVisible, "other_fronts") {
		t.Errorf("a front on node-b can lead here without a name: not visible %q", page.ReachedBy.NotVisible)
	}
}

func TestWhereAFrontLeadsOffItsMachine(t *testing.T) {
	f := newNamesFixture(t)
	f.change("node-a", "nginx.service", func(o *observed) {
		o.labels["fronts"] = "whole"
		o.forwards = forwardRules(forwardRule("dead.example.org", "443", "127.0.0.1:7999"), forwardRule("away.example.org", "443", "192.0.2.80:8080"), forwardRule("host.example.org", "443", "backend.example.com:443"),
			forwardRule("mesh.example.org", "443", "10.66.0.77:29991"), forwardRule("own.example.org", "443", "10.66.0.10:9000"), forwardRule("lan.example.org", "443", "192.168.7.7:80"), forwardRule("nas.example.org", "443", "nas:80"),
			forwardRule("quiet.example.org", "443", "10.66.0.77:1"), forwardRule("nat.example.org", "443", "198.51.100.77:1"))
	})
	for _, name := range []string{"push", "dead", "away", "host", "mesh", "own", "lan", "nas", "quiet", "nat"} {
		f.record("A", name+".example.org", "203.0.113.10", false)
	}
	f.read()
	const hidden = "service:node-b/systemd/hidden.service"
	f.leads("push.example.org", "service "+pageBark)
	f.leads("dead.example.org", "nowhere nobody_listens")
	f.leads("away.example.org", "outside host_elsewhere")
	f.leads("host.example.org", "outside host_elsewhere")
	f.leads("mesh.example.org", "service "+hidden)
	f.leads("own.example.org", "service "+pageUser) // through realm
	f.leads("lan.example.org", "not_known address_private")
	f.leads("nas.example.org", "not_known name_private")
	f.leads("quiet.example.org", "nowhere nobody_listens")
	f.leads("nat.example.org", "not_known not_visible") // no interface of node-b has the address
	for _, row := range f.names().Names {
		kinds := ""
		for _, h := range row.Path {
			kinds += h.Kind + ":" + h.Label + " "
		}
		want, node := map[string]string{
			"dead.example.org": "name:dead.example.org machine:name-node-a service:nginx ",
			"away.example.org": "name:away.example.org machine:name-node-a service:nginx outside:192.0.2.80 ",
			"mesh.example.org": "name:mesh.example.org machine:name-node-a service:nginx machine:elsewhere service:hidden.service ",
			"lan.example.org":  "name:lan.example.org machine:name-node-a service:nginx ",
		}[row.Name], map[string]string{"mesh.example.org": "node-b", "quiet.example.org": "node-b"}[row.Name]
		if want != "" && kinds != want || node != "" && row.NodeID != node {
			t.Errorf("%s on %s: %s", row.Name, row.NodeID, kinds)
		}
	}

	page, _ := f.page(pageNginx)
	var got []string
	for _, h := range page.Reaches.Items {
		got = append(got, fmt.Sprintf("%s %s %s %d %s", h.Kind, h.ID, h.Label, h.Port, h.How))
	}
	want := []string{
		"outside  192.0.2.80 8080 configured", "outside  192.168.7.7 80 configured", "outside  backend.example.com 443 configured", "outside  nas 80 configured",
		"machine node-b elsewhere 1 configured", "service " + hidden + " hidden.service 29991 configured",
		"service " + pageRelay + " realm relay 9000 configured", "service " + pageBark + " Bark push server 7001 configured",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("nginx reaches\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Whoever may not read node-b learns that something is hidden, and not what.
	confined, raw := f.pageAs(f.token(pageScopes, "node-a"), pageNginx)
	if n := len(confined.Reaches.Items); n != 7 || confined.Reaches.Items[n-1] != (services.Hop{Kind: "hidden"}) {
		t.Errorf("a confined caller sees %+v", confined.Reaches.Items)
	}
	for _, secret := range ofNodeB {
		if text := strings.ReplaceAll(string(raw), `"kind":"hidden"`, ""); strings.Contains(text, secret) {
			t.Errorf("a confined caller sees %q", secret)
		}
	}
}

func TestATunnelThatAFileConfigures(t *testing.T) {
	f := newNamesFixture(t)
	f.homeFile = true
	f.behindTunnel("app.example.org", "")
	f.behindTunnel("dead.example.org", "")
	f.behindTunnel("none.example.org", "")
	rules := func(o *observed) {
		o.links = []model.GraphEdge{frontEdge("proxies_to", "systemd/bark-server.service", "app.example.org", "", "7001", 1)}
		o.forwards = forwardRules(`{"server_name":"dead.example.org","target":"localhost:7999","proto":"http"}`, `{"target":""}`)
	}
	f.change("node-a", "cloudflared.service", rules)
	f.read()
	f.leads("app.example.org", "not_known tunnel_file")
	if got := f.namesOf(pageBark); got != services.NotKnown("unfollowed") {
		t.Errorf("names of Bark from an older agent = %+v", got)
	}

	f.change("node-a", "cloudflared.service", func(o *observed) { o.labels["fronts"] = "whole" })
	f.leads("app.example.org", "service "+pageBark)
	f.leads("dead.example.org", "nowhere nobody_listens")
	f.leads("none.example.org", "nowhere tunnel_no_rule")
	page, _ := f.page(pageBark)
	at := slices.IndexFunc(page.ReachedBy.Paths, func(p services.Path) bool { return p.Name == "app.example.org" })
	if at < 0 {
		t.Fatalf("paths = %+v", page.ReachedBy.Paths)
	}
	hops := page.ReachedBy.Paths[at].Hops
	if len(hops) != 5 || hops[1].Kind != "tunnel" || hops[2].ID != "node-a" || hops[2].How != "cloudflare" || hops[3].ID != pageTunnel || hops[3].How != "configured" || hops[4].Port != 7001 {
		t.Errorf("hops = %+v", hops)
	}
	// nginx on the machine is not read whole, but no name arrives at it.
	if got := *page.ReachedBy.Names; got != (services.Section{State: "ok"}) {
		t.Errorf("names of Bark = %+v", got)
	}

	// Another machine follows the file as well.
	const other = "service:node-b/systemd/hidden.service"
	if got := f.namesOf(other); got != (services.Section{State: "ok"}) {
		t.Errorf("names on node-b = %+v", got)
	}
	f.change("node-a", "cloudflared.service", func(o *observed) {
		o.forwards = forwardRules(`{"server_name":"dead.example.org","target":"10.66.0.77:29991","proto":"http"}`, `{"target":""}`)
	})
	f.leads("dead.example.org", "service "+other)
	page, _ = f.page(other)
	if p := page.ReachedBy.Paths; *page.ReachedBy.Names != (services.Section{State: "ok"}) || len(p) != 1 || p[0].Name != "dead.example.org" || len(p[0].Hops) != 6 || p[0].Hops[4].ID != "node-b" {
		t.Errorf("node-b behind the tunnel of node-a is reached by %+v, names %+v", p, page.ReachedBy.Names)
	}
}

// An A record leads to node-b, whose nginx proxies to a service of node-a.
func TestAFrontOnAnotherMachineLeadsHere(t *testing.T) {
	f := newNamesFixture(t)
	front := listening("nginx.service", "tcp/0.0.0.0:443")
	front.labels["fronts"] = "whole"
	front.forwards = forwardRules(forwardRule("shop.example.org", "443", "10.66.0.10:8081"))
	f.units("node-b", append(slices.Clone(f.lists["node-b/units"]), front)...)
	f.record("A", "shop.example.org", "198.51.100.77", false)
	f.read()
	f.leads("shop.example.org", "service "+pageShop)

	page, _ := f.page(pageShop)
	paths := page.ReachedBy.Paths
	if len(paths) != 1 || *page.ReachedBy.Names != (services.Section{State: "ok"}) || !slices.Contains(page.ReachedBy.NotVisible, "other_fronts") {
		t.Fatalf("reached by %+v, names %+v", page.ReachedBy, page.ReachedBy.Names)
	}
	var hops []string
	for _, h := range paths[0].Hops {
		hops = append(hops, h.Kind+" "+h.ID+" "+h.How)
	}
	if want := []string{"name  ", "machine node-b cloudflare", "service service:node-b/systemd/nginx.service configured", "machine node-a configured", "service " + pageShop + " configured"}; !slices.Equal(hops, want) {
		t.Errorf("hops = %q", hops)
	}
	// Whoever may not read node-b learns that a name lacks, and nothing about it.
	confined, raw := f.pageAs(f.token(pageScopes, "node-a"), pageShop)
	if *confined.ReachedBy.Names != services.NotKnown("unfollowed") || len(confined.ReachedBy.Paths) != 0 || len(leaks(t, raw)) > 0 || strings.Contains(string(raw), "shop.example.org") {
		t.Errorf("a confined caller gets %+v, leaks %q", confined.ReachedBy, leaks(t, raw))
	}

	ok, open := services.Section{State: "ok"}, services.NotKnown("unfollowed")
	names := func(what string, want services.Section, change func(*observed)) {
		t.Helper()
		f.change("node-b", "nginx.service", change)
		if got := f.namesOf(pageShop); got != want {
			t.Errorf("%s: names = %+v, want %+v", what, got, want)
		}
	}
	names("a rule that leads elsewhere", ok, func(o *observed) { o.forwards = forwardRules(forwardRule("shop.example.org", "443", "192.0.2.80:80")) })
	names("a host that only node-b can resolve", open, func(o *observed) { o.forwards = forwardRules(forwardRule("shop.example.org", "443", "web:80")) })
	names("no rule for the name", ok, func(o *observed) { o.forwards = forwardRules(forwardRule("x.example.org", "443", "10.66.0.10:8081")) })
	names("a rule without a name that can take it", open, func(o *observed) { o.forwards = forwardRules(forwardRule("", "443", "10.66.0.10:8081")) })
	names("a relay that forwards everything here", open, func(o *observed) {
		o.forwards = forwardRules(`{"listen":"443","target":"10.66.0.10:8081","proto":"tcp"}`)
	})
	names("a relay that forwards everything elsewhere", ok, func(o *observed) {
		o.forwards = forwardRules(`{"listen":"443","target":"192.0.2.80:80","proto":"tcp"}`)
	})
	names("rules that cannot be read", open, func(o *observed) { o.forwards = `{"rules":7}` })
	names("an older agent", open, func(o *observed) { o.forwards = ""; delete(o.labels, "fronts") })
	f.units("node-b", slices.DeleteFunc(slices.Clone(f.lists["node-b/units"]), func(o observed) bool { return o.name == "nginx.service" })...)
	f.minute()
	if got := f.namesOf(pageShop); got != ok {
		t.Errorf("no front on node-b: names = %+v", got)
	}
	f.silence("node-b")
	f.minutes(8)
	f.cookies, f.csrf = loginSession(t, f.handler)
	if got := f.namesOf(pageShop); got != open {
		t.Errorf("node-b is silent: names = %+v", got)
	}
}

// The rules of nginx lead to addresses of its own machine, on which it listens.
func TestRulesToTheAddressesOfTheMachineAreBounded(t *testing.T) {
	f := newNamesFixture(t)
	f.record("A", "a.example.org", "203.0.113.10", false)
	for _, c := range []struct {
		addresses int
		want      string
	}{{1, "not_known loop"}, {80, "not_known too_many_ways"}} {
		var rules, own []string
		for i := range c.addresses {
			own = append(own, fmt.Sprintf("10.9.0.%d/24", i+1))
			rules = append(rules, forwardRule("a.example.org", "443", fmt.Sprintf("10.9.0.%d:443", i+1)))
		}
		f.guards["node-a"].Interfaces = []model.GuardInterface{{Name: "eth0", Addresses: own[:(len(own)+1)/2]}, {Name: "eth1", Addresses: own[(len(own)+1)/2:]}}
		f.change("node-a", "nginx.service", func(o *observed) { o.labels["fronts"], o.forwards = "whole", forwardRules(rules...) })
		f.read()
		f.cookies, f.csrf = loginSession(t, f.handler)
		start := time.Now()
		f.leads("a.example.org", c.want)
		f.page(pageNginx)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%d addresses took %s", c.addresses, took)
		}
	}
}

func TestAUDPRuleIsNotATCPService(t *testing.T) {
	f := newNamesFixture(t)
	f.change("node-a", "realm.service", func(o *observed) {
		o.forwards = forwardRules(`{"listen":"0.0.0.0:9001","target":"10.66.0.77:29991","proto":"udp"}`)
	})
	reached := func() string {
		page, _ := f.page(pageRelay)
		for _, h := range page.Reaches.Items {
			if h.Port == 29991 {
				return h.Kind + " " + h.ID + " " + h.Protocol
			}
		}
		return ""
	}
	if got := reached(); got != "machine node-b udp" {
		t.Errorf("beside a TCP service: %q", got)
	}
	f.units("node-b", append(slices.Clone(f.lists["node-b/units"]), listening("game.service", "udp/0.0.0.0:29991"))...)
	f.minute()
	if got := reached(); got != "service service:node-b/systemd/game.service udp" {
		t.Errorf("with a UDP service: %q", got)
	}
}

func TestAConnectionIsOnBothPages(t *testing.T) {
	f := newNamesFixture(t)
	f.change("node-a", "bark-server.service", func(o *observed) {
		o.links = []model.GraphEdge{{To: "systemd-user/1000/notes.service", Rel: "connects_to", Seq: 1, Attrs: map[string]string{"target_port": "7100"}}}
	})
	bark, _ := f.page(pageBark)
	if items := bark.Reaches.Items; len(items) != 1 || items[0].ID != pageUser || items[0].Port != 7100 || items[0].How != "seen" || items[0].At == nil {
		t.Errorf("Bark reaches %+v", items)
	}
	notes, _ := f.page(pageUser)
	paths := notes.ReachedBy.Paths
	if len(paths) != 2 || paths[1].Name != "" || len(paths[1].Hops) != 3 || paths[1].Hops[1].ID != pageBark || paths[1].Hops[1].How != "seen" || paths[1].Hops[2].Port != 7100 {
		t.Errorf("the notes are reached by %+v", paths)
	}
}

func TestTheFirewallAndTheHostPortsOfAContainer(t *testing.T) {
	f := newPageFixture(t)
	shop := func(listen string) serviceFirewall {
		o := composeService("shop", "web", "shop:1", "active", "running")
		o.listen = listen
		f.containers("node-a", o)
		f.minute()
		page, _ := f.page(pageShop)
		return page.Firewall
	}
	const ports = `"ports":["tcp/0.0.0.0:8081","tcp/0.0.0.0:8443","tcp/127.0.0.1:6060"]`
	for _, c := range []struct{ what, listen, want string }{
		{"an older agent", `{` + ports + `}`, "not_known container 0, not_known container 0, not_known container 0"},
		{"one published", `{` + ports + `,"published":["tcp/0.0.0.0:8081"]}`, "not_known container 0, yes  1, no loopback 0"},
		{"none published", `{` + ports + `,"published":[]}`, "yes  1, yes  1, no loopback 0"},
	} {
		var got []string
		for _, l := range shop(c.listen).Listeners {
			got = append(got, fmt.Sprintf("%s %s %d", l.Applies, l.Reason, len(l.Rules)))
		}
		if text := strings.Join(got, ", "); text != c.want {
			t.Errorf("%s: %q, want %q", c.what, text, c.want)
		}
	}
}

func TestTheTimeOfAHandshakeOnThePage(t *testing.T) {
	f := newPageFixture(t)
	page, _ := f.page(pageNginx)
	for _, c := range page.Certificates.Items {
		if c.WithinS != 21600 {
			t.Errorf("from an older agent: %+v", c)
		}
	}
	at := f.clock.now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	for i := range f.certs["node-a"] {
		f.certs["node-a"][i].at, f.certs["node-a"][i].within = at.Format(time.RFC3339), "20"
	}
	f.minutes(2)
	page, _ = f.page(pageNginx)
	if len(page.Certificates.Items) != 2 {
		t.Fatalf("certificates = %+v", page.Certificates)
	}
	for _, c := range page.Certificates.Items {
		if !c.At.Equal(at) || c.WithinS != 20 {
			t.Errorf("at %s within %d, want %s", c.At, c.WithinS, at)
		}
	}
}
