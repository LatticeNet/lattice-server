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
	if page, _ := f.page(pageBark); slices.Contains(page.ReachedBy.NotVisible, "other_fronts") || !slices.Contains(page.ReachedBy.NotVisible, "clients") {
		t.Errorf("not visible with all fronts read = %q", page.ReachedBy.NotVisible)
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

	// Another machine follows the file as well, until a rule leaves this one.
	const other = "service:node-b/systemd/hidden.service"
	if got := f.namesOf(other); got != (services.Section{State: "ok"}) {
		t.Errorf("names on node-b = %+v", got)
	}
	f.change("node-a", "cloudflared.service", func(o *observed) {
		o.forwards = forwardRules(`{"server_name":"dead.example.org","target":"10.66.0.77:29991","proto":"http"}`, `{"target":""}`)
	})
	f.leads("dead.example.org", "service "+other)
	if got := f.namesOf(other); got != services.NotKnown("unfollowed") {
		t.Errorf("names on node-b with a rule that can lead there = %+v", got)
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
