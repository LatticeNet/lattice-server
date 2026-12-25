package names

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

// newFleet is the fixture with the machines of the tests. edge-01 runs cloudflared.
func newFleet(t *testing.T, zones ...string) *fixture {
	f := newFixture(t, zones...)
	f.machines = []Machine{
		machine("a", "edge-01", "203.0.113.10", "2001:db8::10", "10.66.0.10", "192.168.1.10"),
		machine("b", "edge-02", "203.0.113.20", "10.66.0.20"),
		machine("c", "nat-01", "203.0.113.30"), machine("d", "nat-02", "203.0.113.30"),
	}
	f.machines[1].Hosts = []string{"Edge-02.provider.example."}
	f.machines[2].Hosts, f.machines[3].Hosts = []string{"nat.provider.example"}, []string{"nat.provider.example"}
	return f
}

func (f *fixture) record(typ, name, content string) {
	f.fake.Seed(cffake.Record{Type: typ, Name: name, Content: content})
}

func (f *fixture) proxied(typ, name, content string) {
	f.fake.Seed(cffake.Record{Type: typ, Name: name, Content: content, Proxied: true})
}

func (f *fixture) resolver() *Resolver {
	r := f.Resolver()
	r.Connect(func(nodeID string) bool { return nodeID == "a" }, func(string, string) bool { return false }, nil)
	return r
}

// quietFleet has the machines of the tests, current and without a single service.
type quietFleet struct{ services.Host }

func (quietFleet) Nodes() []model.Node {
	return []model.Node{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}, {ID: "z"}}
}

func (h quietFleet) NodeEntities(_ context.Context, nodeIDs []string, _ ...string) (graph.NodeSnapshot, error) {
	var snap graph.NodeSnapshot
	for _, id := range nodeIDs {
		snap.Sources = append(snap.Sources, graph.SourceRecord{NodeID: id, Collector: services.SourceUnits, Status: graph.StatusFresh, CapturedAt: time.Unix(1, 0)})
	}
	return snap, nil
}

func (f *fixture) ground() *services.Ground {
	f.t.Helper()
	g, err := services.FrontsOf(f.t.Context(), quietFleet{}, []string{"a", "b", "c", "d", "z"}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return g
}

// complete is why a machine without any name of the tests can have one.
func (f *fixture) complete() string {
	r := f.resolver()
	_, gap := r.OnPage(Page{NodeID: "z", Ground: f.ground(), May: func(string) bool { return true }})
	return cmp.Or(r.Unread(), gap)
}

// all follows every name.
func (f *fixture) all() (out []Way) {
	f.resolver().All(func(ways []Way) bool { out = append(out, ways...); return true })
	return out
}

// way writes a way in one line: "end reason node hop>hop".
func way(w Way) string {
	hops := []string{}
	for _, h := range w.Hops[1:] {
		text := h.Kind + ":" + h.Label
		if h.Wildcard != "" {
			text += "(" + h.Wildcard + ")"
		}
		hops = append(hops, text)
	}
	end := w.End
	if end == "" {
		end = "arrives"
	}
	return strings.TrimSpace(strings.Join(strings.Fields(end+" "+w.Reason+" "+w.NodeID), " ") + " | " + strings.Join(hops, " > "))
}

func (f *fixture) ways(name string) []string {
	f.t.Helper()
	out := []string{}
	ways, reason := f.resolver().Name(name)
	for _, w := range ways {
		out = append(out, way(w))
	}
	if len(ways) == 0 {
		out = append(out, "- "+reason)
	}
	return out
}

func (f *fixture) leads(name string, want ...string) {
	f.t.Helper()
	if got := f.ways(name); !slices.Equal(got, want) {
		f.t.Errorf("%s:\n got %q\nwant %q", name, got, want)
	}
}

func TestWhereRecordsLead(t *testing.T) {
	f := newFleet(t, "example.org", "sub.example.org", "example.net")
	f.record("A", "www.example.org", "203.0.113.10")
	f.record("AAAA", "www.example.org", "2001:db8::10")
	f.record("A", "mesh.example.org", "10.66.0.20")
	f.record("A", "shared.example.org", "203.0.113.30")
	f.record("A", "lan.example.org", "192.168.1.10")
	f.record("A", "nobody.example.org", "198.51.100.7")
	f.proxied("AAAA", "worker.example.org", "100::")
	f.proxied("A", "redirect.example.org", "192.0.2.1")
	f.record("AAAA", "unproxied-placeholder.example.org", "100::")
	f.record("CNAME", "chain.example.org", "WWW.example.org")
	f.record("CNAME", "provider.example.org", "edge-02.provider.example")
	f.record("CNAME", "two.example.org", "nat.provider.example")
	f.record("CNAME", "blog.example.org", "pages.example.com")
	f.record("CNAME", "broken.example.org", "missing.example.net")
	f.record("CNAME", "loop1.example.org", "loop2.example.org")
	f.record("CNAME", "loop2.example.org", "loop1.example.org")
	f.record("CNAME", "self.example.org", "self.example.org")
	for i := range 12 {
		f.record("CNAME", fmt.Sprintf("long%d.example.org", i), fmt.Sprintf("long%d.example.org", i+1))
	}
	f.record("MX", "mail.example.org", "mx.example.com")
	f.run()

	f.leads("www.example.org", "arrives a | machine:edge-01", "arrives a | machine:edge-01")
	f.leads("mesh.example.org", "arrives b | machine:edge-02")
	f.leads("shared.example.org", "not_known address_shared |")
	f.leads("lan.example.org", "not_known address_private |")
	f.leads("nobody.example.org", "outside address_unknown | outside:198.51.100.7")
	f.leads("worker.example.org", "outside host_elsewhere | outside:100::")
	f.leads("redirect.example.org", "outside host_elsewhere | outside:192.0.2.1")
	f.leads("unproxied-placeholder.example.org", "outside address_unknown | outside:100::")
	f.leads("chain.example.org", "arrives a | name:www.example.org > machine:edge-01", "arrives a | name:www.example.org > machine:edge-01")
	f.leads("provider.example.org", "arrives b | machine:edge-02")
	f.leads("two.example.org", "not_known address_shared |")
	f.leads("blog.example.org", "outside host_elsewhere | outside:pages.example.com")
	f.leads("broken.example.org", "nowhere no_record |")
	f.leads("loop1.example.org", "not_known loop | name:loop2.example.org")
	f.leads("self.example.org", "not_known loop |")
	if got := f.ways("long0.example.org"); len(got) != 1 || !strings.HasPrefix(got[0], "not_known loop ") || strings.Count(got[0], "name:") != maxSteps {
		t.Errorf("a long chain = %q", got)
	}
	f.leads("mail.example.org", "- no_record")
	f.leads("never.example.org", "- no_record")
	f.leads("example.com", "- dns_not_read")
}

func TestAWildcardAnswersAsInDNS(t *testing.T) {
	f := newFleet(t, "example.org", "sub.example.org")
	f.record("A", "*.example.org", "203.0.113.10")
	f.record("A", "exact.example.org", "203.0.113.20")
	f.record("TXT", "text.example.org", "x")
	f.record("A", "deep.parent.example.org", "203.0.113.20")
	f.record("A", "*.near.example.org", "203.0.113.20")
	f.record("NS", "other.example.org", "ns.example.com")
	f.record("A", "x.other.example.org", "203.0.113.10")
	f.record("A", "ns1.sub.example.org", "203.0.113.20")
	f.run()
	f.leads("any.example.org", "arrives a | machine:edge-01")
	f.leads("a.b.example.org", "arrives a | machine:edge-01") // every depth
	f.leads("exact.example.org", "arrives b | machine:edge-02")
	f.leads("x.exact.example.org", "- no_record") // below a name with records
	f.leads("text.example.org", "- no_record")    // a record of any type
	f.leads("x.near.example.org", "arrives b | machine:edge-02")
	f.leads("parent.example.org", "- name_parent")
	f.leads("other.example.org", "- delegated")
	f.leads("x.other.example.org", "- delegated")
	f.leads("any.sub.example.org", "- no_record") // the longest zone answers
	if ways, _ := f.resolver().Name("any.example.org"); ways[0].Hops[0].Wildcard != "*.example.org" || ways[0].Name != "any.example.org" {
		t.Errorf("the name hop = %+v", ways[0].Hops[0])
	}
	for _, w := range f.all() {
		if w.Name == "x.other.example.org" && w.Reason != ReasonDelegated {
			t.Errorf("a record below a delegation = %s", way(w))
		}
	}

	// A record that was not read can hide the wildcard.
	f.fake.Configure(func(c *cffake.Setup) { c.SetMissing(1) })
	f.run()
	f.leads("any.example.org", "- part_cut")
	f.leads("exact.example.org", "arrives b | machine:edge-02")
}

func TestZonesThatCloudflareDoesNotAnswerFor(t *testing.T) {
	f := newFleet(t, "pending.example", "partial.example", "paused.example")
	f.fake.Configure(func(c *cffake.Setup) {
		zones := c.Zones()
		zones[0].Status, zones[1].Type, zones[2].Paused = "pending", "partial", true
	})
	f.proxied("A", "a.pending.example", "203.0.113.10")
	f.proxied("A", "a.partial.example", "203.0.113.10")
	f.proxied("A", "a.paused.example", "203.0.113.10")
	f.run()
	f.leads("a.pending.example", "- zone_not_served")
	seen := map[string]Way{}
	for _, w := range f.all() {
		seen[w.Name] = w
	}
	for _, name := range []string{"a.pending.example", "a.partial.example"} {
		if w := seen[name]; w.End != EndNotKnown || w.Reason != ReasonZoneNotServed || f.resolver().Access(w).Reason != ReasonZoneNotServed {
			t.Errorf("%s = %+v", name, w)
		}
	}
	if w := seen["a.paused.example"]; w.NodeID != "a" || len(w.Doubt) != 0 || f.resolver().Access(w).State != AccessNoEffect {
		t.Errorf("a paused zone = %+v", w)
	}
}

func TestAnAddressThatBelongedToUs(t *testing.T) {
	const name, outside = "old.example.org", "outside address_unknown | outside:203.0.113.20"
	f := newFleet(t, "example.org")
	f.record("A", name, "203.0.113.20")
	f.run()
	f.leads(name, "arrives b | machine:edge-02")
	last := f.clock()
	was := func(want *Was) {
		t.Helper()
		ways, _ := f.resolver().Name(name)
		if got := ways[0].Was; fmt.Sprint(got) != fmt.Sprint(want) && *got != *want {
			t.Errorf("was = %+v, want %+v", got, want)
		}
	}
	reporting := func(interfaces ...string) Machine {
		m := machine("b", "edge-02", "203.0.113.21")
		m.Reported = true
		m.AddInterfaces(interfaces, false, true)
		return m
	}

	// Its interfaces have another public address.
	f.machines[1] = reporting("203.0.113.21/24", "10.0.0.5/8")
	f.later(time.Hour)
	f.run()
	f.leads(name, "nowhere address_released |")
	was(&Was{NodeID: "b", Label: "edge-02", Until: last})
	f.open() // the date outlives a restart
	f.Step(t.Context())
	f.leads(name, "nowhere address_released |")

	// Behind NAT the server sees only where its requests come from, which changes
	// when they go through a tunnel while the old address still leads to it.
	f.machines[1] = reporting("10.0.0.5/8", "2001:db8::20/64")
	f.leads(name, "not_known not_visible |")
	f.machines[1] = machine("b", "edge-02", "203.0.113.21") // no report of its interfaces
	f.leads(name, "not_known node_silent |")
	was(nil)
	f.machines[1].AddInterfaces([]string{"203.0.113.20/24", "10.7.7.7/8"}, false, false) // an old one
	f.leads(name, "not_known node_silent |")
	f.machines[1] = Machine{ID: "b", Label: "edge-02", Withheld: true}
	f.leads(name, "not_known withheld |")

	// Removed from Lattice, it can run and answer all the same.
	f.machines = f.machines[:1]
	f.leads(name, outside)
	was(&Was{NodeID: "b", Label: "edge-02", Until: last})
	// Another machine that withholds its addresses can have it now.
	f.machines = []Machine{f.machines[0], {ID: "e", Label: "edge-05", Withheld: true}}
	f.leads(name, outside)
	if ways, _ := f.resolver().Name(name); !slices.Equal(ways[0].Doubt, []string{DoubtWithheld}) {
		t.Errorf("doubt = %q", ways[0].Doubt)
	}
	f.machines[1] = reporting("203.0.113.21/24")
	f.machines = append(f.machines, Machine{ID: "e", Label: "edge-05", Withheld: true})
	f.leads(name, "not_known withheld |")
	f.machines = f.machines[:2]
	f.leads(name, "nowhere address_released |")

	// Neither an old nor a failed nor a cut list of records proves it.
	f.later(46 * time.Minute)
	f.leads(name, "not_known part_old |")
	f.fake.Fault("/zones/*/dns_records", cffake.Fault{Status: 500, Body: "x"})
	f.run()
	f.leads(name, "not_known part_failed |")
	f.fake.Fault("/zones/*/dns_records", cffake.Fault{})
	f.fake.Configure(func(c *cffake.Setup) { c.SetMissing(1) })
	f.run()
	f.leads(name, "not_known part_cut |")
}

func TestTheDateOfAnAddressIsWhenItsMachineWasSeen(t *testing.T) {
	f := newFleet(t, "example.org")
	seen := f.clock().Add(-3 * time.Hour)
	f.machines[1].Seen = seen
	f.run()
	f.later(time.Hour)
	f.run()
	if got := f.view().Addresses["203.0.113.20"].Until; !got.Equal(seen) {
		t.Errorf("until = %s, want %s", got, seen)
	}
	if got := f.view().Addresses["203.0.113.10"].Until; !got.Equal(f.clock()) {
		t.Errorf("until = %s for a machine that is online", got)
	}
	// Another machine that has it now and was seen later.
	f.machines[0] = machine("a", "edge-01", "203.0.113.20")
	f.run()
	if got := f.view().Addresses["203.0.113.20"]; got.NodeID != "a" || !got.Until.Equal(f.clock()) {
		t.Errorf("holder = %+v", got)
	}
}

func TestAnAddressInAnOldReportIsNotCalledSomebodyElses(t *testing.T) {
	f := newFleet(t, "example.org")
	f.record("A", "second.example.org", "198.51.100.8")
	f.record("A", "lan.example.org", "10.5.5.5")
	f.proxied("CNAME", "app.example.org", tunnelA+".cfargotunnel.com")
	f.machines[1].AddInterfaces([]string{"198.51.100.8/24", "10.5.5.5/8"}, false, false)
	f.tunnel(nil, cffake.Rule{Service: "http://198.51.100.8:80"})
	f.leads("second.example.org", "not_known node_silent |")
	f.leads("lan.example.org", "not_known node_silent |")
	f.leads("app.example.org", "not_known node_silent a | tunnel:home > machine:edge-01")
	f.machines[1].AddInterfaces([]string{"198.51.100.8/24"}, false, true)
	f.leads("second.example.org", "arrives b | machine:edge-02")
}

func TestAnUnknownAddressWhileAMachineWithholdsItsOwn(t *testing.T) {
	f := newFleet(t, "example.org")
	f.record("A", "x.example.org", "198.51.100.7")
	f.run()
	f.machines[1].Withheld = true
	ways, _ := f.resolver().Name("x.example.org")
	if ways[0].End != EndOutside || !slices.Equal(ways[0].Doubt, []string{DoubtWithheld}) {
		t.Errorf("way = %+v", ways[0])
	}
}

// tunnel sets the one tunnel of the fake.
func (f *fixture) tunnel(change func(*cffake.Tunnel), rules ...cffake.Rule) {
	tun := cffake.Tunnel{ID: tunnelA, Name: "home", Status: "healthy", ConfigSrc: "cloudflare", Account: "acc1", Origins: []string{"203.0.113.10"}, Rules: rules}
	if change != nil {
		change(&tun)
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetTunnels(tun) })
	f.run()
}

func TestWhereATunnelLeads(t *testing.T) {
	const name, via = "app.example.org", "tunnel:home"
	f := newFleet(t, "example.org")
	f.proxied("CNAME", name, tunnelA+".cfargotunnel.com")
	everything := cffake.Rule{Service: "http_status:404"}
	to := func(service string) cffake.Rule { return cffake.Rule{Hostname: name, Service: service} }

	for _, c := range []struct {
		what   string
		change func(*cffake.Tunnel)
		rules  []cffake.Rule
		want   []string
	}{
		{"localhost", nil, []cffake.Rule{to("http://localhost:8080"), everything}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"its own mesh address", nil, []cffake.Rule{to("http://10.66.0.10:8080")}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"its own private address", nil, []cffake.Rule{to("https://192.168.1.10")}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"the mesh address of another machine", nil, []cffake.Rule{to("ssh://10.66.0.20")}, []string{"arrives b | " + via + " > machine:edge-01 > machine:edge-02"}},
		{"a private address of nobody", nil, []cffake.Rule{to("http://192.168.7.7:80")}, []string{"not_known address_private a | " + via + " > machine:edge-01"}},
		{"a public address of nobody", nil, []cffake.Rule{to("http://198.51.100.7:80")}, []string{"outside address_unknown a | " + via + " > machine:edge-01 > outside:198.51.100.7"}},
		{"a shared address", nil, []cffake.Rule{to("http://203.0.113.30:80")}, []string{"not_known address_shared a | " + via + " > machine:edge-01"}},
		{"a name of the machine's network", nil, []cffake.Rule{to("http://nas.lan:80")}, []string{"not_known name_private a | " + via + " > machine:edge-01"}},
		{"a socket", nil, []cffake.Rule{to("unix:/run/app.sock")}, []string{"not_known unix_socket | " + via}},
		{"a proxy", nil, []cffake.Rule{to("socks-proxy")}, []string{"not_known tunnel_proxy | " + via}},
		{"bastion mode", nil, []cffake.Rule{{Hostname: name, Service: "http://localhost:80", OriginRequest: map[string]any{"bastionMode": true}}}, []string{"not_known tunnel_proxy | " + via}},
		{"no port", nil, []cffake.Rule{to("tcp://localhost")}, []string{"not_known field_missing | " + via}},
		{"a status", nil, []cffake.Rule{to("http_status:503"), everything}, []string{"nowhere tunnel_answers | " + via}},
		{"a test page", nil, []cffake.Rule{to("hello_world"), everything}, []string{"nowhere tunnel_answers | " + via}},
		{"only the rule for everything else", nil, []cffake.Rule{{Hostname: "x.example.org", Service: "http://localhost:1"}, everything}, []string{"nowhere tunnel_no_rule | " + via}},
		{"no rule at all", nil, []cffake.Rule{{Hostname: "x.example.org", Service: "http://localhost:1"}}, []string{"nowhere tunnel_no_rule | " + via}},
		{"a service for everything else", nil, []cffake.Rule{{Service: "http://localhost:8080"}}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"a wildcard over two levels", nil, []cffake.Rule{{Hostname: "*.org", Service: "http://localhost:8080"}}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"the first rule wins", nil, []cffake.Rule{to("http_status:503"), to("http://localhost:8080")}, []string{"nowhere tunnel_answers | " + via}},
		{"rules by path", nil, []cffake.Rule{{Hostname: name, Path: "^/api", Service: "http://10.66.0.20:9"}, to("http://localhost:8080"), everything},
			[]string{"arrives b | " + via + " > machine:edge-01 > machine:edge-02", "arrives a | " + via + " > machine:edge-01"}},
		{"only a path", nil, []cffake.Rule{{Hostname: name, Path: "^/api", Service: "http://localhost:9"}, everything},
			[]string{"arrives a | " + via + " > machine:edge-01", "nowhere tunnel_no_rule | " + via}},
		{"down", func(t *cffake.Tunnel) { t.Status = "down" }, []cffake.Rule{to("http://localhost:8080")}, []string{"nowhere tunnel_down | " + via}},
		{"never run", func(t *cffake.Tunnel) { t.Status = "inactive" }, []cffake.Rule{to("http://localhost:8080")}, []string{"nowhere tunnel_down | " + via}},
		{"degraded", func(t *cffake.Tunnel) { t.Status = "degraded" }, []cffake.Rule{to("http://localhost:8080")}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"configured on the machine", func(t *cffake.Tunnel) { t.ConfigSrc = "local" }, nil, []string{"not_known tunnel_file | " + via}},
		{"deleted", func(t *cffake.Tunnel) { t.Deleted = true }, nil, []string{"nowhere tunnel_missing | tunnel:"}},
		{"of another account", func(t *cffake.Tunnel) { t.Account = "acc2" }, nil, []string{"nowhere tunnel_missing | tunnel:"}},
		{"a connector nobody has", func(t *cffake.Tunnel) { t.Origins = []string{"198.51.100.9"} }, []cffake.Rule{to("http://localhost:1")}, []string{"not_known connector_unknown | " + via}},
		{"up without a connector", func(t *cffake.Tunnel) { t.Origins = nil }, []cffake.Rule{to("http://localhost:1")}, []string{"not_known connector_unknown | " + via}},
		{"two connectors", func(t *cffake.Tunnel) { t.Origins = []string{"203.0.113.10", "203.0.113.20"} }, []cffake.Rule{to("http://localhost:1")}, []string{"not_known connector_unknown | " + via}},
		{"two addresses of one machine", func(t *cffake.Tunnel) { t.Origins = []string{"203.0.113.10", "2001:db8::10"} }, []cffake.Rule{to("http://localhost:1")}, []string{"arrives a | " + via + " > machine:edge-01"}},
		{"behind a shared address", func(t *cffake.Tunnel) { t.Origins = []string{"203.0.113.30"} }, []cffake.Rule{to("http://localhost:1")}, []string{"not_known address_shared | " + via}},
		{"a machine without cloudflared", func(t *cffake.Tunnel) { t.Origins = []string{"203.0.113.20"} }, []cffake.Rule{to("http://localhost:1")}, []string{"not_known connector_unknown | " + via}},
	} {
		f.tunnel(c.change, c.rules...)
		if got := f.ways(name); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.what, got, c.want)
		}
	}

	f.tunnel(nil, cffake.Rule{Hostname: name, Path: "^/api", Service: "http://localhost:9", OriginRequest: map[string]any{"httpHostHeader": "inner.lan:8443"}}, to("http://localhost:8"))
	ways, _ := f.resolver().Name(name)
	if len(ways) != 2 || ways[0].URLPath != "^/api" || ways[0].Host != "inner.lan" || ways[0].Local.Port != 9 || ways[1].Host != name || ways[1].URLPath != "" {
		t.Errorf("ways = %+v", ways)
	}
}

// Nothing that a tunnel lacks is told as missing while a part of it is not known.
func TestARuleWithAPathThatCannotBeShownIsNotForEverything(t *testing.T) {
	for _, path := range []string{"\u200b", " ", "\u202e\u2028"} {
		f := newFleet(t, "example.org")
		f.proxied("CNAME", "app.example.org", tunnelA+".cfargotunnel.com")
		f.tunnel(nil, cffake.Rule{Path: path, Service: "http_status:404"}, cffake.Rule{Hostname: "app.example.org", Path: path, Service: "http_status:403"},
			cffake.Rule{Hostname: "app.example.org", Service: "http://localhost:80"})
		f.leads("app.example.org", "nowhere tunnel_answers | tunnel:home", "nowhere tunnel_answers | tunnel:home", "arrives a | tunnel:home > machine:edge-01")
		if ways, _ := f.resolver().Name("app.example.org"); ways[0].URLPath != "\ufffd" || ways[2].URLPath != "" {
			t.Errorf("%q is shown as %q", path, ways[0].URLPath)
		}
	}
}

func TestATunnelIsNotCalledMissingWithoutProof(t *testing.T) {
	const name = "app.example.org"
	down := func(t *cffake.Tunnel) { t.Status = "down" }
	gone := func(t *cffake.Tunnel) { t.Deleted = true }
	for _, c := range []struct {
		what, path string
		change     func(*cffake.Tunnel)
		proven     string
	}{
		{"missing", "/accounts/acc1/cfd_tunnel", gone, "nowhere tunnel_missing | tunnel:"},
		{"down", "/accounts/acc1/cfd_tunnel", down, "nowhere tunnel_down | tunnel:home"},
		{"no rule", "/accounts/acc1/cfd_tunnel/*/configurations", nil, "nowhere tunnel_no_rule | tunnel:home"},
	} {
		start := func() *fixture {
			f := newFleet(t, "example.org")
			f.proxied("CNAME", name, tunnelA+".cfargotunnel.com")
			f.tunnel(c.change, cffake.Rule{Service: "http_status:404"})
			f.leads(name, c.proven)
			return f
		}
		reason := func(f *fixture, want string) {
			t.Helper()
			if got := f.ways(name); len(got) != 1 || !strings.HasPrefix(got[0], "not_known "+want) {
				t.Errorf("%s, %s: %q", c.what, want, got)
			}
		}
		f := start()
		f.fake.Fault(c.path, cffake.Fault{Status: 403, Code: 1, Message: "no"})
		f.run()
		reason(f, ReasonPermission)
		f = start()
		f.fake.Fault(c.path, cffake.Fault{Status: 500, Body: "x"})
		f.run()
		reason(f, ReasonPartFailed)
		f = start()
		f.later(46 * time.Minute)
		reason(f, ReasonPartOld)
	}

	f := newFleet(t, "example.org")
	f.proxied("CNAME", name, tunnelA+".cfargotunnel.com")
	many := []cffake.Tunnel{}
	for i := range maxTunnels + 1 {
		many = append(many, cffake.Tunnel{ID: fmt.Sprint(i), Status: "down", ConfigSrc: "local", Account: "acc1"})
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetTunnels(many...) })
	f.run()
	f.leads(name, "not_known part_cut | tunnel:")
	f = newFleet(t, "example.org")
	f.proxied("CNAME", name, tunnelA+".cfargotunnel.com")
	f.fake.Fault("/accounts/acc1/cfd_tunnel", cffake.Fault{Status: 500, Body: "x"})
	f.run()
	f.leads(name, "not_known part_failed | tunnel:")
	// The connectors of a tunnel that is up.
	f = newFleet(t, "example.org")
	f.proxied("CNAME", name, tunnelA+".cfargotunnel.com")
	f.fake.Fault("/accounts/acc1/cfd_tunnel/*/connections", cffake.Fault{Status: 403, Code: 1, Message: "x"})
	f.tunnel(nil, cffake.Rule{Service: "http://localhost:1"})
	f.leads(name, "not_known permission | tunnel:home")
}

func TestAHostOutsideNeedsTheWholeListOfZones(t *testing.T) {
	f := newFleet(t, "example.org", "example.net")
	f.record("CNAME", "a.example.org", "b.example.com")
	f.run()
	f.fake.Fault("/zones", cffake.Fault{Status: 500, Body: "x"})
	f.run()
	f.leads("a.example.org", "not_known part_failed |")
}

func TestNamesThatOnlyRulesTellOf(t *testing.T) {
	f := newFleet(t, "example.org")
	f.proxied("CNAME", "*.example.org", tunnelA+".cfargotunnel.com")
	f.record("A", "own.example.org", "203.0.113.20")
	f.tunnel(nil, cffake.Rule{Hostname: "app.example.org", Service: "http://localhost:8080"}, cffake.Rule{Hostname: "own.example.org", Service: "http://localhost:1"},
		cffake.Rule{Hostname: "x.example.com", Service: "http://localhost:1"}, cffake.Rule{Service: "http_status:404"})
	r := f.Resolver()
	r.Connect(func(string) bool { return true }, func(string, string) bool { return false }, []string{"front.example.org", "~^regex", "_", ""})
	got := map[string]string{}
	r.All(func(ways []Way) bool { got[ways[0].Name] = ways[0].End + ways[0].NodeID; return true })
	want := map[string]string{"*.example.org": "nowhere", "app.example.org": "a", "front.example.org": "nowhere", "own.example.org": "b"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWhetherAllNamesAreKnown(t *testing.T) {
	f := newFleet(t, "example.org")
	if got := f.complete(); got != ReasonNever {
		t.Errorf("before the first run: %q", got)
	}
	f.record("A", "www.example.org", "203.0.113.10")
	f.record("CNAME", "loop.example.org", "loop.example.org")
	f.run()
	if got := f.complete(); got != "" {
		t.Errorf("a whole import: %q", got)
	}
	f.record("A", "lan.example.org", "192.168.1.1")
	f.run()
	if got := f.complete(); got != ReasonUnfollowed {
		t.Errorf("a private address: %q", got)
	}
	f.proxied("CNAME", "t.example.org", tunnelA+".cfargotunnel.com")
	f.fake.Fault("/accounts/acc1/cfd_tunnel", cffake.Fault{Status: 403, Code: 1, Message: "x"})
	f.run()
	if got := f.complete(); got != ReasonPermission {
		t.Errorf("without the permission for tunnels: %q", got)
	}
	f.later(46 * time.Minute)
	if got := f.complete(); got != ReasonPartOld {
		t.Errorf("old: %q", got)
	}
	f.file = ""
	f.open()
	f.Step(t.Context())
	if got := f.complete(); got != ImportOff {
		t.Errorf("off: %q", got)
	}
}

func TestWhichPrivateAddressesCanBeOfAMachine(t *testing.T) {
	var f *fixture
	fresh := func() {
		f = newFleet(t, "example.org")
		f.machines[0].AddInterfaces([]string{"203.0.113.10/24", "192.168.1.10/24", "169.254.7.7/16"}, false, true)
		f.machines[0].Reported = true
	}
	gaps := func(what, reported, silent string) {
		t.Helper()
		f.run()
		for id, want := range map[string]string{"a": reported, "b": silent} {
			if _, got := f.resolver().OnPage(Page{NodeID: id, Ground: f.ground(), May: func(string) bool { return true }}); got != want {
				t.Errorf("%s: names of %s = %q, want %q", what, id, got, want)
			}
		}
	}
	fresh()
	f.record("A", "local.example.org", "127.0.0.1")
	f.record("AAAA", "local.example.org", "::1")
	gaps("loopback", "", "")
	f.record("A", "nas.example.org", "192.168.1.77")
	f.proxied("CNAME", "printer.example.org", tunnelA+".cfargotunnel.com")
	f.tunnel(nil, cffake.Rule{Hostname: "printer.example.org", Service: "http://192.168.1.78"})
	f.leads("printer.example.org", "not_known address_private a | tunnel:home > machine:edge-01")
	gaps("another host in a private network", "", ReasonUnfollowed)
	for _, own := range []string{"192.168.1.10", "169.254.7.7"} {
		fresh()
		f.record("A", "own.example.org", own)
		gaps(own, ReasonUnfollowed, ReasonUnfollowed)
	}
}

func TestAccessBeforeAName(t *testing.T) {
	const name = "app.example.org"
	app := func(name string, uris []string, decisions ...string) map[string]any {
		out := map[string]any{"id": name, "name": name, "type": "self_hosted", "domain": "ignored.example.org"}
		destinations := []map[string]any{}
		for _, uri := range uris {
			destinations = append(destinations, map[string]any{"type": "public", "uri": uri})
		}
		out["destinations"] = destinations
		policies := []map[string]any{}
		for _, d := range decisions {
			policies = append(policies, map[string]any{"decision": d})
		}
		out["policies"] = policies
		return out
	}
	with := func(a map[string]any, key string, value any) map[string]any { a[key] = value; return a }
	overrides := []map[string]any{{"type": "public", "uri": name, "overrides": []map[string]any{{"behavior": "public", "path_pattern": "/health"}}}}
	for _, c := range []struct {
		what string
		apps []map[string]any
		want string
	}{
		{"no app", nil, `{"state":"none"}`},
		{"another host", []map[string]any{app("x", []string{"other.example.org", "*.app.example.org"}, "allow")}, `{"state":"none"}`},
		{"its app", []map[string]any{app("wide", []string{"*.example.org"}, "deny"), app("App", []string{"https://App.example.org/*"}, "allow", "non_identity", "allow")},
			`{"state":"app","app":"App","host":"app.example.org","decisions":["allow","non_identity"]}`},
		{"a part of a label", []map[string]any{app("wide", []string{"*.example.org"}, "deny"), app("part", []string{"ap*.example.org"}, "allow")},
			`{"state":"app","app":"part","host":"ap*.example.org","decisions":["allow"]}`},
		{"an open door", []map[string]any{app("App", []string{name}, "allow", "bypass")}, `{"state":"bypass","app":"App","host":"app.example.org","decisions":["allow","bypass"]}`},
		{"only a path", []map[string]any{app("App", []string{name + "/admin"}, "allow")}, `{"state":"paths","paths":["app.example.org/admin"]}`},
		{"an app and a path", []map[string]any{app("Api", []string{name + "/api"}, "bypass"), app("App", []string{name}, "allow")},
			`{"state":"app","app":"App","host":"app.example.org","decisions":["allow"],"paths":["app.example.org/api"]}`},
		{"a public path", []map[string]any{with(app("App", nil, "allow"), "destinations", overrides)},
			`{"state":"app","app":"App","host":"app.example.org","decisions":["allow"],"paths":["app.example.org/health"]}`},
		{"the older list of hosts", []map[string]any{{"id": "1", "name": "Old", "type": "self_hosted", "domain": "x.example.org", "self_hosted_domains": []string{"y.example.org", name}, "policies": []any{}}}, `{"state":"app","app":"Old","host":"app.example.org"}`},
		{"the oldest field", []map[string]any{{"id": "1", "name": "Old", "type": "self_hosted", "domain": name, "policies": []any{}}}, `{"state":"app","app":"Old","host":"app.example.org"}`},
		{"destinations count before both", []map[string]any{with(app("App", []string{"z.example.org"}), "self_hosted_domains", []string{name})}, `{"state":"none"}`},
		{"a bookmark", []map[string]any{{"id": "1", "type": "bookmark", "domain": name}}, `{"state":"none"}`},
		{"an app for Workers", []map[string]any{with(app("W", nil, "allow"), "destinations", []map[string]any{{"type": "all_workers"}})}, `{"state":"not_known","reason":"worker_app"}`},
		{"a private network", []map[string]any{with(app("P", nil, "allow"), "destinations", []map[string]any{{"type": "private", "cidr": "10.0.0.0/8"}})}, `{"state":"none"}`},
		{"an unknown destination", []map[string]any{with(app("N", nil, "allow"), "destinations", []map[string]any{{"type": "new"}})}, `{"state":"not_known","reason":"app_unclear"}`},
		{"an unknown type", []map[string]any{{"id": "1", "type": "new", "domain": name, "policies": []any{}}}, `{"state":"not_known","reason":"app_unclear"}`},
	} {
		f := newFleet(t, "example.org")
		f.proxied("A", name, "203.0.113.10")
		f.fake.Configure(func(s *cffake.Setup) { s.SetApps("acc1", c.apps...) })
		f.run()
		ways, _ := f.resolver().Name(name)
		if got, _ := json.Marshal(f.resolver().Access(ways[0])); string(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.what, got, c.want)
		}
	}
}

func TestAccessIsNoneOnlyFromAWholeList(t *testing.T) {
	const name = "app.example.org"
	check := func(f *fixture, name string, want services.Access) {
		t.Helper()
		ways, _ := f.resolver().Name(name)
		if got := f.resolver().Access(ways[0]); got.State != want.State || got.Reason != want.Reason {
			t.Errorf("access = %+v, want %+v", got, want)
		}
	}
	unknown := func(reason string) services.Access {
		return services.Access{State: EndNotKnown, Reason: reason}
	}
	f := newFleet(t, "example.org")
	f.proxied("A", name, "203.0.113.10")
	f.record("A", "plain.example.org", "203.0.113.10")
	f.record("CNAME", "chain.example.org", name)
	f.proxied("A", "*.wild.example.org", "203.0.113.10")
	f.fake.Configure(func(c *cffake.Setup) {
		c.SetApps("acc1", map[string]any{"id": "1", "type": "self_hosted", "domain": "one.wild.example.org", "policies": []any{}})
	})
	f.run()
	check(f, name, services.Access{State: AccessNone})
	check(f, "plain.example.org", services.Access{State: AccessNoEffect})
	check(f, "chain.example.org", unknown(ReasonChainProxied))
	check(f, "*.wild.example.org", unknown(ReasonWildcardName))
	f.later(46 * time.Minute)
	check(f, name, unknown(ReasonPartOld))
	f.fake.Fault("/accounts/acc1/access/apps", cffake.Fault{Status: 503, Body: "x"})
	f.run()
	check(f, name, unknown(ReasonPartFailed))
	f.fake.Fault("/accounts/acc1/access/apps", cffake.Fault{Status: 403, Code: 10000, Message: "x"})
	f.run()
	check(f, name, unknown(ReasonPermission))
	f.fake.Fault("/accounts/acc1/access/apps", cffake.Fault{})
	many := []map[string]any{}
	for i := range maxApps + 1 {
		many = append(many, map[string]any{"id": fmt.Sprint(i), "type": "bookmark"})
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetApps("acc1", many...) })
	f.run()
	check(f, name, unknown(ReasonPartCut))
}

// Records multiply: many names to one that has many addresses.
func TestTheWaysOfANameAndOfAnAnswerHaveALimit(t *testing.T) {
	f := newFleet(t, "example.org")
	for i := range maxWays {
		f.record("A", "wide.example.org", fmt.Sprintf("198.51.100.%d", i))
		f.record("A", "wider.example.org", fmt.Sprintf("198.51.100.%d", i))
	}
	f.record("A", "wider.example.org", "203.0.113.10")
	f.record("CNAME", "to-wide.example.org", "wide.example.org")
	f.record("CNAME", "to-wider.example.org", "wider.example.org")
	f.record("CNAME", "on.example.org", "to-wider.example.org")
	f.proxied("CNAME", "tunnel.example.org", tunnelA+".cfargotunnel.com")
	rules := []cffake.Rule{}
	for i := range maxWays + 1 {
		rules = append(rules, cffake.Rule{Hostname: "tunnel.example.org", Path: fmt.Sprintf("^/%d", i), Service: "http_status:404"})
	}
	f.tunnel(nil, rules...)
	if got := f.ways("wide.example.org"); len(got) != maxWays {
		t.Errorf("%d ways", len(got))
	}
	if got := f.ways("to-wide.example.org"); len(got) != maxWays {
		t.Errorf("%d ways over a CNAME", len(got))
	}
	for _, name := range []string{"wider.example.org", "to-wider.example.org", "on.example.org", "tunnel.example.org"} {
		f.leads(name, "not_known too_many_ways |")
	}
	ways, _ := f.resolver().Name("to-wider.example.org")
	if a := f.resolver().Access(ways[0]); a.State != EndNotKnown || a.Reason != ReasonTooManyWays {
		t.Errorf("access = %+v", a)
	}
	rows, whole := f.resolver().Rows(nil, func(string) bool { return true }, true)
	if !whole || len(rows) != 2*maxWays+4 {
		t.Errorf("%d rows, whole %t", len(rows), whole)
	}

	for i := range maxRows/maxWays + 1 {
		f.record("CNAME", fmt.Sprintf("many%d.example.org", i), "wide.example.org")
	}
	f.run()
	rows, whole = f.resolver().Rows(nil, func(string) bool { return true }, true)
	of := map[string]int{}
	for _, row := range rows {
		of[row.Name]++
	}
	if whole || len(rows) > maxRows || len(rows) < maxRows-maxWays {
		t.Errorf("%d rows, whole %t", len(rows), whole)
	}
	for name, n := range of {
		if strings.HasPrefix(name, "many") && n != maxWays {
			t.Errorf("%s has %d rows", name, n)
		}
	}
	if got := f.complete(); got != ReasonUnfollowed {
		t.Errorf("complete = %q", got)
	}
}

func TestANameThatWasNotReachedIsNotElsewhere(t *testing.T) {
	f := newFleet(t, "example.org")
	for i := range maxWays {
		f.record("A", "wide.example.org", fmt.Sprintf("198.51.100.%d", i))
	}
	f.record("A", "push.example.org", "203.0.113.10")
	f.record("A", "early.example.org", "203.0.113.20")
	f.run()
	page := func() map[string]string {
		t.Helper()
		var paths []services.Path
		for _, name := range []string{"early.example.org", "push.example.org", "none.example.org", "push.example.net"} {
			paths = append(paths, services.Path{Name: name, Hops: []services.Hop{{Kind: services.HopName, Label: name}, {Kind: services.HopMachine, ID: "z"}}})
		}
		out, gap := f.resolver().OnPage(Page{NodeID: "z", Ground: f.ground(), Paths: paths, May: func(string) bool { return true }})
		reasons := map[string]string{"names": gap}
		for _, p := range out {
			reasons[p.Name] = p.Hops[1].Reason
		}
		return reasons
	}
	want := map[string]string{"names": "", "early.example.org": "dns_elsewhere", "push.example.org": "dns_elsewhere", "none.example.org": "no_record", "push.example.net": "dns_not_read"}
	if got := page(); !maps.Equal(got, want) {
		t.Errorf("with every way followed: %v", got)
	}
	for i := range maxRows / maxWays {
		f.record("CNAME", fmt.Sprintf("many%d.example.org", i), "wide.example.org")
	}
	f.run()
	want["names"], want["push.example.org"], want["none.example.org"] = ReasonUnfollowed, ReasonUnfollowed, ReasonUnfollowed
	if got := page(); !maps.Equal(got, want) {
		t.Errorf("with too many ways: %v", got)
	}
}

// "If you have multiple A or AAAA records on the same name and at least one of them
// is proxied, Cloudflare will treat all A or AAAA records on this name as being
// proxied."
func TestOneProxiedAddressMakesAllOfANameProxied(t *testing.T) {
	f := newFleet(t, "example.org")
	f.proxied("A", "www.example.org", "203.0.113.10")
	f.record("AAAA", "www.example.org", "2001:db8::10")
	f.record("A", "plain.example.org", "203.0.113.10")
	f.fake.Configure(func(c *cffake.Setup) {
		c.SetApps("acc1", map[string]any{"id": "1", "name": "Site", "type": "self_hosted", "domain": "www.example.org", "policies": []any{}})
	})
	f.run()
	rows, _ := f.resolver().Rows(nil, func(string) bool { return true }, true)
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	for _, row := range rows {
		www := row.Name == "www.example.org"
		if row.Proxied != www || *row.Path[0].Proxied != www || slices.Contains(row.Doubt, DoubtProxied) != www || www != (row.Access.State == AccessApp) {
			t.Errorf("%s %s = %+v", row.Name, row.Type, row)
		}
	}
}

func TestAccessNeverCoversAWholeWildcard(t *testing.T) {
	for _, c := range []struct{ host, decision, star, deep, open string }{
		{"*.example.org", "allow", "not_known wildcard_name", "none ", "app "},
		{"open.example.org", "bypass", "not_known wildcard_name", "none ", "bypass "},
		{"*.example.org/admin", "allow", "not_known wildcard_name", "none ", "paths "},
		{"*.deep.example.org", "allow", "not_known wildcard_name", "none ", "none "},
		{"open.example.net", "allow", "none ", "none ", "none "},
	} {
		f := newFleet(t, "example.org")
		f.proxied("A", "*.example.org", "203.0.113.10")
		f.fake.Configure(func(s *cffake.Setup) {
			s.SetApps("acc1", map[string]any{"id": "1", "type": "self_hosted", "domain": c.host, "policies": []map[string]any{{"decision": c.decision}}})
		})
		f.run()
		for name, want := range map[string]string{"*.example.org": c.star, "a.b.example.org": c.deep, "open.example.org": c.open} {
			ways, _ := f.resolver().Name(name)
			if a := f.resolver().Access(ways[0]); a.State+" "+a.Reason != want {
				t.Errorf("an app for %s before %s = %+v", c.host, name, a)
			}
		}
	}
}

func TestARecordCountsBeforeAStatedHostName(t *testing.T) {
	f := newFleet(t, "example.org")
	f.machines[1].Hosts = append(f.machines[1].Hosts, "home.example.org", "gone.example.org")
	f.proxied("A", "home.example.org", "203.0.113.10") // edge-01 now
	f.record("CNAME", "push.example.org", "home.example.org")
	f.record("CNAME", "old.example.org", "gone.example.org")
	f.record("CNAME", "nat.example.org", "edge-02.provider.example")
	f.run()
	f.leads("home.example.org", "arrives a | machine:edge-01")
	f.leads("push.example.org", "arrives a | name:home.example.org > machine:edge-01")
	f.leads("old.example.org", "nowhere no_record |")
	f.leads("nat.example.org", "arrives b | machine:edge-02")
	ways, _ := f.resolver().Name("push.example.org")
	if a := f.resolver().Access(ways[0]); a.Reason != ReasonChainProxied {
		t.Errorf("access = %+v", a)
	}
	ways, _ = f.resolver().Name("nat.example.org")
	if h := ways[0].Hops[1]; h.How != services.HowStated || h.At == nil {
		t.Errorf("the step to a stated host = %+v", h)
	}
}
