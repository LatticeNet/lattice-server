package server

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

const pageMixed = "service:node-a/systemd/mixed.service"

// packet is new traffic that arrives at a machine.
type packet struct{ iface, source, proto string }

// chainLine is one rule of a rendered ruleset, read from its text.
type chainLine struct {
	iface, proto, action, comment string
	sources                       []netip.Prefix
	ports                         []int
}

var chainLineRe = regexp.MustCompile(`^(?:iifname "([^"]+)" ?)?(?:ip6? saddr (@wg_peers4|\{[^}]*\}|\S+) )?(?:(tcp|udp) dport \{ ([^}]*) \} |meta l4proto (tcp|udp) )?(accept|drop)(?: comment "([^"]*)")?$`)

// readChain reads the operator's part of the input chain, which follows what the
// renderer always accepts.
func readChain(t *testing.T, ruleset string) (out []chainLine) {
	t.Helper()
	mesh := regexp.MustCompile(`elements = \{ (\S+) \}`).FindStringSubmatch(ruleset)[1]
	_, chain, _ := strings.Cut(ruleset, "neighbour discovery\"\n")
	chain, _, ok := strings.Cut(chain, "counter drop")
	if !ok {
		t.Fatalf("no input chain in\n%s", ruleset)
	}
	for _, text := range strings.Split(strings.TrimSpace(chain), "\n") {
		m := chainLineRe.FindStringSubmatch(strings.TrimSpace(text))
		if m == nil {
			t.Fatalf("cannot read the rule %q", text)
		}
		line := chainLine{iface: m[1], proto: m[3] + m[5], action: m[6], comment: m[7]}
		for _, source := range strings.Split(strings.Trim(strings.ReplaceAll(m[2], "@wg_peers4", mesh), "{} "), ", ") {
			if source == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(source)
			if err != nil {
				addr := netip.MustParseAddr(source)
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			line.sources = append(line.sources, prefix)
		}
		for _, port := range strings.Split(m[4], ", ") {
			if n, err := strconv.Atoi(port); err == nil {
				line.ports = append(line.ports, n)
			}
		}
		out = append(out, line)
	}
	return out
}

func (l chainLine) takes(p packet, port int) bool {
	return (l.iface == "" || l.iface == p.iface) && (l.proto == "" || l.proto == p.proto) && (len(l.ports) == 0 || slices.Contains(l.ports, port)) &&
		(len(l.sources) == 0 || slices.ContainsFunc(l.sources, func(s netip.Prefix) bool { return s.Contains(netip.MustParseAddr(p.source)) }))
}

// mixedAddresses says on which interface node-a has each address.
var mixedAddresses = map[string]string{"203.0.113.10": "eth0", "2001:db8::10": "eth0", "10.66.0.10": "wg0", "100.64.0.10": "tailscale0"}

// mixedPeers are machines that talk to node-a, by the interface they arrive on. A
// router of the tailnet can bring in others with addresses of their own.
var mixedPeers = map[string][]string{
	"eth0":       {"192.0.2.5", "198.51.100.77", "203.0.113.200", "2001:db8:5::1", "2001:db8:77::1"},
	"wg0":        {"10.66.0.50", "10.66.0.77", "10.66.0.99"},
	"tailscale0": {"100.64.0.77", "198.51.100.77"},
}

// packetsTo lists what can arrive at a listener.
func packetsTo(l services.Listener) (out []packet) {
	addr, err := netip.ParseAddr(l.Host)
	for iface, peers := range mixedPeers {
		if err == nil && !addr.IsUnspecified() && mixedAddresses[l.Host] != iface {
			continue
		}
		for _, peer := range peers {
			if err == nil && addr != netip.IPv6Unspecified() && netip.MustParseAddr(peer).Is4() != addr.Is4() {
				continue
			}
			out = append(out, packet{iface, peer, l.Proto})
		}
	}
	return out
}

func guardRule(id, action, proto string, from, to int, remote model.NetEndpoint) model.GuardRule {
	return model.GuardRule{ID: id, Action: action, Direction: model.NetDirIngress, Protocol: proto, Ports: []model.GuardPortRange{{From: from, To: to}}, Remote: remote}
}

// newMixedFixture is newPageFixture with a service that listens on every kind of
// address, and rules of every kind.
func newMixedFixture(t *testing.T) *attentionFixture {
	t.Helper()
	f := newPageFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	b, _ := f.store.Node("node-b")
	b.PublicIPv6 = "2001:db8:77::1"
	must(f.store.UpsertNode(b))
	must(f.store.UpsertNode(model.Node{ID: "node-c", Name: "no address yet"}))
	for id, members := range map[string][]string{"ng-empty": {}, "ng-silent": {"node-c"}, "ng-peers": {"node-b", "node-c"}} {
		must(f.store.UpsertGroup(model.Group{ID: id, Name: id, Slug: id, Members: members}))
	}
	must(f.store.UpsertGuardZone(model.GuardZone{ID: "tailnet", Name: "Tailnet", Interfaces: []string{"tailscale0"}}))

	zone := func(id string) model.NetEndpoint { return model.NetEndpoint{Kind: model.NetRefZone, ZoneID: id} }
	cidr := func(raw string) model.NetEndpoint { return model.NetEndpoint{Kind: model.NetRefCIDR, CIDR: raw} }
	group := func(id string) model.NetEndpoint { return model.NetEndpoint{Kind: model.NetRefGroup, GroupID: id} }
	allow, deny, tcp, udp := model.NetRuleAllow, model.NetRuleDeny, model.NetProtoTCP, model.NetProtoUDP
	_, err := f.store.UpsertSecurityGroup(model.SecurityGroup{ID: "mixed", Name: "Mixed", Rules: []model.GuardRule{
		guardRule("public-web", allow, tcp, 443, 444, zone(model.GuardZonePublic)),
		guardRule("public-quic", allow, udp, 443, 443, zone(model.GuardZonePublic)),
		guardRule("mesh-one-of-the-pool", allow, tcp, 8005, 8005, zone(model.GuardZoneWireGuard)),
		guardRule("office-pool", allow, tcp, 8000, 8999, cidr("192.0.2.0/24")),
		guardRule("everybody", allow, tcp, 9000, 9000, model.NetEndpoint{Kind: model.NetRefAny}),
		guardRule("peers", allow, tcp, 7000, 7000, group("ng-peers")),
		guardRule("nobody", allow, tcp, 443, 443, group("ng-empty")),
		guardRule("nobody-known", allow, tcp, 443, 443, group("ng-silent")),
	}})
	must(err)
	f.editBinding(func(b *model.NodeGuardBinding) {
		b.GroupIDs, b.ZoneIDs = []string{"mixed"}, []string{"tailnet"}
		b.Overrides = []model.GuardRule{
			guardRule("not-that-peer", deny, tcp, 443, 443, cidr("10.66.0.99/32")),
			guardRule("not-that-machine", deny, tcp, 443, 9000, model.NetEndpoint{Kind: model.NetRefNode, NodeID: "node-b"}),
		}
		// The compiler takes at most 1024 ports in one rule.
		b.Overrides[1].Ports = []model.GuardPortRange{{From: 443, To: 443}, {From: 9000, To: 9000}}
	})
	f.applyFirewall()
	report := f.guards["node-a"]
	for addr, name := range mixedAddresses {
		report.Interfaces = append(report.Interfaces, model.GuardInterface{Name: name, Addresses: []string{addr}, Up: true})
	}
	f.units("node-a", append(slices.Clone(f.lists["node-a/units"]), listening("mixed.service",
		"tcp/0.0.0.0:443", "tcp/203.0.113.10:444", "tcp/[2001:db8::10]:443", "tcp/10.66.0.10:443", "tcp/10.66.0.10:8000-8010", "tcp/203.0.113.10:8000-8010",
		"tcp/100.64.0.10:443", "tcp/127.0.0.1:443", "udp/0.0.0.0:443", "udp/10.66.0.10:443", "tcp/[::]:9000", "tcp/*:7000", "tcp/10.66.0.10:7000", "tcp/0.0.0.0:6000"))...)
	f.minutes(2)
	f.cookies, f.csrf = loginSession(t, f.handler)
	return f
}

func (f *attentionFixture) ruleset() string {
	f.t.Helper()
	var out netGuardReviewResponse
	f.get("/api/netguard/review?node_id=node-a", &out)
	if out.Review.CompileError != "" {
		f.t.Fatal(out.Review.CompileError)
	}
	return out.Review.Ruleset
}

// The page lists under a listener the rules that take traffic to it, in the order
// of the ruleset that the node gets, and no others.
func TestThePageListsTheRulesThatTheRulesetHasForEachListener(t *testing.T) {
	f := newMixedFixture(t)
	chain := readChain(t, f.ruleset())
	page, _ := f.page(pageMixed)
	if page.Firewall.ConfirmedAt == nil || len(page.Firewall.Listeners) != 14 {
		t.Fatalf("firewall = %+v", page.Firewall)
	}
	named := map[string]bool{}
	for _, row := range page.Firewall.Listeners {
		l, _ := services.ParseListener(row.Listen)
		want := []string{}
		for _, line := range chain {
			// A rule with sources of both families has a line for each.
			if l.Loopback() || len(want) > 0 && want[len(want)-1] == line.comment {
				continue
			}
			for port := l.First; port <= l.Last; port++ {
				if slices.ContainsFunc(packetsTo(l), func(p packet) bool { return line.takes(p, port) }) {
					want = append(want, line.comment)
					break
				}
			}
		}
		got := []string{}
		for _, r := range row.Rules {
			name := r.ID
			if zone, ok := strings.CutPrefix(r.ID, "zone:"); ok {
				name = "trusted zone " + zone
			}
			got = append(got, name)
			named[name] = true
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the page has %q, the ruleset %q", row.Listen, got, want)
		}
		if l.Loopback() != (row.Applies == "no") {
			t.Errorf("%s applies %s", row.Listen, row.Applies)
		}
	}
	// Every kind of rule was compared, and those that the compiler leaves out are
	// not on the page.
	for _, name := range []string{"trusted zone tailnet", "not-that-peer", "not-that-machine", "public-web", "public-quic", "mesh-one-of-the-pool", "office-pool", "everybody", "peers"} {
		if !named[name] {
			t.Errorf("no listener has the rule %s", name)
		}
	}
	if named["nobody"] || named["nobody-known"] {
		t.Errorf("rules that name no address are listed: %v", named)
	}
}

// Without a deny the compiler moves broad allows to the end and drops their names,
// so what counts is whether anything gets in.
func TestAListenerWithoutAnAllowIsClosedInTheRuleset(t *testing.T) {
	f := newMixedFixture(t)
	f.editBinding(func(b *model.NodeGuardBinding) { b.Overrides = nil })
	chain := readChain(t, f.ruleset())
	page, _ := f.page(pageMixed)
	open := 0
	for _, row := range page.Firewall.Listeners {
		l, _ := services.ParseListener(row.Listen)
		if l.Loopback() {
			continue
		}
		admits := false
		for port := l.First; port <= l.Last; port++ {
			for _, p := range packetsTo(l) {
				admits = admits || slices.ContainsFunc(chain, func(line chainLine) bool { return line.takes(p, port) })
			}
		}
		if admits != (len(row.Rules) > 0) {
			t.Errorf("%s: the ruleset lets somebody in: %t, the page has %+v", row.Listen, admits, row.Rules)
		}
		if admits {
			open++
		}
	}
	if open == 0 || open == len(page.Firewall.Listeners)-1 {
		t.Errorf("%d of %d listeners are open: nothing was compared", open, len(page.Firewall.Listeners))
	}
}

func TestARuleAboutAMachineSaysThatItsIPv6AddressIsLeftOut(t *testing.T) {
	f := newMixedFixture(t)
	remotes := func() map[string]string {
		out := map[string]string{}
		page, _ := f.page(pageMixed)
		for _, l := range page.Firewall.Listeners {
			for _, r := range l.Rules {
				out[r.ID] = r.Remote
			}
		}
		return out
	}
	got := remotes()
	if got["not-that-machine"] != "elsewhere (not its IPv6 address)" || got["peers"] != "node group ng-peers (not the IPv6 addresses)" || got["everybody"] != "any" {
		t.Errorf("remotes = %q", got)
	}
	b, _ := f.store.Node("node-b")
	b.PublicIPv6 = ""
	if err := f.store.UpsertNode(b); err != nil {
		t.Fatal(err)
	}
	if got := remotes(); got["not-that-machine"] != "elsewhere" || got["peers"] != "node group ng-peers" {
		t.Errorf("remotes without an IPv6 address = %q", got)
	}
}

func TestAConfinedCallerSeesNoRuleOfAnEmptyNodeGroup(t *testing.T) {
	f := newPageFixture(t)
	for id, members := range map[string][]string{"ng-1": {"node-a"}, "ng-empty": {}} {
		if err := f.store.UpsertGroup(model.Group{ID: id, Name: id, Slug: id, Members: members}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.store.UpsertSecurityGroup(model.SecurityGroup{ID: "shared", Name: "Shared", Rules: []model.GuardRule{
		guardRule("nobody", model.NetRuleAllow, model.NetProtoTCP, 443, 443, model.NetEndpoint{Kind: model.NetRefGroup, GroupID: "ng-empty"})}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpsertNodeGroupGuardBinding(model.NodeGroupGuardBinding{GroupID: "ng-1", SecurityGroupIDs: []string{"shared"}}); err != nil {
		t.Fatal(err)
	}
	page, _ := f.pageAs(f.token(pageScopes, "node-a"), pageNginx)
	for _, r := range page.Firewall.Listeners[0].Rules {
		if r.Group != nil && r.Group.ID == "shared" {
			t.Errorf("a rule for nobody is listed: %+v", r)
		}
	}
}

func TestTheFirewallNamesTheTablesOfOthers(t *testing.T) {
	f := newPageFixture(t)
	check := func(when string, tables []string, unseen bool) {
		t.Helper()
		f.cookies, f.csrf = loginSession(t, f.handler)
		page, _ := f.page(pageNginx)
		if fw := page.Firewall; !slices.Equal(fw.OtherTables, tables) || slices.Contains(fw.NotVisible, "other_tables") != unseen {
			t.Errorf("%s: %q, not visible %q", when, fw.OtherTables, fw.NotVisible)
		}
	}
	check("only tables of Lattice", nil, false)
	f.guards["node-a"].ForeignTables = []string{"inet filter", "inet lattice_knock", "inet lattice_policy", "ip nat"}
	f.minutes(1)
	check("a table of the operator's own", []string{"inet filter", "ip nat"}, false)
	delete(f.guards, "node-a")
	f.clock.advance(2 * guardRealityStaleAfter)
	f.reportAll()
	check("no report for a while", nil, true)
}

func TestTheIndexHasTheNamesThatOperatorsGave(t *testing.T) {
	f := newPageFixture(t)
	name := "Push relay"
	row := f.row(strings.TrimPrefix(pageNginx, "service:"))
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"name": name, "items": []services.SignItem{{ID: row.ID, ObservedHash: row.ObservedHash}}}, nil); status != http.StatusOK {
		t.Fatalf("declare = %d", status)
	}
	if _, err := f.store.UpsertWorkloadUnit(workloadRecord("wl-relay", "Old relay", "node-a", "realm.service", f.clock.now())); err != nil {
		t.Fatal(err)
	}
	var index struct {
		Services []services.IndexEntry `json:"services"`
	}
	f.get("/api/services/index", &index)
	got := map[string]string{}
	for _, e := range index.Services {
		if e.SignedName != "" {
			got[e.ID] = e.SignedName
		}
	}
	// bark-server.service is signed too, under the name it has anyway.
	if len(got) != 2 || got[pageNginx] != name || got[pageRelay] != "Old relay" {
		t.Errorf("signed names = %q", got)
	}
	token := f.token([]string{"node:read"}, "node-b")
	decodeOK(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/services/index", "", token), "index", &index)
	for _, e := range index.Services {
		if e.SignedName != "" || e.NodeID != "node-b" {
			t.Errorf("a caller confined to node-b sees %+v", e)
		}
	}
}
