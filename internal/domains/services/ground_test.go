package services

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/graph"
)

func (h oneHost) ground(t *testing.T) *Ground {
	t.Helper()
	g, err := GroundOf(t.Context(), h, []string{"n"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// ends writes where a request goes: "service app.service", "not_known rule_by_wildcard".
func ends(list []Onward) (out string) {
	for _, on := range list {
		if out != "" {
			out += ", "
		}
		if on.End == HopService {
			out += on.ServiceID[len("service:n/systemd/"):]
		} else {
			out += on.End + " " + on.Reason
		}
	}
	return out
}

var (
	recordA    = netip.MustParseAddr("203.0.113.10")
	recordAAAA = netip.MustParseAddr("2001:db8::10")
)

func TestAFrontHasToTakeTheRequest(t *testing.T) {
	const yes, no = "app.service", "not_known front_not_listening"
	for _, c := range []struct {
		what, listen, ports string
		v4, v6              string
	}{
		{"the usual pair of nginx", "443", `"tcp/0.0.0.0:443","tcp/[::]:443"`, yes, yes},
		{"the same, IPv6 first", "[::]:443", `"tcp/0.0.0.0:443","tcp/[::]:443"`, yes, yes},
		{"port 80 first", "80", `"tcp/0.0.0.0:443","tcp/0.0.0.0:80","tcp/[::]:443","tcp/[::]:80"`, yes, yes},
		{"one socket for both", "443", `"tcp/*:443"`, yes, yes},
		{"IPv4 alone", "443", `"tcp/0.0.0.0:443"`, yes, no},
		{"IPv6 alone", "[::]:443", `"tcp/[::]:443"`, no, yes},
		{"an address behind NAT", "10.0.0.5:443", `"tcp/10.0.0.5:443"`, yes, no},
		{"no port, which is 80", "10.0.0.5", `"tcp/10.0.0.5:80"`, yes, no},
		{"no listen at all, which is 80", "", `"tcp/0.0.0.0:80"`, yes, no},
		{"loopback", "127.0.0.1:8443", `"tcp/127.0.0.1:8443"`, no, no},
		{"loopback, with another block outside", "127.0.0.1:443", `"tcp/0.0.0.0:443"`, no, no},
		{"another port", "8443", `"tcp/0.0.0.0:443"`, no, no},
		{"UDP", "443", `"udp/0.0.0.0:443"`, no, no},
		{"a socket", "unix:/run/nginx.sock", `"tcp/0.0.0.0:443"`, no, no},
		{"nothing", "443", ``, no, no},
	} {
		g := oneHost{units: []string{"nginx.service", "app.service"}, ports: map[string]string{"nginx.service": c.ports},
			edges: []graph.EdgeRecord{rule("nginx.service", "proxies_to", "app.service", "a.example.org", c.listen, 7001)}}.ground(t)
		if v4, v6 := ends(g.Named("n", "a.example.org", recordA)), ends(g.Named("n", "a.example.org", recordAAAA)); v4 != c.v4 || v6 != c.v6 {
			t.Errorf("%s: A %q, AAAA %q", c.what, v4, v6)
		}
	}
}

func TestOnlyARuleThatNamesTheHostProvesItsService(t *testing.T) {
	const wild, unnamed, none = "not_known rule_by_wildcard", "not_known rule_unnamed", "machine no_rule"
	for _, c := range []struct{ rule, host, want string }{
		{"a.example.org", "a.example.org", "app.service"},
		{"A.example.org.", "a.example.org", "app.service"},
		{"*.example.org", "a.example.org", wild},
		{"*.example.org", "a.b.example.org", wild},
		{"*.example.org", "example.org", none},
		{"*.example.org", "*.example.org", wild}, // a wildcard record stands for every host
		{".example.org", "example.org", wild},
		{".example.org", "a.example.org", wild},
		{"www.example.*", "www.example.org", wild},
		{"~^a", "a.example.org", unnamed},
		{"b.example.org", "a.example.org", none},
		{"", "a.example.org", unnamed},
	} {
		g := oneHost{units: []string{"nginx.service", "app.service"}, ports: map[string]string{"nginx.service": `"tcp/0.0.0.0:443"`},
			edges: []graph.EdgeRecord{rule("nginx.service", "proxies_to", "app.service", c.rule, "443", 7001)}}.ground(t)
		if got := ends(g.Named("n", c.host, recordA)); got != c.want {
			t.Errorf("%q for %s: %q, want %q", c.rule, c.host, got, c.want)
		}
		want := strings.Replace(c.want, none, "nginx.service", 1) // the tunnel leads to the port
		if got := ends(g.At("n", netip.Addr{}, 443, c.host, Hop{})); got != want {
			t.Errorf("%q for %s through a tunnel: %q, want %q", c.rule, c.host, got, want)
		}
	}
	// A block that no request from outside reaches takes none.
	g := oneHost{units: []string{"nginx.service", "app.service"}, ports: map[string]string{"nginx.service": `"tcp/0.0.0.0:443","tcp/127.0.0.1:8443"`},
		edges: []graph.EdgeRecord{rule("nginx.service", "proxies_to", "app.service", "", "127.0.0.1:8443", 7001)}}.ground(t)
	if got := ends(g.Named("n", "a.example.org", recordA)); got != none {
		t.Errorf("with an unnamed block on loopback: %q", got)
	}
}

func TestEveryRuleOnTheWayHasToNameTheHost(t *testing.T) {
	h := oneHost{units: []string{"outer.service", "inner.service", "one.service", "two.service", "realm.service"},
		ports: map[string]string{"outer.service": `"tcp/0.0.0.0:443"`, "inner.service": `"tcp/127.0.0.1:8080"`, "realm.service": `"tcp/0.0.0.0:9000"`},
		edges: []graph.EdgeRecord{
			rule("outer.service", "proxies_to", "inner.service", "a.example.org", "443", 8080),
			rule("inner.service", "proxies_to", "one.service", "a.example.org", "127.0.0.1:8080", 7001),
			rule("inner.service", "proxies_to", "two.service", "c.example.org", "127.0.0.1:8080", 7001),
			rule("realm.service", "forwards_to", "inner.service", "", "0.0.0.0:9000", 8080),
		}}
	g := h.ground(t)
	if got := ends(g.Named("n", "a.example.org", recordA)); got != "one.service, one.service" { // over 443 and over 9000
		t.Errorf("a = %q", got)
	}
	if got := ends(g.At("n", netip.Addr{}, 9000, "c.example.org", Hop{})); got != "two.service" {
		t.Errorf("c over realm = %q", got)
	}
	for id, want := range map[string]bool{"outer.service": true, "inner.service": true, "one.service": true, "two.service": true, "realm.service": false} {
		if g.Behind("service:n/systemd/"+id) != want {
			t.Errorf("behind %s = %t", id, !want)
		}
	}
	h.edges[1].Attrs["server_name"] = "b.example.org"
	h.edges = h.edges[:3]
	if got := h.ground(t).Named("n", "a.example.org", recordA); ends(got) != "inner.service" || !got[0].Loose {
		t.Errorf("a without an inner rule = %+v", got)
	}
}

func TestATunnelReachesListenersOfItsAddressFamily(t *testing.T) {
	const yes, no = "app.service", "nowhere nobody_listens"
	for _, c := range []struct{ ports, localhost, v4, v6, any4, any6 string }{
		{`"tcp/*:7500"`, yes, yes, yes, yes, yes},
		{`"tcp/0.0.0.0:7500"`, yes, yes, no, yes, no},
		{`"tcp/[::]:7500"`, yes, no, yes, no, yes},
		{`"tcp/0.0.0.0:7500","tcp/[::]:7500"`, yes, yes, yes, yes, yes},
		{`"tcp/127.0.0.1:7500"`, yes, yes, no, yes, no},
		{`"tcp/[::1]:7500"`, yes, no, yes, no, yes},
		{`"tcp/[::ffff:127.0.0.1]:7500"`, yes, yes, no, yes, no},
		{`"tcp/10.0.0.5:7500"`, no, no, no, no, no},
	} {
		g := oneHost{units: []string{"app.service"}, ports: map[string]string{"app.service": c.ports}}.ground(t)
		for to, want := range map[string]string{"": c.localhost, "127.0.0.1": c.v4, "::1": c.v6, "0.0.0.0": c.any4, "::": c.any6} {
			addr, _ := netip.ParseAddr(to)
			if got := ends(g.At("n", addr, 7500, "a.example.org", Hop{})); got != want {
				t.Errorf("%s for %q: %q, want %q", c.ports, to, got, want)
			}
		}
	}
}
