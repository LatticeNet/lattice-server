package names

import (
	"net/netip"
	"time"
)

// Machine is what the fleet knows about the addresses of one machine.
type Machine struct {
	ID, Label string
	Public    []netip.Addr
	Mesh      []netip.Addr // on a tailnet or a WireGuard network of the fleet
	Own       []netip.Addr // private ones, which other networks can have as well
	Hosts     []string     // names of the provider that lead to it
	// Withheld: it does not say which addresses it has.
	Withheld bool
	// Seen is when it last reported anything; zero for one that never did.
	Seen time.Time
	// Reported: there is a current report of its interfaces. Outward are the public
	// addresses in it. One behind NAT has none, and its Public says only where its
	// requests seem to come from.
	Reported bool
	Outward  []netip.Addr
	// Past are the addresses in a report that is too old to count.
	Past []netip.Addr
}

// AddInterfaces files the addresses of a report about its interfaces.
func (m *Machine) AddInterfaces(addresses []string, mesh, current bool) {
	for _, raw := range addresses {
		addr, ok := parseAddr(raw)
		switch {
		case !ok:
		case !current:
			m.Past = append(m.Past, addr)
		default:
			m.AddAddress(raw, mesh)
			if !mesh && !private(addr) {
				m.Outward = append(m.Outward, addr)
			}
		}
	}
}

// AddAddress files an address under what it can prove.
func (m *Machine) AddAddress(raw string, mesh bool) {
	addr, ok := parseAddr(raw)
	switch {
	case !ok || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast():
	case mesh:
		m.Mesh = append(m.Mesh, addr)
	case private(addr):
		m.Own = append(m.Own, addr)
	default:
		m.Public = append(m.Public, addr)
	}
}

var (
	carrierGradeNAT        = netip.MustParsePrefix("100.64.0.0/10")
	cloudflareOriginlessV6 = netip.MustParseAddr("100::")
	cloudflareOriginlessV4 = netip.MustParsePrefix("192.0.2.0/24")
)

func private(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() || carrierGradeNAT.Contains(addr)
}

// cloudflareOriginless reports the discard and documentation addresses
// Cloudflare recommends for proxied records whose traffic is handled by a
// Worker, Pages or Redirect Rule without an origin server.
func cloudflareOriginless(addr netip.Addr) bool {
	return addr == cloudflareOriginlessV6 || cloudflareOriginlessV4.Contains(addr)
}
