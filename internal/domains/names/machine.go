package names

import "net/netip"

// Machine is what the fleet knows about the addresses of one machine.
type Machine struct {
	ID, Label string
	Public    []netip.Addr
	Mesh      []netip.Addr // on a tailnet or a WireGuard network of the fleet
	Own       []netip.Addr // private ones, which other networks can have as well
	Hosts     []string     // names of the provider that lead to it
	// Withheld: it does not say which addresses it has.
	Withheld bool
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

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

func private(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() || carrierGradeNAT.Contains(addr)
}
