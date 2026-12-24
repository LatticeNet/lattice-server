package netguard

import (
	"net/netip"
	"slices"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/network"
)

// WrittenRule is one thing an operator set and the lines the compiler writes for
// it.
type WrittenRule struct {
	Beacon bool
	ZoneID string // of a trusted zone
	// Group is the place of the rule's group in CompileInput.Groups, or -1.
	Group int
	Rule  model.GuardRule
	Lines []network.NFTInputRule
}

// WrittenRules lists what a compile of in puts into the chain, in the order in
// which the operator's intent is evaluated. It compiles each rule alone, so what
// the compiler leaves out, such as a rule for a node group without a known
// address, is not in the list.
func WrittenRules(in CompileInput) ([]WrittenRule, error) {
	var out []WrittenRule
	add := func(w WrittenRule, change func(*CompileInput)) error {
		alone := in
		alone.Beacon, alone.Groups = nil, nil
		alone.Binding.ZoneIDs, alone.Binding.Overrides = nil, nil
		change(&alone)
		plan, err := Compile(alone)
		if err != nil {
			return err
		}
		if w.Lines = chainOf(plan); len(w.Lines) > 0 {
			out = append(out, w)
		}
		return nil
	}
	if in.Beacon != nil {
		if err := add(WrittenRule{Beacon: true, Group: -1}, func(c *CompileInput) { c.Beacon = in.Beacon }); err != nil {
			return nil, err
		}
	}
	for _, id := range in.Binding.ZoneIDs {
		if err := add(WrittenRule{ZoneID: id, Group: -1}, func(c *CompileInput) { c.Binding.ZoneIDs = []string{id} }); err != nil {
			return nil, err
		}
	}
	rules := func(group int, list []model.GuardRule) error {
		for _, rule := range list {
			if err := add(WrittenRule{Group: group, Rule: rule}, func(c *CompileInput) { c.Binding.Overrides = []model.GuardRule{rule} }); err != nil {
				return err
			}
		}
		return nil
	}
	if err := rules(-1, in.Binding.Overrides); err != nil {
		return nil, err
	}
	for i, group := range in.Groups {
		if err := rules(i, group.Rules); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Destination is what a service on the node listens on.
type Destination struct {
	Protocol    string
	First, Last int
	// Addr is the address, unspecified for all of its family. The zero value is
	// every address of both families.
	Addr netip.Addr
	// Interfaces are those that have the address, as far as the node reports them.
	Interfaces []string
}

// Topology is what tells apart the networks of a node.
type Topology struct {
	Public string       // the interface of the public zone
	Mesh   netip.Prefix // the WireGuard range
}

func TopologyOf(in CompileInput) Topology {
	mesh, _ := parseSourcePrefix(zoneCIDR(in.Zones, model.GuardZoneWireGuard, defaultWireGuardCIDR))
	return Topology{Public: zoneInterface(in.Zones, model.GuardZonePublic, defaultInterface), Mesh: mesh}
}

// Acts reports that a line of the chain can match new traffic to d. Traffic to an
// address arrives on the interface that has it. The peers of the mesh are the only
// ones that reach the node's mesh address, and they reach no other address through
// the mesh, because a peer is admitted with its own address alone. Where the node
// does not say which interface has an address, a line counts unless the address
// rules it out.
func (t Topology) Acts(line network.NFTInputRule, d Destination) bool {
	if line.Protocol != network.NFTProtoAny && line.Protocol != d.Protocol ||
		len(line.Ports) > 0 && !slices.ContainsFunc(line.Ports, func(p int) bool { return d.First <= p && p <= d.Last }) {
		return false
	}
	every := !d.Addr.IsValid() || d.Addr.IsUnspecified()
	// A machine without a mesh can have the default range on its public interface.
	inMesh := !every && t.Mesh.IsValid() && t.Mesh.Contains(d.Addr) && !slices.Contains(d.Interfaces, t.Public)
	if line.Interface != "" && !every {
		if len(d.Interfaces) > 0 && !slices.Contains(d.Interfaces, line.Interface) ||
			len(d.Interfaces) == 0 && inMesh && line.Interface == t.Public {
			return false
		}
	}
	return len(line.SourceCIDRs) == 0 || slices.ContainsFunc(line.SourceCIDRs, func(raw string) bool {
		src, ok := parseSourcePrefix(raw)
		switch {
		case !ok:
			return true
		// A socket on [::] can take IPv4 as well.
		case d.Addr.IsValid() && d.Addr != netip.IPv6Unspecified() && src.Addr().Is4() != d.Addr.Is4():
			return false
		case every || !t.Mesh.IsValid():
			return true
		case inMesh:
			return src.Overlaps(t.Mesh)
		}
		return !(t.Mesh.Bits() <= src.Bits() && t.Mesh.Contains(src.Addr()))
	})
}
