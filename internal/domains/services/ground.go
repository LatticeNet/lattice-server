package services

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

const (
	kindCloudflared = "cloudflared"
	kindDocker      = "docker"

	// ReasonNoRule: no rule and no certificate on the machine names the host.
	ReasonNoRule = "no_rule"
	// ReasonNobodyListens: nothing on the machine has the port.
	ReasonNobodyListens = "nobody_listens"
	// ReasonPortShared: several services have the port.
	ReasonPortShared = "port_shared"

	endNowhere = "nowhere"
)

// Ground is what some machines do with a request that arrives at them.
type Ground struct {
	n     *neighbours
	lists Lists
	nodes map[string]*groundNode
}

type groundNode struct {
	services []*Service
	paths    []Path // without the name and the machine
	cut      bool   // there are more paths
	uses     []presented
}

// presented is a certificate that a service showed in a handshake.
type presented struct {
	names []string
	hop   Hop
}

// Onward is how a request goes on at a machine. Reason is there unless it ends at
// a service, whose id is ServiceID.
type Onward struct {
	Hops        []Hop
	End, Reason string
	ServiceID   string
	Doubt       []string
}

// GroundOf reads the machines with the given ids.
func GroundOf(ctx context.Context, host Host, nodeIDs []string, earlier map[string]EarlierUse) (*Ground, error) {
	nodes := visibleNodes(host, func(nodeID string) bool { return slices.Contains(nodeIDs, nodeID) })
	r, err := read(ctx, host, nodes, CertEntityKind)
	if err != nil {
		return nil, err
	}
	return r.ground(nodes, earlier), nil
}

// Has reports whether the ground has the machine.
func (g *Ground) Has(nodeID string) bool { return g != nil && g.nodes[nodeID] != nil }

func (r *roster) ground(nodes []model.Node, earlier map[string]EarlierUse) *Ground {
	g := &Ground{n: newNeighbours(model.Node{}, *r), lists: ListsOf(nodes, r.snap), nodes: map[string]*groundNode{}}
	for _, n := range nodes {
		g.nodes[n.ID] = &groundNode{}
	}
	for i := range r.all {
		if at := g.nodes[r.all[i].NodeID]; at != nil {
			at.services = append(at.services, &r.all[i])
		}
	}
	for _, at := range g.nodes {
		at.paths, at.cut = g.n.wholePaths(at.services)
	}
	g.addUses(CertificatesOf(r.snap), r.snap.Edges, earlier)
	return g
}

// wholePaths lists the ways through the fronts of a machine, without those that
// are the beginning of a longer one.
func (n *neighbours) wholePaths(on []*Service) (out []Path, cut bool) {
	key := func(p Path, hops int) string {
		k := p.Name
		for _, h := range p.Hops[:hops] {
			k += "|" + h.ID + " " + h.Listen
		}
		return k
	}
	begun := map[string]bool{}
	for _, s := range on {
		if len(n.into[s.ID]) == 0 {
			continue
		}
		paths, more := n.pathsTo(s)
		cut = cut || more
		for _, p := range paths {
			p.Hops = slices.DeleteFunc(p.Hops, func(h Hop) bool { return h.Kind != HopService })
			for hops := 1; hops < len(p.Hops); hops++ {
				begun[key(p, hops)] = true
			}
			out = append(out, p)
		}
	}
	return slices.DeleteFunc(out, func(p Path) bool { return begun[key(p, len(p.Hops))] }), cut
}

// Names lists the names that the fronts of the machines answer for.
func (g *Ground) Names() (out []string) {
	for _, at := range g.nodes {
		for _, p := range at.paths {
			if p.Name != "" {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

func (g *Ground) addUses(certs Certificates, edges []graph.EdgeRecord, earlier map[string]EarlierUse) {
	byID, used := map[string]Certificate{}, map[string]bool{}
	for _, c := range certs.List {
		if _, current := certs.Reports[c.NodeID]; current && c.Known {
			byID[c.ID] = c
		}
	}
	add := func(c Certificate, from string, use EarlierUse) {
		row := g.n.rows[from]
		if row == nil || g.nodes[row.NodeID] == nil {
			return
		}
		h := g.n.hop(from)
		h.How, h.At, h.WithinS = HowSeen, &use.At, int(handshakeWithin.Seconds())
		at := g.nodes[row.NodeID]
		at.uses = append(at.uses, presented{names: c.Names(), hop: h})
	}
	for _, e := range edges {
		if c, listed := byID[e.To]; listed && e.Rel == RelSecuredBy {
			used[c.ID] = true
			add(c, e.From, EarlierUse{At: e.ObservedAt})
		}
	}
	for id, c := range byID {
		if !used[id] {
			for _, from := range earlier[id].By {
				add(c, from, earlier[id])
			}
		}
	}
}

// Cloudflared reports whether a machine runs a connector of tunnels to which
// "localhost" is the machine: one in a container is alone there.
func (g *Ground) Cloudflared(nodeID string) bool {
	if !g.Has(nodeID) {
		return false
	}
	found := false
	for _, s := range g.nodes[nodeID].services {
		if s.Kind == kindCloudflared && s.Health == HealthRunning {
			if s.Container() {
				return false
			}
			found = true
		}
	}
	return found
}

// Named follows a request that arrives at a machine with the name of a host.
func (g *Ground) Named(nodeID, host string) []Onward {
	at := g.nodes[nodeID]
	if out := byName(at.paths, host); len(out) > 0 {
		return out
	}
	var by *presented
	for i := range at.uses {
		use := &at.uses[i]
		if !slices.ContainsFunc(use.names, func(name string) bool { return Covers(name, host) }) {
			continue
		}
		if by != nil && by.hop.ID != use.hop.ID {
			by = nil // several do, and nothing says which one answers
			break
		}
		by = use
	}
	if by != nil {
		return []Onward{{Hops: []Hop{by.hop}, End: HopService, ServiceID: by.hop.ID}}
	}
	gap := g.gap(nodeID)
	if at.cut {
		gap = cmp.Or(gap, ReasonListCut)
	}
	if gap != "" {
		return []Onward{{End: StateNotKnown, Reason: gap}}
	}
	return []Onward{{End: HopMachine, Reason: ReasonNoRule}}
}

// At follows a request that a tunnel hands over at an address of the machine, which
// is invalid for "localhost". hop has what is known about that step.
func (g *Ground) At(nodeID string, addr netip.Addr, port int, host string, hop Hop) []Onward {
	at := g.nodes[nodeID]
	var found []*Service
	for _, s := range at.services {
		if slices.ContainsFunc(s.Listeners(), func(raw string) bool {
			l, ok := ParseListener(raw)
			return ok && l.Proto == model.NetProtoTCP && l.First <= port && port <= l.Last && l.takes(addr)
		}) {
			found = append(found, s)
		}
	}
	if len(found) > 1 {
		// Docker holds the published ports of its containers.
		found = slices.DeleteFunc(found, func(s *Service) bool { return s.Kind == kindDocker })
	}
	switch {
	case len(found) > 1:
		return []Onward{{End: StateNotKnown, Reason: ReasonPortShared}}
	case len(found) == 0:
		if gap := cmp.Or(g.gap(nodeID), g.unclear(nodeID)); gap != "" {
			return []Onward{{End: StateNotKnown, Reason: gap}}
		}
		return []Onward{{End: endNowhere, Reason: ReasonNobodyListens}}
	}
	first := g.n.hop(found[0].ID)
	first.How, first.At, first.Port = hop.How, hop.At, port
	through := slices.DeleteFunc(slices.Clone(at.paths), func(p Path) bool { return p.Hops[0].ID != first.ID || ListenPort(p.Hops[0].Listen) != port })
	out := byName(through, host)
	if len(out) == 0 {
		out = onward(slices.DeleteFunc(through, func(p Path) bool { return p.Name != "" }))
	}
	if len(out) == 0 {
		return []Onward{{Hops: []Hop{first}, End: HopService, ServiceID: first.ID}}
	}
	for i := range out {
		first.Listen = out[i].Hops[0].Listen
		out[i].Hops[0] = first
	}
	return out
}

// takes reports whether a listener gets what is sent to addr on the machine.
func (l Listener) takes(addr netip.Addr) bool {
	host, err := netip.ParseAddr(l.Host)
	if err != nil {
		return true // "*"
	}
	host = host.Unmap()
	if !addr.IsValid() {
		return host.IsUnspecified() || host == netip.IPv6Loopback() || host == netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	// A listener on :: takes IPv4 as well unless the program says otherwise.
	return host == addr || host.IsUnspecified() && (host.Is6() || addr.Is4()) || addr.IsUnspecified() && host.IsLoopback()
}

// gap is why the lists of a machine do not prove that something is not on it, or
// "".
func (g *Ground) gap(nodeID string) string {
	if _, reason := g.lists.source(nodeID, SourceUnits); reason != "" {
		return reason
	}
	_, reported := g.lists.status[nodeSource{nodeID, SourceContainers}]
	docker := slices.ContainsFunc(g.nodes[nodeID].services, func(s *Service) bool { return s.Kind == kindDocker && s.Health == HealthRunning })
	if reported || docker {
		_, reason := g.lists.source(nodeID, SourceContainers)
		return reason
	}
	return ""
}

// unclear is why a port can be open that no service has, or "".
func (g *Ground) unclear(nodeID string) string {
	for _, s := range g.nodes[nodeID].services {
		if reason := s.Unproven(); reason != "" {
			return reason
		}
		if s.Truncated {
			return ReasonListenCut
		}
	}
	return ""
}

// byName picks the paths whose server_name nginx prefers for a host.
func byName(paths []Path, host string) []Onward {
	best, name := 0, ""
	for _, p := range paths {
		if rank := serverNameRank(p.Name, host); rank > best {
			best, name = rank, p.Name
		}
	}
	if best == 0 {
		return nil
	}
	return onward(slices.DeleteFunc(slices.Clone(paths), func(p Path) bool { return p.Name != name }))
}

// serverNameRank orders names as nginx does: the exact one, the longest that begins
// with a wildcard, the longest that ends with one. 0 does not match. A regular
// expression never matches here.
func serverNameRank(name, host string) int {
	name, host = strings.ToLower(strings.TrimSuffix(name, ".")), strings.ToLower(strings.TrimSuffix(host, "."))
	switch {
	case name == "" || host == "":
		return 0
	case name == host:
		return 1 << 20
	case strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]),
		strings.HasPrefix(name, ".") && (strings.HasSuffix(host, name) || host == name[1:]):
		return 1<<10 + len(name)
	case strings.HasSuffix(name, ".*") && strings.HasPrefix(host, name[:len(name)-1]):
		return len(name)
	}
	return 0
}

func onward(paths []Path) (out []Onward) {
	for _, p := range paths {
		last := p.Hops[len(p.Hops)-1]
		out = append(out, Onward{Hops: slices.Clone(p.Hops), End: HopService, ServiceID: last.ID, Doubt: p.Doubt})
	}
	slices.SortStableFunc(out, func(a, b Onward) int {
		return cmp.Or(cmp.Compare(a.ServiceID, b.ServiceID), cmp.Compare(lastPort(a), lastPort(b)))
	})
	return out
}

func lastPort(o Onward) string { return strconv.Itoa(o.Hops[len(o.Hops)-1].Port) }
