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
	// ReasonRuleByWildcard: a rule of nginx matches the host without naming it. An
	// agent sends the first name of a block only, so another block can name it.
	ReasonRuleByWildcard = "rule_by_wildcard"
	// ReasonRuleUnnamed: no rule of nginx names the host, and one by a regular
	// expression or without a name can take the request.
	ReasonRuleUnnamed = "rule_unnamed"
	// ReasonFrontNotListening: the front with the rule or the certificate listens
	// nowhere where the request can arrive.
	ReasonFrontNotListening = "front_not_listening"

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
	port  int // 0 when that is not known
}

// Onward is how a request goes on at a machine. Reason is there unless it ends at
// a service, whose id is ServiceID. Loose says that no rule settles it, so that a
// front can send the request to any service behind it.
type Onward struct {
	Hops        []Hop
	End, Reason string
	ServiceID   string
	Doubt       []string
	Loose       bool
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

// wholePaths lists the ways through the fronts of a machine.
func (n *neighbours) wholePaths(on []*Service) (out []Path, cut bool) {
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
				begun[p.first(hops)] = true
			}
			out = append(out, p)
		}
	}
	for i := range out {
		out[i].goesOn = begun[out[i].first(len(out[i].Hops))]
	}
	return out, cut
}

// first writes the first hops of a way through services, to compare it with others.
func (p Path) first(hops int) string {
	k := p.Hops[0].Listen
	for i, h := range p.Hops[:hops] {
		if k += "|" + h.ID; i > 0 {
			k += " " + strconv.Itoa(h.Port)
		}
	}
	return k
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
	add := func(c Certificate, from string, port int, use EarlierUse) {
		row := g.n.rows[from]
		if row == nil || g.nodes[row.NodeID] == nil {
			return
		}
		h := g.n.hop(from)
		h.How, h.At, h.WithinS = HowSeen, &use.At, int(handshakeWithin.Seconds())
		at := g.nodes[row.NodeID]
		at.uses = append(at.uses, presented{names: c.Names(), hop: h, port: port})
	}
	for _, e := range edges {
		if c, listed := byID[e.To]; listed && e.Rel == RelSecuredBy {
			used[c.ID] = true
			port, _ := strconv.Atoi(e.Attrs["port"])
			add(c, e.From, port, EarlierUse{At: e.ObservedAt})
		}
	}
	for id, c := range byID {
		if !used[id] {
			for _, from := range earlier[id].By {
				add(c, from, 0, earlier[id])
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

// Behind reports whether a front that chooses by name can send requests to the
// service, or is the service.
func (g *Ground) Behind(serviceID string) bool {
	seen := map[string]bool{}
	var behind func(id string) bool
	behind = func(id string) bool {
		if seen[id] {
			return false
		}
		seen[id] = true
		return slices.ContainsFunc(g.n.into[id], func(l link) bool { return l.rel == relProxiesTo || behind(l.from) })
	}
	return g != nil && (g.choosesByName(serviceID) || behind(serviceID))
}

func (g *Ground) choosesByName(serviceID string) bool {
	return slices.ContainsFunc(g.n.outOf[serviceID], func(l link) bool { return l.rel == relProxiesTo })
}

// Named follows a request that arrives at a machine with the name of a host. addr
// is the address in the record, or invalid when there is none.
func (g *Ground) Named(nodeID, host string, addr netip.Addr) []Onward {
	at := g.nodes[nodeID]
	gap := g.ruleGap(nodeID)
	// open ends where a front can send the request to any service behind it, unless
	// the lists of the machine do not show even that.
	open := func(reason string) []Onward {
		return []Onward{{End: StateNotKnown, Reason: cmp.Or(gap, reason), Loose: gap == ""}}
	}
	arrives := func(p Path) bool {
		listen := p.Hops[0].Listen
		port := rulePort(listen)
		return port != 0 && !listensOnLoopback(listen) && g.n.rows[p.Hops[0].ID].accepts(port, addr)
	}
	exact := slices.DeleteFunc(slices.Clone(at.paths), func(p Path) bool { return p.Name == "" || !p.proves(host) })
	if len(exact) > 0 {
		unclear := g.n.rows[exact[0].Hops[0].ID].unclear()
		exact = slices.DeleteFunc(exact, func(p Path) bool { return !arrives(p) })
		if len(exact) == 0 {
			return open(cmp.Or(unclear, ReasonFrontNotListening))
		}
		return furthest(exact)
	}
	if slices.ContainsFunc(at.paths, func(p Path) bool { return matches(p.Name, host) }) {
		return open(ReasonRuleByWildcard)
	}
	if slices.ContainsFunc(at.paths, func(p Path) bool { return p.unnamed() && arrives(p) }) {
		return open(ReasonRuleUnnamed)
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
		if by == nil || g.n.rows[use.hop.ID].accepts(use.port, addr) {
			by = use
		}
	}
	if by != nil && gap == "" {
		if front := g.n.rows[by.hop.ID]; !front.accepts(by.port, addr) {
			return open(cmp.Or(front.unclear(), ReasonFrontNotListening))
		}
		return []Onward{{Hops: []Hop{by.hop}, End: HopService, ServiceID: by.hop.ID, Loose: true}}
	}
	if gap != "" {
		return open("")
	}
	return []Onward{{End: HopMachine, Reason: ReasonNoRule, Loose: true}}
}

// rulePort is the port in the listen address of a rule. nginx takes 80 when there is
// an address alone or nothing.
func rulePort(listen string) int {
	if port := ListenPort(listen); port != 0 {
		return port
	}
	host := strings.Trim(listen, "[]")
	if _, err := netip.ParseAddr(host); err == nil || host == "" || host == "*" || host == "localhost" {
		return 80
	}
	return 0
}

// accepts reports whether requests from outside that were sent to an address of the
// family of addr arrive at a TCP port of the service, or at any when port is 0.
// Whether the listener has that very address does not matter: behind NAT it has
// another one.
func (s *Service) accepts(port int, addr netip.Addr) bool {
	return slices.ContainsFunc(s.Ports, func(raw string) bool {
		l, ok := ParseListener(raw)
		if !ok || l.Proto != model.NetProtoTCP || l.Loopback() || port != 0 && (port < l.First || port > l.Last) {
			return false
		}
		host, err := netip.ParseAddr(l.Host)
		// "*" takes both. "::" is IPv6 alone: ss writes "*" for one that takes both.
		return err != nil || !addr.IsValid() || host.Unmap().Is4() == addr.Is4()
	})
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
	through := slices.DeleteFunc(slices.Clone(at.paths), func(p Path) bool { return p.Hops[0].ID != first.ID || rulePort(p.Hops[0].Listen) != port })
	out := furthest(slices.DeleteFunc(slices.Clone(through), func(p Path) bool { return !p.proves(host) }))
	if len(out) == 0 {
		reason := ""
		switch {
		case slices.ContainsFunc(through, func(p Path) bool { return matches(p.Name, host) }):
			reason = ReasonRuleByWildcard
		case slices.ContainsFunc(through, Path.unnamed):
			reason = ReasonRuleUnnamed
		}
		if reason != "" {
			gap := g.ruleGap(nodeID)
			return []Onward{{End: StateNotKnown, Reason: cmp.Or(gap, reason), Loose: gap == ""}}
		}
		return []Onward{{Hops: []Hop{first}, End: HopService, ServiceID: first.ID, Loose: g.choosesByName(first.ID)}}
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
		if _, reason := g.lists.source(nodeID, SourceContainers); reason != "" {
			return reason
		}
	}
	return ""
}

// ruleGap is why the rules of a machine that are known can lack one, or "".
func (g *Ground) ruleGap(nodeID string) string {
	if gap := g.gap(nodeID); gap != "" || !g.nodes[nodeID].cut {
		return gap
	}
	return ReasonListCut
}

// unclear is why a port can be open that no service has, or "".
func (g *Ground) unclear(nodeID string) string {
	for _, s := range g.nodes[nodeID].services {
		if reason := s.unclear(); reason != "" {
			return reason
		}
	}
	return ""
}

// unclear is why the service can have a port that is not listed, or "".
func (s *Service) unclear() string {
	if reason := s.Unproven(); reason != "" || !s.Truncated {
		return reason
	}
	return ReasonListenCut
}

// proves reports that every rule of nginx on the way names the host itself. A
// wildcard record stands for hosts that other rules can name.
func (p Path) proves(host string) bool {
	return !slices.ContainsFunc(p.rules, func(rule string) bool { return hostName(rule) != hostName(host) || strings.Contains(host, "*") })
}

// unnamed reports that the first rule of nginx on the way has a regular expression
// for a name, or none.
func (p Path) unnamed() bool {
	if len(p.rules) == 0 {
		return false
	}
	first := p.rules[len(p.rules)-1]
	return first == "" || strings.HasPrefix(first, "~")
}

func hostName(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// matches reports whether a server_name of nginx takes a host: the name itself, or
// one that begins or ends with a wildcard. See unnamed for a regular expression.
func matches(name, host string) bool {
	name, host = hostName(name), hostName(host)
	switch {
	case name == "" || host == "":
		return false
	case strings.HasPrefix(name, "*."):
		return strings.HasSuffix(host, name[1:])
	case strings.HasPrefix(name, "."):
		return strings.HasSuffix(host, name) || host == name[1:]
	case strings.HasSuffix(name, ".*"):
		return strings.HasPrefix(host, name[:len(name)-1])
	}
	return name == host
}

// furthest leaves out the paths that another one of them continues. One that only
// other rules continue ends there loosely.
func furthest(paths []Path) (out []Onward) {
	begun := map[string]bool{}
	for _, p := range paths {
		for hops := 1; hops < len(p.Hops); hops++ {
			begun[p.first(hops)] = true
		}
	}
	for _, p := range paths {
		if begun[p.first(len(p.Hops))] {
			continue
		}
		last := p.Hops[len(p.Hops)-1]
		out = append(out, Onward{Hops: slices.Clone(p.Hops), End: HopService, ServiceID: last.ID, Doubt: p.Doubt, Loose: p.goesOn})
	}
	slices.SortStableFunc(out, func(a, b Onward) int {
		return cmp.Or(cmp.Compare(a.ServiceID, b.ServiceID), cmp.Compare(lastPort(a), lastPort(b)))
	})
	return out
}

func lastPort(o Onward) string { return strconv.Itoa(o.Hops[len(o.Hops)-1].Port) }
