package services

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

// What the configuration of the fronts of a machine settles.
//
// An agent marks a front with the label fronts=whole when it read every file of its
// configuration and reported every rule in it, with all names and ports: as an edge
// to the service that listens at the target, or in service.forwards when nothing on
// the machine does. A rule without a target is there too, because it takes the
// requests for its names. Only then does the absence of a rule say something, and a
// rule with a wildcard is known to be the narrowest one. An agent before that sends
// the first name and port of a block, and only the blocks that lead to a service.
const (
	labelFronts = "fronts"
	frontsWhole = "whole"
	// labelTunnel is the id of the tunnel in the file of a cloudflared.
	labelTunnel = "tunnel"

	kindCaddy = "caddy"
	kindRealm = "realm"

	// ReasonHostElsewhere: the way leads to a host outside the fleet.
	ReasonHostElsewhere = "host_elsewhere"
	// ReasonUnixSocket: the rule names a socket file on the machine.
	ReasonUnixSocket = "unix_socket"
	// ReasonLoop: the rules lead in a circle, or through too many fronts.
	ReasonLoop = "loop"
	// ReasonTunnelNoRule and ReasonTunnelAnswers: cloudflared answers itself, because
	// no rule names the host or because its rule says so.
	ReasonTunnelNoRule  = "tunnel_no_rule"
	ReasonTunnelAnswers = "tunnel_answers"
)

// choosers are the kinds that take requests from outside and choose a service by the
// name in them, and otherFronts those that lead to a service in another way.
var (
	choosers    = []string{"nginx", kindCaddy, "haproxy"}
	otherFronts = []string{kindRealm, "frpc", kindCloudflared}
)

type forwardsFact struct {
	Rules []struct {
		Listen     string `json:"listen"`
		ServerName string `json:"server_name"`
		Target     string `json:"target"`
		Proto      string `json:"proto"`
	} `json:"rules"`
}

// target is where a rule leads. It is empty for a front that answers itself, and has
// no host when it is a socket file or the agent cannot tell.
type target struct {
	raw, host string
	port      int
}

func parseTarget(raw string) *target {
	t := &target{raw: raw}
	host, rest, err := net.SplitHostPort(raw)
	port, errPort := strconv.Atoi(rest)
	if err == nil && errPort == nil && host != "" && port > 0 && port <= 65535 {
		t.host, t.port = hostName(host), port
	}
	return t
}

// local returns the address of a target on the machine itself, which is invalid for
// "localhost".
func (t *target) local() (netip.Addr, bool) {
	addr, err := netip.ParseAddr(t.host)
	if err != nil {
		return netip.Addr{}, t.host == "localhost"
	}
	addr = addr.Unmap()
	return addr, addr.IsLoopback() || addr.IsUnspecified()
}

func (t *target) outside() bool {
	_, local := t.local()
	return t.host != "" && !local
}

// readForwards takes the rules that have no edge.
func (n *neighbours) readForwards() {
	for _, f := range n.snap.Facts {
		from := n.rows[f.Entity]
		var fact forwardsFact
		if f.Key != factForwards || f.Origin != graph.OriginObserved || from == nil || !fresh(f, &fact) {
			continue
		}
		for _, r := range fact.Rules {
			l := link{rel: relProxiesTo, from: f.Entity, name: r.ServerName, listen: r.Listen, at: f.ObservedAt, away: parseTarget(r.Target), udp: r.Proto == model.NetProtoUDP}
			if from.Kind == kindRealm || (r.Proto == model.NetProtoTCP || l.udp) && r.ServerName == "" && from.Kind != kindCloudflared {
				l.rel = relForwardsTo // it takes whatever comes
			}
			if n.enter(l) {
				n.away[f.Entity] = append(n.away[f.Entity], l)
			}
		}
	}
}

// bookKey names the rules of a front among which a request that arrives chooses.
type bookKey struct {
	front    string
	port     int
	loopback bool
}

func (l link) book() bookKey {
	return bookKey{l.from, rulePort(l.listen), listensOnLoopback(l.listen)}
}

// rulebook holds the names in those rules.
type rulebook struct {
	whole bool
	// everyone: a rule without a name takes each request that no other rule names.
	// nginx takes the first rule instead when none is marked as the default.
	everyone bool
	// oneLabel: a wildcard stands for one label, and not for several.
	oneLabel         bool
	names            map[string]bool
	wild             []string
	pattern, unnamed bool

	entered map[enteredKey]bool
}

type enteredKey struct {
	rel, name, to string
	port          int
	udp           bool
}

// enter puts a rule into its book. It reports false for one that a front read whole
// has already, as for 0.0.0.0:443 beside [::]:443: which address families the front
// takes is known from its sockets.
func (n *neighbours) enter(l link) bool {
	b := n.books[l.book()]
	if b == nil {
		from := n.rows[l.from]
		b = &rulebook{whole: from.whole, everyone: from.Kind == kindCaddy || from.Kind == kindCloudflared, oneLabel: from.Kind == kindCaddy,
			names: map[string]bool{}, entered: map[enteredKey]bool{}}
		n.books[l.book()] = b
	}
	name := hostName(l.name)
	if b.whole {
		key := enteredKey{l.rel, name, l.to, l.port, l.udp}
		if l.away != nil {
			key.to = "away " + l.away.raw
		}
		if b.entered[key] {
			return false
		}
		b.entered[key] = true
	}
	switch {
	case l.rel != relProxiesTo:
	case name == "":
		b.unnamed = true
	case strings.HasPrefix(name, "~"):
		b.pattern = true
	case !b.names[name]:
		b.names[name] = true
		if strings.HasPrefix(name, "*") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".*") {
			b.wild = append(b.wild, name)
		}
	}
	return true
}

func (b *rulebook) matches(rule, host string) bool {
	if b.oneLabel {
		return Covers(rule, host)
	}
	return matches(rule, host)
}

// choice is the name of the rule that takes a host, when all rules are known: the
// name itself, else the longest wildcard at its beginning, else the longest one at
// its end, else a regular expression, which is not evaluated here.
func (b *rulebook) choice(host string) (rule string, ok bool) {
	if b.names[host] {
		return host, true
	}
	for _, w := range b.wild {
		if !b.matches(w, host) {
			continue
		}
		atEnd, had := strings.HasSuffix(w, ".*"), strings.HasSuffix(rule, ".*")
		if !ok || had && !atEnd || had == atEnd && len(w) > len(rule) {
			rule, ok = w, true
		}
	}
	if ok || b.pattern {
		return rule, ok
	}
	return "", b.unnamed && b.everyone
}

// picks reports that the rule with a name is the one that takes a host.
func (b *rulebook) picks(rule, host string) bool {
	if !b.whole {
		// Another block can name it. A wildcard record stands for hosts that other
		// rules can name.
		return rule == host && !strings.Contains(host, "*")
	}
	if rule != "" && rule != host && !b.matches(rule, host) {
		return false
	}
	chosen, ok := b.choice(host)
	return ok && chosen == rule
}

// proves reports that each rule on the way that chooses by name is the one that
// takes the host.
func (n *neighbours) proves(p Path, host string) bool {
	host = hostName(host)
	return !slices.ContainsFunc(p.rules, func(l link) bool { return !n.books[l.book()].picks(hostName(l.name), host) })
}

// unsure is why the first rule on a way can take a host that nothing proves it to
// take, or "".
func (n *neighbours) unsure(p Path, host string) string {
	if len(p.rules) == 0 {
		return ""
	}
	whole := n.rows[p.rules[len(p.rules)-1].from].whole
	switch {
	case !whole && matches(p.Name, host):
		return ReasonRuleByWildcard
	case whole && p.answers():
		return "" // it leads nowhere else
	case p.unnamed():
		return ReasonRuleUnnamed
	}
	return ""
}

// answers reports that the last front on the way answers itself.
func (p Path) answers() bool { return p.away != nil && p.away.away.raw == "" }

// waysAway lists the ways to the rules of a front that no edge has.
func (n *neighbours) waysAway(s *Service) ([]Path, bool) {
	var ends []approach
	for i := range n.away[s.ID] {
		if l := &n.away[s.ID][i]; !l.udp {
			own := n.hop(s.ID)
			own.Listen = l.listen
			ends = append(ends, approach{rule: *l, tail: []Hop{own}, away: l})
		}
	}
	return n.waysTo(s.ID, ends)
}

// survey notes what the fronts of a machine leave open.
func (at *groundNode) survey(g *Ground) {
	whole, unread, open := false, false, false
	for _, s := range at.services {
		if s.whole {
			whole = true
			continue
		}
		chooses := g.choosesByName(s.ID)
		runs := s.Health != HealthStopped
		unread = unread || chooses || runs && (slices.Contains(choosers, s.Kind) || slices.Contains(otherFronts, s.Kind))
		open = open || chooses && s.Kind != kindCloudflared || runs && slices.Contains(choosers, s.Kind)
	}
	at.read, at.loose = whole && !unread, !whole || open
}

// readsFronts reports that every front on the lists of a machine was read whole.
func (g *Ground) readsFronts(nodeID string) bool {
	return g.Has(nodeID) && g.nodes[nodeID].read && g.gap(nodeID) == ""
}

// tunnelFront finds the cloudflared of a machine that runs a tunnel by a file which
// the agent read whole. With several of them only the id in the file tells which.
func (g *Ground) tunnelFront(nodeID, tunnelID string) *Service {
	if !g.Has(nodeID) {
		return nil
	}
	var running []*Service
	for _, s := range g.nodes[nodeID].services {
		if s.Kind == kindCloudflared && s.Health == HealthRunning {
			if s.whole && !s.Container() && s.tunnel != "" && s.tunnel == strings.ToLower(tunnelID) {
				return s
			}
			running = append(running, s)
		}
	}
	if len(running) == 1 && running[0].whole && !running[0].Container() && running[0].tunnel == "" {
		return running[0]
	}
	return nil
}

// TunnelFile reports whether the rules of a tunnel that a file on the machine
// configures are known, and whether one of them leaves the machine.
func (g *Ground) TunnelFile(nodeID, tunnelID string) (known, leaves bool) {
	s := g.tunnelFront(nodeID, tunnelID)
	if s == nil {
		return false, false
	}
	return true, slices.ContainsFunc(g.n.away[s.ID], func(l link) bool { return l.away.outside() })
}

// Tunnelled follows a request that a tunnel hands to its connector on the machine,
// by the rules in the file there.
func (g *Ground) Tunnelled(nodeID, tunnelID, host string) []Onward {
	front := g.tunnelFront(nodeID, tunnelID)
	if gap := g.ruleGap(nodeID); front == nil || gap != "" {
		return []Onward{{End: StateNotKnown, Reason: cmp.Or(gap, ReasonFieldMissing)}}
	}
	won := slices.DeleteFunc(slices.Clone(g.nodes[nodeID].paths), func(p Path) bool { return p.Hops[0].ID != front.ID || !g.n.proves(p, host) })
	if len(won) == 0 {
		return []Onward{{End: endNowhere, Reason: ReasonTunnelNoRule}}
	}
	return g.furthest(nodeID, host, won, maxFronts)
}

// furthest leaves out the paths that another one of them continues, and follows
// those that go on by a rule without an edge. One that only other rules continue
// ends there loosely. left is how many more times such a rule is followed.
func (g *Ground) furthest(nodeID, host string, paths []Path, left int) (out []Onward) {
	begun := map[string]bool{}
	for _, p := range paths {
		for _, part := range p.begins() {
			begun[part] = true
		}
	}
	var answers []Onward // by a front itself
	followed := map[string]bool{}
	for _, p := range paths {
		last := p.Hops[len(p.Hops)-1]
		switch {
		case p.answers():
			answers = append(answers, g.answer(p))
		case p.away != nil:
			// A front can have the same rule on several ports.
			key := p.away.away.raw
			for _, h := range p.Hops {
				key += "|" + h.ID
			}
			if !followed[key] {
				followed[key] = true
				out = append(out, g.follow(nodeID, host, p, left)...)
			}
		case !begun[p.first(len(p.Hops))]:
			out = append(out, Onward{Hops: slices.Clone(p.Hops), End: HopService, ServiceID: last.ID, Doubt: p.Doubt, Loose: p.goesOn && !g.n.rows[last.ID].whole})
		}
	}
	// A block that only redirects from port 80 is not where the name ends.
	if len(out) == 0 && len(answers) > 0 {
		out = answers[:1]
	}
	slices.SortStableFunc(out, func(a, b Onward) int {
		return cmp.Or(cmp.Compare(a.ServiceID, b.ServiceID), cmp.Compare(lastPort(a), lastPort(b)))
	})
	return out
}

// begins writes the parts of a way at which another one can end.
func (p Path) begins() (out []string) {
	for hops := 1; hops < len(p.Hops) || hops == len(p.Hops) && p.away != nil; hops++ {
		out = append(out, p.first(hops))
	}
	return out
}

// answer ends a way at a front that answers itself.
func (g *Ground) answer(p Path) Onward {
	last := p.Hops[len(p.Hops)-1]
	on := Onward{Hops: slices.Clone(p.Hops), End: HopService, ServiceID: last.ID, Doubt: p.Doubt}
	if g.n.rows[last.ID].Kind == kindCloudflared {
		on.End, on.ServiceID, on.Reason = endNowhere, "", ReasonTunnelAnswers
		if p.away.name == "" {
			on.Reason = ReasonTunnelNoRule
		}
	}
	return on
}

// follow goes on by a rule without an edge. The way ends at a hop outside when its
// target is not on the machine.
func (g *Ground) follow(nodeID, host string, p Path, left int) []Onward {
	to, read := p.away.away, p.away.at
	on := Onward{Hops: slices.Clone(p.Hops), End: StateNotKnown, Doubt: p.Doubt, Loose: true}
	addr, local := to.local()
	switch {
	case strings.HasPrefix(to.raw, "unix"):
		on.Reason = ReasonUnixSocket
	case to.host == "":
		on.Reason = ReasonFieldMissing
	case !local:
		outside := configured(Hop{Kind: HopOutside, Label: to.host, Port: to.port}, read)
		on.Hops, on.End, on.Reason, on.Loose = append(on.Hops, outside), HopOutside, ReasonHostElsewhere, false
	case left == 0:
		on.Reason = ReasonLoop
	default:
		list := g.at(nodeID, addr, to.port, host, configured(Hop{}, read), left-1)
		for i := range list {
			list[i].Hops, list[i].Doubt = slices.Concat(p.Hops, list[i].Hops), slices.Concat(p.Doubt, list[i].Doubt)
		}
		return list
	}
	return []Onward{on}
}

func lastPort(o Onward) string {
	if len(o.Hops) == 0 {
		return ""
	}
	return strconv.Itoa(o.Hops[len(o.Hops)-1].Port)
}
