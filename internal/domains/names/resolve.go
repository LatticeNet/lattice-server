package names

import (
	"cmp"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

// Where a name ends.
const (
	EndService  = services.HopService
	EndMachine  = services.HopMachine
	EndOutside  = services.HopOutside
	EndNowhere  = "nowhere" // proven, from complete and current evidence
	EndNotKnown = services.StateNotKnown
)

// Why a name does not end at a service. The console translates them.
const (
	ReasonAddressUnknown   = "address_unknown"
	ReasonHostElsewhere    = services.ReasonHostElsewhere
	ReasonTunnelMissing    = "tunnel_missing"
	ReasonTunnelDown       = "tunnel_down"
	ReasonTunnelNoRule     = services.ReasonTunnelNoRule
	ReasonTunnelAnswers    = services.ReasonTunnelAnswers
	ReasonAddressReleased  = "address_released"
	ReasonNoRecord         = "no_record"
	ReasonTunnelFile       = "tunnel_file"
	ReasonTunnelProxy      = "tunnel_proxy"
	ReasonConnectorUnknown = "connector_unknown"
	ReasonAddressShared    = "address_shared"
	ReasonAddressPrivate   = "address_private"
	ReasonNamePrivate      = "name_private"
	ReasonNameParent       = "name_parent"
	ReasonDelegated        = "delegated"
	ReasonZoneNotServed    = "zone_not_served"
	ReasonUnixSocket       = services.ReasonUnixSocket
	ReasonLoop             = services.ReasonLoop
	ReasonForbidden        = "forbidden"
	ReasonTooManyWays      = services.ReasonTooManyWays
	// ReasonUnfollowed: some name could not be followed to its end.
	ReasonUnfollowed = "unfollowed"

	DoubtProxied          = "proxied"
	DoubtTunnelNotProxied = "tunnel_not_proxied"
	// DoubtWithheld: a machine of the fleet does not say which addresses it has.
	DoubtWithheld = "address_withheld"

	tunnelSuffix = ".cfargotunnel.com"
	maxSteps     = 8     // CNAMEs of one name
	maxWays      = 50    // of one name
	maxRows      = 20000 // of one answer
)

// Was is the last machine an address belonged to.
type Was struct {
	NodeID string    `json:"node_id"`
	Label  string    `json:"label"`
	Until  time.Time `json:"until"`
}

// Way is one way that a name leads, as far as Cloudflare and the addresses of the
// fleet say. Without an End it goes on at the machine NodeID.
type Way struct {
	Name, Type, Zone, Content string
	Proxied                   bool
	URLPath                   string
	Hops                      []services.Hop
	Doubt                     []string
	End, Reason               string
	NodeID                    string
	Was                       *Was
	zone                      *Zone

	// Host is the name the request has when it arrives at the machine, Addr the address
	// in the last record or, when the way ends at it, in the rule of a tunnel, and
	// Local where a tunnel hands the request over at the machine. File is the tunnel
	// when a file on the machine says where that is.
	Host  string
	Addr  netip.Addr
	Local *Local
	File  string
	// gap is why an absence on this way would prove nothing.
	gap string
}

// Local is the address in the rule of a tunnel. Addr is invalid for "localhost".
type Local struct {
	Addr netip.Addr
	Port int
	At   time.Time // when the rule was read
}

func (w *Way) end(end, reason string) {
	// Only complete and current evidence proves that something is not there.
	if end == EndNowhere && w.gap != "" {
		end, reason = EndNotKnown, w.gap
	}
	w.End, w.Reason = end, reason
}

func (w *Way) uses(s Stamp, now time.Time) { w.gap = cmp.Or(w.gap, s.gap(now)) }

// tooMany stands for all ways of a name that has more than are followed.
func (w Way) tooMany() Way {
	w.Hops, w.Doubt = w.Hops[:1:1], nil
	if w.Proxied && !w.zone.Paused {
		w.Doubt = []string{DoubtProxied}
	}
	w.NodeID, w.URLPath, w.Local, w.File, w.Was = "", "", nil, "", nil
	w.End, w.Reason = EndNotKnown, ReasonTooManyWays
	return w
}

func (w Way) clone() Way {
	w.Hops, w.Doubt = slices.Clone(w.Hops), slices.Clone(w.Doubt)
	return w
}

// Resolver answers questions about names from one moment of the import and the
// fleet.
type Resolver struct {
	held   *Held
	now    time.Time
	status Status
	byID   map[string]*Machine
	byAddr map[netip.Addr][]string // public and mesh addresses
	byHost map[string][]string
	// connects reports whether a machine runs cloudflared outside a container.
	connects func(nodeID string) bool
	// filed reports whether the rules of a tunnel are known that a file on the machine
	// configures.
	filed func(nodeID, tunnelID string) bool
	// told are names that something else than a record knows.
	told []string
	// withheld: some machine does not say which addresses it has.
	withheld bool
	// past are the addresses in reports that are too old to count.
	past map[netip.Addr]bool
}

// Resolver reads the import and the machines once.
func (im *Importer) Resolver() *Resolver {
	r := &Resolver{held: im.view(), now: im.now(), byID: map[string]*Machine{}, byAddr: map[netip.Addr][]string{}, byHost: map[string][]string{}, past: map[netip.Addr]bool{},
		connects: func(string) bool { return false }, filed: func(string, string) bool { return false }}
	r.status = im.status(r.held, r.now)
	if r.status.Status == ImportOff {
		r.held = (&Held{}).index()
		return r
	}
	machines := im.machines()
	add := func(ids []string, id string) []string {
		if slices.Contains(ids, id) {
			return ids
		}
		return append(ids, id)
	}
	for i := range machines {
		m := &machines[i]
		r.byID[m.ID] = m
		r.withheld = r.withheld || m.Withheld
		for _, addr := range m.Past {
			r.past[addr] = true
		}
		for _, addr := range slices.Concat(m.Public, m.Mesh) {
			r.byAddr[addr] = add(r.byAddr[addr], m.ID)
		}
		for _, host := range m.Hosts {
			if host = normal(host); host != "" {
				r.byHost[host] = add(r.byHost[host], m.ID)
			}
		}
	}
	return r
}

func (r *Resolver) Status() Status { return r.status }

// Connectors lists the machines that connectors of tunnels seem to run on.
func (r *Resolver) Connectors() (out []string) {
	for _, a := range r.held.Accounts {
		for _, t := range a.Tunnels {
			for _, origin := range t.Origins {
				addr, _ := parseAddr(origin)
				for _, id := range r.byAddr[addr] {
					if !slices.Contains(out, id) {
						out = append(out, id)
					}
				}
			}
		}
	}
	return out
}

// Missing lists the machines that the ground lacks to follow every name: those that a
// record, a tunnel or a front of a machine in the ground leads to.
func (r *Resolver) Missing(ground *services.Ground) []string {
	found := map[string]bool{}
	add := func(ids ...string) {
		for _, id := range ids {
			if id != "" && !ground.Has(id) {
				found[id] = true
			}
		}
	}
	reach := func(host string) {
		if addr, ok := parseAddr(host); ok {
			add(r.byAddr[addr]...)
		} else {
			add(r.byHost[normal(host)]...)
		}
	}
	for _, z := range r.held.Zones {
		for _, rec := range z.Records {
			if rec.leads() {
				reach(rec.Content)
			}
		}
	}
	add(r.Connectors()...)
	for _, a := range r.held.Accounts {
		for _, t := range a.Tunnels {
			for _, rule := range t.Rules {
				if target, err := url.Parse(rule.Service); err == nil {
					reach(target.Hostname())
				}
			}
		}
	}
	for _, from := range ground.Machines() {
		for _, t := range ground.Targets(from) {
			id, _ := r.behind(t.Host, from)
			add(id)
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// Connect says which machines run cloudflared, so that a rule of a tunnel about
// "localhost" can be followed there, on which of them the file of a tunnel was read,
// and which names the fronts of the machines answer for.
func (r *Resolver) Connect(connects func(nodeID string) bool, filed func(nodeID, tunnelID string) bool, told []string) {
	r.connects, r.filed, r.told = connects, filed, told
	for _, a := range r.held.Accounts {
		for _, t := range a.Tunnels {
			for _, rule := range t.Rules {
				r.told = append(r.told, rule.Host)
			}
		}
	}
	for i := range r.told {
		r.told[i] = normal(r.told[i])
	}
	slices.Sort(r.told)
	r.told = slices.Compact(r.told)
}

// Unread is why a name can lead to a machine without being known at all, or "".
func (r *Resolver) Unread() string {
	if r.status.Status == ImportOff || r.status.Status == ImportRefused && r.held.ZonesRead.ReadAt.IsZero() {
		return ImportOff
	}
	gap := r.held.ZonesRead.gap(r.now)
	for _, z := range r.held.Zones {
		gap = cmp.Or(gap, z.Read.gap(r.now))
	}
	return gap
}

// All calls visit with the ways of each imported name, and of each name that only a
// rule tells of and a wildcard record answers for. It stops when visit returns false
// or when it saw more ways than an answer can have, and then reports false.
func (r *Resolver) All(visit func(ways []Way) bool) (whole bool) {
	left := maxRows
	see := func(ways []Way) bool {
		left -= len(ways)
		return left >= 0 && visit(ways)
	}
	for i := range r.held.Zones {
		z := &r.held.Zones[i]
		for from := 0; from < len(z.Records); {
			name, to := z.Records[from].Name, from
			var records []Record
			for ; to < len(z.Records) && z.Records[to].Name == name; to++ {
				if z.Records[to].leads() {
					records = append(records, z.Records[to])
				}
			}
			from = to
			if r.held.zoneOf(name) == z {
				records = r.held.leading[name]
			}
			if len(records) > 0 && !see(r.ways(z, records, name, "")) {
				return false
			}
		}
	}
	for _, name := range r.told {
		if z, records, wildcard, _ := r.lookup(name); wildcard != "" && !see(r.ways(z, records, name, wildcard)) {
			return false
		}
	}
	return true
}

// ways follows the records of one name. More ways than maxWays become one that says
// so, because records can multiply: each of many names can lead to all addresses of
// another one.
func (r *Resolver) ways(z *Zone, records []Record, name, wildcard string) (out []Way) {
	for _, rec := range records {
		more, ok := []Way(nil), len(records) <= maxWays
		if ok {
			more, ok = r.follow(z, rec, name, wildcard)
		}
		if out = append(out, more...); !ok || len(out) > maxWays {
			return []Way{start(z, records[0], name, wildcard).tooMany()}
		}
	}
	return out
}

// Name follows a name that something else than its record told of. Without a way it
// says why.
func (r *Resolver) Name(name string) ([]Way, string) {
	name = normal(name)
	z, records, wildcard, reason := r.lookup(name)
	if z == nil {
		return nil, services.ReasonDNSNotRead
	}
	return r.ways(z, records, name, wildcard), reason
}

// lookup finds the records that answer for a name as DNS does. z is nil when the
// name is in no imported zone. Without records there is a reason.
func (r *Resolver) lookup(name string) (z *Zone, records []Record, wildcard, reason string) {
	if z = r.held.zoneOf(name); z == nil {
		return nil, nil, "", ""
	}
	if !z.Served {
		return z, nil, "", ReasonZoneNotServed
	}
	gap := z.Read.gap(r.now)
	if z.Read.ReadAt.IsZero() {
		return z, nil, "", cmp.Or(gap, ReasonNever)
	}
	for at := name; len(at) > len(z.Name); at = parentOf(at) {
		if r.held.delegated[at] {
			return z, nil, "", ReasonDelegated
		}
	}
	if r.held.names[name] {
		if records = r.held.leading[name]; len(records) == 0 {
			reason = cmp.Or(gap, ReasonNoRecord)
		}
		return z, records, "", reason
	}
	between := r.held.parents[name]
	for at := parentOf(name); len(at) >= len(z.Name); at = parentOf(at) {
		if star := "*." + at; r.held.names[star] {
			records = r.held.leading[star]
			switch {
			case gap != "":
				return z, nil, "", gap // the name can have a record that was not read
			case between:
				return z, nil, "", ReasonNameParent
			case len(records) == 0:
				return z, nil, "", ReasonNoRecord
			}
			return z, records, star, ""
		}
		if r.held.names[at] {
			break // a wildcard further up does not reach below a name with records
		}
		between = between || r.held.parents[at]
	}
	return z, nil, "", cmp.Or(gap, ReasonNoRecord)
}

// start is a way at its record.
func start(z *Zone, rec Record, name, wildcard string) Way {
	w := Way{Name: name, Type: rec.Type, Zone: z.Name, Content: rec.Content, Proxied: rec.Proxied, Host: name, zone: z,
		Hops: []services.Hop{{Kind: services.HopName, Label: name, Record: rec.Type, Proxied: &rec.Proxied, Wildcard: wildcard}}}
	if rec.Proxied && !z.Paused {
		w.Doubt = []string{DoubtProxied}
	}
	return w
}

// follow goes from one record as far as the fleet's own addresses. It reports false
// when there are too many ways.
func (r *Resolver) follow(z *Zone, rec Record, name, wildcard string) ([]Way, bool) {
	w := start(z, rec, name, wildcard)
	w.uses(z.Read, r.now)
	if !z.Served {
		w.end(EndNotKnown, ReasonZoneNotServed)
		return []Way{w}, true
	}
	if own, _, _, reason := r.lookup(name); own != z || reason == ReasonDelegated {
		w.end(EndNotKnown, ReasonDelegated) // a zone or nameserver further down answers
		return []Way{w}, true
	}
	return r.step(w, z, rec, []string{name})
}

func (r *Resolver) step(w Way, z *Zone, rec Record, passed []string) ([]Way, bool) {
	at := z.Read.ReadAt
	one := func(w Way) ([]Way, bool) { return []Way{w}, true }
	stop := func(end, reason string) ([]Way, bool) {
		w.end(end, reason)
		return one(w)
	}
	if rec.Type != "CNAME" {
		return one(r.land(w, rec.Content, rec.Proxied && !z.Paused, at))
	}
	target := rec.Content
	if id, ok := strings.CutSuffix(target, tunnelSuffix); ok {
		if !rec.Proxied {
			w.Doubt = append(w.Doubt, DoubtTunnelNotProxied)
		}
		return r.tunnel(w, z, id)
	}
	if slices.Contains(passed, target) || len(passed) > maxSteps {
		return stop(EndNotKnown, ReasonLoop)
	}
	next, records, wildcard, reason := r.lookup(target)
	if next == nil {
		// No record that was read says more about it than an operator did.
		if ids := r.byHost[target]; len(ids) == 1 {
			w = r.arrive(w, ids[0], 0, at)
			w.Hops[len(w.Hops)-1].How = services.HowStated
			return one(w)
		} else if len(ids) > 1 {
			return stop(EndNotKnown, ReasonAddressShared)
		}
		if gap := r.held.ZonesRead.gap(r.now); gap != "" {
			return stop(EndNotKnown, gap) // it can be in a zone that was not read
		}
		w.outside(target, at)
		return stop(EndOutside, ReasonHostElsewhere)
	}
	w.uses(next.Read, r.now)
	switch {
	case len(records) > maxWays:
		return nil, false
	case len(records) == 0 && reason == ReasonNoRecord:
		return stop(EndNowhere, reason)
	case len(records) == 0:
		return stop(EndNotKnown, reason)
	}
	var out []Way
	for _, rec := range records {
		way := w.clone()
		way.Hops = append(way.Hops, services.Hop{Kind: services.HopName, Label: target, Record: rec.Type, Proxied: &rec.Proxied, Wildcard: wildcard, How: services.HowCloudflare, At: &at})
		if rec.Proxied && !next.Paused && !slices.Contains(way.Doubt, DoubtProxied) {
			way.Doubt = append(way.Doubt, DoubtProxied)
		}
		more, ok := r.step(way, next, rec, append(slices.Clone(passed), target))
		if out = append(out, more...); !ok || len(out) > maxWays {
			return nil, false
		}
	}
	return out, true
}

func (w *Way) outside(label string, at time.Time) {
	w.Hops = append(w.Hops, services.Hop{Kind: EndOutside, Label: label, How: services.HowCloudflare, At: &at})
}

// arrive puts the machine on the way.
func (r *Resolver) arrive(w Way, id string, port int, at time.Time) Way {
	w.NodeID = id
	w.Hops = append(w.Hops, services.Hop{Kind: services.HopMachine, ID: id, Label: r.byID[id].Label, Port: port, How: services.HowCloudflare, At: &at})
	return w
}

// land finds the machine with an address.
func (r *Resolver) land(w Way, content string, proxied bool, at time.Time) Way {
	addr, ok := parseAddr(content)
	ids := r.byAddr[addr]
	w.Addr = addr
	switch {
	case !ok:
		w.end(EndNotKnown, services.ReasonFieldMissing)
	case len(ids) == 1:
		return r.arrive(w, ids[0], 0, at)
	case len(ids) > 1:
		w.end(EndNotKnown, ReasonAddressShared)
	case r.past[addr]:
		w.end(EndNotKnown, services.ReasonNodeSilent) // the machine can still have it
	case private(addr):
		w.end(EndNotKnown, ReasonAddressPrivate)
	case proxied && cloudflareOriginless(addr):
		w.outside(addr.String(), at)
		w.end(EndOutside, ReasonHostElsewhere)
	default:
		r.leave(&w, addr, at)
	}
	return w
}

// leave ends a way at a public address that no machine has now.
func (r *Resolver) leave(w *Way, addr netip.Addr, at time.Time) {
	last, had := r.held.Addresses[addr.String()]
	former, listed := r.byID[last.NodeID]
	was := &Was{NodeID: last.NodeID, Label: last.Label, Until: last.Until}
	switch {
	case !listed:
		w.outside(addr.String(), at)
		w.end(EndOutside, ReasonAddressUnknown)
		if r.withheld {
			w.Doubt = append(w.Doubt, DoubtWithheld)
		}
		if had {
			w.Was = was // it was removed from Lattice, and may run and answer all the same
		}
	case r.withheld:
		w.end(EndNotKnown, services.ReasonWithheld) // it can have gone to that machine
	case !former.Reported:
		w.end(EndNotKnown, services.ReasonNodeSilent)
	case !slices.ContainsFunc(former.Outward, func(now netip.Addr) bool { return now.Is4() == addr.Is4() }):
		// Behind NAT an address leads to it that its interfaces do not have.
		w.end(EndNotKnown, services.ReasonNotVisible)
	default:
		if w.end(EndNowhere, ReasonAddressReleased); w.End == EndNowhere {
			w.Was = was
		}
	}
}

// tunnel follows a record to a tunnel of the account that has the zone.
func (r *Resolver) tunnel(w Way, z *Zone, id string) ([]Way, bool) {
	at := z.Read.ReadAt
	w.Hops = append(w.Hops, services.Hop{Kind: services.HopTunnel, ID: id, How: services.HowCloudflare, At: &at})
	stop := func(end, reason string) ([]Way, bool) {
		w.end(end, reason)
		return []Way{w}, true
	}
	account := r.held.accounts[z.Account]
	if account == nil || account.TunnelsRead.ReadAt.IsZero() {
		reason := ReasonNever
		if account != nil {
			reason = cmp.Or(account.TunnelsRead.gap(r.now), ReasonNever)
		}
		return stop(EndNotKnown, reason)
	}
	w.uses(account.TunnelsRead, r.now)
	found := slices.IndexFunc(account.Tunnels, func(t Tunnel) bool { return t.ID == id })
	if found < 0 {
		return stop(EndNowhere, ReasonTunnelMissing)
	}
	t := &account.Tunnels[found]
	w.Hops[len(w.Hops)-1].Label = t.Name
	switch {
	case !t.Up:
		return stop(EndNowhere, ReasonTunnelDown)
	case t.Local:
		id, reason := r.connector(t)
		if reason != "" || !r.filed(id, t.ID) {
			return stop(EndNotKnown, ReasonTunnelFile)
		}
		w.uses(t.OriginRead, r.now)
		w = r.arrive(w, id, 0, t.OriginRead.ReadAt)
		w.File = t.ID
		return []Way{w}, true
	case t.RulesRead.ReadAt.IsZero():
		return stop(EndNotKnown, cmp.Or(t.RulesRead.gap(r.now), ReasonNever))
	}
	w.uses(t.RulesRead, r.now)
	var out []Way
	for _, rule := range t.Rules {
		if !rule.covers(w.Name) {
			continue
		}
		way := w.clone()
		way.URLPath = rule.Path
		way.Host = cmp.Or(rule.SendHost, w.Name)
		out = append(out, r.rule(way, t, rule))
		switch {
		case len(out) > maxWays:
			return nil, false
		case rule.Path == "":
			return out, true
		}
	}
	w.end(EndNowhere, ReasonTunnelNoRule)
	return append(out, w), true
}

// covers compares hosts as cloudflared does: a wildcard covers every depth.
func (r Rule) covers(name string) bool {
	suffix, wild := strings.CutPrefix(r.Host, "*.")
	return r.Host == "" || r.Host == "*" || r.Host == name || wild && strings.HasSuffix(name, "."+suffix)
}

var schemePorts = map[string]int{"http": 80, "ws": 80, "https": 443, "wss": 443, "ssh": 22, "rdp": 3389, "smb": 445}

// connector is the machine that runs the connector of a tunnel, or why that is not
// known.
func (r *Resolver) connector(t *Tunnel) (id, reason string) {
	if t.OriginRead.ReadAt.IsZero() {
		return "", cmp.Or(t.OriginRead.gap(r.now), ReasonNever)
	}
	for i, origin := range t.Origins {
		addr, _ := parseAddr(origin)
		ids := r.byAddr[addr]
		switch {
		case len(ids) > 1:
			return "", ReasonAddressShared
		case len(ids) == 0, i > 0 && ids[0] != id:
			return "", ReasonConnectorUnknown
		}
		id = ids[0]
	}
	if id == "" || !r.connects(id) {
		return "", ReasonConnectorUnknown
	}
	return id, ""
}

// rule follows a rule to where the connector hands the request over.
func (r *Resolver) rule(w Way, t *Tunnel, rule Rule) Way {
	stop := func(end, reason string) Way {
		w.end(end, reason)
		return w
	}
	switch kind, _, _ := strings.Cut(rule.Service, ":"); kind {
	case "http_status":
		if (rule.Host == "" || rule.Host == "*") && rule.Path == "" {
			return stop(EndNowhere, ReasonTunnelNoRule) // the rule for everything else
		}
		return stop(EndNowhere, ReasonTunnelAnswers)
	case "hello_world", "hello-world":
		return stop(EndNowhere, ReasonTunnelAnswers)
	case "bastion", "socks-proxy":
		return stop(EndNotKnown, ReasonTunnelProxy)
	case "unix", "unix+tls":
		return stop(EndNotKnown, ReasonUnixSocket)
	}
	target, err := url.Parse(rule.Service)
	if err != nil || target.Hostname() == "" {
		return stop(EndNotKnown, services.ReasonFieldMissing)
	}
	port := schemePorts[target.Scheme]
	if raw := target.Port(); raw != "" {
		port, _ = strconv.Atoi(raw)
	}
	if port == 0 {
		return stop(EndNotKnown, services.ReasonFieldMissing)
	}

	connector, reason := r.connector(t)
	if reason != "" {
		return stop(EndNotKnown, reason)
	}
	w.uses(t.OriginRead, r.now)

	rulesAt, connectorAt := t.RulesRead.ReadAt, t.OriginRead.ReadAt
	addr, isAddr := parseAddr(target.Hostname())
	host := r.byID[connector]
	switch {
	case !isAddr && normal(target.Hostname()) != "localhost":
		w = r.arrive(w, connector, 0, connectorAt)
		return stop(EndNotKnown, ReasonNamePrivate)
	case !isAddr, addr.IsLoopback(), addr.IsUnspecified(), slices.Contains(slices.Concat(host.Public, host.Mesh, host.Own), addr):
		w = r.arrive(w, connector, port, connectorAt)
		w.Local = &Local{Addr: addr, Port: port, At: rulesAt}
		return w
	}
	w = r.arrive(w, connector, 0, connectorAt)
	switch ids := r.byAddr[addr]; {
	case len(ids) == 1:
		w = r.arrive(w, ids[0], port, rulesAt)
		w.Local = &Local{Addr: addr, Port: port, At: rulesAt}
		return w
	case len(ids) > 1:
		return stop(EndNotKnown, ReasonAddressShared)
	case r.past[addr]:
		return stop(EndNotKnown, services.ReasonNodeSilent)
	case private(addr):
		w.Addr = addr
		return stop(EndNotKnown, ReasonAddressPrivate)
	}
	w.outside(addr.String(), rulesAt)
	return stop(EndOutside, ReasonAddressUnknown)
}
