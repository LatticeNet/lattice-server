package names

import (
	"cmp"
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
	EndOutside  = "outside"
	EndNowhere  = "nowhere" // proven, from complete and current evidence
	EndNotKnown = services.StateNotKnown
)

// Why a name does not end at a service. The console translates them.
const (
	ReasonAddressUnknown   = "address_unknown"
	ReasonHostElsewhere    = "host_elsewhere"
	ReasonTunnelMissing    = "tunnel_missing"
	ReasonTunnelDown       = "tunnel_down"
	ReasonTunnelNoRule     = "tunnel_no_rule"
	ReasonTunnelAnswers    = "tunnel_answers"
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
	ReasonUnixSocket       = "unix_socket"
	ReasonLoop             = "loop"
	ReasonForbidden        = "forbidden"
	// ReasonUnfollowed: some name could not be followed to its end.
	ReasonUnfollowed = "unfollowed"

	DoubtProxied          = "proxied"
	DoubtTunnelNotProxied = "tunnel_not_proxied"
	// DoubtWithheld: a machine of the fleet does not say which addresses it has.
	DoubtWithheld = "address_withheld"

	tunnelSuffix = ".cfargotunnel.com"
	maxSteps     = 8 // CNAMEs of one name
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

	// Host is the name the request has when it arrives at the machine, and Local
	// where a tunnel hands it over there.
	Host  string
	Local *Local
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
	// told are names that something else than a record knows.
	told []string
	// withheld: some machine does not say which addresses it has.
	withheld bool
}

// Resolver reads the import and the machines once.
func (im *Importer) Resolver() *Resolver {
	r := &Resolver{held: im.view(), now: im.now(), byID: map[string]*Machine{}, byAddr: map[netip.Addr][]string{}, byHost: map[string][]string{},
		connects: func(string) bool { return false }}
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

// Connectors lists the machines that connectors of tunnels seem to run on. With a
// machine it leaves out the tunnels that cannot lead there: neither their connector
// nor a rule has an address of it.
func (r *Resolver) Connectors(towards string) (out []string) {
	leads := func(host string) bool {
		addr, _ := parseAddr(host)
		return slices.Contains(r.byAddr[addr], towards)
	}
	for _, a := range r.held.Accounts {
		for _, t := range a.Tunnels {
			if towards != "" && !slices.ContainsFunc(t.Origins, leads) && !slices.ContainsFunc(t.Rules, func(rule Rule) bool {
				target, err := url.Parse(rule.Service)
				return err == nil && leads(target.Hostname())
			}) {
				continue
			}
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

// Connect says which machines run cloudflared, so that a rule of a tunnel about
// "localhost" can be followed there, and which names the fronts of the machines
// answer for.
func (r *Resolver) Connect(connects func(nodeID string) bool, told []string) {
	r.connects, r.told = connects, told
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

// Complete is why a name can lead to a machine without being listed there, or "".
func (r *Resolver) Complete() string {
	if r.status.Status == ImportOff || r.status.Status == ImportRefused && r.held.ZonesRead.ReadAt.IsZero() {
		return ImportOff
	}
	gap := r.held.ZonesRead.gap(r.now)
	for _, z := range r.held.Zones {
		gap = cmp.Or(gap, z.Read.gap(r.now))
	}
	if gap != "" {
		return gap
	}
	r.All(func(w Way) {
		if w.End != EndNotKnown || w.Reason == ReasonLoop {
			return
		}
		switch w.Reason {
		case ReasonNever, ReasonPermission, ReasonPartFailed, ReasonPartCut, ReasonPartOld:
			gap = w.Reason
		default:
			gap = cmp.Or(gap, ReasonUnfollowed)
		}
	})
	return gap
}

// All calls visit for each way of every imported name, and of every name that only
// a rule tells of and a wildcard record answers for.
func (r *Resolver) All(visit func(Way)) {
	for i := range r.held.Zones {
		z := &r.held.Zones[i]
		for _, rec := range z.Records {
			if rec.leads() {
				for _, w := range r.follow(z, rec, rec.Name, "") {
					visit(w)
				}
			}
		}
	}
	for _, name := range r.told {
		z, records, wildcard, _ := r.lookup(name)
		if wildcard == "" {
			continue
		}
		for _, rec := range records {
			for _, w := range r.follow(z, rec, name, wildcard) {
				visit(w)
			}
		}
	}
}

// Name follows a name that something else than its record told of. Without a way it
// says why.
func (r *Resolver) Name(name string) ([]Way, string) {
	name = normal(name)
	z, records, wildcard, reason := r.lookup(name)
	if z == nil {
		return nil, services.ReasonDNSNotRead
	}
	var out []Way
	for _, rec := range records {
		out = append(out, r.follow(z, rec, name, wildcard)...)
	}
	return out, reason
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
		if slices.ContainsFunc(r.held.byName[at], func(rec Record) bool { return rec.Type == "NS" }) {
			return z, nil, "", ReasonDelegated
		}
	}
	leading := func(at string) (out []Record) {
		for _, rec := range r.held.byName[at] {
			if rec.leads() {
				out = append(out, rec)
			}
		}
		return out
	}
	if len(r.held.byName[name]) > 0 {
		if records = leading(name); len(records) == 0 {
			reason = cmp.Or(gap, ReasonNoRecord)
		}
		return z, records, "", reason
	}
	between := r.held.parents[name]
	for at := parentOf(name); len(at) >= len(z.Name); at = parentOf(at) {
		if star := "*." + at; len(r.held.byName[star]) > 0 {
			records = leading(star)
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
		if len(r.held.byName[at]) > 0 {
			break // a wildcard further up does not reach below a name with records
		}
		between = between || r.held.parents[at]
	}
	return z, nil, "", cmp.Or(gap, ReasonNoRecord)
}

// follow goes from one record as far as the fleet's own addresses.
func (r *Resolver) follow(z *Zone, rec Record, name, wildcard string) []Way {
	w := Way{Name: name, Type: rec.Type, Zone: z.Name, Content: rec.Content, Proxied: rec.Proxied, Host: name, zone: z,
		Hops: []services.Hop{{Kind: services.HopName, Label: name, Record: rec.Type, Proxied: &rec.Proxied, Wildcard: wildcard}}}
	if rec.Proxied && !z.Paused {
		w.Doubt = []string{DoubtProxied}
	}
	w.uses(z.Read, r.now)
	if !z.Served {
		w.end(EndNotKnown, ReasonZoneNotServed)
		return []Way{w}
	}
	if own, _, _, reason := r.lookup(name); own != z || reason == ReasonDelegated {
		w.end(EndNotKnown, ReasonDelegated) // a zone or nameserver further down answers
		return []Way{w}
	}
	return r.step(w, z, rec, []string{name})
}

func (r *Resolver) step(w Way, z *Zone, rec Record, passed []string) []Way {
	at := z.Read.ReadAt
	if rec.Type != "CNAME" {
		return []Way{r.land(w, rec.Content, at)}
	}
	target := rec.Content
	if id, ok := strings.CutSuffix(target, tunnelSuffix); ok {
		if !rec.Proxied {
			w.Doubt = append(w.Doubt, DoubtTunnelNotProxied)
		}
		return r.tunnel(w, z, id)
	}
	if ids := r.byHost[target]; len(ids) == 1 {
		return []Way{r.arrive(w, ids[0], 0, at)}
	} else if len(ids) > 1 {
		w.end(EndNotKnown, ReasonAddressShared)
		return []Way{w}
	}
	if slices.Contains(passed, target) || len(passed) > maxSteps {
		w.end(EndNotKnown, ReasonLoop)
		return []Way{w}
	}
	next, records, wildcard, reason := r.lookup(target)
	if next == nil {
		if gap := r.held.ZonesRead.gap(r.now); gap != "" {
			w.end(EndNotKnown, gap) // it can be in a zone that was not read
			return []Way{w}
		}
		w.outside(target, at)
		w.end(EndOutside, ReasonHostElsewhere)
		return []Way{w}
	}
	w.uses(next.Read, r.now)
	if len(records) == 0 {
		end := EndNotKnown
		if reason == ReasonNoRecord {
			end = EndNowhere
		}
		w.end(end, reason)
		return []Way{w}
	}
	var out []Way
	for _, rec := range records {
		way := w.clone()
		way.Hops = append(way.Hops, services.Hop{Kind: services.HopName, Label: target, Record: rec.Type, Proxied: &rec.Proxied, Wildcard: wildcard, How: services.HowCloudflare, At: &at})
		if rec.Proxied && !next.Paused && !slices.Contains(way.Doubt, DoubtProxied) {
			way.Doubt = append(way.Doubt, DoubtProxied)
		}
		out = append(out, r.step(way, next, rec, append(slices.Clone(passed), target))...)
	}
	return out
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
func (r *Resolver) land(w Way, content string, at time.Time) Way {
	addr, ok := parseAddr(content)
	ids := r.byAddr[addr]
	switch {
	case !ok:
		w.end(EndNotKnown, services.ReasonFieldMissing)
	case len(ids) == 1:
		return r.arrive(w, ids[0], 0, at)
	case len(ids) > 1:
		w.end(EndNotKnown, ReasonAddressShared)
	case private(addr):
		w.end(EndNotKnown, ReasonAddressPrivate)
	default:
		last, had := r.held.Addresses[addr.String()]
		former, listed := r.byID[last.NodeID]
		switch {
		case !had:
			w.outside(addr.String(), at)
			w.end(EndOutside, ReasonAddressUnknown)
			if r.withheld {
				w.Doubt = append(w.Doubt, DoubtWithheld)
			}
		case r.withheld:
			w.end(EndNotKnown, services.ReasonWithheld) // it can have gone to that machine
		case listed && !slices.ContainsFunc(former.Public, func(now netip.Addr) bool { return now.Is4() == addr.Is4() }):
			w.end(EndNotKnown, services.ReasonNodeSilent) // it can still have it
		default:
			w.end(EndNowhere, ReasonAddressReleased)
			if w.End == EndNowhere {
				w.Was = &Was{NodeID: last.NodeID, Label: last.Label, Until: last.Until}
			}
		}
	}
	return w
}

// tunnel follows a record to a tunnel of the account that has the zone.
func (r *Resolver) tunnel(w Way, z *Zone, id string) []Way {
	at := z.Read.ReadAt
	w.Hops = append(w.Hops, services.Hop{Kind: services.HopTunnel, ID: id, How: services.HowCloudflare, At: &at})
	stop := func(end, reason string) []Way {
		w.end(end, reason)
		return []Way{w}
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
		return stop(EndNotKnown, ReasonTunnelFile)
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
		if rule.Path == "" {
			return out
		}
	}
	w.end(EndNowhere, ReasonTunnelNoRule)
	return append(out, w)
}

// covers compares hosts as cloudflared does: a wildcard covers every depth.
func (r Rule) covers(name string) bool {
	suffix, wild := strings.CutPrefix(r.Host, "*.")
	return r.Host == "" || r.Host == "*" || r.Host == name || wild && strings.HasSuffix(name, "."+suffix)
}

var schemePorts = map[string]int{"http": 80, "ws": 80, "https": 443, "wss": 443, "ssh": 22, "rdp": 3389, "smb": 445}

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

	if t.OriginRead.ReadAt.IsZero() {
		return stop(EndNotKnown, cmp.Or(t.OriginRead.gap(r.now), ReasonNever))
	}
	w.uses(t.OriginRead, r.now)
	var connector string
	for i, origin := range t.Origins {
		addr, _ := parseAddr(origin)
		ids := r.byAddr[addr]
		switch {
		case len(ids) > 1:
			return stop(EndNotKnown, ReasonAddressShared)
		case len(ids) == 0, i > 0 && ids[0] != connector:
			return stop(EndNotKnown, ReasonConnectorUnknown)
		}
		connector = ids[0]
	}
	if connector == "" || !r.connects(connector) {
		return stop(EndNotKnown, ReasonConnectorUnknown)
	}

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
	case private(addr):
		return stop(EndNotKnown, ReasonAddressPrivate)
	}
	w.outside(addr.String(), rulesAt)
	return stop(EndOutside, ReasonAddressUnknown)
}
