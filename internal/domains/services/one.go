package services

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

// The states of a section. The console translates them, like the reasons, so they
// are wire values.
const (
	StateOK   = "ok"
	StateNone = "none" // known to be empty
	// StateNotKnown has a reason: one of those above, or one of these.
	StateNotKnown = "not_known"
	StateRefused  = "refused"

	// ReasonNotVisible: agents cannot see everything of this kind and saw nothing.
	ReasonNotVisible = "not_visible"
	// ReasonNoUseSeen: no handshake showed a certificate of this service, which is
	// no proof that it has none.
	ReasonNoUseSeen = "no_use_seen"
)

// How a relation is known.
const (
	HowSeen       = "seen"
	HowConfigured = "configured"
	HowStated     = "stated"
	HowCloudflare = "cloudflare"
)

const (
	HopName    = "name"
	HopMachine = "machine"
	HopService = "service"
	HopTunnel  = "tunnel"  // of cloudflared
	HopOutside = "outside" // an address or host that is not known to be of the fleet
	// HopHidden stands for a machine the caller may not read, and says nothing else.
	HopHidden = "hidden"

	// ReasonDNSNotRead: nginx answers for the name, and nobody looked where the name
	// points.
	ReasonDNSNotRead = "dns_not_read"

	// DoubtFrontDown: a front server on the path does not run.
	DoubtFrontDown = "front_not_running"

	relProxiesTo  = "proxies_to"
	relForwardsTo = "forwards_to"

	// handshakeWithin is how old the answers of the listeners may be when an agent
	// reports them without their time. It repeats the last ones in every report.
	handshakeWithin = 6 * time.Hour

	maxPaths  = 200
	morePaths = "more_paths"
	maxFronts = 4    // of one path
	maxClimbs = 2000 // rules looked at for the paths of one service
)

// Section says whether an answer is there. Without StateOK it carries nothing
// else, except for what can never be seen.
type Section struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// Scope is the scope the caller lacks on the node.
	Scope string `json:"scope,omitempty"`
}

func NotKnown(reason string) Section { return Section{State: StateNotKnown, Reason: reason} }
func Refused(scope string) Section   { return Section{State: StateRefused, Scope: scope} }

// Hop is one step of a path, or one thing at the other end of a relation. How and
// At describe what leads into it, and Reason stands in for How where nobody saw
// that.
type Hop struct {
	Kind   string `json:"kind,omitempty"`
	ID     string `json:"id,omitempty"`
	Label  string `json:"label,omitempty"`
	Listen string `json:"listen,omitempty"`
	Port   int    `json:"port,omitempty"`
	Lines  int    `json:"lines,omitempty"`
	// Protocol is "udp" for a port that is not one of TCP.
	Protocol string     `json:"protocol,omitempty"`
	How      string     `json:"how,omitempty"`
	At       *time.Time `json:"at,omitempty"`
	Reason   string     `json:"reason,omitempty"`
	// WithinS is set for a handshake, which happened at most that long before At. It
	// is absent when that is less than a second.
	WithinS int `json:"within_s,omitempty"`

	// For a name that was read from Cloudflare. Wildcard is the record that answers
	// for it when it has none of its own.
	Record   string  `json:"record,omitempty"`
	Proxied  *bool   `json:"proxied,omitempty"`
	Wildcard string  `json:"wildcard,omitempty"`
	Access   *Access `json:"access,omitempty"`
}

// Access is what Cloudflare Access does with a name.
type Access struct {
	State     string   `json:"state"`
	Reason    string   `json:"reason,omitempty"`
	App       string   `json:"app,omitempty"`
	Host      string   `json:"host,omitempty"`
	Decisions []string `json:"decisions,omitempty"`
	// Paths have a rule of their own, or none at all.
	Paths []string `json:"paths,omitempty"`
}

// Path is one way to a service, from the outside in.
type Path struct {
	Name   string   `json:"name,omitempty"`
	End    string   `json:"end"`
	Reason string   `json:"reason,omitempty"`
	Doubt  []string `json:"doubt,omitempty"`
	Hops   []Hop    `json:"hops"`
	// rules are the rules on the way that choose by name, the first one last.
	rules []link
	// goesOn: rules on the machine lead on from its last service.
	goesOn bool
	// away is the rule of its last service by which it goes on, when no edge can say
	// where to.
	away *link
}

// Entry is where the path enters the machine: what its first service listens on.
func (p Path) Entry() string {
	for _, h := range p.Hops {
		if h.Kind == HopService {
			return h.Listen
		}
	}
	return ""
}

// Forward is a port of the provider that an operator mapped to one of the machine.
type Forward struct {
	Protocol     string `json:"protocol"`
	Host         string `json:"host,omitempty"`
	ExternalPort int    `json:"external_port"`
	Port         int    `json:"port"`
	How          string `json:"how"`
}

type ReachedBy struct {
	Section
	// Names says whether the names that lead here are all of them.
	Names      *Section  `json:"names,omitempty"`
	Paths      []Path    `json:"paths,omitzero"`
	Machines   []Hop     `json:"machines,omitzero"`
	Forwards   []Forward `json:"forwards,omitzero"`
	NotVisible []string  `json:"not_visible,omitempty"`
	lacking    Section   // the answer when there is nothing
}

// SetPaths replaces the paths and keeps as many as one answer has.
func (r *ReachedBy) SetPaths(paths []Path) {
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
		if !slices.Contains(r.NotVisible, morePaths) {
			r.NotVisible = append(r.NotVisible, morePaths)
		}
	}
	r.Paths = paths
}

// Settle fills in the state once everything that is known was added.
func (r *ReachedBy) Settle() {
	if len(r.Paths)+len(r.Machines)+len(r.Forwards) == 0 {
		r.Section, r.Paths, r.Machines, r.Forwards = r.lacking, nil, nil, nil
		return
	}
	r.State = StateOK
	if r.Paths == nil {
		r.Paths = []Path{}
	}
	if r.Machines == nil {
		r.Machines = []Hop{}
	}
	if r.Forwards == nil {
		r.Forwards = []Forward{}
	}
}

type Reaches struct {
	Section
	Items      []Hop    `json:"items,omitempty"`
	NotVisible []string `json:"not_visible,omitempty"`
	lacking    Section
}

func (r *Reaches) Settle() {
	if r.Section = r.lacking; len(r.Items) > 0 {
		r.Section = Section{State: StateOK}
	}
}

type CertRenewal struct {
	Manager   string `json:"manager"`
	Scheduled *bool  `json:"scheduled,omitempty"` // absent when the agent cannot tell
}

// CertUse is a certificate that a service presented in a handshake. The handshake
// happened at most WithinS seconds before At.
type CertUse struct {
	ID       string      `json:"id"`
	Names    []string    `json:"names,omitempty"`     // absent when the file was not read
	NotAfter *time.Time  `json:"not_after,omitempty"` // likewise
	Renewal  CertRenewal `json:"renewal"`
	UsedBy   string      `json:"used_by"`
	Port     int         `json:"port,omitempty"`
	Current  *bool       `json:"current,omitempty"` // false: it presents an earlier issue
	How      string      `json:"how"`
	At       time.Time   `json:"at"`
	WithinS  int         `json:"within_s"`
}

type CertSection struct {
	Section
	Items []CertUse `json:"items,omitempty"`
}

// Item is what the graph knows about one service. What an operator stated about
// the machine, the lines between machines and the protections are added by the
// server, which then calls Settle.
type Item struct {
	Service      Service
	Coverage     []Coverage
	ReachedBy    ReachedBy
	Reaches      Reaches
	Certificates CertSection
	// OnMachine counts the services of the machine as Totals.Services does. It is
	// nil unless every list of the machine is current and whole.
	OnMachine *int
	// Alike counts the services of the machine with the Kind of this one.
	Alike int
	// Ground is the machine, to follow names on it.
	Ground *Ground
}

// One answers GET /api/services/item from one snapshot of the node. service is an
// id without its kind and node. earlier are the certificate uses that the last
// report may lack, by certificate. It reports false for a service that is on no
// list and not declared.
func One(ctx context.Context, host Host, node model.Node, service string, earlier map[string]EarlierUse) (Item, bool, error) {
	nodes := []model.Node{node}
	r, err := read(ctx, host, nodes, CertEntityKind)
	if err != nil {
		return Item{}, false, err
	}
	row := r.row(EntityKind + ":" + node.ID + "/" + service)
	if row == nil {
		return Item{}, false, nil
	}
	item := Item{Service: *row, Coverage: CoverageOf(nodes, r.snap), Ground: r.ground(nodes, earlier)}
	n := newNeighbours(node, r)

	// What is not listed may exist as well when its list is old or cut.
	_, unread := ListsOf(nodes, r.snap).source(node.ID, SourceUnits)
	lacking := NotKnown(cmp.Or(row.unproven(), unread, ReasonNotVisible))
	if row.gone() {
		lacking = Section{State: StateNone}
	}
	item.ReachedBy = ReachedBy{lacking: lacking, NotVisible: []string{"clients"}}
	// A front of another machine can lead here as well, with or without a name.
	if len(host.Nodes()) > 1 || !item.Ground.readsFronts(node.ID) {
		item.ReachedBy.NotVisible = append(item.ReachedBy.NotVisible, "other_fronts")
	}
	item.Reaches = Reaches{lacking: lacking, NotVisible: []string{"outgoing"}}
	if unread == ReasonListCut {
		item.ReachedBy.NotVisible = append(item.ReachedBy.NotVisible, ReasonListCut)
		item.Reaches.NotVisible = append(item.Reaches.NotVisible, ReasonListCut)
	}
	paths, cut := n.pathsTo(row)
	if cut {
		item.ReachedBy.NotVisible = append(item.ReachedBy.NotVisible, morePaths)
	}
	item.ReachedBy.SetPaths(append(paths, n.callersOf(row)...))
	item.Reaches.Items = n.reachedFrom(row)
	item.Certificates = n.certificates(row, item.ReachedBy.Paths, CertificatesOf(r.snap), earlier)

	whole, count := len(item.Coverage) > 0, 0
	for _, c := range item.Coverage {
		whole = whole && c.Status == CoverageFresh
	}
	for i := range r.all {
		if !r.all[i].System {
			count++
		}
		if r.all[i].Kind == row.Kind {
			item.Alike++
		}
	}
	if whole {
		item.OnMachine = &count
	}
	return item, true, nil
}

// row finds one service and finishes its row as List does.
func (r *roster) row(id string) *Service {
	for i := range r.all {
		if r.all[i].ID == id {
			r.all[i].offer(r.ledger)
			return &r.all[i]
		}
	}
	for i := range r.absent {
		if r.absent[i].ID == id {
			r.absent[i].withdraw()
			return &r.absent[i]
		}
	}
	return nil
}

// Unproven is why the listeners of the service are not known, or "".
func (s *Service) Unproven() string {
	if s.Exposure != ExposureUnknown {
		return ""
	}
	return cmp.Or(s.gap, s.BalanceReason, ReasonFieldMissing)
}

// unproven is why the evidence about the service itself lacks something, or "". A
// cut list says nothing about what is on it.
func (s *Service) unproven() string {
	if s.gap != "" || s.Balance != BalanceUnknown || s.BalanceReason == ReasonListCut || s.BalanceReason == ReasonImageByID {
		return s.gap
	}
	return s.BalanceReason
}

// gone reports a declared service that a whole list does not have.
func (s *Service) gone() bool {
	return s.SignableReason == RefusedNotFound && s.Balance != BalanceUnknown
}

// Container reports a service whose traffic Docker may forward past the input hook
// of the machine. See PastInput for one of its ports.
func (s *Service) Container() bool {
	return s.Supervisor == SupervisorCompose || s.Supervisor == SupervisorContainer
}

// PastInput reports that Docker can forward what arrives at a listener past the
// input hook of the machine. An agent that does not say which ports are published
// leaves that open for all of a container. The address does not count, because
// Docker and the kernel can write the same one in two ways.
func (s *Service) PastInput(listener string) bool {
	l, ok := ParseListener(listener)
	return s.Container() && (s.Published == nil || !ok || slices.ContainsFunc(s.Published, func(raw string) bool {
		p, ok := ParseListener(raw)
		return !ok || p.Proto == l.Proto && p.First <= l.Last && l.First <= p.Last
	}))
}

// Open reports that the service listens on a port beyond loopback. An empty proto
// is any.
func (s *Service) Open(proto string, port int) bool {
	return slices.ContainsFunc(s.Listeners(), func(raw string) bool {
		l, ok := ParseListener(raw)
		return ok && (proto == "" || l.Proto == proto) && l.First <= port && port <= l.Last && !l.Loopback()
	})
}

// Listeners is everything the service listens on, short-lived UDP ports included.
func (s *Service) Listeners() []string { return slices.Concat(s.Ports, s.UDPHigh) }

// Loopback reports a listener that only the machine itself can reach.
func (l Listener) Loopback() bool { return l.exposure() == ExposureLocal }

// link is a forwarding rule that an agent read in the configuration of a front, or
// a connection that it saw.
type link struct {
	rel          string
	from, to     string
	name, listen string
	port         int // where the target listens
	at           time.Time
	// away is the target of a rule that no edge can have. to and port are empty then.
	away *target
	udp  bool // of a rule with away
}

// neighbours is one node seen from its forwarding rules. All ids in it belong to
// that node.
type neighbours struct {
	node  model.Node
	snap  graph.NodeSnapshot
	rows  map[string]*Service
	into  map[string][]link
	outOf map[string][]link
	// away are the rules of a front without an edge, callers and calls the open
	// connections by the service at either end.
	away, callers, calls map[string][]link
	books                map[bookKey]*rulebook
	withheld             bool
}

func newNeighbours(node model.Node, r roster) *neighbours {
	n := &neighbours{node: node, snap: r.snap, rows: map[string]*Service{}, into: map[string][]link{}, outOf: map[string][]link{},
		away: map[string][]link{}, callers: map[string][]link{}, calls: map[string][]link{}, books: map[bookKey]*rulebook{},
		withheld: agentlevel.Withholds(node, model.AgentWithheldServices)}
	for i := range r.all {
		n.rows[r.all[i].ID] = &r.all[i]
	}
	forwards := n.readForwards()
	for _, e := range r.snap.Edges {
		from, to := n.rows[e.From], n.rows[e.To]
		// A row has the links of its service only while they are current.
		if from == nil || to == nil || !slices.Contains(from.Links, Link{Rel: e.Rel, To: e.To}) {
			continue
		}
		port, _ := strconv.Atoi(e.Attrs["target_port"])
		l := link{rel: e.Rel, from: e.From, to: e.To, name: e.Attrs["server_name"], listen: e.Attrs["listen"], port: port, at: e.ObservedAt}
		switch {
		case e.Rel == RelConnectsTo && e.From != e.To:
			n.callers[e.To] = append(n.callers[e.To], l)
			n.calls[e.From] = append(n.calls[e.From], l)
		case (e.Rel == relProxiesTo || e.Rel == relForwardsTo) && n.enter(l):
			n.into[e.To] = append(n.into[e.To], l)
			n.outOf[e.From] = append(n.outOf[e.From], l)
		}
	}
	for _, l := range forwards {
		if n.enter(l) {
			n.away[l.from] = append(n.away[l.from], l)
		}
	}
	return n
}

func (n *neighbours) hop(id string) Hop {
	return Hop{Kind: HopService, ID: id, Label: n.rows[id].Title}
}

func configured(h Hop, at time.Time) Hop {
	h.How, h.At = HowConfigured, &at
	return h
}

func seen(h Hop, at time.Time) Hop {
	h.How, h.At = HowSeen, &at
	return h
}

// ListenPort reads the port of an nginx or realm listen address, or 0.
func ListenPort(listen string) int {
	port, err := strconv.Atoi(listen[strings.LastIndexByte(listen, ':')+1:])
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func listensOnLoopback(listen string) bool {
	colon := strings.LastIndexByte(listen, ':')
	if colon < 0 {
		return false
	}
	host := strings.Trim(listen[:colon], "[]")
	addr, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && addr.IsLoopback()
}

// approach is the last part of some ways: a front, the rule by which it takes a
// request, and where that leads.
type approach struct {
	rule link
	tail []Hop
	away *link // see Path
}

// pathsTo lists the ways to a service: through the fronts that forward to it, and
// by the names it answers for when it is a front itself. cut says that there are
// more.
func (n *neighbours) pathsTo(s *Service) (paths []Path, cut bool) {
	var ends []approach
	for _, l := range slices.Concat(n.outOf[s.ID], n.away[s.ID]) {
		if l.name != "" {
			own := n.hop(s.ID)
			own.Listen = l.listen
			ends = append(ends, approach{rule: l, tail: []Hop{own}})
		}
	}
	for _, l := range n.into[s.ID] {
		front, target := n.hop(l.from), configured(n.hop(s.ID), l.at)
		front.Listen, target.Port = l.listen, l.port
		if l.from != s.ID {
			ends = append(ends, approach{rule: l, tail: []Hop{front, target}})
		}
	}
	paths, cut = n.waysTo(s.ID, ends)
	slices.SortStableFunc(paths, func(a, b Path) int {
		// Paths without a name last.
		return cmp.Or(cmp.Compare(min(1, len(b.Name)), min(1, len(a.Name))), cmp.Compare(a.Name, b.Name), cmp.Compare(len(a.Hops), len(b.Hops)))
	})
	return paths, cut
}

// callersOf lists the services of the machine that were seen connected to a
// service, except for the fronts whose configuration says so already.
func (n *neighbours) callersOf(s *Service) (paths []Path) {
	type caller struct {
		id   string
		port int
	}
	known := map[caller]bool{}
	for _, l := range n.into[s.ID] {
		known[caller{l.from, l.port}] = true
	}
	for _, l := range n.callers[s.ID] {
		if from := (caller{l.from, l.port}); !known[from] {
			known[from] = true
			target := seen(n.hop(s.ID), l.at)
			target.Port = l.port
			paths = append(paths, Path{End: HopService, Hops: []Hop{{Kind: HopMachine, ID: s.NodeID, Label: s.NodeName}, seen(n.hop(l.from), l.at), target}})
		}
	}
	slices.SortStableFunc(paths, func(a, b Path) int {
		return cmp.Or(cmp.Compare(a.Hops[1].Label, b.Hops[1].Label), cmp.Compare(a.Hops[2].Port, b.Hops[2].Port))
	})
	return paths
}

// waysTo follows some ends of ways back to where a request enters the machine. s is
// the service they are about.
func (n *neighbours) waysTo(s string, ends []approach) (paths []Path, cut bool) {
	seen, climbs := map[string]bool{}, 0
	with := func(l link, rules []link) []link {
		if l.rel != relProxiesTo {
			return rules // realm forwards whatever comes
		}
		return append(slices.Clone(rules), l)
	}
	var climb func(name string, at time.Time, tail []Hop, rules []link, away *link)
	climb = func(name string, at time.Time, tail []Hop, rules []link, away *link) {
		if climbs++; len(paths) >= maxPaths || climbs > maxClimbs {
			cut = true
			return
		}
		front := tail[0]
		var before []link
		if port := ListenPort(front.Listen); port != 0 && len(tail) <= maxFronts {
			for _, l := range n.into[front.ID] {
				if l.port == port && !slices.ContainsFunc(tail, func(h Hop) bool { return h.ID == l.from }) {
					before = append(before, l)
				}
			}
		}
		// Only a front on the machine itself gets through to a loopback address.
		if !listensOnLoopback(front.Listen) || len(before) == 0 {
			p := Path{Name: name, End: HopService, rules: rules, away: away}
			machine := Hop{Kind: HopMachine, ID: n.node.ID, Label: n.node.EffectiveDisplayName()}
			if name != "" {
				p.Hops = append(p.Hops, Hop{Kind: HopName, Label: name})
				machine.Reason = ReasonDNSNotRead
			}
			p.Hops = append(p.Hops, machine, configured(front, at))
			p.Hops = append(p.Hops, tail[1:]...)
			key := name
			for _, h := range p.Hops {
				key += "|" + h.ID + " " + h.Listen
				if h.ID != s && h.Kind == HopService && n.rows[h.ID].Health != HealthRunning {
					p.Doubt = []string{DoubtFrontDown}
				}
			}
			if key += "|" + strconv.Itoa(tail[len(tail)-1].Port); away != nil {
				key += "|" + away.away.raw
			}
			if !seen[key] {
				seen[key] = true
				paths = append(paths, p)
			}
		}
		for _, l := range before {
			through := configured(front, l.at)
			through.Port = l.port
			next := n.hop(l.from)
			next.Listen = l.listen
			climb(cmp.Or(l.name, name), l.at, append([]Hop{next, through}, tail[1:]...), with(l, rules), away)
		}
	}
	for _, end := range ends {
		climb(end.rule.name, end.rule.at, end.tail, with(end.rule, nil), end.away)
	}
	return paths, cut
}

// reachedFrom lists what a front forwards to, on the machine and beyond, and what a
// service was seen connected to, each target and port once.
func (n *neighbours) reachedFrom(s *Service) (out []Hop) {
	type place struct {
		id       string
		port     int
		protocol string
	}
	had := map[place]bool{}
	add := func(at place, h Hop) {
		if !had[at] {
			had[at] = true
			h.Port, h.Protocol = at.port, at.protocol
			out = append(out, h)
		}
	}
	for _, l := range n.outOf[s.ID] {
		if l.to != s.ID {
			add(place{l.to, l.port, ""}, configured(n.hop(l.to), l.at))
		}
	}
	for _, l := range n.calls[s.ID] {
		add(place{l.to, l.port, ""}, seen(n.hop(l.to), l.at))
	}
	for _, l := range n.away[s.ID] {
		if l.away.outside() {
			protocol := ""
			if l.udp {
				protocol = model.NetProtoUDP
			}
			add(place{l.away.host, l.away.port, protocol}, configured(Hop{Kind: HopOutside, Label: l.away.host}, l.at))
		}
	}
	slices.SortStableFunc(out, func(a, b Hop) int { return cmp.Or(cmp.Compare(a.Label, b.Label), cmp.Compare(a.Port, b.Port)) })
	return out
}

// Covers reports that a name of a certificate or a server_name is host, or a
// wildcard over it.
func Covers(pattern, host string) bool {
	pattern, host = strings.ToLower(strings.TrimSuffix(pattern, ".")), strings.ToLower(strings.TrimSuffix(host, "."))
	if pattern == host {
		return host != ""
	}
	parent, wild := strings.CutPrefix(pattern, "*.")
	_, rest, _ := strings.Cut(host, ".")
	return wild && rest == parent && parent != ""
}

// certificates lists what the service presented in a handshake, and what its
// fronts presented for the names that lead to it. A front serves other names too,
// and their certificates are not the matter of this service.
func (n *neighbours) certificates(s *Service, paths []Path, certs Certificates, earlier map[string]EarlierUse) CertSection {
	if _, current := certs.Reports[n.node.ID]; !current {
		if s.gone() {
			return CertSection{Section: Section{State: StateNone}}
		}
		return CertSection{Section: NotKnown(n.certsUnread())}
	}
	concerns := func(from string, c Certificate, port int) bool {
		if from == s.ID {
			return true
		}
		for _, p := range paths {
			for _, h := range p.Hops {
				if h.ID != from {
					continue
				}
				if p.Name == "" && port != 0 && ListenPort(h.Listen) == port ||
					p.Name != "" && slices.ContainsFunc(c.Names(), func(name string) bool { return Covers(name, p.Name) }) {
					return true
				}
			}
		}
		return false
	}
	byID, used := map[string]Certificate{}, map[string]bool{}
	for _, c := range certs.List {
		byID[c.ID] = c
	}
	out := CertSection{}
	add := func(c Certificate, from string, port int, still *bool, at time.Time, within time.Duration) {
		if !concerns(from, c, port) {
			return
		}
		use := CertUse{ID: c.ID, Renewal: CertRenewal{Manager: c.Manager, Scheduled: c.Scheduled}, UsedBy: from, Port: port,
			Current: still, How: HowSeen, At: at, WithinS: int(within.Seconds())}
		if c.Known {
			use.Names, use.NotAfter = c.Names(), &c.NotAfter
		}
		out.Items = append(out.Items, use)
	}
	for _, e := range n.snap.Edges {
		c, listed := byID[e.To]
		if e.Rel != RelSecuredBy || !listed {
			continue
		}
		used[c.ID] = true
		port, _ := strconv.Atoi(e.Attrs["port"])
		var still *bool
		if v, err := strconv.ParseBool(e.Attrs["current"]); err == nil {
			still = &v
		}
		at, within := handshake(e)
		add(c, e.From, port, still, at, within)
	}
	for _, c := range certs.List {
		if !used[c.ID] {
			for _, from := range earlier[c.ID].By {
				add(c, from, 0, nil, earlier[c.ID].At, handshakeWithin)
			}
		}
	}
	slices.SortStableFunc(out.Items, func(a, b CertUse) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.UsedBy, b.UsedBy), cmp.Compare(a.Port, b.Port))
	})
	switch {
	case len(out.Items) > 0:
		out.State = StateOK
	case s.gone(), s.Exposure == ExposureNone && len(s.UDPHigh) == 0 && !s.Truncated && len(paths) == 0:
		out.State = StateNone // nothing answers a handshake
	default:
		out.Section = NotKnown(cmp.Or(s.Unproven(), ReasonNoUseSeen))
	}
	return out
}

// certsUnread is why there is no current list of certificates.
func (n *neighbours) certsUnread() string {
	if n.withheld {
		return ReasonWithheld
	}
	silent := ReasonNodeSilent
	for _, src := range n.snap.Sources {
		if src.Status != graph.StatusFresh {
			continue
		}
		if src.Collector == SourceCerts {
			return ReasonFieldMissing // it does not say when it was captured
		}
		silent = ReasonSourceSilent
	}
	return silent
}

// IndexEntry is what a search needs to know about one service.
type IndexEntry struct {
	ID       string   `json:"id"`
	NodeID   string   `json:"node_id"`
	NodeName string   `json:"node_name"`
	Title    string   `json:"title"`
	Name     string   `json:"name"`
	Ports    []string `json:"ports"`
	Health   string   `json:"health"`
	System   bool     `json:"system"`
	// SignedName is what an operator called the service, in its declaration or in an
	// adopted record that waits. It is absent when it says nothing new.
	SignedName string `json:"signed_name,omitempty"`
	// Names are the names that end at the service.
	Names []string `json:"names,omitempty"`
}

// Index answers GET /api/services/index: every service that List has, plumbing
// included, on the nodes visible reports true for. named, unless it is nil, finds
// the names that end at each service. earlier is as for One.
func Index(ctx context.Context, host Host, visible func(nodeID string) bool, earlier map[string]EarlierUse, named func(*Ground) (map[string][]string, error)) ([]IndexEntry, error) {
	nodes := visibleNodes(host, visible)
	var kinds []string
	if named != nil {
		kinds = append(kinds, CertEntityKind)
	}
	r, err := read(ctx, host, nodes, kinds...)
	if err != nil {
		return nil, err
	}
	var names map[string][]string
	if named != nil {
		if names, err = named(r.ground(nodes, earlier)); err != nil {
			return nil, err
		}
	}
	rows := r.all
	for _, s := range r.absent {
		if s.Ownership != OwnershipRetired {
			rows = append(rows, s)
		}
	}
	sortServices(rows)
	recorded := map[string]string{}
	for _, record := range r.pending {
		recorded[record.ServiceID] = cmp.Or(recorded[record.ServiceID], record.Name)
	}
	out := make([]IndexEntry, 0, len(rows))
	for _, s := range rows {
		e := IndexEntry{ID: s.ID, NodeID: s.NodeID, NodeName: s.NodeName, Title: s.Title, Name: s.Name, Ports: s.Ports, Health: s.Health, System: s.System, SignedName: recorded[s.ID], Names: names[s.ID]}
		if s.Declaration != nil {
			e.SignedName = s.Declaration.Name
		}
		if e.SignedName == e.Title || e.SignedName == e.Name {
			e.SignedName = ""
		}
		out = append(out, e)
	}
	return out, nil
}
