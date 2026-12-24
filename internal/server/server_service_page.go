package server

import (
	"cmp"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/domains/names"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/netguard"
	"github.com/LatticeNet/lattice-server/internal/network"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The page of one service: what the graph knows about it, joined on read with what
// the server knows about its machine. Nothing is stored and nothing is sent.
//
//	GET /api/services/item?id=   node:read on the node of the service
//	GET /api/services/index      node:read, filtered to the caller's nodes
//
// A section that needs a further scope is refused and names it. An unknown node,
// one the caller may not read and an unknown service get the same answer.

// Reasons of sections that the services domain does not know about.
const (
	// serviceReasonConfined: the caller is confined to some nodes, so there may be
	// more than it is shown. It does not say whether there is.
	serviceReasonConfined = "confined"
	// serviceReasonNotEntered: nobody told Lattice.
	serviceReasonNotEntered = "not_entered"
	serviceReasonNoPeriod   = "no_renewal_period" // a price without one has no monthly part
	// serviceReasonNoFirewall: the last look at the firewall failed or is old.
	serviceReasonNoFirewall = "firewall_not_reported"
	serviceReasonGatePorts  = "gate_ports_unknown"
	serviceReasonCompile    = "rules_do_not_compile"
	serviceReasonContainer  = "container"
	serviceReasonLoopback   = "loopback"
	serviceReasonNotManaged = "not_managed"

	appliesYes      = "yes"
	appliesNo       = "no"
	appliesNotKnown = "not_known"

	// serviceRemoteWithheld stands in for a remote the caller may not be told.
	serviceRemoteWithheld = "withheld"
)

type servicePage struct {
	AsOf         time.Time             `json:"as_of"`
	Service      services.Service      `json:"service"`
	Coverage     []services.Coverage   `json:"coverage"`
	ReachedBy    services.ReachedBy    `json:"reached_by"`
	Reaches      services.Reaches      `json:"reaches"`
	Certificates services.CertSection  `json:"certificates"`
	Firewall     serviceFirewall       `json:"firewall"`
	SSHGate      serviceGate           `json:"ssh_gate"`
	Machine      serviceMachine        `json:"machine"`
	Checks       serviceChecks         `json:"checks"`
	Incidents    serviceIncidentsShown `json:"incidents"`
}

type serviceFirewall struct {
	services.Section
	Managed *bool `json:"managed,omitempty"`
	// Default is what happens to a packet that no rule names. It is known on a
	// machine that Lattice manages.
	Default string `json:"default,omitempty"`
	// ConfirmedAt is when the machine last reported the table that these rules make.
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
	NotVisible  []string   `json:"not_visible,omitempty"`
	// OtherTables are the nftables tables that something other than Lattice made.
	// Each of them can block what the rules here allow.
	OtherTables []string          `json:"other_tables,omitempty"`
	Listeners   []serviceListener `json:"listeners,omitempty"`
}

type serviceListener struct {
	Listen  string             `json:"listen"`
	Applies string             `json:"applies"`
	Reason  string             `json:"reason,omitempty"`
	Rules   []serviceGuardRule `json:"rules"`
}

type serviceGuardRule struct {
	ID       string          `json:"id,omitempty"`
	Action   string          `json:"action"`
	Protocol string          `json:"protocol"`
	Ports    []string        `json:"ports,omitempty"` // absent: every port
	Remote   string          `json:"remote"`
	Group    *nodeNetworkRef `json:"group,omitempty"`
	Comment  string          `json:"comment,omitempty"`
	lines    []network.NFTInputRule
}

type serviceGate struct {
	services.Section
	Ports       []int      `json:"ports,omitempty"`
	How         string     `json:"how,omitempty"`
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
}

type serviceMachine struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
	// Services is absent while the lists of the machine are old or cut.
	Services *int        `json:"services,omitempty"`
	Cost     serviceCost `json:"cost"`
}

type serviceCost struct {
	services.Section
	MonthlyCents int64  `json:"monthly_cents,omitempty"`
	Currency     string `json:"currency,omitempty"`
	NextRenewal  string `json:"next_renewal,omitempty"`
	How          string `json:"how,omitempty"`
}

type serviceChecks struct {
	services.Section
	Items []serviceCheck `json:"items,omitempty"`
}

type serviceCheck struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Type    string     `json:"type"`
	Target  string     `json:"target"`
	Matched string     `json:"matched"` // name or port
	Up      *bool      `json:"up,omitempty"`
	At      *time.Time `json:"at,omitempty"`
}

type serviceIncidentsShown struct {
	services.Section
	Items []incidentView `json:"items,omitempty"`
}

// handleServiceItem answers GET /api/services/item?id=.
func (s *Server) handleServiceItem(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	rawNodeID, service, ok := services.SplitID(r.URL.Query().Get("id"))
	nodeID := s.store.ResolveNodeID(rawNodeID)
	var node model.Node
	if ok = ok && rbac.Allows(p.Principal, "node:read", nodeID); ok {
		node, ok = s.store.Node(nodeID)
	}
	var item services.Item
	if ok {
		var err error
		if item, ok, err = services.One(r.Context(), s.serviceHost(), node, service, s.earlierUses()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if !ok {
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "service not found"))
		return
	}
	now := s.now().UTC()
	if err := s.addServiceNames(r, p, node, &item); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.placeServiceTargets(r, p, node, &item); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.addServiceMachines(p, node, &item)
	s.addServiceUsage(&item.Service)
	s.addServiceTrial(s.store.ServiceLedger(), &item.Service)
	item.ReachedBy.Forwards = serviceForwards(node, &item.Service)
	item.ReachedBy.Settle()
	item.Reaches.Settle()
	page := servicePage{
		AsOf: now, Service: item.Service, Coverage: item.Coverage,
		ReachedBy: item.ReachedBy, Reaches: item.Reaches, Certificates: item.Certificates,
		Firewall: s.serviceFirewall(p, node, &item.Service, now),
		SSHGate:  s.serviceGate(p, node, &item.Service, now),
		Machine: serviceMachine{NodeID: node.ID, Name: node.EffectiveDisplayName(), Online: node.Online,
			Services: item.OnMachine, Cost: s.serviceCost(p, node.ID)},
	}
	var err error
	if page.Checks, err = s.serviceChecks(p, node, &item, now); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	page.Incidents = s.serviceIncidents(p, &page, now)
	writeJSON(w, http.StatusOK, page)
}

// handleServiceIndex answers GET /api/services/index.
func (s *Server) handleServiceIndex(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	cut := false
	list, err := services.Index(r.Context(), s.serviceHost(), func(nodeID string) bool {
		return rbac.Allows(p.Principal, "node:read", nodeID)
	}, s.earlierUses(), s.indexNames(r, p, &cut))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	answer := map[string]any{"as_of": s.now().UTC(), "services": list}
	if cut {
		answer["cut"] = true
	}
	writeJSON(w, http.StatusOK, answer)
}

// addServiceMachines adds the machines whose sing-box lines lead to the lines of
// this service, and those its own lead to. The users of the lines are not counted.
func (s *Server) addServiceMachines(p principal, node model.Node, item *services.Item) {
	const core = "sing-box"
	if item.Service.Kind != core {
		return
	}
	if !rbac.Allows(p.Principal, "proxy:read", node.ID) {
		item.ReachedBy.NotVisible = append(item.ReachedBy.NotVisible, "vpn_lines")
		item.Reaches.NotVisible = append(item.Reaches.NotVisible, "vpn_lines")
		return
	}
	lineGroups, byHash := s.lineReadModel()
	reported := map[string]time.Time{}
	for _, inv := range s.liveSingBoxInventories(s.now()) {
		reported[inv.NodeID] = inv.At.UTC()
	}
	own := func(ln Line) bool {
		return ln.NodeID == node.ID && ln.Core == core && (item.Alike == 1 || item.Service.Open("", ln.ListenPort))
	}
	in, out := map[string]services.Hop{}, map[string]services.Hop{}
	// from is the line whose configuration names the other one.
	count := func(into map[string]services.Hop, other string, from Line) {
		if !rbac.Allows(p.Principal, "proxy:read", other) {
			into[""] = services.Hop{Kind: services.HopHidden}
			return
		}
		h := into[other]
		if h.Lines == 0 {
			h = services.Hop{ID: other, Label: s.nodeDisplayName(other), How: services.HowStated}
		}
		h.Lines++
		if from.Source == "discovered" {
			h.How = services.HowConfigured
			if at := reported[from.NodeID]; !at.IsZero() {
				h.At = &at
			}
		}
		into[other] = h
	}
	for _, g := range lineGroups {
		for _, from := range g.Lines {
			for _, hash := range from.JumpEdges {
				to, ok := byHash[hash]
				if !ok || to.NodeID == from.NodeID {
					continue
				}
				if own(to) {
					count(in, from.NodeID, from)
				}
				if own(from) {
					count(out, to.NodeID, from)
				}
			}
		}
	}
	sorted := func(of map[string]services.Hop, kind string) (list []services.Hop) {
		for _, h := range of {
			h.Kind = cmp.Or(h.Kind, kind)
			list = append(list, h)
		}
		slices.SortFunc(list, func(a, b services.Hop) int {
			// The hidden ones come last.
			return cmp.Or(cmp.Compare(b.Lines, a.Lines), cmp.Compare(a.Label, b.Label), cmp.Compare(a.ID, b.ID))
		})
		return list
	}
	item.ReachedBy.Machines = sorted(in, "")
	item.Reaches.Items = append(item.Reaches.Items, sorted(out, services.HopMachine)...)
}

// placeServiceTargets replaces the targets of a front that are addresses of the
// fleet by the machine or the service there. The answer does not say that an address
// is one of a machine the caller may not read, only that something is hidden.
func (s *Server) placeServiceTargets(r *http.Request, p principal, node model.Node, item *services.Item) error {
	items := item.Reaches.Items
	places := make([][]string, len(items)) // the machines that have the address
	var others []string
	machines := []names.Machine(nil)
	for i, h := range items {
		addr, err := netip.ParseAddr(h.Label)
		if h.Kind != services.HopOutside || err != nil {
			continue
		}
		if machines == nil {
			machines = s.namesMachines()
		}
		for _, m := range machines {
			if slices.Contains(m.Public, addr) || slices.Contains(m.Mesh, addr) || m.ID == node.ID && slices.Contains(m.Own, addr) {
				places[i] = append(places[i], m.ID)
			}
		}
		if slices.Contains(places[i], node.ID) {
			places[i] = []string{node.ID}
		}
		if len(places[i]) == 1 && places[i][0] != node.ID && rbac.Allows(p.Principal, "node:read", places[i][0]) {
			others = append(others, places[i][0])
		}
	}
	var ground *services.Ground
	if len(others) > 0 {
		var err error
		if ground, err = services.GroundOf(r.Context(), s.serviceHost(), others, s.earlierUses()); err != nil {
			return err
		}
	}
	out, hidden := []services.Hop(nil), false
	for i, h := range items {
		switch {
		case slices.ContainsFunc(places[i], func(nodeID string) bool { return !rbac.Allows(p.Principal, "node:read", nodeID) }):
			hidden = true
			continue
		case len(places[i]) == 1:
			at := ground
			if places[i][0] == node.ID {
				at = item.Ground
			}
			h.Kind, h.ID, h.Label = services.HopMachine, places[i][0], s.nodeDisplayName(places[i][0])
			if !at.Has(h.ID) {
				break
			}
			addr, _ := netip.ParseAddr(items[i].Label)
			if found := at.Listening(h.ID, cmp.Or(h.Protocol, model.NetProtoTCP), addr, h.Port); len(found) == 1 {
				h.Kind, h.ID, h.Label = services.HopService, found[0].ID, found[0].Title
			}
		}
		// Two addresses of a machine are one place.
		if !slices.ContainsFunc(out, func(other services.Hop) bool {
			return other.Kind == h.Kind && other.ID == h.ID && other.Label == h.Label && other.Port == h.Port && other.Protocol == h.Protocol
		}) {
			out = append(out, h)
		}
	}
	if hidden {
		out = append(out, services.Hop{Kind: services.HopHidden})
	}
	item.Reaches.Items = out
	return nil
}

// serviceForwards lists the ports of the provider that lead to the service.
func serviceForwards(node model.Node, svc *services.Service) (out []services.Forward) {
	if node.Reachability == nil {
		return nil
	}
	for _, f := range node.Reachability.PortForwardings {
		proto := strings.ToLower(f.Protocol)
		if proto == "both" {
			proto = ""
		}
		if svc.Open(proto, f.InternalPort) {
			out = append(out, services.Forward{Protocol: f.Protocol, Host: cmp.Or(strings.TrimSpace(f.ExternalHost), strings.TrimSpace(node.Reachability.IngressHost)),
				ExternalPort: f.ExternalPort, Port: f.InternalPort, How: services.HowStated})
		}
	}
	return out
}

// serviceFirewall lists the rules Lattice keeps for each listener. It needs what
// GET /api/netguard/review needs and is refused where that is: when a rule of the
// node names a machine the caller may not read.
func (s *Server) serviceFirewall(p principal, node model.Node, svc *services.Service, now time.Time) serviceFirewall {
	const scope = "netguard:read"
	if !rbac.Allows(p.Principal, scope, node.ID) {
		return serviceFirewall{Section: services.Refused(scope)}
	}
	if reason := svc.Unproven(); reason != "" {
		return serviceFirewall{Section: services.NotKnown(reason)}
	}
	listeners := svc.Listeners()
	if len(listeners) == 0 {
		return serviceFirewall{Section: services.Section{State: services.StateNone}}
	}
	input, snapshot, resolver, err := s.compileInputSnapshotFor(p, node.ID)
	if err != nil {
		return serviceFirewall{Section: services.NotKnown(serviceReasonCompile)}
	}
	managed := input.Binding.Managed
	out := serviceFirewall{Section: services.Section{State: services.StateOK}, Managed: &managed, NotVisible: []string{"provider_firewall"}}
	if svc.Truncated {
		out.NotVisible = append(out.NotVisible, "more_listeners")
	}
	report, current := s.currentGuardReport(node, now)
	if current {
		out.OtherTables = otherTables(report.Reality)
	} else {
		out.NotVisible = append(out.NotVisible, "other_tables")
	}
	var rules []serviceGuardRule
	topology := netguard.TopologyOf(input)
	if managed {
		_, compileErr := netguard.Compile(input)
		// Before compileErr, which a refused machine causes.
		if resolver.Refused() != nil {
			return serviceFirewall{Section: services.Refused(scope)}
		}
		if compileErr != nil {
			return serviceFirewall{Section: services.NotKnown(serviceReasonCompile)}
		}
		out.Default = "drop"
		out.ConfirmedAt = s.serviceFirewallConfirmed(p, node, snapshot, now)
		if rules, err = serviceGuardRules(p, input, snapshot); err != nil {
			return serviceFirewall{Section: services.NotKnown(serviceReasonCompile)}
		}
	}
	for _, raw := range listeners {
		l, ok := services.ParseListener(raw)
		row := serviceListener{Listen: raw, Applies: appliesNotKnown, Rules: []serviceGuardRule{}}
		switch {
		case svc.PastInput(raw):
			row.Reason = serviceReasonContainer
		case ok && l.Loopback():
			row.Applies, row.Reason = appliesNo, serviceReasonLoopback
		case !managed:
			row.Reason = serviceReasonNotManaged
		case !ok:
			row.Reason = services.ReasonFieldMissing
		default:
			row.Applies = appliesYes
			to := guardDestination(l, report.Reality.Interfaces)
			for _, rule := range rules {
				if slices.ContainsFunc(rule.lines, func(line network.NFTInputRule) bool { return topology.Acts(line, to) }) {
					row.Rules = append(row.Rules, rule)
				}
			}
		}
		out.Listeners = append(out.Listeners, row)
	}
	return out
}

// currentGuardReport returns the last firewall report of a node, and whether it is
// recent and its look at the firewall worked. The addresses of the interfaces are
// good for longer than that.
func (s *Server) currentGuardReport(node model.Node, now time.Time) (store.GuardRealitySnapshot, bool) {
	report, reported := s.store.GuardRealitySnapshot(node.ID)
	freshness, _ := guardRealityFreshness(report, now)
	return report, reported && freshness == "fresh" && guardReportSawFirewall(report.Reality) && !agentlevel.Withholds(node, model.AgentWithheldGuardReality)
}

// otherTables leaves out the tables of Lattice: the page shows the SSH gate in a
// section of its own, and the outbound policy stops nothing that comes in.
func otherTables(reality model.GuardNodeReality) (out []string) {
	for _, table := range reality.ForeignTables {
		if table = strings.TrimSpace(table); table != nodeNetworkKnockTable && table != nodeNetworkPolicyTable && table != nodeNetworkGuardTable {
			out = append(out, table)
		}
	}
	return out
}

func guardDestination(l services.Listener, interfaces []model.GuardInterface) netguard.Destination {
	d := netguard.Destination{Protocol: l.Proto, First: l.First, Last: l.Last}
	addr, err := netip.ParseAddr(l.Host)
	if err != nil {
		return d // "*"
	}
	d.Addr = addr.Unmap()
	for _, i := range interfaces {
		if slices.ContainsFunc(i.Addresses, func(raw string) bool {
			host, _, _ := strings.Cut(raw, "/")
			return sameHost(host, d.Addr.String())
		}) {
			d.Interfaces = append(d.Interfaces, i.Name)
		}
	}
	return d
}

// serviceFirewallConfirmed is when the machine reported the table that the rules
// make now, or nil. A plan that was not applied yet confirms nothing.
func (s *Server) serviceFirewallConfirmed(p principal, node model.Node, snapshot store.NetGuardCompileSnapshot, now time.Time) *time.Time {
	applied := s.store.NodeAppliedApprovals(node.ID, "nft", "selfdns", model.BeaconApprovalPlugin)
	reality := s.guardRealityForLint(node.ID)
	table := s.nodeNetworkGuardTable(p, node, snapshot.Binding, snapshot.HasBinding, snapshot.Binding.Managed, reality, applied, false)
	if table.DriftState != netGuardDriftInSync || table.CompileNow.State != nodeNetworkOK || table.LastWriter == nil || table.ReplanPending {
		return nil
	}
	at := reality.CollectedAt.UTC()
	return &at
}

// serviceGuardRules lists what the compiler writes for the node, in its order.
func serviceGuardRules(p principal, in netguard.CompileInput, snapshot store.NetGuardCompileSnapshot) ([]serviceGuardRule, error) {
	written, err := netguard.WrittenRules(in)
	if err != nil {
		return nil, err
	}
	out := make([]serviceGuardRule, 0, len(written))
	for _, w := range written {
		rule := w.Rule
		row := serviceGuardRule{ID: rule.ID, Action: rule.Action, Protocol: rule.Protocol, Comment: rule.Comment, lines: w.Lines}
		withheld := false
		switch {
		case w.Beacon:
			// Its sources are other machines, which the caller may not know.
			row.ID, row.Action, row.Protocol, row.Remote = "beacon", model.NetRuleAllow, model.NetProtoUDP, serviceRemoteWithheld
			row.Ports = []string{strconv.Itoa(in.Beacon.Port)}
			out = append(out, row)
			continue
		case w.ZoneID != "":
			row.ID, row.Action, row.Protocol = "zone:"+w.ZoneID, model.NetRuleAllow, model.NetProtoAny
			row.Remote, row.Comment = cmp.Or(in.Zones[w.ZoneID].Name, w.ZoneID), "trusted zone"
			out = append(out, row)
			continue
		case w.Group >= 0:
			group := in.Groups[w.Group]
			row.Group = &nodeNetworkRef{ID: group.ID, Name: group.Name}
			// Groups that come through a node group follow the machine's own. A confined
			// caller gets no rules of those, as in derivedGroupViews.
			withheld = w.Group >= len(in.Binding.GroupIDs) && principalHasNodeRestriction(p)
		}
		for _, r := range rule.Ports {
			text := strconv.Itoa(r.From)
			if r.To > r.From {
				text += "-" + strconv.Itoa(r.To)
			}
			row.Ports = append(row.Ports, text)
		}
		switch remote := rule.Remote; {
		case withheld:
			row.ID, row.Comment, row.Remote = "", "", serviceRemoteWithheld
		case remote.Kind == model.NetRefCIDR:
			row.Remote = remote.CIDR
		case remote.Kind == model.NetRefZone:
			row.Remote = cmp.Or(in.Zones[remote.ZoneID].Name, remote.ZoneID)
		case remote.Kind == model.NetRefNode:
			node := snapshot.Nodes[remote.NodeID]
			row.Remote = node.EffectiveDisplayName()
			if missesIPv6(node, w.Lines) {
				row.Remote += " (not its IPv6 address)"
			}
		case remote.Kind == model.NetRefGroup && !rbac.Allows(p.Principal, "group:read", ""):
			row.Remote = serviceRemoteWithheld
		case remote.Kind == model.NetRefGroup:
			row.Remote = "node group " + remote.GroupID
			if slices.ContainsFunc(snapshot.RemoteGroups[remote.GroupID], func(id string) bool { return missesIPv6(snapshot.Nodes[id], w.Lines) }) {
				row.Remote += " (not the IPv6 addresses)"
			}
		default:
			row.Remote = model.NetRefAny
		}
		out = append(out, row)
	}
	return out, nil
}

// missesIPv6 reports that a rule about a machine does not cover its IPv6 address.
// The compiler takes the mesh address and PublicIP of a machine and no other.
func missesIPv6(node model.Node, lines []network.NFTInputRule) bool {
	return strings.TrimSpace(node.PublicIPv6) != "" && !slices.ContainsFunc(lines, func(line network.NFTInputRule) bool {
		return slices.ContainsFunc(line.SourceCIDRs, func(source string) bool { return sameHost(source, node.PublicIPv6) })
	})
}

// serviceGate says whether SSH Guard keeps ports of the service shut until
// somebody knocks. The ports of the knock itself are never part of it.
func (s *Server) serviceGate(p principal, node model.Node, svc *services.Service, now time.Time) serviceGate {
	for _, scope := range []string{"sshguard:read", "network:plan"} {
		if !rbac.Allows(p.Principal, scope, node.ID) {
			return serviceGate{Section: services.Refused(scope)}
		}
	}
	if reason := svc.Unproven(); reason != "" {
		return serviceGate{Section: services.NotKnown(reason)}
	}
	none := serviceGate{Section: services.Section{State: services.StateNone}}
	if !slices.ContainsFunc(svc.Listeners(), func(raw string) bool {
		l, ok := services.ParseListener(raw)
		return ok && l.Proto == model.NetProtoTCP && !l.Loopback()
	}) {
		return none // the gate drops TCP that arrives from outside
	}
	covered := func(gated []int) (ports []int) {
		for _, port := range gated {
			if svc.Open(model.NetProtoTCP, port) {
				ports = append(ports, port)
			}
		}
		slices.Sort(ports)
		return slices.Compact(ports)
	}
	out := serviceGate{Section: services.Section{State: services.StateOK}, How: services.HowStated}
	armed := s.sshGuardKnockStateIn(node.ID, s.store.Approvals())
	_, retired := s.sshGuardRetired(node.ID, armed)
	if armed.Settled && !retired {
		out.Ports = covered(armed.GatedPorts)
	}
	report, current := s.currentGuardReport(node, now)
	if current && sshGuardKnockGate(&report.Reality) {
		gated := s.sshGuardGatedPorts(node.ID, &report.Reality)
		if len(gated) == 0 {
			return serviceGate{Section: services.NotKnown(serviceReasonGatePorts)}
		}
		out.Ports = covered(gated)
		at := report.Reality.CollectedAt.UTC()
		out.ConfirmedAt = &at
	}
	switch {
	case len(out.Ports) > 0 && svc.Container():
		return serviceGate{Section: services.NotKnown(serviceReasonContainer)}
	case len(out.Ports) > 0:
		return out
	case !current:
		return serviceGate{Section: services.NotKnown(serviceReasonNoFirewall)}
	}
	return none
}

// serviceCost is what the machine costs. It is never split across its services.
func (s *Server) serviceCost(p principal, nodeID string) serviceCost {
	const scope = "inventory:read"
	if !rbac.Allows(p.Principal, scope, nodeID) {
		return serviceCost{Section: services.Refused(scope)}
	}
	profile, ok := s.store.MachineProfileForNode(nodeID)
	if !ok {
		return serviceCost{Section: services.NotKnown(serviceReasonNotEntered)}
	}
	out := serviceCost{Section: services.Section{State: services.StateOK}, How: services.HowStated}
	if next := optionalDate(profile.NextRenewal); next != nil {
		out.NextRenewal = next.Format(time.DateOnly)
	}
	monthly, _, currency, known := machineRecurringSpendCents(profile)
	switch {
	case known:
		out.MonthlyCents, out.Currency = monthly, currency
	case profile.BillingMode == model.BillingModeFree || profile.BillingMode == model.BillingModeOneTime:
		return serviceCost{Section: services.Section{State: services.StateNone, Reason: profile.BillingMode}}
	case out.NextRenewal != "":
		// The date alone is worth showing.
	case profile.PriceCents > 0:
		return serviceCost{Section: services.NotKnown(serviceReasonNoPeriod)}
	default:
		return serviceCost{Section: services.NotKnown(serviceReasonNotEntered)}
	}
	return out
}

// checkEndpoint reads what a check of a service dials. Checks of a whole machine
// have no port.
func checkEndpoint(mon model.Monitor) (proto, host string, port int, ok bool) {
	proto = model.NetProtoTCP
	switch mon.Type {
	case model.MonitorTypeTCP, model.MonitorTypeTLS, model.MonitorTypeBeacon:
		if mon.Type == model.MonitorTypeBeacon {
			proto = model.NetProtoUDP
		}
		var raw string
		var err error
		if host, raw, err = net.SplitHostPort(strings.TrimSpace(mon.Target)); err != nil {
			return "", "", 0, false
		}
		port, err = strconv.Atoi(raw)
		return proto, host, port, err == nil
	case model.MonitorTypeHTTP, model.MonitorTypeDNS:
		u, err := url.Parse(strings.TrimSpace(mon.Target))
		if err != nil || u.Hostname() == "" {
			return "", "", 0, false
		}
		if u.Scheme == "udp" {
			proto = model.NetProtoUDP
		}
		port = map[string]int{"http": 80, "https": 443, "tls": 853, "udp": 53, "tcp": 53}[u.Scheme]
		if raw := u.Port(); raw != "" {
			port, err = strconv.Atoi(raw)
		}
		return proto, u.Hostname(), port, err == nil
	}
	return "", "", 0, false
}

// sameHost compares two addresses or host names.
func sameHost(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX == nil && errY == nil {
		return x.Unmap() == y.Unmap()
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// serviceCheckMatch says why a check is one of the service: it dials a port of the
// machine that leads to it, or a name whose path passes it. open says that the
// check dials a name and nobody read where that points.
func serviceCheckMatch(node model.Node, item *services.Item, mon model.Monitor) (matched string, open bool) {
	proto, host, port, ok := checkEndpoint(mon)
	if !ok {
		return "", false
	}
	for _, f := range item.ReachedBy.Forwards {
		if sameHost(f.Host, host) && f.ExternalPort == port && (f.Protocol == "both" || strings.EqualFold(f.Protocol, proto)) {
			return "port", false
		}
	}
	addresses := []string{node.PublicIP, node.PublicIPv6, node.WireGuardIP}
	if node.Reachability != nil {
		addresses = append(addresses, node.Reachability.IngressHost)
	}
	if mon.TargetNode == node.ID || slices.ContainsFunc(addresses, func(a string) bool { return sameHost(a, host) }) {
		if item.Service.Open(proto, port) || proto == model.NetProtoTCP && slices.ContainsFunc(item.ReachedBy.Paths, func(path services.Path) bool {
			return path.Name == "" && services.ListenPort(path.Entry()) == port
		}) {
			return "port", false
		}
		return "", false
	}
	for _, path := range item.ReachedBy.Paths {
		// A wildcard record says nothing about a host that may have its own.
		if wildcard := strings.HasPrefix(path.Name, "*.") && path.Hops[0].Record != ""; wildcard && !sameHost(path.Name, host) {
			continue
		}
		if proto == model.NetProtoTCP && services.Covers(path.Name, host) {
			return "name", false
		}
	}
	_, err := netip.ParseAddr(host)
	return "", err != nil && mon.TargetNode == ""
}

// serviceChecks lists the checks of GET /api/monitors that measure the service.
func (s *Server) serviceChecks(p principal, node model.Node, item *services.Item, now time.Time) (serviceChecks, error) {
	const scope = "monitor:read"
	if !rbac.Allows(p.Principal, scope, node.ID) {
		return serviceChecks{Section: services.Refused(scope)}, nil
	}
	visible := slices.DeleteFunc(s.store.Monitors(), func(mon model.Monitor) bool { return !monitorVisibleToPrincipal(p, scope, mon) })
	out, unread := serviceChecks{}, false
	for i, view := range s.monitorViews(visible, now) {
		mon := visible[i]
		mon.Target = view.Target // where a check that names a machine goes now
		matched, open := serviceCheckMatch(node, item, mon)
		unread = unread || open && mon.Enabled
		if matched == "" {
			continue
		}
		row := serviceCheck{ID: mon.ID, Name: mon.Name, Type: mon.Type, Target: mon.Target, Matched: matched}
		if err := s.addCheckResult(p, mon, &row); err != nil {
			return serviceChecks{}, err
		}
		out.Items = append(out.Items, row)
	}
	switch {
	case len(out.Items) > 0:
		out.State = services.StateOK
	case principalHasNodeRestriction(p):
		out.Section = services.NotKnown(serviceReasonConfined)
	case unread:
		out.Section = services.NotKnown(services.ReasonDNSNotRead)
	default:
		out.State = services.StateNone
	}
	return out, nil
}

// addCheckResult says whether every node the caller may read reaches the target.
// A run that measured nothing is no result, and a check that is off has none.
func (s *Server) addCheckResult(p principal, mon model.Monitor, row *serviceCheck) error {
	if !mon.Enabled {
		return nil
	}
	sources := mon.NodeIDs
	switch {
	case mon.Type == model.MonitorTypeTLS:
		sources = []string{""}
	case mon.AssignAll:
		sources = nil
		for _, n := range s.store.Nodes() {
			sources = append(sources, n.ID)
		}
	}
	pairs := []store.MonitorLatest{}
	for _, nodeID := range sources {
		latest, ok, err := s.store.MonitorLatest(mon.ID, nodeID)
		if err != nil {
			return err
		}
		if ok {
			pairs = append(pairs, latest)
		}
	}
	for _, latest := range monitorLatestViews(p, mon, pairs) {
		if latest.Reason != "" {
			continue
		}
		up := latest.Success && (row.Up == nil || *row.Up)
		row.Up = &up
		if at := latest.At.UTC(); row.At == nil || at.After(*row.At) {
			row.At = &at
		}
	}
	return nil
}

// serviceIncidents lists the open incidents of GET /api/incidents about what the
// page shows: the service, what it depends on, its certificates, the protections
// of its ports and its checks. An incident whose subject the caller may not read
// does not say that it belongs here.
func (s *Server) serviceIncidents(p principal, page *servicePage, now time.Time) serviceIncidentsShown {
	const scope = "monitor:read"
	nodeID := page.Machine.NodeID
	if !rbac.Allows(p.Principal, scope, nodeID) {
		return serviceIncidentsShown{Section: services.Refused(scope)}
	}
	subjects, checks := map[string]bool{page.Service.ID: true}, map[string]bool{}
	for _, c := range page.Certificates.Items {
		subjects[c.ID] = true
	}
	for _, l := range page.Firewall.Listeners {
		if l.Applies == appliesYes {
			subjects[attention.ControlID(nodeID, attention.ControlInboundFirewall)] = true
		}
	}
	if page.SSHGate.State == services.StateOK {
		subjects[attention.ControlID(nodeID, attention.ControlKnockGate)] = true
	}
	for _, c := range page.Checks.Items {
		checks[c.ID] = true
	}
	cover, names := s.maintenanceCoverAt(now), s.nodeNames()
	out := serviceIncidentsShown{}
	for _, inc := range s.store.ActiveIncidents() {
		if !s.incidentVisibleTo(p, inc) {
			continue
		}
		view := s.toIncidentView(p, inc, now, cover, names)
		if checks[inc.MonitorID] || inc.NodeID == nodeID &&
			(subjects[cmp.Or(view.SubjectID, attention.SubjectIDOf(view.Incident))] ||
				slices.ContainsFunc(view.Affects.Items, func(a store.IncidentAffected) bool { return a.ID == page.Service.ID })) {
			out.Items = append(out.Items, view)
		}
	}
	switch {
	case len(out.Items) > 0:
		out.State = services.StateOK
	case principalHasNodeRestriction(p):
		out.Section = services.NotKnown(serviceReasonConfined)
	default:
		out.State = services.StateNone
	}
	return out
}
