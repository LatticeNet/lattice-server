package names

import (
	"cmp"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

// Row is one way of a name from its record to where it ends.
type Row struct {
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Zone      string          `json:"zone"`
	Content   string          `json:"content"`
	Proxied   bool            `json:"proxied"`
	URLPath   string          `json:"url_path,omitempty"`
	End       string          `json:"end"`
	Reason    string          `json:"reason,omitempty"`
	ServiceID string          `json:"service_id,omitempty"`
	NodeID    string          `json:"node_id,omitempty"`
	Was       *Was            `json:"was,omitempty"`
	Doubt     []string        `json:"doubt,omitempty"`
	Access    services.Access `json:"access"`
	Path      []services.Hop  `json:"path"`
	// loose: a front on the machine can send it to any service behind it.
	loose bool
}

// Join follows a way on the machine where it arrives. may reports whether the
// caller may read a machine; the others stay hidden.
func (r *Resolver) Join(w Way, ground *services.Ground, may func(nodeID string) bool) []Row {
	row := Row{Name: w.Name, Type: w.Type, Zone: w.Zone, Content: w.Content, Proxied: w.Proxied, URLPath: w.URLPath,
		End: w.End, Reason: w.Reason, NodeID: w.NodeID, Was: w.Was, Doubt: w.Doubt, Access: r.Access(w), Path: hide(w.Hops, may)}
	if row.Was != nil && !may(row.Was.NodeID) {
		row.Was = nil
	}
	switch {
	case w.NodeID == "" || w.End != "" && may(w.NodeID):
		return []Row{row}
	case !may(w.NodeID):
		row.NodeID, row.End, row.Reason = "", EndNotKnown, ReasonForbidden
		return []Row{row}
	case !ground.Has(w.NodeID):
		row.End, row.Reason = EndNotKnown, services.ReasonNodeSilent
		return []Row{row}
	}
	var onward []services.Onward
	switch {
	case w.File != "":
		onward = ground.Tunnelled(w.NodeID, w.File, w.Host)
	case w.Local != nil:
		onward = ground.At(w.NodeID, w.Local.Addr, w.Local.Port, w.Host, services.Hop{How: services.HowCloudflare, At: &w.Local.At})
	default:
		onward = ground.Named(w.NodeID, w.Host, w.Addr)
	}
	return r.goOn(w, row, onward, ground, may, maxMachines)
}

// goOn adds to a row what happens on the machine it arrived at, and follows a front
// that leads to another machine of the fleet. left is how many more it follows.
func (r *Resolver) goOn(w Way, row Row, onward []services.Onward, ground *services.Ground, may func(nodeID string) bool, left int) []Row {
	out := make([]Row, 0, len(onward))
	for _, on := range onward {
		one := row
		one.ServiceID, one.loose = on.ServiceID, on.Loose
		one.Path = slices.Concat(row.Path, on.Hops)
		one.Doubt = slices.Concat(row.Doubt, on.Doubt)
		way := w
		way.end(on.End, on.Reason)
		one.End, one.Reason = way.End, way.Reason
		if on.End != EndOutside {
			out = append(out, one)
			continue
		}
		to := on.Hops[len(on.Hops)-1]
		id, reason := r.behind(to.Label, one.NodeID)
		if id == "" && reason == "" {
			out = append(out, one)
			continue
		}
		one.End, one.Reason, one.Path = EndNotKnown, reason, one.Path[:len(one.Path)-1]
		if id == "" {
			one.loose = true // it can be on this machine
			out = append(out, one)
			continue
		}
		if id != one.NodeID {
			one.NodeID = id
			one.Path = hide(append(one.Path, services.Hop{Kind: services.HopMachine, ID: id, Label: r.byID[id].Label, Port: to.Port, How: to.How, At: to.At}), may)
		}
		switch {
		case !may(id):
			one.NodeID, one.Reason = "", ReasonForbidden
		case !ground.Has(id):
			one.Reason = services.ReasonNodeSilent
		case left == 0:
			one.Reason = ReasonLoop
		default:
			addr, _ := parseAddr(to.Label)
			next := ground.At(id, addr, to.Port, w.Host, services.Hop{How: to.How, At: to.At})
			if m := r.byID[id]; next[0].Reason == services.ReasonNobodyListens && !slices.Contains(slices.Concat(m.Mesh, m.Own, m.Outward), addr) {
				// NAT in front of the machine can lead to another address and port.
				next = []services.Onward{{End: EndNotKnown, Reason: services.ReasonNotVisible, Loose: true}}
			}
			out = append(out, r.goOn(w, one, next, ground, may, left-1)...)
			continue
		}
		out = append(out, one)
	}
	return out
}

// behind finds the machine of the fleet that the rule of a front on a machine leads
// to, or says why that is not known. Without both the target is outside.
func (r *Resolver) behind(host, from string) (id, reason string) {
	addr, isAddr := parseAddr(host)
	if !isAddr {
		// Which address the machine takes for a name of the fleet, or for one of its own
		// network, nobody here can tell.
		if host = normal(host); !strings.Contains(host, ".") || len(r.byHost[host]) > 0 || r.held.zoneOf(host) != nil {
			return "", ReasonNamePrivate
		}
		return "", ""
	}
	ids := r.byAddr[addr]
	switch m := r.byID[from]; {
	case m != nil && slices.Contains(slices.Concat(m.Public, m.Mesh, m.Own), addr):
		return from, ""
	case len(ids) == 1:
		return ids[0], ""
	case len(ids) > 1:
		return "", ReasonAddressShared
	case r.past[addr]:
		return "", services.ReasonNodeSilent
	case private(addr):
		return "", ReasonAddressPrivate
	}
	return "", ""
}

// hide takes the machines out that the caller may not read, and the tunnel that
// leads through one: its name often is that of the machine.
func hide(hops []services.Hop, may func(nodeID string) bool) []services.Hop {
	hidden := func(h services.Hop) bool { return h.Kind == services.HopMachine && !may(h.ID) }
	if !slices.ContainsFunc(hops, hidden) {
		return hops
	}
	out := slices.Clone(hops)
	for i, h := range out {
		switch {
		case hidden(h):
			out[i] = services.Hop{Kind: services.HopHidden}
		case h.Kind == services.HopTunnel:
			out[i].ID, out[i].Label = "", ""
		}
	}
	return out
}

// Rows lists every way of every imported name. It reports false when there are more
// than one answer has, and leaves whole names out then. Without tunnels nothing says
// which tunnel a name leads to.
func (r *Resolver) Rows(ground *services.Ground, may func(nodeID string) bool, tunnels bool) ([]Row, bool) {
	out := []Row{}
	whole := r.All(func(ways []Way) bool {
		type target struct {
			service string
			port    int
		}
		before := len(out)
		for _, w := range ways {
			had := map[target]bool{}
			for _, row := range r.Join(w, ground, may) {
				// A front can listen on several ports for one name and target.
				at := target{row.ServiceID, row.Path[len(row.Path)-1].Port}
				if row.ServiceID == "" || !had[at] {
					had[at] = true
					out = append(out, row)
				}
			}
			if len(out)-before > maxWays {
				out = append(out[:before], r.Join(ways[0].tooMany(), ground, may)...)
				break
			}
		}
		if len(out) > maxRows {
			out = out[:before]
			return false
		}
		return true
	})
	if !tunnels {
		for i := range out {
			out[i].hideTunnel()
		}
	}
	slices.SortStableFunc(out, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Content, b.Content), cmp.Compare(a.URLPath, b.URLPath))
	})
	return out, whole
}

func (r *Row) hideTunnel() {
	if strings.HasSuffix(r.Content, tunnelSuffix) {
		r.Content = ""
	}
	if at := slices.IndexFunc(r.Path, func(h services.Hop) bool { return h.Kind == services.HopTunnel }); at >= 0 {
		r.Path = slices.Clone(r.Path)
		r.Path[at].ID, r.Path[at].Label = "", ""
	}
}

// Ending lists the names that end at each service of the machines in where. It
// reports false when there are more ways than it follows, so that names can lack.
func (r *Resolver) Ending(ground *services.Ground, where func(nodeID string) bool) (map[string][]string, bool) {
	out := map[string][]string{}
	whole := r.All(func(ways []Way) bool {
		for _, w := range ways {
			if w.End != "" || !where(w.NodeID) {
				continue
			}
			for _, row := range r.Join(w, ground, where) {
				if row.End == EndService && !slices.Contains(out[row.ServiceID], row.Name) {
					out[row.ServiceID] = append(out[row.ServiceID], row.Name)
				}
			}
		}
		return true
	})
	for id := range out {
		slices.Sort(out[id])
	}
	return out, whole
}

// Page is the page of one service, on the machine NodeID.
type Page struct {
	NodeID, Service string
	Paths           []services.Path // from the rules on the machine
	Ground          *services.Ground
	May             func(nodeID string) bool
	// Confined: the caller may not read every machine.
	Confined bool
}

// OnPage puts what is known about names into the paths to a service. gap is why a
// name that is not among them can lead there all the same, or "".
func (r *Resolver) OnPage(page Page) (out []services.Path, gap string) {
	have := map[string]bool{}
	key := func(p services.Path) string {
		k := normal(p.Name)
		for _, h := range p.Hops {
			if h.Kind == services.HopService {
				k += "|" + h.ID
			}
		}
		return k
	}
	whole := func(p services.Path) string {
		k := p.Name
		for _, h := range p.Hops {
			k += "|" + h.Kind + h.ID + h.Label
		}
		return k
	}
	// add takes the ways that pass the service, and reports whether one did.
	add := func(row Row) bool {
		at := slices.IndexFunc(row.Path, func(h services.Hop) bool { return h.Kind == services.HopService && h.ID == page.Service })
		if at < 0 {
			return false
		}
		p := services.Path{Name: row.Name, End: EndService, Doubt: row.Doubt, Hops: slices.Clone(row.Path[:at+1])}
		access := row.Access
		p.Hops[0].Access = &access
		if !have[whole(p)] {
			have[whole(p)], have[key(p)] = true, true
			out = append(out, p)
		}
		return true
	}
	behind := page.Ground.Behind(page.Service)
	stuck := map[string]string{} // why a name goes no further on this machine
	looked := map[string]bool{}  // the names of its rules, true once their ways were seen
	for _, p := range page.Paths {
		looked[normal(p.Name)] = false
	}
	all := r.All(func(ways []Way) bool {
		if _, ruled := looked[ways[0].Name]; ruled {
			looked[ways[0].Name] = true
		}
		listed, open := false, false
		for _, w := range ways {
			if w.End == EndNotKnown && w.Reason != ReasonLoop && !r.passesBy(w, page.NodeID) {
				switch w.Reason {
				case ReasonNever, ReasonPermission, ReasonPartFailed, ReasonPartCut, ReasonPartOld:
					gap = w.Reason
				default:
					gap = cmp.Or(gap, ReasonUnfollowed)
				}
			}
			if w.NodeID != page.NodeID || w.End != "" {
				continue
			}
			for _, row := range r.Join(w, page.Ground, page.May) {
				if add(row) {
					listed = true
					continue
				}
				if row.NodeID != page.NodeID {
					continue // a front of this machine sent it to another one
				}
				if row.End != EndService {
					stuck[row.Name] = row.Reason
				}
				open = open || row.loose && behind || !row.loose && row.End == EndNotKnown
			}
		}
		if open && !listed {
			gap = cmp.Or(gap, ReasonUnfollowed)
		}
		return true
	})
	if !all {
		gap = cmp.Or(gap, ReasonUnfollowed)
	}
	for _, p := range page.Paths {
		if p.Name == "" {
			out = append(out, p)
			continue
		}
		if have[key(p)] {
			continue
		}
		reason := stuck[normal(p.Name)]
		if reason == "" {
			reason = r.whyNot(p.Name)
			if !all && !looked[normal(p.Name)] && reason != services.ReasonDNSNotRead {
				reason = ReasonUnfollowed
			}
			if reason == ReasonAddressUnknown {
				gap = cmp.Or(gap, ReasonUnfollowed) // the address can be one of this machine
			}
			if page.Confined && reason != services.ReasonDNSNotRead {
				reason = "confined"
			}
		}
		p.Hops = slices.Clone(p.Hops)
		for i := range p.Hops {
			if p.Hops[i].Kind == services.HopMachine {
				p.Hops[i].Reason = reason
			}
		}
		out = append(out, p)
	}
	slices.SortStableFunc(out, func(a, b services.Path) int {
		return cmp.Or(cmp.Compare(min(1, len(b.Name)), min(1, len(a.Name))), cmp.Compare(a.Name, b.Name), cmp.Compare(len(a.Hops), len(b.Hops)))
	})
	return out, gap
}

// passesBy reports that a way ends at a private address which is not one of the
// machine: a loopback address, or one that a current report of its interfaces lacks.
func (r *Resolver) passesBy(w Way, nodeID string) bool {
	if w.Reason != ReasonAddressPrivate {
		return false
	}
	m := r.byID[nodeID]
	// Link-local addresses are not kept, so nothing shows that one is missing.
	return w.Addr.IsLoopback() || m != nil && m.Reported && !w.Addr.IsLinkLocalUnicast() && !slices.Contains(m.Own, w.Addr)
}

// whyNot says why a name of nginx is not known to lead to its rule. It leads
// elsewhere only when each of its ways ends at another machine or a host outside.
func (r *Resolver) whyNot(name string) string {
	ways, reason := r.Name(name)
	if len(ways) == 0 {
		return reason
	}
	for _, w := range ways {
		if w.End == EndNotKnown || w.End == EndNowhere || w.Reason == ReasonAddressUnknown {
			reason = cmp.Or(reason, w.Reason)
		}
	}
	return cmp.Or(reason, "dns_elsewhere")
}
