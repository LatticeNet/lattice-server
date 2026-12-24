package names

import (
	"cmp"
	"slices"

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
	if w.Local != nil {
		onward = ground.At(w.NodeID, w.Local.Addr, w.Local.Port, w.Host, services.Hop{How: services.HowCloudflare, At: &w.Local.At})
	} else {
		onward = ground.Named(w.NodeID, w.Host)
	}
	out := make([]Row, 0, len(onward))
	for _, on := range onward {
		one := row
		one.ServiceID = on.ServiceID
		one.Path = slices.Concat(row.Path, on.Hops)
		one.Doubt = slices.Concat(row.Doubt, on.Doubt)
		way := w
		way.end(on.End, on.Reason)
		one.End, one.Reason = way.End, way.Reason
		out = append(out, one)
	}
	return out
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
// than one answer has, and leaves whole names out then.
func (r *Resolver) Rows(ground *services.Ground, may func(nodeID string) bool) ([]Row, bool) {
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
	slices.SortStableFunc(out, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Content, b.Content), cmp.Compare(a.URLPath, b.URLPath))
	})
	return out, whole
}

// Ending lists the names that end at each service of the machines in where.
func (r *Resolver) Ending(ground *services.Ground, where func(nodeID string) bool) map[string][]string {
	out := map[string][]string{}
	r.All(func(ways []Way) bool {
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
	return out
}

// OnPage puts what is known about names into the paths to one service. confined
// says that the caller may not read every machine.
func (r *Resolver) OnPage(nodeID string, service string, paths []services.Path, ground *services.Ground, may func(nodeID string) bool, confined bool) []services.Path {
	var out []services.Path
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
	add := func(w Way) {
		if w.NodeID != nodeID || w.End != "" {
			return
		}
		for _, row := range r.Join(w, ground, may) {
			at := slices.IndexFunc(row.Path, func(h services.Hop) bool { return h.Kind == services.HopService && h.ID == service })
			if at < 0 {
				continue
			}
			p := services.Path{Name: row.Name, End: EndService, Doubt: row.Doubt, Hops: slices.Clone(row.Path[:at+1])}
			access := row.Access
			p.Hops[0].Access = &access
			if have[whole(p)] {
				continue
			}
			have[whole(p)], have[key(p)] = true, true
			out = append(out, p)
		}
	}
	r.All(func(ways []Way) bool {
		for _, w := range ways {
			add(w)
		}
		return true
	})
	for _, p := range paths {
		if p.Name == "" {
			out = append(out, p)
			continue
		}
		if have[key(p)] {
			continue
		}
		reason := r.whyNot(p.Name)
		if confined && reason != services.ReasonDNSNotRead {
			reason = "confined"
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
	return out
}

// whyNot says why a name of nginx is not known to lead to its rule.
func (r *Resolver) whyNot(name string) string {
	ways, reason := r.Name(name)
	if len(ways) == 0 {
		return reason
	}
	for _, w := range ways {
		if w.End == EndNotKnown || w.End == EndNowhere {
			reason = cmp.Or(reason, w.Reason)
		}
	}
	return cmp.Or(reason, "dns_elsewhere")
}
