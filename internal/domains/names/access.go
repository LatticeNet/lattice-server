package names

import (
	"cmp"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

// What Cloudflare Access does with a name.
const (
	AccessApp    = "app"
	AccessBypass = "bypass" // an app that lets requests through without a login
	AccessPaths  = "paths"  // apps for single paths of the name only
	AccessNone   = "none"   // proven, from a complete and current list
	// AccessNoEffect: the traffic does not pass Cloudflare.
	AccessNoEffect = "no_effect"

	ReasonWorkerApp    = "worker_app"
	ReasonChainProxied = "chain_proxied"
	ReasonAppUnclear   = "app_unclear"
	ReasonWildcardName = "wildcard_name"
)

// guard is a host or a path of one that an application stands before.
type guard struct {
	app         *App
	host, whole string
}

// guards finds the applications before a name without looking at each.
type guards struct {
	exact            map[string][]guard
	wild             []guard // with a "*" in the host
	workers, unclear bool
}

func guardsOf(apps []App) *guards {
	g := &guards{exact: map[string][]guard{}}
	for i := range apps {
		app := &apps[i]
		g.workers, g.unclear = g.workers || app.Workers, g.unclear || app.Unclear
		for _, whole := range app.Hosts {
			host, _, _ := strings.Cut(whole, "/")
			if one := (guard{app, host, whole}); strings.Contains(host, "*") {
				g.wild = append(g.wild, one)
			} else {
				g.exact[host] = append(g.exact[host], one)
			}
		}
	}
	return g
}

// before lists what stands before a name. below says that an application covers a
// part of what a wildcard name stands for.
func (g *guards) before(name string) (found []guard, below bool) {
	found = slices.Clone(g.exact[name])
	for _, one := range g.wild {
		if coversLabels(one.host, name) {
			found = append(found, one)
		}
	}
	if under, wild := strings.CutPrefix(name, "*"); wild {
		inside := func(host string) bool { return host != name && strings.HasSuffix(host, under) }
		for host := range g.exact {
			below = below || inside(host)
		}
		below = below || slices.ContainsFunc(g.wild, func(one guard) bool { return inside(one.host) })
	}
	return found, below
}

// Access finds the applications before the name of a way.
func (r *Resolver) Access(w Way) services.Access {
	unknown := func(reason string) services.Access {
		return services.Access{State: EndNotKnown, Reason: reason}
	}
	proxied := w.Proxied && !w.zone.Paused
	switch {
	case !w.zone.Served:
		return unknown(ReasonZoneNotServed)
	case !proxied && slices.Contains(w.Doubt, DoubtProxied):
		return unknown(ReasonChainProxied)
	case !proxied && w.Reason == ReasonTooManyWays && w.Type == "CNAME":
		return unknown(ReasonTooManyWays) // one of them can be proxied
	case !proxied:
		return services.Access{State: AccessNoEffect}
	}
	account := r.held.accounts[w.zone.Account]
	if account == nil {
		return unknown(ReasonNever)
	}
	// A list that is not whole can lack the app that lets everybody through.
	if gap := account.AppsRead.gap(r.now); gap != "" {
		return unknown(gap)
	}
	all := r.held.guards[account.ID]
	found, below := all.before(w.Name)
	if strings.HasPrefix(w.Name, "*.") && (below || len(found) > 0) {
		// In DNS the wildcard covers names of every depth, and an application one level
		// of them or a single one.
		return unknown(ReasonWildcardName)
	}
	var best *guard
	var paths []string
	for i := range found {
		one := &found[i]
		switch {
		case one.app.Unclear:
			return unknown(ReasonAppUnclear)
		case one.whole != one.host:
			paths = append(paths, one.whole)
		case best == nil || moreSpecific(one.host, best.host):
			best = one
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	switch {
	case best != nil:
		for _, public := range best.app.Public {
			if host, _, _ := strings.Cut(public, "/"); host == best.host {
				paths = append(paths, public)
			}
		}
		out := services.Access{State: AccessApp, App: best.app.Name, Host: best.host, Decisions: best.app.Decisions, Paths: paths}
		if slices.Contains(out.Decisions, "bypass") {
			out.State = AccessBypass
		}
		return out
	case all.unclear:
		return unknown(ReasonAppUnclear)
	case all.workers:
		return unknown(ReasonWorkerApp)
	case len(paths) > 0:
		return services.Access{State: AccessPaths, Paths: paths}
	}
	return services.Access{State: AccessNone}
}

// coversLabels compares hosts as Access does: a "*" stands for a part of one label.
func coversLabels(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if star := strings.LastIndexByte(pattern, '*'); !strings.HasSuffix(host, pattern[star+1:]) {
		return false
	}
	p, h := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(p) != len(h) {
		return false
	}
	for i := range p {
		before, after, wild := strings.Cut(p[i], "*")
		if !wild && p[i] != h[i] || wild && (len(h[i]) < len(before)+len(after) || !strings.HasPrefix(h[i], before) || !strings.HasSuffix(h[i], after)) {
			return false
		}
	}
	return true
}

// moreSpecific prefers a host without a wildcard, then the one that spells out more.
func moreSpecific(a, b string) bool {
	wild := func(host string) int { return strings.Count(host, "*") }
	return cmp.Or(cmp.Compare(wild(b), wild(a)), cmp.Compare(len(a), len(b))) > 0
}
