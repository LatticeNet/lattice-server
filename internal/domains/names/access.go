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

// access finds the applications before a name. proxied is about its own record, and
// anyProxied about every record on the way.
func (r *Resolver) access(z *Zone, name string, proxied, anyProxied bool) services.Access {
	unknown := func(reason string) services.Access {
		return services.Access{State: EndNotKnown, Reason: reason}
	}
	switch {
	case !z.Served:
		return unknown(ReasonZoneNotServed)
	case !proxied && anyProxied:
		return unknown(ReasonChainProxied)
	case !proxied:
		return services.Access{State: AccessNoEffect}
	}
	account := r.held.accounts[z.Account]
	if account == nil {
		return unknown(ReasonNever)
	}
	// A list that is not whole can lack the app that lets everybody through.
	if gap := account.AppsRead.gap(r.now); gap != "" {
		return unknown(gap)
	}
	var best *App
	bestHost := ""
	var paths []string
	workers, unclear, below := false, false, false
	for i := range account.Apps {
		app := &account.Apps[i]
		workers, unclear = workers || app.Workers, unclear || app.Unclear
		for _, whole := range app.Hosts {
			host, path, _ := strings.Cut(whole, "/")
			if under, wild := strings.CutPrefix(name, "*"); wild && host != name && strings.HasSuffix(host, under) {
				below = true
			}
			if !coversLabels(host, name) {
				continue
			}
			if app.Unclear {
				return unknown(ReasonAppUnclear)
			}
			if path != "" {
				paths = append(paths, whole)
				continue
			}
			if best == nil || moreSpecific(host, bestHost) {
				best, bestHost = app, host
			}
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	switch {
	case best != nil:
		for _, public := range best.Public {
			if host, _, _ := strings.Cut(public, "/"); host == bestHost {
				paths = append(paths, public)
			}
		}
		out := services.Access{State: AccessApp, App: best.Name, Host: bestHost, Decisions: best.Decisions, Paths: paths}
		if slices.Contains(best.Decisions, "bypass") {
			out.State = AccessBypass
		}
		return out
	case unclear:
		return unknown(ReasonAppUnclear)
	case workers:
		return unknown(ReasonWorkerApp)
	case below:
		return unknown(ReasonWildcardName)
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
