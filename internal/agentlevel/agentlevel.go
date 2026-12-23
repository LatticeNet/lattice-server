// Package agentlevel holds what the control plane does with the level a node
// sets for itself: which items the node withholds, what is no longer kept
// about it, and whether that is more than the operator accepted.
//
// A withheld item is not missing. The node said that it will not report it, so
// nothing may treat it as stale, broken or changed.
package agentlevel

import (
	"maps"
	"slices"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Accepted is what the operator last accepted that a node withholds.
type Accepted struct {
	Withheld []string  `json:"withheld"`
	ActorID  string    `json:"actor_id,omitempty"`
	At       time.Time `json:"at"`
}

// Clean reduces a report to what this server knows: a level of the fixed set,
// and the sorted items of the fixed set. A level withholds its items whether
// or not the report lists them.
func Clean(r model.AgentLevelReport) model.AgentLevelReport {
	if !model.ValidAgentLevel(r.Level) {
		r.Level = ""
	}
	known := model.AgentWithheldAt(model.AgentLevelPrivate)
	withheld := model.AgentWithheldAt(r.Level)
	for _, item := range r.Withheld {
		if slices.Contains(known, item) {
			withheld = append(withheld, item)
		}
	}
	slices.Sort(withheld)
	r.Withheld = slices.Compact(withheld)
	return r
}

// Withholds reports whether the node withholds the item.
func Withholds(n model.Node, item string) bool {
	return slices.Contains(n.AgentWithheld, item)
}

// Changed reports whether Apply would change the node.
func Changed(n model.Node, r model.AgentLevelReport) bool {
	return n.AgentLevel != r.Level || n.AgentFrozen != r.Frozen || !slices.Equal(n.AgentWithheld, r.Withheld)
}

// Apply stores a cleaned report on the node and forgets what the node withholds
// now: its addresses with the location derived from them, its metrics, and the
// host facts but the OS family. A location the operator entered stays.
func Apply(n model.Node, r model.AgentLevelReport) model.Node {
	n.AgentLevel, n.AgentWithheld, n.AgentFrozen = r.Level, slices.Clone(r.Withheld), r.Frozen
	if Withholds(n, model.AgentWithheldAddresses) {
		n.PublicIP, n.PublicIPv6, n.InternalIP, n.InternalIPv6 = "", "", "", ""
		n.WireGuardIP, n.WireGuardEndpoint = "", ""
		if n.Geo != nil && n.Geo.Source == "auto" {
			n.Geo = nil
		}
	}
	if Withholds(n, model.AgentWithheldMetrics) {
		n.Metrics = model.Metrics{}
	}
	n.HostFacts = Facts(n, n.HostFacts)
	return n
}

// Facts returns the host facts that may be kept about the node.
func Facts(n model.Node, facts model.HostFacts) model.HostFacts {
	if Withholds(n, model.AgentWithheldHostFacts) {
		return model.HostFacts{OS: facts.OS, ReportedAt: facts.ReportedAt}
	}
	if Withholds(n, model.AgentWithheldHostname) {
		facts.Hostname = ""
	}
	return facts
}

// Patience is how much longer than the fleet's threshold a node may stay quiet
// before it counts as offline: a private one may miss a heartbeat.
func Patience(n model.Node) time.Duration {
	if n.AgentLevel == model.AgentLevelPrivate {
		return 2 * model.AgentPrivateHeartbeat
	}
	return 0
}

// Beyond returns the items the node withholds that the operator has not
// accepted. Withholding less than accepted is never beyond it.
func Beyond(n model.Node, accepted Accepted) []string {
	var out []string
	for _, item := range n.AgentWithheld {
		if !slices.Contains(accepted.Withheld, item) {
			out = append(out, item)
		}
	}
	return out
}

// Again is when a node last began to report an item again, by item.
type Again map[string]time.Time

// Counts is the one rule about a withheld item: what was received at the given
// time says something about now only while the node reports the item, and only
// when it came after the node last began to report it again. The report from
// before stays stored, but nothing may be answered or decided from it.
func Counts(n model.Node, again Again, item string, received time.Time) bool {
	return !Withholds(n, item) && !received.Before(again[item])
}

// Began returns again with the items that next reports and prior withheld.
func Began(prior, next model.Node, again Again, at time.Time) Again {
	out := maps.Clone(again)
	for _, item := range prior.AgentWithheld {
		if !Withholds(next, item) {
			if out == nil {
				out = Again{}
			}
			out[item] = at.UTC()
		}
	}
	return out
}
