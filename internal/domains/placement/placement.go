// Package placement answers where a program could run: it ranks nodes by what they
// have had free for a day or a week, and says of every other one why it is not in
// the ranking (design 35, section 8). It suggests and places nothing.
package placement

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// Why a node is not in the ranking, in the order in which they are looked at. They
// are wire values, which the console translates.
const (
	// Nothing can be placed on the node.
	ReasonDisabled        = "disabled"
	ReasonPrivateLevel    = "private_level"
	ReasonObserveLevel    = "observe_level"
	ReasonFrozen          = "frozen"
	ReasonOffline         = "offline"
	ReasonNoExec          = "no_exec"
	ReasonUnsupportedOS   = "unsupported_os"
	ReasonMetricsWithheld = "metrics_withheld"
	ReasonMetricsMissing  = "metrics_missing"
	// The node is not what was asked for.
	ReasonArch                = "arch_mismatch"
	ReasonRegion              = "region_mismatch"
	ReasonReachability        = "reachability_mismatch"
	ReasonMemory              = "insufficient_memory"
	ReasonCPU                 = "insufficient_cpu"
	ReasonDisk                = "insufficient_disk"
	ReasonTrafficUnknown      = "traffic_unknown"
	ReasonInsufficientTraffic = "insufficient_traffic"
)

const (
	StateOK       = "ok"
	StateNone     = "none"
	StateNotKnown = "not_known"
	StateRefused  = "refused"
)

// Machine is one node that the caller may read, with what the server knows of it.
type Machine struct {
	Node model.Node
	// RunsTasks says that its agent takes tasks.
	RunsTasks bool
	Load      Load
	// Region is the one an operator entered, and empty for a caller that may not
	// know it.
	Region  string
	Cost    Cost
	Traffic Traffic
}

type Report struct {
	AsOf   time.Time `json:"as_of"`
	Window string    `json:"window"`
	Nodes  []Row     `json:"nodes"`
}

type Row struct {
	NodeID       string       `json:"node_id"`
	Name         string       `json:"name"`
	Excluded     bool         `json:"excluded"`
	Reason       string       `json:"reason,omitempty"` // the first of Reasons
	Reasons      []string     `json:"reasons,omitempty"`
	Basis        string       `json:"basis"`
	Arch         string       `json:"arch,omitempty"`
	Region       string       `json:"region,omitempty"`
	CPUCores     int          `json:"cpu_cores"`
	FreeCPUCores float64      `json:"free_cpu_cores"`
	MemTotal     uint64       `json:"mem_total_bytes"`
	FreeMem      uint64       `json:"free_mem_bytes"`
	FreeDisk     uint64       `json:"free_disk_bytes"`
	Reachability Reachability `json:"reachability"`
	Traffic      Traffic      `json:"traffic"`
	Cost         Cost         `json:"cost"`

	blocked bool // no other question would let it in
}

// Reachability is how something from outside gets to the node.
type Reachability struct {
	Mode        string `json:"mode,omitempty"`
	PublicV4    bool   `json:"public_v4"`
	PublicV6    bool   `json:"public_v6"`
	PortForward bool   `json:"port_forward"`
	WireGuard   bool   `json:"wireguard"`
}

// Traffic is what is left of the monthly volume. Reason and Scope say why there is
// no number.
type Traffic struct {
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Limit    int64  `json:"limit_bytes,omitempty"`
	Left     *int64 `json:"left_bytes,omitempty"`
	ResetDay int    `json:"reset_day,omitempty"`
}

type Cost struct {
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
	Scope        string `json:"scope,omitempty"`
	MonthlyCents int64  `json:"monthly_cents,omitempty"`
	Currency     string `json:"currency,omitempty"`
	NextRenewal  string `json:"next_renewal,omitempty"`
}

// Rank puts the nodes that fit first, the one with the most free memory at the top.
// The others follow, those that another question would let in before those on which
// nothing can run.
func Rank(q Query, asOf time.Time, machines []Machine) Report {
	out := Report{AsOf: asOf, Window: q.Window, Nodes: make([]Row, 0, len(machines))}
	for _, m := range machines {
		out.Nodes = append(out.Nodes, q.row(m))
	}
	class := func(r Row) int {
		switch {
		case !r.Excluded:
			return 0
		case !r.blocked:
			return 1
		}
		return 2
	}
	slices.SortFunc(out.Nodes, func(a, b Row) int {
		order := cmp.Or(cmp.Compare(class(a), class(b)), cmp.Compare(b.FreeMem, a.FreeMem))
		if order == 0 && !a.Excluded {
			order = cmp.Or(cmp.Compare(b.FreeCPUCores, a.FreeCPUCores), cmp.Compare(b.FreeDisk, a.FreeDisk))
		}
		return cmp.Or(order, cmp.Compare(a.Name, b.Name), cmp.Compare(a.NodeID, b.NodeID))
	})
	return out
}

func (q Query) row(m Machine) Row {
	n := m.Node
	row := Row{
		NodeID: n.ID, Name: n.EffectiveDisplayName(), Basis: m.Load.Basis, Arch: n.HostFacts.Arch, Region: m.Region,
		CPUCores: n.HostFacts.CPUCores, MemTotal: n.Metrics.MemoryTotal, Reachability: reachabilityOf(n),
		Traffic: m.Traffic, Cost: m.Cost,
		FreeMem:  n.Metrics.MemoryTotal - min(m.Load.MemBytes, n.Metrics.MemoryTotal),
		FreeDisk: n.Metrics.DiskTotal - min(n.Metrics.DiskUsed, n.Metrics.DiskTotal),
	}
	// Two digits, so that what is shown is what was compared.
	row.FreeCPUCores = math.Round(100*float64(row.CPUCores)*min(1, max(0, 1-m.Load.CPUPercent/100))) / 100
	places := []string{m.Region}
	if n.Geo != nil {
		row.Region = cmp.Or(row.Region, n.Geo.Region, n.Geo.Country)
		places = append(places, n.Geo.Region, n.Geo.Country)
	}

	exclude := func(holds bool, reason string) {
		if holds {
			row.Reasons = append(row.Reasons, reason)
		}
	}
	exclude(n.Disabled || n.EffectiveLifecycle() != model.NodeLifecycleActive, ReasonDisabled)
	exclude(n.AgentLevel == model.AgentLevelPrivate, ReasonPrivateLevel)
	exclude(n.AgentLevel == model.AgentLevelObserve, ReasonObserveLevel)
	exclude(n.AgentFrozen, ReasonFrozen)
	exclude(!n.Online, ReasonOffline)
	exclude(!m.RunsTasks, ReasonNoExec)
	exclude(n.HostFacts.OS != "linux" || n.HostFacts.InitSystem != "" && n.HostFacts.InitSystem != model.InitSystemSystemd, ReasonUnsupportedOS)
	exclude(agentlevel.Withholds(n, model.AgentWithheldMetrics), ReasonMetricsWithheld)
	exclude(n.Metrics.CollectedAt.IsZero() || n.Metrics.MemoryTotal == 0 || n.HostFacts.CPUCores == 0, ReasonMetricsMissing)
	row.blocked = len(row.Reasons) > 0

	exclude(q.Arch != "" && q.Arch != n.HostFacts.Arch, ReasonArch)
	exclude(q.Region != "" && !slices.ContainsFunc(places, func(p string) bool { return strings.EqualFold(p, q.Region) }), ReasonRegion)
	exclude(slices.ContainsFunc(q.Reachability, func(want string) bool { return !row.Reachability.has(want) }), ReasonReachability)
	exclude(float64(row.FreeMem) < float64(q.MinMemMB)*(1<<20), ReasonMemory)
	exclude(row.FreeCPUCores < q.MinCPUCores, ReasonCPU)
	exclude(float64(row.FreeDisk) < q.MinDiskGB*(1<<30), ReasonDisk)
	known := m.Traffic.State == StateOK && m.Traffic.Left != nil
	exclude(q.MinTrafficGB > 0 && !known, ReasonTrafficUnknown)
	exclude(q.MinTrafficGB > 0 && known && float64(*m.Traffic.Left) < q.MinTrafficGB*(1<<30), ReasonInsufficientTraffic)
	if row.Excluded = len(row.Reasons) > 0; row.Excluded {
		row.Reason = row.Reasons[0]
	}
	return row
}

// reachabilityOf reads what an operator stated and what the agent reported. Behind
// a NAT the IPv4 address is that of the NAT. One that forwards ports often comes
// with an IPv6 address of its own, and the others let nothing in.
func reachabilityOf(n model.Node) Reachability {
	var stated model.NodeReachability
	if n.Reachability != nil {
		stated = *n.Reachability
	}
	v4, errV4 := netip.ParseAddr(strings.TrimSpace(n.PublicIP))
	v6, errV6 := netip.ParseAddr(strings.TrimSpace(n.PublicIPv6))
	direct := stated.Mode == "" || stated.Mode == model.ReachabilityDirect
	r := Reachability{
		Mode:        stated.Mode,
		PublicV4:    errV4 == nil && v4.Unmap().Is4() && direct,
		PublicV6:    errV6 == nil && !v6.Unmap().Is4() && (direct || stated.Mode == model.ReachabilityNATPortMapped),
		PortForward: len(stated.PortForwardings) > 0 || stated.Mode == model.ReachabilityNATPortMapped,
		WireGuard:   strings.TrimSpace(n.WireGuardIP) != "",
	}
	if r.Mode == "" && (r.PublicV4 || r.PublicV6) {
		r.Mode = model.ReachabilityDirect
	}
	return r
}

func (r Reachability) has(want string) bool {
	switch want {
	case "public_v4":
		return r.PublicV4
	case "public_v6":
		return r.PublicV6
	case "direct":
		return r.Mode == model.ReachabilityDirect
	case "port_forward":
		return r.PortForward
	case "wireguard":
		return r.WireGuard
	}
	return false
}
