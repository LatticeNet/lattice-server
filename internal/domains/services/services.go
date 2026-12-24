// Package services turns what the agents report about services into the roster
// of the service ledger (design 35). A service is identified by its
// supervisor's own name on its node; what it is, how it does and who declared
// it are derived on every read and never stored.
package services

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	HealthRunning  = "running"
	HealthStopped  = "stopped"
	HealthFailed   = "failed"
	HealthFlapping = "flapping"
	HealthUnknown  = "unknown"

	OwnershipObserved = "observed"
	OwnershipDeclared = "declared"
	OwnershipRetired  = "retired"

	CoverageFresh   = "fresh"
	CoveragePartial = "partial"
	CoverageStale   = "stale"
	CoverageNever   = "never"
	// CoverageWithheld: the node says that it does not report its services.
	CoverageWithheld = "withheld"

	// MaxReported is where an agent cuts one collector's list, because the
	// graph refuses a batch of more than 512 entities. A list this long may be
	// missing services.
	MaxReported = 500

	SupervisorCompose   = "compose"
	SupervisorContainer = "container"
	SupervisorProcess   = "process"

	SourceUnits      = "units"
	SourceContainers = "containers"

	EntityKind   = "service"
	relRunsOn    = "runs_on"
	RelSecuredBy = "secured_by"
	// RelConnectsTo is an open connection over loopback from one service of a
	// machine to another one.
	RelConnectsTo = "connects_to"

	factSpec     = "service.spec"
	factState    = "service.state"
	factListen   = "service.listen"
	factForwards = "service.forwards"
)

// Host is what the roster reads from the server.
type Host interface {
	Nodes() []model.Node
	ResolveNodeID(raw string) string
	WorkloadUnits() []model.WorkloadUnit
	ServiceLedger() store.ServiceLedger
	NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error)
	// NodeEntities is NodeSnapshot without the facts and edges.
	NodeEntities(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error)
}

// Service is one row of the roster.
type Service struct {
	ID       string `json:"id"`
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	Name     string `json:"name"`
	// LocalName is what an operator calls the service on its node: the unit,
	// the compose project and service, or the container or process name.
	// Adopting a service stores it as WorkloadUnit.ServiceUnitName, by which
	// matchRecords finds the service again.
	LocalName      string   `json:"local_name"`
	Title          string   `json:"title"`
	Kind           string   `json:"kind"`
	Category       string   `json:"category"`
	System         bool     `json:"system"`
	Supervisor     string   `json:"supervisor"`
	Unit           string   `json:"unit,omitempty"`
	Origin         string   `json:"origin,omitempty"`
	Exe            string   `json:"exe,omitempty"`
	Image          string   `json:"image,omitempty"`
	ComposeProject string   `json:"compose_project,omitempty"`
	Health         string   `json:"health"`
	Active         string   `json:"active,omitempty"`
	Sub            string   `json:"sub,omitempty"`
	Result         string   `json:"result,omitempty"`
	Restarts       int      `json:"restarts,omitempty"`
	Since          string   `json:"since,omitempty"`
	Count          int      `json:"count,omitempty"`    // running processes or containers
	Replicas       int      `json:"replicas,omitempty"` // existing containers of a compose service
	ExitCode       int      `json:"exit_code,omitempty"`
	Enabled        string   `json:"enabled,omitempty"`
	Ports          []string `json:"ports"`
	UDPHigh        []string `json:"udp_high,omitempty"`
	// Published is the part of Ports that Docker forwards from the host. It is nil
	// for an agent that does not tell them apart, and empty when there are none.
	Published  []string   `json:"published,omitempty"`
	Truncated  bool       `json:"truncated,omitempty"`
	Exposure   string     `json:"exposure"`
	Ownership  string     `json:"ownership"`
	WorkloadID string     `json:"workload_id,omitempty"`
	ObservedAt time.Time  `json:"observed_at,omitzero"` // zero for a declared service nobody reported
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Links      []Link     `json:"links"`

	Balance string `json:"balance"`
	// BalanceReason says why Balance is BalanceUnknown.
	BalanceReason string `json:"balance_reason,omitempty"`

	Drift       []Difference `json:"drift,omitempty"`
	Declaration *Declaration `json:"declaration,omitempty"`
	// Proposed is what a signature would say now, and ObservedHash is its hash.
	// Without them the service cannot be signed, for SignableReason.
	Signable       bool      `json:"signable"`
	SignableReason string    `json:"signable_reason,omitempty"`
	Proposed       *Proposal `json:"proposed,omitempty"`
	ObservedHash   string    `json:"observed_hash,omitempty"`

	// Usage is what the service used in the last five minutes, when its agent says.
	Usage *Usage `json:"usage,omitempty"`

	// Trial is the last trial deploy of the service, and TrialReport what its node
	// says about it.
	Trial       *Trial      `json:"trial,omitempty"`
	TrialReport TrialReport `json:"-"`

	// Provides is what the machine loses without the service, in words.
	Provides string `json:"-"`
	// Oneshot is a unit that runs a job and ends.
	Oneshot bool `json:"-"`
	// Scan is the report the row comes from, or the last one of the list that does
	// not have the service.
	Scan Scan `json:"-"`
	// gap is what the evidence about this service lacks, and listCut says that
	// other services may be missing from its list. See Doubt.
	gap     string
	listCut bool
	// twice says that the report before this one had the service as well, and wasUp
	// and wasStopped what it did then. hadPorts are the ports it had.
	twice, wasUp, wasStopped bool
	hadPorts                 []string
	// recorded is the name an operator gave the service in an adopted record.
	recorded string
	// expects are the public ports the catalogue names.
	expects []int
	// whole says that the agent read all rules of this front, and tunnel is the id
	// of the tunnel in the file of cloudflared.
	whole  bool
	tunnel string
}

// Usage is one reading of what a service uses.
type Usage struct {
	CPUPercent float64   `json:"cpu_percent"` // 100 is one core
	MemBytes   uint64    `json:"mem_bytes"`   // without the page cache, with swap
	IOBps      float64   `json:"io_bps,omitempty"`
	At         time.Time `json:"at"`
}

type Link struct {
	Rel string `json:"rel"`
	To  string `json:"to"`
}

// Coverage says how far one collector of one node can be trusted right now.
type Coverage struct {
	NodeID     string     `json:"node_id"`
	NodeName   string     `json:"node_name"`
	Source     string     `json:"source"`
	Status     string     `json:"status"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Services   int        `json:"services"`
}

// Totals counts the visible services. System plumbing is counted in System and
// nowhere else.
type Totals struct {
	Services int `json:"services"`
	Running  int `json:"running"`
	Failed   int `json:"failed"`
	Flapping int `json:"flapping"`
	Stopped  int `json:"stopped"`
	Unknown  int `json:"unknown"`
	Loose    int `json:"loose"` // running outside any unit or container
	System   int `json:"system"`
	// SystemFailed is the failed part of System. Nobody is told about it, so
	// this count is where it shows.
	SystemFailed int `json:"system_failed"`

	// How the services compare with what was signed. The first four count every
	// declaration, also of a part of the system. A service that is gone is counted
	// here and in no other number.
	Declared int `json:"declared"`
	// DeclaredUnknown is the part of Declared about which nothing is known now.
	DeclaredUnknown int `json:"declared_unknown"`

	Drifted    int `json:"drifted"`
	Gone       int `json:"gone"`
	Returned   int `json:"returned"`
	Undeclared int `json:"undeclared"`
}

type Report struct {
	Services []Service  `json:"services"`
	Coverage []Coverage `json:"coverage"`
	Totals   Totals     `json:"totals"`
	// Baselines has an entry for every node.
	Baselines []Baseline `json:"baselines"`
	// Pending are the adopted records that wait for an operator.
	Pending []PendingRecord `json:"pending"`
}

// Query narrows Report.Services. NodeID narrows the coverage and totals too.
type Query struct {
	NodeID     string
	Text       string
	Health     string
	Category   string
	Supervisor string
	System     bool
	// Fleet is a question about every node by somebody who may see them all. The
	// answer then has the records whose node does not exist.
	Fleet bool
}

// List answers GET /api/services for the nodes visible reports true for.
func List(ctx context.Context, host Host, visible func(nodeID string) bool, q Query) (Report, error) {
	nodes := visibleNodes(host, func(nodeID string) bool {
		return (q.NodeID == "" || nodeID == q.NodeID) && visible(nodeID)
	})
	r, err := read(ctx, host, nodes)
	if err != nil {
		return Report{}, err
	}
	for i := range r.all {
		r.all[i].offer(r.ledger)
	}
	for i := range r.absent {
		r.absent[i].withdraw()
	}
	report := Report{Services: []Service{}, Coverage: CoverageOf(nodes, r.snap), Baselines: baselinesOf(nodes, r), Pending: r.pending}
	if q.Fleet {
		report.Pending = append(report.Pending, strayRecords(host, r.ledger)...)
	}
	for _, svc := range r.all {
		report.Totals.add(svc)
		if q.matches(svc) {
			report.Services = append(report.Services, svc)
		}
	}
	for _, svc := range r.absent {
		// A service that was retired and is gone is as it should be.
		if svc.Ownership == OwnershipRetired {
			continue
		}
		report.Totals.weigh(svc)
		if q.matches(svc) {
			report.Services = append(report.Services, svc)
		}
	}
	sortServices(report.Services)
	return report, nil
}

// Roster returns every service that was observed, plumbing included, on the
// nodes visible reports true for.
func Roster(ctx context.Context, host Host, visible func(nodeID string) bool) ([]Service, error) {
	r, err := read(ctx, host, visibleNodes(host, visible))
	return r.all, err
}

func visibleNodes(host Host, visible func(nodeID string) bool) []model.Node {
	return slices.DeleteFunc(host.Nodes(), func(n model.Node) bool { return !visible(n.ID) })
}

// roster is one read of some nodes, weighed against the ledger.
type roster struct {
	snap    graph.NodeSnapshot
	ledger  store.ServiceLedger
	all     []Service
	absent  []Service // declared and on no list
	pending []PendingRecord
	records map[string][]string // ids of the adopted records that name a service, by LedgerKey
}

// read also takes the entities of more kinds into the snapshot. They change
// nothing about the services.
func read(ctx context.Context, host Host, nodes []model.Node, more ...string) (roster, error) {
	snap, err := host.NodeSnapshot(ctx, reporting(nodes), append([]string{EntityKind}, more...)...)
	if err != nil {
		return roster{}, fmt.Errorf("read services: %w", err)
	}
	r := roster{snap: snap, ledger: host.ServiceLedger(), all: FromSnapshot(nodes, snap)}
	r.absent = Weigh(nodes, snap, r.all, r.ledger)
	r.nameRecords(nodes, host)
	return r, nil
}

// reporting lists the nodes that do not withhold their services. Rows from before a
// node began to do so say nothing now.
func reporting(nodes []model.Node) []string {
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if !agentlevel.Withholds(n, model.AgentWithheldServices) {
			ids = append(ids, n.ID)
		}
	}
	return ids
}

type specFact struct {
	Supervisor string `json:"supervisor"`
	Origin     string `json:"origin"`
	Enabled    string `json:"enabled"`
	Type       string `json:"type"`
}

type stateFact struct {
	Active   string `json:"active"`
	Sub      string `json:"sub"`
	Result   string `json:"result"`
	Restarts int    `json:"restarts"`
	Since    string `json:"since"`
	Count    int    `json:"count"`
	Replicas int    `json:"replicas"`
	ExitCode int    `json:"exit_code"`

	TrialID     string `json:"trial_id"`
	TrialState  string `json:"trial_state"`
	TrialReason string `json:"trial_reason"`

	// yagni: the shape of the retired "services" collector, which reported open
	// sockets only. Delete with the exe_base label below once every agent in
	// the fleet sends "units".
	OldState string   `json:"state"`
	OldPorts []string `json:"ports"`
}

type listenFact struct {
	Ports     []string `json:"ports"`
	UDPHigh   []string `json:"udp_high"`
	Truncated bool     `json:"truncated"`
	Published []string `json:"published,omitempty"`
}

// FromSnapshot derives the services of nodes, plumbing included, from a snapshot
// that holds at least the service entities. It does not say who declared them.
func FromSnapshot(nodes []model.Node, snap graph.NodeSnapshot) []Service {
	type factKey struct{ entity, key string }
	facts := map[factKey]graph.FactRecord{}
	for _, f := range snap.Facts {
		if f.Origin == graph.OriginObserved {
			facts[factKey{f.Entity, f.Key}] = f
		}
	}
	links := map[string][]Link{}
	for _, e := range snap.Edges {
		// node_id says the first already. The second comes from the certificate
		// collector, which reports on its own schedule.
		if e.Rel == relRunsOn || e.Rel == RelSecuredBy {
			continue
		}
		// A front has one edge for each name and port that lead to a service.
		if l := (Link{Rel: e.Rel, To: e.To}); !slices.Contains(links[e.From], l) {
			links[e.From] = append(links[e.From], l)
		}
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.EffectiveDisplayName()
	}
	lists := ListsOf(nodes, snap)

	out := make([]Service, 0, len(snap.Entities))
	for _, e := range snap.Entities {
		if e.Kind != EntityKind {
			continue
		}
		nodeID, _, _ := strings.Cut(strings.TrimPrefix(e.ID, EntityKind+":"), "/")
		svc := Service{
			ID: e.ID, NodeID: nodeID, NodeName: names[nodeID], Name: e.Name, LocalName: localName(e.Name, e.Labels),
			Supervisor: e.Labels["supervisor"], Unit: e.Labels["unit"], Origin: e.Labels["origin"],
			Exe: cmp.Or(e.Labels["exe"], e.Labels["exe_base"]), Image: e.Labels["image"],
			ComposeProject: e.Labels["compose_project"],
			Health:         HealthUnknown, Exposure: ExposureUnknown, Ownership: OwnershipObserved,
			ObservedAt: e.ObservedAt, ExpiresAt: e.ExpiresAt,
			Ports: []string{}, Links: []Link{},
			whole: e.Labels[labelFronts] == frontsWhole, tunnel: strings.ToLower(e.Labels[labelTunnel]),
		}
		svc.describe()

		var spec specFact
		knowsSpec := fresh(facts[factKey{e.ID, factSpec}], &spec)
		if knowsSpec {
			svc.Enabled, svc.Oneshot = spec.Enabled, spec.Type == "oneshot"
			svc.Origin = cmp.Or(svc.Origin, spec.Origin)
		}
		var listen listenFact
		listenRecord, listed := facts[factKey{e.ID, factListen}]
		// A fact without a list does not say that there are no ports.
		knowsListen := fresh(listenRecord, &listen) && listen.Ports != nil
		knowsPorts := knowsListen
		var state stateFact
		stateRecord, reported := facts[factKey{e.ID, factState}]
		if reported {
			svc.ObservedAt, svc.ExpiresAt = stateRecord.ObservedAt, stateRecord.ExpiresAt
		}
		if fresh(stateRecord, &state) {
			if state.OldState == "listening" {
				state.Active, listen.Ports = "active", state.OldPorts
			}
			svc.Health = healthOf(state.Active, state.Sub)
			svc.Active, svc.Sub, svc.Result, svc.Since = state.Active, state.Sub, state.Result, state.Since
			svc.Restarts, svc.Count, svc.Replicas, svc.ExitCode = state.Restarts, state.Count, state.Replicas, state.ExitCode
			svc.TrialReport = TrialReport{state.TrialID, state.TrialState, state.TrialReason}
			knowsPorts = knowsListen || !listed // the same batch would have listed them
			// Links came in that batch as well, so they are as old as the state.
			svc.Links = append(svc.Links, links[e.ID]...)
		}
		if knowsPorts {
			svc.Ports = append(svc.Ports, listen.Ports...)
			svc.UDPHigh, svc.Truncated, svc.Published = listen.UDPHigh, listen.Truncated, listen.Published
			svc.Exposure = exposureOf(svc.Ports)
		}
		svc.judge(lists, e.Source[strings.LastIndexByte(e.Source, '/')+1:], knowsSpec && knowsListen && svc.Health != HealthUnknown)
		svc.remember(listenRecord.Previous, stateRecord.Previous)
		out = append(out, svc)
	}
	sortServices(out)
	return out
}

func sortServices(list []Service) {
	slices.SortFunc(list, func(a, b Service) int {
		return cmp.Or(cmp.Compare(a.NodeName, b.NodeName), cmp.Compare(a.NodeID, b.NodeID),
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
	})
}

// fresh decodes a fact that exists and has not expired. The graph clears the
// value of an expired fact.
func fresh(f graph.FactRecord, into any) bool {
	return f.Status == graph.StatusFresh && json.Unmarshal(f.Value, into) == nil
}

func healthOf(active, sub string) string {
	switch {
	case active == "":
		return HealthUnknown
	case active == "failed":
		return HealthFailed
	case active == "activating" && (strings.HasPrefix(sub, "auto-restart") || sub == "restarting"):
		return HealthFlapping // systemd 254 and later also say "auto-restart-queued"
	// A one-shot job is "activating" for as long as it works. A start that
	// hangs ends as "failed" when systemd's timeout runs out.
	case active == "active", active == "reloading", active == "activating":
		return HealthRunning
	default:
		return HealthStopped
	}
}

func localName(name string, labels map[string]string) string {
	// Two users can run units or programs of one name.
	if uid := labels["uid"]; uid != "" {
		return uid + "/" + name
	}
	if unit := labels["unit"]; unit != "" {
		return unit
	}
	if project, service := labels["compose_project"], labels["compose_service"]; project != "" && service != "" {
		return project + "/" + service
	}
	return name
}

// CoverageOf says how far each roster source of nodes can be trusted.
func CoverageOf(nodes []model.Node, snap graph.NodeSnapshot) []Coverage {
	type sourceKey struct{ nodeID, collector string }
	sources := map[sourceKey]graph.SourceRecord{}
	for _, s := range snap.Sources {
		sources[sourceKey{s.NodeID, s.Collector}] = s
	}
	counts := map[string]int{}
	for _, e := range snap.Entities {
		counts[e.Source]++
	}
	out := make([]Coverage, 0, 2*len(nodes))
	for _, n := range nodes {
		if agentlevel.Withholds(n, model.AgentWithheldServices) {
			out = append(out, Coverage{NodeID: n.ID, NodeName: n.EffectiveDisplayName(), Source: SourceUnits, Status: CoverageWithheld})
			continue
		}
		for _, collector := range []string{SourceUnits, SourceContainers} {
			rec, reported := sources[sourceKey{n.ID, collector}]
			if !reported && collector == SourceContainers {
				continue
			}
			c := Coverage{NodeID: n.ID, NodeName: n.EffectiveDisplayName(), Source: collector, Status: CoverageNever}
			if reported {
				c.ObservedAt = &rec.ObservedAt
				c.Services = counts["agent:"+n.ID+"/"+collector]
				switch {
				case rec.Status != graph.StatusFresh:
					c.Status = CoverageStale
				case c.Services >= MaxReported:
					c.Status = CoveragePartial
				default:
					c.Status = CoverageFresh
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// weigh counts how a service compares with its declaration.
func (t *Totals) weigh(s Service) {
	if s.Ownership == OwnershipDeclared {
		t.Declared++
		if s.Balance == BalanceUnknown {
			t.DeclaredUnknown++
		}
	}
	switch s.Balance {
	case BalanceDrifted:
		t.Drifted++
	case BalanceGone:
		t.Gone++
	case BalanceReturned:
		t.Returned++
	case BalanceUndeclared:
		if !s.System {
			t.Undeclared++
		}
	}
}

func (t *Totals) add(s Service) {
	t.weigh(s)
	if s.System {
		t.System++
		if s.Health == HealthFailed {
			t.SystemFailed++
		}
		return
	}
	t.Services++
	if s.Supervisor == SupervisorProcess {
		t.Loose++
	}
	switch s.Health {
	case HealthRunning:
		t.Running++
	case HealthFailed:
		t.Failed++
	case HealthFlapping:
		t.Flapping++
	case HealthStopped:
		t.Stopped++
	default:
		t.Unknown++
	}
}

func (q Query) matches(s Service) bool {
	return (q.System || !s.System || s.Declaration != nil) &&
		(q.Health == "" || q.Health == s.Health) &&
		(q.Category == "" || q.Category == s.Category) &&
		(q.Supervisor == "" || q.Supervisor == s.Supervisor) &&
		matchesText(s, strings.ToLower(strings.TrimSpace(q.Text)))
}

// matchesText finds a service by a part of its names or by a port. ":7001" is
// only a port; "7001" can be either.
func matchesText(s Service, text string) bool {
	if text == "" {
		return true
	}
	digits, onlyPort := strings.CutPrefix(text, ":")
	if port, err := strconv.Atoi(digits); err == nil && (listensOn(s.Ports, port) || listensOn(s.UDPHigh, port)) {
		return true
	}
	if onlyPort {
		return false
	}
	for _, field := range []string{s.Name, s.Title, s.Unit, s.Exe, s.Image} {
		if strings.Contains(strings.ToLower(field), text) {
			return true
		}
	}
	return false
}
