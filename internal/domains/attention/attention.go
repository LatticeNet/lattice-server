// Package attention decides from the agents' reports which problems an operator
// should hear about, and what depends on the thing that broke (design 35,
// section 6). It sends nothing: the incident evaluator of the server owns the
// messages, and this package tells it which incidents hold and which are over.
package attention

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The incident kinds and the events that end them. They are notification types,
// so an operator's rules name them.
const (
	KindServiceFailed      = "service.failed"
	KindServiceFixed       = "service.fixed"
	KindServiceCrashLoop   = "service.crash_loop"
	KindServiceStable      = "service.stable"
	KindControlLost        = "control.lost"
	KindControlRestored    = "control.restored"
	KindCertRenewalFailing = "cert.renewal_failing"
	KindCertRenewed        = "cert.renewed"
	KindLedgerDrift        = "ledger.drift"
	KindLedgerBalanced     = "ledger.balanced"
	KindExposureUnexpected = "exposure.unexpected"
	KindExposureClosed     = "exposure.closed"
)

const (
	SubjectService     = "service"
	SubjectCertificate = "certificate"
	SubjectControl     = "control"
)

// Advice codes. The console translates them, so they are wire values.
const (
	AdviceUnitFailed          = "unit_failed"
	AdviceCrashLoop           = "crash_loop"
	AdviceGateMissing         = "gate_missing"
	AdviceFirewallMissing     = "firewall_missing"
	AdviceRenewalFailed       = "renewal_failed"
	AdviceRenewalNotScheduled = "renewal_not_scheduled"
	AdviceRenewalOverdue      = "renewal_overdue"
	AdviceDrifted             = "drifted"
	AdviceServiceGone         = "service_gone"
	AdviceServiceReturned     = "service_returned"
	AdvicePortUnexpected      = "port_unexpected"
)

// EntityKinds are the graph entities a snapshot has to hold.
var EntityKinds = []string{services.EntityKind, services.CertEntityKind}

// Text is what a message says about one problem: alone (Title and Detail) or as
// one line of a digest.
type Text struct{ Title, Detail, Line string }

// Problem is an incident that holds. It is reported on every evaluation for as
// long as it does, with its text as of now.
type Problem struct {
	Kind        string
	NodeID      string
	SubjectKind string
	SubjectID   string
	SubjectName string // with the name of its node
	Critical    bool
	Since       time.Time
	Affects     store.IncidentAffects
	Advice      string
	Result      string
	Restarts    int
	DaysLeft    *int
	Text
}

// Ending closes an open incident. Retired says that its subject was removed,
// switched off or given up, not that it works again. Silent says that another
// incident took its place, so nobody is told that it ended.
type Ending struct {
	Key     string
	Retired bool
	Silent  bool
	Text
}

type Input struct {
	Now      time.Time
	Nodes    []model.Node    // without the disabled ones and those in Withheld
	Withheld map[string]bool // nodes that do not report their services
	Snapshot graph.NodeSnapshot
	Controls []Control
	Active   []store.Incident
	// Ledger is what was signed about the services.
	Ledger store.ServiceLedger
	// Networks names, by node, the addresses that belong to a tailnet or a
	// WireGuard interface.
	Networks map[string]map[string]string
}

type Outcome struct {
	Problems []Problem
	Endings  []Ending
	// Cores says what the list of a node shows of its sing-box core. A node
	// without current evidence is not in it.
	Cores map[string]CoreState
}

// SubjectKey is the part of an entity id after its node, which names the
// subject within the node in the key of an incident.
func SubjectKey(nodeID, subjectID string) string {
	_, rest, _ := strings.Cut(subjectID, ":")
	return strings.TrimPrefix(rest, nodeID+"/")
}

// Watch is what has to be remembered between two evaluations: how often in a row
// something was seen. It lives in memory. After a restart a problem that is not
// an incident yet is counted again from the start, and one that is stays open.
type Watch struct {
	services map[string]*track
	// jobs holds the packaged one-shot units that failed. Agents list such a unit
	// only while it runs or has failed, so when it leaves the list its last run
	// may well have worked.
	jobs   map[string]bool
	uses   map[string]certUse // certificate
	misses map[string]miss    // control subject

	standings map[string]*standing  // declared service
	ports     map[string]*listening // service on a node with a baseline
	starts    map[string]start      // service, declared or not, so that signing one loses nothing
}

// openIncidents are the open incidents of the kinds this package decides, by
// subject id. One service can have one of each group at a time.
type openIncidents struct{ other, drift, exposure map[string]*store.Incident }

// apart reports that two reports are too far from each other to count as in a
// row. Nobody knows what happened during a silence of twice the time for which a
// report is valid.
func apart(earlier, later time.Time, ttl time.Duration) bool { return later.Sub(earlier) > 2*ttl }

// Evaluate compares one snapshot of the fleet with the open incidents. Evidence
// that is missing or has expired appears in neither list, so a silent node opens
// and closes nothing.
func (w *Watch) Evaluate(in Input) Outcome {
	l := newLedger(in.Now, in.Nodes, in.Snapshot)
	l.absent = services.Weigh(in.Nodes, in.Snapshot, l.services, in.Ledger)
	w.observe(l)
	w.observeUses(l)

	open := map[string]*store.Incident{} // by subject id
	signed := openIncidents{other: open, drift: map[string]*store.Incident{}, exposure: map[string]*store.Incident{}}
	for i, inc := range in.Active {
		switch inc.Kind {
		case KindServiceFailed, KindServiceCrashLoop, KindControlLost, KindCertRenewalFailing:
			open[SubjectIDOf(inc)] = &in.Active[i]
		case KindLedgerDrift:
			signed.drift[SubjectIDOf(inc)] = &in.Active[i]
		case KindExposureUnexpected:
			signed.exposure[SubjectIDOf(inc)] = &in.Active[i]
		}
	}
	out := Outcome{Cores: coreStates(l)}
	l.decided(in, signed, &out)
	// A failing certbot is one cause, told once per node: by the certificate it
	// does not renew, or by its unit when no certificate is due.
	told, unitTold := map[string]bool{}, map[string]bool{}
	for id, inc := range open {
		if c := services.ParseCertID(id); c.Manager == managerCertbot {
			told[c.NodeID] = true
		}
		if s := l.byID[id]; s != nil && s.Kind == kindCertbot {
			unitTold[inc.NodeID] = true
		}
	}
	for _, c := range l.certs {
		problem, ending := w.certificate(l, c, open[c.ID])
		if problem != nil && open[c.ID] == nil && c.Manager == managerCertbot && unitTold[c.NodeID] && !problem.Critical {
			continue
		}
		out.add(problem, ending)
		if problem != nil && c.Manager == managerCertbot {
			told[c.NodeID] = true
		}
	}
	failing := map[string]bool{}
	for i := range l.services {
		s := &l.services[i]
		if s.Ownership == services.OwnershipRetired {
			// Nobody expects it to work.
			if inc := open[s.ID]; inc != nil {
				out.add(nil, retired(inc, "It was declared as gone."))
			}
			continue
		}
		// Without the whole list nobody can say which of the two it is.
		if open[s.ID] == nil && s.Kind == kindCertbot &&
			(told[s.NodeID] || l.holdsCertbot(s.NodeID) || !l.whole[[2]string{s.NodeID, services.SourceCerts}]) {
			failing[s.ID] = s.Health == services.HealthFailed
			continue
		}
		problem, ending := w.service(l, s, open[s.ID])
		out.add(problem, ending)
		if problem != nil || open[s.ID] != nil && ending == nil {
			failing[s.ID] = true
		}
	}
	w.weigh(l, in, &out, signed, failing)
	for _, group := range []map[string]*store.Incident{open, signed.drift, signed.exposure} {
		for _, inc := range group {
			// Nodes leaves out the disabled ones and those that withhold their
			// services, and a deleted node takes its incidents with it. What an
			// operator signed holds on while a node withholds: it was not kept, and
			// nobody knows whether it is now.
			withheld := in.Withheld[inc.NodeID] && (inc.Kind == KindLedgerDrift || inc.Kind == KindExposureUnexpected)
			if !l.watches(inc) && !withheld {
				out.Endings = append(out.Endings, *retired(inc, "Its node is disabled or withholds its services."))
			}
		}
	}
	missed := map[string]bool{} // declared, so that its absence is an incident
	for i := range l.absent {
		missed[l.absent[i].ID] = l.absent[i].Balance == services.BalanceGone
	}
	for id, inc := range open {
		if !l.watches(inc) || missed[id] || !l.gone(id, inc) {
			continue
		}
		ending := retired(inc, "The node no longer lists it.")
		if w.jobs[id] {
			ending = recovered(inc, "is no longer failed", "The node lists it neither as failed nor as running.")
		}
		out.Endings = append(out.Endings, *ending)
	}
	misses := w.misses
	w.misses = map[string]miss{} // forgets the nodes that are gone
	for _, c := range in.Controls {
		id := c.subjectID()
		if m, ok := misses[id]; ok {
			w.misses[id] = m
		}
		out.add(w.control(l, c, open[id]))
	}
	slices.SortFunc(out.Endings, func(a, b Ending) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

func (o *Outcome) add(p *Problem, e *Ending) {
	if p != nil {
		o.Problems = append(o.Problems, *p)
	}
	if e != nil {
		o.Endings = append(o.Endings, *e)
	}
}

// SubjectIDOf rebuilds the entity id from the incident's key. The record has it
// too, but an older server that rewrites the record drops the fields it does not
// know, and keeps the key.
func SubjectIDOf(inc store.Incident) string {
	kind := map[string]string{KindControlLost: controlEntityKind, KindCertRenewalFailing: services.CertEntityKind}[inc.Kind]
	return cmp.Or(kind, services.EntityKind) + ":" + strings.TrimPrefix(inc.Key, inc.Kind+"/")
}

// ledger is one snapshot, joined.
type ledger struct {
	now       time.Time
	nodeNames map[string]string
	services  []services.Service
	byID      map[string]*services.Service
	absent    []services.Service // declared, and not in services
	certs     []certificate
	certByID  map[string]*certificate
	links     []graph.EdgeRecord // between services and to certificates, current ones only
	linksOf   map[string][]int   // both ends
	// whole holds the sources whose last list is current and complete, so that
	// what is not on it does not exist. Keyed by node and collector.
	whole map[[2]string]bool
	// certReports holds the last certificate report of a node while it is current
	// and says when it was captured.
	certReports map[string]graph.SourceRecord
}

func newLedger(now time.Time, nodes []model.Node, snap graph.NodeSnapshot) *ledger {
	l := &ledger{
		now: now, nodeNames: map[string]string{}, services: services.FromSnapshot(nodes, snap),
		byID: map[string]*services.Service{}, certByID: map[string]*certificate{}, linksOf: map[string][]int{},
		whole: map[[2]string]bool{},
	}
	for _, n := range nodes {
		l.nodeNames[n.ID] = n.EffectiveDisplayName()
	}
	for i := range l.services {
		l.byID[l.services[i].ID] = &l.services[i]
	}
	lists := services.ListsOf(nodes, snap)
	for _, n := range nodes {
		for _, source := range []string{services.SourceUnits, services.SourceContainers} {
			l.whole[[2]string{n.ID, source}] = lists.Whole(n.ID, source)
		}
	}
	for _, e := range snap.Edges {
		// An open connection says who called whom at that moment. It is gone as soon
		// as either end is, so it cannot say what a failure affects.
		if e.Rel == "runs_on" || e.Rel == services.RelConnectsTo || (e.ExpiresAt != nil && now.After(*e.ExpiresAt)) {
			continue
		}
		l.link(e)
	}
	l.readCertificates(snap)
	return l
}

func (l *ledger) link(e graph.EdgeRecord) {
	l.linksOf[e.From] = append(l.linksOf[e.From], len(l.links))
	l.linksOf[e.To] = append(l.linksOf[e.To], len(l.links))
	l.links = append(l.links, e)
}

// watches reports that the node of an incident is not disabled.
func (l *ledger) watches(inc *store.Incident) bool {
	_, watched := l.nodeNames[inc.NodeID]
	return watched
}

// gone reports that a complete list no longer has the unit, container or
// certificate of an incident.
func (l *ledger) gone(id string, inc *store.Incident) bool {
	source := services.SourceUnits
	switch path := SubjectKey(inc.NodeID, id); {
	case inc.Kind == KindControlLost:
		return false
	case inc.Kind == KindCertRenewalFailing:
		source = services.SourceCerts
	case strings.HasPrefix(path, services.SupervisorCompose+"/"), strings.HasPrefix(path, services.SupervisorContainer+"/"):
		source = services.SourceContainers
	}
	return l.byID[id] == nil && l.certByID[id] == nil && l.whole[[2]string{inc.NodeID, source}]
}

// Retire ends an incident whose subject is not wanted any more.
func Retire(inc store.Incident, why string) Ending {
	return Ending{Key: inc.Key, Retired: true, Text: Text{
		Title:  inc.Subject + " is retired",
		Detail: inc.Subject + " is no longer watched. " + why,
		Line:   inc.Subject + ": retired",
	}}
}

func retired(inc *store.Incident, why string) *Ending {
	e := Retire(*inc, why)
	return &e
}
