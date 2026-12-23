package services

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

// Whether the evidence about a service is complete is decided here, before
// anything is compared and by one rule for a service that is on a list, one that
// is not, and one that was retired. The reasons below explain BalanceUnknown and
// why a service cannot be signed. The console translates them, so they are wire
// values.
const (
	ReasonNodeSilent    = "node_silent"     // no current list from the node at all
	ReasonSourceSilent  = "source_silent"   // the node reports, but not this list, as when Docker does not answer
	ReasonListCut       = "list_cut"        // the node runs more than an agent reports
	ReasonListenCut     = "listen_cut"      // the service listens on more ranges than an agent reports
	ReasonFieldMissing  = "field_missing"   // the report lacks a part of what is compared, or when it was captured
	ReasonNotListedNow  = "not_listed_now"  // agents list such a unit only while it runs
	ReasonNoUnitsListed = "no_units_listed" // the list of a machine without systemd, or of one that did not answer
	ReasonImageByID     = "image_by_id"     // Docker names the image by its id, which can be the declared one
	ReasonSessionEnded  = "session_ended"   // a unit of a user of whom no unit is listed, as when nobody is logged in
	ReasonWithheld      = "withheld"        // the node says that it does not report its services
	// ReasonStarting is for a signature alone: which ports the service has cannot
	// be told yet.
	ReasonStarting = "starting"
	// ReasonNotRunning is for a baseline alone, which covers only what runs.
	ReasonNotRunning = PendingNotRunning
)

// StartGrace is how long a unit may take after its start until a port that it
// does not have counts as lost or closed. After a restart of the machine some
// need minutes.
const StartGrace = 5 * time.Minute

// Scan is one report of a collector. Its Count says how it follows others.
type Scan struct {
	graph.Count
	Captured time.Time // by the clock of the node, for JustStarted; zero when the agent does not say
	Arrived  time.Time
	Expires  time.Time
}

type nodeSource struct{ nodeID, source string }

// Lists says how far the last list of each roster source can be trusted.
type Lists struct {
	status map[nodeSource]string
	scans  map[nodeSource]Scan
	// reporting holds the nodes with any current list, units those with a systemd
	// unit on one, and users "<node>/<uid>" of the listed units of users.
	reporting, units, users map[string]bool
	// withheld holds the nodes that do not report their services.
	withheld map[string]bool
}

func ListsOf(nodes []model.Node, snap graph.NodeSnapshot) Lists {
	l := Lists{status: map[nodeSource]string{}, scans: map[nodeSource]Scan{}, reporting: map[string]bool{}, units: map[string]bool{}, users: map[string]bool{}, withheld: map[string]bool{}}
	for _, c := range CoverageOf(nodes, snap) {
		l.status[nodeSource{c.NodeID, c.Source}] = c.Status
		switch c.Status {
		case CoverageFresh, CoveragePartial:
			l.reporting[c.NodeID] = true
		case CoverageWithheld:
			l.withheld[c.NodeID] = true
		}
	}
	for _, r := range snap.Sources {
		l.scans[nodeSource{r.NodeID, r.Collector}] = Scan{Count: r.Count, Captured: r.CapturedAt, Arrived: r.ObservedAt, Expires: r.ExpiresAt}
	}
	for _, e := range snap.Entities {
		if e.Kind != EntityKind {
			continue
		}
		nodeID, _, _ := strings.Cut(LedgerKey(e.ID), "/")
		switch e.Labels["supervisor"] {
		case supervisorSystemd:
			l.units[nodeID] = true
		case supervisorUser:
			l.users[nodeID+"/"+e.Labels["uid"]] = true
		}
	}
	return l
}

// source returns the last report of one list and why it is no whole and current
// one, or "".
func (l Lists) source(nodeID, source string) (Scan, string) {
	at := nodeSource{nodeID, source}
	if l.withheld[nodeID] {
		return Scan{}, ReasonWithheld
	}
	status := l.status[at]
	if (status == CoverageFresh || status == CoveragePartial) && l.scans[at].Captured.IsZero() {
		return l.scans[at], ReasonFieldMissing
	}
	switch status {
	case CoverageFresh:
		return l.scans[at], ""
	case CoveragePartial:
		return l.scans[at], ReasonListCut
	}
	if l.reporting[nodeID] {
		return l.scans[at], ReasonSourceSilent
	}
	return l.scans[at], ReasonNodeSilent
}

// Whole reports that the last list of a source is current and complete, so that
// what is not on it does not exist.
func (l Lists) Whole(nodeID, source string) bool {
	_, reason := l.source(nodeID, source)
	return reason == ""
}

// Absent returns the last report of the list that would have a service, and why
// its absence from that list proves nothing, or "". service is an id without its
// kind and node.
func (l Lists) Absent(nodeID, service string) (Scan, string) {
	supervisor, _, _ := strings.Cut(service, "/")
	source := SourceUnits
	if supervisor == SupervisorCompose || supervisor == SupervisorContainer {
		source = SourceContainers
	}
	scan, reason := l.source(nodeID, source)
	// An agent that cannot find systemctl sends the list of a machine without
	// systemd: complete, and without a single unit. It still proves which loose
	// processes there are.
	if reason == "" && source == SourceUnits && supervisor != SupervisorProcess && !l.units[nodeID] {
		reason = ReasonNoUnitsListed
	}
	return scan, reason
}

// judge notes how complete the evidence about a service on a list is.
// collector is the one that listed it.
func (s *Service) judge(l Lists, collector string, complete bool) {
	if collector != SourceUnits && collector != SourceContainers {
		s.Scan, s.gap = l.scans[nodeSource{s.NodeID, collector}], ReasonFieldMissing // an old collector, which reports less
		return
	}
	scan, reason := l.source(s.NodeID, collector)
	s.Scan = scan
	switch {
	case reason == ReasonListCut:
		s.listCut = true
	case reason != "":
		s.gap = reason
		return
	}
	switch {
	case !complete:
		s.gap = ReasonFieldMissing
	case s.Truncated:
		s.gap = ReasonListenCut
	}
}

// Doubt is why the evidence does not allow a comparison, or "".
func (s *Service) Doubt() string {
	if s.listCut {
		return ReasonListCut
	}
	return s.gap
}

// remember notes what the report before this one said about the service. Without
// one that was in a row with it, nothing can be said about what stays.
func (s *Service) remember(listen, state json.RawMessage) {
	var was listenFact
	if json.Unmarshal(listen, &was) != nil || was.Ports == nil || was.Truncated {
		return
	}
	var then stateFact
	_ = json.Unmarshal(state, &then)
	s.twice, s.wasStopped = true, then.Active == "inactive"
	s.wasUp = healthOf(then.Active, then.Sub) == HealthRunning && then.Active != "activating"
	s.hadPorts = was.Ports
}

// signs lists the ports that a signature would keep, and those it would not
// because only the last report has them. Both changes take two reports: a port
// that nobody declared has to be in both, and one that is declared has to be
// missing from both before it is given up.
func (s *Service) signs(declared []string) (listen, seenOnce []string) {
	before, now := portsOf(s.hadPorts), portsOf(s.Ports)
	kept := portsOf(slices.Concat(Common(s.hadPorts, s.Ports), Common(declared, s.hadPorts), Common(declared, s.Ports)))
	return kept.list(), now.minus(before).minus(kept).list()
}

// JustStarted judges by the clock of the node alone. Only system units say when
// they started.
func (s *Service) JustStarted() bool {
	since, err := time.Parse(time.RFC3339, s.Since)
	return err == nil && s.Scan.Captured.Sub(since).Abs() < StartGrace
}

// starting reports a service whose ports cannot be told yet: a signature would
// keep a list that is wrong a minute later. declared are the ports that a
// signature would replace.
func (s *Service) starting(declared []string) bool {
	listen, seenOnce := s.signs(declared)
	switch {
	case !s.twice, s.Active == "deactivating", s.Active == "activating" && s.Health == HealthRunning:
		return true // seen once, on its way down or on its way up
	case !s.Up():
		return s.Health == HealthStopped && !s.wasStopped // it can be half of a restart
	case s.JustStarted() || !s.wasUp:
		return len(listen) == 0 || len(seenOnce) > 0 || len(portsOf(declared).minus(portsOf(listen))) > 0
	}
	// It just opened its first port. Containers, units of users and loose processes
	// do not say when they started, and a slow unit takes longer than StartGrace.
	return len(listen) == 0 && len(seenOnce) > 0
}
