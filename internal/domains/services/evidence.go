package services

import (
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
	ReasonFieldMissing  = "field_missing"   // the report lacks a part of what is compared
	ReasonNotListedNow  = "not_listed_now"  // agents list such a unit only while it runs
	ReasonNoUnitsListed = "no_units_listed" // the list of a machine without systemd, or of one that did not answer
	ReasonImageByID     = "image_by_id"     // Docker names the image by its id, which can be the declared one
)

// Scan identifies one report of a collector. Two deliveries of one capture are
// one report.
type Scan struct {
	Captured time.Time // by the clock of the node; zero when the agent does not say
	Arrived  time.Time
	Expires  time.Time
}

// Follows compares a report with the last one that was counted. isNew is false
// for the same capture, and for a report that does not say when it was captured:
// it cannot be told from a repeated one, so it is shown and proves nothing.
// inARow is false when so much time lies between the two that nobody knows what
// happened, or when the clock of the node went back.
func (r Scan) Follows(prev Scan) (isNew, inARow bool) {
	if r.Captured.IsZero() || r.Captured.Equal(prev.Captured) {
		return false, false
	}
	limit := 2 * r.Expires.Sub(r.Arrived)
	return true, r.Captured.After(prev.Captured) && r.Captured.Sub(prev.Captured) <= limit && r.Arrived.Sub(prev.Arrived) <= limit
}

type nodeSource struct{ nodeID, source string }

// Lists says how far the last list of each roster source can be trusted.
type Lists struct {
	status map[nodeSource]string
	scans  map[nodeSource]Scan
	// reporting holds the nodes with any current list, and units those with a
	// systemd unit on one.
	reporting, units map[string]bool
}

func ListsOf(nodes []model.Node, snap graph.NodeSnapshot) Lists {
	l := Lists{status: map[nodeSource]string{}, scans: map[nodeSource]Scan{}, reporting: map[string]bool{}, units: map[string]bool{}}
	for _, c := range CoverageOf(nodes, snap) {
		l.status[nodeSource{c.NodeID, c.Source}] = c.Status
		if c.Status == CoverageFresh || c.Status == CoveragePartial {
			l.reporting[c.NodeID] = true
		}
	}
	for _, r := range snap.Sources {
		l.scans[nodeSource{r.NodeID, r.Collector}] = Scan{Captured: r.CapturedAt, Arrived: r.ObservedAt, Expires: r.ExpiresAt}
	}
	for _, e := range snap.Entities {
		if e.Kind == EntityKind && e.Labels["supervisor"] == supervisorSystemd {
			nodeID, _, _ := strings.Cut(LedgerKey(e.ID), "/")
			l.units[nodeID] = true
		}
	}
	return l
}

// source returns the last report of one list and why it is no whole and current
// one, or "".
func (l Lists) source(nodeID, source string) (Scan, string) {
	at := nodeSource{nodeID, source}
	switch l.status[at] {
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
		s.gap = ReasonFieldMissing // an old collector, which reports less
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
