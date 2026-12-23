package store

import (
	"maps"
	"time"

	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// The reads of a node's last report in this package apply agentlevel.Counts
// themselves, so no caller can answer from a report the node withholds now.

// EvidenceCounts applies agentlevel.Counts to a report kept outside the store.
// A node that does not exist withholds nothing.
func (s *Store) EvidenceCounts(nodeID, item string, received time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.evidenceCountsLocked(nodeID, item, received)
}

func (s *Store) evidenceCountsLocked(nodeID, item string, received time.Time) bool {
	return agentlevel.Counts(s.state.Nodes[nodeID], s.state.ReportedAgain[nodeID], item, received)
}

// evidenceRule is evidenceCountsLocked for one item as a function that needs no
// lock, for reads that go on without it.
func (s *Store) evidenceRule(item string) func(nodeID string, received time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	withheld, again := map[string]bool{}, map[string]time.Time{}
	for id, n := range s.state.Nodes {
		if agentlevel.Withholds(n, item) {
			withheld[id] = true
		}
		if at := s.state.ReportedAgain[id][item]; !at.IsZero() {
			again[id] = at
		}
	}
	return func(nodeID string, received time.Time) bool {
		return !withheld[nodeID] && !received.Before(again[nodeID])
	}
}

// CurrentMonitorRowSummaries is MonitorRowSummaries without the rows of a pair
// that say nothing about now, for a judgement; a chart keeps them.
func (s *Store) CurrentMonitorRowSummaries(pairs []MonitorPair, prevFrom, from, to time.Time) (map[MonitorPair]MonitorWindowSummary, error) {
	s.mu.Lock()
	var whole, cut []MonitorPair
	again := map[string]time.Time{}
	for _, pair := range pairs {
		if at := s.checksAgainLocked(pair.NodeID); at.After(prevFrom) {
			cut, again[pair.NodeID] = append(cut, pair), at
		} else {
			whole = append(whole, pair)
		}
	}
	s.mu.Unlock()
	out, err := s.MonitorRowSummaries(whole, prevFrom, from, to)
	for _, pair := range cut {
		if err != nil {
			return nil, err
		}
		var one map[MonitorPair]MonitorWindowSummary
		at := again[pair.NodeID]
		latest := from
		if at.After(from) {
			latest = at
		}
		if one, err = s.MonitorRowSummaries([]MonitorPair{pair}, at, latest, to); err == nil {
			maps.Copy(out, one)
		}
	}
	return out, err
}
