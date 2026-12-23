package store

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// Monitor results: one row per probe outcome, keyed
// "<monitor_id>/<node_id>/<instant>", and one latest record per (monitor,
// node) pair, keyed "<monitor_id>/<node_id>". A tls monitor is evaluated by
// the control plane, so its pair has an empty node id.
//
// Placement follows the node status history and the usage-day rollups: with
// the hot store on, rows and latest records live only in bolt and every result
// is one record-level transaction, so a fleet-wide monitor never rewrites
// state.json. Without the hot store they stay in State.MonResults, bounded
// harder, and the whole file is saved only when a pair changes state or its
// copy on disk is monitorResultPersistenceInterval old.
//
// History is bounded per pair, not per monitor. The old bound, 500 results
// shared by every node, was about seven minutes of a 30 s monitor on a
// 34-node fleet.
const (
	// MonitorResultsPerPair is the history one (monitor, node) pair keeps in
	// the hot store: 12 hours at the 30 s default interval. Each row is about
	// 120 bytes with its key, so a monitor on every node of a 34-node fleet
	// holds about 6 MB.
	MonitorResultsPerPair = 1440
	// monitorResultsPerPairJSON is the same bound without the hot store,
	// where every row kept is rewritten with the whole state file: one hour
	// at the default interval.
	monitorResultsPerPairJSON = 120
	// MonitorResultMaxAge drops an agent result that arrives this long after
	// it was taken. An agent's outage buffer holds minutes, so an older stamp
	// is a broken clock or a replay, not a late report.
	MonitorResultMaxAge = 24 * time.Hour
	// MonitorResultMaxSkew is how far ahead of the control plane an agent's
	// stamp may run. A later stamp is dropped like a stale one rather than
	// replaced by the arrival time: the stamp is the row's key, and a key the
	// server made up differs on every attempt, so a batch sent again after a
	// lost response would store its results twice and count one failure as
	// two. An agent stamps a probe before it sends it, so a synced clock is
	// never ahead; one a minute ahead is broken, and the server logs it.
	MonitorResultMaxSkew = time.Minute
	// monitorResultErrorMax bounds the error text one row keeps. The text
	// comes from the agent, and a pair keeps up to MonitorResultsPerPair rows.
	monitorResultErrorMax = 512
	// monitorResultLayout is fixed width so keys sort as instants.
	monitorResultLayout = nodeStatusEventLayout
)

// Reasons an agent's result is not admitted. The agent ingest response
// carries them so an agent can tell a result to drop from one to retry.
const (
	MonitorResultDropUnknownMonitor  = "unknown_monitor"
	MonitorResultDropServerEvaluated = "server_evaluated"
	MonitorResultDropDisabled        = "disabled"
	MonitorResultDropNotAssigned     = "not_assigned"
	MonitorResultDropOutOfWindow     = "out_of_window"
	MonitorResultDropInvalid         = "invalid"
	// MonitorResultDropWrongNode: the result names a node other than the
	// one whose token sent it. An agent reports only for its own node.
	MonitorResultDropWrongNode = "wrong_node"
)

// MonitorResultRecord is one stored result: the probe outcome as reported,
// and when the control plane received it. A ReceivedAt well after At marks a
// result that waited in an agent's buffer, so a reader can show the gap as
// unheard rather than as down.
type MonitorResultRecord struct {
	model.MonitorResult
	ReceivedAt time.Time `json:"received_at,omitzero"`
}

// MonitorLatest is one pair's newest result and the run it ends.
type MonitorLatest struct {
	MonitorResultRecord
	// FailStreak counts the failures in a row that end with this result. It
	// is zero after a success. The alert hold decides on it.
	FailStreak int `json:"fail_streak"`
	// Since is when the current run of successes or failures began: the At
	// of its first result, as far back as the pair's history reaches.
	Since time.Time `json:"since"`
	// Held is how many rows the pair holds, so the hot store trims without
	// counting keys on every result.
	Held int `json:"held"`
	// LastOKAt and LastOKMs are the pair's newest successful probe, which
	// the next success is compared with for jitter. A failure in between
	// keeps them; a pair recorded before jitter existed starts without.
	LastOKAt time.Time `json:"last_ok_at,omitzero"`
	LastOKMs float64   `json:"last_ok_ms,omitzero"`
	// Unknown is the newest result that carried a reason (a run that
	// measured nothing: icmp not permitted, a refused destination, an
	// agent too old for the kind) when it arrived after the record above;
	// nil once a real outcome follows it. The record above stays the
	// newest real outcome, so the streak and the alert hold never count an
	// unknown run. A pair that has only ever had unknown runs holds the
	// newest of them in both places, with a streak of zero.
	Unknown *MonitorResultRecord `json:"unknown,omitempty"`
}

// MonitorResultOutcome is what the store did with one result.
type MonitorResultOutcome struct {
	// Dropped is empty when the result was admitted, else why it was not.
	Dropped string
	// Duplicate is true when the pair already held a result at this
	// instant: a retried batch. Nothing was written and nothing changed.
	Duplicate bool
	// PriorFailStreak is the pair's FailStreak before this result.
	PriorFailStreak int
	// Result is the result as admitted: node id set, stamp normalized.
	Result MonitorResultRecord
	// NeverSucceeded is true when the pair has not had one success, this
	// result included. An icmp path that has never had an echo back reads
	// unknown (filtered) on failure, and does not page.
	NeverSucceeded bool
}

// Stored reports whether the result became a new row.
func (o MonitorResultOutcome) Stored() bool { return o.Dropped == "" && !o.Duplicate }

func monitorPairKey(monitorID, nodeID string) string { return monitorID + "/" + nodeID }

func monitorResultKey(monitorID, nodeID string, at time.Time) string {
	return monitorPairKey(monitorID, nodeID) + "/" + at.UTC().Format(monitorResultLayout)
}

// splitMonitorPairKey is the inverse of monitorPairKey. Monitor ids never
// hold a slash, so the first one ends it; the node id may be empty.
func splitMonitorPairKey(key string) (monitorID, nodeID string, ok bool) {
	i := strings.IndexByte(key, '/')
	if i <= 0 {
		return "", "", false
	}
	return key[:i], key[i+1:], true
}

// splitMonitorResultKey is the inverse of monitorResultKey.
func splitMonitorResultKey(key string) (monitorID, nodeID string, at time.Time, ok bool) {
	i := strings.LastIndexByte(key, '/')
	if i <= 0 {
		return "", "", time.Time{}, false
	}
	monitorID, nodeID, ok = splitMonitorPairKey(key[:i])
	if !ok {
		return "", "", time.Time{}, false
	}
	at, err := time.Parse(monitorResultLayout, key[i+1:])
	if err != nil {
		return "", "", time.Time{}, false
	}
	return monitorID, nodeID, at, true
}

// validMonitorPair refuses ids that would break the key layout.
func validMonitorPair(monitorID, nodeID string) error {
	if monitorID == "" || strings.ContainsAny(monitorID, "/\x00") || strings.ContainsAny(nodeID, "/\x00") {
		return fmt.Errorf("invalid monitor result pair %q/%q", monitorID, nodeID)
	}
	return nil
}

// advanceMonitorLatest is the pair's latest record after rec. The run and the
// streak follow arrival order, which is the order the alert hold has always
// judged in.
func advanceMonitorLatest(prior MonitorLatest, hadPrior bool, rec MonitorResultRecord) MonitorLatest {
	if !countable(rec) {
		unknown := rec
		if !hadPrior || !countable(prior.MonitorResultRecord) {
			// Nothing real yet: the newest unknown run stands in for the
			// outcome, with no streak, so nothing pages on it.
			return MonitorLatest{MonitorResultRecord: rec, Since: rec.At, Held: prior.Held + 1, Unknown: &unknown}
		}
		next := prior
		next.Held = prior.Held + 1
		next.Unknown = &unknown
		return next
	}
	if hadPrior && !countable(prior.MonitorResultRecord) {
		// The first real outcome after unknown runs only starts the run.
		next := MonitorLatest{MonitorResultRecord: rec, Since: rec.At, Held: prior.Held + 1}
		if rec.Success {
			next.LastOKAt, next.LastOKMs = rec.At, rec.LatencyMs
		} else {
			next.FailStreak = 1
		}
		return next
	}
	next := MonitorLatest{MonitorResultRecord: rec, Since: rec.At, Held: 1}
	if hadPrior {
		next.Held = prior.Held + 1
		if prior.Success == rec.Success {
			next.Since = prior.Since
		}
		next.LastOKAt, next.LastOKMs = prior.LastOKAt, prior.LastOKMs
	}
	// A late result from an agent's buffer never moves the last success
	// back in time.
	if rec.Success && !rec.At.Before(next.LastOKAt) {
		next.LastOKAt, next.LastOKMs = rec.At, rec.LatencyMs
	}
	if !rec.Success {
		next.FailStreak = 1
		if hadPrior {
			next.FailStreak = prior.FailStreak + 1
		}
	}
	return next
}

// latestFromSeries derives one pair's latest record from a monitor's JSON
// series (arrival order). Without the hot store nothing else holds it.
//
// A run does not reach back over again, when the node last began to run checks
// again (evidence.go); zero for a node that always did.
func latestFromSeries(series []MonitorResultRecord, nodeID string, again time.Time) (MonitorLatest, bool) {
	var out MonitorLatest
	var unknown *MonitorResultRecord
	found, runOpen, okSeen := false, true, false
	for i := len(series) - 1; i >= 0; i-- {
		r := series[i]
		if r.NodeID != nodeID {
			continue
		}
		out.Held++
		if !countable(r) {
			if !found && unknown == nil {
				u := r
				unknown = &u
			}
			continue
		}
		if r.Success && !okSeen {
			okSeen = true
			out.LastOKAt, out.LastOKMs = r.At, r.LatencyMs
		}
		if !found {
			out.MonitorResultRecord, out.Since, found = r, r.At, true
			if !r.Success {
				out.FailStreak = 1
			}
			continue
		}
		if runOpen && r.ReceivedAt.Before(again) && !out.ReceivedAt.Before(again) {
			runOpen = false
		}
		if runOpen && r.Success == out.Success {
			out.Since = r.At
			if !r.Success {
				out.FailStreak++
			}
			continue
		}
		runOpen = false
	}
	if unknown != nil {
		out.Unknown = unknown
		if !found {
			out.MonitorResultRecord, out.Since, found = *unknown, unknown.At, true
		}
	}
	return out, found
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// admitAgentMonitorResultLocked decides whether an agent's result may be
// stored for its node and normalizes it.
//
// Every admitted result keeps the stamp the agent gave it. A result without
// one is invalid and one outside the window is dropped; neither is restamped
// with the arrival time, because the stamp is the row key that makes a retry
// a duplicate. Every agent released so far stamps each probe when it starts.
//
// The checks run under the store lock, together with the write, so a monitor
// deleted or unassigned while a batch is in flight cannot gain rows the
// delete would have removed.
func (s *Store) admitAgentMonitorResultLocked(nodeID string, r model.MonitorResult, receivedAt time.Time) (MonitorResultRecord, string) {
	mon, ok := s.state.Monitors[r.MonitorID]
	switch {
	case r.MonitorID == "" || !ok:
		return MonitorResultRecord{}, MonitorResultDropUnknownMonitor
	case mon.Type == model.MonitorTypeTLS:
		// The control plane dials tls monitors itself. An agent's verdict
		// on one would overwrite the server's reading of a certificate.
		return MonitorResultRecord{}, MonitorResultDropServerEvaluated
	case !mon.Enabled:
		return MonitorResultRecord{}, MonitorResultDropDisabled
	case !mon.AssignAll && !contains(mon.NodeIDs, nodeID):
		return MonitorResultRecord{}, MonitorResultDropNotAssigned
	case agentlevel.Withholds(s.state.Nodes[nodeID], model.AgentWithheldMonitors):
		// Left over from before the node withheld its checks.
		return MonitorResultRecord{}, MonitorResultDropNotAssigned
	case contains(mon.PausedNodeIDs, nodeID):
		// A paused source is not handed the monitor; a result it sends
		// anyway (a buffer from before the pause, or a stale list) is
		// refused the way an unassigned one is, which agents already drop.
		return MonitorResultRecord{}, MonitorResultDropNotAssigned
	}
	if r.NodeID != "" && r.NodeID != nodeID {
		return MonitorResultRecord{}, MonitorResultDropWrongNode
	}
	if nodeID == "" || validMonitorPair(r.MonitorID, nodeID) != nil || r.At.IsZero() {
		return MonitorResultRecord{}, MonitorResultDropInvalid
	}
	r, ok = normalizeMonitorResultBody(mon.Type, r)
	if !ok {
		return MonitorResultRecord{}, MonitorResultDropInvalid
	}
	receivedAt = receivedAt.UTC()
	if r.At.Before(receivedAt.Add(-MonitorResultMaxAge)) || r.At.After(receivedAt.Add(MonitorResultMaxSkew)) {
		return MonitorResultRecord{}, MonitorResultDropOutOfWindow
	}
	r.At = r.At.UTC()
	r.NodeID = nodeID
	// Bounded before the URL scan, so a long text costs nothing under the
	// lock, and bounded again after it.
	r.Error = truncateUTF8(SanitizeMonitorError(truncateUTF8(r.Error, 4*monitorResultErrorMax)), monitorResultErrorMax)
	// An agent reads a certificate only on a dns check over DoH or DoT, on
	// a run that measured something; any other claim of one, or an expiry
	// no certificate carries, is dropped, so it cannot reach Expiring.
	if !MonitorReadsCertificate(mon) || r.Reason != "" || !plausibleCertExpiry(r.CertNotAfter, receivedAt) {
		r.CertNotAfter = time.Time{}
	}
	r.CertNotAfter = r.CertNotAfter.UTC()
	return MonitorResultRecord{MonitorResult: r, ReceivedAt: receivedAt}, ""
}

// IngestAgentMonitorResults admits an agent's results for its own node and
// records the admitted ones in order, in one write. The outcomes line up with
// results. Results for one pair are judged in the order given, so an agent
// sends a buffered backlog oldest first.
//
// A failed write stores nothing and returns the error; the whole batch can be
// sent again, and the results the first attempt did store come back as
// duplicates.
func (s *Store) IngestAgentMonitorResults(nodeID string, results []model.MonitorResult, receivedAt time.Time) ([]MonitorResultOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	outcomes := make([]MonitorResultOutcome, len(results))
	records := make([]MonitorResultRecord, 0, len(results))
	positions := make([]int, 0, len(results))
	for i, r := range results {
		rec, reason := s.admitAgentMonitorResultLocked(nodeID, r, receivedAt)
		if reason != "" {
			r.NodeID = nodeID
			outcomes[i] = MonitorResultOutcome{Dropped: reason, Result: MonitorResultRecord{MonitorResult: r}}
			continue
		}
		records = append(records, rec)
		positions = append(positions, i)
	}
	recorded, err := s.recordMonitorResultsLocked(records)
	if err != nil {
		return nil, err
	}
	for j, i := range positions {
		outcomes[i] = recorded[j]
	}
	return outcomes, nil
}

// AddMonitorResult records one result without the agent admission checks.
// The control plane's tls sweep uses it for its own readings, and tests seed
// history with it.
func (s *Store) AddMonitorResult(r model.MonitorResult) (MonitorResultOutcome, error) {
	if err := validMonitorPair(r.MonitorID, r.NodeID); err != nil {
		return MonitorResultOutcome{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if r.At.IsZero() {
		r.At = now
	}
	r.At = r.At.UTC()
	out, err := s.recordMonitorResultsLocked([]MonitorResultRecord{{MonitorResult: r, ReceivedAt: now}})
	if err != nil {
		return MonitorResultOutcome{}, err
	}
	return out[0], nil
}

// recordMonitorResultsLocked writes one request's admitted results.
//
// yagni: each call is one bolt Update, so one fsync, taken while s.mu is
// held. Released agents post one result per request: at 34 nodes and a 30 s
// interval that is about one write a second. The ceiling is a fleet or a
// monitor set large enough that these writes queue behind each other and
// behind every other store call. The upgrade path is agents sending on their
// beat through the batch route (one write per node per beat). History reads
// already run in a bolt View without s.mu (hotForMonitorRead).
func (s *Store) recordMonitorResultsLocked(records []MonitorResultRecord) ([]MonitorResultOutcome, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if s.runtimeBoltHot != nil {
		return s.runtimeBoltHot.recordMonitorResults(records, monitorHistoryLimitsOf(s.state.MonitorSettings), s.checksAgainLocked)
	}
	return s.recordMonitorResultsJSONLocked(records)
}

// hotForMonitorRead returns the hot store for a history read and releases
// the store lock before the read runs, so a long read (a week of rollups for
// every path) never holds up ingest or any other store call. bbolt runs read
// transactions beside the writer; a Close that lands meanwhile waits for the
// read to finish. Without the hot store it returns nil with the lock still
// held, and the caller reads the JSON state and unlocks. The degraded
// evaluator's record writes use it too: a bolt write waits only on bbolt's
// own writer lock.
func (s *Store) hotForMonitorRead() *BoltStateStore {
	s.mu.Lock()
	hot := s.runtimeBoltHot
	if hot != nil {
		s.mu.Unlock()
	}
	return hot
}

// recordMonitorResultsJSONLocked is the fallback without the hot store. The
// whole state file is saved once for the batch, and only when a pair changed
// state, reached the failure that pages (the monitor's AlertAfter in a row;
// the alert hold must not forget it across a restart), or has not been
// written for monitorResultPersistenceInterval.
func (s *Store) recordMonitorResultsJSONLocked(records []MonitorResultRecord) ([]MonitorResultOutcome, error) {
	if s.monitorPersistedAt == nil {
		s.monitorPersistedAt = map[string]time.Time{}
	}
	now := time.Now().UTC()
	outcomes := make([]MonitorResultOutcome, len(records))
	touched := map[string]struct{}{}
	save := false
	for i, rec := range records {
		series := s.state.MonResults[rec.MonitorID]
		again := s.checksAgainLocked(rec.NodeID)
		prior, hadPrior := latestFromSeries(series, rec.NodeID, again)
		if prior.ReceivedAt.Before(again) {
			prior.FailStreak = 0
		}
		outcomes[i] = MonitorResultOutcome{Result: rec, PriorFailStreak: prior.FailStreak, NeverSucceeded: prior.LastOKAt.IsZero() && !rec.Success}
		if monitorSeriesHolds(series, rec.NodeID, rec.At) {
			outcomes[i].Duplicate = true
			continue
		}
		series = trimMonitorSeries(append(series, rec), rec.NodeID, monitorResultsPerPairJSON)
		s.state.MonResults[rec.MonitorID] = series

		key := monitorResultPersistenceKey(rec.MonitorID, rec.NodeID)
		touched[key] = struct{}{}
		transitioned := !hadPrior || prior.Success != rec.Success || prior.Error != rec.Error
		pagingFailure := !rec.Success && prior.FailStreak+1 == MonitorAlertAfter(s.state.Monitors[rec.MonitorID])
		lastPersisted, persisted := s.monitorPersistedAt[key]
		if !persisted || transitioned || pagingFailure || now.Sub(lastPersisted) >= monitorResultPersistenceInterval {
			save = true
		}
	}
	if !save {
		return outcomes, nil
	}
	if err := s.Save(); err != nil {
		return nil, err
	}
	// The write carried every pair, so each one touched here is now on disk.
	for key := range touched {
		s.monitorPersistedAt[key] = now
	}
	return outcomes, nil
}

func monitorSeriesHolds(series []MonitorResultRecord, nodeID string, at time.Time) bool {
	for i := len(series) - 1; i >= 0; i-- {
		if series[i].NodeID == nodeID && series[i].At.Equal(at) {
			return true
		}
	}
	return false
}

// trimMonitorSeries drops the oldest rows of one pair beyond limit, keeping
// the other pairs' rows and the series order.
func trimMonitorSeries(series []MonitorResultRecord, nodeID string, limit int) []MonitorResultRecord {
	held := 0
	for _, r := range series {
		if r.NodeID == nodeID {
			held++
		}
	}
	excess := held - limit
	if excess <= 0 {
		return series
	}
	kept := series[:0]
	for _, r := range series {
		if r.NodeID == nodeID && excess > 0 {
			excess--
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// checksAgainLocked is when the node last began to run checks again.
func (s *Store) checksAgainLocked(nodeID string) time.Time {
	return s.state.ReportedAgain[nodeID][model.AgentWithheldMonitors]
}

// currentMonitorLatest is latest as far as it still counts. A run that measured
// nothing may be the only one that does.
func currentMonitorLatest(latest MonitorLatest, counts func(nodeID string, received time.Time) bool) (MonitorLatest, bool) {
	if counts(latest.NodeID, latest.ReceivedAt) {
		return latest, true
	}
	if u := latest.Unknown; u != nil && counts(u.NodeID, u.ReceivedAt) {
		latest.MonitorResultRecord, latest.Since, latest.FailStreak = *u, u.At, 0
		return latest, true
	}
	return MonitorLatest{}, false
}

// MonitorLatest is one pair's latest record.
func (s *Store) MonitorLatest(monitorID, nodeID string) (MonitorLatest, bool, error) {
	counts := s.evidenceRule(model.AgentWithheldMonitors)
	latest, ok, err := s.monitorLatestStored(monitorID, nodeID)
	if err != nil || !ok {
		return latest, ok, err
	}
	latest, ok = currentMonitorLatest(latest, counts)
	return latest, ok, nil
}

func (s *Store) monitorLatestStored(monitorID, nodeID string) (MonitorLatest, bool, error) {
	if hot := s.hotForMonitorRead(); hot != nil {
		return hot.MonitorLatest(monitorID, nodeID)
	}
	defer s.mu.Unlock()
	latest, ok := latestFromSeries(s.state.MonResults[monitorID], nodeID, s.checksAgainLocked(nodeID))
	return latest, ok, nil
}

// LatestMonitorResults is every pair's latest record, keyed by monitor id and
// sorted by node id. It answers the monitors list in one read instead of one
// history read per monitor.
func (s *Store) LatestMonitorResults() (map[string][]MonitorLatest, error) {
	counts := s.evidenceRule(model.AgentWithheldMonitors)
	stored, err := s.latestMonitorResultsStored()
	for monitorID, pairs := range stored {
		current := pairs[:0]
		for _, pair := range pairs {
			if latest, ok := currentMonitorLatest(pair, counts); ok {
				current = append(current, latest)
			}
		}
		stored[monitorID] = current
		if len(current) == 0 {
			delete(stored, monitorID)
		}
	}
	return stored, err
}

// MonitorResultsHeld counts the results each monitor keeps over every source,
// those of nodes that withhold their checks now included.
func (s *Store) MonitorResultsHeld() (map[string]int, error) {
	stored, err := s.latestMonitorResultsStored()
	out := make(map[string]int, len(stored))
	for monitorID, pairs := range stored {
		for _, pair := range pairs {
			out[monitorID] += pair.Held
		}
	}
	return out, err
}

func (s *Store) latestMonitorResultsStored() (map[string][]MonitorLatest, error) {
	if hot := s.hotForMonitorRead(); hot != nil {
		return hot.LatestMonitorResults()
	}
	defer s.mu.Unlock()
	out := map[string][]MonitorLatest{}
	for monitorID, series := range s.state.MonResults {
		seen := map[string]struct{}{}
		for _, r := range series {
			if _, ok := seen[r.NodeID]; ok {
				continue
			}
			seen[r.NodeID] = struct{}{}
			if latest, ok := latestFromSeries(series, r.NodeID, s.checksAgainLocked(r.NodeID)); ok {
				out[monitorID] = append(out[monitorID], latest)
			}
		}
		sort.Slice(out[monitorID], func(i, j int) bool { return out[monitorID][i].NodeID < out[monitorID][j].NodeID })
	}
	return out, nil
}

// MonitorPairResults is one pair's newest limit results, oldest first.
func (s *Store) MonitorPairResults(monitorID, nodeID string, limit int) ([]MonitorResultRecord, error) {
	if hot := s.hotForMonitorRead(); hot != nil {
		return hot.MonitorPairResults(monitorID, nodeID, limit)
	}
	defer s.mu.Unlock()
	out := []MonitorResultRecord{}
	for _, r := range s.state.MonResults[monitorID] {
		if r.NodeID == nodeID {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return newestTail(out, limit), nil
}

// RecentMonitorResults is a monitor's newest limit results across the pairs
// allow admits (every pair when allow is nil), oldest first.
func (s *Store) RecentMonitorResults(monitorID string, limit int, allow func(nodeID string) bool) ([]MonitorResultRecord, error) {
	if hot := s.hotForMonitorRead(); hot != nil {
		return hot.RecentMonitorResults(monitorID, limit, allow)
	}
	defer s.mu.Unlock()
	out := []MonitorResultRecord{}
	for _, r := range s.state.MonResults[monitorID] {
		if allow == nil || allow(r.NodeID) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return newestTail(out, limit), nil
}

// NewestMonitorResult walks one pair's history newest first and returns the
// first result accept takes, among those that still count.
func (s *Store) NewestMonitorResult(monitorID, nodeID string, accept func(MonitorResultRecord) bool) (MonitorResultRecord, bool, error) {
	counts := s.evidenceRule(model.AgentWithheldMonitors)
	match := func(r MonitorResultRecord) bool { return counts(r.NodeID, r.ReceivedAt) && accept(r) }
	if hot := s.hotForMonitorRead(); hot != nil {
		return hot.NewestMonitorResult(monitorID, nodeID, match)
	}
	defer s.mu.Unlock()
	series := append([]MonitorResultRecord(nil), s.state.MonResults[monitorID]...)
	sort.SliceStable(series, func(i, j int) bool { return series[i].At.Before(series[j].At) })
	for i := len(series) - 1; i >= 0; i-- {
		if series[i].NodeID == nodeID && match(series[i]) {
			return series[i], true, nil
		}
	}
	return MonitorResultRecord{}, false, nil
}

func newestTail(rows []MonitorResultRecord, limit int) []MonitorResultRecord {
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

// monitorResultsHeldForNodeLocked counts the rows a node's pairs hold, for
// the node delete report. With the hot store it reads each pair's Held, so a
// preview never walks the rows.
func (s *Store) monitorResultsHeldForNodeLocked(nodeID string) int {
	if s.runtimeBoltHot != nil {
		held, err := s.runtimeBoltHot.MonitorResultsHeldForNode(nodeID)
		if err != nil {
			// A count for a report. The delete itself returns the error.
			return 0
		}
		return held
	}
	held := 0
	for _, series := range s.state.MonResults {
		for _, r := range series {
			if r.NodeID == nodeID {
				held++
			}
		}
	}
	return held
}
