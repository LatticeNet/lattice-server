package services

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Why a WorkloadUnit is not a declaration yet. The console translates the codes,
// so they are wire values.
const (
	PendingNoName       = "names_no_service"
	PendingNoNode       = "node_missing"
	PendingNotFresh     = "no_current_evidence"
	PendingNoMatch      = "no_match"
	PendingNotRunning   = "not_running" // its ports and program cannot be seen
	PendingAmbiguous    = "several_match"
	PendingDuplicate    = "declared_by_another_record"
	PendingConfirmation = "waits_for_second_report"
	PendingJob          = RefusedJob
	// PendingSignature: the record is newer than the ledger, so an operator signs
	// the service as the console shows it.
	PendingSignature = "needs_signature"
)

// PendingRecord is a WorkloadUnit that is not a declaration yet.
type PendingRecord struct {
	WorkloadID      string `json:"workload_id"`
	NodeID          string `json:"node_id"`
	Name            string `json:"name"`
	ServiceUnitName string `json:"service_unit_name"`
	Reason          string `json:"reason"`
}

// MigratedBy signs the declarations that were made from old records.
const MigratedBy = "migration"

// Migrated is a WorkloadUnit with the service it names.
type Migrated struct {
	WorkloadID string
	Service    Service
	Name       string
	Snapshot   store.ServiceSnapshot
}

// Migration turns WorkloadUnits into declarations. Nobody looks at what it
// signs, so it waits until two reports in a row show the service alike: a
// snapshot from the middle of a restart would be drift a minute later.
type Migration struct{ seen map[string]sighting }

type sighting struct {
	service string
	hash    string
	scan    Scan
}

// migrates reports a record that may become a declaration by itself: one that
// was adopted, before the ledger began, and was not used up yet.
func migrates(w model.WorkloadUnit, ledger store.ServiceLedger) bool {
	_, used := ledger.Migrated[w.ID]
	return w.Origin == model.WorkloadOriginAdopted && !used && !w.UpdatedAt.After(ledger.RecordsUntil)
}

// Next returns the records that can become declarations now.
func (m *Migration) Next(nodes []model.Node, snap graph.NodeSnapshot, all []Service, ledger store.ServiceLedger, records []model.WorkloadUnit, resolveNodeID func(string) string) []Migrated {
	records = slices.DeleteFunc(slices.Clone(records), func(w model.WorkloadUnit) bool { return !migrates(w, ledger) })
	if len(records) == 0 {
		m.seen = nil
		return nil
	}
	var out []Migrated
	next := map[string]sighting{}
	for _, match := range matchRecords(nodes, snap, all, ledger, records, resolveNodeID) {
		if match.reason != "" {
			continue
		}
		id, s := match.record.ID, match.service
		snapshot := s.propose(store.ServiceLedger{}).ServiceSnapshot
		now := sighting{s.ID, hashOf(snapshot), s.Scan}
		before, seen := m.seen[id]
		switch isNew, inARow := now.scan.Follows(before.scan); {
		case now.scan.Captured.IsZero():
		case !seen, before.service != now.service, before.hash != now.hash, isNew && !inARow:
			next[id] = now
		case isNew:
			out = append(out, Migrated{WorkloadID: id, Service: *s, Name: match.record.Name, Snapshot: snapshot})
		default:
			next[id] = before
		}
	}
	m.seen = next
	return out
}

// Migrate stores what Next returned. A service that somebody declared keeps
// that declaration.
func Migrate(l *store.ServiceLedger, list []Migrated, by string, now time.Time) (signed []store.ServiceDeclaration) {
	for _, m := range list {
		if _, done := l.Migrated[m.WorkloadID]; done {
			continue
		}
		key := LedgerKey(m.Service.ID)
		l.Migrated[m.WorkloadID] = key
		if _, declared := l.Declarations[key]; declared {
			continue
		}
		name := m.Name
		signed = append(signed, sign(l, &m.Service, m.Snapshot, &name, nil, by, now))
	}
	return signed
}

type recordMatch struct {
	record  model.WorkloadUnit
	service *Service // the one it names, if exactly one is there
	reason  string   // why it cannot be declared from the record now, or ""
}

// matchRecords looks for the services that WorkloadUnits name. A record made
// from the roster holds the LocalName, which is unique on its node. Older records
// hold unit names with and without ".service", and process names the kernel cut
// at 15 characters. The first rule that matches anything on the node decides, and
// only when it matches one service.
func matchRecords(nodes []model.Node, snap graph.NodeSnapshot, all []Service, ledger store.ServiceLedger, records []model.WorkloadUnit, resolveNodeID func(string) string) []recordMatch {
	records = slices.Clone(records)
	if len(records) == 0 {
		return nil
	}
	watched := map[string]bool{}
	for _, n := range nodes {
		watched[n.ID] = true
	}
	byNode := map[string][]*Service{}
	for i := range all {
		byNode[all[i].NodeID] = append(byNode[all[i].NodeID], &all[i])
	}
	lists := ListsOf(nodes, snap)
	taken := map[string]bool{}
	for _, key := range ledger.Migrated {
		taken[key] = true
	}
	rules := []func(s *Service, name string) bool{
		func(s *Service, name string) bool { return s.LocalName == name },
		func(s *Service, name string) bool {
			return s.Unit != "" && strings.EqualFold(strings.TrimSuffix(s.Unit, ".service"), strings.TrimSuffix(name, ".service"))
		},
		func(s *Service, name string) bool {
			return strings.EqualFold(s.Exe, name) || (len(s.Exe) > 15 && strings.EqualFold(s.Exe[:15], name))
		},
	}
	// Two records can name one service; the older record gets it.
	slices.SortFunc(records, func(a, b model.WorkloadUnit) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	match := func(w model.WorkloadUnit) (*Service, string) {
		name, nodeID := strings.TrimSpace(w.ServiceUnitName), resolveNodeID(w.Placement.NodeID)
		if name == "" {
			return nil, PendingNoName
		}
		if !watched[nodeID] {
			return nil, PendingNoNode
		}
		_, units := lists.source(nodeID, SourceUnits)
		_, containers := lists.source(nodeID, SourceContainers)
		for i, rule := range rules {
			var found []*Service
			for _, s := range byNode[nodeID] {
				if rule(s, name) {
					found = append(found, s)
				}
			}
			switch {
			case len(found) == 0 && i == 0 && (units != "" || containers != ""):
				// The looser rules choose by what else is there, which only whole
				// lists say.
				return nil, PendingNotFresh
			case len(found) == 0:
				continue
			case len(found) > 1:
				return nil, PendingAmbiguous
			case taken[LedgerKey(found[0].ID)]:
				return nil, PendingDuplicate
			}
			s := found[0]
			taken[LedgerKey(s.ID)] = true
			switch {
			case s.Doubt() != "":
				return s, PendingNotFresh
			case s.isJob():
				return s, PendingJob
			case !s.Up():
				return s, PendingNotRunning
			}
			return s, ""
		}
		return nil, PendingNoMatch
	}
	out := make([]recordMatch, 0, len(records))
	for _, w := range records {
		s, reason := match(w)
		out = append(out, recordMatch{w, s, reason})
	}
	return out
}

// nameRecords marks the services of r that a WorkloadUnit names and returns the
// records that are not declarations yet. The mark says which record it is, not
// that anybody declared the service.
func nameRecords(nodes []model.Node, r roster, host Host) []PendingRecord {
	resolveNodeID := host.ResolveNodeID
	pending := []PendingRecord{}
	visible := map[string]bool{}
	for _, n := range nodes {
		visible[n.ID] = true
	}
	byKey := map[string]string{}
	var open, planned []model.WorkloadUnit
	for _, w := range host.WorkloadUnits() {
		if key := r.ledger.Migrated[w.ID]; key != "" {
			byKey[key] = w.ID
		} else if !visible[resolveNodeID(w.Placement.NodeID)] {
			continue
		} else if w.Origin == model.WorkloadOriginAdopted {
			open = append(open, w)
		} else {
			planned = append(planned, w)
		}
	}
	for _, m := range matchRecords(nodes, r.snap, r.all, r.ledger, open, resolveNodeID) {
		if m.service != nil {
			m.service.WorkloadID = m.record.ID
			switch alone := migrates(m.record, r.ledger); {
			case !alone && m.service.Declaration != nil:
				continue // the operator signed it
			case !alone:
				m.reason = PendingSignature
			case m.reason == "":
				m.reason = PendingConfirmation
			}
		}
		pending = append(pending, PendingRecord{WorkloadID: m.record.ID, NodeID: resolveNodeID(m.record.Placement.NodeID),
			Name: m.record.Name, ServiceUnitName: m.record.ServiceUnitName, Reason: m.reason})
	}
	// A record that nobody adopted names its service and waits for nothing.
	for _, m := range matchRecords(nodes, r.snap, r.all, r.ledger, planned, resolveNodeID) {
		if m.service != nil && m.service.WorkloadID == "" {
			m.service.WorkloadID = m.record.ID
		}
	}
	for _, list := range [][]Service{r.all, r.absent} {
		for i := range list {
			if id := byKey[LedgerKey(list[i].ID)]; id != "" {
				list[i].WorkloadID = id
			}
		}
	}
	return pending
}

// strayRecords lists the adopted records that name no existing node.
func strayRecords(host Host, ledger store.ServiceLedger) []PendingRecord {
	exists := map[string]bool{}
	for _, n := range host.Nodes() {
		exists[n.ID] = true
	}
	var out []PendingRecord
	for _, w := range host.WorkloadUnits() {
		nodeID := host.ResolveNodeID(w.Placement.NodeID)
		if w.Origin != model.WorkloadOriginAdopted || ledger.Migrated[w.ID] != "" || exists[nodeID] {
			continue
		}
		reason := PendingNoNode
		if strings.TrimSpace(w.ServiceUnitName) == "" {
			reason = PendingNoName
		}
		out = append(out, PendingRecord{WorkloadID: w.ID, NodeID: nodeID, Name: w.Name, ServiceUnitName: w.ServiceUnitName, Reason: reason})
	}
	return out
}
