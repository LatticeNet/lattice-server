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
	PendingAmbiguous    = "several_match"
	PendingDuplicate    = "declared_by_another_record"
	PendingConfirmation = "waits_for_second_report"
	PendingJob          = RefusedJob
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
	at      time.Time
}

// Next returns the records that can become declarations now.
func (m *Migration) Next(nodes []model.Node, snap graph.NodeSnapshot, all []Service, ledger store.ServiceLedger, records []model.WorkloadUnit, resolveNodeID func(string) string) []Migrated {
	matches := matchRecords(nodes, snap, all, ledger, records, resolveNodeID)
	if len(matches) == 0 {
		m.seen = nil
		return nil
	}
	var out []Migrated
	next := map[string]sighting{}
	for _, match := range matches {
		if match.service == nil {
			continue
		}
		snapshot, ok := match.service.snapshot()
		if !ok {
			continue
		}
		id := match.record.ID
		now := sighting{match.service.ID, snapshotHash(snapshot), match.service.ObservedAt}
		before, seen := m.seen[id]
		switch {
		case seen && before.service == now.service && before.hash == now.hash && now.at.After(before.at):
			out = append(out, Migrated{WorkloadID: id, Service: *match.service, Name: match.record.Name, Snapshot: snapshot})
		case seen && before.service == now.service && before.hash == now.hash:
			next[id] = before // the same report again
		default:
			next[id] = now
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
	service *Service // nil when reason says why not
	reason  string
}

// matchRecords looks for the services that the WorkloadUnits outside the ledger
// name. A record made from the roster holds the LocalName, which is unique on its
// node. Older records hold unit names with and without ".service", and process
// names the kernel cut at 15 characters. The first rule that matches anything on
// the node decides, and only when it matches one service.
func matchRecords(nodes []model.Node, snap graph.NodeSnapshot, all []Service, ledger store.ServiceLedger, records []model.WorkloadUnit, resolveNodeID func(string) string) []recordMatch {
	records = slices.DeleteFunc(slices.Clone(records), func(w model.WorkloadUnit) bool {
		_, done := ledger.Migrated[w.ID]
		return done
	})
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
	lists := ListsOf(nodes, snap, all)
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
		_, units := lists[nodeSource{nodeID, SourceUnits}]
		_, containers := lists[nodeSource{nodeID, SourceContainers}]
		for i, rule := range rules {
			var found []*Service
			for _, s := range byNode[nodeID] {
				if rule(s, name) {
					found = append(found, s)
				}
			}
			switch {
			case len(found) == 0 && i == 0 && !(units && containers):
				// The looser rules choose by what else is there, which only whole
				// lists say.
				return nil, PendingNotFresh
			case len(found) == 0:
				continue
			case len(found) > 1:
				return nil, PendingAmbiguous
			case !found[0].known:
				return nil, PendingNotFresh
			case found[0].isJob():
				return nil, PendingJob
			case taken[LedgerKey(found[0].ID)]:
				return nil, PendingDuplicate
			}
			taken[LedgerKey(found[0].ID)] = true
			return found[0], ""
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
	var open []model.WorkloadUnit
	for _, w := range host.WorkloadUnits() {
		if key, done := r.ledger.Migrated[w.ID]; done {
			byKey[key] = w.ID
		} else if visible[resolveNodeID(w.Placement.NodeID)] {
			open = append(open, w)
		}
	}
	for _, m := range matchRecords(nodes, r.snap, r.all, r.ledger, open, resolveNodeID) {
		if m.service != nil {
			m.service.WorkloadID, m.reason = m.record.ID, PendingConfirmation
		}
		pending = append(pending, PendingRecord{WorkloadID: m.record.ID, NodeID: resolveNodeID(m.record.Placement.NodeID),
			Name: m.record.Name, ServiceUnitName: m.record.ServiceUnitName, Reason: m.reason})
	}
	for _, list := range [][]Service{r.all, r.absent} {
		for i := range list {
			if id := byKey[LedgerKey(list[i].ID)]; id != "" && list[i].Declaration != nil {
				list[i].WorkloadID = id
			}
		}
	}
	return pending
}

// strayRecords lists the WorkloadUnits that name no existing node.
func strayRecords(host Host, ledger store.ServiceLedger) []PendingRecord {
	exists := map[string]bool{}
	for _, n := range host.Nodes() {
		exists[n.ID] = true
	}
	var out []PendingRecord
	for _, w := range host.WorkloadUnits() {
		nodeID := host.ResolveNodeID(w.Placement.NodeID)
		if _, done := ledger.Migrated[w.ID]; done || exists[nodeID] {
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
