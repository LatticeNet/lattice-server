package services

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Why an adopted record is still listed. The console translates the codes, so
// they are wire values.
const (
	PendingSignature  = "needs_signature"
	PendingNotRunning = "not_running" // its ports and program cannot be seen
	PendingNoMatch    = "no_match"    // it names no service, or more than one
)

// PendingRecord is an adopted WorkloadUnit about whose service no operator has
// decided. Nothing is signed from it: the operator signs the service, or
// retires or undeclares it, and each of these takes the record off the list for
// good.
type PendingRecord struct {
	RecordID  string `json:"record_id"`
	Name      string `json:"name"`
	NodeID    string `json:"node_id"`
	ServiceID string `json:"service_id,omitempty"`
	Reason    string `json:"reason"`
}

type recordMatch struct {
	record  model.WorkloadUnit
	service *Service // the one it names, if exactly one is there
}

// matchRecords looks for the services that WorkloadUnits name. A record made
// from the roster holds the LocalName, which is unique on its node. Older records
// hold unit names with and without ".service", and process names the kernel cut
// at 15 characters. The first rule that matches anything on the node decides, and
// only when it matches one service. The older records come first.
func matchRecords(all []*Service, records []model.WorkloadUnit, resolveNodeID func(string) string) []recordMatch {
	if len(records) == 0 {
		return nil
	}
	byNode := map[string][]*Service{}
	for _, s := range all {
		byNode[s.NodeID] = append(byNode[s.NodeID], s)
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
	match := func(w model.WorkloadUnit) *Service {
		name := strings.TrimSpace(w.ServiceUnitName)
		if name == "" {
			return nil
		}
		for _, rule := range rules {
			var found []*Service
			for _, s := range byNode[resolveNodeID(w.Placement.NodeID)] {
				if rule(s, name) {
					found = append(found, s)
				}
			}
			if len(found) == 1 {
				return found[0]
			} else if len(found) > 1 {
				return nil
			}
		}
		return nil
	}
	records = slices.Clone(records)
	slices.SortFunc(records, func(a, b model.WorkloadUnit) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	out := make([]recordMatch, 0, len(records))
	for _, w := range records {
		out = append(out, recordMatch{w, match(w)})
	}
	return out
}

// nameRecords marks the services of r that a WorkloadUnit names. The mark says
// which record it is, not that anybody declared the service. An adopted record
// goes before one that was only planned, and an older one before a newer.
func (r *roster) nameRecords(nodes []model.Node, host Host) {
	visible := map[string]bool{}
	for _, n := range nodes {
		visible[n.ID] = true
	}
	var adopted, planned []model.WorkloadUnit
	for _, w := range host.WorkloadUnits() {
		switch {
		case !visible[host.ResolveNodeID(w.Placement.NodeID)]:
		case w.Origin == model.WorkloadOriginAdopted:
			adopted = append(adopted, w)
		default:
			planned = append(planned, w)
		}
	}
	services := make([]*Service, 0, len(r.all)+len(r.absent))
	for _, list := range [][]Service{r.all, r.absent} {
		for i := range list {
			services = append(services, &list[i])
		}
	}
	r.pending, r.records = []PendingRecord{}, map[string][]string{}
	for _, m := range matchRecords(services, adopted, host.ResolveNodeID) {
		p := PendingRecord{RecordID: m.record.ID, Name: m.record.Name, NodeID: host.ResolveNodeID(m.record.Placement.NodeID), Reason: PendingNoMatch}
		if s := m.service; s != nil {
			key := LedgerKey(s.ID)
			r.records[key] = append(r.records[key], m.record.ID)
			s.WorkloadID = cmp.Or(s.WorkloadID, m.record.ID)
			s.recorded = cmp.Or(s.recorded, m.record.Name)
			if d := s.Declaration; d != nil {
				// A signature without a name of its own goes by the one in the record.
				if d.Name == s.LocalName {
					d.Name = s.recorded
				}
				continue
			}
			p.ServiceID, p.Reason = s.ID, PendingSignature
			if s.Health != HealthUnknown && !s.Up() {
				p.Reason = PendingNotRunning
			}
		}
		if !r.ledger.DecidedRecords[m.record.ID] {
			r.pending = append(r.pending, p)
		}
	}
	for _, m := range matchRecords(services, planned, host.ResolveNodeID) {
		if m.service != nil {
			m.service.WorkloadID = cmp.Or(m.service.WorkloadID, m.record.ID)
		}
	}
}

// decide notes that an operator decided about the service at key, so that the
// records which name it need no attention any more.
func (r *roster) decide(l *store.ServiceLedger, key string) {
	for _, id := range r.records[key] {
		l.DecidedRecords[id] = true
	}
}

// ErrNoRecord answers a decision about an adopted record that does not exist or
// was decided about before.
var ErrNoRecord = errors.New("no adopted record waits under this id")

// RecordNode finds the node of an adopted record that waits for an operator.
func RecordNode(host Host, recordID string) (nodeID string, ok bool) {
	for _, w := range host.WorkloadUnits() {
		if w.ID == recordID && w.Origin == model.WorkloadOriginAdopted && !host.ServiceLedger().DecidedRecords[recordID] {
			return host.ResolveNodeID(w.Placement.NodeID), true
		}
	}
	return "", false
}

// DismissRecord takes an adopted record off the list of pending ones. It is for
// one whose service cannot be retired or undeclared, because it is not there or
// was never signed.
func DismissRecord(host SignHost, recordID string) error {
	return host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		if l.DecidedRecords[recordID] {
			return ErrNoRecord
		}
		l.DecidedRecords[recordID] = true
		return nil
	})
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
		if w.Origin == model.WorkloadOriginAdopted && !ledger.DecidedRecords[w.ID] && !exists[nodeID] {
			out = append(out, PendingRecord{RecordID: w.ID, Name: w.Name, NodeID: nodeID, Reason: PendingNoMatch})
		}
	}
	return out
}
