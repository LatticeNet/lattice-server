package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// MaxSigned bounds one request to sign services.
const MaxSigned = 500

// Why a signature was refused. The console translates the codes, so they are
// wire values.
const (
	RefusedForbidden   = "forbidden"
	RefusedNotFound    = "not_found"
	RefusedRepeated    = "repeated"
	RefusedChanged     = "changed"             // something else runs than what was shown
	RefusedNoEvidence  = "no_current_evidence" // stale, or never reported
	RefusedCut         = "list_cut"            // the node runs more than an agent reports
	RefusedJob         = "packaged_job"        // listed only while it works, see isJob
	RefusedNotDeclared = "not_declared"
)

// SignHost is what signing needs from the server.
type SignHost interface {
	Host
	UpdateServiceLedger(change func(*store.ServiceLedger) error) error
}

// Signer is who signs, and on which nodes.
type Signer struct {
	Name string
	// May reports whether the signer may sign on a node, and MayRead whether the
	// signer may see what runs there.
	May, MayRead func(nodeID string) bool
	Now          time.Time
}

// SignItem names a service and what the signer saw of it.
type SignItem struct {
	ID           string `json:"id"`
	ObservedHash string `json:"observed_hash"`
}

// SignResult answers one SignItem. When something else runs than what was shown,
// it carries what runs now.
type SignResult struct {
	ID           string                 `json:"id"`
	NodeID       string                 `json:"-"`
	Status       int                    `json:"status"`
	Error        string                 `json:"error,omitempty"`
	Declaration  *Declaration           `json:"declaration,omitempty"`
	ObservedHash string                 `json:"observed_hash,omitempty"`
	Observed     *store.ServiceSnapshot `json:"observed,omitempty"`
}

func (r *SignResult) refuse(status int, code string) { r.Status, r.Error = status, code }

// SplitID takes the id of a service apart.
func SplitID(id string) (nodeID, service string, ok bool) {
	rest, isService := strings.CutPrefix(id, EntityKind+":")
	nodeID, service, ok = strings.Cut(rest, "/")
	return nodeID, service, isService && ok && nodeID != "" && service != ""
}

// Declare signs services as they run now. Each item is signed or refused on its
// own, and all that are signed are stored in one write. name applies to a single
// item. A nil name or note keeps what an earlier declaration says.
func Declare(ctx context.Context, host SignHost, by Signer, items []SignItem, name, note *string) ([]SignResult, error) {
	results := make([]SignResult, len(items))
	wanted, seen := map[string]bool{}, map[string]bool{}
	for i, item := range items {
		r := &results[i]
		r.ID = item.ID
		nodeID, _, ok := SplitID(item.ID)
		r.NodeID = nodeID
		switch {
		case !ok:
			r.NodeID = ""
			r.refuse(http.StatusNotFound, RefusedNotFound)
		case !by.May(nodeID):
			r.refuse(http.StatusForbidden, RefusedForbidden)
		case seen[item.ID]:
			r.refuse(http.StatusBadRequest, RefusedRepeated)
		default:
			wanted[nodeID] = true
		}
		seen[item.ID] = true
	}
	r, err := read(ctx, host, visibleNodes(host, func(nodeID string) bool { return wanted[nodeID] }))
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*Service, len(r.all))
	for i := range r.all {
		byID[r.all[i].ID] = &r.all[i]
	}
	err = host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		signed := false
		for i := range results {
			res := &results[i]
			if res.Status != 0 {
				continue
			}
			s := byID[res.ID]
			if s == nil {
				res.refuse(http.StatusNotFound, RefusedNotFound)
				continue
			}
			snapshot, ok := s.snapshot()
			if !ok {
				res.refuse(http.StatusConflict, RefusedNoEvidence)
				continue
			}
			if hash := snapshotHash(snapshot); hash != items[i].ObservedHash {
				res.refuse(http.StatusConflict, RefusedChanged)
				if by.MayRead(s.NodeID) {
					res.ObservedHash, res.Observed = hash, &snapshot
				}
				continue
			}
			if s.isJob() {
				res.refuse(http.StatusConflict, RefusedJob)
				continue
			}
			res.Declaration = viewOf(sign(l, s, snapshot, name, note, by.Name, by.Now))
			res.Status, signed = http.StatusOK, true
		}
		if !signed {
			return errNothingSigned
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNothingSigned) {
		return nil, fmt.Errorf("sign services: %w", err)
	}
	return results, nil
}

// errNothingSigned keeps a request that changes nothing from writing the state.
var errNothingSigned = errors.New("nothing was signed")

func sign(l *store.ServiceLedger, s *Service, snapshot store.ServiceSnapshot, name, note *string, by string, now time.Time) store.ServiceDeclaration {
	key := LedgerKey(s.ID)
	prior := l.Declarations[key]
	d := store.ServiceDeclaration{
		NodeID: s.NodeID, Service: s.localKey(), Name: prior.Name, Note: prior.Note, State: store.ServiceDeclared,
		Version: prior.Version + 1, SignedBy: by, SignedAt: now, Snapshot: snapshot,
	}
	if prior.State == store.ServiceRetired {
		d.Note = "" // it says why the service had to go
	}
	if name != nil {
		d.Name = *name
	}
	if note != nil {
		d.Note = *note
	}
	if d.Name == "" {
		d.Name = s.LocalName
	}
	l.Declarations[key] = d
	return d
}

// ErrNotDeclared answers a change of a declaration that does not exist.
var ErrNotDeclared = errors.New("the service is not declared")

// Retire says that a declared service should be gone. It needs no evidence, for
// the service may be gone already.
func Retire(host SignHost, by Signer, id, note string) (*Declaration, error) {
	var out *Declaration
	err := host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		d, ok := l.Declarations[LedgerKey(id)]
		if !ok {
			return ErrNotDeclared
		}
		d.State, d.Note, d.Version, d.SignedBy, d.SignedAt = store.ServiceRetired, note, d.Version+1, by.Name, by.Now
		l.Declarations[LedgerKey(id)] = d
		out = viewOf(d)
		return nil
	})
	return out, err
}

// Undeclare removes a declaration.
func Undeclare(host SignHost, id string) error {
	return host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		if _, ok := l.Declarations[LedgerKey(id)]; !ok {
			return ErrNotDeclared
		}
		delete(l.Declarations, LedgerKey(id))
		return nil
	})
}

// Adopt declares the service that a WorkloadUnit names, at the request of an
// operator who is looking at it. It reports false when the record stays pending.
func Adopt(ctx context.Context, host SignHost, by Signer, record model.WorkloadUnit) (store.ServiceDeclaration, bool, error) {
	nodeID := host.ResolveNodeID(record.Placement.NodeID)
	nodes := visibleNodes(host, func(id string) bool { return id == nodeID })
	r, err := read(ctx, host, nodes)
	if err != nil {
		return store.ServiceDeclaration{}, false, err
	}
	// The record may have become a declaration that was removed since.
	ledger := r.ledger
	ledger.Migrated = map[string]string{}
	matches := matchRecords(nodes, r.snap, r.all, ledger, []model.WorkloadUnit{record}, host.ResolveNodeID)
	if len(matches) == 0 || matches[0].service == nil || matches[0].service.isJob() {
		return store.ServiceDeclaration{}, false, nil
	}
	s := matches[0].service
	snapshot, ok := s.snapshot()
	if !ok {
		return store.ServiceDeclaration{}, false, nil
	}
	var signed []store.ServiceDeclaration
	err = host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		delete(l.Migrated, record.ID)
		signed = Migrate(l, []Migrated{{WorkloadID: record.ID, Service: *s, Name: record.Name, Snapshot: snapshot}}, by.Name, by.Now)
		return nil
	})
	if err != nil || len(signed) == 0 {
		return store.ServiceDeclaration{}, false, err
	}
	return signed[0], true, nil
}

// Baseline is the state of the baseline of one node, and what a signature would
// accept now.
type Baseline struct {
	NodeID   string     `json:"node_id"`
	NodeName string     `json:"node_name"`
	SignedBy string     `json:"signed_by,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
	// Hash names everything the node runs now. Without it, Reason says why
	// nothing can be signed.
	Hash   string `json:"hash,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Services counts what would be declared.
	Services int `json:"services"`
}

// BaselineOffer is what a signature of a baseline covers.
type BaselineOffer struct {
	Hash     string     `json:"hash"`
	Services []SignItem `json:"services"`
	// SystemListen is where the parts of the system listen beyond loopback.
	SystemListen map[string][]string `json:"system_listen"`

	signed []*Service
}

func baselinesOf(nodes []model.Node, r roster) []Baseline {
	out := make([]Baseline, 0, len(nodes))
	byNode := map[string][]*Service{}
	for i := range r.all {
		byNode[r.all[i].NodeID] = append(byNode[r.all[i].NodeID], &r.all[i])
	}
	coverage := coverageByNode(nodes, r.snap)
	for _, n := range nodes {
		b := Baseline{NodeID: n.ID, NodeName: n.EffectiveDisplayName()}
		if signed, ok := r.ledger.Baselines[n.ID]; ok {
			b.SignedBy, b.SignedAt = signed.SignedBy, &signed.SignedAt
		}
		offer, reason := offerOf(byNode[n.ID], coverage[n.ID])
		b.Hash, b.Reason, b.Services = offer.Hash, reason, len(offer.Services)
		out = append(out, b)
	}
	return out
}

func coverageByNode(nodes []model.Node, snap graph.NodeSnapshot) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, c := range CoverageOf(nodes, snap) {
		if out[c.NodeID] == nil {
			out[c.NodeID] = map[string]string{}
		}
		out[c.NodeID][c.Source] = c.Status
	}
	return out
}

// offerOf gathers what runs on one node. A baseline says that nothing else runs,
// so it takes both lists, current and whole.
func offerOf(all []*Service, coverage map[string]string) (BaselineOffer, string) {
	for _, source := range []string{SourceUnits, SourceContainers} {
		switch coverage[source] {
		case CoverageFresh:
		case CoveragePartial:
			return BaselineOffer{}, RefusedCut
		default:
			return BaselineOffer{}, RefusedNoEvidence
		}
	}
	offer := BaselineOffer{Services: []SignItem{}, SystemListen: map[string][]string{}}
	for _, s := range all {
		snapshot, ok := s.snapshot()
		if !ok {
			continue // on a current list, in a state nobody here knows
		}
		switch {
		case s.System || s.isJob():
			if open := beyondLoopback(snapshot.Listen); len(open) > 0 {
				offer.SystemListen[s.localKey()] = open
			}
		case s.Up():
			offer.Services = append(offer.Services, SignItem{s.ID, snapshotHash(snapshot)})
			offer.signed = append(offer.signed, s)
		}
	}
	offer.Hash = hashOf([]any{offer.Services, offer.SystemListen})
	return offer, ""
}

// SignBaseline declares everything the node runs apart from parts of the system
// and remembers where those listen. When something else runs than what hash
// names, it returns the refusal and, when evidence allows, the new offer.
func SignBaseline(ctx context.Context, host SignHost, by Signer, nodeID, hash string) (signed []store.ServiceDeclaration, offer BaselineOffer, refused string, err error) {
	nodes := visibleNodes(host, func(id string) bool { return id == nodeID })
	r, err := read(ctx, host, nodes)
	if err != nil {
		return nil, offer, "", err
	}
	all := make([]*Service, len(r.all))
	for i := range r.all {
		all[i] = &r.all[i]
	}
	offer, refused = offerOf(all, coverageByNode(nodes, r.snap)[nodeID])
	if refused == "" && offer.Hash != hash {
		refused = RefusedChanged
	}
	if refused != "" {
		return nil, offer, refused, nil
	}
	err = host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		signed = nil
		for i, s := range offer.signed {
			d, ok := l.Declarations[LedgerKey(s.ID)]
			if ok && d.State == store.ServiceDeclared && snapshotHash(d.Snapshot) == offer.Services[i].ObservedHash {
				continue // signed as it runs
			}
			snapshot, _ := s.snapshot()
			signed = append(signed, sign(l, s, snapshot, nil, nil, by.Name, by.Now))
		}
		l.Baselines[nodeID] = store.ServiceBaseline{NodeID: nodeID, SignedBy: by.Name, SignedAt: by.Now, SystemListen: offer.SystemListen}
		return nil
	})
	return signed, offer, "", err
}

// ErrNoBaseline answers the removal of a baseline that does not exist.
var ErrNoBaseline = errors.New("the node has no baseline")

// RemoveBaseline stops the watch for new listeners on a node. The declarations
// stay.
func RemoveBaseline(host SignHost, nodeID string) error {
	return host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		if _, ok := l.Baselines[nodeID]; !ok {
			return ErrNoBaseline
		}
		delete(l.Baselines, nodeID)
		return nil
	})
}
