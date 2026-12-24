package services

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// MaxSigned bounds one request to sign services.
const MaxSigned = 500

// Why a signature was refused, beside the reasons of the evidence (ReasonNodeSilent
// and so on). The console translates the codes, so they are wire values.
const (
	RefusedForbidden   = "forbidden"
	RefusedNotFound    = "not_found"
	RefusedRepeated    = "repeated"
	RefusedChanged     = "changed"      // the service or its declaration is not what was shown
	RefusedJob         = "packaged_job" // listed only while it works, see isJob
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

// SignResult answers one SignItem. When it is refused because something else
// would be signed than what was shown, it carries that.
type SignResult struct {
	ID           string       `json:"id"`
	NodeID       string       `json:"-"`
	Status       int          `json:"status"`
	Error        string       `json:"error,omitempty"`
	Declaration  *Declaration `json:"declaration,omitempty"`
	ObservedHash string       `json:"observed_hash,omitempty"`
	Proposed     *Proposal    `json:"proposed,omitempty"`
}

func (r *SignResult) refuse(status int, code string) { r.Status, r.Error = status, code }

// view is a declaration as the signer may see it.
func (by Signer) view(d store.ServiceDeclaration) *Declaration {
	v := viewOf(d)
	if !by.MayRead(d.NodeID) {
		v.Snapshot = nil
	}
	return v
}

// SplitID takes the id of a service apart.
func SplitID(id string) (nodeID, service string, ok bool) {
	rest, isService := strings.CutPrefix(id, EntityKind+":")
	nodeID, service, ok = strings.Cut(rest, "/")
	return nodeID, service, isService && ok && nodeID != "" && service != ""
}

// Declare signs services as they run now. Each item is signed or refused on its
// own, and all that are signed are stored in one write. name applies to a single
// item. A nil name or note keeps what an earlier declaration says, and a service
// that nobody named there is called what its adopted record calls it.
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
	nodes := visibleNodes(host, func(nodeID string) bool { return wanted[nodeID] })
	r, err := read(ctx, host, nodes)
	if err != nil {
		return nil, err
	}
	withheld := ListsOf(nodes, r.snap).withheld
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
			if withheld[res.NodeID] {
				res.refuse(http.StatusConflict, ReasonWithheld)
				continue
			}
			if s == nil {
				res.refuse(http.StatusNotFound, RefusedNotFound)
				continue
			}
			if reason := s.refusal(*l); reason != "" {
				res.refuse(http.StatusConflict, reason)
				continue
			}
			// Against the declaration as it is now: one that was retired or signed
			// since the answer was shown is not replaced unseen.
			proposal := s.propose(*l)
			if hash := proposal.hash(); hash != items[i].ObservedHash {
				res.refuse(http.StatusConflict, RefusedChanged)
				if by.MayRead(s.NodeID) {
					res.ObservedHash, res.Proposed = hash, &proposal
				}
				continue
			}
			res.Declaration = by.view(sign(l, s, proposal.ServiceSnapshot, name, note, by.Name, by.Now))
			r.decide(l, LedgerKey(s.ID))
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
	if d.Name == s.LocalName {
		d.Name = "" // nobody chose it
	}
	if name != nil {
		d.Name = *name
	}
	if note != nil {
		d.Note = *note
	}
	d.Name = cmp.Or(d.Name, s.recorded, s.LocalName)
	return l.Put(d)
}

// ErrNotDeclared answers a change of a declaration that does not exist.
var ErrNotDeclared = errors.New("the service is not declared")

// Retire says that a declared service should be gone. It needs no evidence, for
// the service may be gone already.
func Retire(ctx context.Context, host SignHost, by Signer, id, note string) (*Declaration, error) {
	r, err := readNodeOf(ctx, host, id)
	if err != nil {
		return nil, err
	}
	var out *Declaration
	err = host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		d, ok := l.Declarations[LedgerKey(id)]
		if !ok {
			return ErrNotDeclared
		}
		d.State, d.Note, d.Version, d.SignedBy, d.SignedAt = store.ServiceRetired, note, d.Version+1, by.Name, by.Now
		out = by.view(l.Put(d))
		r.decide(l, LedgerKey(id))
		return nil
	})
	return out, err
}

func readNodeOf(ctx context.Context, host Host, id string) (roster, error) {
	of, _, _ := SplitID(id)
	return read(ctx, host, visibleNodes(host, func(nodeID string) bool { return nodeID == of }))
}

// Undeclare removes a declaration.
func Undeclare(ctx context.Context, host SignHost, id string) error {
	r, err := readNodeOf(ctx, host, id)
	if err != nil {
		return err
	}
	return host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		if _, ok := l.Declarations[LedgerKey(id)]; !ok {
			return ErrNotDeclared
		}
		l.Remove(LedgerKey(id))
		r.decide(l, LedgerKey(id))
		return nil
	})
}

// Baseline is the state of the baseline of one node, and what a signature would
// accept now.
type Baseline struct {
	NodeID   string     `json:"node_id"`
	NodeName string     `json:"node_name"`
	SignedBy string     `json:"signed_by,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
	// Hash names everything a signature would cover. Without it, Reason says why
	// nothing can be signed.
	Hash   string `json:"hash,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Services counts what would be declared.
	Services int `json:"services"`
	// Reactivates names the services among them that are retired now.
	Reactivates []string `json:"reactivates,omitempty"`
	// LeftOut names the services that would not be covered.
	LeftOut []LeftOut `json:"left_out,omitempty"`
}

// LeftOut is a service whose ports are not known, now or yet, or that does not
// run. A baseline that covered it would say that they are known. What the present
// baseline says about it stays.
type LeftOut struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// What a baseline does with the declaration of one service.
const (
	ActionSign       = "sign"       // there is none
	ActionRenew      = "renew"      // it differs from what runs
	ActionKeep       = "keep"       // it says what runs
	ActionReactivate = "reactivate" // it says that the service should be gone
)

// BaselineItem is one service that a baseline declares. ObservedHash is that of
// its Proposal, and with it stands for the declaration that is replaced.
type BaselineItem struct {
	ID           string `json:"id"`
	ObservedHash string `json:"observed_hash"`
	Action       string `json:"action"`

	service  *Service
	snapshot store.ServiceSnapshot
}

// BaselineOffer is what a signature of a baseline covers.
type BaselineOffer struct {
	Hash     string         `json:"hash"`
	Services []BaselineItem `json:"services"`
	// SystemListen is where the parts of the system listen beyond loopback.
	SystemListen map[string][]string `json:"system_listen"`
	LeftOut      []LeftOut           `json:"left_out"`
}

func baselinesOf(nodes []model.Node, r roster) []Baseline {
	out := make([]Baseline, 0, len(nodes))
	byNode := map[string][]*Service{}
	for i := range r.all {
		byNode[r.all[i].NodeID] = append(byNode[r.all[i].NodeID], &r.all[i])
	}
	lists := ListsOf(nodes, r.snap)
	for _, n := range nodes {
		b := Baseline{NodeID: n.ID, NodeName: n.EffectiveDisplayName()}
		if signed, ok := r.ledger.Baselines[n.ID]; ok {
			b.SignedBy, b.SignedAt = signed.SignedBy, &signed.SignedAt
		}
		offer, reason := offerOf(n.ID, byNode[n.ID], lists, r.ledger)
		b.Hash, b.Reason, b.Services, b.LeftOut = offer.Hash, reason, len(offer.Services), offer.LeftOut
		for _, item := range offer.Services {
			if item.Action == ActionReactivate {
				b.Reactivates = append(b.Reactivates, item.ID)
			}
		}
		out = append(out, b)
	}
	return out
}

// offerOf gathers what runs on one node. A baseline says that nothing else runs,
// so it takes both lists, current and whole.
func offerOf(nodeID string, all []*Service, lists Lists, ledger store.ServiceLedger) (BaselineOffer, string) {
	for _, source := range []string{SourceUnits, SourceContainers} {
		if _, reason := lists.source(nodeID, source); reason != "" {
			return BaselineOffer{}, reason
		}
	}
	if len(all) > 0 && !slices.ContainsFunc(all, func(s *Service) bool { return s.twice }) {
		return BaselineOffer{}, ReasonStarting // the first report, or the first after a silence
	}
	offer := BaselineOffer{Services: []BaselineItem{}, SystemListen: map[string][]string{}, LeftOut: []LeftOut{}}
	signed := ledger.Baselines[nodeID].SystemListen
	leaveOut := func(s *Service, reason string) {
		offer.LeftOut = append(offer.LeftOut, LeftOut{s.ID, reason})
		// What the baseline says about it now stays.
		if open := signed[s.localKey()]; len(open) > 0 {
			offer.SystemListen[s.localKey()] = open
		}
	}
	for _, s := range all {
		switch {
		case s.gap != "":
			leaveOut(s, s.gap)
		case !s.isJob() && s.starting(slices.Concat(declaredPorts(ledger, s), signed[s.localKey()])):
			leaveOut(s, ReasonStarting)
		case !s.isJob() && !s.Up() && (!s.System || s.Enabled == unitEnabled):
			// Its ports are news when it starts, unless a declaration names them. A part
			// of the system that is not enabled is not expected to start.
			if _, declared := ledger.Declarations[LedgerKey(s.ID)]; !declared {
				leaveOut(s, ReasonNotRunning)
			}
		case s.System || s.isJob():
			listen, _ := s.signs(signed[s.localKey()])
			if open := beyondLoopback(listen); len(open) > 0 {
				offer.SystemListen[s.localKey()] = open
			}
		case s.Up():
			p := s.propose(ledger)
			item := BaselineItem{ID: s.ID, ObservedHash: p.hash(), Action: ActionSign, service: s, snapshot: p.ServiceSnapshot}
			if d, ok := ledger.Declarations[LedgerKey(s.ID)]; ok {
				switch {
				case d.State == store.ServiceRetired:
					item.Action = ActionReactivate
				case hashOf(d.Snapshot) == hashOf(p.ServiceSnapshot):
					item.Action = ActionKeep
				default:
					item.Action = ActionRenew
				}
			}
			offer.Services = append(offer.Services, item)
		}
	}
	// The entry of a part that is not listed now stays, however long that lasts: a
	// renewal takes nothing away that the operator cannot see. systemd, for one, is
	// not listed while the service it started has its only socket. Whoever wants to
	// drop such an entry removes the baseline and signs a new one.
	listed := map[string]bool{}
	for _, s := range all {
		listed[s.localKey()] = true
	}
	for _, key := range slices.Sorted(maps.Keys(signed)) {
		if !listed[key] {
			offer.SystemListen[key] = signed[key]
			offer.LeftOut = append(offer.LeftOut, LeftOut{EntityKind + ":" + nodeID + "/" + key, ReasonNotListedNow})
		}
	}
	offer.Hash = hashOf([]any{offer.Services, offer.SystemListen, offer.LeftOut})
	return offer, ""
}

// SignBaseline declares everything the node runs apart from parts of the system
// and remembers where those listen. When a signature would do something else than
// what hash names, it returns the refusal and, when evidence allows, the new
// offer.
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
	lists := ListsOf(nodes, r.snap)
	err = host.UpdateServiceLedger(func(l *store.ServiceLedger) error {
		signed = nil
		// Against the declarations as they are now, not as they were read.
		if offer, refused = offerOf(nodeID, all, lists, *l); refused == "" && offer.Hash != hash {
			refused = RefusedChanged
		}
		if refused != "" {
			return errNothingSigned
		}
		for _, item := range offer.Services {
			r.decide(l, LedgerKey(item.ID))
			if item.Action != ActionKeep {
				signed = append(signed, sign(l, item.service, item.snapshot, nil, nil, by.Name, by.Now))
			}
		}
		l.Baselines[nodeID] = store.ServiceBaseline{NodeID: nodeID, SignedBy: by.Name, SignedAt: by.Now, SystemListen: offer.SystemListen}
		return nil
	})
	if errors.Is(err, errNothingSigned) {
		err = nil
	}
	return signed, offer, refused, err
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
