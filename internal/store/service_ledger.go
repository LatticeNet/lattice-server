package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/LatticeNet/lattice-server/internal/secret"
)

// The states of a ServiceDeclaration.
const (
	ServiceDeclared = "declared"
	ServiceRetired  = "retired"
)

// ServiceLedger is what an operator signed about the services of the nodes
// (design 35). It is the only store of that intent.
type ServiceLedger struct {
	// Declarations is keyed "<node>/<service>", which is the entity id of the
	// service without "service:".
	Declarations map[string]ServiceDeclaration `json:"declarations,omitempty"`
	// Baselines is keyed by node id.
	Baselines map[string]ServiceBaseline `json:"baselines,omitempty"`
	// Revision counts the changes of declarations. It never goes back, so that
	// what was shown before a change cannot be taken for what is there after it.
	Revision int64 `json:"revision,omitempty"`
	// Undeclared holds, by the key of a removed declaration, the revision at which
	// it was removed.
	Undeclared map[string]int64 `json:"undeclared,omitempty"`
	// DecidedRecords holds the ids of the adopted WorkloadUnits about whose service
	// an operator decided. An entry is never removed.
	DecidedRecords map[string]bool `json:"decided_records,omitempty"`
}

// Put stores a declaration under the next revision.
func (l *ServiceLedger) Put(d ServiceDeclaration) ServiceDeclaration {
	l.Revision++
	d.Revision = l.Revision
	l.Declarations[d.Key()] = d
	delete(l.Undeclared, d.Key())
	return d
}

// Remove takes a declaration away.
func (l *ServiceLedger) Remove(key string) {
	l.Revision++
	delete(l.Declarations, key)
	l.Undeclared[key] = l.Revision
}

// ErrServiceLedgerDurabilityDegraded means that a change of the ledger is stored
// and in effect, and that the sync of its directory failed. Callers treat it as
// stored: a retry would sign a second time.
var ErrServiceLedgerDurabilityDegraded = errors.New("service ledger committed with degraded durability")

// ServiceDeclaration says what one service of a node should look like, or that
// it should be gone.
type ServiceDeclaration struct {
	NodeID   string          `json:"node_id"`
	Service  string          `json:"service"` // "systemd/nginx.service", "compose/shop/web"
	Name     string          `json:"name"`
	Note     string          `json:"note,omitempty"`
	State    string          `json:"state"`
	Version  int64           `json:"version"`
	Revision int64           `json:"revision"` // of the ledger; unlike Version it never repeats
	SignedBy string          `json:"signed_by"`
	SignedAt time.Time       `json:"signed_at"`
	Snapshot ServiceSnapshot `json:"snapshot"`
}

// Key is where the declaration is kept in ServiceLedger.Declarations.
func (d ServiceDeclaration) Key() string { return d.NodeID + "/" + d.Service }

// ServiceSnapshot is what was observed when the declaration was signed. The
// values come from the server's own facts, never from a client.
type ServiceSnapshot struct {
	Supervisor string   `json:"supervisor"`
	Origin     string   `json:"origin,omitempty"`
	Enabled    string   `json:"enabled,omitempty"`
	Exe        string   `json:"exe,omitempty"`
	Image      string   `json:"image,omitempty"`
	Listen     []string `json:"listen"`
}

// ServiceBaseline says that an operator signed everything a node ran.
type ServiceBaseline struct {
	NodeID   string    `json:"node_id"`
	SignedBy string    `json:"signed_by"`
	SignedAt time.Time `json:"signed_at"`
	// SystemListen holds, by service, where the parts of the operating system
	// listened beyond loopback. They get no declaration, and without this list
	// each of them would be news a minute after the signature.
	SystemListen map[string][]string `json:"system_listen,omitempty"`
}

// clone copies the ledger with everything in it, so that a change which is
// refused half-way leaves nothing behind in the one that is in use.
func (l ServiceLedger) clone() ServiceLedger {
	out := ServiceLedger{
		Declarations:   maps.Clone(l.Declarations),
		Baselines:      maps.Clone(l.Baselines),
		Revision:       l.Revision,
		Undeclared:     maps.Clone(l.Undeclared),
		DecidedRecords: maps.Clone(l.DecidedRecords),
	}
	for key, d := range out.Declarations {
		d.Snapshot.Listen = slices.Clone(d.Snapshot.Listen)
		out.Declarations[key] = d
	}
	for nodeID, b := range out.Baselines {
		b.SystemListen = maps.Clone(b.SystemListen)
		for service, ports := range b.SystemListen {
			b.SystemListen[service] = slices.Clone(ports)
		}
		out.Baselines[nodeID] = b
	}
	if out.Declarations == nil {
		out.Declarations = map[string]ServiceDeclaration{}
	}
	if out.Baselines == nil {
		out.Baselines = map[string]ServiceBaseline{}
	}
	if out.Undeclared == nil {
		out.Undeclared = map[string]int64{}
	}
	if out.DecidedRecords == nil {
		out.DecidedRecords = map[string]bool{}
	}
	return out
}

// ServiceLedger returns the ledger for reading. Its maps are shared: every
// change replaces them, so what was returned never changes and must not be
// written to.
func (s *Store) ServiceLedger() ServiceLedger {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.ServiceLedger
}

// UpdateServiceLedger applies change to a copy of the ledger and stores the
// result in one write. When change or the write fails, nothing has changed,
// except with ErrServiceLedgerDurabilityDegraded: then everything has. change
// runs under the lock of the store and may not call it.
func (s *Store) UpdateServiceLedger(change func(*ServiceLedger) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.state.ServiceLedger.clone()
	if err := change(&next); err != nil {
		return err
	}
	for _, d := range next.Declarations {
		if _, ok := s.state.Nodes[d.NodeID]; !ok {
			return errors.New("node not found")
		}
	}
	for nodeID := range next.Baselines {
		if _, ok := s.state.Nodes[nodeID]; !ok {
			return errors.New("node not found")
		}
	}
	staged := s.state
	staged.ServiceLedger = next
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed {
		return err
	}
	s.state = staged
	if err != nil {
		return fmt.Errorf("%w: %v", ErrServiceLedgerDurabilityDegraded, err)
	}
	return nil
}

func (l ServiceLedger) empty() bool {
	return len(l.Declarations)+len(l.Baselines)+len(l.Undeclared)+len(l.DecidedRecords) == 0 && l.Revision == 0
}

// sealServiceLedger encrypts the ledger as a whole. It says where every service
// of the fleet listens, and carries the operator's notes.
func sealServiceLedger(l ServiceLedger, c secret.Cipher) (string, error) {
	raw, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("encode service ledger: %w", err)
	}
	sealed, err := c.Encrypt(string(raw))
	if err != nil {
		return "", fmt.Errorf("encrypt service ledger: %w", err)
	}
	return sealed, nil
}

func openServiceLedger(sealed string, c secret.Cipher) (ServiceLedger, error) {
	raw, err := c.Decrypt(sealed)
	if err != nil {
		return ServiceLedger{}, fmt.Errorf("decrypt service ledger: %w", err)
	}
	var l ServiceLedger
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		return ServiceLedger{}, fmt.Errorf("decode service ledger: %w", err)
	}
	return l, nil
}

// rekeyNode moves everything the ledger holds about a node to its new id.
func (l ServiceLedger) rekeyNode(oldID, newID string) ServiceLedger {
	out := l.clone()
	for key, d := range l.Declarations {
		if d.NodeID == oldID {
			delete(out.Declarations, key)
			d.NodeID = newID
			out.Declarations[d.Key()] = d
		}
	}
	if b, ok := out.Baselines[oldID]; ok {
		delete(out.Baselines, oldID)
		b.NodeID = newID
		out.Baselines[newID] = b
	}
	for key, revision := range l.Undeclared {
		if service, ok := strings.CutPrefix(key, oldID+"/"); ok {
			delete(out.Undeclared, key)
			out.Undeclared[newID+"/"+service] = revision
		}
	}
	return out
}

// settleServiceLedger makes the ledger follow what happened to its nodes under a
// server that only carried it along: a node can have a new id or be deleted. A
// node that is not there would make every later change fail.
func (s *Store) settleServiceLedger() {
	l := s.state.ServiceLedger
	nodes := map[string]bool{}
	for _, d := range l.Declarations {
		nodes[d.NodeID] = true
	}
	for nodeID := range l.Baselines {
		nodes[nodeID] = true
	}
	for key := range l.Undeclared {
		nodeID, _, _ := strings.Cut(key, "/")
		nodes[nodeID] = true
	}
	for nodeID := range nodes {
		if _, ok := s.state.Nodes[nodeID]; ok {
			continue
		}
		if current := s.resolveNodeIDLocked(nodeID); current != nodeID {
			l = l.rekeyNode(nodeID, current)
		} else {
			l = l.withoutNode(nodeID)
		}
	}
	s.state.ServiceLedger = l
}

// withoutNode drops everything the ledger holds about a node.
func (l ServiceLedger) withoutNode(nodeID string) ServiceLedger {
	out := l.clone()
	maps.DeleteFunc(out.Declarations, func(_ string, d ServiceDeclaration) bool { return d.NodeID == nodeID })
	delete(out.Baselines, nodeID)
	maps.DeleteFunc(out.Undeclared, func(key string, _ int64) bool { return strings.HasPrefix(key, nodeID+"/") })
	return out
}

// The meta keys keep the ledger through the offline migrate round trip, under
// the names of the state file. The release before the ledger writes them too.
var (
	boltKeyServiceLedger       = []byte("service_ledger")
	boltKeyServiceLedgerSealed = []byte("service_ledger_sealed")
)

func putBoltServiceLedger(tx *bolt.Tx, st State) error {
	meta := tx.Bucket(boltBucketMeta)
	put := func(key []byte, value any, empty bool) error {
		if empty {
			return meta.Delete(key)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key, err)
		}
		return meta.Put(key, raw)
	}
	if err := put(boltKeyServiceLedger, st.ServiceLedger, st.ServiceLedger.empty()); err != nil {
		return err
	}
	return put(boltKeyServiceLedgerSealed, st.SealedServiceLedger, st.SealedServiceLedger == "")
}

func readBoltServiceLedger(tx *bolt.Tx, st *State) error {
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return nil
	}
	for key, into := range map[string]any{string(boltKeyServiceLedger): &st.ServiceLedger, string(boltKeyServiceLedgerSealed): &st.SealedServiceLedger} {
		raw := meta.Get([]byte(key))
		if raw == nil {
			continue
		}
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("decode %s: %w", key, err)
		}
	}
	return nil
}
