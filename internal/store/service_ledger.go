package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/secret"
)

// The states of a ServiceDeclaration.
const (
	ServiceDeclared = "declared"
	ServiceRetired  = "retired"
)

// ServiceLedger is what an operator signed about the services of the nodes
// (design 35). It is the only store of that intent.
//
// A server without it drops it with its first write of the state. What comes
// back then is what Migrated records: the declarations made from WorkloadUnits,
// which that server keeps.
type ServiceLedger struct {
	// Declarations is keyed "<node>/<service>", which is the entity id of the
	// service without "service:".
	Declarations map[string]ServiceDeclaration `json:"declarations,omitempty"`
	// Baselines is keyed by node id.
	Baselines map[string]ServiceBaseline `json:"baselines,omitempty"`
	// Migrated leads from the id of a WorkloadUnit to the declaration it became.
	// An entry is never removed: without it, a service whose declaration was
	// removed would be declared again from the old record. It is empty when the
	// node of the record was deleted, for the next machine under that id is
	// another one.
	Migrated map[string]string `json:"migrated,omitempty"`
	// RecordsUntil is when the ledger began. Only a WorkloadUnit that nobody
	// touched since then becomes a declaration by itself; for a later one the
	// operator signs what the console shows.
	RecordsUntil time.Time `json:"records_until,omitzero"`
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
		Declarations: maps.Clone(l.Declarations),
		Baselines:    maps.Clone(l.Baselines),
		Migrated:     maps.Clone(l.Migrated),
		RecordsUntil: l.RecordsUntil,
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
	if out.Migrated == nil {
		out.Migrated = map[string]string{}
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

// empty reports a ledger that holds nothing but when it began.
func (l ServiceLedger) empty() bool {
	return len(l.Declarations)+len(l.Baselines)+len(l.Migrated) == 0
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

// beginServiceLedger notes when a state without a ledger got one. It is stored
// with the next write of the state, which any new record is.
func (s *Store) beginServiceLedger() {
	if s.state.ServiceLedger.RecordsUntil.IsZero() {
		s.state.ServiceLedger.RecordsUntil = time.Now().UTC()
	}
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
	for id, key := range l.Migrated {
		if service, ok := strings.CutPrefix(key, oldID+"/"); ok {
			out.Migrated[id] = newID + "/" + service
		}
	}
	return out
}

// withoutNode drops everything the ledger holds about a node. records are the
// WorkloadUnits of the node; none of them may sign for the next machine that
// enrolls under the same id.
func (l ServiceLedger) withoutNode(nodeID string, records []string) ServiceLedger {
	out := l.clone()
	maps.DeleteFunc(out.Declarations, func(_ string, d ServiceDeclaration) bool { return d.NodeID == nodeID })
	delete(out.Baselines, nodeID)
	for id, key := range l.Migrated {
		if strings.HasPrefix(key, nodeID+"/") {
			out.Migrated[id] = ""
		}
	}
	for _, id := range records {
		out.Migrated[id] = ""
	}
	return out
}
