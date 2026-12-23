package store

import (
	"errors"
	"maps"
	"strings"
	"time"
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
	// It outlives the declaration, or a service whose declaration was removed
	// would be declared again from the old record.
	Migrated map[string]string `json:"migrated,omitempty"`
}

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
	Supervisor string `json:"supervisor"`
	Origin     string `json:"origin,omitempty"`
	Enabled    string `json:"enabled,omitempty"`
	Exe        string `json:"exe,omitempty"`
	Image      string `json:"image,omitempty"`
	// Listen is null when the agent had cut the list, so that nobody takes a part
	// of the ports for all of them.
	Listen []string `json:"listen"`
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

func (l ServiceLedger) clone() ServiceLedger {
	out := ServiceLedger{
		Declarations: maps.Clone(l.Declarations),
		Baselines:    maps.Clone(l.Baselines),
		Migrated:     maps.Clone(l.Migrated),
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
// result in one write. When change or the write fails, nothing has changed.
// change runs under the lock of the store and may not call it.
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
	if committed {
		s.state = staged
	}
	return err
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

// withoutNode drops everything the ledger holds about a node.
func (l ServiceLedger) withoutNode(nodeID string) ServiceLedger {
	out := l.clone()
	maps.DeleteFunc(out.Declarations, func(_ string, d ServiceDeclaration) bool { return d.NodeID == nodeID })
	delete(out.Baselines, nodeID)
	maps.DeleteFunc(out.Migrated, func(_, key string) bool { return strings.HasPrefix(key, nodeID+"/") })
	return out
}
