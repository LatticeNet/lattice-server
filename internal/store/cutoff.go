package store

import (
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"

	"github.com/LatticeNet/lattice-server/internal/cutoff"
)

// Cutoff returns a copy of the stored cut-off switches.
func (s *Store) Cutoff() cutoff.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Cutoff.Clone()
}

// CutoffFleet returns the stored fleet switch, if it is on.
func (s *Store) CutoffFleet() (cutoff.Switch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Cutoff.Fleet == nil {
		return cutoff.Switch{}, false
	}
	return *s.state.Cutoff.Fleet, true
}

// CutoffNode returns the node's own stored switch, if it is on.
func (s *Store) CutoffNode(nodeID string) (cutoff.Switch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, on := s.state.Cutoff.Nodes[nodeID]
	return sw, on
}

// SetCutoff stores the switch of a node, or of the fleet when nodeID is empty;
// nil turns it off. A switch turned on holds in memory even when the write
// fails; one turned off stays on until the write succeeds.
func (s *Store) SetCutoff(nodeID string, sw *cutoff.Switch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	staged := s.state
	staged.Cutoff = s.state.Cutoff.With(nodeID, sw)
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if committed || sw != nil {
		s.state.Cutoff = staged.Cutoff
	}
	return err
}

// SetCutoffOutside notes whether the start option or the file holds the fleet
// switch on.
func (s *Store) SetCutoffOutside(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Cutoff.Outside == on {
		return nil
	}
	s.state.Cutoff.Outside = on
	return s.Save()
}

// SetLeaseHold names a switch kept outside the state that stops every lease. It
// is asked with the store's lock held, so it must not call the store.
func (s *Store) SetLeaseHold(held func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leaseHold = held
}

// leasesStoppedLocked is the last look at the switches before a lease. It
// shares the lock with SetCutoff, so no task is leased after a switch is on.
func (s *Store) leasesStoppedLocked(nodeID string) bool {
	_, own := s.state.Cutoff.Nodes[nodeID]
	return own || s.state.Cutoff.Fleet != nil || s.leaseHold != nil && s.leaseHold()
}

// boltKeyCutoff holds State.Cutoff in the meta bucket, so the offline migrate
// round trip does not lift a cut-off.
var boltKeyCutoff = []byte("cutoff")

func putBoltCutoff(tx *bolt.Tx, rec cutoff.Record) error {
	meta := tx.Bucket(boltBucketMeta)
	if rec.Fleet == nil && len(rec.Nodes) == 0 && !rec.Outside {
		return meta.Delete(boltKeyCutoff)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return meta.Put(boltKeyCutoff, raw)
}

func readBoltCutoff(tx *bolt.Tx) (cutoff.Record, error) {
	var rec cutoff.Record
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return rec, nil
	}
	raw := meta.Get(boltKeyCutoff)
	if len(raw) == 0 {
		return rec, nil
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("decode cut-off: %w", err)
	}
	return rec, nil
}
