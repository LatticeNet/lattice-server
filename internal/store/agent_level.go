package store

import (
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// SetNodeAgentLevel stores a node's cleaned level report and forgets what the
// node withholds now. It writes only on a change.
func (s *Store) SetNodeAgentLevel(nodeID string, report model.AgentLevelReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok || !agentlevel.Changed(n, report) {
		return nil
	}
	n = agentlevel.Apply(n, report)
	s.state.Nodes[nodeID] = n
	if agentlevel.Withholds(n, model.AgentWithheldAddresses) && s.state.Beacon != nil {
		delete(s.state.Beacon.Egress, nodeID)
	}
	return s.Save()
}

// AcceptedAgentLevel is what the operator last accepted that the node
// withholds. Without a record, that is nothing.
func (s *Store) AcceptedAgentLevel(nodeID string) (agentlevel.Accepted, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accepted, ok := s.state.AcceptedAgentLevels[nodeID]
	return accepted, ok
}

// AcceptAgentLevel records what the operator accepts.
func (s *Store) AcceptAgentLevel(nodeID string, accepted agentlevel.Accepted) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior, had := s.state.AcceptedAgentLevels[nodeID]
	if s.state.AcceptedAgentLevels == nil {
		s.state.AcceptedAgentLevels = map[string]agentlevel.Accepted{}
	}
	s.state.AcceptedAgentLevels[nodeID] = accepted
	err := s.Save()
	if err != nil {
		delete(s.state.AcceptedAgentLevels, nodeID)
		if had {
			s.state.AcceptedAgentLevels[nodeID] = prior
		}
	}
	return err
}

// boltKeyAcceptedAgentLevels holds State.AcceptedAgentLevels in the meta
// bucket for the offline migrate round trip.
var boltKeyAcceptedAgentLevels = []byte("accepted_agent_levels")

func putBoltAcceptedAgentLevels(tx *bolt.Tx, accepted map[string]agentlevel.Accepted) error {
	meta := tx.Bucket(boltBucketMeta)
	if len(accepted) == 0 {
		return meta.Delete(boltKeyAcceptedAgentLevels)
	}
	raw, err := json.Marshal(accepted)
	if err != nil {
		return err
	}
	return meta.Put(boltKeyAcceptedAgentLevels, raw)
}

func readBoltAcceptedAgentLevels(tx *bolt.Tx) (map[string]agentlevel.Accepted, error) {
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return nil, nil
	}
	raw := meta.Get(boltKeyAcceptedAgentLevels)
	if len(raw) == 0 {
		return nil, nil
	}
	var accepted map[string]agentlevel.Accepted
	if err := json.Unmarshal(raw, &accepted); err != nil {
		return nil, fmt.Errorf("decode accepted agent levels: %w", err)
	}
	return accepted, nil
}
