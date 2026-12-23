package store

import (
	"encoding/json"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// SetNodeAgentLevel stores a node's cleaned level report, received at at, and
// forgets what the node withholds now. It writes only on a change.
func (s *Store) SetNodeAgentLevel(nodeID string, report model.AgentLevelReport, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.Nodes[nodeID]
	if !ok || !agentlevel.Changed(n, report) {
		return nil
	}
	prior := n
	n = agentlevel.Apply(n, report)
	s.state.Nodes[nodeID] = n
	if again := agentlevel.Began(prior, n, s.state.ReportedAgain[nodeID], at); len(again) > 0 {
		if s.state.ReportedAgain == nil {
			s.state.ReportedAgain = map[string]agentlevel.Again{}
		}
		s.state.ReportedAgain[nodeID] = again
	}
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

// The meta bucket holds State.AcceptedAgentLevels and State.ReportedAgain for
// the offline migrate round trip.
var (
	boltKeyAcceptedAgentLevels = []byte("accepted_agent_levels")
	boltKeyReportedAgain       = []byte("reported_again")
)

func putBoltNodeMap[T any](tx *bolt.Tx, key []byte, byNode map[string]T) error {
	meta := tx.Bucket(boltBucketMeta)
	if len(byNode) == 0 {
		return meta.Delete(key)
	}
	raw, err := json.Marshal(byNode)
	if err != nil {
		return err
	}
	return meta.Put(key, raw)
}

func readBoltNodeMap[T any](tx *bolt.Tx, key []byte) (map[string]T, error) {
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return nil, nil
	}
	raw := meta.Get(key)
	if len(raw) == 0 {
		return nil, nil
	}
	var byNode map[string]T
	if err := json.Unmarshal(raw, &byNode); err != nil {
		return nil, fmt.Errorf("decode %s: %w", key, err)
	}
	return byNode, nil
}
