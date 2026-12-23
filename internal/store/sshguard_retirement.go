package store

import (
	"errors"
	"time"
)

// SSHGuardRetirement records that an operator gave up the SSH gate Lattice
// installed on a node, for example because another tool took over. It changes
// nothing on the node. Whether it still holds is derived: an arm that reaches
// the node after At ends it.
type SSHGuardRetirement struct {
	NodeID string    `json:"node_id"`
	Note   string    `json:"note"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// SSHGuardRetirement returns a node's retirement record.
func (s *Store) SSHGuardRetirement(nodeID string) (SSHGuardRetirement, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.state.SSHGuardRetirements[nodeID]
	return r, ok
}

// PutSSHGuardRetirement stores r, replacing the node's earlier one.
func (s *Store) PutSSHGuardRetirement(r SSHGuardRetirement) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Nodes[r.NodeID]; !ok {
		return errors.New("node not found")
	}
	prior, had := s.state.SSHGuardRetirements[r.NodeID]
	s.state.SSHGuardRetirements[r.NodeID] = r
	if err := s.Save(); err != nil {
		if had {
			s.state.SSHGuardRetirements[r.NodeID] = prior
		} else {
			delete(s.state.SSHGuardRetirements, r.NodeID)
		}
		return err
	}
	return nil
}

// DeleteSSHGuardRetirement removes a node's record and reports whether there
// was one.
func (s *Store) DeleteSSHGuardRetirement(nodeID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior, ok := s.state.SSHGuardRetirements[nodeID]
	if !ok {
		return false, nil
	}
	delete(s.state.SSHGuardRetirements, nodeID)
	if err := s.Save(); err != nil {
		s.state.SSHGuardRetirements[nodeID] = prior
		return false, err
	}
	return true, nil
}
