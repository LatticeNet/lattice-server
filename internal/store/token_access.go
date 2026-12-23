package store

import (
	"encoding/json"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/LatticeNet/lattice-sdk/model"
)

// TokenAccess is what the control plane keeps about where an API token is
// used, beside model.Token: the networks it may be used from, and the address
// of its last use (its time is Token.LastUsedAt).
type TokenAccess struct {
	AllowedNetworks []string `json:"allowed_networks,omitempty"`
	LastUsedAddress string   `json:"last_used_address,omitempty"`
}

// tokenUseInterval bounds how often the use of one token writes the state.
const tokenUseInterval = time.Minute

// CreateToken stores a new token and the networks it is confined to in one
// write, so the token never exists without its confinement.
func (s *Store) CreateToken(t model.Token, networks []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Tokens[t.ID] = t
	if len(networks) > 0 {
		if s.state.TokenAccess == nil {
			s.state.TokenAccess = map[string]TokenAccess{}
		}
		s.state.TokenAccess[t.ID] = TokenAccess{AllowedNetworks: append([]string(nil), networks...)}
	}
	if err := s.Save(); err != nil {
		delete(s.state.Tokens, t.ID)
		delete(s.state.TokenAccess, t.ID)
		return err
	}
	return nil
}

// TokenAccess returns what is known about where the token is used.
func (s *Store) TokenAccess(tokenID string) TokenAccess {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.TokenAccess[tokenID]
}

// TouchToken records a use of the token. A first use and a use from another
// address are written at once, but no token writes more than once a minute;
// everything else rides the next state write, as a node token's use does.
func (s *Store) TouchToken(tokenID, address string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tokens[tokenID]
	if !ok {
		return nil
	}
	at = at.UTC()
	access := s.state.TokenAccess[tokenID]
	moved := access.LastUsedAddress != address
	since := at.Sub(t.LastUsedAt)
	if !moved && since >= 0 && since < tokenUseInterval {
		return nil
	}
	first := t.LastUsedAt.IsZero()
	t.LastUsedAt = at
	s.state.Tokens[tokenID] = t
	access.LastUsedAddress = address
	if s.state.TokenAccess == nil {
		s.state.TokenAccess = map[string]TokenAccess{}
	}
	s.state.TokenAccess[tokenID] = access
	written, seen := s.tokenUseWrittenAt[tokenID]
	sinceWrite := at.Sub(written)
	if !first && (!moved || seen && sinceWrite >= 0 && sinceWrite < tokenUseInterval) {
		s.clocksUnflushed = true
		return nil
	}
	if s.tokenUseWrittenAt == nil {
		s.tokenUseWrittenAt = map[string]time.Time{}
	}
	s.tokenUseWrittenAt[tokenID] = at
	return s.Save()
}

// boltKeyTokenAccess holds State.TokenAccess in the meta bucket, so the
// offline migrate round trip keeps a token's confinement.
var boltKeyTokenAccess = []byte("token_access")

func putBoltTokenAccess(tx *bolt.Tx, access map[string]TokenAccess) error {
	meta := tx.Bucket(boltBucketMeta)
	if len(access) == 0 {
		return meta.Delete(boltKeyTokenAccess)
	}
	raw, err := json.Marshal(access)
	if err != nil {
		return err
	}
	return meta.Put(boltKeyTokenAccess, raw)
}

func readBoltTokenAccess(tx *bolt.Tx) (map[string]TokenAccess, error) {
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return nil, nil
	}
	raw := meta.Get(boltKeyTokenAccess)
	if len(raw) == 0 {
		return nil, nil
	}
	var access map[string]TokenAccess
	if err := json.Unmarshal(raw, &access); err != nil {
		return nil, fmt.Errorf("decode token access: %w", err)
	}
	return access, nil
}
