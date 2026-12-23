package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestSSHGuardRetirementFollowsItsNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	want := SSHGuardRetirement{NodeID: "old-node", Note: "replaced", By: "admin", At: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)}
	if err := s.PutSSHGuardRetirement(want); err == nil {
		t.Fatal("stored for a node that does not exist")
	}
	if err := s.UpsertNode(model.Node{ID: "old-node", Name: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSSHGuardRetirement(want); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.SSHGuardRetirement("old-node"); !ok || got != want {
		t.Fatalf("after a restart: %+v %v", got, ok)
	}

	const newID = "node_0123456789abcdef0123456789abcdef"
	res, err := s.RekeyNode("old-node", newID)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.SSHGuardRetirement(res.NewID); !ok || got.NodeID != res.NewID || got.Note != "replaced" {
		t.Fatalf("after the rekey: %+v %v", got, ok)
	}
	if _, ok := s.SSHGuardRetirement("old-node"); ok {
		t.Fatal("the old id kept a record")
	}

	if _, _, err := s.DeleteNode(res.NewID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.SSHGuardRetirement(res.NewID); ok {
		t.Fatal("a deleted node kept its record")
	}
}
