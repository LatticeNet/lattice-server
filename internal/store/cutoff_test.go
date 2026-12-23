package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/secret"
)

func TestCutoffSurvivesTheMigrateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenWithCipher(filepath.Join(dir, "state.json"), secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	for _, nodeID := range []string{"", "node-a"} {
		if err := s.SetCutoff(nodeID, &cutoff.Switch{Source: cutoff.SourceAPI, Reason: "r", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	bs, err := OpenBoltState(filepath.Join(dir, "migrate.db"), secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	if err := bs.ImportState(s.state); err != nil {
		t.Fatal(err)
	}
	exported, err := bs.ExportState()
	if err != nil {
		t.Fatal(err)
	}
	if exported.Cutoff.Fleet == nil || exported.Cutoff.Nodes["node-a"].Reason != "r" {
		t.Fatalf("the round trip lost a switch: %+v", exported.Cutoff)
	}
}

// A new id does not bring a node out of its cut-off, and a deleted node leaves
// no switch behind.
func TestCutoffFollowsTheNode(t *testing.T) {
	s, err := OpenWithCipher(filepath.Join(t.TempDir(), "state.json"), secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(model.Node{ID: "node-a", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCutoff("node-a", &cutoff.Switch{Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	const newID = "node_0123456789abcdef"
	if _, err := s.RekeyNode("node-a", newID); err != nil {
		t.Fatal(err)
	}
	if _, on := s.CutoffNode("node-a"); on {
		t.Fatal("the old id kept the switch")
	}
	if sw, on := s.CutoffNode(newID); !on || sw.Reason != "r" {
		t.Fatalf("the new id has %+v, %t", sw, on)
	}
	if _, ok, err := s.DeleteNode(newID); !ok || err != nil {
		t.Fatalf("delete: %t %v", ok, err)
	}
	if len(s.Cutoff().Nodes) != 0 {
		t.Fatalf("left behind: %+v", s.Cutoff())
	}
}
