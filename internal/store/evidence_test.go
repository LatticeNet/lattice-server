package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
)

// Both stores of check results answer the same: not from before a node withheld
// its checks, and with a run of failures that starts again after it.
func TestCheckResultsFromBeforeWithholding(t *testing.T) {
	for _, hot := range []bool{false, true} {
		name := map[bool]string{false: "json", true: "hot"}[hot]
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(filepath.Join(dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if hot {
				if err := s.EnableRuntimeBoltHotStore(filepath.Join(dir, "hot.db")); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { _ = s.Close() })
			if err := s.UpsertNode(model.Node{ID: "n"}); err != nil {
				t.Fatal(err)
			}
			if err := s.UpsertMonitor(model.Monitor{ID: "m", Type: model.MonitorTypeTCP, Enabled: true, NodeIDs: []string{"n"}}); err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC().Add(-time.Hour)
			result := func(ok bool) MonitorResultOutcome {
				t.Helper()
				at = at.Add(time.Minute)
				out, err := s.IngestAgentMonitorResults("n", []model.MonitorResult{{MonitorID: "m", At: at, Success: ok}}, at)
				if err != nil {
					t.Fatal(err)
				}
				return out[0]
			}
			level := func(name string) {
				t.Helper()
				at = at.Add(time.Minute)
				if err := s.SetNodeAgentLevel("n", agentlevel.Clean(model.AgentLevelReport{Level: name}), at); err != nil {
					t.Fatal(err)
				}
			}
			result(true)
			result(false)
			result(false)
			level(model.AgentLevelPrivate)
			if out := result(false); out.Dropped != MonitorResultDropNotAssigned {
				t.Fatalf("a result of a node that withholds its checks: %+v", out)
			}
			if _, ok, _ := s.MonitorLatest("m", "n"); ok {
				t.Fatal("a result from before is the latest one")
			}
			level(model.AgentLevelOpen)
			if latest, _ := s.LatestMonitorResults(); len(latest) != 0 {
				t.Fatalf("latest after the return: %+v", latest)
			}
			if held, _ := s.MonitorResultsHeld(); held["m"] != 3 {
				t.Fatalf("history: %v", held)
			}
			out := result(false)
			latest, ok, _ := s.MonitorLatest("m", "n")
			if !ok || out.PriorFailStreak != 0 || latest.FailStreak != 1 || !latest.Since.Equal(at) || latest.Held != 4 {
				t.Fatalf("first failure after the return: %+v %+v", out, latest)
			}
			if out := result(false); out.PriorFailStreak != 1 {
				t.Fatalf("second failure after the return: %+v", out)
			}
			pair := MonitorPair{MonitorID: "m", NodeID: "n"}
			sums, err := s.CurrentMonitorRowSummaries([]MonitorPair{pair}, at.Add(-time.Hour), at.Add(-time.Hour), at.Add(time.Second))
			if err != nil || sums[pair].Cur.N+sums[pair].Prev.N != 2 {
				t.Fatalf("judged from %+v (%v), want the two results since the return", sums[pair], err)
			}
		})
	}
}

func TestReportedAgainFollowsTheNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(model.Node{ID: "n"}); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC()
	for i, level := range []string{model.AgentLevelPrivate, model.AgentLevelOpen} {
		if err := s.SetNodeAgentLevel("n", agentlevel.Clean(model.AgentLevelReport{Level: level}), before.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	const newID = "node_0123456789abcdef0123456789abcdef"
	if s.EvidenceCounts("n", model.AgentWithheldInventory, before) || !s.EvidenceCounts("n", model.AgentWithheldInventory, before.Add(time.Hour)) {
		t.Fatal("a restart forgot when the node came back")
	}
	if _, err := s.RekeyNode("n", newID); err != nil {
		t.Fatal(err)
	}
	if s.EvidenceCounts(newID, model.AgentWithheldInventory, before) {
		t.Fatal("a new id forgot when the node came back")
	}
	if _, _, err := s.DeleteNode(newID); err != nil {
		t.Fatal(err)
	}
	if !s.EvidenceCounts(newID, model.AgentWithheldInventory, before) {
		t.Fatal("the record outlived its node")
	}
}
