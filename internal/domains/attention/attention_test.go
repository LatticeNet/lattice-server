package attention

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

func TestRenewalWindowAndGrace(t *testing.T) {
	const hour = time.Hour
	for _, tc := range []struct{ life, window, grace time.Duration }{
		{365 * day, 30 * day, 3 * day},
		{90 * day, 30 * day, 3 * day},
		{27 * day, 9 * day, 3 * day},
		{18 * day, 6 * day, 2 * day},
		{162 * hour, 54 * hour, 18 * hour},
	} {
		var c certificate
		c.fact.NotBefore = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		c.fact.NotAfter = c.fact.NotBefore.Add(tc.life)
		if c.window() != tc.window || c.grace() != tc.grace {
			t.Errorf("%s: window %s grace %s, want %s and %s", tc.life, c.window(), c.grace(), tc.window, tc.grace)
		}
	}
}

func TestCoreStateIsWhatTheListProves(t *testing.T) {
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	type row struct{ path, supervisor, origin, enabled, active string }
	unit := func(enabled, active string) row {
		return row{"systemd/sing-box.service", "systemd", "local", enabled, active}
	}
	loose := row{"process/0/sing-box", "process", "", "", "active"}
	for _, tc := range []struct {
		name   string
		rows   []row
		stale  bool
		want   CoreState
		absent bool // no verdict at all
	}{
		{name: "running", rows: []row{unit("enabled", "active")}, want: CorePresent},
		{name: "stopped but enabled", rows: []row{unit("enabled", "inactive")}, want: CorePresent},
		{name: "disabled and stopped", rows: []row{unit("disabled", "inactive")}, want: CoreOff},
		{name: "masked and stopped", rows: []row{unit("masked", "inactive")}, want: CoreOff},
		{name: "disabled and failed", rows: []row{unit("disabled", "failed")}, want: CorePresent},
		{name: "disabled beside a bare process", rows: []row{unit("disabled", "inactive"), loose}, want: CorePresent},
		{name: "bare process first", rows: []row{loose, unit("disabled", "inactive")}, want: CorePresent},
		{name: "file deleted, failed", rows: []row{{"systemd/sing-box.service", "systemd", "", "", "failed"}}, want: CoreAbsent},
		{name: "nothing", want: CoreAbsent},
		{name: "an old list", rows: []row{unit("disabled", "inactive")}, stale: true, absent: true},
	} {
		expires, status := now.Add(5*time.Minute), graph.StatusFresh
		if tc.stale {
			expires, status = now.Add(-time.Minute), graph.StatusUnknown
		}
		snap := graph.NodeSnapshot{Sources: []graph.SourceRecord{{Count: graph.Count{Seq: 1, Row: 1}, NodeID: "n", Collector: "units", Status: status, ObservedAt: now, CapturedAt: now, ExpiresAt: expires}}}
		for _, r := range tc.rows {
			id := "service:n/" + r.path
			labels := map[string]string{"supervisor": r.supervisor, "exe": "sing-box"}
			if r.origin != "" {
				labels["origin"] = r.origin
			}
			snap.Entities = append(snap.Entities, graph.EntityRecord{ID: id, Kind: "service", Source: "agent:n/units", Labels: labels})
			for key, value := range map[string]any{
				"service.state": map[string]string{"active": r.active, "sub": "x"},
				"service.spec":  map[string]string{"enabled": r.enabled},
			} {
				raw, _ := json.Marshal(value)
				if tc.stale {
					raw = nil
				}
				snap.Facts = append(snap.Facts, graph.FactRecord{Entity: id, Key: key, Origin: graph.OriginObserved, Status: status, Value: raw, ObservedAt: now, ExpiresAt: &expires})
			}
		}
		got, ok := coreStates(newLedger(now, []model.Node{{ID: "n", Name: "n"}}, snap))["n"]
		if ok == tc.absent || got != tc.want {
			t.Errorf("%s: state %d known %v, want %d", tc.name, got, ok, tc.want)
		}
	}
}
