package graph

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func replayBatch(hash string, captured time.Time, waited time.Duration) model.FactBatch {
	b := model.FactBatch{NodeID: "n", Collector: "units", Schema: model.GraphSchemaV1, Hash: hash, TTLSec: 300, ObservedAt: captured,
		Entities: []model.GraphEntity{{ID: "service:n/systemd/web.service", Kind: "service"}},
		Facts:    []model.GraphFact{{Entity: "service:n/systemd/web.service", Key: "service.state", Value: json.RawMessage(`{"active":"failed"}`), TTLSec: 120}}}
	if waited >= 0 {
		b.SentAt = captured.Add(waited)
	}
	return b
}

func sentAt(b model.FactBatch, at time.Time) model.FactBatch {
	b.SentAt = at
	return b
}

// The batches of an outage of 15 minutes arrive together, from a node whose clock
// is an hour ahead. Each counts from when it was captured by the clock of the
// server, two of them are in a row, and the first live one is no jump of the clock.
func TestReplayedBatchesCountFromTheirCapture(t *testing.T) {
	const skew = time.Hour
	start := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	now := start
	st := openTestGraph(t, func() time.Time { return now })
	source := func(at time.Time) SourceRecord {
		t.Helper()
		snap, err := st.NodeSnapshotAt(t.Context(), at, []string{"n"}, "service")
		if err != nil || len(snap.Sources) != 1 {
			t.Fatalf("sources = %+v %v", snap.Sources, err)
		}
		return snap.Sources[0]
	}
	send := func(hash string, captured, arrives time.Duration, row int64) {
		t.Helper()
		now = start.Add(arrives)
		var from time.Time
		if _, err := st.ingest(t.Context(), replayBatch(hash, start.Add(captured+skew), arrives-captured), &from); err != nil {
			t.Fatal(err)
		}
		if want := start.Add(captured); !from.Equal(want) {
			t.Fatalf("%s counts from %s, want %s", hash, from, want)
		}
		if got := source(from); got.Row != row || !got.ObservedAt.Equal(from) || !got.ExpiresAt.Equal(from.Add(5*time.Minute)) || got.Status != StatusFresh {
			t.Fatalf("%s then: %+v, want row %d", hash, got, row)
		}
	}
	const back = 15 * time.Minute
	send("up", 0, 0, 1)
	send("down", time.Minute, back, 2)
	send("down", 2*time.Minute, back, 3)
	if got := source(now); got.Status != StatusUnknown {
		t.Fatalf("a replay without a live report is fresh now: %+v", got)
	}
	facts, err := st.QueryFacts(t.Context(), "", "service.state", 0)
	if err != nil || len(facts) != 1 || facts[0].Status != StatusUnknown || !facts[0].ExpiresAt.Equal(start.Add(7*time.Minute)) {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	send("down", back, back, 1) // nobody knows what happened in between
	send("down", back+time.Minute, back+time.Minute, 2)
}

func TestWhenABatchCountsFrom(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		batch   model.FactBatch
		knownAt time.Time
		want    time.Time
	}{
		"an agent that does not say":        {replayBatch("h", now.Add(-time.Hour), -1), time.Time{}, now},
		"no capture time":                   {model.FactBatch{SentAt: now}, time.Time{}, now},
		"sent before it was captured":       {sentAt(replayBatch("h", now, 0), now.Add(-time.Hour)), time.Time{}, now},
		"held for more than a day":          {sentAt(replayBatch("h", now, 0), now.Add(48*time.Hour)), time.Time{}, now.Add(-24 * time.Hour)},
		"never before the last one":         {replayBatch("h", now, time.Hour), now.Add(-time.Minute), now.Add(-time.Minute)},
		"the clock of the server went back": {replayBatch("h", now, 0), now.Add(time.Hour), now},
	} {
		order := captureOrder{}
		if !tc.knownAt.IsZero() {
			order.knownAt = tc.knownAt.UnixMilli()
		}
		if got := countsFrom(tc.batch, order, now); !got.Equal(tc.want) {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
