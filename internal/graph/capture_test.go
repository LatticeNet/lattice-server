package graph

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// Each step is a batch, by the minute in which it arrives and the one in which it
// was captured, and what has become of it and of the count. A capture of -1 is a
// batch that does not say.
func TestCaptureOrder(t *testing.T) {
	const minute, ttl = int64(60_000), int64(300_000)
	type step struct {
		arrives, captured int64
		current           bool
		want              placement
		seq, row          int64
	}
	for name, steps := range map[string][]step{
		"one after the other": {{100, 100, false, placeStore, 1, 1}, {101, 101, true, placeStore, 2, 2}, {102, 102, true, placeStore, 3, 3}},
		"a repetition": {{100, 100, false, placeStore, 1, 1}, {101, 101, true, placeStore, 2, 2}, {101, 101, true, placeSkip, 2, 2},
			{109, 101, false, placeSkip, 2, 2}},
		"after a long pause": {{100, 100, false, placeStore, 1, 1}, {101, 101, true, placeStore, 2, 2}, {112, 112, false, placeStore, 3, 1}, {113, 113, true, placeStore, 4, 2}},
		"held up while the stored one is valid": {{100, 100, false, placeStore, 1, 1}, {101, 97, true, placeSkip, 2, 0}, {102, 102, true, placeStore, 3, 1},
			{103, 103, true, placeStore, 4, 2}, {104, 98, true, placeSkip, 5, 0}, {105, 98, true, placeSkip, 5, 0}},
		"two that were held up and arrive together": {{100, 100, false, placeStore, 1, 1}, {101, 95, true, placeSkip, 2, 0}, {101, 97, true, placeSkip, 3, 0},
			{102, 102, true, placeStore, 4, 1}},
		"hours old after the last one has expired": {{100, 100, false, placeStore, 1, 1}, {110, 40, false, placeDoubt, 2, 0}, {111, 41, false, placeStore, 3, 1},
			{112, 42, true, placeStore, 4, 2}},
		"old ones that do not rise": {{100, 100, false, placeStore, 1, 1}, {110, 41, false, placeDoubt, 2, 0}, {111, 40, false, placeDoubt, 3, 0},
			{112, 40, false, placeSkip, 3, 0}},
		"old ones that do not keep their distance": {{100, 100, false, placeStore, 1, 1}, {110, 40, false, placeDoubt, 2, 0}, {118, 41, false, placeDoubt, 3, 0}},
		"old ones hours apart":                     {{100, 100, false, placeStore, 1, 1}, {110, 40, false, placeDoubt, 2, 0}, {190, 45, false, placeDoubt, 3, 0}},
		"a clock set back while the stored one is valid": {{100, 100, false, placeStore, 1, 1}, {101, 41, true, placeSkip, 2, 0}, {102, 42, true, placeStore, 3, 1},
			{103, 43, true, placeStore, 4, 2}},
		"a clock set forward": {{100, 100, false, placeStore, 1, 1}, {101, 161, true, placeSkip, 2, 0}, {102, 162, true, placeStore, 3, 1}, {103, 163, true, placeStore, 4, 2}},
		// It is not ahead any more once enough time has passed, and still the same.
		"a doubted one again and again": {{100, 100, false, placeStore, 1, 1}, {110, 116, false, placeDoubt, 2, 0}, {111, 116, false, placeSkip, 2, 0},
			{118, 116, false, placeSkip, 2, 0}, {119, 119, false, placeStore, 3, 1}, {120, 120, true, placeStore, 4, 2}},
		"held up while the clock was set back": {{160, 100, false, placeStore, 1, 1}, {161, 134, true, placeSkip, 2, 0}, {161, 101, true, placeStore, 3, 1},
			{162, 135, true, placeSkip, 4, 0}, {162, 102, true, placeStore, 5, 1}},
		"without a time": {{100, 100, false, placeStore, 1, 1}, {101, -1, true, placeInterrupt, 2, 0}, {102, 102, true, placeStore, 3, 1}, {110, -1, false, placeDoubt, 4, 0},
			{111, 111, false, placeStore, 5, 1}},
		"never with a time": {{100, -1, false, placeStore, 1, 0}, {101, -1, true, placeStore, 2, 0}, {102, 102, true, placeStore, 3, 1}},
	} {
		var o captureOrder
		for i, s := range steps {
			captured := s.captured * minute
			if s.captured < 0 {
				captured = 0
			}
			if got := o.place(captured, s.arrives*minute, ttl, s.current, true); got != s.want || o.Count != (Count{s.seq, s.row}) {
				t.Errorf("%s, batch %d: %d %+v, want %d {%d %d}", name, i, got, o.Count, s.want, s.seq, s.row)
			}
		}
	}
	// The first report of the collector that replaces another one has none of its
	// own before it.
	o := captureOrder{Count: Count{7, 7}, known: 100 * minute, knownAt: 100 * minute}
	if o.place(101*minute, 101*minute, ttl, true, false); o.Count != (Count{8, 1}) {
		t.Errorf("another collector: %+v", o.Count)
	}
}

func TestAReportComesAfterAnotherOnlyDirectly(t *testing.T) {
	last := Count{Seq: 5, Row: 3}
	for _, tc := range []struct {
		next          Count
		isNew, inARow bool
	}{
		{Count{5, 3}, false, false}, {Count{6, 4}, true, true}, {Count{7, 5}, true, false}, {Count{6, 1}, true, false}, {Count{6, 0}, true, false}, {Count{1, 1}, true, false},
	} {
		if isNew, inARow := tc.next.After(last); isNew != tc.isNew || inARow != tc.inARow {
			t.Errorf("%+v after %+v: %v %v", tc.next, last, isNew, inARow)
		}
	}
}

// A batch that is not in order changes nothing while there is something better,
// is shown as unknown while there is not, and does so whichever of two
// collectors that replace each other it comes from.
func TestABatchOutOfOrderProvesNothing(t *testing.T) {
	start := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	now := start
	st := openTestGraph(t, func() time.Time { return now })
	send := func(arrives, captured time.Duration, collector, state string) {
		t.Helper()
		now = start.Add(arrives)
		id := "service:n/systemd/web.service"
		ingest(t, st, model.FactBatch{NodeID: "n", Collector: collector, Schema: model.GraphSchemaV1, Hash: state, TTLSec: 300, ObservedAt: start.Add(captured),
			Entities: []model.GraphEntity{{ID: id, Kind: "service"}},
			Facts:    []model.GraphFact{{Entity: id, Key: "service.state", Value: json.RawMessage(fmt.Sprintf("%q", state)), TTLSec: 300}}})
	}
	check := func(when, want string) {
		t.Helper()
		snap, err := st.NodeSnapshot(t.Context(), []string{"n"}, "service")
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, s := range snap.Sources {
			got = append(got, s.Collector+" "+s.Status)
		}
		for _, f := range snap.Facts {
			got = append(got, f.Status+" "+string(f.Value)+" after "+string(f.Previous))
		}
		if !slices.Equal(got, []string{want[:slices.Index([]byte(want), '|')], want[slices.Index([]byte(want), '|')+1:]}) {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	send(0, 0, "units", "a")
	check("the first", `units fresh|fresh "a" after `)
	send(time.Minute, time.Minute, "units", "b")
	check("the second", `units fresh|fresh "b" after "a"`)
	send(2*time.Minute, 2*time.Minute, "units", "b")
	check("unchanged", `units fresh|fresh "b" after "b"`)
	send(3*time.Minute, -time.Hour, "services", "old")
	check("a late one of the older collector breaks the row", `units fresh|fresh "b" after `)
	send(12*time.Minute, -time.Hour+time.Minute, "services", "old")
	check("again when the last one has expired", `services unknown|unknown  after `)
	send(13*time.Minute, 13*time.Minute, "units", "c")
	check("a new one after a silence", `units fresh|fresh "c" after `)
	send(14*time.Minute, -time.Hour, "units", "d")
	send(15*time.Minute, -59*time.Minute, "units", "d")
	check("a clock set back", `units fresh|fresh "d" after `)
	send(16*time.Minute, -58*time.Minute, "units", "d")
	check("and going on", `units fresh|fresh "d" after "d"`)

	if err := st.DeleteNodeCascade(t.Context(), "n"); err != nil {
		t.Fatal(err)
	}
	send(17*time.Minute, -2*time.Hour, "units", "e")
	check("the next machine under the id", `units fresh|fresh "e" after `)
}
