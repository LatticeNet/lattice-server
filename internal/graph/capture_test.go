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
// was captured. A capture of -1 is a batch that does not say.
func TestCaptureOrder(t *testing.T) {
	const minute, ttl = int64(60_000), int64(300_000)
	type step struct {
		arrives, captured int64
		current           bool
		want              placement
	}
	for name, steps := range map[string][]step{
		"one after the other":                            {{100, 100, false, placeInOrder}, {101, 101, true, placeInOrder}, {101, 101, true, placeSkip}},
		"held up while the stored one is valid":          {{100, 100, false, placeInOrder}, {101, 97, true, placeSkip}, {102, 102, true, placeInOrder}, {103, 98, true, placeSkip}},
		"two that were held up and arrive together":      {{100, 100, false, placeInOrder}, {101, 95, true, placeSkip}, {101, 97, true, placeSkip}, {102, 102, true, placeInOrder}},
		"hours old after the last one has expired":       {{100, 100, false, placeInOrder}, {110, 40, false, placeDoubt}, {111, 41, false, placeRestart}, {112, 42, true, placeInOrder}},
		"old ones that do not rise":                      {{100, 100, false, placeInOrder}, {110, 41, false, placeDoubt}, {111, 40, false, placeDoubt}, {112, 40, false, placeSkip}},
		"old ones that do not keep their distance":       {{100, 100, false, placeInOrder}, {110, 40, false, placeDoubt}, {118, 41, false, placeDoubt}},
		"old ones hours apart":                           {{100, 100, false, placeInOrder}, {110, 40, false, placeDoubt}, {190, 45, false, placeDoubt}},
		"a clock set back while the stored one is valid": {{100, 100, false, placeInOrder}, {101, 41, true, placeSkip}, {102, 42, true, placeRestart}, {103, 43, true, placeInOrder}},
		"a clock set forward":                            {{100, 100, false, placeInOrder}, {101, 161, true, placeSkip}, {102, 162, true, placeRestart}, {103, 163, true, placeInOrder}},
		"after a silence":                                {{100, 100, false, placeInOrder}, {400, 400, false, placeInOrder}},
		"held up while the clock was set back": {{160, 100, false, placeInOrder}, {161, 134, true, placeSkip}, {161, 101, true, placeInOrder},
			{162, 135, true, placeSkip}, {162, 102, true, placeInOrder}},
		"without a time":    {{100, 100, false, placeInOrder}, {101, -1, true, placeInterrupt}, {102, 99, true, placeSkip}, {110, -1, false, placeDoubt}, {111, 111, false, placeInOrder}},
		"never with a time": {{100, -1, false, placeInOrder}, {101, -1, true, placeInOrder}, {102, 102, true, placeInOrder}},
	} {
		var o captureOrder
		for i, s := range steps {
			captured := s.captured * minute
			if s.captured < 0 {
				captured = 0
			}
			if got := o.place(captured, s.arrives*minute, ttl, s.current); got != s.want {
				t.Errorf("%s, batch %d: %d, want %d (%+v)", name, i, got, s.want, o)
			}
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
	check("a late one of the older collector", `units fresh|fresh "b" after "b"`)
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
