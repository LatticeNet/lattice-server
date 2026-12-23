package burst

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestGate(t *testing.T) {
	g := Gate{Limit: 5, Window: 10 * time.Minute}
	at := time.Unix(1_800_000_000, 0)
	passed := 0
	for i := 0; i < 100; i++ {
		if g.Allow("a", fmt.Sprint("d", i%7), at.Add(time.Duration(i)*time.Second)) {
			passed++
		}
	}
	if passed != 5 || !g.Allow("b", "x", at) {
		t.Fatalf("passed %d of key a, want 5, and key b on its own", passed)
	}
	if got := g.Due(at.Add(9*time.Minute), false); got != nil {
		t.Fatalf("a summary before the window ended: %+v", got)
	}
	got := g.Due(at.Add(10*time.Minute), false)
	want := []Summary{{Key: "a", Held: 95, Details: []string{"d5", "d6", "d0", "d1", "d2"}, Unnamed: 26}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("summaries %+v, want %+v", got, want)
	}
	if !g.Allow("a", "x", at.Add(10*time.Minute)) {
		t.Fatal("the next window should let messages through")
	}
}

// Messages that arrive after the window ended but before its summary went out
// belong to the summary: otherwise a slow reader loses the count.
func TestGateKeepsAnUntoldWindow(t *testing.T) {
	g := Gate{Limit: 1, Window: time.Minute}
	at := time.Unix(1_800_000_000, 0)
	g.Allow("a", "1", at)
	g.Allow("a", "2", at)
	if g.Allow("a", "3", at.Add(time.Hour)) {
		t.Fatal("let through while a summary was owed")
	}
	if got := g.Due(at.Add(time.Hour), false); len(got) != 1 || got[0].Held != 2 {
		t.Fatalf("summary %+v", got)
	}
}

func TestDueAll(t *testing.T) {
	g := Gate{Limit: 1, Window: time.Hour}
	at := time.Unix(1_800_000_000, 0)
	g.Allow("a", "1", at)
	g.Allow("a", "2", at)
	if got := g.Due(at, true); len(got) != 1 {
		t.Fatalf("at shutdown: %+v", got)
	}
}
