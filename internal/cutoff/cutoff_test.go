package cutoff

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memStore struct {
	rec  Record
	fail error
}

func (m *memStore) Cutoff() Record { return m.rec.Clone() }
func (m *memStore) CutoffFleet() (Switch, bool) {
	if m.rec.Fleet == nil {
		return Switch{}, false
	}
	return *m.rec.Fleet, true
}
func (m *memStore) CutoffNode(id string) (Switch, bool) { sw, on := m.rec.Nodes[id]; return sw, on }
func (m *memStore) SetCutoff(id string, sw *Switch) error {
	if m.fail != nil {
		return m.fail
	}
	m.rec = m.rec.With(id, sw)
	return nil
}

func (m *memStore) SetCutoffOutside(on bool) error {
	if m.fail != nil {
		return m.fail
	}
	m.rec.Outside = on
	return nil
}

func TestNodeSwitchHoldsOnlyItsNode(t *testing.T) {
	g := New(&memStore{}, "")
	if first, err := g.Engage("a", Switch{Reason: "first"}); !first || err != nil {
		t.Fatalf("engage: %t %v", first, err)
	}
	if first, err := g.Engage("a", Switch{Reason: "second"}); first || err != nil {
		t.Fatalf("engage again: %t %v", first, err)
	}
	if sw, on := g.Node("a"); !on || sw.Reason != "first" {
		t.Fatalf("node a: %+v %t", sw, on)
	}
	if _, on := g.Node("b"); on {
		t.Fatal("node b is cut off with node a")
	}
	if _, on := g.Node(""); on {
		t.Fatal("the fleet is cut off with node a")
	}
	if on, err := g.Lift("a"); !on || err != nil {
		t.Fatalf("lift: %t %v", on, err)
	}
	if on, _ := g.Lift("a"); on {
		t.Fatal("lifted twice")
	}
}

func TestStartOptionIsLiftedLikeAStoredSwitch(t *testing.T) {
	g := New(&memStore{}, "")
	g.EngageAtStart(time.Now())
	if sw, on := g.Node("any"); !on || sw.Source != SourceStart {
		t.Fatalf("start option: %+v %t", sw, on)
	}
	if first, err := g.Engage("", Switch{Source: SourceAPI}); first || err != nil {
		t.Fatalf("engage over the start option: %t %v", first, err)
	}
	if on, err := g.Lift(""); !on || err != nil {
		t.Fatalf("lift: %t %v", on, err)
	}
	if _, on := g.Fleet(); on {
		t.Fatal("one lift should turn off the stored switch and the start option")
	}
}

func TestFailedLiftKeepsTheCutoffOn(t *testing.T) {
	st := &memStore{}
	g := New(st, "")
	g.EngageAtStart(time.Now())
	_, _ = g.Engage("", Switch{})
	st.fail = errors.New("disk full")
	if _, err := g.Lift(""); err == nil {
		t.Fatal("a failed write was reported as a lift")
	}
	if _, on := g.Fleet(); !on {
		t.Fatal("the cut-off ended without a write")
	}
}

func TestFileHoldsTheFleetSwitch(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	g := New(&memStore{}, path)
	now := time.Now()
	if _, _, changed := g.CheckFile(now); changed {
		t.Fatal("an absent file is no change")
	}
	if err := os.WriteFile(path, []byte("  lost\x1b[31m\nlaptop "), 0o600); err != nil {
		t.Fatal(err)
	}
	sw, on, changed := g.CheckFile(now)
	if !on || !changed || sw.Source != SourceFile || sw.Reason != "lost [31m laptop" {
		t.Fatalf("file appeared: %+v on=%t changed=%t", sw, on, changed)
	}
	if _, on, changed := g.CheckFile(now); !on || changed {
		t.Fatal("the same file is no change")
	}
	if _, err := g.Lift(""); !errors.Is(err, ErrHeldByFile) {
		t.Fatalf("lift against the file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, on, changed := g.CheckFile(now); on || !changed {
		t.Fatal("removing the file should lift it")
	}
	if _, on := g.Fleet(); on {
		t.Fatal("still on after the file went")
	}
}

// Whatever has the name holds the switch, readable or not.
func TestUnreadableFileHoldsTheSwitch(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	g := New(&memStore{}, path)
	if sw, on, _ := g.CheckFile(time.Now()); !on || sw.Reason == "" {
		t.Fatalf("something under the name should hold the switch: %+v %t", sw, on)
	}
}

func TestCleanReason(t *testing.T) {
	if got := CleanReason(" a\r\nb\x00c \xff d "); got != "a b c d" {
		t.Fatalf("got %q", got)
	}
	if got := []rune(CleanReason(strings.Repeat("é", 500))); len(got) != maxReasonLen {
		t.Fatalf("kept %d runes", len(got))
	}
}

func TestWatchReportsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	g := New(&memStore{}, path)
	seen := make(chan bool, 2)
	g.Watch(time.Now, func(_ Switch, on bool) { seen <- on })
	defer g.Close()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case on := <-seen:
		if !on {
			t.Fatal("reported off")
		}
	case <-time.After(4 * PollInterval):
		t.Fatal("the file was not noticed")
	}
}
