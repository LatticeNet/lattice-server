// Package cutoff holds the switches that stop the control plane from giving
// nodes work. One switch is for the fleet and one for each node; they are kept
// in the state. The fleet switch is also on while the server was started with
// it, until somebody turns it off, and for as long as a file is present in the
// data directory, which only that machine can remove.
//
// The package decides whether a cut-off is on. What follows from it is up to
// the caller. Nothing here touches a node: services that run there go on.
package cutoff

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// Sources of a switch.
const (
	SourceAPI   = "api"
	SourceStart = "start_option"
	SourceFile  = "file"
)

// FileName is the file in the data directory that holds the fleet switch on.
const FileName = "cutoff"

// PollInterval is how often the file is looked at.
const PollInterval = 3 * time.Second

const maxReasonLen = 200

// Switch is one cut-off that is on: who turned it on, when, and why.
type Switch struct {
	Source  string    `json:"source"`
	Reason  string    `json:"reason"`
	ActorID string    `json:"actor_id,omitempty"`
	At      time.Time `json:"at"`
}

// Record is the stored part. Nodes is keyed by node id.
type Record struct {
	Fleet *Switch           `json:"fleet,omitempty"`
	Nodes map[string]Switch `json:"nodes,omitempty"`
	// Outside says that the start option or the file held the fleet switch on
	// when it was last looked at. A server that starts and finds neither knows
	// from it that this switch was lifted while it was not running.
	Outside bool `json:"outside,omitempty"`
}

// Clone returns a copy that shares nothing with r.
func (r Record) Clone() Record {
	if r.Fleet != nil {
		fleet := *r.Fleet
		r.Fleet = &fleet
	}
	r.Nodes = maps.Clone(r.Nodes)
	return r
}

// With returns r with the switch of nodeID, or of the fleet when nodeID is
// empty, set to sw. A nil sw turns it off.
func (r Record) With(nodeID string, sw *Switch) Record {
	out := r.Clone()
	switch {
	case nodeID == "":
		out.Fleet = sw
	case sw == nil:
		delete(out.Nodes, nodeID)
	default:
		if out.Nodes == nil {
			out.Nodes = map[string]Switch{}
		}
		out.Nodes[nodeID] = *sw
	}
	return out
}

// Store keeps the stored part.
type Store interface {
	CutoffFleet() (Switch, bool)
	CutoffNode(nodeID string) (Switch, bool)
	Cutoff() Record
	SetCutoff(nodeID string, sw *Switch) error
	SetCutoffOutside(on bool) error
}

// ErrHeldByFile refuses to turn the fleet switch off while the file holds it.
var ErrHeldByFile = errors.New("the cut-off is held by the file in the data directory; remove the file on that machine")

// Guard answers whether a cut-off is on.
type Guard struct {
	store Store
	path  string

	// Release is called when the start option or the file stops holding the
	// fleet switch and no request holds it, while it is still on. An error keeps
	// it on until a later look at the file succeeds. It runs with mu held, so it
	// must not ask the Guard. Set it before the first look at the file.
	Release func() error

	// mu comes before the store's lock: a holder of mu may call the store, and
	// the store never calls back except for HeldOutside, which takes no lock.
	mu    sync.Mutex
	start *Switch
	file  *Switch
	// outside is whether start or file is set. It is read without mu.
	outside atomic.Bool

	stop     chan struct{}
	stopOnce sync.Once
	done     sync.WaitGroup
}

// New returns a guard over st. path is the file to look at, empty for none.
func New(st Store, path string) *Guard {
	return &Guard{store: st, path: path, stop: make(chan struct{})}
}

// HeldOutside reports whether the start option or the file holds the fleet
// switch on. It takes no lock, so the store may ask while it holds its own.
func (g *Guard) HeldOutside() bool { return g != nil && g.outside.Load() }

// setOutsideLocked notes a change of start or file, in memory first when it
// turns on and last when it turns off.
func (g *Guard) setOutsideLocked() error {
	on := g.start != nil || g.file != nil
	if on {
		g.outside.Store(true)
	}
	err := g.store.SetCutoffOutside(on)
	g.outside.Store(on)
	return err
}

// Settle ends a switch of the start option or the file that went while the
// server was not running. Call it once both had their chance to be on again. If
// Release fails the switch is on again: as the file's, which the next look
// tries to end, or without a path as the start option's, which a request lifts.
func (g *Guard) Settle() (lifted bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rec := g.store.Cutoff()
	if !rec.Outside || g.start != nil || g.file != nil {
		return false, nil
	}
	if rec.Fleet == nil {
		if err := g.release(); err != nil {
			sw := &Switch{Source: SourceStart, Reason: "the waiting tasks could not be cancelled", At: time.Now().UTC()}
			if g.path == "" {
				g.start = sw
			} else {
				sw.Source, g.file = SourceFile, sw
			}
			g.outside.Store(true)
			return false, err
		}
	}
	return rec.Fleet == nil, g.store.SetCutoffOutside(false)
}

func (g *Guard) release() error {
	if g.Release == nil {
		return nil
	}
	return g.Release()
}

// Fleet returns the switch that holds the fleet cut-off on, if any. A nil
// Guard has none.
func (g *Guard) Fleet() (Switch, bool) {
	if g == nil {
		return Switch{}, false
	}
	g.mu.Lock()
	start, file := g.start, g.file
	g.mu.Unlock()
	if file != nil {
		return *file, true
	}
	if sw, on := g.store.CutoffFleet(); on {
		return sw, true
	}
	if start != nil {
		return *start, true
	}
	return Switch{}, false
}

// Node returns the switch that stops work for nodeID: the fleet's or its own.
func (g *Guard) Node(nodeID string) (Switch, bool) {
	if sw, on := g.Fleet(); on {
		return sw, true
	}
	if g == nil || nodeID == "" {
		return Switch{}, false
	}
	return g.store.CutoffNode(nodeID)
}

// Nodes returns the switches of single nodes, by node id.
func (g *Guard) Nodes() map[string]Switch {
	return g.store.Cutoff().Nodes
}

// Engage turns a switch on: the fleet's when nodeID is empty. A switch that is
// already on keeps its first reason, and first is false. The cut-off is on even
// when an error says that it could not be written to disk.
func (g *Guard) Engage(nodeID string, sw Switch) (first bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if nodeID != "" {
		if _, on := g.store.CutoffNode(nodeID); on {
			return false, nil
		}
		return true, g.store.SetCutoff(nodeID, &sw)
	}
	if _, on := g.store.CutoffFleet(); on {
		return false, nil
	}
	return g.start == nil && g.file == nil, g.store.SetCutoff("", &sw)
}

// Lift turns a switch off and reports whether it was on.
func (g *Guard) Lift(nodeID string) (bool, error) {
	if nodeID != "" {
		if _, on := g.store.CutoffNode(nodeID); !on {
			return false, nil
		}
		return true, g.store.SetCutoff(nodeID, nil)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.file != nil {
		return true, ErrHeldByFile
	}
	_, stored := g.store.CutoffFleet()
	if stored {
		if err := g.store.SetCutoff("", nil); err != nil {
			return true, err
		}
	}
	on := stored || g.start != nil
	if g.start != nil {
		g.start = nil
		return on, g.setOutsideLocked()
	}
	return on, nil
}

// EngageAtStart turns the fleet switch on for the life of this process, or
// until it is lifted.
func (g *Guard) EngageAtStart(at time.Time) Switch {
	sw := Switch{Source: SourceStart, Reason: "the server was started with task execution disabled", At: at}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.start = &sw
	// Without the note on disk only a start without the option goes unnoticed.
	_ = g.setOutsideLocked()
	return sw
}

// CheckFile looks at the file once. changed says whether it appeared or went
// since the last look, on which of the two. A file that cannot be examined
// leaves the last answer in place.
func (g *Guard) CheckFile(now time.Time) (sw Switch, on, changed bool) {
	if g.path == "" {
		return Switch{}, false, false
	}
	reason, err := readReason(g.path)
	present := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// It is there and unreadable, or the directory is: only a clear
		// absence counts as absent.
		if _, statErr := os.Lstat(g.path); statErr == nil {
			present = true
		} else {
			return Switch{}, false, false
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if present == (g.file != nil) {
		return Switch{}, present, false
	}
	if !present {
		if _, stored := g.store.CutoffFleet(); !stored && g.start == nil {
			if g.release() != nil {
				return *g.file, true, false
			}
		}
		sw, g.file = *g.file, nil
		_ = g.setOutsideLocked()
		return sw, false, true
	}
	if reason == "" {
		reason = "the cut-off file is present"
	}
	g.file = &Switch{Source: SourceFile, Reason: reason, At: now}
	_ = g.setOutsideLocked()
	return *g.file, true, true
}

func readReason(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed name in the server's own data directory
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4*maxReasonLen))
	if err != nil {
		return "", err
	}
	return CleanReason(string(raw)), nil
}

// Watch looks at the file every PollInterval until Close and calls changed
// when it appeared or went.
func (g *Guard) Watch(now func() time.Time, changed func(sw Switch, on bool)) {
	if g.path == "" {
		return
	}
	g.done.Add(1)
	go func() {
		defer g.done.Done()
		ticker := time.NewTicker(PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-g.stop:
				return
			case <-ticker.C:
				if sw, on, moved := g.CheckFile(now()); moved {
					changed(sw, on)
				}
			}
		}
	}()
}

// Close stops Watch and waits for it.
func (g *Guard) Close() {
	g.stopOnce.Do(func() { close(g.stop) })
	g.done.Wait()
}

// CleanReason makes a reason one short printable line.
func CleanReason(reason string) string {
	reason = strings.Join(strings.FieldsFunc(reason, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == unicode.ReplacementChar
	}), " ")
	if runes := []rune(reason); len(runes) > maxReasonLen {
		reason = string(runes[:maxReasonLen])
	}
	return reason
}
