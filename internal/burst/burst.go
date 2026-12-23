// Package burst lets the first few messages about a subject through and counts
// the rest of a window into one summary.
package burst

import (
	"slices"
	"sort"
	"sync"
	"time"
)

// defaultDetails is how many different held-back messages a summary names.
const defaultDetails = 5

// Gate holds one window per key. Set Limit and Window before its first use; a
// Gate without a limit lets everything through. Keys come from the caller's own objects, so their number is
// bounded by those.
type Gate struct {
	Limit  int
	Window time.Duration
	// Details replaces defaultDetails when it is set.
	Details int

	mu      sync.Mutex
	windows map[string]*window
}

type window struct {
	start   time.Time
	passed  int
	held    int
	unnamed int
	details []string
}

// Summary is what one window held back.
type Summary struct {
	Key     string
	Held    int
	Details []string
	// Unnamed counts the held-back messages that are not in Details.
	Unnamed int
}

// Allow reports whether a message about key goes out now. One that does not is
// counted, and detail is kept for the summary.
func (g *Gate) Allow(key, detail string, now time.Time) bool {
	if g.Limit <= 0 {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.windows[key]
	// A window with something held back stays until Due has told of it.
	if w == nil || w.held == 0 && g.over(w, now) {
		w = &window{start: now}
		if g.windows == nil {
			g.windows = map[string]*window{}
		}
		g.windows[key] = w
	}
	if w.passed < g.Limit && w.held == 0 {
		w.passed++
		return true
	}
	w.held++
	most := g.Details
	if most == 0 {
		most = defaultDetails
	}
	switch {
	case slices.Contains(w.details, detail):
	case len(w.details) < most:
		w.details = append(w.details, detail)
	default:
		w.unnamed++
	}
	return false
}

// Due returns the summaries of the windows that are over, or of every window
// when all is set, and forgets those windows.
func (g *Gate) Due(now time.Time, all bool) []Summary {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Summary
	for key, w := range g.windows {
		if !all && !g.over(w, now) {
			continue
		}
		if w.held > 0 {
			out = append(out, Summary{Key: key, Held: w.held, Details: w.details, Unnamed: w.unnamed})
		}
		delete(g.windows, key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// over treats a clock that went back as the end of the window.
func (g *Gate) over(w *window, now time.Time) bool {
	d := now.Sub(w.start)
	return d < 0 || d >= g.Window
}
