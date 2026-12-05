// Package plankind provides the canonical, typed PlanKind registry for the
// Lattice sovereign microkernel.
//
// Historically each plan type had to add branches across eight scattered
// switches in internal/server/server.go (timeout, decision scope, primary read
// scope, node reach, identity disclosure, hash requirement, script rendering),
// and missing one branch silently fell back to unsafe defaults (such as
// WireGuard's 30s timeout < 60s watchdog and empty decision scope).
//
// Registering every plan type once through Registry enforces non-zero watchdog-
// safe timeouts and explicit decision scopes at registration time.
package plankind

import (
	"fmt"
	"sync"

	"github.com/LatticeNet/lattice-sdk/model"
)

// WatchdogMinMarginSec is the minimum buffer ApplyTimeoutSec must keep above a
// plan's dead-man rollback window when UsesWatchdog is true.
const WatchdogMinMarginSec = 30

// Reach describes additional nodes an approval plan's bytes cover and the read
// scope required on each of them.
type Reach struct {
	Scope string
	Nodes []string
}

// Spec defines the complete security, timeout, and rendering contract of one
// approval plan type.
type Spec struct {
	Plugin             string
	Action             string // optional exact action match (e.g. NetGuard vs legacy nft); "" matches any action on Plugin
	DecisionExtraScope string // required extra scope on approve/reject alongside network:apply (use "-" only when intentionally none)
	ApplyTimeoutSec    int
	UsesWatchdog       bool
	WatchdogWindowSec  int
	NamesIdentities    bool
	RequiresPlanHash   bool
}

// Registry stores validated PlanKind specs keyed by (plugin, action) and
// plugin-wide fallback.
type Registry struct {
	mu       sync.RWMutex
	byExact  map[string]Spec
	byPlugin map[string]Spec
}

// NewRegistry creates an empty PlanKind registry.
func NewRegistry() *Registry {
	return &Registry{
		byExact:  map[string]Spec{},
		byPlugin: map[string]Spec{},
	}
}

func exactKey(plugin, action string) string {
	return plugin + "\x00" + action
}

// Register validates and installs a PlanKind spec. It returns an error if
// required security invariants (timeout vs watchdog, explicit decision scope)
// are violated.
func (r *Registry) Register(spec Spec) error {
	if spec.Plugin == "" {
		return fmt.Errorf("plankind: plugin name is required")
	}
	if spec.DecisionExtraScope == "" {
		return fmt.Errorf("plankind %s/%s: DecisionExtraScope must be explicit (set domain:admin or '-' if none)", spec.Plugin, spec.Action)
	}
	if spec.ApplyTimeoutSec <= 0 || spec.ApplyTimeoutSec > 600 {
		return fmt.Errorf("plankind %s/%s: ApplyTimeoutSec %d must be in 1..600", spec.Plugin, spec.Action, spec.ApplyTimeoutSec)
	}
	if spec.UsesWatchdog {
		win := spec.WatchdogWindowSec
		if win <= 0 {
			win = 60
		}
		if spec.ApplyTimeoutSec < win+WatchdogMinMarginSec {
			return fmt.Errorf("plankind %s/%s: ApplyTimeoutSec (%ds) must be >= WatchdogWindowSec (%ds) + %ds",
				spec.Plugin, spec.Action, spec.ApplyTimeoutSec, win, WatchdogMinMarginSec)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if spec.Action != "" {
		k := exactKey(spec.Plugin, spec.Action)
		if _, exists := r.byExact[k]; exists {
			return fmt.Errorf("plankind %s/%s already registered", spec.Plugin, spec.Action)
		}
		r.byExact[k] = spec
		return nil
	}
	if _, exists := r.byPlugin[spec.Plugin]; exists {
		return fmt.Errorf("plankind %s already registered", spec.Plugin)
	}
	r.byPlugin[spec.Plugin] = spec
	return nil
}

// MustRegister panics if spec violates a PlanKind security invariant.
func (r *Registry) MustRegister(spec Spec) {
	if err := r.Register(spec); err != nil {
		panic(err)
	}
}

// Lookup resolves the most specific Spec for approval (exact (Plugin, Action)
// first, then Plugin wildcard).
func (r *Registry) Lookup(approval model.Approval) (Spec, bool) {
	if r == nil {
		return Spec{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if approval.Action != "" {
		if s, ok := r.byExact[exactKey(approval.Plugin, approval.Action)]; ok {
			return s, true
		}
	}
	s, ok := r.byPlugin[approval.Plugin]
	return s, ok
}

// EffectiveExtraScope returns the extra decision scope for approval ("" when
// the spec explicitly declared "-" or is unregistered).
func (r *Registry) EffectiveExtraScope(approval model.Approval) (string, bool) {
	spec, ok := r.Lookup(approval)
	if !ok {
		return "", false
	}
	if spec.DecisionExtraScope == "-" {
		return "", true
	}
	return spec.DecisionExtraScope, true
}
