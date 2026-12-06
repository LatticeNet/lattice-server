package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/plugin"
)

// pluginRegistry is the verified plugin set the server serves from. Plugin
// listings, plugin calls, UI asset requests and capability checks all read
// it; startup fills it and a rescan (POST /api/plugins/reload) replaces it.
// A published slice is never written again, so a reader takes snapshot()
// and works on it without holding the lock.
type pluginRegistry struct {
	mu   sync.RWMutex
	list []plugin.Loaded

	// changeMu serializes rescans with lifecycle changes, so an operator
	// activating a plugin while a rescan replaces it cannot arm the bundle
	// the rescan just retired. Readers never take it. It also guards the
	// source fields below.
	changeMu sync.Mutex
	// Where startup loaded from. A rescan reads the same directory under the
	// same trust policy: the trust file is read once at startup on purpose,
	// so a rescan can bring in a newer signed bundle but never a new root.
	dir      string
	cacheDir string
	policy   plugin.TrustPolicy
}

func (r *pluginRegistry) snapshot() []plugin.Loaded {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.list
}

func (r *pluginRegistry) replace(list []plugin.Loaded) {
	r.mu.Lock()
	r.list = list
	r.mu.Unlock()
}

func (s *Server) pluginLoaded(id string) bool {
	_, ok := s.loadedPlugin(id)
	return ok
}

func (s *Server) loadedPlugin(id string) (plugin.Loaded, bool) {
	for _, pl := range s.plugins.snapshot() {
		if pl.Manifest.ID == id {
			return pl, true
		}
	}
	return plugin.Loaded{}, false
}

// recordPluginInstallation records pl's version and digest and keeps the
// lifecycle status the operator set; a plugin seen for the first time is
// verified, never active.
func (s *Server) recordPluginInstallation(pl plugin.Loaded) {
	status := model.PluginStatusVerified
	if existing, ok := s.store.PluginInstallation(pl.Manifest.ID); ok {
		status = existing.Status
	}
	if err := s.store.UpsertPluginInstallation(pluginInstallationFromLoaded(pl, status)); err != nil {
		s.logger.Printf("plugin lifecycle: failed to record %s: %v", pl.Manifest.ID, err)
	}
}

// loadPlugins verifies and registers plugin bundles at startup. This is the point
// at which the signature/digest/capability trust model becomes load-bearing.
// Verification failures are audited and skipped — one bad or untrusted bundle
// never blocks boot.
func (s *Server) loadPlugins(dir, cacheDir string, policy plugin.TrustPolicy) {
	s.plugins.changeMu.Lock()
	s.plugins.dir, s.plugins.cacheDir, s.plugins.policy = dir, cacheDir, policy
	s.plugins.changeMu.Unlock()
	serverVersion, _ := plugin.ServerSemver(s.build.ServerVersion)
	loaded, outcomes, err := plugin.Loader{Dir: dir, CacheDir: cacheDir, Policy: policy, ServerVersion: serverVersion}.Load()
	if err != nil {
		s.logger.Printf("plugin loader: %v", err)
		return
	}
	s.plugins.replace(loaded)
	// Two passes, deliberately. The dependency gate below reads each plugin's
	// installed version out of the store, so every plugin's CURRENT version
	// must be recorded BEFORE any dependent's gate runs. Doing both in one loop
	// makes arming order-dependent: Loader returns plugins in directory order
	// (alphabetical), so a dependent like "sub-store" is processed before its
	// dependency "vpn-core", and its gate reads vpn-core's STALE prior record.
	// That is exactly how an in-place plugin upgrade left sub-store permanently
	// unarmed (every /api/plugins/call returning 502 in ~3ms) until an unrelated
	// restart happened to record the new version first. Record everything, then
	// arm.
	for _, pl := range loaded {
		s.recordPluginInstallation(pl)
	}
	for _, pl := range loaded {
		inst, ok := s.store.PluginInstallation(pl.Manifest.ID)
		if !ok || inst.Status != model.PluginStatusActive {
			continue
		}
		if unmet := s.unmetActiveDependencies(pl.Manifest); len(unmet) > 0 {
			reason := "required dependencies not active: " + strings.Join(unmet, ", ")
			s.logger.Printf("plugin runtime: %s stays unarmed: %s", pl.Manifest.ID, reason)
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: reason, Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": plugin.RuntimeStateFailed}})
			continue
		}
		rt, err := s.pluginRuntime.Start(context.Background(), pl)
		if err != nil {
			s.logger.Printf("plugin runtime: failed to arm %s: %v", pl.Manifest.ID, err)
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": plugin.RuntimeStateFailed}})
		} else {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "allow", Metadata: map[string]string{"plugin_id": pl.Manifest.ID, "state": rt.State, "reason": "startup"}})
		}
	}
	for _, o := range outcomes {
		if o.Loaded {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.loaded", Decision: "allow", Metadata: map[string]string{"plugin_id": o.PluginID, "bundle": filepath.Base(o.BundlePath)}})
		} else {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.rejected", Decision: "deny", Reason: o.Reason, Metadata: map[string]string{"bundle": filepath.Base(o.BundlePath)}})
		}
	}
	if len(outcomes) > 0 {
		s.logger.Printf("plugin loader: %d loaded, %d rejected (dir=%s)", len(loaded), len(outcomes)-len(loaded), dir)
	}
}

// pluginRescanChange is one plugin whose bundle on disk differs from the one
// the server was serving when the rescan began.
type pluginRescanChange struct {
	ID   string `json:"id"`
	From string `json:"from,omitempty"`
	To   string `json:"to"`
	// Outcome is "added", "upgraded" (a different artifact or a re-signed
	// manifest, so From can equal To), or "kept": the new bundle verified
	// but its runtime would not arm, so the version that was running stays.
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}

type pluginRescanRejection struct {
	Bundle string `json:"bundle"`
	Reason string `json:"reason"`
}

// pluginRescanReport answers POST /api/plugins/reload. active_plugins and
// restarted keep the meaning they had before the endpoint rescanned.
type pluginRescanReport struct {
	OK            bool                    `json:"ok"`
	ActivePlugins []string                `json:"active_plugins"`
	Restarted     int                     `json:"restarted"`
	Changes       []pluginRescanChange    `json:"changes"`
	Rejected      []pluginRescanRejection `json:"rejected"`
}

// sameBundle reports whether a and b are the same signed plugin: the same
// artifact under the same manifest. A manifest re-signed over unchanged bytes
// (a narrowed method scope, say) is a different plugin.
func sameBundle(a, b plugin.Loaded) bool {
	return strings.EqualFold(a.ArtifactDigest, b.ArtifactDigest) &&
		bytes.Equal(plugin.SigningPayload(a.Manifest), plugin.SigningPayload(b.Manifest))
}

// armOrder lists the indices of list so that every plugin comes after the
// required dependencies it shares the list with. A dependency that is put
// back is then visible to the gate of every plugin that needs it. Members of
// a dependency cycle keep list order among themselves.
func armOrder(list []plugin.Loaded) []int {
	at := make(map[string]int, len(list))
	for i, pl := range list {
		at[pl.Manifest.ID] = i
	}
	const unseen, visiting, done = 0, 1, 2
	state := make([]int, len(list))
	out := make([]int, 0, len(list))
	var visit func(int)
	visit = func(i int) {
		if state[i] != unseen {
			return
		}
		state[i] = visiting
		for _, dep := range list[i].Manifest.Dependencies {
			if j, ok := at[dep.ID]; ok && !dep.Optional {
				visit(j)
			}
		}
		state[i] = done
		out = append(out, i)
	}
	for i := range list {
		visit(i)
	}
	return out
}

// rescanPlugins re-reads the plugin directory and serves what changed there
// without a server restart, then restarts every active runtime, which is
// what the endpoint did before it rescanned.
//
// A plugin is replaced only when its new bundle verifies and, if the plugin
// is active, its runtime arms; otherwise the version that was running stays.
// Plugins arm dependencies first, so a dependency put back fails the gate of
// a new version that needs the newer one. A bundle that is rejected or
// missing never takes the running version down: removing a plugin is a
// lifecycle decision, not a file deletion. The trust policy is the one read
// at startup, so revoking a publisher key still needs a restart.
//
// The new runtime arms before the registry swaps, so for a moment a call can
// reach the new runtime through the old manifest's method table, never the
// reverse; the old bundle tree stays on disk, so assets in flight still read.
//
// yagni: changeMu is held for the whole rescan, so a lifecycle change waits
// for it; with the runtime manager's 5 s start timeout that stays well inside
// the 60 s write timeout for the handful of plugins a server runs. Past about
// ten active plugins, lock per plugin ID instead.
func (s *Server) rescanPlugins(ctx context.Context) (pluginRescanReport, error) {
	reg := &s.plugins
	reg.changeMu.Lock()
	defer reg.changeMu.Unlock()
	report := pluginRescanReport{ActivePlugins: []string{}, Changes: []pluginRescanChange{}, Rejected: []pluginRescanRejection{}}

	next := slices.Clone(reg.snapshot())
	at := make(map[string]int, len(next))
	for i, pl := range next {
		at[pl.Manifest.ID] = i
	}
	prior := map[string]plugin.Loaded{} // the running version of each upgraded plugin
	changeAt := map[string]int{}        // index into report.Changes
	if reg.dir != "" {
		serverVersion, _ := plugin.ServerSemver(s.build.ServerVersion)
		loaded, outcomes, err := plugin.Loader{Dir: reg.dir, CacheDir: reg.cacheDir, Policy: reg.policy, ServerVersion: serverVersion}.Load()
		if err != nil {
			return report, fmt.Errorf("plugin rescan: %w", err)
		}
		for _, o := range outcomes {
			if !o.Loaded {
				bundle := filepath.Base(o.BundlePath)
				report.Rejected = append(report.Rejected, pluginRescanRejection{Bundle: bundle, Reason: o.Reason})
				s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.rejected", Decision: "deny", Reason: o.Reason, Metadata: map[string]string{"bundle": bundle, "reason": "rescan"}})
			}
		}
		for _, pl := range loaded {
			pid := pl.Manifest.ID
			i, known := at[pid]
			if known && sameBundle(next[i], pl) {
				continue
			}
			change := pluginRescanChange{ID: pid, To: pl.Manifest.Version, Outcome: "added"}
			if known {
				prior[pid] = next[i]
				change.From, change.Outcome = next[i].Manifest.Version, "upgraded"
				next[i] = pl
			} else {
				at[pid] = len(next)
				next = append(next, pl)
			}
			changeAt[pid] = len(report.Changes)
			report.Changes = append(report.Changes, change)
		}
	}
	// Record every changed plugin before any dependency gate reads a version;
	// loadPlugins explains why the order matters.
	for _, c := range report.Changes {
		s.recordPluginInstallation(next[at[c.ID]])
	}
	for _, i := range armOrder(next) {
		pl := next[i]
		pid := pl.Manifest.ID
		inst, ok := s.store.PluginInstallation(pid)
		if !ok || inst.Status != model.PluginStatusActive {
			continue
		}
		report.ActivePlugins = append(report.ActivePlugins, pid)
		if s.pluginRuntime == nil {
			continue
		}
		c, changed := changeAt[pid]
		reason := ""
		if unmet := s.unmetActiveDependencies(pl.Manifest); len(unmet) > 0 {
			reason = "required dependencies not active: " + strings.Join(unmet, ", ")
		} else {
			_, err := s.pluginRuntime.Start(ctx, pl)
			armed, isArmed := s.pluginRuntime.ArmedBundle(pid)
			switch {
			case err == nil:
				report.Restarted++
				continue
			case changed && isArmed && sameBundle(armed, pl):
				// The new generation armed; only retiring the old one failed.
				report.Restarted++
				s.logger.Printf("plugin rescan: %s armed with a degraded retirement: %v", pid, err)
				continue
			case !changed && isArmed:
				// A restart that failed leaves the running generation serving.
				s.logger.Printf("plugin rescan: %s restart failed, the running generation keeps serving: %v", pid, err)
				s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: err.Error(), Metadata: map[string]string{"plugin_id": pid, "state": plugin.RuntimeStateArmed, "reason": "rescan restart"}})
				continue
			}
			reason = err.Error()
		}
		s.logger.Printf("plugin rescan: %s not armed: %s", pid, reason)
		s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.runtime", Decision: "deny", Reason: reason, Metadata: map[string]string{"plugin_id": pid, "version": pl.Manifest.Version, "reason": "rescan"}})
		if !changed {
			continue
		}
		report.Changes[c].Reason = reason
		if old, upgraded := prior[pid]; upgraded {
			next[i] = old
			s.recordPluginInstallation(old)
			report.Changes[c].Outcome = "kept"
		}
	}
	for _, c := range report.Changes {
		if c.Outcome != "kept" {
			s.recordAudit(model.AuditEvent{ID: id.New("audit"), Action: "plugin.loaded", Decision: "allow", Metadata: map[string]string{"plugin_id": c.ID, "version": c.To, "reason": "rescan"}})
		}
	}
	// Startup serves the loader's order, which is by ID; an added plugin
	// would otherwise move the listings around.
	slices.SortStableFunc(next, func(a, b plugin.Loaded) int { return strings.Compare(a.Manifest.ID, b.Manifest.ID) })
	reg.replace(next)
	report.OK = true
	s.logger.Printf("plugin rescan: %d changed, %d rejected, %d runtimes restarted", len(report.Changes), len(report.Rejected), report.Restarted)
	return report, nil
}

// handlePluginsHotReload serves POST /api/plugins/reload: rescan the plugin
// directory and restart the active runtimes (rescanPlugins).
func (s *Server) handlePluginsHotReload(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "plugin.status.inspect", "plugin:admin") {
		return
	}
	// The rescan outlives a client that hangs up: stopping halfway would
	// leave runtimes and the registry naming different bundles.
	report, err := s.rescanPlugins(context.WithoutCancel(r.Context()))
	meta := map[string]string{
		"active_plugins": fmt.Sprintf("%d", len(report.ActivePlugins)),
		"restarted":      fmt.Sprintf("%d", report.Restarted),
		"rejected":       fmt.Sprintf("%d", len(report.Rejected)),
	}
	if len(report.Changes) > 0 {
		lines := make([]string, 0, len(report.Changes))
		for _, c := range report.Changes {
			line := fmt.Sprintf("%s %s->%s %s", c.ID, c.From, c.To, c.Outcome)
			if c.Reason != "" {
				line += " (" + c.Reason + ")"
			}
			lines = append(lines, line)
		}
		meta["changes"] = strings.Join(lines, "; ")
	}
	event := model.AuditEvent{ID: id.New("audit"), Action: "plugin.reload", Scope: "plugin:admin", Decision: "allow", Metadata: meta}
	if err != nil {
		event.Decision, event.Reason = "deny", err.Error()
		s.recordPrincipalAudit(p, event)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, event)
	writeJSON(w, http.StatusOK, report)
}
