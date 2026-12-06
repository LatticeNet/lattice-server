package server

import (
	"context"
	"path/filepath"
	"strings"
	"sync"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/plugin"
)

// pluginRegistry is the verified plugin set the server serves from. Plugin
// listings, plugin calls, UI asset requests and capability checks all read
// it; startup fills it. A published slice is never written again, so a
// reader takes snapshot() and works on it without holding the lock.
type pluginRegistry struct {
	mu   sync.RWMutex
	list []plugin.Loaded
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
