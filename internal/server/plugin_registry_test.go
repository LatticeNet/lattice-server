package server

import (
	"slices"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

// add appends plugins to the registry. Tests build registries this way.
func (r *pluginRegistry) add(pls ...plugin.Loaded) {
	r.mu.Lock()
	r.list = append(slices.Clip(r.list), pls...)
	r.mu.Unlock()
}
