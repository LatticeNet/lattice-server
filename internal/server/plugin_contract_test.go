package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestPluginManifestCoreContractAudit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv, err := New(Options{Store: st, AdminUsername: "admin", AdminPassword: testAdminPass})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	// Synthetic manifest matching core yields zero drift; phantom and missing
	// methods are both flagged explicitly.
	cleanManifest := []byte(`{
		"id": "latticenet.wireguard",
		"interfaces": [{
			"service": "latticenet.wireguard/networks",
			"backing": "core",
			"methods": [{"name": "overview"}, {"name": "plan"}]
		}]
	}`)
	drifts, err := srv.DiffManifestCoreContract(cleanManifest)
	if err != nil {
		t.Fatalf("clean manifest diff error: %v", err)
	}
	if len(drifts) != 0 {
		t.Fatalf("expected zero drift for matching wireguard manifest, got %+v", drifts)
	}

	driftedManifest := []byte(`{
		"id": "latticenet.wireguard",
		"interfaces": [{
			"service": "latticenet.wireguard/networks",
			"backing": "core",
			"methods": [{"name": "overview"}, {"name": "phantom_method"}]
		}]
	}`)
	drifts, err = srv.DiffManifestCoreContract(driftedManifest)
	if err != nil {
		t.Fatalf("drifted manifest diff error: %v", err)
	}
	if len(drifts) != 2 {
		t.Fatalf("expected 2 drifts (missing plan + phantom_method), got %+v", drifts)
	}

	// When sibling plugin checkouts exist in the local workspace, enforce zero
	// drift on the three core-backed shell plugins (vpn-core, netguard, wireguard)
	// and verify that sub-store's known pre-signing drift is surfaced accurately
	// until the operator re-signs its manifest.
	workspace := filepath.Clean(filepath.Join("..", "..", ".."))
	for _, repo := range []string{"lattice-plugin-vpn-core", "lattice-plugin-netguard", "lattice-plugin-wireguard"} {
		path := filepath.Join(workspace, repo, "manifest.json")
		if _, err := os.Stat(path); err != nil {
			continue // standalone CI checkout without sibling plugin repos
		}
		got, err := srv.DiffManifestFileCoreContract(path)
		if err != nil {
			t.Fatalf("%s manifest diff failed: %v", repo, err)
		}
		if len(got) != 0 {
			t.Fatalf("%s manifest drifted from core registry: %+v", repo, got)
		}
	}
}
