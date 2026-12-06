package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// add appends plugins to the registry. Tests build registries this way.
func (r *pluginRegistry) add(pls ...plugin.Loaded) {
	r.mu.Lock()
	r.list = append(slices.Clip(r.list), pls...)
	r.mu.Unlock()
}

// rescanFixture is a plugin directory the test rewrites under a running
// server, the way an operator replaces a bundle on the control plane.
type rescanFixture struct {
	root    string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	srv     *Server
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
}

func newRescanFixture(t *testing.T) *rescanFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &rescanFixture{root: t.TempDir(), pub: pub, priv: priv}
}

var rescanEntry = "bin/" + runtime.GOOS + "-" + runtime.GOARCH + "/plugin"

// archive builds a bundle whose UI page is page.
func (f *rescanFixture) archive(t *testing.T, page string) []byte {
	t.Helper()
	return makeServerPluginV2Archive(t, map[string][]byte{
		rescanEntry:     []byte("#!/bin/sh\nread line\necho '{\"ok\":true,\"result\":{}}'\n"),
		"ui/index.html": []byte("<!doctype html>" + page),
	})
}

// write puts a signed bundle for id at version into the plugin directory,
// replacing whatever bundle was there, and returns its digest.
func (f *rescanFixture) write(t *testing.T, id, version, page string, deps []plugin.DependencySpec, signer ed25519.PrivateKey) string {
	t.Helper()
	return f.writeArchive(t, id, version, f.archive(t, page), deps, signer)
}

// writeArchive signs a manifest for archive and puts both in the plugin
// directory, so a test can re-sign the same bytes under a new manifest.
func (f *rescanFixture) writeArchive(t *testing.T, id, version string, archive []byte, deps []plugin.DependencySpec, signer ed25519.PrivateKey) string {
	t.Helper()
	entry := rescanEntry
	m := plugin.Manifest{
		Schema: plugin.ManifestSchemaV2,
		ID:     id, Name: id, Type: plugin.TypeSystem, Version: version,
		Publisher: "latticenet", Capabilities: []string{"node:read"},
		Bundle:  &plugin.BundleSpec{Format: plugin.BundleFormatTarGzip, DigestSHA256: plugin.DigestSHA256(archive)},
		Runtime: &plugin.RuntimeSpec{Protocol: plugin.RuntimeProtocolStdioJSONV1, Entrypoints: map[string]string{runtime.GOOS + "/" + runtime.GOARCH: entry}},
		UIRuntime: &plugin.UIRuntimeSpec{
			Mode: plugin.UIRuntimeModeSandbox, Entrypoint: "ui/index.html", BridgeVersion: plugin.UIBridgeVersion1,
		},
		Compatibility: &plugin.CompatibilitySpec{Server: ">=0.2.1", DashboardHost: ">=1", RuntimeProtocol: ">=1"},
		Dependencies:  deps,
		Interfaces: []plugin.InterfaceContract{{
			Service:     id + "/items",
			Backing:     plugin.BackingRuntime,
			MethodSpecs: []plugin.InterfaceMethod{{Name: "list", Effect: plugin.InterfaceEffectRead, Scopes: []string{"proxy:read"}}},
		}},
	}
	m.SignatureEd25519 = base64.RawStdEncoding.EncodeToString(ed25519.Sign(signer, plugin.SigningPayload(m)))
	dir := filepath.Join(f.root, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestJSON, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifestJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifact"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	return m.Bundle.DigestSHA256
}

func (f *rescanFixture) start(t *testing.T) {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	f.srv, err = newClockedServer(t, Options{
		Store: st, AdminPassword: testAdminPass, DisableRenewalScheduler: true,
		PluginDir: f.root, PluginBundleCacheDir: t.TempDir(), PluginRuntimeDir: t.TempDir(),
		PluginTrust: plugin.TrustPolicy{TrustedPublishers: map[string]ed25519.PublicKey{"latticenet": f.pub}},
		PublicURL:   "https://lattice.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.handler = f.srv.Handler()
	f.cookies, f.csrf = loginSession(t, f.handler)
}

func (f *rescanFixture) activate(t *testing.T, id string) {
	t.Helper()
	for _, status := range []string{model.PluginStatusInstalled, model.PluginStatusActive} {
		res := doJSON(t, f.handler, http.MethodPost, "/api/plugins/lifecycle", `{"id":"`+id+`","status":"`+status+`"}`, f.cookies, f.csrf)
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("lifecycle %s %s: status=%d body=%s", id, status, res.StatusCode, body)
		}
	}
}

func (f *rescanFixture) reload(t *testing.T) pluginRescanReport {
	t.Helper()
	res := doJSON(t, f.handler, http.MethodPost, "/api/plugins/reload", `{}`, f.cookies, f.csrf)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reload: status=%d body=%s", res.StatusCode, body)
	}
	var report pluginRescanReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("reload body %s: %v", body, err)
	}
	return report
}

// page fetches a bundle's UI entry at digest and returns status and body.
func (f *rescanFixture) page(t *testing.T, id, digest string) (int, string) {
	t.Helper()
	res := doJSON(t, f.handler, http.MethodGet, "/api/plugins/assets/"+id+"/"+digest+"/ui/index.html", "", f.cookies, "")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, string(body)
}

func (f *rescanFixture) servedDigest(t *testing.T, id string) string {
	t.Helper()
	loaded, ok := f.srv.loadedPlugin(id)
	if !ok {
		t.Fatalf("%s is not loaded", id)
	}
	return loaded.ArtifactDigest
}

func TestPluginRescanServesANewBundleWithoutARestart(t *testing.T) {
	f := newRescanFixture(t)
	oldDigest := f.write(t, "test.rescan", "0.2.1-alpha.1", "<main>one</main>", nil, f.priv)
	f.start(t)
	f.activate(t, "test.rescan")
	if code, body := f.page(t, "test.rescan", oldDigest); code != http.StatusOK || !strings.Contains(body, "one") {
		t.Fatalf("first version page: status=%d body=%q", code, body)
	}

	newDigest := f.write(t, "test.rescan", "0.2.1-alpha.2", "<main>two</main>", nil, f.priv)
	report := f.reload(t)
	want := []pluginRescanChange{{ID: "test.rescan", From: "0.2.1-alpha.1", To: "0.2.1-alpha.2", Outcome: "upgraded"}}
	if !slices.Equal(report.Changes, want) || len(report.Rejected) != 0 || report.Restarted != 1 {
		t.Fatalf("report = %+v, want one upgrade and one restarted runtime", report)
	}
	if got := f.servedDigest(t, "test.rescan"); !strings.EqualFold(got, newDigest) {
		t.Fatalf("served digest %s, want the new bundle %s", got, newDigest)
	}
	if code, body := f.page(t, "test.rescan", newDigest); code != http.StatusOK || !strings.Contains(body, "two") {
		t.Fatalf("new version page: status=%d body=%q", code, body)
	}
	if code, _ := f.page(t, "test.rescan", oldDigest); code == http.StatusOK {
		t.Fatal("the replaced bundle's digest still serves")
	}
	inst, _ := f.srv.store.PluginInstallation("test.rescan")
	if inst.Version != "0.2.1-alpha.2" || inst.Status != model.PluginStatusActive || !strings.EqualFold(inst.ArtifactSHA256, newDigest) {
		t.Fatalf("installation = %+v, want the new version still active", inst)
	}
	if !f.srv.pluginRuntime.IsArmed("test.rescan") {
		t.Fatal("runtime is not armed after the upgrade")
	}

	// Nothing changed on disk: the endpoint still restarts active runtimes,
	// as it did before it rescanned, and reports no change.
	again := f.reload(t)
	if len(again.Changes) != 0 || again.Restarted != 1 || !slices.Equal(again.ActivePlugins, []string{"test.rescan"}) {
		t.Fatalf("idle rescan report = %+v", again)
	}
}

func TestPluginRescanKeepsTheRunningVersionWhenTheNewBundleIsRejected(t *testing.T) {
	f := newRescanFixture(t)
	oldDigest := f.write(t, "test.rescan", "0.2.1-alpha.1", "<main>one</main>", nil, f.priv)
	f.start(t)
	f.activate(t, "test.rescan")

	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.write(t, "test.rescan", "0.2.1-alpha.2", "<main>two</main>", nil, stranger)
	report := f.reload(t)
	if len(report.Rejected) != 1 || len(report.Changes) != 0 {
		t.Fatalf("report = %+v, want the untrusted bundle rejected and nothing changed", report)
	}
	if got := f.servedDigest(t, "test.rescan"); !strings.EqualFold(got, oldDigest) {
		t.Fatalf("served digest %s, want the running bundle %s", got, oldDigest)
	}
	if code, body := f.page(t, "test.rescan", oldDigest); code != http.StatusOK || !strings.Contains(body, "one") {
		t.Fatalf("running version page after a rejected rescan: status=%d body=%q", code, body)
	}
}

// A dependency that is put back must fail the gate of a dependent's new
// version that needs it. test.app sorts before test.base, so without arming
// dependencies first the app's upgrade would arm against a base version the
// rescan then rolls back.
func TestPluginRescanPutsBackADependentWhenItsDependencyIsPutBack(t *testing.T) {
	f := newRescanFixture(t)
	f.write(t, "test.dep", "0.1.0", "<main>dep</main>", nil, f.priv)
	baseDigest := f.write(t, "test.base", "0.2.0", "<main>base</main>", nil, f.priv)
	appDigest := f.write(t, "test.app", "0.2.0", "<main>app</main>", []plugin.DependencySpec{{ID: "test.base", Version: ">=0.2.0"}}, f.priv)
	f.start(t)
	f.activate(t, "test.base")
	f.activate(t, "test.app")

	f.write(t, "test.base", "0.3.0", "<main>base 3</main>", []plugin.DependencySpec{{ID: "test.dep"}}, f.priv)
	f.write(t, "test.app", "0.3.0", "<main>app 3</main>", []plugin.DependencySpec{{ID: "test.base", Version: ">=0.3.0"}}, f.priv)
	report := f.reload(t)
	outcomes := map[string]string{}
	for _, c := range report.Changes {
		outcomes[c.ID] = c.Outcome
	}
	if outcomes["test.base"] != "kept" || outcomes["test.app"] != "kept" {
		t.Fatalf("report = %+v, want both upgrades kept back", report)
	}
	if got := f.servedDigest(t, "test.app"); !strings.EqualFold(got, appDigest) {
		t.Fatalf("test.app serves %s, want the running bundle %s", got, appDigest)
	}
	if got := f.servedDigest(t, "test.base"); !strings.EqualFold(got, baseDigest) {
		t.Fatalf("test.base serves %s, want the running bundle %s", got, baseDigest)
	}
	if armed, ok := f.srv.pluginRuntime.ArmedBundle("test.app"); !ok || !strings.EqualFold(armed.ArtifactDigest, appDigest) {
		t.Fatalf("test.app runtime runs %+v, want the running bundle", armed.Manifest.Version)
	}
}

// A manifest re-signed over the same artifact (a narrowed scope, a version
// bump) is a change, not "the same bundle".
func TestPluginRescanAppliesAManifestOnlyChange(t *testing.T) {
	f := newRescanFixture(t)
	archive := f.archive(t, "<main>one</main>")
	digest := f.writeArchive(t, "test.rescan", "0.2.1-alpha.1", archive, nil, f.priv)
	f.start(t)
	f.activate(t, "test.rescan")

	if again := f.writeArchive(t, "test.rescan", "0.2.1-alpha.2", archive, nil, f.priv); again != digest {
		t.Fatalf("re-signing changed the artifact digest: %s != %s", again, digest)
	}
	report := f.reload(t)
	want := []pluginRescanChange{{ID: "test.rescan", From: "0.2.1-alpha.1", To: "0.2.1-alpha.2", Outcome: "upgraded"}}
	if !slices.Equal(report.Changes, want) {
		t.Fatalf("report = %+v, want the re-signed manifest applied", report)
	}
	if loaded, _ := f.srv.loadedPlugin("test.rescan"); loaded.Manifest.Version != "0.2.1-alpha.2" {
		t.Fatalf("registry serves manifest %s, want 0.2.1-alpha.2", loaded.Manifest.Version)
	}
}

func TestPluginRescanPutsBackTheRunningVersionWhenTheUpgradeCannotArm(t *testing.T) {
	f := newRescanFixture(t)
	f.write(t, "test.dep", "0.1.0", "<main>dep</main>", nil, f.priv)
	oldDigest := f.write(t, "test.rescan", "0.2.1-alpha.1", "<main>one</main>", nil, f.priv)
	f.start(t)
	f.activate(t, "test.rescan") // test.dep stays verified, not active

	f.write(t, "test.rescan", "0.2.1-alpha.2", "<main>two</main>", []plugin.DependencySpec{{ID: "test.dep"}}, f.priv)
	report := f.reload(t)
	if len(report.Changes) != 1 || report.Changes[0].Outcome != "kept" || !strings.Contains(report.Changes[0].Reason, "test.dep (not active)") {
		t.Fatalf("report = %+v, want the upgrade kept back for its inactive dependency", report)
	}
	if got := f.servedDigest(t, "test.rescan"); !strings.EqualFold(got, oldDigest) {
		t.Fatalf("served digest %s, want the running bundle %s", got, oldDigest)
	}
	inst, _ := f.srv.store.PluginInstallation("test.rescan")
	if inst.Version != "0.2.1-alpha.1" || !strings.EqualFold(inst.ArtifactSHA256, oldDigest) {
		t.Fatalf("installation = %+v, want it to name the version still running", inst)
	}
	if code, body := f.page(t, "test.rescan", oldDigest); code != http.StatusOK || !strings.Contains(body, "one") {
		t.Fatalf("running version page: status=%d body=%q", code, body)
	}
}
