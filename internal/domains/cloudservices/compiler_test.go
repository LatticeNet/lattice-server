package cloudservices

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func testWGKey(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func TestCompileQuadletBindsToWireGuardByDefaultAndRejectsControlChars(t *testing.T) {
	unit, err := CompileQuadletSystemdUnit(model.WorkloadUnit{
		ID:          "wl_01j9z2k4m8n6p4q2",
		Slug:        "vaultwarden",
		Name:        "Vaultwarden",
		Image:       "ghcr.io/dani-garcia/vaultwarden:1.32.0",
		ListenPort:  8080,
		ListenProto: "tcp",
		EnvVars:     map[string]string{"DOMAIN": "https://vw.example.org"},
		MemoryMaxMB: 512,
	}, "10.66.0.14/24")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "PublishPort=10.66.0.14:8080:8080/tcp") || !strings.Contains(unit, "MemoryMax=512M") {
		t.Fatalf("expected WireGuard IP port binding and MemoryMax, got:\n%s", unit)
	}

	if _, err := CompileQuadletSystemdUnit(model.WorkloadUnit{
		Slug:  "bad-wl",
		Name:  "Bad",
		Image: "alpine\nExecStart=/bin/sh",
	}, ""); err == nil {
		t.Fatal("expected newline injection in Image to fail validation")
	}

	if _, err := CompileQuadletSystemdUnit(model.WorkloadUnit{
		Slug:    "bad-env",
		Name:    "Bad Env",
		Image:   "alpine:3.20",
		EnvVars: map[string]string{"BAD-KEY": "1"},
	}, ""); err == nil {
		t.Fatal("expected invalid env key to fail validation")
	}
}

func TestCompileCaddyTailscaleAndWGValidation(t *testing.T) {
	caddy := CompileCaddyIngressFragment([]model.PublishedRoute{
		{
			ID:          "rt_01j9z2k4m8n6p4q2",
			Hostname:    "vw.example.org",
			IngressMode: model.IngressModeDirect,
			OriginRef:   "http://10.66.0.14:8080",
			AuthPolicy:  "passkey_session",
			Enabled:     true,
		},
		{
			ID:        "rt_injected",
			Hostname:  "evil.example.org {\n respond 200",
			OriginRef: "127.0.0.1:8080",
			Enabled:   true,
		},
	})
	if !strings.Contains(caddy, "vw.example.org") || !strings.Contains(caddy, "reverse_proxy http://10.66.0.14:8080") {
		t.Fatalf("unexpected caddy fragment:\n%s", caddy)
	}
	if strings.Contains(caddy, "evil.example.org") {
		t.Fatalf("injected route should have been rejected:\n%s", caddy)
	}

	ts := CompileTailscaleCoexistenceScript()
	if strings.Contains(ts, " ERR") || !strings.Contains(ts, "--accept-dns=false --accept-routes=false") {
		t.Fatalf("unexpected tailscale coexistence script:\n%s", ts)
	}

	cfg, err := CompileClientWGConfig(model.WGExternalPeer{
		Name:      "MacBook Pro",
		PublicKey: testWGKey(t),
		Address:   "10.66.99.2/32",
	}, testWGKey(t), testWGKey(t), "vpn.example.org:51820", []string{"1.1.1.1"})
	if err != nil || !strings.Contains(cfg, "Address = 10.66.99.2/32") {
		t.Fatalf("CompileClientWGConfig failed: err=%v cfg=%s", err, cfg)
	}

	if _, err := CompileClientWGConfig(model.WGExternalPeer{
		Name:      "Injected\nPostUp = id",
		PublicKey: testWGKey(t),
		Address:   "10.66.99.3/32",
	}, testWGKey(t), testWGKey(t), "", nil); err == nil {
		t.Fatal("expected newline in peer.Name to fail validation")
	}
}
