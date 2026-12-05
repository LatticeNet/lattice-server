package plugin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func buildUIDomainArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("<!doctype html><html><body>ui-domain</body></html>")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "ui/index.html",
		Mode:     0o644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTwoTierSigningCertificateAndUIDomainBundleV3(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subPub, subPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := IssueSigningCertificate("latticenet", "rel-2026-12", subPub, rootPriv, now.Add(-time.Minute), now.Add(24*time.Hour))

	artifact := buildUIDomainArchive(t)
	m := Manifest{
		Schema:       ManifestSchemaV3,
		Kind:         KindUIDomain,
		ID:           "latticenet.netguard",
		Name:         "NetGuard UI Domain",
		Type:         TypeSystem,
		Version:      "0.3.0",
		Publisher:    "latticenet",
		Capabilities: []string{"netguard:read", "netguard:admin"},
		SigningCert:  &cert,
		Bundle: &BundleSpec{
			Format:       BundleFormatTarGzip,
			DigestSHA256: DigestSHA256(artifact),
		},
		Runtime: &RuntimeSpec{
			Protocol: RuntimeProtocolNone,
		},
		UIRuntime: &UIRuntimeSpec{
			Mode:          UIRuntimeModeSandbox,
			Entrypoint:    "ui/index.html",
			BridgeVersion: UIBridgeVersion1,
		},
		Compatibility: &CompatibilitySpec{
			Server:          ">=0.3.0",
			DashboardHost:   ">=0.3.0",
			RuntimeProtocol: "none",
		},
		Interfaces: []InterfaceContract{
			{
				Service: "latticenet.netguard/rules",
				Backing: BackingCore,
				MethodSpecs: []InterfaceMethod{
					{Name: "list", Effect: InterfaceEffectRead, Scopes: []string{"netguard:read"}},
				},
			},
		},
	}
	sig := ed25519.Sign(subPriv, SigningPayload(m))
	m.SignatureEd25519 = base64.StdEncoding.EncodeToString(sig)

	policy := TrustPolicy{
		TrustedPublishers: map[string]ed25519.PublicKey{"latticenet": rootPub},
		RevokedSubkeys:    map[string]bool{},
	}
	if err := VerifyManifest(m, artifact, policy); err != nil {
		t.Fatalf("expected valid two-tier v3 ui-domain manifest, got: %v", err)
	}

	extracted, err := ExtractBundleV2(t.TempDir(), m, artifact, "linux/arm64", DefaultBundleLimits(), policy)
	if err != nil {
		t.Fatalf("ExtractBundleV2 failed on runtime-less ui-domain: %v", err)
	}
	if extracted.RuntimePath != "" {
		t.Fatalf("expected empty RuntimePath for ui-domain, got %q", extracted.RuntimePath)
	}
	if extracted.UIEntry == "" {
		t.Fatal("expected UIEntry to be populated")
	}

	// Revoking the subkey must immediately reject verification without rotating rootPub.
	policy.RevokedSubkeys["rel-2026-12"] = true
	if err := VerifyManifest(m, artifact, policy); err == nil {
		t.Fatal("expected revoked subkey to fail verification")
	}
}
