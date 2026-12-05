// Command pluginsign signs plugin manifests (v1/v2/v3) and issues time-bounded
// two-tier publisher subkey certificates (`cert-issue`).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cert-issue" {
		runCertIssue(os.Args[2:])
		return
	}

	manifestPath := flag.String("manifest", "", "path to manifest.json")
	seedPath := flag.String("seed", "", "path to 32-byte ed25519 seed (root or subkey)")
	certPath := flag.String("cert", "", "optional path to SigningCertificate JSON when signing with a subkey")
	rootPubB64 := flag.String("root-pub", "", "optional base64 root pubkey for server-parity verification when -cert is set")
	artifactPath := flag.String("artifact", "", "path to the plugin artifact (to verify/compute digest)")
	updateDigest := flag.Bool("update-digest", false, "overwrite digest_sha256 from the artifact instead of erroring on mismatch")
	write := flag.Bool("write", false, "write the signed manifest back to -manifest")
	flag.Parse()

	if *manifestPath == "" || *seedPath == "" {
		fmt.Fprintln(os.Stderr, "pluginsign: -manifest and -seed are required (or use subcommand 'cert-issue')")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*manifestPath)
	must(err, "read manifest")
	var m plugin.Manifest
	must(json.Unmarshal(raw, &m), "parse manifest")

	seed, err := os.ReadFile(*seedPath)
	must(err, "read seed")
	if len(seed) != ed25519.SeedSize {
		fatal(fmt.Sprintf("seed must be %d bytes, got %d", ed25519.SeedSize, len(seed)))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	if *certPath != "" {
		certRaw, err := os.ReadFile(*certPath)
		must(err, "read signing certificate")
		var cert plugin.SigningCertificate
		must(json.Unmarshal(certRaw, &cert), "parse signing certificate")
		m.SigningCert = &cert
	}

	isV2OrV3 := m.Schema == plugin.ManifestSchemaV2 || m.Schema == plugin.ManifestSchemaV3
	if *artifactPath != "" {
		art, err := os.ReadFile(*artifactPath)
		must(err, "read artifact")
		digest := plugin.DigestSHA256(art)
		manifestDigest := m.DigestSHA256
		if isV2OrV3 && m.Bundle != nil {
			manifestDigest = m.Bundle.DigestSHA256
		}
		switch {
		case manifestDigest == "" || (manifestDigest != digest && *updateDigest):
			if manifestDigest != "" {
				fmt.Fprintf(os.Stderr, "pluginsign: updating digest %s -> %s\n", manifestDigest, digest)
			}
			if isV2OrV3 && m.Bundle != nil {
				m.Bundle.DigestSHA256 = digest
			} else {
				m.DigestSHA256 = digest
			}
		case manifestDigest != digest:
			fatal(fmt.Sprintf("digest mismatch: manifest=%s artifact=%s (pass -update-digest to overwrite)", manifestDigest, digest))
		}
	}

	payload := plugin.SigningPayload(m)
	sig := ed25519.Sign(priv, payload)
	if !ed25519.Verify(pub, payload, sig) {
		fatal("self-verify failed")
	}
	m.SignatureEd25519 = base64.StdEncoding.EncodeToString(sig)

	out, err := json.MarshalIndent(m, "", "  ")
	must(err, "marshal manifest")
	out = append(out, '\n')

	fmt.Printf("signer pubkey (base64) : %s\n", base64.StdEncoding.EncodeToString(pub))
	digest := m.DigestSHA256
	if isV2OrV3 && m.Bundle != nil {
		digest = m.Bundle.DigestSHA256
	}
	fmt.Printf("artifact digest_sha256 : %s\n", digest)
	fmt.Printf("signature_ed25519      : %s\n", m.SignatureEd25519)
	fmt.Printf("signing payload bytes  : %d\n", len(payload))

	if *write {
		must(os.WriteFile(*manifestPath, out, 0o644), "write manifest") // #nosec G306 -- signed manifest is public
		fmt.Printf("wrote %s\n", *manifestPath)
	} else {
		fmt.Println("--- canonical manifest (not written; pass -write) ---")
		_, err := os.Stdout.Write(out)
		must(err, "print manifest")
	}

	if *artifactPath != "" {
		art, _ := os.ReadFile(*artifactPath)
		trustedKey := pub
		if m.SigningCert != nil {
			if *rootPubB64 == "" {
				fatal("-root-pub is required for server-parity verification when -cert is set")
			}
			rk, err := base64.StdEncoding.DecodeString(*rootPubB64)
			must(err, "decode -root-pub")
			trustedKey = ed25519.PublicKey(rk)
		}
		policy := plugin.TrustPolicy{TrustedPublishers: map[string]ed25519.PublicKey{m.Publisher: trustedKey}}
		if _, err := plugin.VerifyInstallManifest(out, art, policy); err != nil {
			fatal("VerifyInstallManifest (server-parity) FAILED: " + err.Error())
		}
		fmt.Println("VerifyInstallManifest (server-parity): OK")
	}
}

func runCertIssue(args []string) {
	fs := flag.NewFlagSet("cert-issue", flag.ExitOnError)
	rootSeedPath := fs.String("root-seed", "", "path to 32-byte offline root ed25519 seed")
	publisher := fs.String("publisher", "latticenet", "publisher id")
	subkeyID := fs.String("subkey-id", "", "subkey identifier (e.g. rel-2026-12)")
	ttlDays := fs.Int("ttl-days", 90, "certificate validity in days (1..365)")
	subkeySeedOut := fs.String("out-subkey-seed", "", "output path for generated 32-byte subkey seed (0600)")
	certOut := fs.String("out-cert", "", "output path for SigningCertificate JSON")
	_ = fs.Parse(args)

	if *rootSeedPath == "" || *subkeyID == "" || *subkeySeedOut == "" || *certOut == "" {
		fatal("cert-issue requires -root-seed, -subkey-id, -out-subkey-seed, and -out-cert")
	}
	if *ttlDays < 1 || *ttlDays > 365 {
		fatal("-ttl-days must be between 1 and 365")
	}
	rootSeed, err := os.ReadFile(*rootSeedPath)
	must(err, "read root seed")
	if len(rootSeed) != ed25519.SeedSize {
		fatal("root seed must be 32 bytes")
	}
	rootPriv := ed25519.NewKeyFromSeed(rootSeed)
	rootPub := rootPriv.Public().(ed25519.PublicKey)

	subPub, subPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err, "generate subkey")

	now := time.Now().UTC()
	cert := plugin.IssueSigningCertificate(*publisher, *subkeyID, subPub, rootPriv, now, now.AddDate(0, 0, *ttlDays))
	if _, err := plugin.VerifySigningCertificate(cert, rootPub, nil, now, true); err != nil {
		fatal("verify issued certificate: " + err.Error())
	}

	must(os.WriteFile(*subkeySeedOut, subPriv.Seed(), 0o600), "write subkey seed") // #nosec G703 -- operator CLI flag output path
	certRaw, err := json.MarshalIndent(cert, "", "  ")
	must(err, "marshal certificate")
	must(os.WriteFile(*certOut, append(certRaw, '\n'), 0o644), "write certificate") // #nosec G306,G703 -- operator CLI flag public cert output path
	fmt.Printf("issued subkey %s (expires %s), root pubkey=%s\n",
		cert.KeyID, cert.ExpiresAt.Format(time.RFC3339), base64.StdEncoding.EncodeToString(rootPub))
}

func must(err error, ctx string) {
	if err != nil {
		fatal(ctx + ": " + err.Error())
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "pluginsign:", msg)
	os.Exit(1)
}
