package plugin

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	sdkplugin "github.com/LatticeNet/lattice-sdk/plugin"
)

const (
	ManifestSchemaV3    = sdkplugin.ManifestSchemaV3
	KindUIDomain        = sdkplugin.KindUIDomain
	KindSandboxEngine   = sdkplugin.KindSandboxEngine
	KindConnector       = sdkplugin.KindConnector
	RuntimeProtocolNone = sdkplugin.RuntimeProtocolNone
)

// SigningCertificate delegates time-bounded publisher signing authority from an
// offline Root Key to an online release subkey (Wave 2 two-tier signing).
type SigningCertificate = sdkplugin.SigningCertificate

// SlotContribution declares a v3 contextual UI slot (node.detail.tab,
// cloud.service.card, etc.).
type SlotContribution = sdkplugin.SlotContribution

// IsManifestV2OrV3 reports whether schema uses the content-addressed bundle v2/v3 contract.
func IsManifestV2OrV3(schema string) bool {
	return schema == ManifestSchemaV2 || schema == ManifestSchemaV3
}

func isManifestV2OrV3(schema string) bool {
	return IsManifestV2OrV3(schema)
}

func isUIDomainRuntimeLess(m Manifest) bool {
	if m.Schema != ManifestSchemaV3 {
		return false
	}
	if m.Kind == KindUIDomain {
		return true
	}
	return m.Runtime != nil && m.Runtime.Protocol == RuntimeProtocolNone
}

// SigningCertificatePayload returns the canonical message signed by the offline
// Root Key when issuing a subkey certificate.
func SigningCertificatePayload(cert SigningCertificate) []byte {
	return []byte(fmt.Sprintf("LATTICE-SIGNING-CERT-V1\n%s\n%s\n%s\n%s\n%d\n%d\n",
		cert.Publisher,
		cert.KeyID,
		cert.SubkeyPublicEd25519,
		strings.Join(cert.AllowedScopes, ","),
		cert.NotBefore.UTC().Unix(),
		cert.ExpiresAt.UTC().Unix(),
	))
}

func certAllowsPluginSigning(scopes []string) bool {
	return slices.Contains(scopes, "*") || slices.Contains(scopes, "plugin:*")
}

// VerifySigningCertificate validates a subkey certificate against rootPub.
// When enforceWindow is true (install/verify time), NotBefore and ExpiresAt are
// enforced against verifyAt. At startup load (enforceWindow == false), an
// already-installed non-revoked bundle remains loadable after subkey rotation,
// while RevokedSubkeys still fails closed immediately.
func VerifySigningCertificate(cert SigningCertificate, rootPub ed25519.PublicKey, revoked map[string]bool, verifyAt time.Time, enforceWindow bool) (ed25519.PublicKey, error) {
	if cert.Publisher == "" || cert.KeyID == "" || cert.SubkeyPublicEd25519 == "" || cert.RootSignatureEd25519 == "" {
		return nil, errors.New("incomplete signing_cert")
	}
	if cert.ExpiresAt.IsZero() {
		return nil, errors.New("signing_cert requires non-zero expires_at")
	}
	if !certAllowsPluginSigning(cert.AllowedScopes) {
		return nil, fmt.Errorf("signing_cert subkey %q lacks plugin:* scope", cert.KeyID)
	}
	if revoked != nil && revoked[cert.KeyID] {
		return nil, fmt.Errorf("signing subkey %q has been revoked", cert.KeyID)
	}
	if enforceWindow {
		if verifyAt.IsZero() {
			verifyAt = time.Now().UTC()
		}
		if !cert.NotBefore.IsZero() && verifyAt.Before(cert.NotBefore) {
			return nil, fmt.Errorf("signing_cert subkey %q is not valid before %s", cert.KeyID, cert.NotBefore.UTC().Format(time.RFC3339))
		}
		if !verifyAt.Before(cert.ExpiresAt) {
			return nil, fmt.Errorf("signing_cert subkey %q expired at %s", cert.KeyID, cert.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	subPub, err := decodePublicKey(cert.SubkeyPublicEd25519)
	if err != nil {
		return nil, fmt.Errorf("invalid subkey_public_ed25519: %w", err)
	}
	rootSig, err := decodeSignature(cert.RootSignatureEd25519)
	if err != nil {
		return nil, fmt.Errorf("invalid root_signature_ed25519: %w", err)
	}
	if !ed25519.Verify(rootPub, SigningCertificatePayload(cert), rootSig) {
		return nil, errors.New("invalid signing_cert root signature")
	}
	return subPub, nil
}

func validateManifestV3Taxonomy(m Manifest) error {
	if m.Schema != ManifestSchemaV3 {
		return nil
	}
	switch m.Kind {
	case KindUIDomain:
		if m.Runtime != nil {
			if m.Runtime.Protocol != RuntimeProtocolNone {
				return fmt.Errorf("manifest v3 kind %q must use runtime protocol %q (or omit runtime)", KindUIDomain, RuntimeProtocolNone)
			}
			if len(m.Runtime.Entrypoints) > 0 {
				return fmt.Errorf("manifest v3 kind %q with runtime protocol %q cannot declare runtime entrypoints", KindUIDomain, RuntimeProtocolNone)
			}
		}
		for _, iface := range m.Interfaces {
			if iface.EffectiveBacking() != BackingCore {
				return fmt.Errorf("manifest v3 kind %q interface %q must declare backing %q", KindUIDomain, iface.Service, BackingCore)
			}
		}
	case KindSandboxEngine, KindConnector:
		if m.Runtime == nil || (m.Runtime.Protocol != RuntimeProtocolStdioJSONV1 && m.Runtime.Protocol != RuntimeProtocolStdioJSONV2) {
			return fmt.Errorf("manifest v3 kind %q requires stdio-json-v1 or stdio-json-v2 runtime", m.Kind)
		}
	default:
		return fmt.Errorf("manifest v3 requires kind (%q, %q, or %q); got %q", KindUIDomain, KindSandboxEngine, KindConnector, m.Kind)
	}
	return nil
}

// ParseRevocationsJSON parses a {"revoked_subkeys": ["subkey-id", ...]} file.
func ParseRevocationsJSON(raw []byte) (map[string]bool, error) {
	var doc struct {
		RevokedSubkeys []string `json:"revoked_subkeys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode revocations: %w", err)
	}
	out := make(map[string]bool, len(doc.RevokedSubkeys))
	for _, id := range doc.RevokedSubkeys {
		if id != "" {
			out[id] = true
		}
	}
	return out, nil
}

// IssueSigningCertificate signs a new SigningCertificate using rootPriv.
func IssueSigningCertificate(publisher, keyID string, subPub ed25519.PublicKey, rootPriv ed25519.PrivateKey, notBefore, expiresAt time.Time) SigningCertificate {
	cert := SigningCertificate{
		KeyID:               keyID,
		Publisher:           publisher,
		SubkeyPublicEd25519: base64.StdEncoding.EncodeToString(subPub),
		AllowedScopes:       []string{"plugin:*", "console", "release"},
		NotBefore:           notBefore.UTC(),
		ExpiresAt:           expiresAt.UTC(),
	}
	sig := ed25519.Sign(rootPriv, SigningCertificatePayload(cert))
	cert.RootSignatureEd25519 = base64.StdEncoding.EncodeToString(sig)
	return cert
}
