package plugin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const (
	TypeSystem = "system"
	TypeWasm   = "wasm"
	TypeWorker = "worker"

	RiskRead  = "read"
	RiskWrite = "write"
	RiskHost  = "host"
)

type Manifest struct {
	Schema           string              `json:"schema,omitempty"`
	Kind             string              `json:"kind,omitempty"`
	ID               string              `json:"id"`
	Name             string              `json:"name"`
	Type             string              `json:"type"`
	Capabilities     []string            `json:"capabilities"`
	Version          string              `json:"version,omitempty"`
	Entrypoint       string              `json:"entrypoint,omitempty"`
	Publisher        string              `json:"publisher,omitempty"`
	DigestSHA256     string              `json:"digest_sha256,omitempty"`
	SignatureEd25519 string              `json:"signature_ed25519,omitempty"`
	SigningCert      *SigningCertificate `json:"signing_cert,omitempty"`
	ProvidesDrivers  []string            `json:"provides_drivers,omitempty"`
	Bundle           *BundleSpec         `json:"bundle,omitempty"`
	Runtime          *RuntimeSpec        `json:"runtime,omitempty"`
	UIRuntime        *UIRuntimeSpec      `json:"ui_runtime,omitempty"`
	Compatibility    *CompatibilitySpec  `json:"compatibility,omitempty"`
	MinServer        string              `json:"min_server,omitempty"`
	HostAccess       *HostAccessSpec     `json:"host_access,omitempty"`
	// UI + Interfaces are the design-10 dashboard contributions: declarative data
	// (nav/views) + the interfaces the plugin exposes. They are covered by the
	// signature (see SigningPayload) so a tampered contribution fails verification.
	UI         *ManifestUI         `json:"ui,omitempty"`
	Interfaces []InterfaceContract `json:"interfaces,omitempty"`
	// Dependencies declares plugin-to-plugin requirements (design-18 D3/E1).
	// Required dependencies gate both load and activation; optional ones are
	// advisory. Covered by the v2 signing payload like every other field.
	Dependencies []DependencySpec `json:"dependencies,omitempty"`
}

// DependencySpec names one required or optional plugin dependency. Version is
// a comparator set (">=0.8.0-alpha.5, <0.9"); empty means any installed
// version. A missing required dependency refuses load; a present-but-inactive
// one refuses activation.
type DependencySpec struct {
	ID       string `json:"id"`
	Version  string `json:"version,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

type TrustPolicy struct {
	TrustedPublishers map[string]ed25519.PublicKey
	RevokedSubkeys    map[string]bool
	// AllowUnsignedHostRisk opts OUT of signature enforcement for host-risk
	// plugins. The zero value is fail-closed: host-risk plugins require a trusted
	// publisher signature unless an operator explicitly sets this true (dev only).
	AllowUnsignedHostRisk bool
}

type trustPolicyJSON struct {
	TrustedPublishers     map[string]string `json:"trusted_publishers"`
	RevokedSubkeys        []string          `json:"revoked_subkeys,omitempty"`
	AllowUnsignedHostRisk bool              `json:"allow_unsigned_host_risk"`
}

var capabilityRisk = map[string]string{
	"audit:read": RiskRead,
	// http:egress is host-risk: arbitrary outbound HTTP is a powerful primitive
	// (data exfiltration, SSRF surface), so a plugin carrying it must be signed by
	// a trusted publisher (enforced via manifestHasRisk(RiskHost) in
	// VerifyManifest). It is intentionally exempt from the system-only restriction
	// (see hostRiskExemptForNonSystem) so a SIGNED third-party wasm plugin may
	// still request guarded egress through the broker.
	"http:egress":          RiskHost,
	"http:operator-target": RiskHost,
	"kv:read":              RiskRead,
	"monitor:read":         RiskRead,
	"netguard:read":        RiskRead,
	"netpolicy:read":       RiskRead,
	"node:read":            RiskRead,
	"static:read":          RiskRead,
	"task:read":            RiskRead,
	"wireguard:read":       RiskRead,
	"kv:write":             RiskWrite,
	"log:write":            RiskWrite,
	"notify:send":          RiskWrite,
	"ddns:admin":           RiskHost,
	"monitor:admin":        RiskHost,
	"netguard:admin":       RiskHost,
	"network:apply":        RiskHost,
	"network:plan":         RiskHost,
	"netpolicy:admin":      RiskHost,
	"node:admin":           RiskHost,
	"static:write":         RiskHost,
	// subscription:serve lets a plugin produce the BODY of a subscription the
	// core serves on an unauthenticated public URL. It grants no route, no port,
	// no listener, no response header and no access to the share's token - the
	// core keeps all of that. It is host-risk and deliberately absent from
	// hostRiskExemptForNonSystem: what the plugin returns is what a proxy client
	// consumes, so it must come from a trusted publisher and a system plugin. A
	// general http:serve capability was rejected for handing token checking and
	// rate limiting to plugin code.
	"subscription:serve": RiskHost,
	"task:run":           RiskHost,
	// task:schedule lets a plugin have the server call its own methods on a
	// cron schedule (design 28). Host-risk, so system-only and signed: it is
	// the one way a plugin's code, egress included, runs without an operator
	// or core asking for that run.
	"task:schedule": RiskHost,
	"tunnel:admin":  RiskHost,
	// wireguard:admin authorizes planning and administering WireGuard interface
	// state on nodes (design-13 D10). Host-risk like netguard:admin: the rendered
	// plan reshapes a node's network reachability, so it stays system-only and
	// trusted-publisher signed. wireguard:read is the matching read-side scope so
	// the WireGuard surface no longer piggybacks on fleet-wide node:read.
	"wireguard:admin": RiskHost,
	// Inter-plugin RPC (design-09 §F). rpc:expose lets a plugin register a
	// callable service; rpc:call lets a plugin invoke another plugin's service
	// through the broker. Both are host-risk (system-only, signed in prod): a
	// plugin reaching into another plugin's logic is a powerful primitive that
	// must go through the operator's trust policy, the capability gate, the
	// server-owned registry's directed allow-list, and the audit log.
	"rpc:call":   RiskHost,
	"rpc:expose": RiskHost,
	// Encrypted plugin secret storage (spec §9.4). Reversible credentials, private
	// keys, and generated tokens are held here rather than in KV, which is plaintext
	// at rest. Both are host-risk — so system-only, and signed by a trusted publisher
	// — because the value a plugin stores here is exactly the material an attacker
	// wants, and because secret:read on a compromised plugin reads back everything it
	// ever wrote. Deliberately absent from hostRiskExemptForNonSystem: unlike guarded
	// egress, there is no broker check that makes handing a sandboxed third party a
	// key vault safe.
	"secret:read":  RiskHost,
	"secret:write": RiskHost,
}

// hostRiskExemptForNonSystem lists host-risk capabilities that non-system plugins
// (wasm/worker) may still DECLARE — they only get past the loader if the plugin
// is signed by a trusted publisher. Egress is the one host-risk primitive that a
// sandboxed third-party plugin can use safely because the broker guards every
// request (capability check + structural SSRF guard); the host-risk classification
// is solely to force a signature, not to confine it to system plugins.
var hostRiskExemptForNonSystem = map[string]bool{
	"http:egress": true,
}

var workerCapabilities = map[string]bool{
	"kv:read":     true,
	"static:read": true,
}

func ValidateManifest(m Manifest) error {
	if m.ID == "" || m.Name == "" {
		return errors.New("plugin id and name are required")
	}
	if !validPluginID(m.ID) {
		return fmt.Errorf("invalid plugin id %q", m.ID)
	}
	if strings.TrimSpace(m.Name) == "" || hasControl(m.Name) || len(m.Name) > 80 {
		return errors.New("plugin name must be printable and at most 80 characters")
	}
	if m.Publisher != "" && !validPluginID(m.Publisher) {
		return fmt.Errorf("invalid publisher %q", m.Publisher)
	}
	if m.Type != TypeSystem && m.Type != TypeWasm && m.Type != TypeWorker {
		return fmt.Errorf("unsupported plugin type %q", m.Type)
	}
	if len(m.Capabilities) == 0 {
		return errors.New("plugin must declare at least one capability")
	}
	seen := map[string]bool{}
	for _, cap := range m.Capabilities {
		if seen[cap] {
			return fmt.Errorf("capability %q is duplicated", cap)
		}
		seen[cap] = true
		risk, ok := capabilityRisk[cap]
		if !ok {
			return fmt.Errorf("capability %q is not recognized", cap)
		}
		// Host-risk capabilities are confined to system plugins, EXCEPT for the
		// explicitly exempted ones (e.g. http:egress) that a signed third-party
		// plugin may also declare. The host-risk classification still forces a
		// trusted-publisher signature for those at verify/load time.
		if m.Type != TypeSystem && risk == RiskHost && !hostRiskExemptForNonSystem[cap] {
			return fmt.Errorf("capability %q requires a system plugin", cap)
		}
		if m.Type == TypeWorker && !workerCapabilities[cap] {
			return fmt.Errorf("capability %q is not available to worker plugins", cap)
		}
	}
	if err := validateManifestVersion(m); err != nil {
		return err
	}
	if err := validateContributions(m); err != nil {
		return err
	}
	return validateDependencies(m)
}

// validateDependencies enforces the dependency block's shape (design-18 E1):
// valid plugin ids, no self-reference, no duplicates, and a parseable version
// comparator set. Satisfaction is a loader/activation concern; this is the
// structural gate every signed manifest passes before trust evaluation.
func validateDependencies(m Manifest) error {
	seen := map[string]bool{}
	for _, dep := range m.Dependencies {
		if !validPluginID(dep.ID) {
			return fmt.Errorf("dependency %q is not a valid plugin id", dep.ID)
		}
		if dep.ID == m.ID {
			return errors.New("a plugin cannot depend on itself")
		}
		if seen[dep.ID] {
			return fmt.Errorf("dependency %q is duplicated", dep.ID)
		}
		seen[dep.ID] = true
		if err := validVersionRange(dep.Version); err != nil {
			return fmt.Errorf("dependency %q: %w", dep.ID, err)
		}
	}
	return nil
}

func VerifyManifest(m Manifest, artifact []byte, policy TrustPolicy) error {
	return verifyManifestWithMode(m, artifact, policy, true)
}

func verifyManifestForLoad(m Manifest, artifact []byte, policy TrustPolicy) error {
	return verifyManifestWithMode(m, artifact, policy, false)
}

func verifyManifestWithMode(m Manifest, artifact []byte, policy TrustPolicy, enforceSubkeyWindow bool) error {
	if err := ValidateManifest(m); err != nil {
		return err
	}
	requireSignature := isManifestV2OrV3(m.Schema) || (manifestHasRisk(m, RiskHost) && !policy.AllowUnsignedHostRisk)
	digest := manifestArtifactDigest(m)
	if digest != "" {
		if err := verifyDigest(digest, artifact); err != nil {
			return err
		}
	}
	if !requireSignature && m.Publisher == "" && m.SignatureEd25519 == "" {
		return nil
	}
	if m.Publisher == "" {
		return errors.New("manifest signature requires publisher")
	}
	pub, ok := policy.TrustedPublishers[m.Publisher]
	if !ok {
		return fmt.Errorf("publisher %q is not trusted publisher", m.Publisher)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("trusted publisher %q has invalid ed25519 key", m.Publisher)
	}
	verifyPub := pub
	if m.SigningCert != nil {
		if m.SigningCert.Publisher != m.Publisher {
			return fmt.Errorf("signing_cert publisher %q does not match manifest publisher %q", m.SigningCert.Publisher, m.Publisher)
		}
		subPub, err := VerifySigningCertificate(*m.SigningCert, pub, policy.RevokedSubkeys, time.Now().UTC(), enforceSubkeyWindow)
		if err != nil {
			return err
		}
		verifyPub = subPub
	}
	if digest == "" {
		return errors.New("manifest signature requires an artifact digest")
	}
	if err := verifyDigest(digest, artifact); err != nil {
		return err
	}
	sig, err := decodeSignature(m.SignatureEd25519)
	if err != nil {
		return err
	}
	if !ed25519.Verify(verifyPub, SigningPayload(m), sig) {
		return errors.New("invalid signature")
	}
	return nil
}

func VerifyInstallManifest(manifestBytes, artifact []byte, policy TrustPolicy) (Manifest, error) {
	m, err := DecodeManifest(manifestBytes)
	if err != nil {
		return Manifest{}, err
	}
	if err := VerifyManifest(m, artifact, policy); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func DecodeManifest(manifestBytes []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	return m, nil
}

func ParseTrustPolicyJSON(data []byte) (TrustPolicy, error) {
	var in trustPolicyJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return TrustPolicy{}, fmt.Errorf("decode trust policy: %w", err)
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return TrustPolicy{}, fmt.Errorf("decode trust policy: %w", err)
	}
	policy := TrustPolicy{
		TrustedPublishers:     map[string]ed25519.PublicKey{},
		RevokedSubkeys:        map[string]bool{},
		AllowUnsignedHostRisk: in.AllowUnsignedHostRisk,
	}
	for _, sub := range in.RevokedSubkeys {
		if sub != "" {
			policy.RevokedSubkeys[sub] = true
		}
	}
	for publisher, encoded := range in.TrustedPublishers {
		if !validPluginID(publisher) {
			return TrustPolicy{}, fmt.Errorf("invalid publisher %q", publisher)
		}
		key, err := decodePublicKey(encoded)
		if err != nil {
			return TrustPolicy{}, fmt.Errorf("invalid trusted publisher key for %q: %w", publisher, err)
		}
		policy.TrustedPublishers[publisher] = key
	}
	return policy, nil
}

func DigestSHA256(artifact []byte) string {
	sum := sha256.Sum256(artifact)
	return hex.EncodeToString(sum[:])
}

func SigningPayload(m Manifest) []byte {
	if m.Schema == ManifestSchemaV3 {
		unsigned := m
		unsigned.SignatureEd25519 = ""
		encoded, _ := json.Marshal(unsigned)
		return append([]byte("LATTICE-PLUGIN-MANIFEST-V3\n"), encoded...)
	}
	if m.Schema == ManifestSchemaV2 {
		unsigned := m
		unsigned.SignatureEd25519 = ""
		encoded, _ := json.Marshal(unsigned)
		return append([]byte("LATTICE-PLUGIN-MANIFEST-V2\n"), encoded...)
	}
	caps := append([]string(nil), m.Capabilities...)
	sort.Strings(caps)
	fields := []string{
		"lattice-plugin-manifest-v1",
		m.ID,
		m.Name,
		m.Type,
		m.Version,
		m.Entrypoint,
		m.Publisher,
		m.DigestSHA256,
		strings.Join(caps, "\x00"),
	}
	// Backward compatible: only manifests that declare dashboard contributions
	// extend the payload, so existing signed manifests (no ui/interfaces) keep
	// verifying. ui/interfaces are structs, so json.Marshal is deterministic
	// (declaration-order keys) and thus a stable signing input.
	if m.UI != nil || len(m.Interfaces) > 0 {
		uiJSON, _ := json.Marshal(m.UI)
		ifJSON, _ := json.Marshal(m.Interfaces)
		fields = append(fields, string(uiJSON), string(ifJSON))
	}
	// Same backward-compatible shape, for the same reason: dependencies gate a
	// plugin's load and activation, and a v1 manifest is allowed to declare them,
	// so leaving them out of the payload meant a signed manifest kept a valid
	// signature after they were dropped. Only manifests that declare any extend
	// the payload, so existing signed manifests keep verifying.
	if len(m.Dependencies) > 0 {
		depJSON, _ := json.Marshal(m.Dependencies)
		fields = append(fields, string(depJSON))
	}
	return []byte(strings.Join(fields, "\n"))
}

func verifyDigest(want string, artifact []byte) error {
	if len(want) != sha256.Size*2 {
		return fmt.Errorf("invalid digest_sha256 %q", want)
	}
	if _, err := hex.DecodeString(want); err != nil {
		return fmt.Errorf("invalid digest_sha256 %q", want)
	}
	got := DigestSHA256(artifact)
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("digest mismatch: got %s", got)
	}
	return nil
}

func decodeSignature(value string) ([]byte, error) {
	if value == "" {
		return nil, errors.New("manifest signature requires signature_ed25519")
	}
	if sig, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		if len(sig) != ed25519.SignatureSize {
			return nil, errors.New("invalid ed25519 signature length")
		}
		return sig, nil
	}
	sig, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid signature_ed25519: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid ed25519 signature length")
	}
	return sig, nil
}

func decodePublicKey(value string) (ed25519.PublicKey, error) {
	key, err := decodeBase64Bytes(value)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key length")
	}
	return ed25519.PublicKey(key), nil
}

func decodeBase64Bytes(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if out, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return out, nil
	}
	if out, err := base64.StdEncoding.DecodeString(value); err == nil {
		return out, nil
	}
	return nil, errors.New("invalid base64")
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("unexpected trailing json value")
}

func manifestHasRisk(m Manifest, risk string) bool {
	for _, cap := range m.Capabilities {
		if capabilityRisk[cap] == risk {
			return true
		}
	}
	return false
}

func validPluginID(value string) bool {
	if len(value) < 3 || len(value) > 128 {
		return false
	}
	if !isPluginIDAlphaNum(value[0]) || !isPluginIDAlphaNum(value[len(value)-1]) {
		return false
	}
	prevDot := false
	for i := 0; i < len(value); i++ {
		ch := value[i]
		switch {
		case isPluginIDAlphaNum(ch):
			prevDot = false
		case ch == '-':
			prevDot = false
		case ch == '.':
			if prevDot {
				return false
			}
			prevDot = true
		default:
			return false
		}
	}
	return true
}

func isPluginIDAlphaNum(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
}

func hasControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func CapabilityRisk(cap string) (string, bool) {
	risk, ok := capabilityRisk[cap]
	return risk, ok
}

func CapabilityList() []string {
	out := make([]string, 0, len(capabilityRisk))
	for cap := range capabilityRisk {
		out = append(out, cap)
	}
	sort.Strings(out)
	return out
}
