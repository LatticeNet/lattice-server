// Package cloudservices compiles L2 Sovereign Cloud declarations (WorkloadUnit,
// ManagedDatabase, PublishedRoute, and WireGuard SubnetRouter / ExternalPeer
// meshes) into hardened, POSIX-safe node apply plans.
package cloudservices

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/applyskel"
)

var (
	envKeyRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	pathPrefRE = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ValidateWorkloadSpec enforces strict syntax and control-character safety on WorkloadUnit.
func ValidateWorkloadSpec(w model.WorkloadUnit) error {
	if w.Slug != "" && !sdkid.ValidSlug(w.Slug) {
		return fmt.Errorf("invalid workload slug %q", w.Slug)
	}
	if err := sdkid.ValidateDisplayName(w.Name); err != nil {
		return err
	}
	kind := strings.TrimSpace(w.Kind)
	img := strings.TrimSpace(w.Image)
	artURL := strings.TrimSpace(w.ArtifactURL)
	svcUnit := strings.TrimSpace(w.ServiceUnitName)
	switch kind {
	case "", model.WorkloadKindDockerCompose:
		// An adopted container is a record of something that already runs.
		adopted := w.Origin == model.WorkloadOriginAdopted && svcUnit != ""
		if (img == "" && !adopted) || hasControlOrSpace(img) || len(img) > 255 {
			return fmt.Errorf("invalid container image %q", w.Image)
		}
		if hasControlOrSpace(svcUnit) || len(svcUnit) > 128 {
			return fmt.Errorf("invalid service_unit_name %q", w.ServiceUnitName)
		}
	case model.WorkloadKindSystemd, model.WorkloadKindNativeWorker, model.WorkloadKindNativePages, model.WorkloadKindStaticSite, model.WorkloadKindCronJob, model.WorkloadKindCustomDriver:
		if img != "" && (hasControlOrSpace(img) || len(img) > 255) {
			return fmt.Errorf("invalid container image %q", w.Image)
		}
		if svcUnit != "" && (hasControlOrSpace(svcUnit) || len(svcUnit) > 128) {
			return fmt.Errorf("invalid service_unit_name %q", w.ServiceUnitName)
		}
		if artURL != "" && (hasControlOrSpace(artURL) || len(artURL) > 512) {
			return fmt.Errorf("invalid artifact_url %q", w.ArtifactURL)
		}
		if img == "" && svcUnit == "" && artURL == "" && w.Origin != model.WorkloadOriginAdopted {
			return fmt.Errorf("workload kind %q requires image, artifact_url, or service_unit_name", kind)
		}
	default:
		return fmt.Errorf("unsupported workload kind %q", w.Kind)
	}
	if w.InspectEndpoint != "" && (hasControlOrSpace(w.InspectEndpoint) || len(w.InspectEndpoint) > 256) {
		return fmt.Errorf("invalid inspect_endpoint %q", w.InspectEndpoint)
	}
	if w.ListenPort < 0 || w.ListenPort > 65535 {
		return fmt.Errorf("invalid listen_port %d", w.ListenPort)
	}
	if w.ListenProto != "" && w.ListenProto != "tcp" && w.ListenProto != "udp" {
		return fmt.Errorf("invalid listen_proto %q (want tcp or udp)", w.ListenProto)
	}
	for k, v := range w.EnvVars {
		if !envKeyRE.MatchString(k) {
			return fmt.Errorf("invalid env key %q", k)
		}
		if hasControlChars(v) {
			return fmt.Errorf("env value for %q contains control characters", k)
		}
	}
	return nil
}

// ValidatePublishedRouteSpec enforces strict Caddy-safe hostname, path_prefix, and origin_ref syntax.
func ValidatePublishedRouteSpec(rt model.PublishedRoute) error {
	host := strings.ToLower(strings.TrimSpace(rt.Hostname))
	if len(host) > 253 || !hostnameRE.MatchString(host) {
		return fmt.Errorf("invalid route hostname %q", rt.Hostname)
	}
	prefix := rt.PathPrefix
	if prefix != "" && !pathPrefRE.MatchString(prefix) {
		return fmt.Errorf("invalid path_prefix %q", rt.PathPrefix)
	}
	origin := strings.TrimSpace(rt.OriginRef)
	if origin == "" || hasControlOrSpace(origin) {
		return fmt.Errorf("invalid origin_ref %q", rt.OriginRef)
	}
	if strings.Contains(origin, "://") {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid origin_ref URL %q", rt.OriginRef)
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil && hasControlOrSpace(u.Host) {
			return fmt.Errorf("invalid origin_ref host %q", u.Host)
		}
	} else {
		h, p, err := net.SplitHostPort(origin)
		if err != nil || h == "" || hasControlOrSpace(h) {
			return fmt.Errorf("origin_ref %q must be host:port or http(s)://host:port", rt.OriginRef)
		}
		portNum, perr := strconv.Atoi(p)
		if perr != nil || portNum <= 0 || portNum > 65535 {
			return fmt.Errorf("invalid origin_ref port in %q", rt.OriginRef)
		}
	}
	return nil
}

// ValidateWGKey32 checks that key is a standard 32-byte base64 WireGuard key.
func ValidateWGKey32(key string) error {
	key = strings.TrimSpace(key)
	if hasControlOrSpace(key) {
		return errors.New("wireguard key contains whitespace or control characters")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return errors.New("wireguard key must be 32-byte standard base64")
	}
	return nil
}

// ValidateWGExternalPeerSpec validates external WireGuard peer fields against INI injection.
func ValidateWGExternalPeerSpec(peer model.WGExternalPeer) error {
	if err := sdkid.ValidateDisplayName(peer.Name); err != nil {
		return err
	}
	if err := ValidateWGKey32(peer.PublicKey); err != nil {
		return fmt.Errorf("public_key: %w", err)
	}
	if _, err := netip.ParsePrefix(strings.TrimSpace(peer.Address)); err != nil {
		return fmt.Errorf("invalid peer address CIDR %q: %w", peer.Address, err)
	}
	for _, cidr := range peer.AllowedIPs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid allowed_ips entry %q: %w", cidr, err)
		}
	}
	return nil
}

// CompileQuadletSystemdUnit renders a Podman Quadlet `.container` unit for a
// WorkloadUnit, binding ListenPort strictly to WireGuard IP or loopback by default.
func CompileQuadletSystemdUnit(w model.WorkloadUnit, wgIP string) (string, error) {
	if w.Slug == "" || w.Image == "" {
		return "", fmt.Errorf("workload slug and image are required")
	}
	if err := ValidateWorkloadSpec(w); err != nil {
		return "", err
	}
	bindHost := "127.0.0.1"
	if strings.TrimSpace(wgIP) != "" {
		rawIP := strings.Split(strings.TrimSpace(wgIP), "/")[0]
		parsed, err := netip.ParseAddr(rawIP)
		if err != nil {
			return "", fmt.Errorf("invalid wireguard bind IP %q: %w", wgIP, err)
		}
		bindHost = parsed.String()
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=Lattice Sovereign Workload %s (%s)\n", w.Name, w.ID)
	b.WriteString("After=network-online.target\n\n")
	b.WriteString("[Container]\n")
	fmt.Fprintf(&b, "Image=%s\n", strings.TrimSpace(w.Image))
	fmt.Fprintf(&b, "ContainerName=lattice-%s\n", w.Slug)

	if w.ListenPort > 0 {
		proto := w.ListenProto
		if proto == "" {
			proto = "tcp"
		}
		fmt.Fprintf(&b, "PublishPort=%s:%d:%d/%s\n", bindHost, w.ListenPort, w.ListenPort, proto)
	}

	envKeys := make([]string, 0, len(w.EnvVars))
	for k := range w.EnvVars {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		escaped := strings.ReplaceAll(strings.ReplaceAll(w.EnvVars[k], `\`, `\\`), `"`, `\"`)
		fmt.Fprintf(&b, "Environment=\"%s=%s\"\n", k, escaped)
	}
	b.WriteString("\n[Service]\nRestart=always\nTimeoutStartSec=300\n")
	if w.MemoryMaxMB > 0 {
		fmt.Fprintf(&b, "MemoryMax=%dM\n", w.MemoryMaxMB)
	}
	if w.CPUQuotaPercent > 0 {
		fmt.Fprintf(&b, "CPUQuota=%d%%\n", w.CPUQuotaPercent)
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String(), nil
}

// CompileCaddyIngressFragment renders a Caddyfile site block for PublishedRoute
// entries assigned to a given gateway node. Invalid routes fail closed and are omitted.
func CompileCaddyIngressFragment(routes []model.PublishedRoute) string {
	sorted := append([]model.PublishedRoute(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Hostname != sorted[j].Hostname {
			return sorted[i].Hostname < sorted[j].Hostname
		}
		return sorted[i].PathPrefix < sorted[j].PathPrefix
	})

	var b strings.Builder
	b.WriteString("# Managed by Lattice Sovereign Edge Ingress (do not edit by hand)\n")
	for _, rt := range sorted {
		if !rt.Enabled {
			continue
		}
		if ValidatePublishedRouteSpec(rt) != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(rt.Hostname))
		origin := strings.TrimSpace(rt.OriginRef)
		fmt.Fprintf(&b, "%s {\n", host)
		if rt.AuthPolicy == "passkey_session" || rt.AuthPolicy == "bearer_token" {
			b.WriteString("  header {\n    Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n    X-Content-Type-Options \"nosniff\"\n  }\n")
		}
		prefix := rt.PathPrefix
		if prefix == "" || prefix == "/" {
			fmt.Fprintf(&b, "  reverse_proxy %s\n", origin)
		} else {
			fmt.Fprintf(&b, "  handle_path %s* {\n    reverse_proxy %s\n  }\n", prefix, origin)
		}
		b.WriteString("}\n\n")
	}
	return b.String()
}

// CompileTailscaleCoexistenceScript renders a POSIX `/bin/sh` (`dash`-safe)
// coexistence guard script ensuring `tailscale set --accept-dns=false --accept-routes=false`
// so Tailscale never hijacks `/etc/resolv.conf` or routing tables 52/main away
// from Lattice's kernel `wg0` mesh.
func CompileTailscaleCoexistenceScript() string {
	return applyskel.WrapPOSIXExitGuard(
		"echo 'tailscale coexistence guard interrupted' >&2",
		strings.Join([]string{
			"if command -v tailscale >/dev/null 2>&1; then",
			"  tailscale set --accept-dns=false --accept-routes=false",
			"fi",
		}, "\n"),
	)
}

// CompileClientWGConfig generates a complete client WireGuard configuration
// (for macOS/iOS/GL.iNet routers) connecting to a Lattice hub/subnet-router.
func CompileClientWGConfig(peer model.WGExternalPeer, clientPrivateKey, hubPublicKey, hubEndpoint string, dnsServers []string) (string, error) {
	if err := ValidateWGExternalPeerSpec(peer); err != nil {
		return "", err
	}
	if err := ValidateWGKey32(clientPrivateKey); err != nil {
		return "", fmt.Errorf("client private key: %w", err)
	}
	if err := ValidateWGKey32(hubPublicKey); err != nil {
		return "", fmt.Errorf("hub public key: %w", err)
	}
	if hubEndpoint != "" {
		if hasControlOrSpace(hubEndpoint) {
			return "", fmt.Errorf("invalid hub endpoint %q", hubEndpoint)
		}
		if _, _, err := net.SplitHostPort(hubEndpoint); err != nil {
			return "", fmt.Errorf("invalid hub endpoint %q: %w", hubEndpoint, err)
		}
	}
	var cleanDNS []string
	for _, d := range dnsServers {
		addr, err := netip.ParseAddr(strings.TrimSpace(d))
		if err != nil {
			return "", fmt.Errorf("invalid dns server %q: %w", d, err)
		}
		cleanDNS = append(cleanDNS, addr.String())
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "# Device: %s\n", peer.Name)
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(clientPrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(peer.Address))
	if len(cleanDNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(cleanDNS, ", "))
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(hubPublicKey))
	if hubEndpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", hubEndpoint)
	}
	allowed := peer.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"10.66.0.0/16"}
	}
	var cleanAllowed []string
	for _, raw := range allowed {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return "", fmt.Errorf("invalid allowed_ips CIDR %q: %w", raw, err)
		}
		cleanAllowed = append(cleanAllowed, pfx.String())
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(cleanAllowed, ", "))
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String(), nil
}
