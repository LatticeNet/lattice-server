// Package selfdns renders the reviewable artifacts for Lattice-owned DNS
// deployment intent. It is deliberately dependency-free: the server renders
// CoreDNS and nftables text from already-validated model state, then sends the
// resulting plan through the existing approval gate before any host mutation.
package selfdns

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/applyskel"
	"github.com/LatticeNet/lattice-server/internal/network"
)

const (
	CorefilePath = "/etc/lattice/selfdns/Corefile"
	ZoneDir      = "/etc/lattice/selfdns/zones"
	ServiceName  = "lattice-selfdns.service"
	NFTGuardPath = "/etc/lattice/guard.nft"
	CoreDNSPath  = "/usr/local/bin/coredns"
)

// ApplyAction is the action of a self-host DNS approval; the deployment's
// id follows ApplyActionPrefix, base64url without padding, so an approval
// names the one deployment it applies.
const (
	ApplyAction       = "apply-config"
	ApplyActionPrefix = ApplyAction + ":"
)

// DeploymentIDOf reads the deployment id an approval action carries.
func DeploymentIDOf(action string) (string, bool) {
	encoded, ok := strings.CutPrefix(action, ApplyActionPrefix)
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

var dnsLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var (
	coreDNSVersionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	sha256HexRe      = regexp.MustCompile(`^[A-Fa-f0-9]{64}$`)
)

type RenderOptions struct {
	// MeshBindIP is required for mesh exposure. It is normally the node's
	// WireGuard IP with any /32 suffix removed. Binding CoreDNS to the mesh IP is
	// defense in depth on top of the nft rule.
	MeshBindIP string
}

// CoreDNSBinarySource is an optional, operator-provided pinned artifact used by
// the apply script to install CoreDNS when the node does not already have the
// expected executable. The URL must point directly to an executable binary, not
// an archive. The binary is accepted only after SHA-256 verification.
type CoreDNSBinarySource struct {
	Version string
	URL     string
	SHA256  string
}

func (src CoreDNSBinarySource) Enabled() bool {
	return strings.TrimSpace(src.Version) != "" || strings.TrimSpace(src.URL) != "" || strings.TrimSpace(src.SHA256) != ""
}

func (src CoreDNSBinarySource) Normalize() (CoreDNSBinarySource, error) {
	src.Version = strings.TrimSpace(src.Version)
	src.URL = strings.TrimSpace(src.URL)
	src.SHA256 = strings.ToLower(strings.TrimSpace(src.SHA256))
	if !src.Enabled() {
		return CoreDNSBinarySource{}, nil
	}
	if src.Version == "" || src.URL == "" || src.SHA256 == "" {
		return CoreDNSBinarySource{}, errors.New("coredns binary source requires version, url, and sha256")
	}
	if !coreDNSVersionRe.MatchString(src.Version) {
		return CoreDNSBinarySource{}, errors.New("coredns binary version contains unsafe characters")
	}
	if strings.ContainsAny(src.URL, "\x00\r\n\t ") {
		return CoreDNSBinarySource{}, errors.New("coredns binary url contains unsafe characters")
	}
	parsed, err := url.Parse(src.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return CoreDNSBinarySource{}, errors.New("coredns binary url must be https with no userinfo")
	}
	if parsed.Fragment != "" {
		return CoreDNSBinarySource{}, errors.New("coredns binary url must not contain a fragment")
	}
	if len(src.URL) > 2048 {
		return CoreDNSBinarySource{}, errors.New("coredns binary url is too long")
	}
	if !sha256HexRe.MatchString(src.SHA256) {
		return CoreDNSBinarySource{}, errors.New("coredns binary sha256 must be 64 hex characters")
	}
	return src, nil
}

type ApprovalPlanOptions struct {
	CoreDNSBinary CoreDNSBinarySource
	// NetGuardOwnsFirewall renders a plan for a node NetGuard manages: it
	// carries no lattice_guard candidate, and its apply script installs
	// CoreDNS only and never touches the table (design 32 D7). NetGuard
	// stays the one writer of lattice_guard on such a node.
	NetGuardOwnsFirewall bool
}

const netGuardFirewallHeading = "## lattice_guard"

type ZoneFile struct {
	Path    string
	Content string
}

type ConfigBundle struct {
	Corefile  string
	ZoneFiles []ZoneFile
}

type ApplyArtifacts struct {
	Corefile      string
	ZoneFiles     []ZoneFile
	NFTRuleset    string
	CoreDNSBinary *CoreDNSBinarySource
}

// GenerateConfig renders a CoreDNS Corefile plus any static-zone files.
func GenerateConfig(dep model.DNSDeployment, opts RenderOptions) (ConfigBundle, error) {
	if err := validateDeployment(dep, opts); err != nil {
		return ConfigBundle{}, err
	}
	bindIP := ""
	if dep.Exposure == model.DNSExposureMesh {
		parsed, err := normalizeBindIP(opts.MeshBindIP)
		if err != nil {
			return ConfigBundle{}, err
		}
		bindIP = parsed
	}

	clients, err := NormalizeAllowedClients(dep.AllowedClients)
	if err != nil {
		return ConfigBundle{}, err
	}

	var core strings.Builder
	zoneFiles := []ZoneFile{}
	for i, zone := range dep.Zones {
		zoneSuffix, err := normalizeDNSName(zone.Suffix, true, true)
		if err != nil {
			return ConfigBundle{}, fmt.Errorf("zone %d suffix: %w", i+1, err)
		}
		zone.Suffix = zoneSuffix
		zone.Mode = strings.ToLower(strings.TrimSpace(zone.Mode))
		suffix := strings.TrimSuffix(zone.Suffix, ".")
		if zone.Suffix == "." {
			suffix = "."
		}
		fmt.Fprintf(&core, "%s:%d {\n", suffix, dep.ListenPort)
		if bindIP != "" {
			fmt.Fprintf(&core, "  bind %s\n", bindIP)
		}
		writeACL(&core, clients)
		core.WriteString("  errors\n")
		core.WriteString("  log\n")
		core.WriteString("  loop\n")
		core.WriteString("  cache 30\n")
		switch zone.Mode {
		case model.DNSZoneForward:
			upstreams := normalizeUpstreams(zone.Upstreams)
			fmt.Fprintf(&core, "  forward . %s\n", strings.Join(upstreams, " "))
		case model.DNSZoneStatic:
			zf, err := renderStaticZoneFile(dep, zone, i, bindIP)
			if err != nil {
				return ConfigBundle{}, err
			}
			zoneFiles = append(zoneFiles, zf)
			fmt.Fprintf(&core, "  file %s %s\n", zf.Path, zone.Suffix)
		case model.DNSZoneBlock:
			core.WriteString("  template IN ANY {\n")
			core.WriteString("    rcode NXDOMAIN\n")
			core.WriteString("  }\n")
		default:
			return ConfigBundle{}, fmt.Errorf("unsupported zone mode %q", zone.Mode)
		}
		core.WriteString("}\n\n")
	}
	sort.Slice(zoneFiles, func(i, j int) bool { return zoneFiles[i].Path < zoneFiles[j].Path })
	return ConfigBundle{Corefile: core.String(), ZoneFiles: zoneFiles}, nil
}

// writeACL renders the allowed client networks as the acl plugin: one allow
// per network, then a bare block. The plugin's default action is allow, so
// without the final block a query no rule matches would be answered, and
// recursed for a forward zone; block answers it REFUSED instead. The plugin's
// place in the chain is fixed when CoreDNS is built, ahead of cache and of
// every zone plugin, so writing it first in the block only makes the block
// read in the order it runs.
func writeACL(core *strings.Builder, clients []string) {
	if len(clients) == 0 {
		return
	}
	core.WriteString("  acl {\n")
	for _, network := range clients {
		fmt.Fprintf(core, "    allow net %s\n", network)
	}
	core.WriteString("    block\n")
	core.WriteString("  }\n")
}

// AllowedClientsError is a refused allowed_clients list. Index is the entry
// at fault, or -1 when the list as a whole is.
type AllowedClientsError struct {
	Index  int
	Reason string
}

func (e *AllowedClientsError) Error() string {
	if e.Index < 0 {
		return "allowed_clients: " + e.Reason
	}
	return fmt.Sprintf("allowed_clients entry %d: %s", e.Index+1, e.Reason)
}

// NormalizeAllowedClients validates the client networks a deployment answers
// (design 32 S5b) and returns them in canonical form without duplicates, in
// the order given. Each is a network in CIDR notation with no host bits set;
// a network covering every address is refused, since it reopens the resolver
// the list exists to close. An empty list is nil.
func NormalizeAllowedClients(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(input))
	seen := map[netip.Prefix]bool{}
	for i, raw := range input {
		value := strings.TrimSpace(raw)
		refuse := func(format string, args ...any) error {
			return &AllowedClientsError{Index: i, Reason: fmt.Sprintf(format, args...)}
		}
		if value == "" {
			return nil, refuse("is empty")
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(value); addrErr == nil {
				return nil, refuse("%s is an address, not a network in CIDR notation; write %s/%d", value, addr, addr.BitLen())
			}
			return nil, refuse("%q is not a network in CIDR notation, such as 203.0.113.0/24 or 2001:db8::/32", value)
		}
		if prefix.Addr().Is4In6() {
			return nil, refuse("%s is an IPv4 network written as IPv6; write the IPv4 network", prefix)
		}
		if prefix.Bits() == 0 {
			return nil, refuse("%s is every address, which reopens the resolver to anyone; name the networks of its clients", prefix)
		}
		if masked := prefix.Masked(); masked != prefix {
			return nil, refuse("%s has host bits set; the network is %s", prefix, masked)
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		out = append(out, prefix.String())
		if len(out) > model.DNSAllowedClientsMax {
			return nil, &AllowedClientsError{Index: -1, Reason: fmt.Sprintf("at most %d networks", model.DNSAllowedClientsMax)}
		}
	}
	prefixes := make([]netip.Prefix, 0, len(seen))
	for prefix := range seen {
		prefixes = append(prefixes, prefix)
	}
	for _, family := range []struct {
		v4   bool
		name string
	}{{true, "IPv4"}, {false, "IPv6"}} {
		if coversEveryAddress(prefixes, family.v4) {
			return nil, &AllowedClientsError{Index: -1, Reason: fmt.Sprintf("together the networks cover every %s address, which reopens the resolver to anyone; name the networks of its clients", family.name)}
		}
	}
	return out, nil
}

// coversEveryAddress reports whether the prefixes of one family together
// cover the whole family, as 0.0.0.0/1 and 128.0.0.0/1 cover what 0.0.0.0/0
// does.
func coversEveryAddress(prefixes []netip.Prefix, v4 bool) bool {
	type span struct{ lo, hi netip.Addr }
	spans := []span{}
	for _, p := range prefixes {
		if p.Addr().Is4() == v4 {
			spans = append(spans, span{p.Masked().Addr(), lastAddr(p)})
		}
	}
	if len(spans) == 0 {
		return false
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo.Less(spans[j].lo) })
	first := netip.IPv6Unspecified()
	if v4 {
		first = netip.IPv4Unspecified()
	}
	if spans[0].lo != first {
		return false
	}
	reach := spans[0].hi
	for _, sp := range spans[1:] {
		next := reach.Next()
		if !next.IsValid() {
			return true
		}
		if next.Less(sp.lo) {
			return false
		}
		if reach.Less(sp.hi) {
			reach = sp.hi
		}
	}
	// Next is the zero Addr only past the family's last address.
	return !reach.Next().IsValid()
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// ComposeFirewallPlan folds the DNS listener ports into the node's single
// lattice_guard input render. It returns the modified plan plus a compact
// operator-facing summary of the widened port set.
func ComposeFirewallPlan(dep model.DNSDeployment, base network.NFTPlan) (network.NFTPlan, []string, error) {
	if dep.ListenPort < 1 || dep.ListenPort > 65535 {
		return network.NFTPlan{}, nil, errors.New("listen_port must be between 1 and 65535")
	}
	if dep.Disabled {
		normalized, err := network.NormalizeNFTPlan(base)
		return normalized, []string{"disabled deployment: no DNS listener ports added"}, err
	}
	summary := []string{}
	switch dep.Exposure {
	case model.DNSExposureMesh:
		if dep.EnableUDP {
			base.WireGuardUDP = appendPort(base.WireGuardUDP, dep.ListenPort)
			summary = append(summary, fmt.Sprintf("mesh UDP/%d via WireGuard CIDR", dep.ListenPort))
		}
		if dep.EnableTCP {
			base.WireGuardTCP = appendPort(base.WireGuardTCP, dep.ListenPort)
			summary = append(summary, fmt.Sprintf("mesh TCP/%d via WireGuard CIDR", dep.ListenPort))
		}
	case model.DNSExposurePublic:
		if dep.EnableUDP {
			base.PublicUDP = appendPort(base.PublicUDP, dep.ListenPort)
			summary = append(summary, fmt.Sprintf("public UDP/%d", dep.ListenPort))
		}
		if dep.EnableTCP {
			base.PublicTCP = appendPort(base.PublicTCP, dep.ListenPort)
			summary = append(summary, fmt.Sprintf("public TCP/%d", dep.ListenPort))
		}
	default:
		return network.NFTPlan{}, nil, fmt.Errorf("unsupported exposure %q", dep.Exposure)
	}
	normalized, err := network.NormalizeNFTPlan(base)
	if err != nil {
		return network.NFTPlan{}, nil, err
	}
	if len(summary) == 0 {
		summary = append(summary, "no DNS listener ports enabled")
	}
	return normalized, summary, nil
}

// RenderApprovalPlan renders the exact text an operator reviews and hashes
// before approval. It must contain no bearer secrets.
func RenderApprovalPlan(dep model.DNSDeployment, nodeName string, cfg ConfigBundle, nftRuleset string, firewallSummary []string) string {
	plan, _ := RenderApprovalPlanWithOptions(dep, nodeName, cfg, nftRuleset, firewallSummary, ApprovalPlanOptions{})
	return plan
}

// RenderApprovalPlanWithOptions is the checked variant used by server paths that
// need to include optional install/provenance metadata in the reviewed plan.
func RenderApprovalPlanWithOptions(dep model.DNSDeployment, nodeName string, cfg ConfigBundle, nftRuleset string, firewallSummary []string, opts ApprovalPlanOptions) (string, error) {
	binary, err := opts.CoreDNSBinary.Normalize()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# Lattice Self-host DNS plan\n\n")
	fmt.Fprintf(&b, "deployment_id: %s\n", planField(dep.ID))
	fmt.Fprintf(&b, "name: %s\n", planField(dep.Name))
	fmt.Fprintf(&b, "node_id: %s\n", planField(dep.NodeID))
	if nodeName != "" {
		fmt.Fprintf(&b, "node_name: %s\n", planField(nodeName))
	}
	fmt.Fprintf(&b, "engine: %s\n", dep.Engine)
	fmt.Fprintf(&b, "exposure: %s\n", dep.Exposure)
	fmt.Fprintf(&b, "listen: udp=%t tcp=%t port=%d\n", dep.EnableUDP, dep.EnableTCP, dep.ListenPort)
	if dep.Disabled {
		b.WriteString("disabled: true\n")
	}
	if dep.Hostname != "" {
		fmt.Fprintf(&b, "hostname: %s\n", dep.Hostname)
		fmt.Fprintf(&b, "publish: ipv4=%t ipv6=%t ttl=%d credential=%t\n", dep.PublishIPv4, dep.PublishIPv6, dep.RecordTTL, dep.CFAPIToken != "" || dep.DDNSProfileID != "")
	} else {
		b.WriteString("hostname: (none)\n")
	}
	b.WriteString("\n## Firewall delta\n")
	for _, line := range firewallSummary {
		fmt.Fprintf(&b, "- %s\n", planField(line))
	}
	if len(dep.AllowedClients) > 0 {
		b.WriteString("\n## Allowed clients\n")
		for _, network := range dep.AllowedClients {
			fmt.Fprintf(&b, "- %s\n", planField(network))
		}
		b.WriteString("CoreDNS answers these networks and refuses every other client (acl, REFUSED). This limits who gets answers, not who can reach the port; the firewall decides that.\n")
	}
	if binary.Enabled() {
		b.WriteString("\n## CoreDNS binary\n")
		b.WriteString("```lattice-coredns-binary\n")
		fmt.Fprintf(&b, "version: %s\n", binary.Version)
		fmt.Fprintf(&b, "url: %s\n", binary.URL)
		fmt.Fprintf(&b, "sha256: %s\n", binary.SHA256)
		fmt.Fprintf(&b, "install_path: %s\n", CoreDNSPath)
		b.WriteString("```\n")
	}
	b.WriteString("\n## CoreDNS Corefile\n")
	b.WriteString("```coredns\n")
	b.WriteString(cfg.Corefile)
	if !strings.HasSuffix(cfg.Corefile, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("```\n")
	for _, zf := range cfg.ZoneFiles {
		fmt.Fprintf(&b, "\n## Zone file: %s\n", zf.Path)
		b.WriteString("```dns-zone\n")
		b.WriteString(zf.Content)
		if !strings.HasSuffix(zf.Content, "\n") {
			b.WriteByte('\n')
		}
		b.WriteString("```\n")
	}
	if opts.NetGuardOwnsFirewall {
		if strings.TrimSpace(nftRuleset) != "" {
			return "", errors.New("a plan for a node NetGuard manages carries no lattice_guard candidate")
		}
		b.WriteString("\n" + netGuardFirewallHeading + "\n")
		b.WriteString("NetGuard manages this table on the node. This plan does not change it.\n")
	} else {
		b.WriteString("\n## nftables lattice_guard candidate\n")
		b.WriteString("```nft\n")
		b.WriteString(nftRuleset)
		if !strings.HasSuffix(nftRuleset, "\n") {
			b.WriteByte('\n')
		}
		b.WriteString("```\n")
	}
	if dep.Hostname != "" {
		b.WriteString("\n## Cloudflare action\n")
		fmt.Fprintf(&b, "- publish %s A=%t AAAA=%t via server-side DDNS/Cloudflare credential; token is not included in this plan\n", dep.Hostname, dep.PublishIPv4, dep.PublishIPv6)
	}
	return b.String(), nil
}

// ParseApprovalPlan extracts the exact artifacts from the reviewed plan text.
// The apply path intentionally uses the reviewed plan as source of truth instead
// of re-rendering current mutable store state.
func ParseApprovalPlan(plan string) (ApplyArtifacts, error) {
	core, err := fencedSection(plan, "## CoreDNS Corefile", "coredns")
	if err != nil {
		return ApplyArtifacts{}, err
	}
	// A plan for a node NetGuard manages carries no candidate, and its apply
	// leaves lattice_guard alone; any other plan must carry one.
	nft, hasNFT, err := optionalFencedSection(plan, "## nftables lattice_guard candidate", "nft")
	if err != nil {
		return ApplyArtifacts{}, err
	}
	if !hasNFT && !strings.Contains(plan, "\n"+netGuardFirewallHeading+"\n") {
		return ApplyArtifacts{}, errors.New(`missing section "## nftables lattice_guard candidate"`)
	}
	zones, err := zoneSections(plan)
	if err != nil {
		return ApplyArtifacts{}, err
	}
	binary, err := coreDNSBinarySection(plan)
	if err != nil {
		return ApplyArtifacts{}, err
	}
	return ApplyArtifacts{Corefile: core, ZoneFiles: zones, NFTRuleset: nft, CoreDNSBinary: binary}, nil
}

// ApplyScriptFromPlan builds a bounded shell script that applies the reviewed
// CoreDNS artifacts and committed lattice_guard ruleset. Cloudflare publication
// remains server-side and is intentionally not part of this script.
func ApplyScriptFromPlan(plan string) (string, error) {
	artifacts, err := ParseApprovalPlan(plan)
	if err != nil {
		return "", err
	}
	// Without a candidate the plan is for a node NetGuard manages: the script
	// installs CoreDNS and rolls back its config only, and never reads or
	// writes lattice_guard.
	firewall := artifacts.NFTRuleset != ""
	rollbackWhat := "config"
	if firewall {
		rollbackWhat = "config and firewall"
	}
	var b strings.Builder
	b.WriteString("set -e\n")
	b.WriteString("umask 077\n")
	b.WriteString("SELF_DNS_DIR=/etc/lattice/selfdns\n")
	b.WriteString("ZONE_DIR=/etc/lattice/selfdns/zones\n")
	b.WriteString("CORE_CANDIDATE=/etc/lattice/selfdns/Corefile.new\n")
	if firewall {
		b.WriteString("NFT_CANDIDATE=/etc/lattice/guard.nft.new\n")
		b.WriteString("NFT_ROLLBACK=/etc/lattice/guard.rollback.nft\n")
	}
	b.WriteString("CONFIG_BACKUP=/etc/lattice/selfdns.rollback.$$\n")
	b.WriteString("WATCHDOG=\n")
	b.WriteString("WATCHDOG_FIRED=/tmp/lattice-selfdns-watchdog.$$\n")
	b.WriteString("UNIT=/etc/systemd/system/lattice-selfdns.service\n")
	writeCoreDNSBootstrap(&b, artifacts.CoreDNSBinary)
	if corefileUsesACL(artifacts.Corefile) {
		// CoreDNS refuses to start on a directive it was built without, but
		// only after the apply has replaced the config; asking first names
		// the cause and changes nothing. -plugins lists the plugin as
		// dns.acl, or bare as acl; either counts.
		b.WriteString("\"$COREDNS_BIN\" -plugins | grep -Eq '^[[:space:]]*(dns\\.)?acl$' || { echo 'lattice selfdns: this coredns binary lacks the acl plugin (dns.acl), which the allowed client networks need; the running Corefile was not replaced' >&2; exit 1; }\n")
	}
	if firewall {
		b.WriteString("command -v nft >/dev/null || { echo 'lattice selfdns: nft binary not found in PATH' >&2; exit 1; }\n")
	}
	b.WriteString("command -v systemctl >/dev/null || { echo 'lattice selfdns: systemd is required for this apply slice' >&2; exit 1; }\n")
	b.WriteString("mkdir -p \"$SELF_DNS_DIR\" \"$ZONE_DIR\" /etc/lattice\n")
	b.WriteString("rm -rf \"$CONFIG_BACKUP\"\n")
	b.WriteString("if [ -d \"$SELF_DNS_DIR\" ]; then cp -a \"$SELF_DNS_DIR\" \"$CONFIG_BACKUP\"; else mkdir -p \"$CONFIG_BACKUP\"; fi\n")
	b.WriteString("rollback() {\n")
	b.WriteString("  set +e\n")
	b.WriteString("  echo 'lattice selfdns: rolling back " + rollbackWhat + "' >&2\n")
	if firewall {
		b.WriteString("  nft -f \"$NFT_ROLLBACK\" 2>/dev/null || true\n")
	}
	b.WriteString("  if [ -d \"$CONFIG_BACKUP\" ]; then rm -rf \"$SELF_DNS_DIR\"; mv \"$CONFIG_BACKUP\" \"$SELF_DNS_DIR\"; fi\n")
	b.WriteString("  systemctl restart lattice-selfdns.service 2>/dev/null || true\n")
	b.WriteString("}\n")
	b.WriteString("cleanup_watchdog() {\n")
	b.WriteString("  if [ -n \"$WATCHDOG\" ]; then\n")
	b.WriteString("    kill \"$WATCHDOG\" 2>/dev/null || true\n")
	b.WriteString("    wait \"$WATCHDOG\" 2>/dev/null || true\n")
	b.WriteString("  fi\n")
	b.WriteString("  rm -f \"$WATCHDOG_FIRED\"\n")
	b.WriteString("}\n")
	b.WriteString("start_watchdog() {\n")
	b.WriteString("  if command -v setsid >/dev/null 2>&1; then\n")
	if firewall {
		b.WriteString("    setsid sh -c 'sleep 60; echo \"lattice selfdns: watchdog rollback fired\" >&2; touch \"$1\" 2>/dev/null || true; echo \"lattice selfdns: rolling back config and firewall\" >&2; nft -f \"$2\" 2>/dev/null || true; if [ -d \"$3\" ]; then rm -rf \"$4\"; mv \"$3\" \"$4\"; fi; systemctl restart lattice-selfdns.service 2>/dev/null || true' sh \"$WATCHDOG_FIRED\" \"$NFT_ROLLBACK\" \"$CONFIG_BACKUP\" \"$SELF_DNS_DIR\" &\n")
	} else {
		b.WriteString("    setsid sh -c 'sleep 60; echo \"lattice selfdns: watchdog rollback fired\" >&2; touch \"$1\" 2>/dev/null || true; echo \"lattice selfdns: rolling back config\" >&2; if [ -d \"$2\" ]; then rm -rf \"$3\"; mv \"$2\" \"$3\"; fi; systemctl restart lattice-selfdns.service 2>/dev/null || true' sh \"$WATCHDOG_FIRED\" \"$CONFIG_BACKUP\" \"$SELF_DNS_DIR\" &\n")
	}
	b.WriteString("  else\n")
	b.WriteString("    ( sleep 60; echo 'lattice selfdns: watchdog rollback fired' >&2; touch \"$WATCHDOG_FIRED\" 2>/dev/null || true; rollback ) &\n")
	b.WriteString("  fi\n")
	b.WriteString("  WATCHDOG=$!\n")
	b.WriteString("}\n")
	b.WriteString("assert_watchdog_clean() {\n")
	b.WriteString("  if [ -f \"$WATCHDOG_FIRED\" ]; then\n")
	b.WriteString("    echo 'lattice selfdns: watchdog rollback fired before commit; refusing to mark apply verified' >&2\n")
	b.WriteString("    false\n")
	b.WriteString("  fi\n")
	b.WriteString("}\n")
	var applyBody strings.Builder
	for _, zf := range artifacts.ZoneFiles {
		applyBody.WriteString(heredocWrite(zf.Path+".new", "LATTICE_SELF_DNS_ZONE_EOF", zf.Content))
		applyBody.WriteString("mv " + shellQuote(zf.Path+".new") + " " + shellQuote(zf.Path) + "\n")
	}
	applyBody.WriteString(heredocWrite(CorefilePath+".new", "LATTICE_SELF_DNS_CORE_EOF", artifacts.Corefile))
	applyBody.WriteString("mv \"$CORE_CANDIDATE\" " + shellQuote(CorefilePath) + "\n")
	applyBody.WriteString("\"$COREDNS_BIN\" -conf " + shellQuote(CorefilePath) + " -plugins >/dev/null\n")
	if firewall {
		applyBody.WriteString(heredocWrite(NFTGuardPath+".new", "LATTICE_SELF_DNS_NFT_EOF", artifacts.NFTRuleset))
		applyBody.WriteString("nft -c -f \"$NFT_CANDIDATE\"\n")
		// One table only: a `flush ruleset` snapshot would take Docker's tables,
		// SSH Guard's lattice_knock and every other tenant with it on rollback.
		applyBody.WriteString("{ echo 'add table inet lattice_guard'; echo 'delete table inet lattice_guard'; nft list table inet lattice_guard 2>/dev/null || true; } > \"$NFT_ROLLBACK\"\n")
		applyBody.WriteString("start_watchdog\n")
		applyBody.WriteString("nft -f \"$NFT_CANDIDATE\"\n")
		applyBody.WriteString("mv \"$NFT_CANDIDATE\" " + shellQuote(NFTGuardPath) + "\n")
	} else {
		applyBody.WriteString("start_watchdog\n")
	}
	serviceExec := "/usr/bin/env coredns"
	if artifacts.CoreDNSBinary != nil && artifacts.CoreDNSBinary.Enabled() {
		serviceExec = CoreDNSPath
	}
	applyBody.WriteString(heredocWrite("/etc/systemd/system/lattice-selfdns.service", "LATTICE_SELF_DNS_UNIT_EOF", serviceUnit(serviceExec)))
	applyBody.WriteString("chmod 0644 \"$UNIT\"\n")
	applyBody.WriteString("systemctl daemon-reload\n")
	applyBody.WriteString("systemctl enable --now lattice-selfdns.service\n")
	applyBody.WriteString("systemctl restart lattice-selfdns.service\n")
	applyBody.WriteString("systemctl is-active --quiet lattice-selfdns.service\n")
	applyBody.WriteString("assert_watchdog_clean\n")
	b.WriteString(applyskel.WrapPOSIXExitGuard("rollback\ncleanup_watchdog", applyBody.String()))
	b.WriteString("cleanup_watchdog\n")
	b.WriteString("rm -rf \"$CONFIG_BACKUP\"\n")
	b.WriteString("echo 'lattice selfdns: applied and verified'\n")
	return b.String(), nil
}

func renderStaticZoneFile(dep model.DNSDeployment, zone model.DNSZone, index int, bindIP string) (ZoneFile, error) {
	origin, err := normalizeDNSName(zone.Suffix, true, true)
	if err != nil {
		return ZoneFile{}, err
	}
	if origin == "." {
		return ZoneFile{}, errors.New("static root zone is not supported")
	}
	safe := strings.TrimSuffix(origin, ".")
	safe = strings.ReplaceAll(safe, ".", "_")
	filePath := path.Join(ZoneDir, fmt.Sprintf("%02d_%s.zone", index+1, safe))
	ttl := dep.RecordTTL
	if ttl == 0 {
		ttl = 300
	}
	nsHost := "ns." + origin
	hostmaster := "hostmaster." + origin
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN %s\n", origin)
	fmt.Fprintf(&b, "$TTL %d\n", ttl)
	fmt.Fprintf(&b, "@ IN SOA %s %s 1 3600 600 86400 %d\n", nsHost, hostmaster, ttl)
	fmt.Fprintf(&b, "@ IN NS %s\n", nsHost)
	if addr, _ := netip.ParseAddr(bindIP); addr.Is6() {
		fmt.Fprintf(&b, "ns IN AAAA %s\n", bindIP)
	} else {
		fmt.Fprintf(&b, "ns IN A %s\n", bindIP)
	}
	for _, rec := range zone.Records {
		name, err := normalizeDNSName(rec.Name, true, false)
		if err != nil {
			return ZoneFile{}, err
		}
		recType := strings.ToUpper(strings.TrimSpace(rec.Type))
		value := strings.TrimSpace(rec.Value)
		if recType == "CNAME" {
			value, err = normalizeDNSName(value, true, false)
			if err != nil {
				return ZoneFile{}, err
			}
		}
		recTTL := rec.TTL
		if recTTL == 0 {
			recTTL = ttl
		}
		fmt.Fprintf(&b, "%s %d IN %s %s\n", name, recTTL, recType, value)
	}
	return ZoneFile{Path: filePath, Content: b.String()}, nil
}

// fencedSection returns the fenced body under heading. The heading matches
// only as a whole line, the way the renderer writes it, so header text that
// merely contains it cannot stand in for the section.
func fencedSection(plan, heading, language string) (string, error) {
	start := strings.Index(plan, "\n"+heading+"\n")
	if start < 0 {
		return "", fmt.Errorf("missing section %q", heading)
	}
	rest := plan[start+1+len(heading):]
	fence := "```" + language + "\n"
	fenceStart := strings.Index(rest, fence)
	if fenceStart < 0 {
		return "", fmt.Errorf("section %q missing %s fence", heading, language)
	}
	contentStart := fenceStart + len(fence)
	fenceEnd := strings.Index(rest[contentStart:], "\n```")
	if fenceEnd < 0 {
		return "", fmt.Errorf("section %q missing closing fence", heading)
	}
	content := rest[contentStart : contentStart+fenceEnd]
	if strings.TrimSpace(content) == "" {
		return "", fmt.Errorf("section %q is empty", heading)
	}
	return content + "\n", nil
}

func zoneSections(plan string) ([]ZoneFile, error) {
	zones := []ZoneFile{}
	rest := plan
	for {
		idx := strings.Index(rest, "\n## Zone file: ")
		if idx < 0 {
			break
		}
		rest = rest[idx+len("\n## Zone file: "):]
		lineEnd := strings.IndexByte(rest, '\n')
		if lineEnd < 0 {
			return nil, errors.New("zone file heading missing newline")
		}
		zonePath, err := validateZonePath(strings.TrimSpace(rest[:lineEnd]))
		if err != nil {
			return nil, err
		}
		content, err := zoneFence(rest[lineEnd:])
		if err != nil {
			return nil, err
		}
		zones = append(zones, ZoneFile{Path: zonePath, Content: content})
		rest = rest[lineEnd:]
	}
	sort.Slice(zones, func(i, j int) bool { return zones[i].Path < zones[j].Path })
	return zones, nil
}

func coreDNSBinarySection(plan string) (*CoreDNSBinarySource, error) {
	content, ok, err := optionalFencedSection(plan, "## CoreDNS binary", "lattice-coredns-binary")
	if err != nil || !ok {
		return nil, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("invalid coredns binary metadata line %q", line)
		}
		fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if fields["install_path"] != CoreDNSPath {
		return nil, fmt.Errorf("coredns binary install_path must be %s", CoreDNSPath)
	}
	src, err := (CoreDNSBinarySource{
		Version: fields["version"],
		URL:     fields["url"],
		SHA256:  fields["sha256"],
	}).Normalize()
	if err != nil {
		return nil, err
	}
	return &src, nil
}

func optionalFencedSection(plan, heading, language string) (string, bool, error) {
	if !strings.Contains(plan, "\n"+heading+"\n") {
		return "", false, nil
	}
	section, err := fencedSection(plan, heading, language)
	if err != nil {
		return "", true, err
	}
	return section, true, nil
}

func zoneFence(input string) (string, error) {
	fence := "```dns-zone\n"
	start := strings.Index(input, fence)
	if start < 0 {
		return "", errors.New("zone file section missing dns-zone fence")
	}
	contentStart := start + len(fence)
	end := strings.Index(input[contentStart:], "\n```")
	if end < 0 {
		return "", errors.New("zone file section missing closing fence")
	}
	content := input[contentStart : contentStart+end]
	if strings.TrimSpace(content) == "" {
		return "", errors.New("zone file section is empty")
	}
	return content + "\n", nil
}

func validateZonePath(value string) (string, error) {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("invalid zone file path")
	}
	clean := filepath.Clean(value)
	if !strings.HasPrefix(clean, ZoneDir+"/") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("zone file path %q must stay under %s", value, ZoneDir)
	}
	if strings.HasSuffix(clean, "/") || !strings.HasSuffix(clean, ".zone") {
		return "", fmt.Errorf("zone file path %q must be a .zone file", value)
	}
	return clean, nil
}

func heredocWrite(target, marker, content string) string {
	delimiter := marker
	for strings.Contains(content, delimiter) {
		delimiter += "_X"
	}
	return "cat > " + shellQuote(target) + " <<'" + delimiter + "'\n" + content + "\n" + delimiter + "\n"
}

func writeCoreDNSBootstrap(b *strings.Builder, binary *CoreDNSBinarySource) {
	if binary == nil || !binary.Enabled() {
		b.WriteString("command -v coredns >/dev/null || { echo 'lattice selfdns: coredns binary not found in PATH' >&2; exit 1; }\n")
		b.WriteString("COREDNS_BIN=$(command -v coredns)\n")
		return
	}
	b.WriteString("COREDNS_BIN=" + shellQuote(CoreDNSPath) + "\n")
	b.WriteString("COREDNS_URL=" + shellQuote(binary.URL) + "\n")
	b.WriteString("COREDNS_SHA256=" + shellQuote(binary.SHA256) + "\n")
	b.WriteString("verify_coredns_sha256() {\n")
	b.WriteString("  if command -v sha256sum >/dev/null; then printf '%s  %s\\n' \"$COREDNS_SHA256\" \"$1\" | sha256sum -c - >/dev/null; return $?; fi\n")
	b.WriteString("  if command -v shasum >/dev/null; then printf '%s  %s\\n' \"$COREDNS_SHA256\" \"$1\" | shasum -a 256 -c - >/dev/null; return $?; fi\n")
	b.WriteString("  echo 'lattice selfdns: sha256sum or shasum is required for pinned CoreDNS install' >&2\n")
	b.WriteString("  return 127\n")
	b.WriteString("}\n")
	b.WriteString("install_pinned_coredns() {\n")
	b.WriteString("  command -v install >/dev/null || { echo 'lattice selfdns: install command not found' >&2; return 1; }\n")
	b.WriteString("  tmpdir=$(mktemp -d /tmp/lattice-coredns.XXXXXX)\n")
	b.WriteString("  tmpbin=\"$tmpdir/coredns\"\n")
	b.WriteString("  if command -v curl >/dev/null; then curl -fsSL --proto '=https' --tlsv1.2 \"$COREDNS_URL\" -o \"$tmpbin\"; elif command -v wget >/dev/null; then wget --https-only -qO \"$tmpbin\" \"$COREDNS_URL\"; else echo 'lattice selfdns: curl or wget is required for pinned CoreDNS install' >&2; return 1; fi\n")
	b.WriteString("  verify_coredns_sha256 \"$tmpbin\"\n")
	b.WriteString("  install -m 0755 \"$tmpbin\" \"$COREDNS_BIN\"\n")
	b.WriteString("  rm -rf \"$tmpdir\"\n")
	b.WriteString("}\n")
	b.WriteString("if [ -x \"$COREDNS_BIN\" ] && verify_coredns_sha256 \"$COREDNS_BIN\"; then echo 'lattice selfdns: pinned CoreDNS already installed'; else install_pinned_coredns; fi\n")
}

// planField keeps a free-text value on its one header line. Deployment and
// node names are operator text rendered above the sections the apply script
// reads by heading, so a line break in one could plant a fenced Corefile or a
// lattice_guard candidate ahead of the reviewed one.
func planField(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func serviceUnit(execStart string) string {
	return `[Unit]
Description=Lattice Self-host DNS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + execStart + ` -conf /etc/lattice/selfdns/Corefile
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`
}

func validateDeployment(dep model.DNSDeployment, opts RenderOptions) error {
	if dep.Engine != model.DNSEngineCoreDNS {
		return fmt.Errorf("unsupported dns engine %q", dep.Engine)
	}
	if dep.ListenPort < 1 || dep.ListenPort > 65535 {
		return errors.New("listen_port must be between 1 and 65535")
	}
	if !dep.EnableUDP && !dep.EnableTCP {
		return errors.New("at least one listener protocol must be enabled")
	}
	switch dep.Exposure {
	case model.DNSExposureMesh:
		if _, err := normalizeBindIP(opts.MeshBindIP); err != nil {
			return fmt.Errorf("mesh exposure requires node wireguard_ip: %w", err)
		}
	case model.DNSExposurePublic:
	default:
		return fmt.Errorf("unsupported exposure %q", dep.Exposure)
	}
	if len(dep.Zones) == 0 {
		return errors.New("at least one dns zone is required")
	}
	if _, err := NormalizeAllowedClients(dep.AllowedClients); err != nil {
		return err
	}
	for i, zone := range dep.Zones {
		if _, err := normalizeDNSName(zone.Suffix, true, true); err != nil {
			return fmt.Errorf("zone %d suffix: %w", i+1, err)
		}
		switch zone.Mode {
		case model.DNSZoneForward:
			if len(zone.Upstreams) == 0 {
				return fmt.Errorf("zone %d forward mode requires upstreams", i+1)
			}
			for _, upstream := range zone.Upstreams {
				if err := validateUpstream(upstream); err != nil {
					return fmt.Errorf("zone %d upstream %q: %w", i+1, upstream, err)
				}
			}
		case model.DNSZoneStatic:
			if len(zone.Records) == 0 {
				return fmt.Errorf("zone %d static mode requires records", i+1)
			}
			for j, rec := range zone.Records {
				if _, err := normalizeDNSName(rec.Name, true, false); err != nil {
					return fmt.Errorf("zone %d record %d name: %w", i+1, j+1, err)
				}
				if rec.TTL < 0 || rec.TTL > 86400 {
					return fmt.Errorf("zone %d record %d ttl must be between 1 and 86400", i+1, j+1)
				}
				if err := validateRecordValue(rec); err != nil {
					return fmt.Errorf("zone %d record %d: %w", i+1, j+1, err)
				}
			}
		case model.DNSZoneBlock:
		default:
			return fmt.Errorf("zone %d unsupported mode %q", i+1, zone.Mode)
		}
	}
	return RefuseOpenResolver(dep)
}

// IsOpenResolver reports whether a deployment Lattice renders would recurse
// for anyone who reaches it: public exposure with a forward zone and no
// allowed client networks. Such a resolver is an open resolver and a
// reflection source (design 32 D7); naming its clients renders an acl that
// refuses everyone else (S5b).
func IsOpenResolver(dep model.DNSDeployment) bool {
	if dep.Engine != model.DNSEngineCoreDNS || dep.Exposure != model.DNSExposurePublic || len(dep.AllowedClients) > 0 {
		return false
	}
	for _, zone := range dep.Zones {
		if strings.ToLower(strings.TrimSpace(zone.Mode)) == model.DNSZoneForward {
			return true
		}
	}
	return false
}

// PlanHeader is what a DNS plan's header says about the deployment it serves.
// The header fields after the names are rendered from enums and numbers, and
// the names cannot break a line (planField), so they parse as written.
type PlanHeader struct {
	Exposure string
	UDP      bool
	TCP      bool
	Port     int
	Disabled bool
}

// ParsePlanHeader reads the exposure, listen and disabled lines of a DNS
// plan's header, the part above its first section.
func ParsePlanHeader(plan string) (PlanHeader, error) {
	header := plan
	if i := strings.Index(plan, "\n## "); i >= 0 {
		header = plan[:i]
	}
	var out PlanHeader
	listen := ""
	for _, line := range strings.Split(header, "\n") {
		switch {
		case strings.HasPrefix(line, "exposure: "):
			out.Exposure = strings.TrimSpace(strings.TrimPrefix(line, "exposure: "))
		case strings.HasPrefix(line, "listen: "):
			listen = strings.TrimSpace(strings.TrimPrefix(line, "listen: "))
		case line == "disabled: true":
			out.Disabled = true
		}
	}
	if _, err := fmt.Sscanf(listen, "udp=%t tcp=%t port=%d", &out.UDP, &out.TCP, &out.Port); err != nil {
		return PlanHeader{}, fmt.Errorf("dns plan header has no listen line: %w", err)
	}
	return out, nil
}

// PlanIsOpenResolver reports whether a reviewed DNS plan would install an
// open resolver: public exposure and a Corefile with a server block that
// forwards without an acl ending in a bare block. It judges the plan rather
// than the stored deployment, so a plan made before the refusal is caught at
// approve even after the record changed.
func PlanIsOpenResolver(plan string) (bool, error) {
	header, err := ParsePlanHeader(plan)
	if err != nil {
		return false, err
	}
	artifacts, err := ParseApprovalPlan(plan)
	if err != nil {
		return false, err
	}
	return header.Exposure == model.DNSExposurePublic && corefileRecursesForAnyone(artifacts.Corefile), nil
}

// corefileUsesACL reports whether a rendered Corefile carries the acl plugin.
func corefileUsesACL(corefile string) bool {
	return strings.Contains("\n"+corefile, "\n  acl {\n")
}

// corefileRecursesForAnyone reports whether a server block of a rendered
// Corefile forwards without an acl whose last rule is a bare block. It reads
// the shape GenerateConfig writes: a server block opens at column zero and
// closes with a lone "}", its plugins are indented two spaces, and an acl's
// rules four.
func corefileRecursesForAnyone(corefile string) bool {
	inBlock, inACL, forwards, guarded, lastRule := false, false, false, false, ""
	for _, line := range strings.Split(strings.ReplaceAll(corefile, "\r", ""), "\n") {
		switch {
		case !inBlock:
			if strings.HasSuffix(line, "{") && !strings.HasPrefix(line, " ") {
				inBlock, inACL, forwards, guarded = true, false, false, false
			}
		case line == "}":
			if forwards && !guarded {
				return true
			}
			inBlock = false
		case line != "" && !strings.HasPrefix(line, " "):
			// Not a shape GenerateConfig writes: a block that never
			// closed, or a server block opened inside another. Judging
			// it would be a guess, so it counts as open.
			return true
		case inACL && line == "  }":
			inACL = false
			guarded = guarded || lastRule == "block"
		case inACL:
			lastRule = strings.TrimSpace(line)
		case line == "  acl {":
			inACL, lastRule = true, ""
		case strings.HasPrefix(line, "  forward . "):
			forwards = true
		}
	}
	return inBlock && forwards && !guarded
}

// ErrOpenResolver is the refusal for a deployment IsOpenResolver reports.
var ErrOpenResolver = errors.New("public exposure with a forward zone would answer recursive queries from anyone, an open resolver; name the client networks it serves in allowed_clients, use mesh exposure, or expose only static and block zones publicly")

// RefuseOpenResolver refuses a deployment that would be an open resolver.
func RefuseOpenResolver(dep model.DNSDeployment) error {
	if IsOpenResolver(dep) {
		return ErrOpenResolver
	}
	return nil
}

func validateRecordValue(rec model.DNSRecord) error {
	switch strings.ToUpper(rec.Type) {
	case "A":
		addr, err := netip.ParseAddr(rec.Value)
		if err != nil || !addr.Is4() || addr.IsUnspecified() {
			return errors.New("A value must be a concrete IPv4 address")
		}
	case "AAAA":
		addr, err := netip.ParseAddr(rec.Value)
		if err != nil || !addr.Is6() || addr.IsUnspecified() {
			return errors.New("AAAA value must be a concrete IPv6 address")
		}
	case "CNAME":
		if _, err := normalizeDNSName(rec.Value, true, false); err != nil {
			return fmt.Errorf("CNAME value: %w", err)
		}
	default:
		return fmt.Errorf("unsupported type %q", rec.Type)
	}
	return nil
}

func validateUpstream(value string) error {
	if value == "" || strings.ContainsAny(value, "\r\n{};") {
		return errors.New("contains unsafe characters")
	}
	addr := strings.TrimPrefix(value, "tls://")
	if parsed, err := netip.ParseAddr(addr); err == nil {
		if parsed.IsUnspecified() {
			return errors.New("upstream cannot be unspecified")
		}
		return nil
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		if ap.Addr().IsUnspecified() || ap.Port() == 0 {
			return errors.New("upstream address or port is invalid")
		}
		return nil
	}
	return errors.New("must be an IP, IP:port, or tls://IP[:port]")
}

func normalizeUpstreams(input []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(input))
	for _, raw := range input {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func normalizeBindIP(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("empty bind ip")
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		addr := prefix.Addr()
		if addr.IsUnspecified() {
			return "", errors.New("bind ip cannot be unspecified")
		}
		return addr.String(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", err
	}
	if addr.IsUnspecified() {
		return "", errors.New("bind ip cannot be unspecified")
	}
	return addr.String(), nil
}

func normalizeDNSName(value string, trailingDot bool, allowRoot bool) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if strings.ContainsAny(v, "\r\n\t {};/\\") {
		return "", errors.New("contains unsafe characters")
	}
	if allowRoot && v == "." {
		return ".", nil
	}
	v = strings.TrimSuffix(v, ".")
	if v == "" {
		return "", errors.New("empty name")
	}
	if len(v) > 253 {
		return "", errors.New("name is too long")
	}
	for _, label := range strings.Split(v, ".") {
		if !dnsLabelRe.MatchString(label) {
			return "", fmt.Errorf("invalid label %q", label)
		}
	}
	if trailingDot {
		return v + ".", nil
	}
	return v, nil
}

func appendPort(ports []int, port int) []int {
	for _, existing := range ports {
		if existing == port {
			return ports
		}
	}
	return append(ports, port)
}
