// Package firewall compiles Lattice's sovereign 4-table Linux nftables
// pipeline (Wave 3 unified firewall domain):
//
//   - table inet lattice_knock  (priority -10: sshguard port-knock gate)
//   - table inet lattice_guard  (priority 0:   inbound zone/port filter)
//   - table inet lattice_egress (priority 0:   outbound abuse/SMTP/pool filter)
//   - table inet lattice_nat    (priority 100: masquerade + PortForwardingRule DNAT)
//
// Every table deletes and recreates only its own namespace inside a single
// atomic `nft -f` transaction, never touching `flush ruleset`, Tailscale's
// `ts-input`, or Docker/Podman chains.
package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
)

var validIfNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

const (
	TableKnock  = "lattice_knock"
	TableGuard  = "lattice_guard"
	TableEgress = "lattice_egress"
	TableNAT    = "lattice_nat"
)

// NATSpec describes the sovereign NAT & subnet-router forwarding intent for one node.
type NATSpec struct {
	MasqueradeCIDRs []string // e.g. ["10.66.0.0/16"] for subnet routers / container bridges
	PublicIfName    string   // optional egress interface (e.g. "eth0"); empty matches any non-loopback
	PortForwards    []model.PortForwardingRule
}

// EgressSpec describes outbound filter policy for inet lattice_egress.
type EgressSpec struct {
	BlockPublicSMTP    bool
	BlockedDestCIDRs   []string
	BlockedDestTCPPort []int
}

// RenderAtomicNATTable renders the self-contained `table inet lattice_nat`
// atomic transaction block for subnet-router masquerading and NAT VPS port
// forwarding rules.
func RenderAtomicNATTable(spec NATSpec) (string, error) {
	var b strings.Builder
	b.WriteString("table inet " + TableNAT + "\n")
	b.WriteString("delete table inet " + TableNAT + "\n")
	b.WriteString("table inet " + TableNAT + " {\n")

	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n")
	sortedForwards := append([]model.PortForwardingRule(nil), spec.PortForwards...)
	sort.Slice(sortedForwards, func(i, j int) bool {
		if sortedForwards[i].ExternalPort != sortedForwards[j].ExternalPort {
			return sortedForwards[i].ExternalPort < sortedForwards[j].ExternalPort
		}
		return sortedForwards[i].Protocol < sortedForwards[j].Protocol
	})
	for _, r := range sortedForwards {
		if r.ExternalPort <= 0 || r.ExternalPort > 65535 {
			return "", fmt.Errorf("invalid external_port %d", r.ExternalPort)
		}
		targetPort := r.InternalPort
		if targetPort <= 0 {
			targetPort = r.ExternalPort
		}
		if targetPort == r.ExternalPort {
			continue
		}
		protos := expandProtocol(r.Protocol)
		for _, proto := range protos {
			fmt.Fprintf(&b, "    %s dport %d redirect to :%d\n", proto, r.ExternalPort, targetPort)
		}
	}
	b.WriteString("  }\n")

	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	if spec.PublicIfName != "" && !validIfNameRE.MatchString(spec.PublicIfName) {
		return "", fmt.Errorf("invalid public interface name %q", spec.PublicIfName)
	}
	for _, rawCIDR := range spec.MasqueradeCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if err != nil {
			return "", fmt.Errorf("invalid masquerade CIDR %q: %w", rawCIDR, err)
		}
		family := "ip"
		if pfx.Addr().Is6() {
			family = "ip6"
		}
		if spec.PublicIfName != "" {
			fmt.Fprintf(&b, "    oifname \"%s\" %s saddr %s masquerade\n", spec.PublicIfName, family, pfx.Masked().String())
		} else {
			fmt.Fprintf(&b, "    oifname != \"lo\" %s saddr %s masquerade\n", family, pfx.Masked().String())
		}
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// RenderAtomicEgressTable renders `table inet lattice_egress` so outbound SMTP /
// abuse blocks live in an isolated table rather than colliding with inbound guard rules.
func RenderAtomicEgressTable(spec EgressSpec) (string, error) {
	var b strings.Builder
	b.WriteString("table inet " + TableEgress + "\n")
	b.WriteString("delete table inet " + TableEgress + "\n")
	b.WriteString("table inet " + TableEgress + " {\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	if spec.BlockPublicSMTP {
		b.WriteString("    tcp dport { 25, 465, 587 } counter reject with tcp reset\n")
	}
	ports := append([]int(nil), spec.BlockedDestTCPPort...)
	sort.Ints(ports)
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			return "", fmt.Errorf("invalid blocked egress tcp port %d", port)
		}
		fmt.Fprintf(&b, "    tcp dport %d counter drop\n", port)
	}
	for _, rawCIDR := range spec.BlockedDestCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if err != nil {
			return "", fmt.Errorf("invalid blocked egress CIDR %q: %w", rawCIDR, err)
		}
		family := "ip"
		if pfx.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&b, "    %s daddr %s counter drop\n", family, pfx.Masked().String())
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// ExternalEndpointForInternalPort resolves a node's externally reachable
// host:port for a given internal listener port, automatically translating NAT
// VPS PortForwardingRule mappings when NodeReachability is present.
func ExternalEndpointForInternalPort(node model.Node, internalPort int, proto string) (host string, externalPort int, ok bool) {
	if internalPort <= 0 || internalPort > 65535 {
		return "", 0, false
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		proto = "tcp"
	}
	if r := node.Reachability; r != nil {
		extHost := firstNonEmpty(r.IngressHost, node.PublicIP, node.PublicIPv6)
		if r.Mode == model.ReachabilityNATPortMapped || len(r.PortForwardings) > 0 {
			for _, rule := range r.PortForwardings {
				if !protocolMatches(rule.Protocol, proto) {
					continue
				}
				ruleHost := firstNonEmpty(rule.ExternalHost, extHost)
				targetInternal := rule.InternalPort
				if targetInternal <= 0 {
					targetInternal = rule.ExternalPort
				}
				if targetInternal == internalPort {
					if ruleHost == "" || rule.ExternalPort <= 0 {
						return "", 0, false
					}
					return ruleHost, rule.ExternalPort, true
				}
			}
			if r.Mode == model.ReachabilityNATPortMapped {
				return "", 0, false
			}
		}
		if (r.Mode == model.ReachabilityNATOutboundOnly || r.Mode == model.ReachabilityCGNATCellular) && node.PublicIPv6 == "" {
			return "", 0, false
		}
	}
	extHost := firstNonEmpty(node.PublicIP, node.PublicIPv6)
	if extHost == "" {
		return "", 0, false
	}
	return extHost, internalPort, true
}

func expandProtocol(proto string) []string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp":
		return []string{"udp"}
	case "both", "tcp+udp":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func protocolMatches(ruleProto, want string) bool {
	rp := strings.ToLower(strings.TrimSpace(ruleProto))
	if rp == "" || rp == "both" || rp == "tcp+udp" {
		return true
	}
	return rp == want
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
