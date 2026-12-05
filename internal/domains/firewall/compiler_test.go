package firewall

import (
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestRenderAtomicNATAndEgressTablesNeverFlushGlobalRuleset(t *testing.T) {
	natOut, err := RenderAtomicNATTable(NATSpec{
		MasqueradeCIDRs: []string{"10.66.0.0/16"},
		PublicIfName:    "eth0",
		PortForwards: []model.PortForwardingRule{
			{ID: "pf_1", Protocol: "both", ExternalPort: 42100, InternalPort: 443},
		},
	})
	if err != nil {
		t.Fatalf("RenderAtomicNATTable: %v", err)
	}
	if strings.Contains(natOut, "flush ruleset") {
		t.Fatal("NAT table must never emit flush ruleset")
	}
	for _, want := range []string{
		"delete table inet lattice_nat",
		"tcp dport 42100 redirect to :443",
		"udp dport 42100 redirect to :443",
		`oifname "eth0" ip saddr 10.66.0.0/16 masquerade`,
	} {
		if !strings.Contains(natOut, want) {
			t.Fatalf("missing %q in:\n%s", want, natOut)
		}
	}

	egressOut, err := RenderAtomicEgressTable(EgressSpec{
		BlockPublicSMTP:  true,
		BlockedDestCIDRs: []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("RenderAtomicEgressTable: %v", err)
	}
	if !strings.Contains(egressOut, "tcp dport { 25, 465, 587 }") || !strings.Contains(egressOut, "198.51.100.0/24") {
		t.Fatalf("unexpected egress output:\n%s", egressOut)
	}
}

func TestExternalEndpointForInternalPortTranslatesNATRules(t *testing.T) {
	natNode := model.Node{
		ID:       "node_01j9z2k4m8n6p4q2",
		PublicIP: "203.0.113.10",
		Reachability: &model.NodeReachability{
			Mode:        model.ReachabilityNATPortMapped,
			IngressHost: "203.0.113.10",
			PortForwardings: []model.PortForwardingRule{
				{ID: "pf_1", Protocol: "tcp", ExternalPort: 51443, InternalPort: 8443},
			},
		},
	}
	host, port, ok := ExternalEndpointForInternalPort(natNode, 8443, "tcp")
	if !ok || host != "203.0.113.10" || port != 51443 {
		t.Fatalf("got host=%q port=%d ok=%v; want 203.0.113.10:51443", host, port, ok)
	}
	if _, _, ok := ExternalEndpointForInternalPort(natNode, 22, "tcp"); ok {
		t.Fatal("expected unmapped port on NAT VPS to return ok=false")
	}
}
