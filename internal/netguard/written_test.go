package netguard

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/network"
)

func TestWrittenRulesLeavesOutWhatTheCompilerDoes(t *testing.T) {
	allow := func(id string, remote model.NetEndpoint) model.GuardRule {
		return model.GuardRule{ID: id, Action: model.NetRuleAllow, Direction: model.NetDirIngress, Protocol: model.NetProtoTCP, Ports: []model.GuardPortRange{{From: 443, To: 443}}, Remote: remote}
	}
	off := allow("off", model.NetEndpoint{Kind: model.NetRefAny})
	off.Disabled = true
	in := CompileInput{
		Binding: model.NodeGuardBinding{NodeID: "n", Managed: true, ZoneIDs: []string{"tailnet"}, Overrides: []model.GuardRule{off, allow("own", model.NetEndpoint{Kind: model.NetRefAny})}},
		Groups: []model.SecurityGroup{{ID: "g", Rules: []model.GuardRule{
			allow("silent", model.NetEndpoint{Kind: model.NetRefGroup, GroupID: "silent"}), allow("public", model.NetEndpoint{Kind: model.NetRefZone, ZoneID: model.GuardZonePublic}),
		}}},
		Zones:        map[string]model.GuardZone{"tailnet": {ID: "tailnet", Interfaces: []string{"tailscale0"}}, model.GuardZonePublic: {ID: model.GuardZonePublic, Interfaces: []string{"ens3"}}},
		Resolve:      func(id string) (model.Node, bool) { return model.Node{ID: id}, true },
		GroupMembers: func(string) ([]string, bool) { return []string{"m"}, true },
		Beacon:       &BeaconCompanion{Bind: "203.0.113.10", Port: 5000}, // it admits nobody
	}
	written, err := WrittenRules(in)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, w := range written {
		got = append(got, w.ZoneID+w.Rule.ID)
	}
	if want := []string{"tailnet", "own", "public"}; !slices.Equal(got, want) || written[2].Lines[0].Interface != "ens3" || written[2].Group != 0 {
		t.Errorf("written = %q %+v, want %q", got, written, want)
	}
	in.Groups[0].Rules[0].Protocol = "sctp"
	if _, err := WrittenRules(in); err == nil {
		t.Error("a rule that does not compile was accepted")
	}
}

func TestActsWithoutAReportOfTheInterfaces(t *testing.T) {
	top := Topology{Public: "eth0", Mesh: netip.MustParsePrefix("10.66.0.0/24")}
	public := network.NFTInputRule{Interface: "eth0", Protocol: "tcp", Action: "accept"}
	office := network.NFTInputRule{SourceCIDRs: []string{"192.0.2.0/24"}, Protocol: "tcp", Action: "accept"}
	for _, tc := range []struct {
		name string
		line network.NFTInputRule
		addr string
		on   []string
		want bool
	}{
		{"a mesh address nobody reported", public, "10.66.0.10", nil, false},
		{"a private address nobody reported may be on the public interface", public, "10.0.0.4", nil, true},
		{"a private address on the public interface", public, "10.0.0.4", []string{"eth0"}, true},
		{"the default mesh range on the public interface of a machine without a mesh", public, "10.66.0.10", []string{"eth0"}, true},
		{"and a source from outside", office, "10.66.0.10", []string{"eth0"}, true},
		{"a source from outside to the mesh address", office, "10.66.0.10", []string{"wg0"}, false},
		{"another interface", public, "172.17.0.1", []string{"docker0"}, false},
	} {
		if got := top.Acts(tc.line, Destination{Protocol: "tcp", First: 443, Last: 443, Addr: netip.MustParseAddr(tc.addr), Interfaces: tc.on}); got != tc.want {
			t.Errorf("%s: %t, want %t", tc.name, got, tc.want)
		}
	}
}
