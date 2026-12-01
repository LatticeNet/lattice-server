package wgdomain

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

type stubHost struct {
	nodes     []model.Node
	principal rbac.Principal
	planOut   []byte
}

func (h stubHost) Nodes() []model.Node { return h.nodes }
func (h stubHost) NodeStatus(n model.Node, _ time.Time) string {
	if n.Online {
		return "online"
	}
	return "offline"
}
func (h stubHost) Now() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
func (h stubHost) OperatorPrincipal(_ context.Context) (rbac.Principal, error) {
	return h.principal, nil
}
func (h stubHost) PlanMesh(_ context.Context, _ []byte) ([]byte, error) { return h.planOut, nil }

func TestWireGuardDomainOverviewAndPlan(t *testing.T) {
	reg := plugin.NewRPCRegistry()
	host := stubHost{
		nodes: []model.Node{
			{ID: "node-a", Name: "Alpha", WireGuardIP: "10.0.0.1/24", WireGuardPublicKey: "pubA", Online: true},
			{ID: "node-b", Name: "Beta", WireGuardIP: "10.0.0.2/24", WireGuardPublicKey: "pubB", Online: true},
			{ID: "node-c", Name: "Gamma", WireGuardIP: "10.0.0.3/24"},
		},
		principal: rbac.Principal{
			ActorID:         "op",
			Scopes:          []string{"wireguard:read"},
			ServerAllowlist: []string{"node-a"},
		},
		planOut: []byte(`{"ok":true}`),
	}
	if err := Register(reg, host); err != nil {
		t.Fatalf("Register: %v", err)
	}
	raw, err := reg.CallOperator(context.Background(), NetworksService, "overview", nil)
	if err != nil {
		t.Fatalf("overview call: %v", err)
	}
	var resp struct {
		Nodes     []NetworkView `json:"nodes"`
		Count     int           `json:"count"`
		Ready     int           `json:"ready"`
		MeshTotal int           `json:"mesh_total"`
		MeshReady int           `json:"mesh_ready"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 1 || resp.Ready != 1 || resp.Nodes[0].NodeID != "node-a" {
		t.Fatalf("allowlist slice wrong: %+v", resp)
	}
	if resp.MeshTotal != 3 || resp.MeshReady != 2 {
		t.Fatalf("unfiltered mesh totals wrong: %+v", resp)
	}

	planRaw, err := reg.CallOperator(context.Background(), NetworksService, "plan", []byte(`{}`))
	if err != nil || string(planRaw) != `{"ok":true}` {
		t.Fatalf("plan dispatch wrong: %s err=%v", planRaw, err)
	}
}
