// Package wgdomain implements the builtin WireGuard domain module extracted
// from internal/server (Design 34 Wave 2). It proves the Strategy C pattern:
// domain RPC orchestration lives in internal/domains/<name> behind a narrow
// Host interface without importing internal/server.
package wgdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

const (
	PluginID        = "latticenet.wireguard"
	NetworksService = "latticenet.wireguard/networks"
)

// NetworkView is one node's WireGuard readiness row returned by overview.
type NetworkView struct {
	NodeID        string    `json:"node_id"`
	Name          string    `json:"name"`
	Address       string    `json:"address,omitempty"`
	PublicKey     string    `json:"public_key,omitempty"`
	Endpoint      string    `json:"endpoint,omitempty"`
	ListenPort    int       `json:"listen_port,omitempty"`
	PublicIP      string    `json:"public_ip,omitempty"`
	Status        string    `json:"status"`
	Online        bool      `json:"online"`
	Disabled      bool      `json:"disabled,omitempty"`
	LastSeen      time.Time `json:"last_seen,omitzero"`
	Configuration string    `json:"configuration"`
}

// Host is the minimal microkernel contract the WireGuard domain requires.
type Host interface {
	Nodes() []model.Node
	NodeStatus(node model.Node, now time.Time) string
	Now() time.Time
	OperatorPrincipal(ctx context.Context) (rbac.Principal, error)
	PlanMesh(ctx context.Context, request []byte) ([]byte, error)
}

// Register wires latticenet.wireguard/networks onto the server's RPC registry.
func Register(reg *plugin.RPCRegistry, host Host) error {
	if reg == nil || host == nil {
		return nil
	}
	return reg.Register(PluginID, NetworksService, "v1", []string{
		"overview", "plan",
	}, func(ctx context.Context, method string, request []byte) ([]byte, error) {
		return Dispatch(ctx, host, method, request)
	})
}

// Dispatch executes one latticenet.wireguard/networks RPC method against host.
func Dispatch(ctx context.Context, host Host, method string, request []byte) ([]byte, error) {
	switch method {
	case "overview":
		return handleOverview(ctx, host)
	case "plan":
		return host.PlanMesh(ctx, request)
	default:
		return nil, fmt.Errorf("wireguard/networks: unknown method %q", method)
	}
}

func handleOverview(ctx context.Context, host Host) ([]byte, error) {
	principal, err := host.OperatorPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	nodes := host.Nodes()
	now := host.Now()
	rows := make([]NetworkView, 0)
	for _, node := range nodes {
		if !rbac.Allows(principal, "wireguard:read", node.ID) {
			continue
		}
		configuration := "missing"
		switch {
		case strings.TrimSpace(node.WireGuardIP) != "" && strings.TrimSpace(node.WireGuardPublicKey) != "":
			configuration = "ready"
		case strings.TrimSpace(node.WireGuardIP) != "" || strings.TrimSpace(node.WireGuardPublicKey) != "":
			configuration = "partial"
		}
		rows = append(rows, NetworkView{
			NodeID:        node.ID,
			Name:          node.Name,
			Address:       node.WireGuardIP,
			PublicKey:     node.WireGuardPublicKey,
			Endpoint:      node.WireGuardEndpoint,
			ListenPort:    node.WireGuardPort,
			PublicIP:      node.PublicIP,
			Status:        host.NodeStatus(node, now),
			Online:        node.Online,
			Disabled:      node.Disabled,
			LastSeen:      node.LastSeen,
			Configuration: configuration,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Name == rows[j].Name {
			return rows[i].NodeID < rows[j].NodeID
		}
		return rows[i].Name < rows[j].Name
	})
	ready := 0
	for _, row := range rows {
		if row.Configuration == "ready" {
			ready++
		}
	}
	// Mesh totals stay unfiltered so a scope-limited operator sees both their
	// visible slice and the full mesh size without leaking hidden node names.
	meshTotal, meshReady := 0, 0
	for _, node := range nodes {
		hasIP := strings.TrimSpace(node.WireGuardIP) != ""
		hasKey := strings.TrimSpace(node.WireGuardPublicKey) != ""
		if !hasIP && !hasKey {
			continue
		}
		meshTotal++
		if hasIP && hasKey {
			meshReady++
		}
	}
	return json.Marshal(map[string]any{
		"nodes":      rows,
		"count":      len(rows),
		"ready":      ready,
		"mesh_total": meshTotal,
		"mesh_ready": meshReady,
	})
}
