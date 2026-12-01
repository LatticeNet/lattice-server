// Package ngdomain implements the builtin NetGuard firewall domain module
// extracted from internal/server (Design 34 Wave 3). It isolates RPC method
// orchestration, overview composition, and query decoding behind a narrow Host
// interface without importing internal/server.
package ngdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

const (
	PluginID        = "latticenet.netguard"
	FirewallService = "latticenet.netguard/firewall"
)

// FirewallMethods is the canonical method list exposed on latticenet.netguard/firewall.
var FirewallMethods = []string{
	"overview",
	"upsert_group",
	"delete_group",
	"upsert_zone",
	"delete_zone",
	"upsert_binding",
	"adopt",
	"plan",
	"review",
	"reality",
	"node_group_bindings",
	"upsert_node_group_binding",
	"delete_node_group_binding",
	"plan_node_groups",
}

// Host supplies the concrete control-plane handlers NetGuard delegates to.
type Host interface {
	ListGroups(ctx context.Context) ([]byte, error)
	ListZones(ctx context.Context) ([]byte, error)
	ListNodes(ctx context.Context) ([]byte, error)
	UpsertGroup(ctx context.Context, req []byte) ([]byte, error)
	DeleteGroup(ctx context.Context, req []byte) ([]byte, error)
	UpsertZone(ctx context.Context, req []byte) ([]byte, error)
	DeleteZone(ctx context.Context, req []byte) ([]byte, error)
	UpsertBinding(ctx context.Context, req []byte) ([]byte, error)
	Adopt(ctx context.Context, req []byte) ([]byte, error)
	Plan(ctx context.Context, req []byte) ([]byte, error)
	ListNodeGroupBindings(ctx context.Context) ([]byte, error)
	UpsertNodeGroupBinding(ctx context.Context, req []byte) ([]byte, error)
	DeleteNodeGroupBinding(ctx context.Context, req []byte) ([]byte, error)
	PlanNodeGroups(ctx context.Context, req []byte) ([]byte, error)
	Review(ctx context.Context, query url.Values) ([]byte, error)
	Reality(ctx context.Context, query url.Values) ([]byte, error)
}

// Register wires latticenet.netguard/firewall onto the RPC registry.
func Register(reg *plugin.RPCRegistry, host Host) error {
	if reg == nil || host == nil {
		return nil
	}
	return reg.Register(PluginID, FirewallService, "v1", FirewallMethods, func(ctx context.Context, method string, request []byte) ([]byte, error) {
		return Dispatch(ctx, host, method, request)
	})
}

// Dispatch executes one latticenet.netguard/firewall RPC method against host.
func Dispatch(ctx context.Context, host Host, method string, request []byte) ([]byte, error) {
	switch method {
	case "overview":
		groups, err := host.ListGroups(ctx)
		if err != nil {
			return nil, err
		}
		zones, err := host.ListZones(ctx)
		if err != nil {
			return nil, err
		}
		nodes, err := host.ListNodes(ctx)
		if err != nil {
			return nil, err
		}
		var groupResult, zoneResult, nodeResult map[string]json.RawMessage
		if err := json.Unmarshal(groups, &groupResult); err != nil {
			return nil, fmt.Errorf("decode netguard groups: %w", err)
		}
		if err := json.Unmarshal(zones, &zoneResult); err != nil {
			return nil, fmt.Errorf("decode netguard zones: %w", err)
		}
		if err := json.Unmarshal(nodes, &nodeResult); err != nil {
			return nil, fmt.Errorf("decode netguard nodes: %w", err)
		}
		return json.Marshal(map[string]json.RawMessage{
			"groups": groupResult["groups"],
			"zones":  zoneResult["zones"],
			"nodes":  nodeResult["nodes"],
		})
	case "upsert_group":
		return host.UpsertGroup(ctx, request)
	case "delete_group":
		return host.DeleteGroup(ctx, request)
	case "upsert_zone":
		return host.UpsertZone(ctx, request)
	case "delete_zone":
		return host.DeleteZone(ctx, request)
	case "upsert_binding":
		return host.UpsertBinding(ctx, request)
	case "adopt":
		return host.Adopt(ctx, request)
	case "plan":
		return host.Plan(ctx, request)
	case "node_group_bindings":
		return host.ListNodeGroupBindings(ctx)
	case "upsert_node_group_binding":
		return host.UpsertNodeGroupBinding(ctx, request)
	case "delete_node_group_binding":
		return host.DeleteNodeGroupBinding(ctx, request)
	case "plan_node_groups":
		return host.PlanNodeGroups(ctx, request)
	case "review":
		var req struct {
			NodeID string `json:"node_id"`
		}
		if len(request) > 0 {
			if err := json.Unmarshal(request, &req); err != nil {
				return nil, fmt.Errorf("netguard/firewall review: %w", err)
			}
		}
		return host.Review(ctx, url.Values{"node_id": {req.NodeID}})
	case "reality":
		var req struct {
			NodeID string `json:"node_id"`
			Limit  int    `json:"limit,omitempty"`
			Cursor string `json:"cursor,omitempty"`
		}
		if len(request) > 0 {
			if err := json.Unmarshal(request, &req); err != nil {
				return nil, fmt.Errorf("netguard/firewall reality: %w", err)
			}
		}
		query := url.Values{}
		if strings.TrimSpace(req.NodeID) != "" {
			query.Set("node_id", req.NodeID)
		} else {
			if req.Limit > 0 {
				query.Set("limit", strconv.Itoa(req.Limit))
			}
			if strings.TrimSpace(req.Cursor) != "" {
				query.Set("cursor", req.Cursor)
			}
		}
		return host.Reality(ctx, query)
	default:
		return nil, fmt.Errorf("netguard/firewall: unknown method %q", method)
	}
}
