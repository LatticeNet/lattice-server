// Package vpncore implements the builtin vpn-core domain registration module
// extracted from internal/server (Design 34 Wave 3). It owns the canonical
// service IDs and method catalogs for all nine core-backed latticenet.vpn-core
// services without importing internal/server.
package vpncore

import (
	"fmt"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

const (
	PluginID                   = "latticenet.vpn-core"
	NodesService               = "latticenet.vpn-core/nodes"
	LinesService               = "latticenet.vpn-core/lines"
	UsersService               = "latticenet.vpn-core/users"
	UsersAdminService          = "latticenet.vpn-core/users-admin"
	UsageService               = "latticenet.vpn-core/usage"
	ProfilesService            = "latticenet.vpn-core/profiles"
	SubscriptionSourcesService = "latticenet.vpn-core/subscription-sources"
	ProbeService               = "latticenet.vpn-core/probe"
	IdentitiesService          = "latticenet.vpn-core/identities"
)

// ServiceSpec pairs one vpn-core service ID with its canonical method list.
type ServiceSpec struct {
	Service string
	Methods []string
}

// ServiceCatalog is the single source of truth for all core-backed vpn-core
// services registered onto the server RPC bus.
var ServiceCatalog = []ServiceSpec{
	{
		Service: NodesService,
		Methods: []string{"export", "list"},
	},
	{
		Service: LinesService,
		Methods: []string{
			"list", "get", "sync_metadata", "reattach", "managed",
			"rollout", "chains", "plan_chain", "plan_remove_chain", "catalogue",
		},
	},
	{
		Service: UsersService,
		Methods: []string{"list", "get"},
	},
	{
		Service: UsersAdminService,
		Methods: []string{
			"create", "update", "delete", "bind", "unbind",
			"plan_add", "plan_update", "plan_remove", "rotate", "usage_query",
			"link_get", "link_issue", "link_set", "link_revoke", "link_rotate", "link_reveal",
		},
	},
	{
		Service: UsageService,
		Methods: []string{"query"},
	},
	{
		Service: ProfilesService,
		Methods: []string{"query", "settings", "configure"},
	},
	{
		Service: SubscriptionSourcesService,
		Methods: []string{"compose", "graph_options"},
	},
	{
		Service: ProbeService,
		Methods: []string{"health", "targets", "run", "target_create", "target_update", "target_delete"},
	},
	{
		Service: IdentitiesService,
		Methods: []string{"list"},
	},
}

// Host supplies the concrete handlers for each vpn-core RPC service.
type Host struct {
	Nodes               plugin.RPCHandler
	Lines               plugin.RPCHandler
	Users               plugin.RPCHandler
	UsersAdmin          plugin.RPCHandler
	Usage               plugin.RPCHandler
	Profiles            plugin.RPCHandler
	SubscriptionSources plugin.RPCHandler
	Probe               plugin.RPCHandler
	Identities          plugin.RPCHandler
}

func (h Host) handlerFor(service string) plugin.RPCHandler {
	switch service {
	case NodesService:
		return h.Nodes
	case LinesService:
		return h.Lines
	case UsersService:
		return h.Users
	case UsersAdminService:
		return h.UsersAdmin
	case UsageService:
		return h.Usage
	case ProfilesService:
		return h.Profiles
	case SubscriptionSourcesService:
		return h.SubscriptionSources
	case ProbeService:
		return h.Probe
	case IdentitiesService:
		return h.Identities
	default:
		return nil
	}
}

// Register wires every vpn-core service in ServiceCatalog onto reg.
func Register(reg *plugin.RPCRegistry, host Host, onError func(service string, err error)) error {
	if reg == nil {
		return nil
	}
	var firstErr error
	for _, spec := range ServiceCatalog {
		handler := host.handlerFor(spec.Service)
		if handler == nil {
			err := fmt.Errorf("vpncore: missing handler for %s", spec.Service)
			if onError != nil {
				onError(spec.Service, err)
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := reg.Register(PluginID, spec.Service, "v1", spec.Methods, handler); err != nil {
			if onError != nil {
				onError(spec.Service, err)
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
