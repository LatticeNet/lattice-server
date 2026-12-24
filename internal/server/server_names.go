package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/ddns"
	"github.com/LatticeNet/lattice-server/internal/domains/names"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// Names from Cloudflare: read by an importer in the background, and joined on read
// with the machines and services.
// The pages of services show the names that lead to them.

// scopeNames is what a caller needs on a node to learn which names lead there.
const scopeNames = "inventory:read"

// NamesOptions is how main hands over the token file and the cache.
type NamesOptions = names.Options

type namesState struct{ *names.Importer }

func (s *Server) newNames(opts NamesOptions) namesState {
	return namesState{names.NewImporter(opts, s.namesMachines, s.now, s.logger.Printf)}
}

// namesMachines is every address and host name by which a name can lead to a
// machine.
func (s *Server) namesMachines() []names.Machine {
	hosts := map[string][]string{}
	for _, profile := range s.store.DDNSProfiles() {
		if ddns.IsCNAME(profile) {
			hosts[profile.NodeID] = append(hosts[profile.NodeID], profile.CNAMETarget)
		}
	}
	nodes := s.store.Nodes()
	out := make([]names.Machine, 0, len(nodes))
	for _, n := range nodes {
		m := names.Machine{ID: n.ID, Label: n.EffectiveDisplayName(), Hosts: hosts[n.ID], Withheld: agentlevel.Withholds(n, model.AgentWithheldAddresses)}
		m.AddAddress(n.WireGuardIP, true)
		if !m.Withheld {
			for _, raw := range []string{n.PublicIP, n.PublicIPv6, n.InternalIP, n.InternalIPv6} {
				m.AddAddress(raw, false)
			}
			report, _ := s.store.GuardRealitySnapshot(n.ID)
			for _, i := range report.Reality.Interfaces {
				for _, raw := range i.Addresses {
					m.AddAddress(raw, strings.HasPrefix(i.Name, "tailscale") || strings.HasPrefix(i.Name, "wg"))
				}
			}
		}
		if n.Reachability != nil {
			ingress := []string{n.Reachability.IngressHost}
			for _, f := range n.Reachability.PortForwardings {
				ingress = append(ingress, f.ExternalHost)
			}
			for _, host := range ingress {
				m.AddAddress(host, false)
				m.Hosts = append(m.Hosts, host)
			}
		}
		out = append(out, m)
	}
	return out
}

func (s *Server) earlierUses() map[string]services.EarlierUse {
	if uses := s.attention.uses.Load(); uses != nil {
		return *uses
	}
	return map[string]services.EarlierUse{}
}

// connect lets the resolver follow tunnels: it needs to know which machines run
// cloudflared, also those that are not in ground.
func (s *Server) connect(r *http.Request, res *names.Resolver, ground *services.Ground) error {
	missing := slices.DeleteFunc(res.Connectors(), ground.Has)
	if len(missing) == 0 {
		res.Connect(ground.Cloudflared)
		return nil
	}
	more, err := services.GroundOf(r.Context(), s.serviceHost(), missing, s.earlierUses())
	if err != nil {
		return err
	}
	res.Connect(func(nodeID string) bool { return ground.Cloudflared(nodeID) || more.Cloudflared(nodeID) })
	return nil
}

// addServiceNames puts the names from Cloudflare in front of the paths to a
// service, and says whether there can be more.
func (s *Server) addServiceNames(r *http.Request, p principal, node model.Node, item *services.Item) error {
	section := services.Section{State: services.StateOK}
	item.ReachedBy.Names = &section
	if !rbac.Allows(p.Principal, scopeNames, node.ID) {
		section = services.Refused(scopeNames)
		return nil
	}
	res := s.names.Resolver()
	if gap := res.Complete(); gap != "" {
		section = services.NotKnown(gap)
	}
	if res.Status().ReadAt == nil {
		return nil
	}
	if err := s.connect(r, res, item.Ground); err != nil {
		return err
	}
	item.ReachedBy.SetPaths(res.OnPage(node.ID, item.Service.ID, item.ReachedBy.Paths, item.Ground,
		func(nodeID string) bool { return rbac.Allows(p.Principal, "node:read", nodeID) }, principalHasNodeRestriction(p)))
	return nil
}

// indexNames finds the names that end at the services of a search index. It is nil
// for a caller that may not read names, and while there are none.
func (s *Server) indexNames(r *http.Request, p principal) func(*services.Ground) (map[string][]string, error) {
	res := s.names.Resolver()
	if !rbac.Allows(p.Principal, scopeNames, "") || res.Status().ReadAt == nil {
		return nil
	}
	return func(ground *services.Ground) (map[string][]string, error) {
		if err := s.connect(r, res, ground); err != nil {
			return nil, err
		}
		return res.Ending(ground, func(nodeID string) bool { return ground.Has(nodeID) && rbac.Allows(p.Principal, scopeNames, nodeID) }), nil
	}
}
