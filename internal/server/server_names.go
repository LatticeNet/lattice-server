package server

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/ddns"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/domains/names"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// Names from Cloudflare: read by an importer in the background, and joined on read
// with the machines and services.
//
//	GET  /api/names       inventory:read, for callers that may read every node
//	POST /api/names/read  inventory:admin, likewise: read Cloudflare now
//
// The pages of services show the names that lead to them.

// scopeNames is what a caller needs on a node to learn which names lead there.
const scopeNames = "inventory:read"

// NamesOptions is how main hands over the token file and the cache.
type NamesOptions = names.Options

type namesState struct{ *names.Importer }

func (s *Server) newNames(opts NamesOptions) namesState {
	return namesState{names.NewImporter(opts, s.namesMachines, s.now, s.logger.Printf)}
}

func (s *Server) registerNameRoutes(mux graph.RouteMux) {
	mux.HandleFunc("/api/names", s.withAuth(scopeNames, s.handleNames))
	mux.HandleFunc("/api/names/read", s.withAuth("inventory:admin", s.handleNamesRead))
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
	nodes, now := s.store.Nodes(), s.now()
	out := make([]names.Machine, 0, len(nodes))
	for _, n := range nodes {
		m := names.Machine{ID: n.ID, Label: n.EffectiveDisplayName(), Hosts: hosts[n.ID], Seen: n.LastSeen, Withheld: agentlevel.Withholds(n, model.AgentWithheldAddresses)}
		m.AddAddress(n.WireGuardIP, true)
		if !m.Withheld {
			for _, raw := range []string{n.PublicIP, n.PublicIPv6, n.InternalIP, n.InternalIPv6} {
				m.AddAddress(raw, false)
			}
			report, reported := s.store.GuardRealitySnapshot(n.ID)
			m.Reported = reported && len(report.Reality.Interfaces) > 0 && now.Sub(report.ReceivedAt) <= attention.ControlReportTTL &&
				!agentlevel.Withholds(n, model.AgentWithheldGuardReality)
			if report.ReceivedAt.After(m.Seen) {
				m.Seen = report.ReceivedAt
			}
			for _, i := range report.Reality.Interfaces {
				m.AddInterfaces(i.Addresses, strings.HasPrefix(i.Name, "tailscale") || strings.HasPrefix(i.Name, "wg"), m.Reported)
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

// fleetOnly refuses a caller that is confined to some nodes.
func fleetOnly(w http.ResponseWriter, p principal) bool {
	if !principalHasNodeRestriction(p) {
		return true
	}
	writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "names are listed for the whole fleet; this token is restricted to specific nodes"))
	return false
}

// importStatus is the state of the import as the caller may see it: the name of a
// tunnel often is that of a machine.
func importStatus(p principal, res *names.Resolver) names.Status {
	if rbac.Allows(p.Principal, "node:read", "") {
		return res.Status()
	}
	return res.Status().WithoutTunnels()
}

// handleNames answers GET /api/names.
func (s *Server) handleNames(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !fleetOnly(w, p) {
		return
	}
	res := s.names.Resolver()
	may := func(nodeID string) bool { return rbac.Allows(p.Principal, "node:read", nodeID) }
	rows, whole := []names.Row{}, true
	if res.Status().ReadAt != nil {
		var ids []string
		for _, n := range s.store.Nodes() {
			ids = append(ids, n.ID)
		}
		ground, err := services.GroundOf(r.Context(), s.serviceHost(), ids, s.earlierUses())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		res.Connect(ground.Cloudflared, ground.TunnelFile, ground.Names())
		rows, whole = res.Rows(ground, may, rbac.Allows(p.Principal, "node:read", ""))
	}
	answer := map[string]any{"as_of": s.now().UTC(), "import": importStatus(p, res), "names": rows}
	if !whole {
		answer["cut"] = true
	}
	writeJSON(w, http.StatusOK, answer)
}

// handleNamesRead answers POST /api/names/read. The import runs on its own; the
// answer does not wait for it.
func (s *Server) handleNamesRead(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !fleetOnly(w, p) {
		return
	}
	wait, err := s.names.ReadNow()
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	if wait > 0 {
		seconds := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, http.StatusTooManyRequests, errors.New("Cloudflare can be read again in "+strconv.Itoa(seconds)+" seconds"))
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), Action: "names.read", Scope: "inventory:admin", Decision: "allow"})
	writeJSON(w, http.StatusAccepted, map[string]any{"import": importStatus(p, s.names.Resolver())})
}

// connect lets the resolver follow tunnels: it needs to know which machines run
// cloudflared, also those that are not in ground.
func (s *Server) connect(r *http.Request, res *names.Resolver, ground *services.Ground, may ...func(nodeID string) bool) error {
	var more *services.Ground
	if missing := slices.DeleteFunc(res.Connectors(), ground.Has); len(missing) > 0 {
		var err error
		if more, err = services.GroundOf(r.Context(), s.serviceHost(), missing, s.earlierUses()); err != nil {
			return err
		}
	}
	res.Connect(func(nodeID string) bool {
		if ground.Has(nodeID) {
			return ground.Cloudflared(nodeID)
		}
		return more.Cloudflared(nodeID)
	}, func(nodeID, tunnelID string) bool {
		return ground.TunnelFile(nodeID, tunnelID) || more.TunnelFile(nodeID, tunnelID)
	}, ground.Names(may...))
	return nil
}

// maxLegs is how many machines in a row the fronts lead a name through. What goes
// further is not known.
const maxLegs = 4

// widen adds the machines to ground on which a name can arrive, and those that their
// fronts lead on to: each of them can lead to the machine of a page.
func (s *Server) widen(r *http.Request, res *names.Resolver, ground *services.Ground) error {
	for range maxLegs {
		missing := res.Missing(ground)
		if len(missing) == 0 {
			return nil
		}
		more, err := services.FrontsOf(r.Context(), s.serviceHost(), missing, s.earlierUses())
		if err != nil {
			return err
		}
		ground.Add(more)
	}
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
	gap := res.Unread()
	if res.Status().ReadAt != nil {
		if err := s.widen(r, res, item.Ground); err != nil {
			return err
		}
		may := func(nodeID string) bool { return rbac.Allows(p.Principal, "node:read", nodeID) }
		if err := s.connect(r, res, item.Ground, may); err != nil {
			return err
		}
		paths, more := res.OnPage(names.Page{NodeID: node.ID, Service: item.Service.ID, Paths: item.ReachedBy.Paths, Ground: item.Ground, Confined: principalHasNodeRestriction(p),
			May: may})
		item.ReachedBy.SetPaths(paths)
		gap = cmp.Or(gap, more)
	}
	if gap != "" {
		section = services.NotKnown(gap)
	}
	return nil
}

// indexNames finds the names that end at the services of a search index. It is nil
// for a caller that may not read names, and while there are none. It sets cut when
// the limit of an answer leaves names out.
func (s *Server) indexNames(r *http.Request, p principal, cut *bool) func(*services.Ground) (map[string][]string, error) {
	res := s.names.Resolver()
	if !rbac.Allows(p.Principal, scopeNames, "") || res.Status().ReadAt == nil {
		return nil
	}
	return func(ground *services.Ground) (map[string][]string, error) {
		may := func(nodeID string) bool { return ground.Has(nodeID) && rbac.Allows(p.Principal, scopeNames, nodeID) }
		if err := s.connect(r, res, ground, may); err != nil {
			return nil, err
		}
		ending, whole := res.Ending(ground, may)
		*cut = !whole
		return ending, nil
	}
}
