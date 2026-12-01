package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

type graphPrincipalCtxKey struct{}

const graphNodeProjectMinInterval = 5 * time.Second

// graphProjectState throttles repeated node projections so concurrent graph GET
// polls do not contend on SQLite write transactions.
var graphProjectCache struct {
	mu      sync.Mutex
	byStore map[*graph.Store]time.Time
}

// principalAllowsFleetGraph returns true only for principals that are not
// restricted to a subset of nodes. Until per-node graph filtering ships in
// Wave 2, node-confined tokens fail closed (403) rather than reading other
// nodes' entities and facts.
func principalAllowsFleetGraph(p principal) bool {
	if len(p.Principal.ServerAllowlist) == 0 {
		return true
	}
	for _, allowed := range p.Principal.ServerAllowlist {
		if allowed == "*" {
			return true
		}
	}
	return false
}

// registerGraphRoutes wires the universal fact-graph package (Design 34) onto
// the server's HTTP mux without adding new handler methods to server.go.
func (s *Server) registerGraphRoutes(mux graph.RouteMux) {
	if s.graphStore == nil {
		return
	}
	graph.Register(mux, graph.Deps{
		Store: s.graphStore,
		AgentAuth: func(r *http.Request, nodeID string) bool {
			_, ok := s.authenticateAgentRequest(r, nodeID)
			return ok
		},
		WrapAgent: s.withAgentLimit,
		WrapRead: func(scope string, next http.HandlerFunc) http.HandlerFunc {
			return s.withAuth(scope, func(w http.ResponseWriter, r *http.Request, p principal) {
				if !principalAllowsFleetGraph(p) {
					writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied,
						"graph queries are fleet-wide; this token is restricted to specific nodes"))
					return
				}
				ctx := context.WithValue(r.Context(), graphPrincipalCtxKey{}, p.Principal)
				next(w, r.WithContext(ctx))
			})
		},
		CanReadCosts: func(r *http.Request) bool {
			p, ok := r.Context().Value(graphPrincipalCtxKey{}).(rbac.Principal)
			if !ok {
				return false
			}
			return rbac.Allows(p, "inventory:read", "")
		},
		ProjectOnce: s.projectNodesToGraph,
	})
}

// projectNodesToGraph derives rebuildable node entities and metadata facts
// from the authoritative state.json store into graph.db, rate-limited so
// concurrent GET requests do not serialize on a SQLite write transaction.
func (s *Server) projectNodesToGraph() {
	if s.graphStore == nil || s.store == nil {
		return
	}
	now := s.now().UTC()
	graphProjectCache.mu.Lock()
	if graphProjectCache.byStore == nil {
		graphProjectCache.byStore = map[*graph.Store]time.Time{}
	}
	if last, ok := graphProjectCache.byStore[s.graphStore]; ok && now.Sub(last) < graphNodeProjectMinInterval {
		graphProjectCache.mu.Unlock()
		return
	}
	graphProjectCache.byStore[s.graphStore] = now
	graphProjectCache.mu.Unlock()

	nodes := s.store.Nodes()
	entities := make([]model.GraphEntity, 0, len(nodes))
	facts := make([]model.GraphFact, 0, len(nodes)*2)
	for _, n := range nodes {
		id := "node:" + n.ID
		labels := map[string]string{}
		if n.Role != "" {
			labels["role"] = n.Role
		}
		if n.AgentVersion != "" {
			labels["agent_version"] = n.AgentVersion
		}
		if len(n.Tags) > 0 {
			labels["tags"] = strings.Join(n.Tags, ",")
		}
		name := n.Name
		if name == "" {
			name = n.ID
		}
		scope := ""
		for _, tag := range n.Tags {
			trimmed := strings.TrimSpace(tag)
			if trimmed != "" {
				scope = trimmed
				break
			}
		}
		entities = append(entities, model.GraphEntity{
			ID:     id,
			Kind:   "node",
			Name:   name,
			Scope:  scope,
			Labels: labels,
		})
		if n.Role != "" {
			if raw, err := json.Marshal(n.Role); err == nil {
				facts = append(facts, model.GraphFact{Entity: id, Key: "node.role", Value: raw})
			}
		}
		status := "offline"
		if n.Disabled {
			status = "disabled"
		} else if n.Online {
			status = "online"
		}
		if raw, err := json.Marshal(status); err == nil {
			facts = append(facts, model.GraphFact{Entity: id, Key: "node.status", Value: raw})
		}
	}
	if err := s.graphStore.UpsertProjectedEntities(context.Background(), "projection:state-nodes", entities, facts); err != nil && s.logger != nil {
		s.logger.Printf("graph node projection failed: %v", err)
	}
}
