package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

type graphPrincipalCtxKey struct{}

const graphNodeProjectMinInterval = 5 * time.Second

// graphProjectCache throttles repeated node projections and tracks any
// projection anomalies per graph.Store so /api/graph/summary surfaces silent
// coverage gaps instead of hiding them.
var graphProjectCache struct {
	mu      sync.Mutex
	byStore map[*graph.Store]time.Time
	errors  map[*graph.Store][]string
}

func invalidateGraphProjectCache(gs *graph.Store) {
	if gs == nil {
		return
	}
	graphProjectCache.mu.Lock()
	if graphProjectCache.byStore != nil {
		delete(graphProjectCache.byStore, gs)
	}
	graphProjectCache.mu.Unlock()
}

// principalAllowsFleetGraph returns true only for principals that are not
// restricted to a subset of nodes.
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
	// These answer without the graph as well.
	mux.HandleFunc("/api/agent/usage", s.withAgentLimit(s.handleAgentUsage))
	mux.HandleFunc("/api/services/usage", s.withAuth("node:read", s.handleServiceUsage))
	mux.HandleFunc("/api/placement", s.withAuth("node:read", s.handlePlacement))
	if s.graphStore == nil {
		return
	}
	graph.Register(mux, graph.Deps{
		Store: s.graphStore,
		AgentAuth: func(r *http.Request, nodeID string) bool {
			_, ok := s.authenticateAgentRequest(r, nodeID)
			return ok
		},
		ResolveNodeID: func(nodeID string) string {
			if s.store == nil {
				return nodeID
			}
			return s.store.ResolveNodeID(nodeID)
		},
		ExpectedNodeCount: func() int {
			if s.store == nil {
				return 0
			}
			return len(s.store.Nodes())
		},
		ProjectionErrors: func() int {
			graphProjectCache.mu.Lock()
			defer graphProjectCache.mu.Unlock()
			if graphProjectCache.errors == nil {
				return 0
			}
			return len(graphProjectCache.errors[s.graphStore])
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
		OnReplay:    s.replayAttention,
	})
	mux.HandleFunc("/api/services", s.withAuth("node:read", s.handleServices))
	mux.HandleFunc("/api/services/item", s.withAuth("node:read", s.handleServiceItem))
	mux.HandleFunc("/api/services/index", s.withAuth("node:read", s.handleServiceIndex))
	mux.HandleFunc("/api/services/declare", s.withAuth("workload:admin", s.handleServiceDeclare))
	mux.HandleFunc("/api/services/retire", s.withAuth("workload:admin", s.handleServiceRetire))
	mux.HandleFunc("/api/services/undeclare", s.withAuth("workload:admin", s.handleServiceUndeclare))
	mux.HandleFunc("/api/services/baseline", s.withAuth("workload:admin", s.handleServiceBaseline))
	mux.HandleFunc("/api/services/trial", s.withAuth(scopeServiceWrite, s.handleServiceTrial))
	mux.HandleFunc("/api/services/promote", s.withAuth(scopeServiceWrite, s.handleServicePromote))
	mux.HandleFunc("/api/services/revert", s.withAuth(scopeServiceWrite, s.handleServiceRevert))
	mux.HandleFunc("/api/services/publish", s.withAuth(scopeServiceWrite, s.handleServicePublish))
	mux.HandleFunc("/api/cleanup", s.withAuth("node:read", s.handleCleanup))
	s.registerNameRoutes(mux)
}

// projectNodesToGraph derives rebuildable node, workload, database, and route
// entities and metadata facts from the authoritative state store into graph.db.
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
	facts := make([]model.GraphFact, 0, len(nodes)*3)
	var projErrs []string

	for _, n := range nodes {
		if !sdkid.ValidNodeID(n.ID) {
			projErrs = append(projErrs, fmt.Sprintf("node %q violates canonical ID grammar (run /api/nodes/rekey)", n.ID))
			continue
		}
		entityID := "node:" + n.ID
		labels := map[string]string{}
		for k, v := range n.Labels {
			labels[k] = v
		}
		if n.Role != "" {
			labels["role"] = n.Role
		}
		if n.Slug != "" {
			labels["slug"] = n.Slug
		}
		if n.AgentVersion != "" {
			labels["agent_version"] = n.AgentVersion
		}
		if len(n.Tags) > 0 {
			labels["tags"] = strings.Join(n.Tags, ",")
		}
		name := n.EffectiveDisplayName()
		scope := ""
		for _, tag := range n.Tags {
			trimmed := strings.TrimSpace(tag)
			if trimmed != "" {
				scope = trimmed
				break
			}
		}
		entities = append(entities, model.GraphEntity{
			ID:     entityID,
			Kind:   "node",
			Name:   name,
			Scope:  scope,
			Labels: labels,
		})
		if n.Role != "" {
			if raw, err := json.Marshal(n.Role); err == nil {
				facts = append(facts, model.GraphFact{Entity: entityID, Key: "node.role", Value: raw})
			}
		}
		status := "offline"
		if n.Disabled {
			status = "disabled"
		} else if n.Online {
			status = "online"
		}
		if raw, err := json.Marshal(status); err == nil {
			facts = append(facts, model.GraphFact{Entity: entityID, Key: "node.status", Value: raw})
		}
	}

	for _, w := range s.store.WorkloadUnits() {
		if !sdkid.ValidGraphEntityID("workload:" + w.ID) {
			continue
		}
		eid := "workload:" + w.ID
		wLabels := map[string]string{}
		if w.Kind != "" {
			wLabels["kind"] = w.Kind
		}
		if w.Origin != "" {
			wLabels["origin"] = w.Origin
		}
		if w.Placement.NodeID != "" {
			resolvedNode := s.store.ResolveNodeID(w.Placement.NodeID)
			wLabels["node_id"] = resolvedNode
			if n, ok := s.store.Node(resolvedNode); ok {
				wLabels["node_name"] = n.EffectiveDisplayName()
			}
		}
		entities = append(entities, model.GraphEntity{
			ID:     eid,
			Kind:   "workload",
			Name:   w.Name,
			Scope:  w.Slug,
			Labels: wLabels,
		})
	}
	for _, db := range s.store.ManagedDatabases() {
		if !sdkid.ValidGraphEntityID("database:" + db.ID) {
			continue
		}
		eid := "database:" + db.ID
		dbLabels := map[string]string{}
		if db.NodeID != "" {
			resolvedNode := s.store.ResolveNodeID(db.NodeID)
			dbLabels["node_id"] = resolvedNode
			if n, ok := s.store.Node(resolvedNode); ok {
				dbLabels["node_name"] = n.EffectiveDisplayName()
			}
		}
		entities = append(entities, model.GraphEntity{
			ID:     eid,
			Kind:   "database",
			Name:   db.Name,
			Scope:  db.Engine,
			Labels: dbLabels,
		})
	}
	for _, rt := range s.store.PublishedRoutes() {
		if !sdkid.ValidGraphEntityID("route:" + rt.ID) {
			continue
		}
		eid := "route:" + rt.ID
		rtLabels := map[string]string{
			"ingress_mode": rt.IngressMode,
		}
		if rt.Placement.NodeID != "" {
			resolvedNode := s.store.ResolveNodeID(rt.Placement.NodeID)
			rtLabels["node_id"] = resolvedNode
			if n, ok := s.store.Node(resolvedNode); ok {
				rtLabels["node_name"] = n.EffectiveDisplayName()
			}
		}
		entities = append(entities, model.GraphEntity{
			ID:     eid,
			Kind:   "route",
			Name:   rt.Hostname + rt.PathPrefix,
			Labels: rtLabels,
		})
	}

	if err := s.graphStore.UpsertProjectedEntities(context.Background(), "projection:state-nodes", entities, facts); err != nil {
		projErrs = append(projErrs, err.Error())
		if s.logger != nil {
			s.logger.Printf("graph node projection failed: %v", err)
		}
	}

	costPeriod := now.Format("2006-01")
	profiles := s.store.MachineProfiles()
	costLines := make([]graph.CostLine, 0, len(profiles))
	for _, mp := range profiles {
		monthly, _, cur, ok := machineRecurringSpendCents(mp)
		if !ok {
			continue
		}
		nodeID := s.store.ResolveNodeID(mp.NodeID)
		if !sdkid.ValidNodeID(nodeID) {
			continue
		}
		costLines = append(costLines, graph.CostLine{
			Entity:      "node:" + nodeID,
			Period:      costPeriod,
			Currency:    cur,
			Basis:       "declared",
			Source:      "projection:machine-profiles",
			AmountMinor: monthly,
		})
	}
	if err := s.graphStore.ReplaceProjectedCostLines(context.Background(), "projection:machine-profiles", costPeriod, costLines); err != nil {
		projErrs = append(projErrs, err.Error())
		if s.logger != nil {
			s.logger.Printf("graph cost projection failed: %v", err)
		}
	}

	graphProjectCache.mu.Lock()
	if graphProjectCache.errors == nil {
		graphProjectCache.errors = map[*graph.Store][]string{}
	}
	graphProjectCache.errors[s.graphStore] = projErrs
	graphProjectCache.mu.Unlock()
}
