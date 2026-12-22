package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// serviceHost gives the services domain the state it reads.
type serviceHost struct {
	*store.Store
	graph *graph.Store
}

func (h serviceHost) NodeSnapshot(ctx context.Context, kind string, nodeIDs []string) (graph.NodeSnapshot, error) {
	return h.graph.NodeSnapshot(ctx, kind, nodeIDs)
}

// handleServices answers GET /api/services. Unlike the /api/graph reads it
// serves a node-restricted token, which sees its own nodes and nothing that
// hints at another one.
func (s *Server) handleServices(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	params := r.URL.Query()
	query := services.Query{
		Text:       params.Get("q"),
		Health:     params.Get("health"),
		Category:   params.Get("category"),
		Supervisor: params.Get("supervisor"),
		System:     params.Get("system") == "1",
	}
	if raw := params.Get("node_id"); raw != "" {
		query.NodeID = s.store.ResolveNodeID(raw)
		if _, ok := s.store.Node(query.NodeID); !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
	}
	report, err := services.List(r.Context(), serviceHost{s.store, s.graphStore}, func(nodeID string) bool {
		return rbac.Allows(p.Principal, "node:read", nodeID)
	}, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}
