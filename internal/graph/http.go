package graph

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const maxFactBatchBodyBytes = 2 << 20 // 2 MiB hard cap on one agent fact batch

// RouteMux is the minimal registration contract satisfied by *http.ServeMux
// and lattice-server's wrapped routeMux, keeping internal/graph decoupled from
// internal/server.
type RouteMux interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Deps supplies authentication wrappers from the host microkernel so graph
// endpoints inherit CSRF, rate limits, agent token checks, and RBAC scopes
// without importing internal/server.
type Deps struct {
	Store             *Store
	AgentAuth         func(r *http.Request, nodeID string) bool
	ResolveNodeID     func(raw string) string // resolves legacy node alias -> canonical node_<id>
	ExpectedNodeCount func() int              // authoritative fleet count for summary coverage gate
	ProjectionErrors  func() int              // count of nodes that failed projection validation
	WrapAgent         func(http.HandlerFunc) http.HandlerFunc
	WrapRead          func(scope string, next http.HandlerFunc) http.HandlerFunc
	CanReadCosts      func(r *http.Request) bool // gates cost_totals inside /api/graph/summary
	ProjectOnce       func()                     // optional lazy projection hook before read queries
	// OnReplay takes over a batch that waited on its node for ReplayedAfter. It calls
	// store, and looks at the fleet as it was at the instant that store returns
	// before anything else does. That instant is zero when nothing new was stored.
	OnReplay func(nodeID string, store func() (from time.Time))
}

// Register wires the v1 fact ingestion and graph read endpoints onto mux.
func Register(mux RouteMux, deps Deps) {
	if mux == nil || deps.Store == nil {
		return
	}
	wrapAgent := deps.WrapAgent
	if wrapAgent == nil {
		wrapAgent = func(h http.HandlerFunc) http.HandlerFunc { return h }
	}
	wrapRead := deps.WrapRead
	if wrapRead == nil {
		wrapRead = func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	}

	mux.HandleFunc("/api/agent/facts", wrapAgent(func(w http.ResponseWriter, r *http.Request) {
		handleAgentFacts(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/entities", wrapRead("node:read", func(w http.ResponseWriter, r *http.Request) {
		handleQueryEntities(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/edges", wrapRead("node:read", func(w http.ResponseWriter, r *http.Request) {
		handleQueryEdges(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/facts", wrapRead("node:read", func(w http.ResponseWriter, r *http.Request) {
		handleQueryFacts(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/drift", wrapRead("node:read", func(w http.ResponseWriter, r *http.Request) {
		handleQueryDrift(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/costs", wrapRead("inventory:read", func(w http.ResponseWriter, r *http.Request) {
		handleQueryCosts(w, r, deps)
	}))
	mux.HandleFunc("/api/graph/summary", wrapRead("node:read", func(w http.ResponseWriter, r *http.Request) {
		handleGraphSummary(w, r, deps)
	}))
}

func handleAgentFacts(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var batch model.FactBatch
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFactBatchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalid_request", "invalid fact batch JSON: "+err.Error())
		return
	}
	if deps.AgentAuth == nil || !deps.AgentAuth(r, batch.NodeID) {
		writeGraphError(w, http.StatusUnauthorized, string(model.APIErrorInvalidNodeToken), "invalid node token")
		return
	}
	if deps.ResolveNodeID != nil {
		if canonical := deps.ResolveNodeID(batch.NodeID); canonical != "" && canonical != batch.NodeID {
			oldPrefix := ":" + batch.NodeID + "/"
			newPrefix := ":" + canonical + "/"
			oldNodeEnt := "node:" + batch.NodeID
			newNodeEnt := "node:" + canonical
			remap := func(id string) string {
				if id == oldNodeEnt {
					return newNodeEnt
				}
				return strings.Replace(id, oldPrefix, newPrefix, 1)
			}
			batch.NodeID = canonical
			for i := range batch.Entities {
				batch.Entities[i].ID = remap(batch.Entities[i].ID)
			}
			for i := range batch.Edges {
				batch.Edges[i].From = remap(batch.Edges[i].From)
				batch.Edges[i].To = remap(batch.Edges[i].To)
			}
			for i := range batch.Facts {
				batch.Facts[i].Entity = remap(batch.Facts[i].Entity)
			}
		}
	}
	var (
		ack  model.FactBatchAck
		err  error
		from time.Time
	)
	ingest := func() time.Time {
		if ack, err = deps.Store.ingest(r.Context(), batch, &from); err != nil {
			return time.Time{}
		}
		return from
	}
	if deps.OnReplay != nil && waited(batch) >= ReplayedAfter {
		deps.OnReplay(batch.NodeID, ingest)
	} else {
		ingest()
	}
	if err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalid_fact_batch", err.Error())
		return
	}
	writeGraphJSON(w, http.StatusOK, ack)
}

func handleQueryEntities(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 200)
	items, err := deps.Store.QueryEntities(r.Context(), strings.TrimSpace(q.Get("kind")), strings.TrimSpace(q.Get("scope")), strings.TrimSpace(q.Get("id_prefix")), limit)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	if items == nil {
		items = []EntityRecord{}
	}
	writeGraphJSON(w, http.StatusOK, map[string]any{"entities": items})
}

func handleQueryEdges(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 500)
	items, err := deps.Store.QueryEdges(r.Context(), strings.TrimSpace(q.Get("from")), strings.TrimSpace(q.Get("to")), strings.TrimSpace(q.Get("rel")), limit)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	if items == nil {
		items = []EdgeRecord{}
	}
	writeGraphJSON(w, http.StatusOK, map[string]any{"edges": items})
}

func handleQueryFacts(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 500)
	items, err := deps.Store.QueryFacts(r.Context(), strings.TrimSpace(q.Get("entity")), strings.TrimSpace(q.Get("key")), limit)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	if items == nil {
		items = []FactRecord{}
	}
	writeGraphJSON(w, http.StatusOK, map[string]any{"facts": items})
}

func handleQueryDrift(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	items, err := deps.Store.QueryDrift(r.Context(), strings.TrimSpace(r.URL.Query().Get("entity")))
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	if items == nil {
		items = []DriftRecord{}
	}
	writeGraphJSON(w, http.StatusOK, map[string]any{"drift": items})
}

func handleQueryCosts(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 200)
	items, err := deps.Store.QueryCostLines(r.Context(), strings.TrimSpace(q.Get("entity")), strings.TrimSpace(q.Get("period")), strings.TrimSpace(q.Get("currency")), limit)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	if items == nil {
		items = []CostLine{}
	}
	writeGraphJSON(w, http.StatusOK, map[string]any{"costs": items})
}

func handleGraphSummary(w http.ResponseWriter, r *http.Request, deps Deps) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if deps.ProjectOnce != nil {
		deps.ProjectOnce()
	}
	includeCosts := deps.CanReadCosts != nil && deps.CanReadCosts(r)
	sum, err := deps.Store.Summary(r.Context(), strings.TrimSpace(r.URL.Query().Get("period")), includeCosts)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "graph_query_failed", err.Error())
		return
	}
	sum.ProjectedNodes = sum.EntityCounts["node"]
	if deps.ExpectedNodeCount != nil {
		sum.ExpectedNodes = deps.ExpectedNodeCount()
		if sum.ExpectedNodes > sum.ProjectedNodes {
			sum.MissingNodes = sum.ExpectedNodes - sum.ProjectedNodes
		}
	}
	if deps.ProjectionErrors != nil {
		sum.ProjectionErrors = deps.ProjectionErrors()
	}
	writeGraphJSON(w, http.StatusOK, sum)
}

func parseLimit(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func writeGraphJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeGraphError(w http.ResponseWriter, status int, code, msg string) {
	if code == "" {
		code = errors.New(msg).Error()
	}
	writeGraphJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}
