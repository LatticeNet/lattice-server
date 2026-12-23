package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestServerGraphRoutesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	gs, err := graph.Open(filepath.Join(dir, "graph.db"), nil)
	if err != nil {
		t.Fatalf("open graph: %v", err)
	}
	t.Cleanup(func() { _ = gs.Close() })

	srv, err := New(Options{
		Store:         st,
		GraphStore:    gs,
		AdminUsername: "admin",
		AdminPassword: testAdminPass,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h := srv.Handler()
	cookies, csrf := loginSession(t, h)
	nodeToken := enrollNamedNodeToken(t, h, cookies, csrf, "node-jp", "gomami-jp")

	// Agent posts a sockmem batch with valid bearer token.
	batch := model.FactBatch{
		NodeID:    "node-jp",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "e2e-hash-1",
		TTLSec:    120,
		Entities: []model.GraphEntity{
			{ID: "listener:node-jp/udp/37443", Kind: "listener", Name: "sing-box :37443", Scope: "metix"},
		},
		Edges: []model.GraphEdge{
			{From: "listener:node-jp/udp/37443", To: "node:node-jp", Rel: "runs_on"},
		},
		Facts: []model.GraphFact{
			{Entity: "listener:node-jp/udp/37443", Key: "socket.skmem", Value: json.RawMessage(`{"rb":16777216,"tb":16777216,"drops":0}`)},
		},
	}
	raw, _ := json.Marshal(batch)
	rec := doAgentRaw(t, h, http.MethodPost, "/api/agent/facts", string(raw), nodeToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/agent/facts status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unauthenticated operator read must be rejected with 401.
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/graph/entities", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", unauthRec.Code)
	}

	// Authenticated operator read returns both projected state nodes and observed listener entities.
	req := httptest.NewRequest(http.MethodGet, "/api/graph/entities", bytes.NewReader(nil))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/graph/entities status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var resp struct {
		Entities []graph.EntityRecord `json:"entities"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode entities: %v", err)
	}
	foundNode, foundListener := false, false
	for _, e := range resp.Entities {
		if e.ID == "node:node-jp" && e.Kind == "node" {
			foundNode = true
		}
		if e.ID == "listener:node-jp/udp/37443" && e.Kind == "listener" {
			foundListener = true
		}
	}
	if !foundNode || !foundListener {
		t.Fatalf("expected projected node and observed listener, got %+v", resp.Entities)
	}

	// Node-restricted PAT (ServerAllowlist without "*") must be refused with 403.
	patReq := httptest.NewRequest(http.MethodPost, "/api/tokens", bytes.NewBufferString(`{"name":"node-only","scopes":["node:read"],"server_allowlist":["node-jp"],"ttl_hours":24}`))
	patReq.Header.Set("Content-Type", "application/json")
	patReq.Header.Set("X-Lattice-CSRF", csrf)
	for _, c := range cookies {
		patReq.AddCookie(c)
	}
	patRec := httptest.NewRecorder()
	h.ServeHTTP(patRec, patReq)
	if patRec.Code != http.StatusOK && patRec.Code != http.StatusCreated {
		t.Fatalf("create scoped PAT status=%d body=%s", patRec.Code, patRec.Body.String())
	}
	var patResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(patRec.Body.Bytes(), &patResp); err != nil || patResp.Token == "" {
		t.Fatalf("decode PAT: %s (%v)", patRec.Body.String(), err)
	}

	scopedReq := httptest.NewRequest(http.MethodGet, "/api/graph/entities", nil)
	scopedReq.Header.Set("Authorization", "Bearer "+patResp.Token)
	scopedRec := httptest.NewRecorder()
	h.ServeHTTP(scopedRec, scopedReq)
	if scopedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for node-restricted token on fleet graph read, got %d: %s", scopedRec.Code, scopedRec.Body.String())
	}

	// Token with fleet node:read (no inventory:read) gets 403 on /api/graph/costs
	// and receives no cost_totals in /api/graph/summary.
	if err := gs.UpsertCostLine(t.Context(), graph.CostLine{
		Entity: "node:node-jp", Period: "2026-12", AmountMinor: 1200, Currency: "USD", Basis: "declared", Source: "op",
	}); err != nil {
		t.Fatalf("UpsertCostLine: %v", err)
	}
	nodeOnlyReq := httptest.NewRequest(http.MethodPost, "/api/tokens", bytes.NewBufferString(`{"name":"fleet-node-read","scopes":["node:read"],"ttl_hours":24}`))
	nodeOnlyReq.Header.Set("Content-Type", "application/json")
	nodeOnlyReq.Header.Set("X-Lattice-CSRF", csrf)
	for _, c := range cookies {
		nodeOnlyReq.AddCookie(c)
	}
	nodeOnlyRec := httptest.NewRecorder()
	h.ServeHTTP(nodeOnlyRec, nodeOnlyReq)
	if nodeOnlyRec.Code != http.StatusOK && nodeOnlyRec.Code != http.StatusCreated {
		t.Fatalf("create node-only PAT status=%d body=%s", nodeOnlyRec.Code, nodeOnlyRec.Body.String())
	}
	var nodeOnlyPAT struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(nodeOnlyRec.Body.Bytes(), &nodeOnlyPAT); err != nil || nodeOnlyPAT.Token == "" {
		t.Fatalf("decode node-only PAT: %s (%v)", nodeOnlyRec.Body.String(), err)
	}

	costDeniedReq := httptest.NewRequest(http.MethodGet, "/api/graph/costs", nil)
	costDeniedReq.Header.Set("Authorization", "Bearer "+nodeOnlyPAT.Token)
	costDeniedRec := httptest.NewRecorder()
	h.ServeHTTP(costDeniedRec, costDeniedReq)
	if costDeniedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/graph/costs without inventory:read, got %d", costDeniedRec.Code)
	}

	sumNoCostReq := httptest.NewRequest(http.MethodGet, "/api/graph/summary", nil)
	sumNoCostReq.Header.Set("Authorization", "Bearer "+nodeOnlyPAT.Token)
	sumNoCostRec := httptest.NewRecorder()
	h.ServeHTTP(sumNoCostRec, sumNoCostReq)
	if sumNoCostRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/graph/summary, got %d", sumNoCostRec.Code)
	}
	var sumNoCost graph.GraphSummary
	if err := json.Unmarshal(sumNoCostRec.Body.Bytes(), &sumNoCost); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if len(sumNoCost.CostTotals) != 0 {
		t.Fatalf("summary leaked cost_totals without inventory:read: %+v", sumNoCost)
	}

	// MachineProfile recurring spend projects automatically into graph cost_line
	// and updates immediately on profile mutation.
	if err := st.UpsertMachineProfile(model.MachineProfile{
		ID:           "machine_jp_cost",
		NodeID:       "node-jp",
		Vendor:       "Gomami",
		PriceCents:   2900,
		Currency:     "USD",
		RenewalCycle: "monthly",
		NextRenewal:  srv.now().UTC().AddDate(0, 1, 0),
	}); err != nil {
		t.Fatalf("UpsertMachineProfile: %v", err)
	}
	invalidateGraphProjectCache(gs)

	costReq := httptest.NewRequest(http.MethodGet, "/api/graph/costs", nil)
	for _, c := range cookies {
		costReq.AddCookie(c)
	}
	costRec := httptest.NewRecorder()
	h.ServeHTTP(costRec, costReq)
	if costRec.Code != http.StatusOK {
		t.Fatalf("GET /api/graph/costs status=%d body=%s", costRec.Code, costRec.Body.String())
	}
	var costPayload struct {
		Costs []graph.CostLine `json:"costs"`
	}
	if err := json.Unmarshal(costRec.Body.Bytes(), &costPayload); err != nil {
		t.Fatalf("decode costs: %v", err)
	}
	foundProjectedCost := false
	for _, cl := range costPayload.Costs {
		if cl.Entity == "node:node-jp" && cl.Source == "projection:machine-profiles" && cl.AmountMinor == 2900 && cl.Currency == "USD" {
			foundProjectedCost = true
		}
	}
	if !foundProjectedCost {
		t.Fatalf("expected projected machine-profile cost line in /api/graph/costs, got %+v", costPayload.Costs)
	}
}
