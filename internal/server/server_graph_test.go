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
	patReq := httptest.NewRequest(http.MethodPost, "/api/tokens", bytes.NewBufferString(`{"name":"node-only","scopes":["node:read"],"server_allowlist":["node-jp"]}`))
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
}
