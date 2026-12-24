package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func openTestGraph(t *testing.T, nowFn func() time.Time) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "graph.db"), nowFn)
	if err != nil {
		t.Fatalf("Open graph: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestIngestIdempotencyHashSkipTTLExpiryAndAllowlist(t *testing.T) {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })
	ctx := context.Background()

	batch := model.FactBatch{
		NodeID:    "node-gate-jp",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "h1-abc",
		TTLSec:    120,
		Entities: []model.GraphEntity{
			{
				ID:     "listener:node-gate-jp/udp/37443",
				Kind:   "listener",
				Name:   "sing-box :37443",
				Scope:  "team-b",
				Labels: map[string]string{"proto": "udp"},
			},
		},
		Edges: []model.GraphEdge{
			{From: "listener:node-gate-jp/udp/37443", To: "node:node-gate-jp", Rel: "runs_on"},
		},
		Facts: []model.GraphFact{
			{
				Entity: "listener:node-gate-jp/udp/37443",
				Key:    "socket.skmem",
				Value:  json.RawMessage(`{"rb":16777216,"tb":16777216,"drops":0}`),
				TTLSec: 120,
			},
		},
	}

	// 1. First ingest writes rows cleanly.
	ack1, err := st.IngestFactBatch(ctx, batch)
	if err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	if !ack1.OK || ack1.Skipped || ack1.StoredHash != "h1-abc" || ack1.EntityCount != 1 || ack1.EdgeCount != 1 || ack1.FactCount != 1 {
		t.Fatalf("unexpected ack1: %+v", ack1)
	}

	// 2. Repeated same hash skips rewrite and refreshes TTL.
	now = now.Add(60 * time.Second)
	ack2, err := st.IngestFactBatch(ctx, batch)
	if err != nil {
		t.Fatalf("second ingest: %v", err)
	}
	if !ack2.OK || !ack2.Skipped || ack2.StoredHash != "h1-abc" {
		t.Fatalf("expected skipped ack2, got %+v", ack2)
	}

	// 3. Hash-only keepalive on matching hash succeeds; on unknown hash requests full resend.
	ackKA, err := st.IngestFactBatch(ctx, model.FactBatch{
		NodeID:    "node-gate-jp",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "h1-abc",
		HashOnly:  true,
		TTLSec:    120,
	})
	if err != nil || !ackKA.Skipped || ackKA.NeedsFull {
		t.Fatalf("unexpected keepalive ack: %+v err=%v", ackKA, err)
	}
	ackMiss, err := st.IngestFactBatch(ctx, model.FactBatch{
		NodeID:    "node-gate-jp",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "different-hash",
		HashOnly:  true,
	})
	if err != nil || !ackMiss.NeedsFull || ackMiss.StoredHash != "h1-abc" {
		t.Fatalf("expected needs_full on hash mismatch, got %+v err=%v", ackMiss, err)
	}

	// 4. Fresh read returns status=fresh and the value.
	facts, err := st.QueryFacts(ctx, "listener:node-gate-jp/udp/37443", "socket.skmem", 10)
	if err != nil || len(facts) != 1 || facts[0].Status != StatusFresh || len(facts[0].Value) == 0 {
		t.Fatalf("expected fresh fact, got %+v err=%v", facts, err)
	}

	// 5. After TTL expires, fact reads as status=unknown with empty Value (never false green).
	now = now.Add(180 * time.Second)
	expiredFacts, err := st.QueryFacts(ctx, "listener:node-gate-jp/udp/37443", "socket.skmem", 10)
	if err != nil || len(expiredFacts) != 1 {
		t.Fatalf("expired query: %+v err=%v", expiredFacts, err)
	}
	if expiredFacts[0].Status != StatusUnknown || len(expiredFacts[0].Value) != 0 {
		t.Fatalf("expired fact must read unknown without value, got %+v", expiredFacts[0])
	}

	// 6. Unregistered fact key and unregistered relation are rejected.
	badKeyBatch := batch
	badKeyBatch.Hash = "h2-badkey"
	badKeyBatch.Facts = []model.GraphFact{
		{Entity: "node:node-gate-jp", Key: "secret.raw_token", Value: json.RawMessage(`"leaked"`)},
	}
	if _, err := st.IngestFactBatch(ctx, badKeyBatch); err == nil {
		t.Fatal("expected unregistered fact key to be rejected")
	}

	badRelBatch := batch
	badRelBatch.Hash = "h3-badrel"
	badRelBatch.Edges = []model.GraphEdge{
		{From: "node:node-gate-jp", To: "listener:node-gate-jp/udp/37443", Rel: "invented_edge_type"},
	}
	if _, err := st.IngestFactBatch(ctx, badRelBatch); err == nil {
		t.Fatal("expected unregistered relation to be rejected")
	}

	// Agents send these from S4 part 5 on, and lose a whole batch when they are not
	// registered.
	frontBatch := batch
	frontBatch.Collector, frontBatch.Hash = "units", "h2-fronts"
	frontBatch.Edges = []model.GraphEdge{
		{From: "service:node-gate-jp/systemd/app.service", To: "service:node-gate-jp/systemd/db.service", Rel: "connects_to", Attrs: map[string]string{"target_port": "5432"}},
	}
	frontBatch.Facts = []model.GraphFact{
		{Entity: "service:node-gate-jp/systemd/nginx.service", Key: "service.forwards", Value: json.RawMessage(`{"rules":[]}`)},
	}
	if _, err := st.IngestFactBatch(ctx, frontBatch); err != nil {
		t.Fatalf("a batch with connections and forwards: %v", err)
	}

	// 7. Cross-node writes, agent-declared metadata, and out-of-range TTLs are rejected.
	crossNodeEntity := batch
	crossNodeEntity.Hash = "h4-cross-entity"
	crossNodeEntity.Entities = []model.GraphEntity{{ID: "node:other-node", Kind: "node"}}
	if _, err := st.IngestFactBatch(ctx, crossNodeEntity); err == nil {
		t.Fatal("expected cross-node entity write to be rejected")
	}

	crossNodeFact := batch
	crossNodeFact.Hash = "h5-cross-fact"
	crossNodeFact.Facts = []model.GraphFact{{Entity: "node:other-node", Key: "node.status", Value: json.RawMessage(`"offline"`)}}
	if _, err := st.IngestFactBatch(ctx, crossNodeFact); err == nil {
		t.Fatal("expected cross-node fact write to be rejected")
	}

	agentDeclared := batch
	agentDeclared.Hash = "h6-declared"
	agentDeclared.Entities = []model.GraphEntity{{
		ID:       "listener:node-gate-jp/udp/37443",
		Kind:     "listener",
		Declared: json.RawMessage(`{"owner":"spoof"}`),
	}}
	if _, err := st.IngestFactBatch(ctx, agentDeclared); err == nil {
		t.Fatal("expected agent-supplied Declared metadata to be rejected")
	}

	hugeTTL := batch
	hugeTTL.Hash = "h7-hugettl"
	hugeTTL.TTLSec = MaxFactTTLSec + 1
	if _, err := st.IngestFactBatch(ctx, hugeTTL); err == nil {
		t.Fatal("expected out-of-range TTLSec to be rejected")
	}
}

func TestDriftDetectionAndCostLines(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })
	ctx := context.Background()

	// Declare desired socket buffer size for Hy2 listener.
	if err := st.UpsertDeclaredFact(ctx, "listener:node-hk/udp/37443", "socket.skmem", json.RawMessage(`{"rb":16777216,"tb":16777216}`), "plan:p1"); err != nil {
		t.Fatalf("UpsertDeclaredFact: %v", err)
	}
	// Nothing observed says nothing.
	drifts, err := st.QueryDrift(ctx, "")
	if err != nil || len(drifts) != 0 {
		t.Fatalf("nothing was observed, got %+v err=%v", drifts, err)
	}

	// Observed differs (212992 instead of 16777216) -> drift(mismatch).
	_, err = st.IngestFactBatch(ctx, model.FactBatch{
		NodeID:    "node-hk",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "h-small-buf",
		TTLSec:    60,
		Facts: []model.GraphFact{
			{Entity: "listener:node-hk/udp/37443", Key: "socket.skmem", Value: json.RawMessage(`{"rb":212992,"tb":212992}`), TTLSec: 60},
		},
	})
	if err != nil {
		t.Fatalf("ingest small buf: %v", err)
	}
	drifts, err = st.QueryDrift(ctx, "listener:node-hk/udp/37443")
	if err != nil || len(drifts) != 1 || drifts[0].Reason != "mismatch" {
		t.Fatalf("expected mismatch drift, got %+v err=%v", drifts, err)
	}

	// Observed matches declared (even with different JSON key order/spacing) -> zero drift.
	_, err = st.IngestFactBatch(ctx, model.FactBatch{
		NodeID:    "node-hk",
		Collector: "sockmem",
		Schema:    model.GraphSchemaV1,
		Hash:      "h-good-buf",
		TTLSec:    60,
		Facts: []model.GraphFact{
			{Entity: "listener:node-hk/udp/37443", Key: "socket.skmem", Value: json.RawMessage(`{ "tb": 16777216, "rb": 16777216 }`), TTLSec: 60},
		},
	})
	if err != nil {
		t.Fatalf("ingest good buf: %v", err)
	}
	drifts, err = st.QueryDrift(ctx, "listener:node-hk/udp/37443")
	if err != nil || len(drifts) != 0 {
		t.Fatalf("expected zero drift when matched, got %+v err=%v", drifts, err)
	}

	// A value that differed is no drift any more once it has expired.
	if _, err := st.IngestFactBatch(ctx, model.FactBatch{
		NodeID: "node-hk", Collector: "sockmem", Schema: model.GraphSchemaV1, Hash: "h-small-again", TTLSec: 60,
		Facts: []model.GraphFact{{Entity: "listener:node-hk/udp/37443", Key: "socket.skmem", Value: json.RawMessage(`{"rb":1,"tb":1}`)}},
	}); err != nil {
		t.Fatal(err)
	}
	if drifts, err = st.QueryDrift(ctx, ""); err != nil || len(drifts) != 1 {
		t.Fatalf("a fresh difference: %+v err=%v", drifts, err)
	}
	now = now.Add(90 * time.Second)
	if drifts, err = st.QueryDrift(ctx, ""); err != nil || len(drifts) != 0 {
		t.Fatalf("an expired difference: %+v err=%v", drifts, err)
	}

	// Older month + separate basis must not be summed together with 2026-12 declared.
	if err := st.UpsertCostLine(ctx, CostLine{
		Entity:      "node:node-hk",
		Period:      "2026-11",
		AmountMinor: 9999,
		Currency:    "USD",
		Basis:       "invoice",
		Source:      "operator:ledger",
	}); err != nil {
		t.Fatalf("UpsertCostLine older period: %v", err)
	}
	if err := st.UpsertCostLine(ctx, CostLine{
		Entity:      "node:node-hk",
		Period:      "2026-12",
		AmountMinor: 1299,
		Currency:    "USD",
		Basis:       "declared",
		Source:      "operator:ledger",
	}); err != nil {
		t.Fatalf("UpsertCostLine USD: %v", err)
	}
	if err := st.UpsertCostLine(ctx, CostLine{
		Entity:      "node:node-hk",
		Period:      "2026-12",
		AmountMinor: 1500,
		Currency:    "USD",
		Basis:       "estimate",
		Source:      "aws-ce",
	}); err != nil {
		t.Fatalf("UpsertCostLine USD estimate: %v", err)
	}
	if err := st.UpsertCostLine(ctx, CostLine{
		Entity:      "node:node-sh",
		Period:      "2026-12",
		AmountMinor: 88000,
		Currency:    "CNY",
		Basis:       "declared",
		Source:      "operator:ledger",
	}); err != nil {
		t.Fatalf("UpsertCostLine CNY: %v", err)
	}

	costs, err := st.QueryCostLines(ctx, "", "2026-12", "", 50)
	if err != nil || len(costs) != 3 {
		t.Fatalf("QueryCostLines mismatch: %+v err=%v", costs, err)
	}
	// Empty period defaults strictly to latest period (2026-12) and splits by (currency, basis).
	sum, err := st.Summary(ctx, "", true)
	if err != nil || sum.CostPeriod != "2026-12" || len(sum.CostTotals) != 3 {
		t.Fatalf("Summary cost totals mismatch: %+v err=%v", sum, err)
	}
	if sum.CostTotals[0].Currency != "CNY" || sum.CostTotals[0].Basis != "declared" || sum.CostTotals[0].TotalMinor != 88000 ||
		sum.CostTotals[1].Currency != "USD" || sum.CostTotals[1].Basis != "declared" || sum.CostTotals[1].TotalMinor != 1299 ||
		sum.CostTotals[2].Currency != "USD" || sum.CostTotals[2].Basis != "estimate" || sum.CostTotals[2].TotalMinor != 1500 {
		t.Fatalf("Summary cost grouping wrong: %+v", sum.CostTotals)
	}
	// Without inventory:read (includeCosts=false), cost_totals stays omitted.
	noCostSum, err := st.Summary(ctx, "", false)
	if err != nil || len(noCostSum.CostTotals) != 0 || noCostSum.CostPeriod != "" {
		t.Fatalf("Summary with includeCosts=false leaked costs: %+v err=%v", noCostSum, err)
	}
	if sum.DriftCount != 0 {
		t.Fatalf("Summary counts %d differences, and the only observed value has expired", sum.DriftCount)
	}
}

func TestHTTPRegisterEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })

	mux := http.NewServeMux()
	Register(mux, Deps{
		Store: st,
		AgentAuth: func(r *http.Request, nodeID string) bool {
			return r.Header.Get("Authorization") == "Bearer ok-token" && nodeID == "node-a"
		},
	})

	body, _ := json.Marshal(model.FactBatch{
		NodeID:    "node-a",
		Collector: "kernelnet",
		Schema:    model.GraphSchemaV1,
		Hash:      "h-http-1",
		TTLSec:    60,
		Entities:  []model.GraphEntity{{ID: "node:node-a", Kind: "node", Name: "Node A", Scope: "team-a"}},
		Facts:     []model.GraphFact{{Entity: "node:node-a", Key: "kernel.net_counters", Value: json.RawMessage(`{"udp_sndbuf_errors":0}`)}},
	})

	// Unauthenticated agent post is rejected with 401.
	reqBad := httptest.NewRequest(http.MethodPost, "/api/agent/facts", bytes.NewReader(body))
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recBad.Code)
	}

	// Authenticated post succeeds and entities/facts are queryable.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/agent/facts", bytes.NewReader(body))
	reqOK.Header.Set("Authorization", "Bearer ok-token")
	recOK := httptest.NewRecorder()
	mux.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recOK.Code, recOK.Body.String())
	}

	reqEnt := httptest.NewRequest(http.MethodGet, "/api/graph/entities?scope=team-a", nil)
	recEnt := httptest.NewRecorder()
	mux.ServeHTTP(recEnt, reqEnt)
	if recEnt.Code != http.StatusOK {
		t.Fatalf("entities query status %d", recEnt.Code)
	}
	var entResp struct {
		Entities []EntityRecord `json:"entities"`
	}
	if err := json.Unmarshal(recEnt.Body.Bytes(), &entResp); err != nil || len(entResp.Entities) != 1 {
		t.Fatalf("unexpected entities response: %s (%v)", recEnt.Body.String(), err)
	}
}

func TestAProjectionRefusesAFactKeyNobodyRegistered(t *testing.T) {
	st := openTestGraph(t, nil)
	ctx := context.Background()
	node := []model.GraphEntity{{ID: "node:a", Kind: "node", Name: "a"}}
	role := model.GraphFact{Entity: "node:a", Key: "node.role", Value: json.RawMessage(`"vps"`)}
	if err := st.UpsertProjectedEntities(ctx, "projection:test", node, []model.GraphFact{role}); err != nil {
		t.Fatal(err)
	}
	err := st.UpsertProjectedEntities(ctx, "projection:test", nil, []model.GraphFact{role, {Entity: "node:a", Key: "node.mood", Value: json.RawMessage(`"good"`)}})
	if err == nil || !strings.Contains(err.Error(), "node.mood") {
		t.Fatalf("err = %v, want one that names the key", err)
	}
	entities, err := st.QueryEntities(ctx, "node", "", "", 10)
	facts, factErr := st.QueryFacts(ctx, "", "", 10)
	if err != nil || factErr != nil || len(entities) != 1 || len(facts) != 1 {
		t.Fatalf("the refused projection changed the rows: %+v %+v", entities, facts)
	}
}

func TestABatchIsNewByItsCaptureTime(t *testing.T) {
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "graph.db")
	st, err := Open(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	// The table as the server before this one made it, with a row in it.
	for _, column := range []string{"captured_at", "previous_at"} {
		if _, err := st.db.Exec(`ALTER TABLE collector_state DROP COLUMN ` + column); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`INSERT INTO collector_state VALUES ('agent:n/units', 'n', 'units', 's', 'h0', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if st, err = Open(path, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	start := now
	for _, tc := range []struct {
		name             string
		arrives, capture time.Duration
		hash             string
		hashOnly         bool
		taken            bool
	}{
		{name: "the first", capture: 0, hash: "a", taken: true},
		{name: "again", arrives: time.Minute, capture: 0, hash: "a"},
		{name: "again, by its hash", arrives: time.Minute, capture: 0, hash: "a", hashOnly: true},
		{name: "older, with something else", arrives: time.Minute, capture: -time.Second, hash: "b"},
		{name: "newer and unchanged", arrives: 2 * time.Minute, capture: time.Minute, hash: "a", hashOnly: true, taken: true},
		{name: "the stored one has not expired", arrives: 7 * time.Minute, capture: 0, hash: "b"},
		{name: "a clock set back", arrives: 7*time.Minute + time.Second, capture: -time.Hour, hash: "b", taken: true},
		{name: "and it goes on", arrives: 8 * time.Minute, capture: -59 * time.Minute, hash: "c", taken: true},
	} {
		now = start.Add(tc.arrives)
		b := model.FactBatch{NodeID: "n", Collector: "units", Schema: model.GraphSchemaV1, Hash: tc.hash, HashOnly: tc.hashOnly, TTLSec: 300, ObservedAt: start.Add(tc.capture)}
		if _, err := st.IngestFactBatch(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		snap, err := st.NodeSnapshot(t.Context(), []string{"n"})
		if err != nil || len(snap.Sources) != 1 {
			t.Fatalf("%s: %+v %v", tc.name, snap.Sources, err)
		}
		if got := snap.Sources[0]; (got.ObservedAt.Equal(now) && got.CapturedAt.Equal(b.ObservedAt)) != tc.taken {
			t.Errorf("%s: arrived %s captured %s, taken should be %v", tc.name, got.ObservedAt, got.CapturedAt, tc.taken)
		}
	}
}
