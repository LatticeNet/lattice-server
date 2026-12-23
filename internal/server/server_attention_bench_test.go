package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// BenchmarkAttentionEvaluation is the evaluation that runs once a minute, over
// 44 nodes with 100 services and 5 certificates each. It has to stay below
// 200 ms.
func BenchmarkAttentionEvaluation(b *testing.B) {
	now := time.Now().UTC()
	dir := b.TempDir()
	st, err := store.Open("")
	if err != nil {
		b.Fatal(err)
	}
	gs, err := graph.Open(filepath.Join(dir, "graph.db"), func() time.Time { return now })
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = gs.Close() }()
	srv, err := New(Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true,
		Now: func() time.Time { return now }, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	ingest := func(batch model.FactBatch) {
		if _, err := gs.IngestFactBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
	for n := range 44 {
		nodeID := fmt.Sprintf("node-%02d", n)
		if err := st.UpsertNode(model.Node{ID: nodeID, Name: nodeID}); err != nil {
			b.Fatal(err)
		}
		units := model.FactBatch{NodeID: nodeID, Collector: "units", Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 86400}
		certs := model.FactBatch{NodeID: nodeID, Collector: "certs", Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 86400}
		for i := range 100 {
			name := fmt.Sprintf("job-%03d.service", i)
			id := "service:" + nodeID + "/systemd/" + name
			state := `{"active":"active","sub":"running","restarts":2,"since":"2026-12-01T00:00:00Z"}`
			if i == 0 {
				state = `{"active":"failed","sub":"failed","result":"exit-code"}`
			}
			units.Entities = append(units.Entities, model.GraphEntity{ID: id, Kind: "service", Name: name,
				Labels: map[string]string{"supervisor": "systemd", "unit": name, "origin": "local", "exe": "job"}})
			units.Edges = append(units.Edges, model.GraphEdge{From: id, To: "node:" + nodeID, Rel: "runs_on"})
			units.Facts = append(units.Facts,
				model.GraphFact{Entity: id, Key: "service.state", Value: json.RawMessage(state)},
				model.GraphFact{Entity: id, Key: "service.spec", Value: json.RawMessage(`{"supervisor":"systemd","origin":"local","enabled":"enabled"}`)},
				model.GraphFact{Entity: id, Key: "service.listen", Value: json.RawMessage(`{"ports":["tcp/127.0.0.1:7001","tcp/[::1]:7001"]}`)})
		}
		for i := range 5 {
			id := fmt.Sprintf("cert:%s/lineage/certbot/site-%d.example", nodeID, i)
			certs.Entities = append(certs.Entities, model.GraphEntity{ID: id, Kind: "cert", Name: "site"})
			certs.Edges = append(certs.Edges, model.GraphEdge{From: units.Entities[i].ID, To: id, Rel: "secured_by"})
			certs.Facts = append(certs.Facts, model.GraphFact{Entity: id, Key: "tls.cert", Value: json.RawMessage(
				fmt.Sprintf(`{"dns_names":["site-%d.example"],"not_before":%q,"not_after":%q}`, i, now.Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339)))})
		}
		ingest(units)
		ingest(certs)
	}
	b.ResetTimer()
	for b.Loop() {
		srv.attention.evaluatedAt = time.Time{}
		srv.evaluateAttention(now)
	}
}
