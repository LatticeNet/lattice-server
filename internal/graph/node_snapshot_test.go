package graph

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func serviceBatch(nodeID, collector, hash string, ids ...string) model.FactBatch {
	b := model.FactBatch{NodeID: nodeID, Collector: collector, Schema: model.GraphSchemaV1, Hash: hash, TTLSec: 300}
	for _, id := range ids {
		b.Entities = append(b.Entities, model.GraphEntity{ID: id, Kind: "service", Name: id})
		b.Edges = append(b.Edges, model.GraphEdge{From: id, To: "node:" + nodeID, Rel: "runs_on"})
		b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "service.state", Value: json.RawMessage(`{"active":"active"}`)})
	}
	return b
}

func ingest(t *testing.T, st *Store, b model.FactBatch) model.FactBatchAck {
	t.Helper()
	ack, err := st.IngestFactBatch(context.Background(), b)
	if err != nil {
		t.Fatalf("ingest %s/%s: %v", b.NodeID, b.Collector, err)
	}
	return ack
}

func snapshotIDs(t *testing.T, st *Store, nodeIDs ...string) map[string]bool {
	t.Helper()
	snap, err := st.NodeSnapshot(context.Background(), nodeIDs, "service")
	if err != nil {
		t.Fatalf("NodeSnapshot: %v", err)
	}
	if len(snap.Facts) != len(snap.Entities) || len(snap.Edges) != len(snap.Entities) {
		t.Fatalf("%d entities came with %d facts and %d edges", len(snap.Entities), len(snap.Facts), len(snap.Edges))
	}
	ids := map[string]bool{}
	for _, e := range snap.Entities {
		ids[e.ID] = true
	}
	return ids
}

func TestNodeSnapshotReadsOnlyTheNamedNodes(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })
	// "_" is a wildcard in LIKE, and node_a is a prefix of node_ab.
	for _, node := range []string{"node_a", "nodeXa", "node_ab"} {
		ingest(t, st, serviceBatch(node, "units", "h1", "service:"+node+"/systemd/nginx.service"))
	}
	listener := serviceBatch("node_a", "sockmem", "h1")
	listener.Entities = []model.GraphEntity{{ID: "listener:node_a/tcp/80", Kind: "listener"}}
	ingest(t, st, listener)

	if ids := snapshotIDs(t, st, "node_a"); len(ids) != 1 || !ids["service:node_a/systemd/nginx.service"] {
		t.Fatalf("snapshot of node_a = %v", ids)
	}
	if ids := snapshotIDs(t, st); len(ids) != 0 {
		t.Fatalf("snapshot of no node = %v", ids)
	}
	snap, err := st.NodeSnapshot(context.Background(), []string{"node_a"}, "service")
	if err != nil || len(snap.Sources) != 2 || snap.Sources[1].Collector != "units" || snap.Sources[1].Status != StatusFresh {
		t.Fatalf("sources = %+v err=%v", snap.Sources, err)
	}
	now = now.Add(301 * time.Second)
	snap, err = st.NodeSnapshot(context.Background(), []string{"node_a"}, "service")
	if err != nil || snap.Sources[1].Status != StatusUnknown || snap.Facts[0].Status != StatusUnknown || snap.Facts[0].Value != nil {
		t.Fatalf("expired snapshot = %+v err=%v", snap, err)
	}
}

func TestNewCollectorRetiresTheOneItReplaced(t *testing.T) {
	st := openTestGraph(t, nil)
	oldService := "service:node-a/nginx"
	newService := "service:node-a/systemd/nginx.service"
	oldBatch := serviceBatch("node-a", "services", "old", oldService)
	ingest(t, st, oldBatch)
	ingest(t, st, serviceBatch("node-a", "docker", "old", "service:node-a/web"))
	ingest(t, st, serviceBatch("node-b", "services", "old", "service:node-b/nginx"))

	// A keepalive the server cannot match is not an accepted batch.
	keepalive := model.FactBatch{NodeID: "node-a", Collector: "units", Schema: model.GraphSchemaV1, Hash: "new", HashOnly: true}
	if ack := ingest(t, st, keepalive); !ack.NeedsFull {
		t.Fatalf("ack = %+v", ack)
	}
	if ids := snapshotIDs(t, st, "node-a"); !ids[oldService] {
		t.Fatalf("old rows left before the first full batch: %v", ids)
	}

	units := serviceBatch("node-a", "units", "new", newService)
	ingest(t, st, units)
	ids := snapshotIDs(t, st, "node-a", "node-b")
	if ids[oldService] || !ids[newService] || !ids["service:node-a/web"] || !ids["service:node-b/nginx"] {
		t.Fatalf("after units: %v", ids)
	}
	ingest(t, st, serviceBatch("node-a", "containers", "new"))
	if ids := snapshotIDs(t, st, "node-a"); len(ids) != 1 || !ids[newService] {
		t.Fatalf("after containers: %v", ids)
	}

	// Rolled back: the old agent resends the hash it sent before. It has to be
	// stored again, not answered with "unchanged".
	if ack := ingest(t, st, oldBatch); ack.Skipped {
		t.Fatal("the retired source kept its hash")
	}
	if ids := snapshotIDs(t, st, "node-a"); len(ids) != 1 || !ids[oldService] {
		t.Fatalf("after the rollback both generations are listed: %v", ids)
	}
	// Upgraded again with nothing changed since.
	if ack := ingest(t, st, units); ack.Skipped {
		t.Fatal("the retired source kept its hash")
	}
	if ids := snapshotIDs(t, st, "node-a"); len(ids) != 1 || !ids[newService] {
		t.Fatalf("after the second upgrade: %v", ids)
	}
}

func TestNodeSnapshotReadsSeveralKindsAndLooksSourcesUpByNode(t *testing.T) {
	st := openTestGraph(t, nil)
	service, cert := "service:node-a/systemd/nginx.service", "cert:node-a/lineage/certbot/shop.example"
	ingest(t, st, serviceBatch("node-a", "units", "h1", service))
	ingest(t, st, model.FactBatch{
		NodeID: "node-a", Collector: "certs", Schema: model.GraphSchemaV1, Hash: "h1", TTLSec: 3600,
		Entities: []model.GraphEntity{{ID: cert, Kind: "cert"}},
		Edges:    []model.GraphEdge{{From: service, To: cert, Rel: "secured_by"}},
		Facts: []model.GraphFact{
			{Entity: cert, Key: "tls.renewal", Value: json.RawMessage(`{"manager":"certbot","scheduled":true}`)},
			{Entity: cert, Key: "tls.consumers", Value: json.RawMessage(`{"checked":true}`)},
		},
	})
	snap, err := st.NodeSnapshot(context.Background(), []string{"node-a"}, "service", "cert")
	if err != nil || len(snap.Entities) != 2 || len(snap.Edges) != 2 || len(snap.Facts) != 3 || len(snap.Sources) != 2 {
		t.Fatalf("snapshot = %+v err=%v", snap, err)
	}

	var id, parent, unused int
	var plan string
	if err := st.db.QueryRow(`EXPLAIN QUERY PLAN SELECT node_id, collector, observed_at, expires_at
FROM collector_state WHERE node_id = ? ORDER BY collector`, "node-a").Scan(&id, &parent, &unused, &plan); err != nil || !strings.Contains(plan, "idx_collector_node") {
		t.Fatalf("plan = %q err=%v", plan, err)
	}
}
