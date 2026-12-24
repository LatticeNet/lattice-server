package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func rowsOf(t *testing.T, st *Store, source string) int {
	t.Helper()
	n := 0
	for _, table := range []string{"collector_state", "entity", "edge", "fact_current"} {
		var c int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE source = ?`, source).Scan(&c); err != nil {
			t.Fatal(err)
		}
		n += c
	}
	return n
}

func snapshotOf(node, collector string) model.FactBatch {
	entity := "listener:" + node + "/" + collector
	return model.FactBatch{
		NodeID: node, Collector: collector, Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 60,
		Entities: []model.GraphEntity{{ID: entity, Kind: "listener", Name: "l"}},
		Edges:    []model.GraphEdge{{From: entity, To: "node:" + node, Rel: "runs_on"}},
	}
}

func TestOnlyKnownCollectorsAreStored(t *testing.T) {
	st := openTestGraph(t, time.Now)
	for i := 0; i < 60; i++ {
		name := fmt.Sprintf("made-up-%d", i)
		ack, err := st.IngestFactBatch(context.Background(), snapshotOf("node-a", name))
		if err != nil || !ack.OK || ack.NeedsFull || ack.StoredHash != "h" {
			t.Fatalf("an unknown collector should be acknowledged quietly: %+v %v", ack, err)
		}
		if n := rowsOf(t, st, "agent:node-a/"+name); n != 0 {
			t.Fatalf("%s left %d rows", name, n)
		}
	}
	for name := range knownCollectors {
		if _, err := st.IngestFactBatch(context.Background(), snapshotOf("node-b", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIngestDropsCollectorsGoneFromTheNode(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })
	ingest := func(node, collector string) {
		t.Helper()
		if _, err := st.IngestFactBatch(context.Background(), snapshotOf(node, collector)); err != nil {
			t.Fatal(err)
		}
	}
	ingest("node-a", "sockmem")
	ingest("node-a", "certs")
	ingest("node-b", "certs")
	// A name an earlier server stored.
	if _, err := st.db.Exec(`INSERT INTO collector_state (source, node_id, collector, schema_ver, last_hash, observed_at, expires_at)
		SELECT 'agent:node-a/old', 'node-a', 'old', schema_ver, last_hash, observed_at, expires_at FROM collector_state WHERE source = 'agent:node-a/certs'`); err != nil {
		t.Fatal(err)
	}

	now = now.Add(24 * time.Hour)
	ingest("node-a", "sockmem")
	if rowsOf(t, st, "agent:node-a/certs") == 0 {
		t.Fatal("rows that expired a day ago still answer when they were last seen")
	}
	if rowsOf(t, st, "agent:node-a/old") != 0 {
		t.Fatal("rows of an unknown collector stayed")
	}
	now = now.Add(expiredRetention)
	ingest("node-a", "sockmem")
	if n := rowsOf(t, st, "agent:node-a/certs"); n != 0 {
		t.Fatalf("%d rows stayed past the retention", n)
	}
	if rowsOf(t, st, "agent:node-a/sockmem") == 0 || rowsOf(t, st, "agent:node-b/certs") == 0 {
		t.Fatal("the reporting collector and other nodes keep their rows")
	}
}

// An agent that still sends kernelnet is answered and nothing is kept, and what an
// older server kept of it goes with the next report of the node.
func TestKernelNetIsNotStored(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	st := openTestGraph(t, func() time.Time { return now })
	const source = "agent:n/kernelnet"
	for _, stmt := range []string{
		`INSERT INTO collector_state (source, node_id, collector, schema_ver, last_hash, observed_at, expires_at) VALUES (?1, 'n', 'kernelnet', 'v1', 'old', ?2, ?2 + 300)`,
		`INSERT INTO fact_current (entity, fact_key, origin, source, value_json, observed_at, expires_at) VALUES ('node:n', 'kernel.net_counters', 'observed', ?1, '{}', ?2, ?2 + 300)`,
	} {
		if _, err := st.db.Exec(stmt, source, now.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() (n int) {
		t.Helper()
		if err := st.db.QueryRow(`SELECT (SELECT COUNT(*) FROM collector_state WHERE source = ?1) + (SELECT COUNT(*) FROM fact_current WHERE source = ?1) + (SELECT COUNT(*) FROM capture_order WHERE collector = 'kernelnet')`, source).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ack, err := st.IngestFactBatch(t.Context(), model.FactBatch{NodeID: "n", Collector: "kernelnet", Schema: model.GraphSchemaV1, Hash: "new", TTLSec: 300, ObservedAt: now,
		Entities: []model.GraphEntity{{ID: "node:n", Kind: "node"}},
		Facts:    []model.GraphFact{{Entity: "node:n", Key: "kernel.net_counters", Value: json.RawMessage(`{"tcp_retrans_segs":4}`)}}})
	if err != nil || !ack.OK || !ack.Skipped || ack.NeedsFull || rows() != 2 {
		t.Fatalf("ack = %+v %v, %d rows", ack, err, rows())
	}
	ingest(t, st, model.FactBatch{NodeID: "n", Collector: "units", Schema: model.GraphSchemaV1, Hash: "units", TTLSec: 300, ObservedAt: now})
	if rows() != 0 {
		t.Fatalf("%d rows of kernelnet are left", rows())
	}
}
