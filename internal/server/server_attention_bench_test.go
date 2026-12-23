package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/sshguard"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// attentionFleet is a server that watches 44 nodes with 100 services and 5
// certificates each. Every service is declared and every node has a baseline.
// Every node has an SSH gate that was armed several times,
// because the approvals carry whole plans and are read on every evaluation.
func attentionFleet(tb testing.TB) (srv *Server, now time.Time) {
	tb.Helper()
	now = time.Now().UTC()
	st, err := store.Open("")
	if err != nil {
		tb.Fatal(err)
	}
	gs, err := graph.Open(filepath.Join(tb.TempDir(), "graph.db"), func() time.Time { return now })
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = gs.Close() })
	srv, err = New(Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true,
		Now: func() time.Time { return now }, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		tb.Fatal(err)
	}
	ingest := func(batch model.FactBatch) {
		if _, err := gs.IngestFactBatch(tb.Context(), batch); err != nil {
			tb.Fatal(err)
		}
	}
	arm, err := sshguard.RenderArmPlan(sshguard.Profile{
		NodeID: "node", SSHPort: 58394, KeepLegacyPort: true, Hardening: sshguard.DefaultHardening(), MgmtSources: []string{"203.0.113.5"},
		ConfirmWindowSec: 900, Knock: &sshguard.KnockPolicy{Ports: knockTestPorts, SeqTimeoutSec: 15, OpenFor: "12h"},
	}, "node")
	if err != nil {
		tb.Fatal(err)
	}
	for n := range 44 {
		nodeID := fmt.Sprintf("node-%02d", n)
		if err := st.UpsertNode(model.Node{ID: nodeID, Name: nodeID}); err != nil {
			tb.Fatal(err)
		}
		for i := range 5 {
			at := now.Add(-time.Duration(10-i) * time.Hour)
			for _, a := range []model.Approval{
				{ID: fmt.Sprintf("arm-%s-%d", nodeID, i), Action: sshGuardArmAction, Plan: arm, CreatedAt: at},
				{ID: fmt.Sprintf("confirm-%s-%d", nodeID, i), Action: sshGuardConfirmAction, Plan: "confirm", CreatedAt: at.Add(time.Minute)},
			} {
				a.NodeID, a.Plugin, a.Status = nodeID, sshGuardPlugin, model.ApprovalApplied
				if err := st.UpsertApproval(a); err != nil {
					tb.Fatal(err)
				}
			}
		}
		if _, _, err := st.UpsertGuardRealitySnapshot("", store.GuardRealitySnapshot{ReceivedAt: now, Reality: model.GuardNodeReality{
			NodeID: nodeID, NFTVersion: "1.0.9", ForeignTables: []string{"inet lattice_knock"}, CollectedAt: now,
		}}); err != nil {
			tb.Fatal(err)
		}
		units := model.FactBatch{NodeID: nodeID, Collector: "units", Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 86400, ObservedAt: now}
		certs := model.FactBatch{NodeID: nodeID, Collector: "certs", Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 86400, ObservedAt: now}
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
				model.GraphFact{Entity: id, Key: "service.listen", Value: json.RawMessage(`{"ports":["tcp/0.0.0.0:7001","tcp/[::1]:7001"]}`)})
		}
		for i := range 5 {
			id := fmt.Sprintf("cert:%s/lineage/certbot/site-%d.example", nodeID, i)
			certs.Entities = append(certs.Entities, model.GraphEntity{ID: id, Kind: "cert", Name: "site"})
			certs.Edges = append(certs.Edges, model.GraphEdge{From: units.Entities[i].ID, To: id, Rel: "secured_by"})
			certs.Facts = append(certs.Facts, model.GraphFact{Entity: id, Key: "tls.cert", Value: json.RawMessage(
				fmt.Sprintf(`{"dns_names":["site-%d.example"],"not_before":%q,"not_after":%q}`, i, now.Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339)))})
		}
		// Only what two reports agree about can be signed.
		earlier := units
		earlier.ObservedAt = now.Add(-time.Minute)
		ingest(earlier)
		ingest(units)
		ingest(certs)
		ingest(model.FactBatch{NodeID: nodeID, Collector: "containers", Schema: model.GraphSchemaV1, Hash: "h", TTLSec: 86400, ObservedAt: now})
		signFleetNode(tb, srv, nodeID)
	}
	return srv, now
}

// signFleetNode declares all services of a node, those that do not run included,
// and signs its baseline.
func signFleetNode(tb testing.TB, srv *Server, nodeID string) {
	tb.Helper()
	host := srv.serviceHost()
	yes := func(string) bool { return true }
	signer := services.Signer{Name: "admin", May: yes, MayRead: yes, Now: srv.now()}
	report, err := services.List(tb.Context(), host, func(id string) bool { return id == nodeID }, services.Query{})
	if err != nil {
		tb.Fatal(err)
	}
	items := []services.SignItem{}
	for _, s := range report.Services {
		items = append(items, services.SignItem{ID: s.ID, ObservedHash: s.ObservedHash})
	}
	if _, err := services.Declare(tb.Context(), host, signer, items, nil, nil); err != nil {
		tb.Fatal(err)
	}
	if report, err = services.List(tb.Context(), host, func(id string) bool { return id == nodeID }, services.Query{}); err != nil {
		tb.Fatal(err)
	}
	if _, _, refused, err := services.SignBaseline(tb.Context(), host, signer, nodeID, report.Baselines[0].Hash); refused != "" || err != nil {
		tb.Fatalf("baseline of %s: %s %v", nodeID, refused, err)
	}
}

func (s *Server) evaluateAttentionNow(now time.Time) {
	s.attention.evaluatedAt = time.Time{}
	s.evaluateAttention(now)
}

func BenchmarkAttentionEvaluation(b *testing.B) {
	srv, now := attentionFleet(b)
	for b.Loop() {
		srv.evaluateAttentionNow(now)
	}
}

// The evaluation runs once a minute beside everything else the server does. The
// fastest of five runs is what it costs; the others measure the machine. Under
// the race detector even that one does, so CI holds the limit in its perf job.
func TestAttentionEvaluationStaysBelow200ms(t *testing.T) {
	srv, now := attentionFleet(t)
	if states := srv.attentionControls(srv.store.Nodes(), now); len(states) != 88 || states[0].State != attention.ControlPresent {
		t.Fatalf("the gates are not looked at: %+v", states[:1])
	}
	if l := srv.store.ServiceLedger(); len(l.Declarations) != 4400 || len(l.Baselines) != 44 {
		t.Fatalf("%d declarations and %d baselines", len(l.Declarations), len(l.Baselines))
	}
	if raceDetector {
		srv.evaluateAttentionNow(now)
		return
	}
	limit := 200 * time.Millisecond
	fastest := time.Hour
	for range 5 {
		start := time.Now()
		srv.evaluateAttentionNow(now)
		fastest = min(fastest, time.Since(start))
	}
	if fastest > limit {
		t.Fatalf("an evaluation takes %s, the limit is %s", fastest, limit)
	}
}
