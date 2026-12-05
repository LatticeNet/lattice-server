package store

import (
	"path/filepath"
	"testing"
	"time"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/audit"
)

func TestRekeyMalformedNodesAndAliasLookup(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	hotPath := filepath.Join(dir, "state-hot.db")

	s, err := Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.EnableRuntimeBoltHotStore(hotPath); err != nil {
		t.Fatal(err)
	}

	badID := "[openjobs-curvtrail]-xz-can-nat"
	goodID := "dmit-1"
	if err := s.UpsertNode(model.Node{
		ID:        badID,
		Name:      badID,
		TokenHash: "hash-bad",
		Tags:      []string{"curvtrail", "nat"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(model.Node{
		ID:        goodID,
		Name:      "DMIT-1",
		TokenHash: "hash-good",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertGroup(model.Group{
		ID:      "grp_1",
		Name:    "CurvTrail",
		Slug:    "curvtrail",
		Color:   "sky",
		Members: []string{badID, goodID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKV(model.KVEntry{
		Bucket: "vpnmeta/lineuuid-owner",
		Key:    "line_hash_abc",
		Value:  badID,
	}); err != nil {
		t.Fatal(err)
	}

	rekeyed, err := s.RekeyMalformedNodes()
	if err != nil {
		t.Fatalf("RekeyMalformedNodes: %v", err)
	}
	if len(rekeyed) != 1 {
		t.Fatalf("expected 1 rekeyed node, got %d (%+v)", len(rekeyed), rekeyed)
	}
	res := rekeyed[0]
	if res.OldID != badID || !sdkid.IsCanonical(res.NewID, sdkid.PrefixNode) {
		t.Fatalf("unexpected rekey result: %+v", res)
	}
	if res.Slug != "openjobs-curvtrail-xz-can-nat" {
		t.Fatalf("unexpected normalized slug: %q", res.Slug)
	}

	// Legacy ID still resolves via ResolveNodeID(), while Store.Node() remains exact.
	if got := s.ResolveNodeID(badID); got != res.NewID {
		t.Fatalf("ResolveNodeID(%q) = %q, want %q", badID, got, res.NewID)
	}
	if _, exactOld := s.Node(badID); exactOld {
		t.Fatalf("Node(%q) should require exact canonical ID after rekey", badID)
	}
	aliasNode, ok := s.Node(s.ResolveNodeID(badID))
	if !ok || aliasNode.ID != res.NewID {
		t.Fatalf("Node(ResolveNodeID(%q)) failed: ok=%v node=%+v", badID, ok, aliasNode)
	}

	// Group membership and lineuuid-owner KV updated atomically.
	grp, ok := s.Group("grp_1")
	if !ok || grp.Members[0] != res.NewID {
		t.Fatalf("group members not updated: %+v", grp.Members)
	}
	_, owners := s.LineUUIDAuthoritySnapshot()
	if owners["line_hash_abc"] != res.NewID {
		t.Fatalf("lineuuid-owner not updated: got %q, want %q", owners["line_hash_abc"], res.NewID)
	}
}

func TestWriteOnlineBackupDirRestoresCleanly(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	hotPath := filepath.Join(dir, "state-hot.db")

	s, err := Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnableRuntimeBoltHotStore(hotPath); err != nil {
		t.Fatal(err)
	}
	nodeID := sdkid.New(sdkid.PrefixNode)
	if err := s.UpsertNode(model.Node{ID: nodeID, Name: "pillar-1", DisplayName: "Pillar 1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAudit(model.AuditEvent{
		ID:       sdkid.New("audit"),
		At:       time.Now().UTC(),
		Action:   "node.enroll",
		NodeID:   nodeID,
		Decision: "allow",
	}); err != nil {
		t.Fatal(err)
	}

	backupDataDir := filepath.Join(t.TempDir(), "backup-data")
	summary, err := s.WriteOnlineBackupDir(backupDataDir)
	if err != nil {
		t.Fatalf("WriteOnlineBackupDir: %v", err)
	}
	if summary.StateJSONBytes == 0 || summary.HotBoltBytes == 0 || summary.AuditWALRecords == 0 {
		t.Fatalf("unexpected backup summary: %+v", summary)
	}
	_ = s.Close()

	// Verify backed-up audit WAL + anchor independently, then open restored Store + BoltHotStore.
	if _, err := audit.VerifyAnchoredFile(
		filepath.Join(backupDataDir, "state.json.audit-wal"),
		filepath.Join(backupDataDir, "state.json.audit-anchor"),
	); err != nil {
		t.Fatalf("backed-up audit chain failed verification: %v", err)
	}

	restored, err := Open(filepath.Join(backupDataDir, "state.json"))
	if err != nil {
		t.Fatalf("open restored state: %v", err)
	}
	defer restored.Close()
	if err := restored.EnableRuntimeBoltHotStore(filepath.Join(backupDataDir, "state-hot.db")); err != nil {
		t.Fatalf("open restored hot store: %v", err)
	}
	if n, ok := restored.Node(nodeID); !ok || n.DisplayName != "Pillar 1" {
		t.Fatalf("restored node mismatch: ok=%v node=%+v", ok, n)
	}
}
