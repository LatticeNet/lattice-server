package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func signed(nodeID, service string) ServiceDeclaration {
	return ServiceDeclaration{NodeID: nodeID, Service: service, Name: service, State: ServiceDeclared, Version: 1, SignedBy: "admin",
		SignedAt: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC),
		Snapshot: ServiceSnapshot{Supervisor: "systemd", Origin: "local", Enabled: "enabled", Exe: "nginx", Listen: []string{"tcp/*:443"}}}
}

func openWithLedger(t *testing.T) (path string, s *Store) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old-node", "other-node"} {
		if err := s.UpsertNode(model.Node{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	err = s.UpdateServiceLedger(func(l *ServiceLedger) error {
		for _, nodeID := range []string{"old-node", "other-node"} {
			d := signed(nodeID, "systemd/nginx.service")
			l.Declarations[d.Key()] = d
			l.Baselines[nodeID] = ServiceBaseline{NodeID: nodeID, SignedBy: "admin", SystemListen: map[string][]string{"systemd/rpcbind.service": {"tcp/*:111"}}}
			l.Migrated["wl_"+nodeID] = d.Key()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return path, s
}

func TestServiceLedgerFollowsItsNode(t *testing.T) {
	path, s := openWithLedger(t)
	want := s.ServiceLedger()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ServiceLedger(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a restart: %+v", got)
	}

	const newID = "node_0123456789abcdef0123456789abcdef"
	if _, err := s.RekeyNode("old-node", newID); err != nil {
		t.Fatal(err)
	}
	l := s.ServiceLedger()
	d := l.Declarations[newID+"/systemd/nginx.service"]
	if d.NodeID != newID || d.SignedBy != "admin" || l.Baselines[newID].NodeID != newID || l.Migrated["wl_old-node"] != d.Key() ||
		len(l.Declarations) != 2 || len(l.Baselines) != 2 || l.Migrated["wl_other-node"] != "other-node/systemd/nginx.service" {
		t.Fatalf("after the rekey: %+v", l)
	}

	if _, _, err := s.DeleteNode(newID); err != nil {
		t.Fatal(err)
	}
	if l := s.ServiceLedger(); len(l.Declarations) != 1 || len(l.Baselines) != 1 || len(l.Migrated) != 1 {
		t.Fatalf("a deleted node left something: %+v", l)
	}
}

func TestAFailedLedgerChangeChangesNothing(t *testing.T) {
	_, s := openWithLedger(t)
	before := s.ServiceLedger()
	refused := errors.New("refused")
	for name, change := range map[string]func(*ServiceLedger) error{
		"refused":      func(l *ServiceLedger) error { clear(l.Declarations); return refused },
		"unknown node": func(l *ServiceLedger) error { d := signed("absent", "x"); l.Declarations[d.Key()] = d; return nil },
	} {
		if err := s.UpdateServiceLedger(change); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if got := s.ServiceLedger(); !reflect.DeepEqual(got, before) || len(got.Declarations) != 2 {
			t.Fatalf("%s: the ledger is %+v", name, got)
		}
	}
}

// The server before this one reads the state, ignores the ledger and drops it
// when it writes. This server then starts with an empty one.
func TestAStateWithoutTheLedgerIsAnEmptyLedger(t *testing.T) {
	path, s := openWithLedger(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if _, ok := state["service_ledger"]; !ok {
		t.Fatal("the ledger is not where the test looks for it")
	}
	delete(state, "service_ledger")
	if raw, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	if l := s.ServiceLedger(); len(l.Declarations)+len(l.Baselines)+len(l.Migrated) != 0 {
		t.Fatalf("ledger = %+v", l)
	}
	if err := s.UpdateServiceLedger(func(l *ServiceLedger) error {
		l.Declarations["old-node/x"] = signed("old-node", "x")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
