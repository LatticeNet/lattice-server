package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/secret"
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
			l.Put(d)
			l.Baselines[nodeID] = ServiceBaseline{NodeID: nodeID, SignedBy: "admin", SystemListen: map[string][]string{"systemd/rpcbind.service": {"tcp/*:111"}}}
			l.Undeclared[nodeID+"/systemd/old.service"] = 7
			l.DecidedRecords["wl_"+nodeID] = true
			trial := ServiceTrial{ID: "trial_1", NodeID: nodeID, Service: "systemd/web.service", ApprovalID: "approval_1", Status: TrialActive,
				Spec:    model.ServiceTrialProposalRequest{NodeID: nodeID, Unit: "web.service", Environment: map[string]string{"MARK": "trial-secret-marker"}},
				Promote: &TrialDecision{ApprovalID: "approval_2", Name: "Web"}}
			l.Trials[trial.Key()] = trial
			l.Published[nodeID+".example.org"] = PublishedName{Hostname: nodeID + ".example.org", NodeID: nodeID, Service: "systemd/web.service", RecordID: "rec1",
				Live: &PublishSpec{ID: "pub_1", Request: model.ServicePublishProposalRequest{ServiceID: "service:" + nodeID + "/systemd/web.service"}}}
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
	if got := s.ServiceLedger(); !reflect.DeepEqual(got, want) || got.Revision != 2 {
		t.Fatalf("after a restart: %+v", got)
	}

	const newID = "node_0123456789abcdef0123456789abcdef"
	if _, err := s.RekeyNode("old-node", newID); err != nil {
		t.Fatal(err)
	}
	l := s.ServiceLedger()
	d := l.Declarations[newID+"/systemd/nginx.service"]
	if d.NodeID != newID || d.SignedBy != "admin" || l.Baselines[newID].NodeID != newID || l.Undeclared[newID+"/systemd/old.service"] != 7 ||
		len(l.Declarations) != 2 || len(l.Baselines) != 2 || len(l.Undeclared) != 2 || l.Revision != 2 {
		t.Fatalf("after the rekey: %+v", l)
	}
	trial, name := l.Trials[newID+"/systemd/web.service"], l.Published["old-node.example.org"]
	if trial.NodeID != newID || trial.Spec.NodeID != newID || trial.Promote == nil || len(l.Trials) != 2 ||
		name.NodeID != newID || name.RecordID != "rec1" || name.Live.Request.ServiceID != "service:"+newID+"/systemd/web.service" || len(l.Published) != 2 {
		t.Fatalf("trials and names after the rekey: %+v %+v", l.Trials, l.Published)
	}
	if want.Published["old-node.example.org"].Live.Request.ServiceID != "service:old-node/systemd/web.service" {
		t.Fatal("the rekey wrote into a ledger that was handed out")
	}

	if _, _, err := s.DeleteNode(newID); err != nil {
		t.Fatal(err)
	}
	if l := s.ServiceLedger(); len(l.Declarations) != 1 || len(l.Baselines) != 1 || len(l.Undeclared) != 1 || len(l.DecidedRecords) != 2 || l.Revision != 2 || len(l.Trials) != 1 || len(l.Published) != 1 {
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
	if _, ok := state["service_ledger_sealed"]; !ok {
		t.Fatal("the ledger is not where the test looks for it")
	}
	delete(state, "service_ledger_sealed")
	if raw, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	if l := s.ServiceLedger(); !l.empty() {
		t.Fatalf("ledger = %+v", l)
	}
	if err := s.UpdateServiceLedger(func(l *ServiceLedger) error {
		l.Declarations["old-node/x"] = signed("old-node", "x")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestARefusedChangeOfNestedValuesChangesNothing(t *testing.T) {
	_, s := openWithLedger(t)
	before := string(ledgerJSON(t, s))
	_ = s.UpdateServiceLedger(func(l *ServiceLedger) error {
		l.Declarations["old-node/systemd/nginx.service"].Snapshot.Listen[0] = "tcp/*:1"
		b := l.Baselines["old-node"]
		b.SystemListen["systemd/rpcbind.service"][0] = "tcp/*:2"
		b.SystemListen["x"] = nil
		l.DecidedRecords["x"] = true
		l.Undeclared["x"] = 1
		return errors.New("refused")
	})
	if after := string(ledgerJSON(t, s)); after != before {
		t.Fatalf("before %s\nafter  %s", before, after)
	}
}

func ledgerJSON(t *testing.T, s *Store) []byte {
	t.Helper()
	raw, err := json.Marshal(s.ServiceLedger())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheLedgerIsEncryptedAtRest(t *testing.T) {
	path, s := openWithLedger(t)
	if !s.cipher.Enabled() {
		t.Fatal("the store under test does not encrypt")
	}
	if err := s.UpdateServiceLedger(func(l *ServiceLedger) error {
		d := l.Declarations["old-node/systemd/nginx.service"]
		d.Note, d.Snapshot.Listen = "marker-note", []string{"tcp/192.0.2.77:443"}
		l.Declarations[d.Key()] = d
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := string(ledgerJSON(t, s))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"marker-note", "trial-secret-marker", "192.0.2.77", "nginx.service", "rpcbind"} {
		if strings.Contains(string(raw), marker) {
			t.Errorf("the state file has %q in plain text", marker)
		}
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(ledgerJSON(t, reopened)); got != want {
		t.Fatalf("after a restart: %s\nwant %s", got, want)
	}
	if _, err := OpenWithCipher(path, secret.Disabled()); err == nil {
		t.Error("opened without the key")
	}
}

// The release before this one keeps the fields of the ledger as they are when it
// writes the state. What it does to the nodes meanwhile, the ledger follows.
func TestAStateThatThePreviousServerCarriedOpensWithItsLedger(t *testing.T) {
	path, s := openWithLedger(t)
	want := s.ServiceLedger()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	rewrite := func(change func(state map[string]json.RawMessage)) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var state map[string]json.RawMessage
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		change(state)
		if raw, err = json.MarshalIndent(state, "", "  "); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rewrite(func(map[string]json.RawMessage) {})
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ServiceLedger(); !reflect.DeepEqual(got, want) {
		t.Fatalf("carried: %+v, want %+v", got, want)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	const newID = "node_0123456789abcdef0123456789abcdef"
	rewrite(func(state map[string]json.RawMessage) { // one node got a new id, the other was deleted
		var nodes map[string]map[string]any
		if err := json.Unmarshal(state["nodes"], &nodes); err != nil {
			t.Fatal(err)
		}
		n := nodes["old-node"]
		n["id"] = newID
		state["nodes"], _ = json.Marshal(map[string]any{newID: n})
		state["node_aliases"] = json.RawMessage(`{"old-node":"` + newID + `"}`)
	})
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	l := s.ServiceLedger()
	if d := l.Declarations[newID+"/systemd/nginx.service"]; len(l.Declarations) != 1 || d.NodeID != newID || d.Revision == 0 ||
		len(l.Baselines) != 1 || l.Baselines[newID].NodeID != newID || l.Undeclared[newID+"/systemd/old.service"] != 7 || l.Revision != want.Revision {
		t.Fatalf("after the nodes changed: %+v", l)
	}
	if err := s.UpdateServiceLedger(func(l *ServiceLedger) error { l.Remove(newID + "/systemd/nginx.service"); return nil }); err != nil {
		t.Fatalf("a change after it: %v", err)
	}
}

// The offline tools take the state to bbolt and back. The ledger goes along,
// encrypted or not.
func TestTheLedgerSurvivesTheBoltRoundTrip(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		dir := t.TempDir()
		cph := secret.Disabled()
		if encrypted {
			key, err := secret.Resolve(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			cph = key.Cipher
		}
		from, hot, to := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.db"), filepath.Join(dir, "back.json")
		s, err := OpenWithCipher(from, cph)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertNode(model.Node{ID: "old-node", Name: "old-node"}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateServiceLedger(func(l *ServiceLedger) error {
			l.Put(signed("old-node", "systemd/nginx.service"))
			l.Baselines["old-node"] = ServiceBaseline{NodeID: "old-node", SignedBy: "admin"}
			l.Undeclared["old-node/systemd/old.service"] = 1
			l.DecidedRecords["wl_1"] = true
			l.Trials["old-node/systemd/web.service"] = ServiceTrial{ID: "trial_1", NodeID: "old-node", Service: "systemd/web.service", Status: TrialReverted}
			l.Published["www.example.org"] = PublishedName{Hostname: "www.example.org", NodeID: "old-node", RecordID: "rec1", Record: &DNSRecord{Type: "A"}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		want := s.ServiceLedger()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := MigrateJSONToBolt(from, hot, cph, MigrationOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := ExportBoltToJSON(hot, to, cph, MigrationOptions{}); err != nil {
			t.Fatal(err)
		}
		if s, err = OpenWithCipher(to, cph); err != nil {
			t.Fatal(err)
		}
		if got := s.ServiceLedger(); !reflect.DeepEqual(got, want) {
			t.Errorf("encrypted %v: %+v, want %+v", encrypted, got, want)
		}
		_ = s.Close()
	}
}
