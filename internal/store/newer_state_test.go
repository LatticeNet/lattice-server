package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/secret"
)

// newerFields is what a newer server writes, as it writes it: json.Marshal
// escapes <, > and &.
var newerFields = map[string]string{
	"service_ledger":        `{"declarations":{"node-a/x":{"name":"a \u003cb\u003e \u0026 ü","ports":[1,2],"n":12345678901234567890,"zero":0.10}},"baselines":null}`,
	"service_ledger_sealed": `"enc:v1:c2VhbGVk+/\u003d=="`,
}

func fileFields(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFieldsOfANewerServerSurviveAWrite(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plain"
		if encrypted {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			open := func() *Store {
				t.Helper()
				cipher := secret.Disabled()
				if encrypted {
					key, err := secret.Resolve(dir, "")
					if err != nil {
						t.Fatal(err)
					}
					cipher = key.Cipher
				}
				s, err := OpenWithCipher(path, cipher)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			change := func(id string) {
				t.Helper()
				if err := open().UpsertNode(model.Node{ID: id, Name: id}); err != nil {
					t.Fatal(err)
				}
			}
			change("node-a")
			state := fileFields(t, path)
			for field := range newerFields {
				if _, ok := state[field]; ok {
					t.Fatalf("a state without %s got one", field)
				}
			}
			for field, value := range newerFields {
				state[field] = json.RawMessage(value)
			}
			raw, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			change("node-b")
			change("node-c")
			state = fileFields(t, path)
			for field, want := range newerFields {
				if got := string(state[field]); got != want {
					t.Errorf("%s\n got %s\nwant %s", field, got, want)
				}
			}
			if n := len(open().Nodes()); n != 3 {
				t.Errorf("%d nodes, want 3", n)
			}
		})
	}
}

func TestFieldsOfANewerServerSurviveTheBoltRoundTrip(t *testing.T) {
	bs, err := OpenBoltState(filepath.Join(t.TempDir(), "state.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	for _, want := range []newerState{
		{ServiceLedger: json.RawMessage(newerFields["service_ledger"]), ServiceLedgerSealed: json.RawMessage(newerFields["service_ledger_sealed"])},
		{},
	} {
		st := emptyState()
		st.newerState = want
		if err := bs.ImportState(st); err != nil {
			t.Fatal(err)
		}
		got, err := bs.ExportState()
		if err != nil {
			t.Fatal(err)
		}
		if string(got.ServiceLedger) != string(want.ServiceLedger) || string(got.ServiceLedgerSealed) != string(want.ServiceLedgerSealed) {
			t.Errorf("got %s %s", got.ServiceLedger, got.ServiceLedgerSealed)
		}
	}
}
