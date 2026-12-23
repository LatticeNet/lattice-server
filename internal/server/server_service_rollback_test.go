package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// TestTheLedgerSurvivesThePreviousServer takes a whole data directory, with the
// state encrypted and not, through a run of the server before this one and back.
// LATTICE_PREVIOUS_SERVER names a binary of that server.
func TestTheLedgerSurvivesThePreviousServer(t *testing.T) {
	binary := os.Getenv("LATTICE_PREVIOUS_SERVER")
	if binary == "" {
		t.Skip("LATTICE_PREVIOUS_SERVER is not set")
	}
	for _, encrypted := range []bool{true, false} {
		t.Run(fmt.Sprintf("encrypted %v", encrypted), func(t *testing.T) {
			if !encrypted {
				t.Setenv(secret.EnvMasterKey, "off")
			}
			f := newAttentionFixture(t)
			key, err := secret.Resolve(f.dir, "")
			if err != nil || key.Cipher.Enabled() != encrypted {
				t.Fatalf("cipher: %+v %v", key, err)
			}
			// The other server runs by the real clock, after what happens here.
			f.close()
			for _, name := range []string{"state.json", "state-hot.db", "graph.db"} {
				if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			f.cipher = key.Cipher
			f.clock.advance(-20 * time.Minute)
			f.open()
			addNotifyChannel(t, f.store, "nc-phone", "phone")
			for _, id := range []string{"node-a", "node-b"} {
				f.tokens[id] = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, id, "name-"+id)
			}
			token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"*"}, nil)

			if _, err := f.store.UpsertWorkloadUnit(workloadRecord("wl_web", "Front", "node-a", "web.service", time.Time{})); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"node-a", "node-b"} {
				f.units(id, listening("web.service", "tcp/*:80"), running("api.service"), running("old.service"), running("free.service"))
				f.containers(id)
			}
			f.minutes(2)
			f.signBaseline("node-a")
			f.sign("node-b/systemd/web.service")
			f.retire("node-a/systemd/old.service", "moved away")
			f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/free.service"}, nil)
			now := []observed{listening("web.service", "tcp/*:80", "tcp/*:81"), running("api.service"), running("free.service")}
			f.units("node-a", now...)
			f.sent("a new port", f.minutes(3), "exposure.unexpected: web.service on name-node-a listens on an undeclared port")
			open, want := f.active(), f.store.ServiceLedger()
			if len(open) != 1 || len(want.Declarations) != 4 || len(want.Undeclared) != 1 || len(want.DecidedRecords) != 1 || len(want.Baselines) != 1 {
				t.Fatalf("incidents %v, ledger %+v", open, want)
			}
			batch := f.batch("node-a", "units", now...)
			batch.Hash, batch.ObservedAt = "sent to the previous server", time.Now().UTC()
			// The other server is a real one: without a channel it sends nothing out.
			if err := f.store.DeleteNotifyChannel("nc-phone"); err != nil {
				t.Fatal(err)
			}
			f.close()
			field := map[bool]string{true: "service_ledger_sealed", false: "service_ledger"}[encrypted]
			before := readState(t, filepath.Join(f.dir, "state.json"))
			if before[field] == nil || strings.Contains(string(mustJSON(t, before)), "moved away") == encrypted {
				t.Fatalf("the state does not hold the ledger as %s", field)
			}

			const newID = "node_0123456789abcdef0123456789abcdef"
			runPreviousServer(t, binary, filepath.Join(f.dir, "state.json"), filepath.Join(f.dir, "state-hot.db"), func(call previousCall) {
				for what, got := range map[string]int{
					"facts":     call(http.MethodPost, "/api/agent/facts", string(mustJSON(t, batch)), f.tokens["node-a"]),
					"services":  call(http.MethodGet, "/api/services", "", token),
					"incidents": call(http.MethodGet, "/api/incidents", "", token),
					"a write":   call(http.MethodPost, "/api/tokens", `{"name":"written before","scopes":["node:read"],"ttl_hours":24}`, token),
				} {
					if got != http.StatusOK {
						t.Errorf("previous server, %s: %d", what, got)
					}
				}
				if got := call(http.MethodPost, "/api/nodes/rekey", `{"old_id":"node-b","new_id":"`+newID+`"}`, token); got != http.StatusOK {
					t.Errorf("previous server, a new id for a node: %d", got)
				}
			})
			after := readState(t, filepath.Join(f.dir, "state.json"))
			if !reflect.DeepEqual(after[field], before[field]) {
				t.Errorf("%s did not come back as it was", field)
			}
			if fmt.Sprint(after["node_aliases"]) == fmt.Sprint(before["node_aliases"]) {
				t.Error("the previous server wrote nothing: the test proves nothing")
			}

			f.clock.set(time.Now().UTC())
			f.open()
			addNotifyChannel(t, f.store, "nc-phone", "phone")
			b := want.Declarations["node-b/systemd/web.service"]
			delete(want.Declarations, b.Key())
			b.NodeID = newID
			want.Declarations[b.Key()] = b
			if got := f.store.ServiceLedger(); string(mustJSON(t, got)) != string(mustJSON(t, want)) {
				t.Errorf("ledger\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, want))
			}
			for _, d := range f.store.NotifyDeliveries(store.NotifyDeliveryFilter{}) {
				f.read[d.ID] = true
			}
			f.sent("nothing changed on the machine", f.minutes(4))
			if got := f.active(); !slices.Equal(got, open) {
				t.Errorf("incidents = %v, were %v", got, open)
			}
			if s := f.row("node-a/systemd/api.service"); s.Balance != services.BalanceOK || !s.Signable {
				t.Errorf("api.service = %+v", s)
			}
			f.units("node-a", listening("web.service", "tcp/*:80"), running("api.service"), running("free.service"))
			f.sent("the port is closed", f.minutes(2), "exposure.closed: web.service on name-node-a no longer listens on an undeclared port")
			f.sign("node-a/systemd/web.service")
			if len(f.ledger("").Pending) != 0 {
				t.Errorf("pending = %+v", f.ledger("").Pending)
			}
		})
	}
}
