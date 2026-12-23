package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// wire is a row as the console reads it.
func (f *attentionFixture) wire(path string) map[string]any {
	f.t.Helper()
	var out struct{ Services []map[string]any }
	f.call(http.MethodGet, "/api/services?system=1", nil, &out)
	for _, s := range out.Services {
		if s["id"] == "service:"+path {
			return s
		}
	}
	f.t.Fatalf("no row %s", path)
	return nil
}

func dig(v any, path ...string) any {
	for _, key := range path {
		m, _ := v.(map[string]any)
		v = m[key]
	}
	return v
}

func (f *attentionFixture) declared(path string) (store.ServiceDeclaration, bool) {
	d, ok := f.store.ServiceLedger().Declarations[path]
	return d, ok
}

func (f *attentionFixture) adopt(service string) model.WorkloadUnit {
	f.t.Helper()
	var out model.WorkloadUnit
	if status := f.call(http.MethodPost, "/api/cloud/adopt", map[string]string{"node_id": "node-a", "service_unit_name": service}, &out); status != http.StatusOK {
		f.t.Fatalf("adopt %s = %d", service, status)
	}
	return out
}

func TestTheAdoptEndpointNeverSigns(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("api.service", "tcp/127.0.0.1:81"))
	f.minutes(2)
	adopted := f.adopt("api.service")
	if again := f.adopt("api.service"); again.ID != adopted.ID {
		t.Errorf("a retry made another record: %+v", again)
	}
	f.minutes(4)
	if d, ok := f.declared("node-a/systemd/api.service"); ok {
		t.Fatalf("adopting signed: %+v", d)
	}
	if p := f.ledger("").Pending; len(p) != 1 || p[0].RecordID != adopted.ID || p[0].Reason != services.PendingSignature {
		t.Errorf("pending = %+v", p)
	}
}

func TestSigningReplacesOnlyWhatWasSeen(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	ftp := listening("ftp.service", "tcp/*:21")
	f.units("node-a", ftp, running("other.service"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.minute()

	off := with(unit("ftp.service", "", "", ""), `{"active":"inactive","sub":"dead"}`)
	off.enabled = "disabled"
	f.units("node-a", off, running("other.service"))
	f.sent("switched off", f.minutes(2), "ledger.drift: ftp.service on name-node-a differs from its declaration")
	s := f.wire("node-a/systemd/ftp.service")
	want := map[string]any{"supervisor": "systemd", "origin": "local", "enabled": "disabled", "exe": "worker", "listen": []any{"tcp/*:21"},
		"carried_over": []any{"exe", "listen"}, "replaces": map[string]any{"state": "declared", "version": 1.0, "revision": 1.0}}
	if !reflect.DeepEqual(s["proposed"], want) {
		t.Errorf("proposed = %v, want %v", s["proposed"], want)
	}
	if got := dig(s, "declaration", "snapshot", "enabled"); got != "enabled" {
		t.Errorf("declaration.snapshot.enabled = %v", got)
	}
	f.sign("node-a/systemd/ftp.service")
	if d, _ := f.declared("node-a/systemd/ftp.service"); d.Snapshot.Exe != "worker" || !slices.Equal(d.Snapshot.Listen, []string{"tcp/*:21"}) || d.Snapshot.Enabled != "disabled" {
		t.Errorf("signed = %+v", d.Snapshot)
	}
	f.sent("signed as it is", f.minutes(2), "ledger.balanced: ftp.service on name-node-a is signed as it runs now")
	ftp.enabled = "disabled"
	f.units("node-a", ftp, running("other.service"))
	f.sent("started as it was", f.minutes(5))
}

func withoutFact(o observed, fact string) observed {
	switch fact {
	case "listen":
		o.listen = "" // the fixture then leaves the spec out as well
	case "cut":
		o.listen = `{"ports":["tcp/*:20000"],"truncated":true}`
	}
	return o
}

func TestAnIncompleteListenerIsNotSigned(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	pool, blind := listening("pool.service", "tcp/*:20000"), listening("blind.service", "tcp/*:30000")
	system := unit("rpcbind.service", "rpcbind", "active", "running", "tcp/*:111")
	f.units("node-a", listening("web.service", "tcp/*:80"), withoutFact(pool, "cut"), withoutFact(blind, "listen"), withoutFact(system, "cut"))
	f.containers("node-a")
	f.minutes(2)

	for path, reason := range map[string]string{"pool.service": "listen_cut", "blind.service": "field_missing"} {
		s := f.wire("node-a/systemd/" + path)
		if s["signable"] != false || s["signable_reason"] != reason || s["observed_hash"] != nil || s["proposed"] != nil {
			t.Errorf("%s: signable %v %v, hash %v", path, s["signable"], s["signable_reason"], s["observed_hash"])
		}
	}
	var out struct{ Baselines []map[string]any }
	f.call(http.MethodGet, "/api/services", nil, &out)
	want := []any{
		map[string]any{"id": "service:node-a/systemd/blind.service", "reason": "field_missing"},
		map[string]any{"id": "service:node-a/systemd/pool.service", "reason": "listen_cut"},
		map[string]any{"id": "service:node-a/systemd/rpcbind.service", "reason": "listen_cut"},
	}
	if got := out.Baselines[0]["left_out"]; !reflect.DeepEqual(got, want) || out.Baselines[0]["services"] != 1.0 {
		t.Errorf("left out = %v of %v", got, out.Baselines[0])
	}
	f.signBaseline("node-a")
	if l := f.store.ServiceLedger(); len(l.Declarations) != 1 {
		t.Errorf("signed %d services, want web.service only", len(l.Declarations))
	}

	// Once the list is whole again, the port that nobody signed is told.
	f.units("node-a", listening("web.service", "tcp/*:80"), listening("pool.service", "tcp/*:20000", "tcp/*:4444"))
	f.sent("a public listener the baseline could not name", f.minutes(5), "exposure.unexpected: pool.service on name-node-a listens on an undeclared port")
}

func TestAReportIsNewByItsCaptureTime(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.minute()
	delete(f.lists, "node-a/units")

	send := func(when string, captured time.Time, b model.FactBatch, want ...string) {
		t.Helper()
		b.Hash, b.ObservedAt = fmt.Sprintf("%d", len(mustJSON(t, b))), captured
		f.clock.advance(time.Minute)
		f.reportAll()
		f.deliver(b)
		f.sent(when, f.sweep(), want...)
	}
	base := f.batch("node-a", "units", listening("web.service", "tcp/*:80"))
	intruder := f.batch("node-a", "units", listening("web.service", "tcp/*:80"), looseProcess("nc", "tcp/*:4444"))
	first := f.clock.now().Add(time.Minute)
	send("one capture", first, intruder)
	send("the same capture again", first, intruder)
	send("and again", first, intruder)
	send("an older one", first.Add(-30*time.Second), intruder)
	send("without a capture time", time.Time{}, intruder)
	send("without a capture time again", time.Time{}, intruder)
	if s := f.row("node-a/process/0/nc"); s.Balance != services.BalanceUndeclared {
		t.Errorf("a report without a capture time is not shown: %+v", s)
	}
	now := f.clock.now()
	send("a fresh capture with the hash of the first", now.Add(30*time.Second), intruder)
	send("and one more", now.Add(time.Minute), intruder, "exposure.unexpected: 0/nc on name-node-a listens on an undeclared port")
	// A batch that was held up on the way does not undo a later one.
	send("a late one", now, base)
	now = now.Add(-time.Minute)
	if s := f.row("node-a/process/0/nc"); s.Balance != services.BalanceUndeclared {
		t.Errorf("a late batch replaced a newer one: %+v", s)
	}
	send("it is gone", now.Add(5*time.Minute), base)
	send("the same capture", now.Add(5*time.Minute), base)
	send("still", now.Add(7*time.Minute), base, "exposure.closed: 0/nc on name-node-a is gone, and its port with it")

	// The clock of a node was ahead and is put right. Its reports are older than
	// the last one until that one has expired.
	ahead := f.clock.now().Add(48 * time.Hour)
	send("a clock ahead", ahead, base)
	send("still ahead", ahead.Add(time.Minute), base)
	for i := range 8 {
		send(fmt.Sprintf("put right, minute %d", i), f.clock.now().Add(time.Minute), base)
	}
	f.balance("put right", "node-a/systemd/web.service", services.BalanceOK)
	send("one after it", f.clock.now().Add(time.Minute), intruder)
	send("two after it", f.clock.now().Add(time.Minute), intruder, "exposure.unexpected: 0/nc on name-node-a listens on an undeclared port")
}

func TestACutListProvesNothingAboutWhatIsOnIt(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web, changed := listening("web.service", "tcp/*:80"), listening("web.service", "tcp/*:80", "tcp/*:81")
	image := unit("web.service", "other", "active", "running", "tcp/*:80")
	f.units("node-a", web, running("old.service"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")

	f.units("node-a", append(many(499), changed)...)
	f.sent("a new port on a cut list", f.minutes(4))
	f.units("node-a", append(many(499), image)...)
	f.sent("another program on a cut list", f.minutes(4))
	if s := f.wire("node-a/systemd/web.service"); s["balance"] != "unknown" || s["balance_reason"] != "list_cut" || s["drift"] != nil {
		t.Errorf("on a cut list: %v %v %v", s["balance"], s["balance_reason"], s["drift"])
	}
	if s := f.wire("node-a/systemd/old.service"); s["balance"] != "unknown" || s["balance_reason"] != "list_cut" {
		t.Errorf("missing from a cut list: %v %v", s["balance"], s["balance_reason"])
	}

	// A cut list between two whole ones is not two in a row.
	for i := range 3 {
		f.units("node-a", web)
		f.sent(fmt.Sprintf("without old.service, %d", i), f.minute())
		f.units("node-a", append(many(499), web)...)
		f.sent(fmt.Sprintf("cut, %d", i), f.minute())
	}
	for i := range 3 {
		f.units("node-a", changed, running("old.service"))
		f.sent(fmt.Sprintf("a new port, %d", i), f.minute())
		f.units("node-a", append(many(499), web)...)
		f.sent(fmt.Sprintf("cut after a new port, %d", i), f.minute())
	}
	f.units("node-a", web)
	f.sent("gone for good", f.minutes(3), "ledger.drift: old.service on name-node-a is gone")
	f.units("node-a", append(many(499), running("old.service"))...)
	f.sent("a cut list ends nothing", f.minutes(4))
}

func TestARetiredServiceIsJudgedByWholeEvidence(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("other.service"))
	f.minute()
	f.sign("node-a/systemd/web.service")
	f.units("node-a", running("other.service"))
	f.minute()
	f.retire("node-a/systemd/web.service", "")
	f.units("node-a", withoutFact(running("web.service"), "listen"), running("other.service"))
	f.sent("facts are missing", f.minutes(4))
	if s := f.wire("node-a/systemd/web.service"); s["balance"] != "unknown" || s["balance_reason"] != "field_missing" {
		t.Errorf("%v %v", s["balance"], s["balance_reason"])
	}
	f.units("node-a", append(many(499), running("web.service"))...)
	f.sent("a cut list", f.minutes(4))
	f.units("node-a", running("web.service"), running("other.service"))
	f.sent("whole", f.minutes(4), "ledger.drift: web.service on name-node-a runs although it is retired")
}

func TestAnOldBaselineOfferDoesNotUndoARetirement(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("api.service"))
	f.containers("node-a")
	f.minute()
	f.sign("node-a/systemd/web.service")
	shown := f.ledger("").Baselines[0].Hash
	f.retire("node-a/systemd/web.service", "moved away")
	var refusal map[string]any
	if status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": shown}, &refusal); status != http.StatusConflict {
		t.Errorf("the offer from before the retirement = %d", status)
	}
	if d, _ := f.declared("node-a/systemd/web.service"); d.State != store.ServiceRetired || d.Note != "moved away" {
		t.Errorf("declaration = %+v", d)
	}
	actions := map[any]any{}
	offered, _ := dig(refusal, "observed", "services").([]any)
	for _, item := range offered {
		actions[dig(item, "id")] = dig(item, "action")
	}
	if want := map[any]any{"service:node-a/systemd/web.service": "reactivate", "service:node-a/systemd/api.service": "sign"}; !reflect.DeepEqual(actions, want) {
		t.Errorf("offer = %v, want %v", actions, want)
	}
	// The same for one service: its hash stands for what it replaces.
	hash := f.row("node-a/systemd/web.service").ObservedHash
	f.retire("node-a/systemd/web.service", "moved for good")
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": "service:node-a/systemd/web.service", "observed_hash": hash}}}, nil); status != http.StatusConflict {
		t.Errorf("declaring over a retirement nobody was shown = %d", status)
	}
}

// A declaration that is removed and signed again starts at version 1 again. What
// was offered before is refused all the same.
func TestAnOfferIsForOneStateOfTheLedgerOnly(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	const id = "service:node-a/systemd/web.service"
	f.units("node-a", running("web.service"), running("api.service"))
	f.containers("node-a")
	f.minutes(2)
	offer := func() (baseline, row string) {
		return f.ledger("").Baselines[0].Hash, f.row("node-a/systemd/web.service").ObservedHash
	}
	refused := func(when, baseline, row string) {
		t.Helper()
		before := string(mustJSON(t, f.store.ServiceLedger()))
		if status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": baseline}, nil); status != http.StatusConflict {
			t.Errorf("%s: the old baseline offer = %d", when, status)
		}
		if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": id, "observed_hash": row}}}, nil); status != http.StatusConflict {
			t.Errorf("%s: the old hash = %d", when, status)
		}
		if after := string(mustJSON(t, f.store.ServiceLedger())); after != before {
			t.Fatalf("%s: the ledger changed to %s", when, after)
		}
	}
	undeclare := func() {
		t.Helper()
		if status := f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": id}, nil); status != http.StatusOK {
			t.Fatalf("undeclare = %d", status)
		}
	}

	neverSigned, neverSignedRow := offer()
	f.sign("node-a/systemd/web.service")
	undeclare()
	refused("undeclared", neverSigned, neverSignedRow)
	if got := dig(f.wire("node-a/systemd/web.service"), "proposed", "replaces"); !reflect.DeepEqual(got, map[string]any{"state": "undeclared", "revision": 2.0}) {
		t.Errorf("replaces = %v", got)
	}

	f.sign("node-a/systemd/web.service")
	f.retire("node-a/systemd/web.service", "moved away")
	shown, shownRow := offer()
	undeclare()
	f.sign("node-a/systemd/web.service")
	f.retire("node-a/systemd/web.service", "another reason")
	refused("retired twice", shown, shownRow)
	if d, _ := f.declared("node-a/systemd/web.service"); d.State != store.ServiceRetired || d.Note != "another reason" || d.Version != 2 {
		t.Errorf("declaration = %+v", d)
	}
}

func TestARekeyCarriesOpenIncidents(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:80"), failed("job.service"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:81"), failed("job.service"), looseProcess("nc", "tcp/*:4444"))
	if got := f.minutes(3); len(got) != 3 {
		t.Fatalf("before the rekey: %q", got)
	}
	inc, _ := f.store.ActiveIncident("ledger.drift/node-a/systemd/web.service")
	if status := f.call(http.MethodPost, "/api/incidents/ack", map[string]string{"id": inc.ID}, nil); status != http.StatusOK {
		t.Fatalf("ack = %d", status)
	}
	before, _ := f.store.Incident(inc.ID)
	var out struct {
		Remapped map[string]string `json:"remapped"`
	}
	if status := f.call(http.MethodPost, "/api/nodes/rekey", map[string]string{"old_id": "node-a"}, &out); status != http.StatusOK {
		t.Fatalf("rekey = %d", status)
	}
	id := out.Remapped["node-a"]
	f.sent("nothing changed but the id", f.minutes(5))
	after, ok := f.store.ActiveIncident("ledger.drift/" + id + "/systemd/web.service")
	if !ok || after.ID != before.ID || after.NodeID != id || after.SubjectID != "service:"+id+"/systemd/web.service" ||
		after.State != store.IncidentStateAcknowledged || after.AckedBy != before.AckedBy || !after.OpenedAt.Equal(before.OpenedAt) || after.Notified != before.Notified {
		t.Fatalf("incident = %+v\nbefore %+v", after, before)
	}
	if got := f.active(); len(got) != 3 || strings.Contains(strings.Join(got, " "), "/node-a/") {
		t.Fatalf("incidents = %v", got)
	}
	f.restart()
	f.sent("after a restart", f.minutes(3))
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:80"), running("job.service"))
	if got := f.minutes(3); len(got) != 3 {
		t.Fatalf("their recoveries: %q", got)
	}
}

// A state file whose directory cannot be synced has the change: a restart reads
// it. The caller is told so, and the audit has it.
// A node that gets its new id during maintenance is still under maintenance.
func TestARekeyKeepsTheNodeUnderMaintenance(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"))
	f.containers("node-a")
	f.minutes(2)
	f.signBaseline("node-a")
	now := f.clock.now()
	window := store.MaintenanceWindow{ID: "mw_1", Name: "move", NodeIDs: []string{"node-b", "node-a"}, StartsAt: now, EndsAt: now.Add(2 * time.Hour), CreatedAt: now, UpdatedAt: now}
	if err := f.store.PutMaintenanceWindow(window, now); err != nil {
		t.Fatal(err)
	}
	f.units("node-a", listening("web.service", "tcp/*:80", "tcp/*:81"))
	f.sent("held", f.minutes(3))
	if len(f.active()) != 1 {
		t.Fatalf("incidents = %v", f.active())
	}
	var out struct {
		Remapped map[string]string `json:"remapped"`
	}
	if status := f.call(http.MethodPost, "/api/nodes/rekey", map[string]string{"old_id": "node-a"}, &out); status != http.StatusOK {
		t.Fatalf("rekey = %d", status)
	}
	f.sent("held under the new id", f.minutes(5))
	f.restart()
	f.sent("and after a restart", f.minutes(5))
	if got, _ := f.store.MaintenanceWindow("mw_1"); !slices.Equal(got.NodeIDs, []string{"node-b", out.Remapped["node-a"]}) {
		t.Errorf("window = %+v", got)
	}
	f.clock.advance(2 * time.Hour)
	if got := f.minutes(2); len(got) != 1 || !strings.HasPrefix(got[0], "exposure.unexpected: ") {
		t.Errorf("after the window: %q", got)
	}
}

func TestAChangeWithoutASyncedDirectoryIsAnsweredAsStored(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can open any directory")
	}
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("api.service"))
	f.containers("node-a")
	f.minutes(2)
	report := f.ledger("")
	hash := map[string]string{}
	for _, s := range report.Services {
		hash[s.Name] = s.ObservedHash
	}
	// The audit log is in the same directory and cannot be synced either. What
	// counts here is that the handler wrote to it.
	var logged bytes.Buffer
	f.srv.logger = log.New(&logged, "", 0)
	audits := func(action string) int {
		return strings.Count(logged.String(), fmt.Sprintf("audit: failed to record %q", action))
	}
	cookies, csrf := loginSession(t, f.handler)
	// The new file can be moved into place, and the directory cannot be opened.
	if err := os.Chmod(f.dir, 0o300); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(f.dir, 0o700) }()
	post := func(path string, body any) int {
		return doJSON(t, f.handler, http.MethodPost, path, string(mustJSON(t, body)), cookies, csrf).StatusCode
	}
	id := "service:node-a/systemd/web.service"
	if status := post("/api/services/declare", map[string]any{"items": []any{map[string]string{"id": id, "observed_hash": hash["web.service"]}}}); status != http.StatusOK {
		t.Errorf("declare = %d", status)
	}
	if status := post("/api/services/retire", map[string]string{"id": id}); status != http.StatusOK {
		t.Errorf("retire = %d", status)
	}
	if status := post("/api/services/undeclare", map[string]string{"id": id}); status != http.StatusOK {
		t.Errorf("undeclare = %d", status)
	}
	decodeOK(t, doJSON(t, f.handler, http.MethodGet, "/api/services", "", cookies, csrf), "services", &report)
	if status := post("/api/services/baseline", map[string]string{"node_id": "node-a", "hash": report.Baselines[0].Hash}); status != http.StatusOK {
		t.Errorf("baseline = %d", status)
	}
	if err := f.store.ReadyCheck(); err == nil {
		t.Error("the store does not say that its directory was not synced: the test proves nothing")
	}
	for action, want := range map[string]int{"service.declare": 3, "service.retire": 1, "service.undeclare": 1, "service.baseline.sign": 1} {
		if n := audits(action); n != want {
			t.Errorf("%s: %d audit events, want %d", action, n, want)
		}
	}
}

func TestANoteStaysOutOfTheAudit(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"))
	f.minutes(2)
	s := f.row("node-a/systemd/web.service")
	f.call(http.MethodPost, "/api/services/declare", map[string]any{"note": "marker-declare", "items": []any{map[string]string{"id": s.ID, "observed_hash": s.ObservedHash}}}, nil)
	f.retire("node-a/systemd/web.service", "marker-retire")
	if d, _ := f.declared("node-a/systemd/web.service"); d.Note != "marker-retire" {
		t.Fatalf("declaration = %+v", d)
	}
	raw, _ := json.Marshal(f.store.AuditEvents())
	if strings.Contains(string(raw), "marker-") {
		t.Error("the audit has the note")
	}
}

func TestWhyAServiceIsUnknownAndCannotBeSigned(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	web, shop := running("web.service"), composeService("shop", "web", "example/web:1", "active", "running", "tcp/127.0.0.1:8080")
	idle := running("idle.service")
	idle.labels["origin"], idle.enabled = "package", "static"
	job := unit("renew.service", "", "failed", "failed")
	job.labels["origin"], job.typ = "package", "oneshot"
	for _, id := range []string{"node-a", "node-b"} {
		f.units(id, web, idle)
		f.containers(id, shop)
	}
	f.minute()
	for _, id := range []string{"node-a", "node-b"} {
		f.sign(id+"/systemd/web.service", id+"/systemd/idle.service", id+"/compose/shop/web")
	}
	why := func(path string) string {
		s := f.wire(path)
		out := fmt.Sprint(s["balance"], " ", s["balance_reason"], " ", s["signable"], " ", s["signable_reason"])
		return strings.ReplaceAll(out, "<nil>", "-")
	}
	check := func(when string, want map[string]string) {
		t.Helper()
		for path, w := range want {
			if got := why(path); got != w {
				t.Errorf("%s: %s = %q, want %q", when, path, got, w)
			}
		}
	}
	check("signed", map[string]string{"node-a/systemd/web.service": "ok - true -"})
	f.silence("node-b")
	delete(f.lists, "node-a/containers")
	f.units("node-a", web, job)
	f.minutes(7)
	check("later", map[string]string{
		"node-b/systemd/web.service":   "unknown node_silent false node_silent",
		"node-a/compose/shop/web":      "unknown source_silent false source_silent",
		"node-a/systemd/idle.service":  "unknown not_listed_now false not_found",
		"node-a/systemd/renew.service": "undeclared - false packaged_job",
	})
	f.containers("node-a", composeService("shop", "web", "sha256:"+strings.Repeat("ab", 32), "active", "running", "tcp/127.0.0.1:8080"))
	f.units("node-a", withoutFact(web, "cut"))
	f.minutes(1)
	check("last", map[string]string{
		"node-a/compose/shop/web":    "unknown image_by_id true -",
		"node-a/systemd/web.service": "unknown listen_cut false listen_cut",
	})
	var out struct{ Totals map[string]int }
	f.call(http.MethodGet, "/api/services", nil, &out)
	if out.Totals["declared"] != 6 || out.Totals["declared_unknown"] != 6 {
		t.Errorf("totals = %v", out.Totals)
	}
	f.units("node-a")
	f.minutes(1)
	check("a list without any unit", map[string]string{"node-a/systemd/web.service": "unknown no_units_listed false not_found"})
}

// A service that starts with the machine can need minutes until it listens. That
// it lacks its port says nothing until then; that it has another one does.
func TestASlowStartIsNoDrift(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	up := func(since time.Time, ports ...string) observed {
		return with(listening("web.service", ports...), fmt.Sprintf(`{"active":"active","sub":"running","since":%q}`, since.UTC().Format(time.RFC3339)))
	}
	f.units("node-a", up(f.clock.now().Add(-time.Hour), "tcp/127.0.0.1:80", "tcp/127.0.0.1:81"))
	f.minute()
	f.sign("node-a/systemd/web.service")

	started := f.clock.now()
	f.units("node-a", up(started))
	f.sent("four minutes without its ports", f.minutes(4))
	f.balance("the row says what is there", "node-a/systemd/web.service", services.BalanceDrifted)
	f.units("node-a", up(started, "tcp/127.0.0.1:80", "tcp/127.0.0.1:81"))
	f.sent("then it listens", f.minutes(10))

	started = f.clock.now()
	f.units("node-a", up(started, "tcp/127.0.0.1:80"))
	f.sent("one port does not come back", f.minutes(5))
	f.sent("and stays away", f.minutes(2), "ledger.drift: web.service on name-node-a differs from its declaration")
	started = f.clock.now()
	f.units("node-a", up(started, "tcp/127.0.0.1:80"))
	f.sent("another restart ends nothing", f.minutes(8))
	f.units("node-a", up(started, "tcp/127.0.0.1:80", "tcp/127.0.0.1:81"))
	f.sent("it is back", f.minutes(2), "ledger.balanced: web.service on name-node-a matches its declaration again")

	f.units("node-a", up(f.clock.now(), "tcp/127.0.0.1:80", "tcp/127.0.0.1:82"))
	f.sent("another port right after the start", f.minutes(2), "ledger.drift: web.service on name-node-a differs from its declaration")
}

// The same slow start does not end what is told about a port: right after it, the
// port is not closed, it is not open yet.
func TestASlowStartClosesNoPort(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	up := func(name string, since time.Time, ports ...string) observed {
		return with(listening(name, ports...), fmt.Sprintf(`{"active":"active","sub":"running","since":%q}`, since.UTC().Format(time.RFC3339)))
	}
	old := f.clock.now().Add(-time.Hour)
	f.units("node-a", up("web.service", old))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")

	local := up("web.service", old, "tcp/127.0.0.1:81")
	f.units("node-a", local, up("new.service", old, "tcp/*:4444"))
	f.sent("two ports", f.minutes(2),
		"exposure.unexpected: new.service on name-node-a listens on an undeclared port",
		"ledger.drift: web.service on name-node-a differs from its declaration")
	started := f.clock.now()
	f.units("node-a", up("web.service", started), up("new.service", started))
	f.sent("both start again", f.minutes(4))
	f.units("node-a", up("web.service", started, "tcp/127.0.0.1:81"), up("new.service", started, "tcp/*:4444"))
	f.sent("and have their ports", f.minutes(3))

	for _, state := range []string{`{"active":"deactivating","sub":"stop-sigterm"}`, `{"active":"inactive","sub":"dead"}`} {
		f.units("node-a", up("web.service", started, "tcp/127.0.0.1:81"), with(running("new.service"), state))
		f.sent(state, f.minutes(1))
	}
	f.units("node-a", up("web.service", started, "tcp/127.0.0.1:81"), up("new.service", started, "tcp/*:4444"))
	f.sent("a stop that took two reports", f.minutes(3))

	started = f.clock.now()
	f.units("node-a", up("web.service", started), up("new.service", started))
	f.sent("started without them", f.minutes(5))
	f.sent("and they stay away", f.minutes(3),
		"exposure.closed: new.service on name-node-a no longer listens on an undeclared port",
		"ledger.balanced: web.service on name-node-a matches its declaration again")
}

// A machine that boots with a wrong clock corrects it while its services start.
// The start time that a unit reports is by the old clock then.
func TestASlowStartUnderAClockThatIsCorrected(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	up := func(since time.Time, ports ...string) observed {
		return with(listening("web.service", ports...), fmt.Sprintf(`{"active":"active","sub":"running","since":%q}`, since.UTC().Format(time.RFC3339)))
	}
	f.units("node-a", up(f.clock.now().Add(-time.Hour), "tcp/127.0.0.1:80"))
	f.minute()
	f.sign("node-a/systemd/web.service")

	started := f.clock.now().Add(-3 * time.Hour)
	f.units("node-a", up(started))
	f.sent("three hours off, and no port yet", f.minutes(4))
	f.units("node-a", up(started, "tcp/127.0.0.1:80"))
	f.sent("then it listens", f.minutes(3))

	f.units("node-a", up(started.Add(time.Minute)))
	f.sent("the port does not come back", f.minutes(8), "ledger.drift: web.service on name-node-a differs from its declaration")
}

// What is hours old when it arrives opens nothing, whether it comes from the
// collector that reported last or from the one it replaced.
func TestALateReportProvesNothing(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"))
	f.containers("node-a")
	f.minutes(2)
	f.signBaseline("node-a")
	f.minute()
	old := f.clock.now().Add(-time.Hour)
	delete(f.lists, "node-a/units")
	late := func(when, collector string, captured time.Duration, list ...observed) {
		t.Helper()
		b := f.batch("node-a", collector, list...)
		b.Hash, b.ObservedAt = "late", old.Add(captured)
		f.clock.advance(time.Minute)
		f.reportAll()
		f.deliver(b)
		f.sent(when, f.sweep())
	}
	intruder := looseProcess("nc", "tcp/*:4444")
	late("while the last report is valid", "services", 0, intruder)
	f.balance("the newer report stays", "node-a/systemd/web.service", services.BalanceOK)
	f.sent("the last report expires", f.minutes(7))

	late("the first one", "units", 2*time.Minute, intruder, failed("job.service"))
	if s := f.row("node-a/process/0/nc"); s.Signable || s.SignableReason != services.ReasonSourceSilent || s.Health != services.HealthUnknown {
		t.Errorf("a late report: %+v", s)
	}
	late("the second one, long after it was due", "units", 2*time.Minute+time.Second, intruder, failed("job.service"))
	f.balance("nothing is concluded", "node-a/systemd/web.service", services.BalanceUnknown)
	if len(f.active()) != 0 {
		t.Errorf("incidents = %v", f.active())
	}
}

// After the clock of a node was set back its reports count again from the second
// one on, long before the last one of the old clock has expired.
func TestReportsCountAgainAfterAClockWasSetBack(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	due := f.certExpiring("shop.example", 5*testDay)
	due.scheduled = "false"
	f.units("node-a", listening("web.service", "tcp/*:80"), failed("job.service"))
	f.containers("node-a")
	f.certs["node-a"] = []testCert{due}
	f.minutes(3)
	f.sign("node-a/systemd/web.service")
	f.minutes(2)
	open := f.active()
	if len(open) != 2 {
		t.Fatalf("incidents = %v", open)
	}

	f.skew = -time.Hour
	renewed := f.certExpiring("shop.example", 80*testDay)
	f.units("node-a", listening("web.service", "tcp/*:80"), running("job.service"))
	f.certs["node-a"] = []testCert{renewed}
	f.sent("one report", f.minute())
	if got := f.active(); !slices.Equal(got, open) {
		t.Errorf("one old capture changed the incidents: %v", got)
	}
	if got := f.minutes(3); len(got) != 2 || len(f.active()) != 0 {
		t.Errorf("the reports do not count again: %q, %v", got, f.active())
	}
	f.balance("signed", "node-a/systemd/web.service", services.BalanceOK)
	f.units("node-a", listening("web.service", "tcp/*:80"), failed("job.service"))
	f.sent("fails again", f.minutes(2), "service.failed: job.service on name-node-a failed")
}

// A report that cannot be told from a repeated one, and one that lacks a part,
// break a row and conclude nothing.
func TestAReportThatLacksSomethingBreaksARow(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	base, changed := listening("web.service", "tcp/*:80"), listening("web.service", "tcp/*:80", "tcp/*:81")
	f.units("node-a", base, running("job.service"))
	f.containers("node-a")
	f.minutes(2)
	f.signBaseline("node-a")
	f.minute()
	undated := func(when string, list ...observed) {
		t.Helper()
		b := f.batch("node-a", "units", list...)
		b.Hash = when
		delete(f.lists, "node-a/units")
		f.clock.advance(time.Minute)
		f.reportAll()
		f.deliver(b)
		f.sent(when, f.sweep())
	}
	f.units("node-a", changed, failed("job.service"))
	f.sent("once", f.minute())
	undated("without a capture time", changed, failed("job.service"))
	if s := f.row("node-a/systemd/web.service"); s.Balance != services.BalanceUnknown || s.BalanceReason != services.ReasonFieldMissing || s.Signable {
		t.Errorf("a report without a capture time: %s %s, signable %v", s.Balance, s.BalanceReason, s.Signable)
	}
	f.units("node-a", changed, failed("job.service"))
	f.sent("once again", f.minute())
	if got := f.minute(); len(got) != 2 {
		t.Fatalf("twice in a row: %q", got)
	}
	undated("it ends nothing", base, running("job.service"))
	f.units("node-a", base, running("job.service"))
	f.sent("nor does one report after it", f.minute())
	if got := f.minute(); len(got) != 2 {
		t.Fatalf("two do: %q", got)
	}

	empty := base
	empty.listen = `{}`
	f.units("node-a", empty, running("job.service"))
	f.sent("a listen fact without a list", f.minutes(4))
	if s := f.row("node-a/systemd/web.service"); s.Balance != services.BalanceUnknown || s.BalanceReason != services.ReasonFieldMissing || s.SignableReason != services.ReasonFieldMissing || s.Exposure != services.ExposureUnknown {
		t.Errorf("a listen fact without a list: %+v", s)
	}
}

// The data port that is open while a service is signed is shown and not signed.
func TestAPortThatOnlyOneReportHasIsNotSigned(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	port := 40000
	ftp := func() observed {
		port++
		return listening("ftp.service", "tcp/*:21", fmt.Sprintf("tcp/*:%d", port))
	}
	minute := func(when string, want ...string) {
		t.Helper()
		f.units("node-a", ftp(), running("web.service"))
		f.sent(when, f.minute(), want...)
	}
	f.containers("node-a")
	f.units("node-a", ftp(), running("web.service"))
	f.minute()
	minute("two reports")
	p := f.wire("node-a/systemd/ftp.service")["proposed"]
	if !reflect.DeepEqual(dig(p, "listen"), []any{"tcp/*:21"}) || !reflect.DeepEqual(dig(p, "seen_once"), []any{"tcp/*:40002"}) {
		t.Errorf("proposed = %v", p)
	}
	hash := f.row("node-a/systemd/ftp.service").ObservedHash
	minute("another data port")
	// The hash is still good: what it signs has not changed.
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": "service:node-a/systemd/ftp.service", "observed_hash": hash}}}, nil); status != http.StatusOK {
		t.Fatalf("declare = %d", status)
	}
	f.signBaseline("node-a")
	if d, _ := f.declared("node-a/systemd/ftp.service"); !slices.Equal(d.Snapshot.Listen, []string{"tcp/*:21"}) {
		t.Errorf("signed = %+v", d.Snapshot)
	}
	for range 5 {
		minute("other data ports")
	}
}

// Agents list the units of a user while they run, and they end with the session.
func TestAUserWhoLogsOutTakesNoServiceAway(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	user := func(uid, name string, ports ...string) observed {
		o := unit(name, "syncthing", "active", "running", ports...)
		o.path, o.labels = "systemd-user/"+uid+"/"+name, map[string]string{"supervisor": "systemd-user", "unit": name, "uid": uid, "exe": "syncthing"}
		return o
	}
	sync, bar, other := user("1000", "syncthing.service", "tcp/*:22000"), user("1000", "bar.service"), user("1001", "syncthing.service")
	f.units("node-a", running("web.service"), sync, bar, other)
	f.containers("node-a")
	f.minutes(2)
	f.signBaseline("node-a")
	f.minute()

	f.units("node-a", running("web.service"), other)
	f.sent("logged out", f.minutes(6))
	if s := f.row("node-a/systemd-user/1000/syncthing.service"); s.Balance != services.BalanceUnknown || s.BalanceReason != services.ReasonSessionEnded {
		t.Errorf("syncthing = %s %s", s.Balance, s.BalanceReason)
	}
	f.units("node-a", running("web.service"), sync, bar, other)
	f.sent("logged in again", f.minutes(3))
	f.units("node-a", running("web.service"), bar, other)
	f.sent("one unit is gone and the user is there", f.minutes(3), "ledger.drift: 1000/syncthing.service on name-node-a is gone")
}

// A service whose ports cannot be told yet is not signed: not alone, not with
// others and not in a baseline.
func TestAServiceThatStartsIsNotSigned(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	up := func(since time.Time, ports ...string) observed {
		return with(listening("web.service", ports...), fmt.Sprintf(`{"active":"active","sub":"running","since":%q}`, since.UTC().Format(time.RFC3339)))
	}
	f.containers("node-a")
	other := running("other.service")
	f.units("node-a", up(f.clock.now().Add(-time.Hour), "tcp/*:80"), other)
	f.minute()
	refused := func(when string) {
		t.Helper()
		s := f.wire("node-a/systemd/web.service")
		if s["signable"] != false || s["signable_reason"] != "starting" || s["proposed"] != nil {
			t.Errorf("%s: signable %v %v, proposed %v", when, s["signable"], s["signable_reason"], s["proposed"])
		}
		var out declareAnswer
		if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": "service:node-a/systemd/web.service"}}}, &out); status != http.StatusConflict || out.Error.Code != "starting" {
			t.Errorf("%s: declare = %d %+v", when, status, out)
		}
	}
	refused("one report")
	if b := f.ledger("").Baselines[0]; b.Hash != "" || b.Reason != services.ReasonStarting {
		t.Errorf("a baseline after one report: %+v", b)
	}
	leftOut := func(when string) {
		t.Helper()
		refused(when)
		if b := f.ledger("").Baselines[0]; b.Hash == "" || !slices.Equal(b.LeftOut, []services.LeftOut{{ID: "service:node-a/systemd/web.service", Reason: "starting"}}) {
			t.Errorf("%s: baseline = %+v", when, b)
		}
	}
	f.minutes(2)
	started := f.clock.now()
	f.units("node-a", with(listening("web.service"), `{"active":"deactivating","sub":"stop-sigterm"}`), other)
	f.minute()
	leftOut("on its way down")
	f.units("node-a", with(listening("web.service"), `{"active":"inactive","sub":"dead"}`), other)
	f.minute()
	f.units("node-a", up(started), other)
	f.minutes(2)
	leftOut("up without a port")
	f.units("node-a", up(started, "tcp/*:80"), other)
	f.minute()
	leftOut("a port that one report has")
	f.minute()
	f.signBaseline("node-a")
	if d, _ := f.declared("node-a/systemd/web.service"); !slices.Equal(d.Snapshot.Listen, []string{"tcp/*:80"}) {
		t.Errorf("signed = %+v", d.Snapshot)
	}
	f.sent("nothing to tell", f.minutes(4))

	// A service that never listens can be signed once it had the time to.
	f.units("node-a", up(started.Add(time.Hour), "tcp/*:80"), other, with(running("quiet.service"), fmt.Sprintf(`{"active":"active","sub":"running","since":%q}`, f.clock.now().UTC().Format(time.RFC3339))))
	f.minutes(3)
	if s := f.row("node-a/systemd/quiet.service"); s.Signable || s.SignableReason != services.ReasonStarting {
		t.Errorf("a quiet service after three minutes: %+v", s)
	}
	f.minutes(3)
	f.sign("node-a/systemd/quiet.service")
}

// A stop that takes two reports is still half of a restart, also for a service
// that should be gone. Nor does a silence or a cut list end that it runs.
func TestOnlyAStopEndsThatAServiceReturned(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("old.service"))
	f.minutes(2)
	f.sign("node-a/systemd/old.service")
	f.retire("node-a/systemd/old.service", "replaced")
	f.sent("it still runs", f.minutes(3), "ledger.drift: old.service on name-node-a runs although it is retired")
	for _, state := range []string{`{"active":"deactivating","sub":"stop-sigterm"}`, `{"active":"inactive","sub":"dead"}`} {
		f.units("node-a", running("web.service"), with(running("old.service"), state))
		f.sent(state, f.minute())
	}
	f.units("node-a", running("web.service"), running("old.service"))
	f.sent("it was a restart", f.minutes(3))
	f.units("node-a", many(500)...)
	f.sent("a cut list without it", f.minutes(4))
	f.silence("node-a")
	f.sent("a silence", f.minutes(15))
	f.units("node-a", running("web.service"), running("old.service"))
	f.sent("it still runs", f.minutes(4))
	f.units("node-a", running("web.service"), with(running("old.service"), `{"active":"inactive","sub":"dead"}`))
	f.sent("stopped", f.minutes(3), "ledger.balanced: old.service on name-node-a no longer runs")
}

// A node that withholds its services says nothing about them: its signed services
// are unknown, nothing on it can be signed, and no incident opens or ends.
func TestANodeThatWithholdsItsServicesProvesNothing(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	base := []observed{listening("web.service", "tcp/*:80"), running("api.service")}
	level := func(level string) {
		t.Helper()
		f.clock.advance(time.Second)
		if rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/hello", fmt.Sprintf(`{"node_id":"node-a","version":"0.4.0","level":%q}`, level), f.tokens["node-a"]); rec.Code != http.StatusOK {
			t.Fatalf("hello = %d %s", rec.Code, rec.Body)
		}
	}
	report := func(list ...observed) {
		f.units("node-a", list...)
		f.containers("node-a")
	}
	report(base...)
	f.minutes(2)
	f.signBaseline("node-a")
	f.minute()
	changed := []observed{listening("web.service", "tcp/*:80", "tcp/*:81"), unit("api.service", "other", "active", "running")}
	report(changed...)
	if got := f.minutes(2); len(got) != 2 {
		t.Fatalf("before: %q", got)
	}
	open := f.active()
	hash := f.row("node-a/systemd/web.service").ObservedHash

	level(model.AgentLevelPrivate)
	f.silence("node-a")
	f.sent("withheld", f.minutes(4))
	if got := f.active(); !slices.Equal(got, open) {
		t.Errorf("incidents = %v, were %v", got, open)
	}
	for _, path := range []string{"node-a/systemd/web.service", "node-a/systemd/api.service"} {
		if s := f.wire(path); s["balance"] != "unknown" || s["balance_reason"] != "withheld" || s["signable"] != false || s["signable_reason"] != "withheld" || s["proposed"] != nil {
			t.Errorf("%s = %v", path, s)
		}
	}
	var out declareAnswer
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": "service:node-a/systemd/web.service", "observed_hash": hash}}}, &out); status != http.StatusConflict || out.Error.Code != "withheld" {
		t.Errorf("declare = %d %+v", status, out)
	}
	if b := f.ledger("?node_id=node-a").Baselines[0]; b.Hash != "" || b.Reason != services.ReasonWithheld || b.SignedAt == nil {
		t.Errorf("baseline = %+v", b)
	}
	if status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": "x"}, &out); status != http.StatusConflict || out.Error.Code != "withheld" {
		t.Errorf("baseline = %d %+v", status, out.Error)
	}

	// The report from before does not count as the first of two.
	level(model.AgentLevelOpen)
	f.balance("nothing came yet", "node-a/systemd/web.service", services.BalanceUnknown)
	report(base...)
	f.sent("one report", f.minute())
	if s := f.row("node-a/systemd/web.service"); s.Signable || s.SignableReason != services.ReasonStarting {
		t.Errorf("after one report: signable %v %s", s.Signable, s.SignableReason)
	}
	if got := f.active(); !slices.Equal(got, open) {
		t.Errorf("one report ended an incident: %v", got)
	}
	if got := f.minute(); len(got) != 2 || len(f.active()) != 0 {
		t.Errorf("two reports: %q, %v", got, f.active())
	}
	level(model.AgentLevelPrivate)
	level(model.AgentLevelOpen)
	report(changed...)
	f.sent("one report after a short break", f.minute())
}
