package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/notify"
	"github.com/LatticeNet/lattice-server/internal/ratelimit"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// attentionFixture drives agent batches through the ingest routes and a fixed
// clock through the sweeps, and reads what was sent from the outbox. Each node
// keeps reporting what was last put into the fixture for it, as an agent does.
type attentionFixture struct {
	*servicesFixture
	srv    *Server
	graph  *graph.Store
	dir    string
	lists  map[string][]observed // by node and collector, "node-a/units"
	certs  map[string][]testCert
	guards map[string]*model.GuardNodeReality
	read   map[string]bool // deliveries already returned by sweep
	cipher secret.Cipher   // of the state; nil is none
	// shortCertFacts makes the facts of a certificate expire before its list.
	shortCertFacts bool
}

func newAttentionFixture(t *testing.T, nodeIDs ...string) *attentionFixture {
	t.Helper()
	clock := &testClock{}
	clock.set(time.Now().UTC().Truncate(time.Second))
	f := &attentionFixture{
		servicesFixture: &servicesFixture{t: t, clock: clock, tokens: map[string]string{}},
		dir:             t.TempDir(), lists: map[string][]observed{}, certs: map[string][]testCert{},
		guards: map[string]*model.GuardNodeReality{}, read: map[string]bool{},
	}
	f.open()
	t.Cleanup(func() { f.close() })
	addNotifyChannel(t, f.store, "nc-phone", "phone")
	for _, id := range nodeIDs {
		f.tokens[id] = enrollNamedNodeToken(t, f.handler, f.cookies, f.csrf, id, "name-"+id)
	}
	return f
}

func (f *attentionFixture) open() {
	f.t.Helper()
	st, err := store.OpenWithCipher(filepath.Join(f.dir, "state.json"), f.cipher)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := st.EnableRuntimeBoltHotStore(filepath.Join(f.dir, "state-hot.db")); err != nil {
		f.t.Fatal(err)
	}
	gs, err := graph.Open(filepath.Join(f.dir, "graph.db"), f.clock.now)
	if err != nil {
		f.t.Fatal(err)
	}
	srv, err := New(Options{Store: st, GraphStore: gs, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Now: f.clock.now})
	if err != nil {
		f.t.Fatal(err)
	}
	srv.agentLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	srv.loginLimiter = ratelimit.New(ratelimit.Config{Rate: 1e6, Burst: 1e6})
	srv.notifySend = func(context.Context, model.NotifyChannel, notify.Message) error { return nil }
	f.store, f.graph, f.srv, f.handler = st, gs, srv, srv.Handler()
	f.cookies, f.csrf = loginSession(f.t, f.handler)
}

func (f *attentionFixture) close() {
	_ = f.graph.Close()
	_ = f.store.Close()
}

func (f *attentionFixture) restart() {
	f.t.Helper()
	f.close()
	f.open()
}

func (f *attentionFixture) units(nodeID string, list ...observed) {
	f.lists[nodeID+"/units"] = append([]observed{}, list...)
}

func (f *attentionFixture) containers(nodeID string, list ...observed) {
	f.lists[nodeID+"/containers"] = append([]observed{}, list...)
}

func (f *attentionFixture) silence(nodeID string) {
	delete(f.lists, nodeID+"/units")
	delete(f.lists, nodeID+"/containers")
	delete(f.certs, nodeID)
	delete(f.guards, nodeID)
}

// testCert is one lineage as the certificate collector reports it.
type testCert struct {
	manager, name string
	notBefore     time.Time
	notAfter      time.Time
	scheduled     string   // JSON, empty when the agent cannot tell
	consumers     string   // JSON of tls.consumers, which agents no longer send
	servedBy      []string // service ids after "service:<node>/"
	unreadable    bool     // its file gave no tls.cert
	at, within    string   // of the handshakes, from an agent that sends them
}

// postCerts returns the hash of the batch, which is all an agent sends while
// nothing changes.
func (f *attentionFixture) postCerts(nodeID string) (hash string) {
	b := model.FactBatch{NodeID: nodeID, Collector: "certs", Schema: model.GraphSchemaV1, TTLSec: 3600}
	for _, c := range f.certs[nodeID] {
		id := "cert:" + nodeID + "/lineage/" + c.manager + "/" + c.name
		renewal := fmt.Sprintf(`{"manager":%q}`, c.manager)
		if c.scheduled != "" {
			renewal = fmt.Sprintf(`{"manager":%q,"scheduled":%s}`, c.manager, c.scheduled)
		}
		b.Entities = append(b.Entities, model.GraphEntity{ID: id, Kind: "cert", Name: c.name, Labels: map[string]string{"manager": c.manager}})
		if !c.unreadable {
			b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "tls.cert", Value: mustJSON(f.t, map[string]any{
				"subject_cn": c.name, "dns_names": []string{c.name, "www." + c.name}, "not_before": c.notBefore, "not_after": c.notAfter,
			})})
		}
		b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "tls.renewal", Value: json.RawMessage(renewal)})
		if c.consumers != "" {
			b.Facts = append(b.Facts, model.GraphFact{Entity: id, Key: "tls.consumers", Value: json.RawMessage(c.consumers)})
		}
		for _, from := range c.servedBy {
			attrs := map[string]string{"how": "handshake", "current": "true"}
			if c.at != "" {
				attrs["at"], attrs["within_s"] = c.at, c.within
			}
			b.Edges = append(b.Edges, model.GraphEdge{From: "service:" + nodeID + "/" + from, To: id, Rel: "secured_by", Attrs: attrs})
		}
	}
	if f.shortCertFacts {
		for i := range b.Facts {
			b.Facts[i].TTLSec = 60
		}
	}
	return f.post(b)
}

func (f *attentionFixture) reportAll() {
	f.t.Helper()
	for key, list := range f.lists {
		nodeID, collector, _ := strings.Cut(key, "/")
		f.report(nodeID, collector, list...)
	}
	for nodeID := range f.certs {
		f.postCerts(nodeID)
	}
	for nodeID, reality := range f.guards {
		reality.NodeID, reality.CollectedAt = nodeID, f.clock.now()
		body := string(mustJSON(f.t, map[string]any{"node_id": nodeID, "reality": reality}))
		if rec := doAgentRaw(f.t, f.handler, http.MethodPost, "/api/agent/guard-reality", body, f.tokens[nodeID]); rec.Code != http.StatusOK {
			f.t.Fatalf("guard reality of %s = %d %s", nodeID, rec.Code, rec.Body)
		}
	}
}

// sweep evaluates at the current instant and returns the messages it sent.
func (f *attentionFixture) sweep() []string {
	f.t.Helper()
	f.srv.evaluateAttention(f.clock.now())
	f.srv.evaluateIncidents(f.clock.now())
	out := []string{}
	for _, d := range f.store.NotifyDeliveries(store.NotifyDeliveryFilter{}) {
		if f.read[d.ID] || d.Unsent() {
			continue
		}
		f.read[d.ID] = true
		out = append(out, d.EventType+": "+d.Title)
	}
	slices.Sort(out)
	return out
}

// minute lets one minute pass in which every node reports, and evaluates.
func (f *attentionFixture) minute() []string {
	f.t.Helper()
	f.clock.advance(time.Minute)
	f.reportAll()
	return f.sweep()
}

func (f *attentionFixture) minutes(n int) []string {
	f.t.Helper()
	out := []string{}
	for range n {
		out = append(out, f.minute()...)
	}
	return out
}

func (f *attentionFixture) sent(when string, got []string, want ...string) {
	f.t.Helper()
	if !slices.Equal(got, append([]string{}, want...)) {
		f.t.Fatalf("%s: sent %q, want %q", when, got, want)
	}
}

func (f *attentionFixture) incidents(query string) []incidentView {
	f.t.Helper()
	f.cookies, f.csrf = loginSession(f.t, f.handler)
	var out incidentListResponse
	f.get("/api/incidents"+query, &out)
	return out.Incidents
}

func (f *attentionFixture) active() []string {
	out := []string{}
	for _, inc := range f.store.ActiveIncidents() {
		out = append(out, inc.Key)
	}
	slices.Sort(out)
	return out
}

func with(o observed, state string) observed {
	o.state = state
	return o
}

func looping(name string, restarts int) observed {
	return with(unit(name, "worker", "", ""), fmt.Sprintf(`{"active":"activating","sub":"auto-restart","result":"exit-code","restarts":%d}`, restarts))
}

func failed(name string) observed {
	return with(unit(name, "worker", "", ""), `{"active":"failed","sub":"failed","result":"exit-code"}`)
}

func running(name string) observed { return unit(name, "worker", "active", "running") }

func disabledUnit(name, active, sub string) observed {
	o := unit(name, "worker", active, sub)
	o.enabled = "disabled"
	return o
}

func TestTwoFailedUnitsAreTwoIncidentsAndOneMessage(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	f.units("node-a", failed("backup.service"), failed("worker.service"), running("web.service"), failed("systemd-resolved.service"))
	f.units("node-b", running("web.service"))
	f.sent("after one scan", f.minute())
	f.sent("after two scans", f.minute(), "service.failed: 2 services failed")
	f.sent("the same again", f.minutes(5))
	if got := f.active(); !slices.Equal(got, []string{"service.failed/node-a/systemd/backup.service", "service.failed/node-a/systemd/worker.service"}) {
		t.Fatalf("incidents = %v", got)
	}
	inc := f.incidents("?state=open")[0]
	if inc.SubjectKind != "service" || !strings.HasPrefix(inc.SubjectID, "service:node-a/systemd/") || inc.Advice != "unit_failed" ||
		inc.Result != "exit-code" || inc.Severity != "warning" || inc.Affects == nil || inc.Affects.Status != "unknown" || inc.Affects.Items == nil {
		t.Fatalf("incident = %+v", inc)
	}

	// Plumbing that failed is counted where the services are listed.
	if totals := f.list("").Totals; totals.SystemFailed != 1 || totals.Failed != 2 {
		t.Fatalf("totals = %+v", totals)
	}

	f.units("node-a", running("backup.service"), failed("worker.service"), running("web.service"))
	f.sent("one scan of a repaired unit", f.minute())
	f.sent("two scans of it", f.minute(), "service.fixed: backup.service on name-node-a is running again")
	f.sent("nothing further", f.minutes(3))
}

func TestOneScanEvaluatedTwiceIsStillOneScan(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("backup.service"))
	f.sent("first evaluation", f.minute())
	f.clock.advance(time.Minute) // the agent sent nothing in between
	f.sent("second evaluation of the same scan", f.sweep())
	f.sent("a second scan", f.minute(), "service.failed: backup.service on name-node-a failed")
}

// An evaluation that comes less often than twice for each report would miss some
// as a rule, and what it counts would start again and again.
func TestEvaluationsOutnumberReports(t *testing.T) {
	if 2*nodeLivenessSweepInterval > servicesReportedEvery {
		t.Errorf("a sweep every %s for reports every %s", nodeLivenessSweepInterval, servicesReportedEvery)
	}
	if attentionEvery >= nodeLivenessSweepInterval {
		t.Errorf("a sweep every %s evaluates at most every %s", nodeLivenessSweepInterval, attentionEvery)
	}
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("backup.service"))
	for range 2 {
		f.clock.advance(servicesReportedEvery)
		f.reportAll()
		for range 3 {
			f.srv.sweepNodeLiveness(f.clock.now(), store.NodeStatusCauseLivenessSweep)
			f.clock.advance(nodeLivenessSweepInterval)
		}
		f.clock.advance(-servicesReportedEvery)
	}
	if got := f.active(); len(got) != 1 {
		t.Fatalf("two reports and six sweeps: %v", got)
	}
}

func TestStaleEvidenceOpensAndResolvesNothing(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	f.units("node-a", failed("backup.service"))
	f.containers("node-a", composeService("shop", "web", "example/web", "failed", "dead"))
	f.units("node-b", failed("late.service"))
	f.sent("one scan each", f.minute())
	silent := f.lists["node-b/units"]
	f.silence("node-b")
	f.sent("the node that still reports", f.minute(), "service.failed: 2 services failed")

	f.silence("node-a")
	f.sent("silence", f.minutes(12))
	if got := f.active(); len(got) != 2 {
		t.Fatalf("a silent node changed the incidents: %v", got)
	}

	// Docker stops answering while systemd still does.
	f.units("node-a", running("backup.service"))
	f.lists["node-b/units"] = silent
	f.sent("back", f.minutes(2),
		"service.failed: late.service on name-node-b failed", "service.fixed: backup.service on name-node-a is running again")
	if got := f.active(); !slices.Equal(got, []string{"service.failed/node-a/compose/shop/web", "service.failed/node-b/systemd/late.service"}) {
		t.Fatalf("incidents = %v", got)
	}
}

func TestARestartSendsNothingTwice(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("backup.service"), looping("worker.service", 7))
	f.certs["node-a"] = []testCert{{manager: "certbot", name: "shop.example", notBefore: f.clock.now().Add(-85 * 24 * time.Hour),
		notAfter: f.clock.now().Add(5*24*time.Hour + time.Hour), servedBy: []string{"systemd/nginx.service"}}}
	first := f.minutes(2)
	if len(first) != 3 {
		t.Fatalf("before the restart: %q", first)
	}
	f.restart()
	f.sent("after a restart", f.minutes(4))
	f.restart()
	f.units("node-a", running("backup.service"), running("worker.service"))
	f.sent("repaired after a restart", f.minutes(2), "service.fixed: backup.service on name-node-a is running again")
	f.restart()
	f.sent("a loop has to stay quiet for a while, a restart included", f.minutes(15))
	f.sent("then it is over", f.minutes(2), "service.stable: worker.service on name-node-a stopped restarting")
}

func TestARetiredServiceClosesItsIncident(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("gone.service"), failed("off.service"), failed("kept.service"))
	f.containers("node-a", composeService("shop", "web", "example/web", "failed", "dead"))
	f.sent("open", f.minutes(2), "service.failed: 4 services failed")

	// A list the agent cut proves nothing about what is missing from it.
	cut := []observed{failed("kept.service"), failed("off.service")}
	for i := range 498 {
		cut = append(cut, running(fmt.Sprintf("job-%03d.service", i)))
	}
	f.units("node-a", cut...)
	f.sent("a cut list", f.minutes(2))

	f.units("node-a", disabledUnit("off.service", "failed", "failed"), failed("kept.service"))
	f.containers("node-a")
	f.sent("disabled and gone", f.minute(), "service.fixed: 3 services retired")
	if got := f.active(); !slices.Equal(got, []string{"service.failed/node-a/systemd/kept.service"}) {
		t.Fatalf("incidents = %v", got)
	}
	for _, inc := range f.incidents("?state=resolved") {
		if !inc.Retired || !strings.HasSuffix(inc.RecoveryTitle, "is retired") {
			t.Errorf("%s: retired=%v %q", inc.Key, inc.Retired, inc.RecoveryTitle)
		}
	}
	f.sent("nothing further", f.minutes(3))
}

func TestADisabledMaskedRuntimeOrPlumbingUnitThatFailsIsSilent(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	masked := disabledUnit("masked.service", "failed", "failed")
	masked.enabled = "masked"
	transient := failed("run-u12.service")
	transient.labels["origin"] = "runtime"
	f.units("node-a", disabledUnit("off.service", "failed", "failed"), masked, transient, failed("apt-daily.service"), looping("cron.service", 40))
	f.sent("nothing to say", f.minutes(4))
	if got := f.active(); len(got) != 0 {
		t.Fatalf("incidents = %v", got)
	}
}

func TestAServiceHasOneIncidentWhileItChangesHowItFails(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("a.service"), looping("b.service", 5))
	f.sent("open", f.minutes(2),
		"service.crash_loop: b.service on name-node-a keeps restarting", "service.failed: a.service on name-node-a failed")
	f.units("node-a", looping("a.service", 9), failed("b.service"))
	f.sent("the other way round", f.minutes(4))
	if got := f.active(); !slices.Equal(got, []string{"service.crash_loop/node-a/systemd/b.service", "service.failed/node-a/systemd/a.service"}) {
		t.Fatalf("incidents = %v", got)
	}
	for _, inc := range f.incidents("?state=open") {
		want := map[string]string{EventServiceFailed: "crash_loop", EventServiceCrashLoop: "unit_failed"}[inc.Kind]
		if inc.Advice != want || (want == "crash_loop") != strings.HasSuffix(inc.Title, "keeps restarting") {
			t.Errorf("%s: advice %q title %q", inc.Key, inc.Advice, inc.Title)
		}
	}
}

func TestRestartsCountOnlyWhenProven(t *testing.T) {
	up := func(restarts int) observed {
		return with(running("worker.service"), fmt.Sprintf(`{"active":"active","sub":"running","restarts":%d}`, restarts))
	}
	for _, tc := range []struct {
		name    string
		counts  []int
		minutes int // between two scans
		loops   bool
	}{
		{"three in three minutes", []int{0, 1, 2, 3}, 1, true},
		{"two", []int{0, 1, 2, 2}, 1, false},
		{"three in twenty-four minutes", []int{0, 1, 2, 3}, 8, false},
		{"history from before the first scan", []int{40, 40, 40, 40}, 1, false},
		{"one step of a rounded count", []int{100, 100, 110, 110}, 1, false},
		{"two steps of a rounded count", []int{100, 100, 120, 120}, 1, true},
		{"a counter that was reset", []int{90, 0, 1, 2}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttentionFixture(t, "node-a")
			var got []string
			for _, count := range tc.counts {
				f.units("node-a", up(count))
				got = append(got, f.minutes(tc.minutes)...)
			}
			if tc.loops != (len(got) == 1) || len(got) > 1 {
				t.Fatalf("sent %q", got)
			}
		})
	}
}

func TestAJobThatFailsOnEveryRunIsNotFixedByStarting(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("sync.service"))
	f.sent("open", f.minutes(2), "service.failed: sync.service on name-node-a failed")
	starting := with(running("sync.service"), `{"active":"activating","sub":"start"}`)
	for range 3 {
		f.units("node-a", starting)
		f.sent("it runs again", f.minutes(3))
		f.units("node-a", failed("sync.service"))
		f.sent("and fails again", f.minutes(3))
	}
	f.units("node-a", with(running("sync.service"), `{"active":"inactive","sub":"dead"}`))
	f.sent("a run that worked", f.minutes(2), "service.fixed: sync.service on name-node-a is stopped and no longer failing")
}

// Agents leave a packaged one-shot unit out of the list once it ended well.
func TestAPackagedJobThatWorksAgainIsFixedNotRetired(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	job := failed("report.service")
	job.labels["origin"], job.enabled, job.typ = "package", "static", "oneshot"
	f.units("node-a", job, running("web.service"))
	f.sent("open", f.minutes(2), "service.failed: report.service on name-node-a failed")
	f.units("node-a", running("web.service"))
	f.sent("the next run worked", f.minutes(3), "service.fixed: report.service on name-node-a is no longer failed")
	if inc, _ := f.store.LatestIncident("service.failed/node-a/systemd/report.service"); inc.Retired {
		t.Fatalf("incident = %+v", inc)
	}
}

func TestTheSingBoxCoreKeepsItsOwnIncident(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	core := failed("sing-box.service")
	f.units("node-a", core)
	probe := func(running bool, active string) {
		f.srv.noteSingBoxLiveness("node-a", &model.SingBoxRuntime{Running: running, ActiveState: active, ProbedAt: f.clock.now()})
	}
	step := func(n int) []string {
		got := []string{}
		for range n {
			probe(false, "failed")
			got = append(got, f.minute()...)
		}
		return got
	}
	f.sent("the probe pages, the unit does not", step(5), "service.down: sing-box down on name-node-a")
	if inc := f.incidents("?state=open"); len(inc) != 1 || inc[0].SubjectID != "service:node-a/systemd/sing-box.service" || inc[0].Affects.Status != "named" {
		t.Fatalf("incidents = %+v", inc)
	}

	// Disabled on purpose: over, and it stays over although the probe says down.
	f.units("node-a", disabledUnit("sing-box.service", "inactive", "dead"))
	f.sent("retired", step(1), "service.recovered: sing-box on name-node-a is retired")
	f.sent("still down", step(5))
	f.restart()
	f.sent("after a restart", step(3))
	f.units("node-a")
	f.sent("uninstalled", step(3))

	// Set up again and broken: a new problem.
	f.units("node-a", failed("sing-box.service"))
	f.sent("enabled again", step(4), "service.down: sing-box down on name-node-a")
}

func TestACoreSwitchedOffBeforeItsPageIsNeverPaged(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	probe := func(running bool) {
		f.srv.noteSingBoxLiveness("node-a", &model.SingBoxRuntime{Running: running, ActiveState: "inactive", ProbedAt: f.clock.now()})
	}
	f.units("node-a", unit("sing-box.service", "sing-box", "active", "running"))
	probe(true)
	f.minutes(1)
	f.units("node-a", disabledUnit("sing-box.service", "inactive", "dead"))
	for range 6 {
		probe(false)
		f.srv.evaluateIncidents(f.clock.now()) // this sweep runs more often than the evaluation
		f.sent("switched off", f.minute())
	}
}

// Three service.down incidents had been open for a month for cores that were
// removed. Such a record was written by a server without subjects.
func TestAnOldServiceDownOfARemovedCoreIsClosed(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	monthAgo := f.clock.now().Add(-30 * 24 * time.Hour)
	for _, id := range []string{"node-a", "node-b"} {
		if _, _, err := f.store.UpsertSingBoxLiveness(store.SingBoxLiveness{NodeID: id, State: serviceStateDown,
			ProblemSince: monthAgo, NotifiedDownAt: monthAgo, ReceivedAt: f.clock.now()}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.PutIncidents(store.Incident{ID: "inc-" + id, Key: "service.down/" + id, Kind: EventServiceDown, Severity: "critical",
			NodeID: id, Subject: "name-" + id, State: store.IncidentStateAcknowledged, OpenedAt: monthAgo, Notified: store.IncidentNotifiedOpen, NotifiedAt: monthAgo}); err != nil {
			t.Fatal(err)
		}
	}
	f.units("node-a", running("web.service"))
	// node-b runs its core under another name, and that one is only stopped.
	f.units("node-b", unit("sing-box-edge.service", "sing-box", "inactive", "dead"))
	f.sent("removed", f.minutes(2), "service.recovered: sing-box on name-node-a is retired")
	if got := f.active(); !slices.Equal(got, []string{"service.down/node-b"}) {
		t.Fatalf("incidents = %v", got)
	}
	f.restart()
	f.sent("after a restart", f.minutes(3))
}

func TestWhatDependsOnAServiceIsNamed(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	front := unit("nginx.service", "nginx", "active", "running", "tcp/0.0.0.0:443")
	front.links = []model.GraphEdge{{Rel: "proxies_to", To: "systemd/web.service", Attrs: map[string]string{"server_name": "git.example"}}}
	web := failed("web.service")
	web.links = []model.GraphEdge{{Rel: "connects_to", To: "systemd/ssh.service", Attrs: map[string]string{"target_port": "22"}}} // says nothing about a failure
	f.units("node-a", front, web, failed("ssh.service"))
	f.minutes(2)
	byName := func() map[string]string {
		out := map[string]string{}
		for _, inc := range f.incidents("?state=open") {
			names := []string{inc.Affects.Status}
			for _, item := range inc.Affects.Items {
				names = append(names, item.Kind+" "+item.Name+" "+item.ID)
			}
			out[strings.TrimPrefix(inc.SubjectID, "service:node-a/systemd/")] = strings.Join(names, "|")
			if inc.Affects.Status == "named" && !strings.Contains(inc.Detail, "Affects: "+inc.Affects.Items[0].Name) {
				t.Errorf("detail does not say it: %q", inc.Detail)
			}
		}
		return out
	}
	got := byName()
	if got["web.service"] != "named|hostname git.example service:node-a/systemd/nginx.service" || got["ssh.service"] != "named|capability SSH login sshd" {
		t.Fatalf("affects = %v", got)
	}

	// The front itself dies: its hostnames, and the names on its certificate.
	dead := failed("nginx.service")
	dead.links = front.links
	f.units("node-a", dead, running("web.service"))
	f.certs["node-a"] = []testCert{{manager: "caddy", name: "shop.example", notBefore: f.clock.now().Add(-time.Hour), notAfter: f.clock.now().Add(89 * 24 * time.Hour),
		servedBy: []string{"systemd/nginx.service"}}}
	f.minutes(2)
	cert := "cert:node-a/lineage/caddy/shop.example"
	if want := "named|hostname git.example service:node-a/systemd/nginx.service|hostname shop.example " + cert + "|hostname www.shop.example " + cert; byName()["nginx.service"] != want {
		t.Fatalf("affects = %v", byName())
	}
	// What serves a certificate is not a link of the service list: it comes from
	// another collector and has another age.
	if links := serviceNamed(t, f.list(""), "nginx.service").Links; len(links) != 1 || links[0].Rel != "proxies_to" {
		t.Fatalf("links = %+v", links)
	}
}

func TestCertificateRules(t *testing.T) {
	const day = 24 * time.Hour
	nginx := []string{"systemd/nginx.service"}
	for _, tc := range []struct {
		name          string
		left          time.Duration
		life          time.Duration // 90 days when zero
		manager       string
		scheduled     string
		certbotFailed bool
		noUse         bool   // no service was seen using it
		advice        string // empty: no certificate incident
		silent        bool   // a failed certbot is no message either
		critical      bool
	}{
		{name: "healthy", left: 60 * day, certbotFailed: false},
		{name: "certbot failed, not due", left: 30*day + time.Hour, certbotFailed: true},
		{name: "certbot failed, due", left: 30*day - time.Hour, certbotFailed: true, advice: "renewal_failed"},
		{name: "not scheduled, due", left: 30*day - time.Hour, scheduled: "false", advice: "renewal_not_scheduled"},
		{name: "scheduled, due", left: 30*day - time.Hour, scheduled: "true"},
		{name: "cannot tell, within the grace", left: 27*day + time.Hour},
		{name: "cannot tell, past the grace", left: 27*day - time.Hour, advice: "renewal_overdue"},
		{name: "scheduled, past the grace", left: 27*day - time.Hour, scheduled: "true", advice: "renewal_overdue"},
		{name: "a third of a short lifetime", left: 14*day + time.Hour, life: 42 * day, scheduled: "false"},
		{name: "below a third of a short lifetime", left: 14*day - time.Hour, life: 42 * day, scheduled: "false", advice: "renewal_not_scheduled"},
		{name: "a long lifetime, above 30 days", left: 30*day + time.Hour, life: 365 * day, scheduled: "false"},
		{name: "a long lifetime, below 30 days", left: 30*day - time.Hour, life: 365 * day, scheduled: "false", advice: "renewal_not_scheduled"},
		{name: "a failed certbot is not acme.sh", left: 28 * day, manager: "acme.sh", certbotFailed: true},
		{name: "just above five days", left: 5*day + time.Hour, advice: "renewal_overdue"},
		{name: "below five days", left: 5*day - time.Hour, advice: "renewal_overdue", critical: true},
		{name: "expired", left: -2 * day, advice: "renewal_overdue", critical: true},
		{name: "no use seen, scheduled, within the grace", left: 28 * day, scheduled: "true", noUse: true},
		{name: "no use seen, scheduled, past the grace", left: 10 * day, scheduled: "true", noUse: true, advice: "renewal_overdue"},
		{name: "no use seen, scheduled, certbot failed", left: 28 * day, scheduled: "true", noUse: true, certbotFailed: true, advice: "renewal_failed"},
		{name: "no use seen, scheduled, below five days", left: 4 * day, scheduled: "true", noUse: true, advice: "renewal_overdue"},
		{name: "no use seen, scheduled, expired", left: -10 * day, scheduled: "true", noUse: true, advice: "renewal_overdue"},
		{name: "no use seen, cannot tell the schedule", left: 10 * day, noUse: true},
		{name: "no use seen, cannot tell the schedule, certbot failed", left: 10 * day, noUse: true, certbotFailed: true, silent: true},
		{name: "no use seen, not scheduled", left: 10 * day, scheduled: "false", noUse: true, certbotFailed: true, silent: true},
		{name: "no use seen, not scheduled, expired", left: -10 * day, scheduled: "false", noUse: true, certbotFailed: true, silent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttentionFixture(t, "node-a")
			certbot := with(running("certbot.service"), `{"active":"inactive","sub":"dead"}`)
			if tc.certbotFailed {
				certbot = failed("certbot.service")
			}
			f.units("node-a", certbot, unit("nginx.service", "nginx", "active", "running"))
			life := tc.life
			if life == 0 {
				life = 90 * day
			}
			c := testCert{manager: tc.manager, name: "shop.example", scheduled: tc.scheduled, notAfter: f.clock.now().Add(tc.left)}
			if c.manager == "" {
				c.manager = "certbot"
			}
			c.notBefore = c.notAfter.Add(-life)
			if !tc.noUse {
				c.servedBy = nginx
			}
			f.certs["node-a"] = []testCert{c}
			got := f.minutes(3)
			var certs, units []incidentView
			for _, inc := range f.incidents("?state=open") {
				if inc.Kind == EventCertRenewalFailing {
					certs = append(certs, inc)
				} else {
					units = append(units, inc)
				}
			}
			if (tc.advice != "") != (len(certs) == 1) {
				t.Fatalf("incidents %+v, sent %q", certs, got)
			}
			// certbot's own failure is a message only when no certificate says it.
			if want := tc.certbotFailed && tc.advice == "" && !tc.silent; want != (len(units) == 1) {
				t.Fatalf("unit incidents = %+v", units)
			}
			if len(got) != len(certs)+len(units) {
				t.Fatalf("sent %q", got)
			}
			if tc.advice == "" {
				return
			}
			inc := certs[0]
			wantAffects := "named"
			if tc.noUse {
				wantAffects = "unknown"
			}
			if inc.Advice != tc.advice || (inc.Severity == "critical") != tc.critical || inc.Affects.Status != wantAffects ||
				inc.SubjectKind != "certificate" || inc.DaysLeft == nil || inc.SubjectID != "cert:node-a/lineage/"+c.manager+"/shop.example" {
				t.Fatalf("incident = %+v affects %+v", inc, inc.Affects)
			}
			if wantAffects == "named" && (len(inc.Affects.Items) != 3 || inc.Affects.Items[0].Name != "shop.example" || inc.Affects.Items[2].Name != "nginx.service") {
				t.Fatalf("affects = %+v", inc.Affects)
			}
		})
	}
}

func TestACertificateBecomesCriticalOnceAlsoWhenAcknowledged(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	expiry := f.clock.now().Add(5*24*time.Hour + 10*time.Minute)
	cert := testCert{manager: "certbot", name: "shop.example", notBefore: expiry.Add(-90 * 24 * time.Hour), notAfter: expiry, servedBy: []string{"systemd/nginx.service"}}
	f.units("node-a", failed("certbot.service"), running("nginx.service"))
	f.certs["node-a"] = []testCert{cert}
	f.sent("one message for certbot and the certificate", f.minutes(2),
		"cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 5 days left")
	inc := f.incidents("?state=open")[0]
	f.act("ack", inc.ID)
	f.sent("acknowledged", f.minutes(5))
	f.sent("below five days", f.minutes(5), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 4 days left")
	if row := f.store.NotifyDeliveries(store.NotifyDeliveryFilter{EventType: EventCertRenewalFailing})[0]; !row.Critical {
		t.Fatalf("the second message is not critical: %+v", row)
	}
	f.sent("once", f.minutes(60))
	if got, _ := f.store.Incident(inc.ID); got.State != store.IncidentStateAcknowledged || got.Severity != "critical" || *got.DaysLeft != 4 {
		t.Fatalf("incident = %+v", got)
	}

	// certbot works again, which is not yet a new certificate.
	f.units("node-a", running("certbot.service"), running("nginx.service"))
	f.sent("no false recovery", f.minutes(3))
	cert.notBefore, cert.notAfter = f.clock.now(), f.clock.now().Add(90*24*time.Hour)
	f.certs["node-a"] = []testCert{cert}
	f.sent("renewed", f.minutes(3), "cert.renewed: Certificate shop.example on name-node-a is renewed")
}

func TestARepairedRenewerIsNotYetARenewedCertificate(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	expiry := f.clock.now().Add(29 * 24 * time.Hour)
	f.certs["node-a"] = []testCert{{manager: "certbot", name: "shop.example", notBefore: expiry.Add(-90 * 24 * time.Hour), notAfter: expiry, scheduled: "true", servedBy: []string{"systemd/nginx.service"}}}
	f.units("node-a", failed("certbot.service"), running("nginx.service"))
	f.sent("open", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 28 days left")
	f.units("node-a", with(running("certbot.service"), `{"active":"inactive","sub":"dead"}`), running("nginx.service"))
	f.sent("certbot works, the file is the same", f.minutes(5))
	if got := f.active(); len(got) != 1 {
		t.Fatalf("incidents = %v", got)
	}
}

func TestACriticalCertificatePassesQuietHours(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	at := f.clock.now()
	quiet := store.NotifyRuleOptions{QuietHours: &store.NotifyQuietHours{
		Start: at.Add(-time.Hour).Format("15:04"), End: at.Add(6 * time.Hour).Format("15:04"), TimeZone: "UTC",
	}}
	if err := f.store.UpsertNotifyRuleWithOptions(model.NotifyRule{ID: "nr", Name: "all", Enabled: true, EventTypes: []string{"*"}, ChannelIDs: []string{"nc-phone"}}, quiet); err != nil {
		t.Fatal(err)
	}
	expiry := at.Add(5*24*time.Hour + 5*time.Minute)
	f.certs["node-a"] = []testCert{{manager: "acme.sh", name: "shop.example", notBefore: expiry.Add(-90 * 24 * time.Hour), notAfter: expiry, servedBy: usedByNginx}}
	f.minutes(8)
	rows := f.store.NotifyDeliveries(store.NotifyDeliveryFilter{EventType: EventCertRenewalFailing}) // newest first
	if len(rows) != 2 || !rows[0].HeldUntil.IsZero() || rows[1].HeldUntil.IsZero() {
		t.Fatalf("rows = %+v", rows)
	}
}

func (f *attentionFixture) act(action, id string) {
	f.t.Helper()
	res := doJSON(f.t, f.handler, http.MethodPost, "/api/incidents/"+action, fmt.Sprintf(`{"id":%q}`, id), f.cookies, f.csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		f.t.Fatalf("%s %s = %d", action, id, res.StatusCode)
	}
}

func (f *attentionFixture) sshguard(path, body string, want int) map[string]any {
	f.t.Helper()
	res := doJSON(f.t, f.handler, http.MethodPost, "/api/sshguard/"+path, body, f.cookies, f.csrf)
	defer res.Body.Close()
	out := knockBody(f.t, res)
	if res.StatusCode != want {
		f.t.Fatalf("%s %s = %d %v, want %d", path, body, res.StatusCode, out, want)
	}
	return out
}

// gated gives a node an applied and confirmed gate and a report that shows it.
func (f *attentionFixture) gated(nodeID string) *model.GuardNodeReality {
	f.t.Helper()
	at := f.clock.now().Add(-24 * time.Hour)
	seedArmApproval(f.t, f.store, "arm-"+nodeID, nodeID, model.ApprovalApplied, knockTestPorts, at)
	seedSSHGuardConfirm(f.t, f.store, model.Approval{ID: "confirm-" + nodeID, NodeID: nodeID, Status: model.ApprovalApplied, CreatedAt: at.Add(time.Minute)})
	f.guards[nodeID] = &model.GuardNodeReality{NFTVersion: "1.0.9", ForeignTables: []string{"inet docker", "inet lattice_knock"}}
	return f.guards[nodeID]
}

func TestAMissingGateIsReportedAfterTwoReports(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b", "node-c")
	report := f.gated("node-a")
	// Applied and never confirmed: its timer may have removed it, as planned.
	seedArmApproval(t, f.store, "arm-b", "node-b", model.ApprovalApplied, knockTestPorts, f.clock.now().Add(-24*time.Hour))
	f.guards["node-b"] = &model.GuardNodeReality{NFTVersion: "1.0.9"}
	f.guards["node-c"] = &model.GuardNodeReality{NFTVersion: "1.0.9"}
	f.sent("in place", f.minutes(3))

	report.ForeignTables = []string{"inet docker"}
	f.sent("missing, not yet for three minutes", f.minutes(3))
	f.sent("three minutes apart", f.minute(), "control.lost: SSH knock gate on name-node-a is missing")
	f.sent("once", f.minutes(5))
	inc := f.incidents("?state=open")
	if len(inc) != 1 || inc[0].Severity != "critical" || inc[0].SubjectKind != "control" || inc[0].SubjectID != "control:node-a/knock-gate" ||
		inc[0].Advice != "gate_missing" || inc[0].Affects.Items[0].Name != "SSH login" || inc[0].Key != "control.lost/node-a/knock-gate" {
		t.Fatalf("incidents = %+v", inc)
	}
	report.ForeignTables = []string{"inet docker", "inet lattice_knock"}
	f.sent("back", f.minute(), "control.restored: SSH knock gate on name-node-a is back")
}

func TestAReportThatProvesNothingAboutTheGateChangesNothing(t *testing.T) {
	missing := []string{"inet docker"}
	present := []string{"inet docker", "inet lattice_knock"}

	t.Run("one report, then silence", func(t *testing.T) {
		f := newAttentionFixture(t, "node-a")
		f.gated("node-a").ForeignTables = missing
		f.sent("one report", f.minute())
		f.silence("node-a")
		f.sent("silence", f.minutes(20))
	})
	t.Run("a report that is minutes old when it is looked at", func(t *testing.T) {
		f := newAttentionFixture(t, "node-a")
		report := f.gated("node-a")
		report.ForeignTables = missing
		f.reportAll()
		f.clock.advance(6 * time.Minute)
		f.sent("an old look", f.sweep())
		f.sent("the first current one", f.minute())
		f.sent("three minutes later", f.minutes(3), "control.lost: SSH knock gate on name-node-a is missing")
		report.ForeignTables = present
		f.clock.advance(time.Second)
		f.reportAll()
		f.clock.advance(6 * time.Minute)
		f.sent("an old look does not resolve it either", f.sweep())
	})
	t.Run("nft failed", func(t *testing.T) {
		f := newAttentionFixture(t, "node-a")
		report := f.gated("node-a")
		blind := func() { report.NFTVersion, report.ForeignTables = "", nil }
		look := func(tables []string) { report.NFTVersion, report.ForeignTables = "1.0.9", tables }
		blind()
		f.sent("never looked", f.minutes(10))
		look(missing)
		f.sent("one report without it", f.minute())
		blind()
		f.sent("then failed looks", f.minutes(6))
		look(missing)
		f.sent("the second report without it", f.minute(), "control.lost: SSH knock gate on name-node-a is missing")
		blind()
		f.sent("a failed look does not resolve it", f.minutes(6))
		look(present)
		f.sent("back", f.minute(), "control.restored: SSH knock gate on name-node-a is back")
	})
	t.Run("a report with the gate starts the count again", func(t *testing.T) {
		f := newAttentionFixture(t, "node-a")
		report := f.gated("node-a")
		for range 3 {
			report.ForeignTables = missing
			f.sent("missing", f.minutes(2))
			report.ForeignTables = present
			f.sent("there", f.minutes(2))
		}
	})
	t.Run("an open incident survives silence", func(t *testing.T) {
		f := newAttentionFixture(t, "node-a")
		f.gated("node-a").ForeignTables = missing
		f.minutes(4)
		f.silence("node-a")
		f.sent("silence", f.minutes(20))
		if got := f.active(); len(got) != 1 {
			t.Fatalf("incidents = %v", got)
		}
	})
}

func TestAMissingInboundFirewallIsReported(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	binding, err := f.store.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: "node-a", Managed: true, AppliedTableSHA: strings.Repeat("a", 64), LastAppliedAt: f.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	report := &model.GuardNodeReality{NFTVersion: "1.0.9", ManagedSHA: strings.Repeat("b", 64)}
	f.guards["node-a"] = report
	f.sent("another content is drift, not a loss", f.minutes(5))
	report.ManagedSHA = ""
	f.sent("missing", f.minutes(4), "control.lost: Inbound firewall on name-node-a is missing")
	if inc := f.incidents("?state=open"); len(inc) != 1 || inc[0].Advice != "firewall_missing" {
		t.Fatalf("incidents = %+v", inc)
	}
	binding.Managed = false
	if _, err := f.store.UpsertNodeGuardBinding(binding); err != nil {
		t.Fatal(err)
	}
	f.sent("no longer managed", f.minutes(3), "control.restored: Inbound firewall on name-node-a is retired")
}

func TestRetireAndUnretireAGate(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	report := f.gated("node-a")
	f.gated("node-b")
	report.ForeignTables = nil
	f.minutes(3)
	f.sent("missing", f.minute(), "control.lost: SSH knock gate on name-node-a is missing")

	f.sshguard("retire", `{"node_id":"node-a","note":"  "}`, http.StatusBadRequest)
	f.sshguard("retire", `{"note":"x"}`, http.StatusBadRequest)
	f.sshguard("unretire", `{"node_id":"node-a"}`, http.StatusConflict)
	row := f.sshguard("retire", `{"node_id":"node-a","note":"replaced by the cloud firewall"}`, http.StatusOK)["node"].(map[string]any)
	if row["stage"] != "retired" || row["retired"].(map[string]any)["note"] != "replaced by the cloud firewall" {
		t.Fatalf("row = %v", row)
	}
	f.sshguard("retire", `{"node_id":"node-a","note":"again"}`, http.StatusConflict)
	if got := f.active(); len(got) != 0 {
		t.Fatalf("the incident is still open: %v", got)
	}
	f.sent("one message that it is retired", f.minutes(6), "control.restored: SSH knock gate on name-node-a is retired")
	f.restart()
	f.sent("after a restart", f.minutes(6))
	if row := sshGuardStatusRow(t, f.handler, f.cookies, f.csrf, "node-b"); row["stage"] != "confirmed" || row["retired"] != nil {
		t.Fatalf("node-b = %v", row)
	}

	f.sshguard("unretire", `{"node_id":"node-a"}`, http.StatusOK)
	f.sent("watched again", f.minutes(4), "control.lost: SSH knock gate on name-node-a is missing")
	f.sshguard("retire", `{"node_id":"node-a","note":"for good"}`, http.StatusOK)
	f.minutes(1)

	// A new arm ends the retirement once it is confirmed, and not before.
	arm := func(id, status string) {
		seedArmApproval(t, f.store, id, "node-a", status, knockTestPorts, f.clock.now())
	}
	stage := func() any { return sshGuardStatusRow(t, f.handler, f.cookies, f.csrf, "node-a")["stage"] }
	f.clock.advance(time.Second)
	arm("arm-refused", model.ApprovalRejected)
	if got := stage(); got != "retired" {
		t.Fatalf("after a rejected arm: %v", got)
	}
	f.clock.advance(time.Second)
	arm("arm-new", model.ApprovalPending)
	if got := stage(); got != "arm_pending" {
		t.Fatalf("a pending arm: %v", got)
	}
	f.sent("only planned", f.minutes(6))
	arm("arm-new", model.ApprovalApplied)
	f.sent("applied, not confirmed", f.minutes(6))
	seedSSHGuardConfirm(t, f.store, model.Approval{ID: "confirm-new", NodeID: "node-a", Status: model.ApprovalApplied, CreatedAt: f.clock.now()})
	f.sent("a confirmed gate is watched", f.minutes(5), "control.lost: SSH knock gate on name-node-a is missing")
	if got := stage(); got != "confirmed" {
		t.Fatalf("after the new arm: %v", got)
	}

	var audited []string
	for _, ev := range f.store.AuditEvents() {
		if ev.Action == "sshguard.retire" || ev.Action == "sshguard.unretire" {
			audited = append(audited, ev.Action+" "+ev.NodeID+" "+ev.Metadata["note"])
		}
	}
	slices.Sort(audited)
	if !slices.Equal(audited, []string{"sshguard.retire node-a for good", "sshguard.retire node-a replaced by the cloud firewall", "sshguard.unretire node-a "}) {
		t.Fatalf("audit = %q", audited)
	}
}

func TestRetireNeedsTheScopesOfConfirm(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b", "node-c")
	f.gated("node-a")
	f.gated("node-b")
	for _, tc := range []struct {
		scopes, nodes []string
		node          string
		want          int
	}{
		{[]string{"sshguard:read", "network:plan"}, nil, "node-a", http.StatusForbidden},
		{[]string{"sshguard:admin"}, nil, "node-a", http.StatusForbidden},
		{[]string{"sshguard:admin", "network:plan"}, []string{"node-a"}, "node-b", http.StatusForbidden},
		{[]string{"sshguard:admin", "network:plan"}, []string{"node-a"}, "node-a", http.StatusOK},
		{[]string{"sshguard:admin", "network:plan"}, nil, "node-c", http.StatusConflict}, // never had a gate
		{[]string{"sshguard:admin", "network:plan"}, nil, "absent", http.StatusNotFound},
	} {
		token := createPAT(t, f.handler, f.cookies, f.csrf, tc.scopes, tc.nodes)
		res := doBearerJSON(t, f.handler, http.MethodPost, "/api/sshguard/retire", `{"node_id":"`+tc.node+`","note":"n"}`, token)
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("%v on %v for %s = %d, want %d", tc.scopes, tc.nodes, tc.node, res.StatusCode, tc.want)
		}
	}
}

func TestAConfinedCallerSeesNothingOfOtherNodes(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	soon := f.clock.now().Add(10 * 24 * time.Hour)
	for _, id := range []string{"node-a", "node-b"} {
		front := unit("front-"+id+".service", "nginx", "active", "running")
		front.links = []model.GraphEdge{{Rel: "proxies_to", To: "systemd/web-" + id + ".service", Attrs: map[string]string{"server_name": id + ".example"}}}
		loose := unit("relay-"+id, "relay", "active", "session", "tcp/0.0.0.0:9009")
		loose.path, loose.labels = "process/0/relay-"+id, map[string]string{"supervisor": "process", "uid": "0", "exe": "relay-" + id}
		f.units(id, front, failed("web-"+id+".service"), loose)
		c := testCert{manager: "acme.sh", name: "used-" + id + ".example", notBefore: soon.Add(-90 * 24 * time.Hour), notAfter: soon, servedBy: []string{"systemd/front-" + id + ".service"}}
		expired := c
		expired.name, expired.servedBy, expired.scheduled = "old-"+id+".example", nil, "false"
		expired.notAfter = f.clock.now().Add(-8 * testDay)
		f.certs[id] = []testCert{c, expired}
		f.gated(id).ForeignTables = nil
	}
	f.minutes(5)
	token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read", "monitor:read"}, []string{"node-a"})
	for path, rows := range map[string]int{"/api/incidents": 3, "/api/incidents?state=open": 3, "/api/cleanup": 2} {
		body := readAll(t, doBearerJSON(t, f.handler, http.MethodGet, path, "", token))
		if strings.Contains(body, "node-b") || strings.Count(body, `"node_name":"name-node-a"`) != rows {
			t.Errorf("%s for a caller confined to node-a: %s", path, body)
		}
	}
	if res := doBearerJSON(t, f.handler, http.MethodGet, "/api/cleanup", "", createPAT(t, f.handler, f.cookies, f.csrf, []string{"monitor:read"}, nil)); res.StatusCode != http.StatusForbidden {
		t.Errorf("clean-up without node:read = %d", res.StatusCode)
	}
}

func TestCleanupListsWhatIsLeftOver(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	exited := func(name, since string) observed {
		o := composeService("shop", name, "example/"+name+":1", "inactive", "exited")
		o.state = fmt.Sprintf(`{"active":"inactive","sub":"exited","exit_code":137,"since":%q}`, since)
		return o
	}
	ago := func(d time.Duration) string { return f.clock.now().Add(-d).Format(time.RFC3339) }
	old := ago(8 * 24 * time.Hour)
	f.containers("node-a", exited("old", old), exited("recent", ago(6*24*time.Hour)), exited("undated", ""),
		composeService("shop", "web", "example/web", "active", "running", "tcp/0.0.0.0:80"))
	loose := func(exe string, ports ...string) observed {
		o := unit(exe, exe, "active", "session", ports...)
		o.path, o.labels = "process/0/"+exe, map[string]string{"supervisor": "process", "uid": "0", "exe": exe}
		return o
	}
	f.units("node-a", loose("relay", "tcp/0.0.0.0:9009"), loose("local-only", "tcp/127.0.0.1:9010"), loose("quiet"), loose("sshd", "tcp/0.0.0.0:2222"),
		unit("web.service", "web", "active", "running", "tcp/0.0.0.0:80"))
	expired := f.clock.now().Add(-8 * testDay)
	cert := func(name string, notAfter time.Time, by ...string) testCert {
		return testCert{manager: "certbot", name: name, notBefore: notAfter.Add(-90 * testDay), notAfter: notAfter, scheduled: "false", servedBy: by}
	}
	f.certs["node-a"] = []testCert{cert("old.example", expired), cert("week.example", f.clock.now().Add(-6*testDay)), cert("valid.example", f.clock.now().Add(80*testDay))}
	f.sent("clean-up sends nothing", f.minutes(3))

	var out struct{ Items []attention.CleanupItem }
	f.get("/api/cleanup", &out)
	want := []attention.CleanupItem{
		{Kind: "certificate", NodeID: "node-a", NodeName: "name-node-a", ID: "cert:node-a/lineage/certbot/old.example", Name: "old.example", Since: expired.Format(time.RFC3339), Detail: "expired, no use seen"},
		{Kind: "container", NodeID: "node-a", NodeName: "name-node-a", ID: "service:node-a/compose/shop/old", Name: "shop/old", Since: old, Detail: "example/old:1, exit status 137"},
		{Kind: "process", NodeID: "node-a", NodeName: "name-node-a", ID: "service:node-a/process/0/relay", Name: "0/relay", Detail: "listens on tcp/0.0.0.0:9009"},
	}
	if !slices.Equal(out.Items, want) {
		t.Fatalf("items = %+v\nwant    %+v", out.Items, want)
	}

	// Once the evidence is old there is nothing to act on.
	f.clock.advance(2 * time.Hour)
	f.get("/api/cleanup", &out)
	if len(out.Items) != 0 {
		t.Fatalf("stale items = %+v", out.Items)
	}
}

// A server without these kinds rewrites a record it does not understand when an
// operator acknowledges it, and drops the fields it does not know.
func TestARecordRewrittenByAnOlderServerIsStillFound(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("backup.service"), failed("gone.service"))
	f.minutes(2)
	for _, inc := range f.store.ActiveIncidents() {
		inc.SubjectKind, inc.SubjectID, inc.Affects, inc.Advice, inc.Result = "", "", nil, "", ""
		inc.State, inc.AckedBy = store.IncidentStateAcknowledged, "admin"
		if err := f.store.PutIncidents(inc); err != nil {
			t.Fatal(err)
		}
	}
	f.restart()
	f.units("node-a", failed("backup.service"))
	f.sent("the unit that is gone", f.minutes(3), "service.fixed: gone.service on name-node-a is retired")
	inc, _ := f.store.ActiveIncident("service.failed/node-a/systemd/backup.service")
	if inc.SubjectID != "service:node-a/systemd/backup.service" || inc.State != store.IncidentStateAcknowledged || inc.Affects == nil {
		t.Fatalf("incident = %+v", inc)
	}
}
