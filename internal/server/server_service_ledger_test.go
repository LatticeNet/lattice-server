package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// call sends an operator's request with a session that has not expired.
func (f *attentionFixture) call(method, path string, body, into any) int {
	f.t.Helper()
	f.cookies, f.csrf = loginSession(f.t, f.handler)
	raw := ""
	if body != nil {
		raw = string(mustJSON(f.t, body))
	}
	res := doJSON(f.t, f.handler, method, path, raw, f.cookies, f.csrf)
	defer res.Body.Close()
	if into != nil {
		if err := json.NewDecoder(res.Body).Decode(into); err != nil {
			f.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return res.StatusCode
}

func (f *attentionFixture) ledger(query string) services.Report {
	f.t.Helper()
	var out services.Report
	if status := f.call(http.MethodGet, "/api/services"+query, nil, &out); status != http.StatusOK {
		f.t.Fatalf("GET /api/services%s = %d", query, status)
	}
	return out
}

// row is the service at path of the id after "service:".
func (f *attentionFixture) row(path string) services.Service {
	f.t.Helper()
	for _, s := range f.ledger("?system=1").Services {
		if s.ID == "service:"+path {
			return s
		}
	}
	f.t.Fatalf("no row %s", path)
	return services.Service{}
}

func (f *attentionFixture) balance(when, path, want string) {
	f.t.Helper()
	if s := f.row(path); s.Balance != want {
		f.t.Fatalf("%s: %s is %s %+v, want %s", when, path, s.Balance, s.Drift, want)
	}
}

type declareAnswer struct {
	Results []services.SignResult `json:"results"`
	Error   *model.APIError       `json:"error"`
}

// reportAgain lets every node report once more without an evaluation, because
// only what two reports agree about can be signed.
func (f *attentionFixture) reportAgain() {
	f.t.Helper()
	f.clock.advance(time.Minute)
	f.reportAll()
}

// sign declares services as the list shows them.
func (f *attentionFixture) sign(paths ...string) {
	f.t.Helper()
	if slices.ContainsFunc(paths, func(path string) bool { return f.row(path).SignableReason == services.ReasonStarting }) {
		f.reportAgain()
	}
	items := []services.SignItem{}
	for _, path := range paths {
		items = append(items, services.SignItem{ID: "service:" + path, ObservedHash: f.row(path).ObservedHash})
	}
	var out declareAnswer
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": items}, &out); status != http.StatusOK || len(out.Results) != len(paths) {
		f.t.Fatalf("declare %v = %d %+v", paths, status, out)
	}
}

func (f *attentionFixture) retire(path, note string) {
	f.t.Helper()
	if status := f.call(http.MethodPost, "/api/services/retire", map[string]string{"id": "service:" + path, "note": note}, nil); status != http.StatusOK {
		f.t.Fatalf("retire %s = %d", path, status)
	}
}

func (f *attentionFixture) signBaseline(nodeID string) {
	f.t.Helper()
	b := f.ledger("?node_id=" + nodeID).Baselines[0]
	if b.Reason == services.ReasonStarting || len(b.LeftOut) > 0 && b.LeftOut[0].Reason == services.ReasonStarting {
		f.reportAgain()
		b = f.ledger("?node_id=" + nodeID).Baselines[0]
	}
	if status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": nodeID, "hash": b.Hash}, nil); status != http.StatusOK {
		f.t.Fatalf("baseline of %s (%+v) = %d", nodeID, b, status)
	}
}

func listening(name string, ports ...string) observed {
	return unit(name, "worker", "active", "running", ports...)
}

func looseProcess(exe string, ports ...string) observed {
	o := unit(exe, exe, "active", "session", ports...)
	o.path, o.labels = "process/0/"+exe, map[string]string{"supervisor": "process", "uid": "0", "exe": exe}
	return o
}

// many are n units that run, for a list as long as the test needs.
func many(n int) (out []observed) {
	for i := range n {
		out = append(out, running(fmt.Sprintf("job-%03d.service", i)))
	}
	return out
}

func TestAChangedPortIsDriftUntilItIsSignedAgain(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7001"), running("other.service"))
	f.minutes(2)
	f.balance("before", "node-a/systemd/web.service", services.BalanceUndeclared)
	f.sign("node-a/systemd/web.service")
	f.balance("signed", "node-a/systemd/web.service", services.BalanceOK)
	f.sent("nothing differs", f.minutes(5))

	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7002"), running("other.service"))
	f.sent("one report", f.minute())
	f.balance("one report", "node-a/systemd/web.service", services.BalanceDrifted)
	s := f.row("node-a/systemd/web.service")
	want := []services.Difference{{Field: "listen", Declared: []any{"tcp/127.0.0.1:7001"}, Observed: []any{"tcp/127.0.0.1:7002"}}}
	if !reflect.DeepEqual(s.Drift, want) || s.Declaration.Version != 1 || s.Declaration.SignedBy == "" || s.Ownership != services.OwnershipDeclared {
		t.Fatalf("row = %+v %+v", s.Drift, s.Declaration)
	}
	f.sent("two reports", f.minute(), "ledger.drift: web.service on name-node-a differs from its declaration")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7003"), running("other.service"))
	f.sent("a changed difference", f.minutes(3))
	inc, _ := f.store.ActiveIncident("ledger.drift/node-a/systemd/web.service")
	if inc.Detail != "web.service on name-node-a differs from its declaration. ports: no longer tcp 7001 on 127.0.0.1; not declared tcp 7003 on 127.0.0.1. It is not known what uses it." ||
		inc.Result != "listen" || inc.Advice != "drifted" || inc.Severity != "warning" {
		t.Fatalf("incident = %+v", inc)
	}
	if totals := f.ledger("").Totals; totals.Declared != 1 || totals.Drifted != 1 || totals.Undeclared != 1 {
		t.Fatalf("totals = %+v", totals)
	}

	f.sign("node-a/systemd/web.service")
	f.balance("signed again", "node-a/systemd/web.service", services.BalanceOK)
	f.sent("signed again", f.minute(), "ledger.balanced: web.service on name-node-a is signed as it runs now")
	f.sent("nothing further", f.minutes(5))
}

func TestADifferenceEndsAfterTwoReports(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web := listening("web.service", "tcp/127.0.0.1:7001")
	f.units("node-a", web)
	f.minute()
	f.sign("node-a/systemd/web.service")
	// A restart that one scan falls into.
	f.units("node-a", with(listening("web.service"), `{"active":"deactivating","sub":"stop"}`))
	f.minute()
	f.units("node-a", listening("web.service"))
	f.minute()
	f.units("node-a", web)
	f.sent("one bad report", f.minutes(3))

	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7002"))
	f.sent("differs", f.minutes(2), "ledger.drift: web.service on name-node-a differs from its declaration")
	stopped := with(listening("web.service"), `{"active":"inactive","sub":"dead"}`)
	f.units("node-a", stopped)
	f.sent("a stopped service proves nothing about its next port", f.minutes(5))
	f.units("node-a", web)
	f.sent("one good report", f.minute())
	f.sent("two good reports", f.minute(), "ledger.balanced: web.service on name-node-a matches its declaration again")
}

func TestOneReportReadTwiceIsStillOneReport(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web := listening("web.service", "tcp/127.0.0.1:7001")
	f.units("node-a", web, running("other.service"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7002"), looseProcess("nc", "tcp/*:4444"))
	f.sent("one report", f.minute())
	f.clock.advance(time.Minute) // the agent sent nothing in between
	f.sent("the same report again", f.sweep())
	f.sent("a second report", f.minute(), "exposure.unexpected: 0/nc on name-node-a listens on an undeclared port",
		"ledger.drift: 2 services differ from their declaration")
}

func TestAnUndeclaredPortIsClosedAfterTwoReports(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web, wide := listening("web.service", "tcp/*:80"), listening("web.service", "tcp/*:80", "tcp/*:81")
	f.units("node-a", web)
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.units("node-a", wide)
	f.sent("open", f.minutes(2), "exposure.unexpected: web.service on name-node-a listens on an undeclared port")
	f.units("node-a", web)
	f.sent("one report without it", f.minute())
	f.units("node-a", wide)
	f.sent("it was only a restart", f.minutes(3))
	f.units("node-a", web)
	f.sent("two reports without it", f.minutes(2), "exposure.closed: web.service on name-node-a no longer listens on an undeclared port")
}

func TestOnlyCurrentWholeEvidenceIsDrift(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	web, changed := listening("web.service", "tcp/127.0.0.1:7001"), listening("web.service", "tcp/127.0.0.1:7002")
	shop := composeService("shop", "web", "example/web:1", "active", "running")
	for _, id := range []string{"node-a", "node-b"} {
		f.units(id, web, running("other.service"))
		f.containers(id, shop)
	}
	f.minute()
	f.sign("node-a/systemd/web.service", "node-a/compose/shop/web", "node-b/systemd/web.service", "node-b/compose/shop/web")

	f.silence("node-b")
	f.sent("an offline node", f.minutes(15))
	f.balance("offline", "node-b/systemd/web.service", services.BalanceUnknown)

	f.clock.advance(5 * time.Hour)
	f.units("node-b", changed, running("other.service"))
	f.containers("node-b")
	f.sent("back after hours, first report", f.minute())
	f.balance("back", "node-b/systemd/web.service", services.BalanceDrifted)
	f.balance("back", "node-b/compose/shop/web", services.BalanceGone)
	f.sent("back after hours, second report", f.minute(), "ledger.drift: 2 services differ from their declaration")
	f.silence("node-b")
	f.sent("silent again, nothing ends", f.minutes(15))

	// One report before the silence and one after it are not in a row.
	f.units("node-a", changed, running("other.service"))
	f.minute()
	f.silence("node-a")
	f.clock.advance(3 * time.Hour)
	f.units("node-a", changed, running("other.service"))
	f.containers("node-a", shop)
	f.sent("one report on each side of a gap", f.minute())
	f.units("node-a", web, running("other.service"))
	f.sent("and it was nothing", f.minutes(3))

	f.units("node-a", many(500)...)
	f.sent("a cut list", f.minutes(4))
	f.balance("a cut list", "node-a/systemd/web.service", services.BalanceUnknown)
	f.units("node-a", many(499)...)
	f.sent("a whole list, once", f.minute())
	f.sent("a whole list, twice", f.minute(), "ledger.drift: web.service on name-node-a is gone")
	f.units("node-a", many(500)...)
	f.sent("cut again, nothing ends", f.minutes(4))
	f.units("node-a", web)
	f.sent("back", f.minutes(2), "ledger.balanced: web.service on name-node-a matches its declaration again")
}

func TestAServerRestartCountsReportsFromTheStart(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	web, changed := listening("web.service", "tcp/127.0.0.1:7001"), listening("web.service", "tcp/127.0.0.1:7002")
	f.units("node-a", web)
	f.containers("node-a")
	f.units("node-b", web)
	f.containers("node-b")
	f.minute()
	f.sign("node-a/systemd/web.service", "node-b/systemd/web.service")
	f.units("node-a", changed)
	f.sent("open", f.minutes(2), "ledger.drift: web.service on name-node-a differs from its declaration")
	f.units("node-a", web)
	f.units("node-b", changed)
	f.sent("one report before the restart", f.minute())
	f.restart()
	f.sent("one after it", f.minute())
	f.sent("two after it", f.minute(),
		"ledger.balanced: web.service on name-node-a matches its declaration again", "ledger.drift: web.service on name-node-b differs from its declaration")

	// Nothing at all is known: the graph is gone and no agent has reported.
	lists := f.lists
	f.lists = map[string][]observed{}
	f.close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(filepath.Join(f.dir, "graph.db"+suffix)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	f.open()
	f.sent("an empty graph", f.minutes(5))
	f.balance("an empty graph", "node-a/systemd/web.service", services.BalanceUnknown)
	if totals := f.ledger("").Totals; totals.Declared != 2 || totals.Gone+totals.Drifted != 0 {
		t.Fatalf("totals = %+v", totals)
	}
	// The unit list arrives and Docker has not answered yet.
	f.lists = map[string][]observed{"node-a/units": lists["node-a/units"], "node-b/units": lists["node-b/units"]}
	f.sent("the agents are back", f.minutes(5))
}

// An update replaces the binary under the same name and restarts the unit. The
// reports pause, the unit is seen while it starts, and its start time changes.
func TestAnAgentUpdateIsNoDrift(t *testing.T) {
	nodes := []string{"node-a", "node-b", "node-c", "node-d"}
	f := newAttentionFixture(t, nodes...)
	agent := func(state string) observed {
		o := unit("lattice-agent.service", "lattice-agent", "", "")
		o.state = state
		return o
	}
	for _, id := range nodes {
		f.units(id, agent(`{"active":"active","sub":"running","since":"2026-12-01T00:00:00Z"}`), listening("web.service", "tcp/*:443"))
		f.containers(id)
	}
	f.minute()
	for _, id := range nodes {
		f.signBaseline(id)
	}
	f.minutes(2)
	before := f.row("node-a/systemd/lattice-agent.service")
	// The transient units that restart the agent, and an agent that is back with
	// a process somebody typed on its first list.
	restart := with(running("lattice-agent-restart-1.service"), `{"active":"active","sub":"running"}`)
	restart.labels["origin"] = "runtime"
	for _, id := range nodes {
		f.units(id, agent(`{"active":"deactivating","sub":"stop-sigterm"}`), restart, listening("web.service", "tcp/*:443"))
	}
	f.sent("while it restarts", f.minute())
	f.clock.advance(2 * time.Minute)
	for _, id := range nodes {
		f.units(id, agent(`{"active":"active","sub":"running","since":"2026-12-23T08:00:00Z"}`), looseProcess("rsync", "tcp/*:8730"), listening("web.service", "tcp/*:443"))
	}
	f.sent("the first report of the new agent", f.minute())
	for _, id := range nodes {
		f.units(id, agent(`{"active":"active","sub":"running","since":"2026-12-23T08:00:00Z"}`), listening("web.service", "tcp/*:443"))
	}
	f.sent("and the next ones", f.minutes(10))
	if after := f.row("node-a/systemd/lattice-agent.service"); after.Balance != services.BalanceOK || after.ObservedHash != before.ObservedHash || after.Since == before.Since {
		t.Fatalf("the update changed what is compared: %+v", after)
	}
}

func TestAComposeProjectIsComparedByItsImage(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web := func(image string) observed {
		return composeService("shop", "web", image, "active", "running", "tcp/127.0.0.1:8080")
	}
	f.units("node-a", running("docker.service"))
	f.containers("node-a", web("example/web:1"))
	f.minute()
	f.sign("node-a/compose/shop/web")
	f.containers("node-a")
	f.sent("between down and up", f.minute())
	f.containers("node-a", web("example/web:1"))
	f.sent("the same image", f.minutes(3))
	f.containers("node-a", web("sha256:"+strings.Repeat("ab", 32)))
	f.sent("the tag was pulled and the container is the old one", f.minutes(3))
	f.balance("pulled", "node-a/compose/shop/web", services.BalanceUnknown)
	f.containers("node-a", web("example/web:2"))
	f.sent("another tag", f.minutes(3), "ledger.drift: shop/web on name-node-a differs from its declaration")
	inc, _ := f.store.ActiveIncident("ledger.drift/node-a/compose/shop/web")
	if inc.Result != "image" || !strings.Contains(inc.Detail, "image: declared example/web:1, now example/web:2.") {
		t.Fatalf("incident = %+v", inc)
	}
}

func TestAFailedServiceSaysOnlyThatItFailed(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	web := listening("web.service", "tcp/127.0.0.1:7001")
	f.units("node-a", web, running("other.service"))
	f.minute()
	f.sign("node-a/systemd/web.service")
	broken := failed("web.service")
	broken.labels["exe"] = "worker2"
	f.units("node-a", broken, running("other.service"))
	f.sent("failed and different at once", f.minutes(4), "service.failed: web.service on name-node-a failed")

	drifting := unit("web.service", "worker2", "active", "running", "tcp/127.0.0.1:7001")
	f.units("node-a", drifting, running("other.service"))
	f.sent("it runs again, and is another program", f.minutes(3),
		"ledger.drift: web.service on name-node-a differs from its declaration", "service.fixed: web.service on name-node-a is running again")
	f.units("node-a", broken, running("other.service"))
	f.sent("it fails while it differs", f.minutes(4), "service.failed: web.service on name-node-a failed")
	if got := f.active(); !slices.Equal(got, []string{"service.failed/node-a/systemd/web.service"}) {
		t.Fatalf("incidents = %v", got)
	}
	f.units("node-a", drifting, running("other.service"))
	f.sent("the phone was told minutes ago that it differs", f.minutes(3), "service.fixed: web.service on name-node-a is running again")
	if got := f.active(); !slices.Equal(got, []string{"ledger.drift/node-a/systemd/web.service"}) {
		t.Fatalf("incidents = %v", got)
	}
}

// The new program is seen running once and then fails. The failure is decided one
// report after the difference would be.
func TestAServiceThatIsAboutToFailIsNotToldAsDrift(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"))
	f.minute()
	f.sign("node-a/systemd/web.service")
	f.units("node-a", unit("web.service", "worker2", "active", "running"))
	f.sent("it runs another program", f.minute())
	broken := failed("web.service")
	broken.labels["exe"] = "worker2"
	f.units("node-a", broken)
	f.sent("it is down once", f.minute())
	f.sent("it is down twice", f.minutes(3), "service.failed: web.service on name-node-a failed")
}

func TestAFailedServiceThatIsRemovedIsGone(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("other.service"))
	f.minute()
	f.sign("node-a/systemd/web.service")
	f.units("node-a", failed("web.service"), running("other.service"))
	f.sent("it fails", f.minutes(3), "service.failed: web.service on name-node-a failed")
	f.units("node-a", running("other.service"))
	f.sent("one list without it", f.minute())
	f.sent("two lists without it", f.minutes(3), "ledger.drift: web.service on name-node-a is gone")
	if got := f.active(); !slices.Equal(got, []string{"ledger.drift/node-a/systemd/web.service"}) {
		t.Fatalf("incidents = %v", got)
	}
}

func TestARetiredServiceThatRunsReturned(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("other.service"), failed("old.service"))
	f.sent("old.service fails", f.minutes(2), "service.failed: old.service on name-node-a failed")
	f.sign("node-a/systemd/web.service", "node-a/systemd/old.service")
	f.retire("node-a/systemd/old.service", "replaced")
	f.sent("a retired service may fail", f.minutes(3), "service.fixed: old.service on name-node-a is retired")

	f.units("node-a", running("other.service"))
	f.retire("node-a/systemd/web.service", "moved")
	f.sent("gone, as declared", f.minutes(3))
	f.units("node-a", running("web.service"), running("other.service"))
	f.sent("it is back", f.minutes(3), "ledger.drift: web.service on name-node-a runs although it is retired")
	s := f.row("node-a/systemd/web.service")
	if s.Balance != services.BalanceReturned || s.Ownership != services.OwnershipRetired || s.Declaration.Note != "moved" {
		t.Fatalf("row = %+v", s)
	}
	f.units("node-a", running("other.service"))
	f.sent("and gone again", f.minutes(3), "ledger.balanced: web.service on name-node-a no longer runs")
	if status := f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/web.service"}, nil); status != http.StatusOK {
		t.Fatalf("undeclare = %d", status)
	}
	if status := f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/web.service"}, nil); status != http.StatusNotFound {
		t.Fatalf("undeclare twice = %d", status)
	}
}

func TestABaselineNoticesANewListener(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	f.guards["node-a"] = &model.GuardNodeReality{NFTVersion: "1.0.9", ForeignTables: []string{"inet docker"},
		Interfaces: []model.GuardInterface{{Name: "tailscale0", Addresses: []string{"100.64.0.3/32"}}, {Name: "wg0", Addresses: []string{"10.8.0.1/24"}}}}
	rpc := unit("rpcbind.service", "rpcbind", "active", "running", "tcp/*:111", "tcp/*:20048")
	web := listening("web.service", "tcp/0.0.0.0:80", "tcp/127.0.0.1:7001")
	base := []observed{rpc, web, running("lattice-agent.service")}
	for _, id := range []string{"node-a", "node-b"} {
		f.units(id, base...)
		f.containers(id)
	}
	f.minute()
	f.signBaseline("node-a")
	f.sent("what runs is signed, and the system parts are known", f.minutes(4))
	if s := f.row("node-a/systemd/rpcbind.service"); s.Balance != services.BalanceUndeclared || !s.System {
		t.Fatalf("a part of the system: %+v", s)
	}

	intruder := looseProcess("nc", "tcp/0.0.0.0:4444", "tcp/127.0.0.1:9")
	f.units("node-a", append(slices.Clone(base), intruder)...)
	f.units("node-b", append(slices.Clone(base), intruder)...)
	f.sent("one report", f.minute())
	f.sent("two reports, on the node with a baseline", f.minutes(5), "exposure.unexpected: 0/nc on name-node-a listens on an undeclared port")
	inc, _ := f.store.ActiveIncident("exposure.unexpected/node-a/process/0/nc")
	if inc.Detail != "0/nc on name-node-a listens on tcp 4444 on every IPv4 address. Neither its declaration nor the catalogue names this. "+
		"Whether another machine can connect is not known: a firewall may stop it, and Lattice does not see every firewall." || inc.Severity != "warning" {
		t.Fatalf("incident = %+v", inc)
	}
	f.units("node-a", base...)
	f.sent("gone from one list", f.minute())
	f.sent("gone from two lists", f.minute(), "exposure.closed: 0/nc on name-node-a is gone, and its port with it")

	// The service moved, which is one message although it also differs from its
	// declaration.
	f.units("node-a", rpc, listening("web.service", "tcp/100.64.0.3:8080", "tcp/10.8.0.1:8081", "tcp/127.0.0.1:7001"), running("lattice-agent.service"))
	f.sent("a declared service on a new port", f.minutes(4), "exposure.unexpected: web.service on name-node-a listens on an undeclared port")
	inc, _ = f.store.ActiveIncident("exposure.unexpected/node-a/systemd/web.service")
	if !strings.Contains(inc.Detail, "tcp 8081 on 10.8.0.1 (WireGuard address), tcp 8080 on 100.64.0.3 (tailnet address)") {
		t.Fatalf("detail = %s", inc.Detail)
	}
	f.sign("node-a/systemd/web.service")
	f.sent("signed", f.minutes(3), "exposure.closed: web.service on name-node-a has its ports declared")

	f.units("node-a", append(slices.Clone(base[:1]), listening("web.service", "tcp/100.64.0.3:8080", "tcp/10.8.0.1:8081", "tcp/127.0.0.1:7001"), running("lattice-agent.service"), intruder)...)
	f.sent("another one", f.minutes(2), "exposure.unexpected: 0/nc on name-node-a listens on an undeclared port")
	if status := f.call(http.MethodDelete, "/api/services/baseline?node_id=node-a", nil, nil); status != http.StatusOK {
		t.Fatalf("DELETE baseline = %d", status)
	}
	f.sent("without a baseline", f.minutes(3), "exposure.closed: 0/nc on name-node-a is retired")
}

// A port that is there for one report, such as a data port of a file transfer,
// is not a listener that somebody has to know about.
func TestAPortHasToBeThereTwice(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("ftp.service", "tcp/*:21"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	for i := range 6 {
		f.units("node-a", listening("ftp.service", "tcp/*:21", fmt.Sprintf("tcp/*:%d", 40000+7*i)))
		f.sent(fmt.Sprintf("scan %d", i), f.minute())
	}
	// One of them stays. The ones that come and go beside it change nothing, and
	// neither do they keep the incident open.
	for i := range 4 {
		f.units("node-a", listening("ftp.service", "tcp/*:21", "tcp/*:50000", fmt.Sprintf("tcp/*:%d", 40000+7*i)))
		if got := f.minute(); len(got) != map[bool]int{true: 1}[i == 1] {
			t.Fatalf("with a port that stays, scan %d: %q", i, got)
		}
	}
	for i := range 4 {
		f.units("node-a", listening("ftp.service", "tcp/*:21", fmt.Sprintf("tcp/*:%d", 41000+7*i)))
		if got := f.minute(); len(got) != map[bool]int{true: 1}[i == 1] {
			t.Fatalf("it is gone, scan %d: %q", i, got)
		}
	}
}

func TestAPoolOfAThousandPorts(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	pool := func(ports ...string) observed { return unit("pool.service", "poold", "active", "running", ports...) }
	f.units("node-a", pool("tcp/0.0.0.0:20000-20999"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.units("node-a", pool("tcp/0.0.0.0:20500-20999", "tcp/0.0.0.0:20000-20499"))
	f.sent("cut in two", f.minutes(3))

	// Every second port is free: more ranges than an agent reports.
	cut := pool("tcp/0.0.0.0:20000")
	cut.listen = `{"ports":["tcp/0.0.0.0:20000","tcp/0.0.0.0:1"],"truncated":true}`
	f.units("node-a", cut)
	f.sent("cut by the agent", f.minutes(4))
	f.balance("cut by the agent", "node-a/systemd/pool.service", services.BalanceUnknown)
	f.units("node-a", pool("tcp/0.0.0.0:20000-20999"))
	f.sent("whole again", f.minutes(4))
	f.balance("whole again", "node-a/systemd/pool.service", services.BalanceOK)
}

func workloadRecord(id, name, node, service string, at time.Time) model.WorkloadUnit {
	return model.WorkloadUnit{ID: id, Name: name, Kind: model.WorkloadKindSystemd, Origin: model.WorkloadOriginAdopted, ServiceUnitName: service,
		Placement: model.PlacementSpec{Mode: model.PlacementPinned, NodeID: node}, CreatedAt: at, Enabled: true}
}

// An old adopted record is listed until an operator decides about its service.
// Nothing is ever signed from it.
func TestAnOldRecordIsListedAndNeverSigned(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	for _, w := range []model.WorkloadUnit{
		workloadRecord("wl_web", "Shop front", "node-a", "web", time.Time{}),
		workloadRecord("wl_again", "The same", "node-a", "web.service", time.Time{}),
		workloadRecord("wl_api", "API", "node-a", "api.service", time.Time{}),
		workloadRecord("wl_off", "Off", "node-a", "off.service", time.Time{}),
		workloadRecord("wl_absent", "Gone", "node-a", "absent.service", time.Time{}),
		workloadRecord("wl_silent", "Silent", "node-b", "api.service", time.Time{}),
		workloadRecord("wl_nowhere", "Nowhere", "node-x", "api.service", time.Time{}),
	} {
		if _, err := f.store.UpsertWorkloadUnit(w); err != nil {
			t.Fatal(err)
		}
	}
	records := f.store.WorkloadUnits()
	pending := func(when string, want map[string]string) {
		t.Helper()
		got := map[string]string{}
		for _, p := range f.ledger("").Pending {
			got[p.RecordID] = strings.TrimSpace(p.Reason + " " + strings.TrimPrefix(p.ServiceID, "service:"))
			if p.NodeID == "" || p.Name == "" {
				t.Errorf("%s: %+v", when, p)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: pending = %v, want %v", when, got, want)
		}
	}
	want := map[string]string{"wl_web": "no_match", "wl_again": "no_match", "wl_api": "no_match", "wl_off": "no_match", "wl_absent": "no_match", "wl_silent": "no_match", "wl_nowhere": "no_match"}
	pending("before any report", want)

	off := with(running("off.service"), `{"active":"inactive","sub":"dead"}`)
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7001"), listening("api.service", "tcp/127.0.0.1:7002"), off)
	f.containers("node-a")
	f.sent("many reports", f.minutes(6))
	want["wl_web"], want["wl_again"] = "needs_signature node-a/systemd/web.service", "needs_signature node-a/systemd/web.service"
	want["wl_api"], want["wl_off"] = "needs_signature node-a/systemd/api.service", "not_running node-a/systemd/off.service"
	pending("reported", want)
	if n := len(f.store.ServiceLedger().Declarations); n != 0 {
		t.Fatalf("%d declarations that nobody signed", n)
	}

	f.sign("node-a/systemd/web.service", "node-a/systemd/api.service")
	delete(want, "wl_web")
	delete(want, "wl_again")
	delete(want, "wl_api")
	pending("signed", want)
	if s := f.row("node-a/systemd/web.service"); s.WorkloadID != "wl_web" {
		t.Errorf("the row names record %q", s.WorkloadID)
	}
	f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/web.service"}, nil)
	f.retire("node-a/systemd/api.service", "replaced")
	f.units("node-a", listening("web.service", "tcp/*:4444"), listening("api.service", "tcp/127.0.0.1:7002"), off)
	f.minutes(4)
	f.restart()
	f.minutes(3)
	pending("undeclared, retired, changed and restarted", want)
	f.balance("undeclared stays undeclared", "node-a/systemd/web.service", services.BalanceUndeclared)

	// One that is adopted for a service that is signed already waits for nobody,
	// also after that service is undeclared.
	f.sign("node-a/systemd/off.service")
	delete(want, "wl_off")
	if _, err := f.store.UpsertWorkloadUnit(workloadRecord("wl_late", "Late", "node-a", "off.service", time.Time{})); err != nil {
		t.Fatal(err)
	}
	pending("of a signed service", want)
	f.call(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/off.service"}, nil)
	pending("and undeclared", want)
	if got := f.store.WorkloadUnits(); len(got) != len(records)+1 {
		t.Fatalf("%d records", len(got))
	}
}

// A record that matches nothing, or a service that does not run, leaves the list
// when an operator says so.
// An operator named these services when they adopted them. The name stays with the
// service when it is signed without one, for a signature from before as well.
func TestASignatureKeepsTheNameOfTheAdoptedRecord(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	const web, api, plain = "node-a/systemd/web.service", "node-a/systemd/api.service", "node-a/systemd/plain.service"
	adopt := func(id, name, unit string) {
		t.Helper()
		if _, err := f.store.UpsertWorkloadUnit(workloadRecord(id, name, "node-a", unit, time.Time{})); err != nil {
			t.Fatal(err)
		}
	}
	names := func(when string, want map[string]string) {
		t.Helper()
		var index struct {
			Services []services.IndexEntry `json:"services"`
		}
		f.get("/api/services/index", &index)
		indexed := map[string]string{}
		for _, e := range index.Services {
			indexed[strings.TrimPrefix(e.ID, "service:")] = e.SignedName
		}
		for key, name := range want {
			if got := f.row(key).Declaration.Name; got != name {
				t.Errorf("%s: %s is signed as %q, want %q", when, key, got, name)
			}
			found := name
			if strings.HasSuffix(key, "/"+name) {
				found = "" // the unit's own name says nothing new
			}
			if indexed[key] != found {
				t.Errorf("%s: a search finds %s as %q, want %q", when, key, indexed[key], found)
			}
		}
	}
	adopt("wl_web", "Shop front", "web.service")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7001"), listening("api.service", "tcp/127.0.0.1:7002"), listening("plain.service", "tcp/127.0.0.1:7003"))
	f.containers("node-a")
	f.sent("many reports", f.minutes(6))
	f.sign(web, api, plain)
	names("signed", map[string]string{web: "Shop front", api: "api.service", plain: "plain.service"})
	if got := f.store.ServiceLedger().Declarations[web].Name; got != "Shop front" {
		t.Errorf("stored as %q", got)
	}

	adopt("wl_api", "Orders API", "api.service")
	names("a record for one that is signed", map[string]string{api: "Orders API", plain: "plain.service"})

	row := f.row(web)
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"name": "Front door", "items": []services.SignItem{{ID: row.ID, ObservedHash: row.ObservedHash}}}, nil); status != http.StatusOK {
		t.Fatalf("declare = %d", status)
	}
	f.sign(web, api)
	names("signed again", map[string]string{web: "Front door", api: "Orders API"})
}

func TestAnOldRecordCanBeDismissed(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	for _, w := range []model.WorkloadUnit{
		workloadRecord("wl_off", "Off", "node-a", "off.service", time.Time{}),
		workloadRecord("wl_nowhere", "Nowhere", "node-x", "api.service", time.Time{}),
		{ID: "wl_planned", Name: "Planned", Origin: model.WorkloadOriginDeclared, Kind: model.WorkloadKindSystemd, ServiceUnitName: "off.service",
			Placement: model.PlacementSpec{Mode: model.PlacementPinned, NodeID: "node-a"}},
	} {
		if _, err := f.store.UpsertWorkloadUnit(w); err != nil {
			t.Fatal(err)
		}
	}
	f.units("node-a", with(running("off.service"), `{"active":"inactive","sub":"dead"}`))
	f.containers("node-a")
	f.minutes(2)
	confined := createPAT(t, f.handler, f.cookies, f.csrf, []string{"workload:admin"}, []string{"node-b"})
	if status := doBearerJSON(t, f.handler, http.MethodPost, "/api/services/undeclare", `{"record_id":"wl_off"}`, confined).StatusCode; status != http.StatusForbidden {
		t.Errorf("on another node = %d", status)
	}
	for _, tc := range []struct {
		name string
		body map[string]string
		want int
	}{
		{"its service does not run", map[string]string{"record_id": "wl_off"}, http.StatusOK},
		{"its node is gone", map[string]string{"record_id": "wl_nowhere"}, http.StatusOK},
		{"again", map[string]string{"record_id": "wl_off"}, http.StatusNotFound},
		{"unknown", map[string]string{"record_id": "wl_absent"}, http.StatusNotFound},
		{"never adopted", map[string]string{"record_id": "wl_planned"}, http.StatusNotFound},
		{"both", map[string]string{"record_id": "wl_off", "id": "service:node-a/systemd/off.service"}, http.StatusBadRequest},
	} {
		var answer map[string]any
		if status := f.call(http.MethodPost, "/api/services/undeclare", tc.body, &answer); status != tc.want || status == http.StatusOK && !reflect.DeepEqual(answer, map[string]any{"ok": true}) ||
			status == http.StatusNotFound && dig(answer, "error", "code") != "not_found" {
			t.Errorf("%s = %d %v, want %d", tc.name, status, answer, tc.want)
		}
	}
	audited := []string{}
	for _, ev := range f.store.AuditEvents() {
		if ev.Action == "service.undeclare" && ev.Decision == "allow" {
			audited = append(audited, ev.NodeID+" "+ev.Metadata["record"])
		}
	}
	slices.Sort(audited)
	if !slices.Equal(audited, []string{"node-a wl_off", "node-x wl_nowhere"}) {
		t.Errorf("audit = %v", audited)
	}
	f.restart()
	f.minutes(2)
	if r := f.ledger(""); len(r.Pending) != 0 || r.Totals.Declared != 0 || len(f.store.WorkloadUnits()) != 3 {
		t.Errorf("pending = %+v, totals = %+v", r.Pending, r.Totals)
	}
}

// An older server that knows nothing of the ledger drops it. Nothing is signed in
// its place, and what was told about it ends.
func TestTheLedgerAfterAnOldServerRan(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"), listening("api.service", "tcp/*:81"))
	f.containers("node-a")
	f.minute()
	f.adopt("web.service")
	f.signBaseline("node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"), listening("api.service", "tcp/*:82"), looseProcess("nc", "tcp/*:4444"))
	f.sent("open", f.minutes(2), "exposure.unexpected: 2 services listen on an undeclared port")

	if err := f.store.UpdateServiceLedger(func(l *store.ServiceLedger) error { *l = store.ServiceLedger{}; return nil }); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.sent("handed back", f.minutes(5), "exposure.closed: 2 services with an undeclared port retired")
	if r := f.ledger(""); r.Totals.Declared != 0 || len(r.Pending) != 1 || r.Pending[0].Reason != services.PendingSignature {
		t.Fatalf("totals = %+v, pending = %+v", r.Totals, r.Pending)
	}
}

func TestDeclareAnswersEachItem(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	job := unit("renew.service", "", "failed", "failed")
	job.labels["origin"], job.typ = "package", "oneshot"
	f.units("node-a", listening("web.service", "tcp/*:80"), running("api.service"), job)
	f.units("node-b", listening("web.service", "tcp/*:80"))
	f.minutes(2)
	f.silence("node-b")
	hash := map[string]string{}
	for _, s := range f.ledger("").Services {
		hash[s.ID] = s.ObservedHash
	}
	item := func(path string) services.SignItem {
		return services.SignItem{ID: "service:" + path, ObservedHash: hash["service:"+path]}
	}
	stale := item("node-a/systemd/web.service")
	stale.ObservedHash = "shown-before"

	var one declareAnswer
	if status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{stale}, "name": "Front"}, &one); status != http.StatusConflict ||
		one.Error.Code != "changed" || one.Results[0].ObservedHash != hash["service:node-a/systemd/web.service"] || !slices.Equal(one.Results[0].Proposed.Listen, []string{"tcp/*:80"}) {
		t.Fatalf("a hash of something else = %d %+v", status, one)
	}
	if n := len(f.store.ServiceLedger().Declarations); n != 0 {
		t.Fatalf("%d declarations after a refusal", n)
	}

	f.clock.advance(8 * time.Minute)
	f.reportAll()
	audits := func() (n int) {
		for _, ev := range f.store.AuditEvents() {
			if ev.Action == "service.declare" && ev.Decision == "allow" {
				n++
			}
		}
		return n
	}
	before := audits()
	var out declareAnswer
	status := f.call(http.MethodPost, "/api/services/declare", map[string]any{"note": "mine", "items": []any{
		item("node-a/systemd/web.service"), item("node-a/systemd/api.service"), item("node-a/systemd/api.service"), item("node-b/systemd/web.service"),
		item("node-a/systemd/absent.service"), item("node-a/systemd/renew.service"), services.SignItem{ID: "nonsense"},
	}}, &out)
	got := []string{}
	for _, r := range out.Results {
		got = append(got, fmt.Sprintf("%d %s", r.Status, r.Error))
	}
	if want := []string{"200 ", "200 ", "400 repeated", "409 node_silent", "404 not_found", "409 packaged_job", "404 not_found"}; status != http.StatusMultiStatus || !slices.Equal(got, want) {
		t.Fatalf("declare = %d %q, want %q", status, got, want)
	}
	if n := audits() - before; n != 2 {
		t.Errorf("%d audit events for two services", n)
	}
	if d := f.row("node-a/systemd/web.service").Declaration; d.Note != "mine" || d.Name != "web.service" {
		t.Errorf("declaration = %+v", d)
	}
	for name, body := range map[string]map[string]any{
		"nothing":          {"items": []any{}},
		"too many":         {"items": slices.Repeat([]any{stale}, services.MaxSigned+1)},
		"one name for two": {"items": []any{stale, stale}, "name": "x"},
		"a client's value": {"items": []any{stale}, "snapshot": map[string]string{"exe": "x"}},
		"a long note":      {"items": []any{stale}, "note": strings.Repeat("x", maxServiceNoteLen+1)},
	} {
		if status := f.call(http.MethodPost, "/api/services/declare", body, nil); status != http.StatusBadRequest {
			t.Errorf("%s = %d", name, status)
		}
	}
}

func TestSigningKeepsToTheNodesOfTheToken(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	for _, id := range []string{"node-a", "node-b"} {
		f.units(id, running("web.service"))
		f.containers(id)
	}
	f.minutes(2)
	report := f.ledger("")
	item := func(node string) map[string]string {
		i := slices.IndexFunc(report.Services, func(s services.Service) bool { return s.NodeID == node })
		return map[string]string{"id": report.Services[i].ID, "observed_hash": report.Services[i].ObservedHash}
	}
	write := createPAT(t, f.handler, f.cookies, f.csrf, []string{"workload:admin"}, []string{"node-a"})
	read := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, nil)
	try := func(token, method, path string, body any) (int, string) {
		t.Helper()
		res := doBearerJSON(t, f.handler, method, path, string(mustJSON(t, body)), token)
		defer res.Body.Close()
		var raw json.RawMessage
		_ = json.NewDecoder(res.Body).Decode(&raw)
		if token == write && strings.Contains(string(raw), "snapshot") {
			t.Errorf("%s %s tells a caller without node:read what is signed: %s", method, path, raw)
		}
		return res.StatusCode, string(raw)
	}
	hashOf := map[string]string{}
	for _, b := range report.Baselines {
		hashOf[b.NodeID] = b.Hash
	}
	if status, _ := try(write, http.MethodPost, "/api/services/declare", map[string]any{"items": []any{item("node-a")}}); status != http.StatusOK {
		t.Errorf("its own node = %d", status)
	}
	if status, _ := try(write, http.MethodPost, "/api/services/retire", map[string]string{"id": item("node-a")["id"]}); status != http.StatusOK {
		t.Errorf("retiring on its own node = %d", status)
	}
	for _, b := range f.ledger("").Baselines {
		hashOf[b.NodeID] = b.Hash
	}
	if status, _ := try(write, http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": hashOf["node-a"]}); status != http.StatusOK {
		t.Errorf("the baseline of its own node = %d", status)
	}
	// Without node:read a wrong hash does not tell what runs.
	if status, body := try(write, http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": item("node-a")["id"]}}}); status != http.StatusConflict || strings.Contains(body, "proposed") {
		t.Errorf("a wrong hash = %d %s", status, body)
	}
	if status, body := try(write, http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a"}); status != http.StatusConflict || strings.Contains(body, "observed") {
		t.Errorf("a wrong baseline = %d %s", status, body)
	}
	id := item("node-b")["id"]
	for _, token := range []string{write, read} {
		for _, c := range []struct {
			method, path string
			body         any
		}{
			{http.MethodPost, "/api/services/declare", map[string]any{"items": []any{item("node-b")}}},
			{http.MethodPost, "/api/services/retire", map[string]string{"id": id}},
			{http.MethodPost, "/api/services/undeclare", map[string]string{"id": id}},
			{http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-b", "hash": hashOf["node-b"]}},
			{http.MethodDelete, "/api/services/baseline?node_id=node-b", nil},
			{http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:absent/systemd/x"}},
		} {
			if status, _ := try(token, c.method, c.path, c.body); status != http.StatusForbidden {
				t.Errorf("%s %s on another node = %d", c.method, c.path, status)
			}
		}
	}
	confined := createPAT(t, f.handler, f.cookies, f.csrf, []string{"node:read"}, []string{"node-b"})
	var seen services.Report
	decodeOK(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/services", "", confined), "list", &seen)
	if len(seen.Baselines) != 1 || seen.Baselines[0].NodeID != "node-b" || seen.Totals.Declared != 0 {
		t.Errorf("a token of node-b sees %+v %+v", seen.Baselines, seen.Totals)
	}
}

func TestABaselineIsSignedOnlyAsShown(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"))
	f.minutes(2)
	if b := f.ledger("").Baselines[0]; b.Hash != "" || b.Reason != "source_silent" {
		t.Fatalf("without the containers: %+v", b)
	}
	f.containers("node-a")
	f.minute()
	shown := f.ledger("").Baselines[0]
	f.units("node-a", listening("web.service", "tcp/*:80"), looseProcess("nc", "tcp/*:4444"))
	f.minutes(2)
	var refusal struct {
		Error    model.APIError         `json:"error"`
		Observed services.BaselineOffer `json:"observed"`
	}
	status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": shown.Hash}, &refusal)
	if status != http.StatusConflict || refusal.Error.Code != "changed" || len(refusal.Observed.Services) != 2 || len(f.store.ServiceLedger().Baselines) != 0 {
		t.Fatalf("something came between = %d %+v", status, refusal)
	}
	f.units("node-a", many(500)...)
	f.minute()
	if b := f.ledger("").Baselines[0]; b.Hash != "" || b.Reason != "list_cut" {
		t.Fatalf("a cut list: %+v", b)
	}
}

func TestDeclarationsFollowARekeyedNode(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", listening("web.service", "tcp/*:80"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	var out struct {
		Remapped map[string]string `json:"remapped"`
	}
	if status := f.call(http.MethodPost, "/api/nodes/rekey", map[string]string{"old_id": "node-a"}, &out); status != http.StatusOK {
		t.Fatalf("rekey = %d", status)
	}
	f.sent("after the rekey", f.minutes(4))
	f.balance("after the rekey", out.Remapped["node-a"]+"/systemd/web.service", services.BalanceOK)
	f.units("node-a", listening("web.service", "tcp/*:80", "tcp/*:81"))
	if got := f.minutes(2); len(got) != 1 || !strings.HasPrefix(got[0], "exposure.unexpected: web.service on ") {
		t.Fatalf("the baseline did not follow: %q", got)
	}
}

// Everything the console shows comes back from the state and the next reports.
func TestARebuiltGraphGivesTheSameAnswers(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	if _, err := f.store.UpsertWorkloadUnit(workloadRecord("wl_web", "Front", "node-a", "web.service", time.Time{})); err != nil {
		t.Fatal(err)
	}
	f.units("node-a", listening("web.service", "tcp/*:80"), running("api.service"), running("off.service"))
	f.containers("node-a", composeService("shop", "web", "example/web:1", "active", "running"))
	f.units("node-b", running("web.service"))
	f.containers("node-b")
	f.minutes(3)
	f.sign("node-a/systemd/web.service", "node-a/systemd/api.service", "node-a/systemd/off.service", "node-b/systemd/web.service")
	f.units("node-a", listening("web.service", "tcp/*:81"), running("off.service"))
	f.retire("node-a/systemd/off.service", "")
	f.minutes(2)

	type answers struct {
		Services services.Report
		Entities []map[string]any
		Facts    []map[string]any
	}
	ask := func() (out answers) {
		out.Services = f.ledger("?system=1")
		var entities, facts map[string][]map[string]any
		f.call(http.MethodGet, "/api/graph/entities", nil, &entities)
		f.call(http.MethodGet, "/api/graph/facts?limit=2000", nil, &facts)
		out.Entities, out.Facts = entities["entities"], facts["facts"]
		return out
	}
	f.clock.advance(time.Minute)
	f.reportAll()
	before := ask()
	var summary struct {
		Errors int `json:"projection_errors"`
	}
	f.call(http.MethodGet, "/api/graph/summary", nil, &summary)
	if len(before.Entities) == 0 || len(before.Facts) == 0 || summary.Errors != 0 || before.Services.Totals.Gone != 1 || before.Services.Totals.Drifted != 1 || before.Services.Totals.Returned != 1 {
		t.Fatalf("the fleet does not show what the test is about: %+v, %d projection errors", before.Services.Totals, summary.Errors)
	}
	f.close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(filepath.Join(f.dir, "graph.db"+suffix))
	}
	f.open()
	f.clock.advance(-time.Minute)
	f.reportAll()
	f.reportAgain()
	if after := ask(); !reflect.DeepEqual(after, before) {
		t.Fatalf("before %+v\nafter  %+v", before, after)
	}
}

func TestLedgerIncidentsShowTheirSubjectOnlyToWhoMayReadIt(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.rule(EventLedgerDrift, EventLedgerBalanced, EventExposureUnexpected, EventExposureClosed)
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7001"))
	f.containers("node-a")
	f.minute()
	f.signBaseline("node-a")
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7002"), looseProcess("nc", "tcp/*:4444"))
	f.sent("through a rule that names the types", f.minutes(2),
		"exposure.unexpected: 0/nc on name-node-a listens on an undeclared port", "ledger.drift: web.service on name-node-a differs from its declaration")

	see := func(scopes ...string) string {
		var out incidentListResponse
		token := createPAT(t, f.handler, f.cookies, f.csrf, scopes, nil)
		decodeOK(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/incidents", "", token), "incidents", &out)
		if len(out.Incidents) != 2 {
			t.Fatalf("%v sees %d incidents", scopes, len(out.Incidents))
		}
		return string(mustJSON(t, out.Incidents))
	}
	for _, secret := range []string{"web.service", "4444", "7002", "listen\""} {
		if strings.Contains(see("monitor:read"), secret) {
			t.Errorf("without node:read the list shows %q", secret)
		}
		if !strings.Contains(see("monitor:read", "node:read"), secret) {
			t.Errorf("with node:read the list lacks %q", secret)
		}
	}
	f.units("node-a", listening("web.service", "tcp/127.0.0.1:7001"))
	f.sent("the recoveries as well", f.minutes(2),
		"exposure.closed: 0/nc on name-node-a is gone, and its port with it", "ledger.balanced: web.service on name-node-a matches its declaration again")
}

// What is signed decides what is told, and changes nothing on a machine. So it is
// no order: it asks for no second factor, and it goes on while the fleet is cut
// off.
func TestSigningIsNoOrder(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("web.service"), running("api.service"))
	f.containers("node-a")
	f.minutes(2)
	const id = "service:node-a/systemd/web.service"
	cookies, csrf := loginSession(t, f.handler)
	token := createPAT(t, f.handler, cookies, csrf, []string{"node:read", "workload:admin"}, nil)
	enableAdminTOTP(t, f.store)
	if res := doJSON(t, f.handler, http.MethodPost, "/api/security/cutoff", `{"scope":"fleet","reason":"drill"}`, cookies, csrf); res.StatusCode != http.StatusOK || !f.srv.workCutOff("node-a") {
		t.Fatalf("cut-off = %d", res.StatusCode)
	}
	for who, call := range map[string]func(method, path string, body any) *http.Response{
		"a session": func(method, path string, body any) *http.Response {
			return doJSON(t, f.handler, method, path, string(mustJSON(t, body)), cookies, csrf)
		},
		"a token": func(method, path string, body any) *http.Response {
			return doBearerJSON(t, f.handler, method, path, string(mustJSON(t, body)), token)
		},
	} {
		list := func() (out services.Report) {
			decodeOK(t, call(http.MethodGet, "/api/services", nil), who, &out)
			return out
		}
		do := func(method, path string, body any) {
			t.Helper()
			if res := call(method, path, body); res.StatusCode != http.StatusOK {
				t.Errorf("%s: %s %s = %d", who, method, path, res.StatusCode)
			}
		}
		hash := serviceNamed(t, list(), "web.service").ObservedHash
		do(http.MethodPost, "/api/services/declare", map[string]any{"items": []any{map[string]string{"id": id, "observed_hash": hash}}})
		do(http.MethodPost, "/api/services/retire", map[string]string{"id": id})
		do(http.MethodPost, "/api/services/undeclare", map[string]string{"id": id})
		do(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": list().Baselines[0].Hash})
		do(http.MethodDelete, "/api/services/baseline?node_id=node-a", nil)
		do(http.MethodPost, "/api/services/undeclare", map[string]string{"id": id})
	}
}

// A baseline covers what runs, and names what does not.
func TestABaselineNamesWhatDoesNotRun(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	down := func(name, origin, enabled string) observed {
		o := with(running(name), `{"active":"inactive","sub":"dead"}`)
		o.labels["origin"], o.enabled = origin, enabled
		return o
	}
	f.units("node-a", running("web.service"), running("signed.service"), running("old.service"))
	f.containers("node-a")
	f.minutes(2)
	f.sign("node-a/systemd/signed.service", "node-a/systemd/old.service")
	f.retire("node-a/systemd/old.service", "")
	f.units("node-a", running("web.service"), down("signed.service", "local", "enabled"), down("old.service", "local", "enabled"),
		down("spare.service", "local", "disabled"), failed("broken.service"),
		down("ssh.service", "package", "enabled"), down("rpcbind.service", "package", "disabled"))
	f.minutes(2)
	b := f.ledger("").Baselines[0]
	want := []services.LeftOut{
		{ID: "service:node-a/systemd/broken.service", Reason: "not_running"},
		{ID: "service:node-a/systemd/spare.service", Reason: "not_running"},
		{ID: "service:node-a/systemd/ssh.service", Reason: "not_running"},
	}
	if b.Hash == "" || b.Services != 1 || !slices.Equal(b.LeftOut, want) {
		t.Errorf("baseline = %+v", b)
	}
	f.signBaseline("node-a")
}
