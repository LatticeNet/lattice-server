package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/attention"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const testDay = 24 * time.Hour

var usedByNginx = []string{"systemd/nginx.service"}

// certExpiring is a 90 day certificate with left to go, used by nginx.
func (f *attentionFixture) certExpiring(name string, left time.Duration) testCert {
	notAfter := f.clock.now().Add(left)
	return testCert{manager: "certbot", name: name, notBefore: notAfter.Add(-90 * testDay), notAfter: notAfter, scheduled: "true", servedBy: usedByNginx}
}

// noUseSeen is c without a service that was seen using it.
func noUseSeen(c testCert) testCert {
	c.servedBy = nil
	return c
}

func (f *attentionFixture) rule(types ...string) {
	f.t.Helper()
	if err := f.store.UpsertNotifyRule(model.NotifyRule{ID: "nr", Name: "phone", Enabled: true, EventTypes: types, ChannelIDs: []string{"nc-phone"}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *attentionFixture) probeCore(running bool) {
	f.srv.noteSingBoxLiveness("node-a", &model.SingBoxRuntime{Running: running, ActiveState: "inactive", ProbedAt: f.clock.now()})
}

// coreMinutes is minutes with a probe that finds sing-box down in each.
func (f *attentionFixture) coreMinutes(n int) []string {
	f.t.Helper()
	got := []string{}
	for range n {
		f.probeCore(false)
		got = append(got, f.minute()...)
	}
	return got
}

func TestEveryAttentionTypeGoesThroughAnExplicitRule(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.rule(EventServiceFailed, EventServiceFixed, EventServiceCrashLoop, EventServiceStable,
		EventControlLost, EventControlRestored, EventCertRenewalFailing, EventCertRenewed)
	report := f.gated("node-a")
	present := report.ForeignTables
	report.ForeignTables = nil
	f.units("node-a", failed("a.service"), looping("b.service", 4), running("nginx.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 10*testDay)}
	open := f.minutes(5)
	report.ForeignTables = present
	f.units("node-a", running("a.service"), running("b.service"), running("nginx.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 89*testDay)}
	over := f.minutes(20)
	types := func(messages []string) []string {
		out := []string{}
		for _, m := range messages {
			kind, _, _ := strings.Cut(m, ": ")
			out = append(out, kind)
		}
		slices.Sort(out)
		return out
	}
	f.sent("open", types(open), EventCertRenewalFailing, EventControlLost, EventServiceCrashLoop, EventServiceFailed)
	f.sent("over", types(over), EventCertRenewed, EventControlRestored, EventServiceFixed, EventServiceStable)
}

func TestAnUnroutedIncidentWaitsForARule(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.rule(EventNodeOffline, EventNodeOnline, EventServiceDown, EventServiceRecovered, EventMonitorDown, EventMonitorRecovered)
	f.gated("node-a").ForeignTables = nil
	f.units("node-a", failed("a.service"), failed("b.service"), failed("c.service"))
	f.sent("no rule names these types", f.minutes(40))
	for _, inc := range f.store.ActiveIncidents() {
		if inc.Notified != "" || !inc.OwedOpen || len(inc.Escalated) != 0 {
			t.Errorf("%s is stored as announced: %+v", inc.Key, inc)
		}
	}
	unrouted := 0
	for _, d := range f.store.NotifyDeliveries(store.NotifyDeliveryFilter{}) {
		if d.Outcome == store.NotifyOutcomeNoRoute {
			unrouted += 1 + d.Repeats
		}
	}
	if unrouted != 2 {
		t.Errorf("the Sent log has %d unrouted messages, want one per type", unrouted)
	}
	f.restart()
	f.sent("after a restart", f.minutes(2))

	f.units("node-a", failed("a.service"), failed("c.service"), running("b.service"))
	f.sent("one is repaired unannounced", f.minutes(2))
	f.rule(EventServiceFailed, EventServiceFixed, EventControlLost, EventControlRestored)
	f.sent("the rule exists", f.minute(), "control.lost: SSH knock gate on name-node-a is missing", "service.failed: 2 services failed")
	f.sent("once", f.minutes(20))
	f.sent("the reminder counts from the message", f.minutes(12), "control.lost: Not acknowledged after 30 min: SSH knock gate on name-node-a is missing")
	f.units("node-a", running("a.service"), failed("c.service"), running("b.service"))
	f.sent("and its recovery", f.minutes(2), "service.fixed: a.service on name-node-a is running again")
}

func TestAnUnroutedRaiseWaitsForARule(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.rule(EventCertRenewalFailing)
	f.units("node-a", running("nginx.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 5*testDay+4*time.Minute)}
	f.sent("warning", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 5 days left")
	f.rule(EventNodeOffline)
	f.sent("critical, with no rule for it", f.minutes(6))
	f.rule(EventCertRenewalFailing)
	f.sent("the rule is back", f.minutes(3), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 4 days left")
}

func TestCertbotWaitsForTheCertificateList(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	units := []observed{failed("certbot.service"), running("nginx.service")}
	f.units("node-a", units...)
	f.sent("an agent that lists no certificates", f.minutes(10))

	due := f.certExpiring("shop.example", 29*testDay)
	quiet := noUseSeen(due)
	quiet.scheduled = "false"
	f.certs["node-a"] = []testCert{quiet}
	f.sent("nothing seen using it, nothing renews it", f.minutes(5))
	f.certs["node-a"] = []testCert{due}
	f.sent("used: one message, about the certificate", f.minutes(10),
		"cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 28 days left")

	// A list that expired is no list.
	g := newAttentionFixture(t, "node-a")
	g.certs["node-a"] = []testCert{g.certExpiring("shop.example", 80*testDay)}
	g.units("node-a", running("nginx.service"))
	g.minutes(1)
	delete(g.certs, "node-a")
	g.minutes(62)
	g.units("node-a", units...)
	g.sent("the list is stale", g.minutes(5))
	g.certs["node-a"] = []testCert{g.certExpiring("shop.example", 80*testDay)}
	g.sent("nothing is due, so certbot itself is the news", g.minutes(3), "service.failed: certbot.service on name-node-a failed")
}

func TestAnOpenCertbotIncidentCarriesTheCause(t *testing.T) {
	setup := func(t *testing.T) *attentionFixture {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", failed("certbot.service"), running("nginx.service"))
		f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 80*testDay)}
		f.sent("nothing due", f.minutes(3), "service.failed: certbot.service on name-node-a failed")
		return f
	}
	t.Run("one without a seen use falls due", func(t *testing.T) {
		f := setup(t)
		old := noUseSeen(f.certExpiring("old.example", 10*testDay))
		old.scheduled = "false"
		f.certs["node-a"] = append(f.certs["node-a"], old)
		f.sent("nothing seen ends nothing", f.minutes(3))
		if got := f.active(); len(got) != 1 {
			t.Fatalf("incidents = %v", got)
		}
	})
	t.Run("a used one falls due", func(t *testing.T) {
		f := setup(t)
		f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 5*testDay+6*time.Minute)}
		f.sent("the operator knows the cause", f.minutes(5))
		f.sent("until it is urgent", f.minutes(5), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 4 days left")
	})
}

func TestAnExpiredLineageNobodyRenewsIsOneCleanupRow(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("certbot.service"), running("nginx.service"))
	old := noUseSeen(f.certExpiring("old.example", -7*testDay+2*time.Minute))
	old.scheduled = "false"
	f.certs["node-a"] = []testCert{old}
	f.sent("before", f.minute())
	if got := f.cleanupNames(); len(got) != 0 {
		t.Fatalf("clean-up before seven days = %v", got)
	}
	f.sent("after", f.minutes(3))
	if got := f.cleanupNames(); !slices.Equal(got, []string{"old.example"}) {
		t.Fatalf("clean-up = %v", got)
	}
	if got := f.active(); len(got) != 0 {
		t.Fatalf("incidents = %v", got)
	}
	old.servedBy = usedByNginx
	f.certs["node-a"] = []testCert{old}
	f.minute()
	if got := f.cleanupNames(); len(got) != 0 {
		t.Fatalf("clean-up of one in use = %v", got)
	}
}

func TestADueLineageWithoutASeenUseIsOneWarning(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("nginx.service"))
	due := noUseSeen(f.certExpiring("shop.example", 5*testDay+5*time.Minute))
	f.certs["node-a"] = []testCert{due}
	f.sent("open", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 5 days left")
	f.sent("past five days, and no reminder", f.minutes(60))
	inc := f.incidents("?state=open")[0]
	if inc.Severity != "warning" || *inc.DaysLeft != 4 || inc.Affects.Status != "unknown" ||
		!strings.HasSuffix(inc.Detail, "No service was seen using it, but Lattice cannot see every use.") {
		t.Fatalf("incident = %+v", inc)
	}
	due.servedBy = usedByNginx
	f.certs["node-a"] = []testCert{due}
	f.sent("a use is seen after all", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 4 days left")
}

func TestAUseThatDisappearsEndsNothing(t *testing.T) {
	for _, scheduled := range []string{"true", "false"} {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("nginx.service"))
		due := f.certExpiring("shop.example", 5*testDay+4*time.Minute)
		due.scheduled = scheduled
		f.certs["node-a"] = []testCert{due}
		f.sent("open", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 5 days left")
		f.certs["node-a"] = []testCert{noUseSeen(due)}
		f.sent("gone", f.minutes(10))
		if inc := f.incidents("?state=open"); len(inc) != 1 || inc[0].Severity != "warning" || *inc[0].DaysLeft != 4 {
			t.Fatalf("incidents = %+v", inc)
		}
		f.certs["node-a"] = []testCert{noUseSeen(f.certExpiring("shop.example", 89*testDay))}
		f.sent("a new certificate", f.minutes(2), "cert.renewed: Certificate shop.example on name-node-a is renewed")
	}
}

func TestTheConsumersFactOfAnOlderAgentIsIgnored(t *testing.T) {
	for _, consumers := range []string{`{"checked":true}`, `{"checked":false,"reason":"pending"}`} {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("nginx.service"))
		due := noUseSeen(f.certExpiring("shop.example", 20*testDay))
		due.consumers = consumers
		f.certs["node-a"] = []testCert{due}
		f.sent(consumers, f.minutes(3), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 19 days left")
		if got := f.cleanupNames(); len(got) != 0 {
			t.Fatalf("clean-up = %v", got)
		}
	}
}

func TestADeadCoreIsNotARetiredCore(t *testing.T) {
	loose := unit("sing-box", "sing-box", "active", "session", "tcp/0.0.0.0:443")
	loose.path, loose.labels = "process/0/sing-box", map[string]string{"supervisor": "process", "uid": "0", "exe": "sing-box"}
	up := unit("sing-box.service", "sing-box", "active", "running")
	const down = "service.down: sing-box down on name-node-a"
	start := func(t *testing.T, core observed) *attentionFixture {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", core, running("web.service"))
		f.probeCore(true)
		f.sent("running", f.minutes(2))
		return f
	}
	t.Run("a bare process that dies leaves the list", func(t *testing.T) {
		f := start(t, loose)
		f.units("node-a", running("web.service"))
		if got := f.coreMinutes(3); len(got) == 0 || got[0] != down {
			t.Fatalf("sent %q", got)
		}
	})
	t.Run("the page is owed when the evaluation runs", func(t *testing.T) {
		f := start(t, loose)
		f.units("node-a", running("web.service"))
		f.probeCore(false)
		f.sent("within the hold", f.minutes(3))
		f.probeCore(false) // opens the incident, and the next sweep evaluates before it sends
		f.reportAll()
		f.srv.attention.evaluatedAt = time.Time{}
		f.sent("the first page", f.sweep(), down)
	})
	t.Run("a disabled unit that ran and crashed", func(t *testing.T) {
		up := up
		up.enabled = "disabled"
		f := start(t, up)
		crashed := failed("sing-box.service")
		crashed.enabled = "disabled"
		f.units("node-a", crashed)
		f.sent("crashed", f.coreMinutes(8), down)
	})
	t.Run("a unit whose file was deleted", func(t *testing.T) {
		f := start(t, up)
		crashed := failed("sing-box.service")
		delete(crashed.labels, "origin")
		f.units("node-a", crashed)
		if got := f.coreMinutes(8); len(got) == 0 || got[0] != down {
			t.Fatalf("sent %q", got)
		}
	})
	t.Run("a core nobody was told about stays", func(t *testing.T) {
		f := start(t, loose)
		f.rule(EventServiceFailed)
		f.units("node-a", running("web.service"))
		f.sent("no rule", f.coreMinutes(6))
		f.rule(EventServiceDown, EventServiceRecovered)
		if got := f.coreMinutes(1); len(got) != 1 || got[0] != down {
			t.Fatalf("sent %q", got)
		}
	})
}

func TestADisabledServiceThatRanAndFailed(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", disabledUnit("hand.service", "active", "running"), running("off.service"))
	f.sent("both run", f.minutes(2))
	f.units("node-a", disabledUnit("hand.service", "failed", "failed"), disabledUnit("off.service", "failed", "failed"))
	f.sent("one crashed, one was switched off", f.minutes(5), "service.failed: hand.service on name-node-a failed")
	f.restart()
	f.sent("the server forgot what it saw", f.minutes(5))
	f.units("node-a", disabledUnit("hand.service", "inactive", "dead"))
	f.sent("stopped", f.minute(), "service.fixed: hand.service on name-node-a is retired")
}

func TestAUnitWithoutAFileIsSwitchedOff(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	left := failed("left.service")
	left.labels = map[string]string{"supervisor": "systemd", "unit": "left.service"}
	f.units("node-a", left, failed("kept.service"))
	f.sent("its file is gone", f.minutes(3), "service.failed: kept.service on name-node-a failed")
	last := running("last.service")
	last.labels = map[string]string{"supervisor": "systemd", "unit": "last.service"}
	f.units("node-a", failed("kept.service"), last)
	f.minutes(2)
	last.state = failed("last.service").state
	f.units("node-a", failed("kept.service"), last)
	f.sent("one that still ran when its file was deleted", f.minutes(3))

	f.restart()
	kept := failed("kept.service")
	kept.labels = map[string]string{"supervisor": "systemd", "unit": "kept.service"}
	f.units("node-a", kept)
	f.sent("then the other's", f.minutes(2), "service.fixed: kept.service on name-node-a is retired")
}

func TestARetiredDigestSaysSo(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b", "node-c")
	monthAgo := f.clock.now().Add(-30 * testDay)
	for _, id := range []string{"node-a", "node-b", "node-c"} {
		f.units(id, running("web.service"))
		if _, _, err := f.store.UpsertSingBoxLiveness(store.SingBoxLiveness{NodeID: id, State: serviceStateDown,
			ProblemSince: monthAgo, NotifiedDownAt: monthAgo, ReceivedAt: f.clock.now()}); err != nil {
			t.Fatal(err)
		}
	}
	f.srv.adoptLegacyAlerts(f.clock.now())
	f.clock.advance(25 * time.Hour)
	f.sent("three removed cores", f.minutes(2), "service.recovered: 3 sing-box cores retired")

	f.units("node-a", failed("a.service"), failed("b.service"), failed("c.service"), failed("d.service"), failed("e.service"))
	f.sent("open", f.minutes(2), "service.failed: 5 services failed")
	off := func(name string) observed { return disabledUnit(name, "inactive", "dead") }
	f.units("node-a", off("a.service"), off("b.service"), failed("c.service"), failed("d.service"), failed("e.service"))
	f.sent("two retired", f.minute(), "service.fixed: 2 services retired")
	f.units("node-a", running("c.service"), failed("d.service"), failed("e.service"))
	f.minute()
	f.units("node-a", running("c.service"), off("d.service"), off("e.service"))
	f.sent("one repaired, two retired", f.minute(), "service.fixed: 1 service no longer failed, 2 retired")
}

func (f *attentionFixture) cleanupNames() []string {
	f.t.Helper()
	f.cookies, f.csrf = loginSession(f.t, f.handler)
	var out struct{ Items []attention.CleanupItem }
	f.get("/api/cleanup", &out)
	names := []string{}
	for _, item := range out.Items {
		names = append(names, item.Name)
	}
	return names
}

func TestOnlyAWholeFreshCertificateListShowsWhatIsLeftOver(t *testing.T) {
	// setup has an open incident and an expired lineage without a seen use.
	setup := func(t *testing.T) (*attentionFixture, testCert) {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("nginx.service"))
		old := noUseSeen(f.certExpiring("old.example", -8*testDay))
		old.scheduled = "false"
		f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 20*testDay), old}
		f.sent("open", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 19 days left")
		if got := f.cleanupNames(); len(got) != 1 {
			t.Fatalf("clean-up = %v", got)
		}
		return f, old
	}
	check := func(f *attentionFixture, incidents, rows int) {
		f.t.Helper()
		if got := f.active(); len(got) != incidents {
			f.t.Fatalf("incidents = %v", got)
		}
		if got := f.cleanupNames(); len(got) != rows {
			f.t.Fatalf("clean-up = %v", got)
		}
	}
	filler := func(f *attentionFixture, n int) []testCert {
		var out []testCert
		for i := range n {
			out = append(out, f.certExpiring(fmt.Sprintf("site-%03d.example", i), 80*testDay))
		}
		return out
	}
	t.Run("a cut list", func(t *testing.T) {
		f, old := setup(t)
		f.certs["node-a"] = append(filler(f, 99), old)
		f.sent("missing from 100", f.minutes(3))
		check(f, 1, 0)
	})
	t.Run("the longest whole list", func(t *testing.T) {
		f, old := setup(t)
		f.certs["node-a"] = append(filler(f, 98), old)
		f.sent("missing from 99", f.minutes(3), "cert.renewed: Certificate shop.example on name-node-a is retired")
		check(f, 0, 1)
	})
	t.Run("a stale list", func(t *testing.T) {
		f, _ := setup(t)
		f.certs["node-a"] = []testCert{}
		f.postCerts("node-a") // the agent's last word before it stops reporting
		delete(f.certs, "node-a")
		f.clock.advance(61 * time.Minute)
		f.sent("no certificate on an old list", f.sweep())
		check(f, 1, 0)
	})
	t.Run("stale facts on a current list", func(t *testing.T) {
		f, old := setup(t)
		f.certs["node-a"] = []testCert{old}
		f.shortCertFacts = true
		f.clock.advance(time.Second)
		f.postCerts("node-a")
		delete(f.certs, "node-a")
		f.clock.advance(5 * time.Minute)
		f.sweep()
		check(f, 0, 0)
	})
}

// A link says that a service serves the certificate. Once its evidence is old it
// must not keep an expired certificate off the clean-up list.
type snapshotHost struct {
	nodes []model.Node
	snap  graph.NodeSnapshot
}

func (h snapshotHost) Nodes() []model.Node { return h.nodes }

func (h snapshotHost) NodeSnapshot(context.Context, []string, ...string) (graph.NodeSnapshot, error) {
	return h.snap, nil
}

func TestAnExpiredLinkProvesNothing(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("nginx.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", -8*testDay)}
	f.minutes(1)
	now := f.clock.now()
	nodes := f.store.Nodes()
	snap, err := f.graph.NodeSnapshot(t.Context(), []string{"node-a"}, attention.EntityKinds...)
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for i, e := range snap.Edges {
		if e.Rel == "secured_by" {
			old := now.Add(-time.Hour)
			snap.Edges[i].ExpiresAt = &old
			links++
		}
	}
	items, err := attention.Cleanup(t.Context(), snapshotHost{nodes, snap}, now, nil, func(string) bool { return true })
	if err != nil || links != 1 || len(items) != 1 || items[0].Name != "shop.example" {
		t.Fatalf("links=%d items=%+v err=%v", links, items, err)
	}
}

func TestScansFarApartAreNotInARow(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	report := f.gated("node-a")
	report.ForeignTables = nil
	f.units("node-a", failed("backup.service"))
	units := f.lists["node-a/units"]
	f.sent("one of each", f.minute())
	f.silence("node-a")
	f.sent("six hours of silence", f.minutes(360))
	f.units("node-a", units...)
	f.guards["node-a"] = report
	f.sent("one more of each", f.minute())
	f.sent("a second scan in a row", f.minute(), "service.failed: backup.service on name-node-a failed")
	f.sent("and three minutes without the gate", f.minutes(2), "control.lost: SSH knock gate on name-node-a is missing")
}

func TestAShortLivedCertificateIsOverdueBeforeItExpires(t *testing.T) {
	// 160 hours: a window of 53 h 20 min, and a third of it as grace.
	for _, tc := range []struct {
		left time.Duration
		open bool
	}{{36 * time.Hour, false}, {35 * time.Hour, true}} {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("nginx.service"))
		c := f.certExpiring("shop.example", tc.left)
		c.notBefore = c.notAfter.Add(-160 * time.Hour)
		f.certs["node-a"] = []testCert{c}
		if got := f.minutes(2); (len(got) == 1) != tc.open {
			t.Errorf("%s left: sent %q", tc.left, got)
		}
	}
}

func TestIncidentsShowASubjectOnlyToWhoMayReadIt(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.gated("node-a").ForeignTables = nil
	f.units("node-a", failed("payroll.service"), running("nginx.service"), failed("sing-box.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 20*testDay)}
	if _, err := f.store.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: "node-a", Managed: true, AppliedTableSHA: strings.Repeat("a", 64), LastAppliedAt: f.clock.now()}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		f.probeCore(false)
		f.minutes(2)
	}
	words := map[string]string{"unit": "payroll", "certificate": "shop.example", "gate": "knock", "firewall": "Inbound firewall", "core unit": "sing-box.service"}
	for _, tc := range []struct {
		scopes []string
		sees   []string
	}{
		{[]string{"monitor:read"}, nil},
		{[]string{"monitor:read", "node:read"}, []string{"unit", "certificate", "core unit"}},
		{[]string{"monitor:read", "sshguard:read"}, nil},
		{[]string{"monitor:read", "sshguard:read", "network:plan"}, []string{"gate"}},
		{[]string{"monitor:read", "netguard:read"}, []string{"firewall"}},
	} {
		token := createPAT(t, f.handler, f.cookies, f.csrf, tc.scopes, nil)
		body := readAll(t, doBearerJSON(t, f.handler, http.MethodGet, "/api/incidents", "", token))
		var out incidentListResponse
		if err := json.Unmarshal([]byte(body), &out); err != nil || len(out.Incidents) != 5 {
			t.Fatalf("%v: %d incidents, err %v", tc.scopes, len(out.Incidents), err)
		}
		for name, word := range words {
			if strings.Contains(body, word) != slices.Contains(tc.sees, name) {
				t.Errorf("%v: %q in the answer = %v", tc.scopes, word, !slices.Contains(tc.sees, name))
			}
		}
		for _, inc := range out.Incidents {
			if inc.ID == "" || inc.Kind == "" || inc.Severity == "" || inc.NodeID != "node-a" || inc.Title == "" || inc.State != "open" {
				t.Errorf("%v: incident lost more than its subject: %+v", tc.scopes, inc)
			}
		}
	}

	// The answers of the actions show no more than the list.
	inc := f.store.ActiveIncidents()
	i := slices.IndexFunc(inc, func(inc store.Incident) bool { return inc.Kind == EventServiceFailed })
	token := createPAT(t, f.handler, f.cookies, f.csrf, []string{"monitor:read", "monitor:admin"}, nil)
	for action, extra := range map[string]string{"ack": "", "unack": "", "snooze": `,"minutes":5`} {
		res := doBearerJSON(t, f.handler, http.MethodPost, "/api/incidents/"+action, fmt.Sprintf(`{"id":%q%s}`, inc[i].ID, extra), token)
		if body := readAll(t, res); res.StatusCode != http.StatusOK || strings.Contains(body, "payroll") {
			t.Errorf("%s = %d %s", action, res.StatusCode, body)
		}
	}
}

// A lineage whose file could not be read may be the one that certbot fails to
// renew, so it does not count as one that needs no message.
func TestAnUnreadableLineageDoesNotSilenceCertbot(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", failed("certbot.service"), running("nginx.service"))
	quiet := noUseSeen(f.certExpiring("old.example", 10*testDay))
	quiet.scheduled = "false"
	unread := f.certExpiring("shop.example", 80*testDay)
	unread.unreadable = true
	f.certs["node-a"] = []testCert{quiet, unread}
	f.sent("certbot itself", f.minutes(3), "service.failed: certbot.service on name-node-a failed")
	if got := f.cleanupNames(); len(got) != 0 {
		t.Fatalf("clean-up = %v", got)
	}
}

// Within the grace no certificate says that certbot is in trouble, so certbot
// has to say it, also beside a lineage that needs no message.
func TestALoopingCertbotIsToldWhileNoCertificateSaysIt(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", looping("certbot.service", 7), running("nginx.service"))
	quiet := noUseSeen(f.certExpiring("old.example", 10*testDay))
	quiet.scheduled = "false"
	f.certs["node-a"] = []testCert{quiet, f.certExpiring("shop.example", 28*testDay)}
	f.sent("certbot itself", f.minutes(3), "service.crash_loop: certbot.service on name-node-a keeps restarting")
}

func TestAUnitDisabledWhileItRanAndThenFailedIsOneIncident(t *testing.T) {
	const opened = "service.failed: hand.service on name-node-a failed"
	setup := func(t *testing.T) *attentionFixture {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("hand.service"))
		f.minutes(2)
		f.units("node-a", disabledUnit("hand.service", "active", "running"))
		f.minutes(2)
		f.units("node-a", disabledUnit("hand.service", "failed", "failed"))
		f.sent("failed", f.minutes(90), opened)
		if inc := f.incidents("?state=open"); len(inc) != 1 || inc[0].Flaps != 0 {
			t.Fatalf("incidents = %+v", inc)
		}
		return f
	}
	t.Run("works", func(t *testing.T) {
		f := setup(t)
		f.units("node-a", disabledUnit("hand.service", "active", "running"))
		f.sent("works", f.minutes(3), "service.fixed: hand.service on name-node-a is running again")
	})
	t.Run("stopped", func(t *testing.T) {
		f := setup(t)
		f.units("node-a", disabledUnit("hand.service", "inactive", "dead"))
		f.sent("stopped", f.minutes(3), "service.fixed: hand.service on name-node-a is retired")
	})
	t.Run("gone", func(t *testing.T) {
		f := setup(t)
		f.units("node-a", running("web.service"))
		f.sent("gone", f.minutes(3), "service.fixed: hand.service on name-node-a is retired")
	})
}

// The first report of an agent has the lineages and no links: it has not asked
// anybody yet.
func TestAnAgentThatStartsSaysNothingAboutUses(t *testing.T) {
	setup := func(t *testing.T, left time.Duration) (*attentionFixture, testCert) {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", failed("certbot.service"), failed("nginx.service"))
		return f, f.certExpiring("shop.example", left)
	}
	t.Run("nothing is known yet", func(t *testing.T) {
		for title, left := range map[string]time.Duration{"9 days left": 10*testDay - time.Hour, "2 days left": 3*testDay - time.Hour} {
			for _, scheduled := range []string{"true", "false", ""} {
				f, due := setup(t, left)
				due.scheduled = scheduled
				f.units("node-a", failed("certbot.service"), running("nginx.service"))
				f.certs["node-a"] = []testCert{noUseSeen(due)}
				f.sent("no links yet", f.minute())
				// The same report is still the last one when the next evaluations run.
				delete(f.certs, "node-a")
				f.sent("no new report", f.minutes(3))
				f.certs["node-a"] = []testCert{due}
				f.sent("links", f.minutes(3), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: "+title)
				if inc := f.incidents("?state=open")[0]; inc.Affects.Status != "named" || (inc.Severity == "critical") != (left < 5*testDay) {
					t.Fatalf("incident = %+v", inc)
				}
			}
		}
	})
	t.Run("open incidents stay as they are", func(t *testing.T) {
		f, due := setup(t, 3*testDay-time.Hour)
		f.certs["node-a"] = []testCert{due}
		if got := f.minutes(3); len(got) != 2 {
			t.Fatalf("sent %q", got)
		}
		texts := func() string {
			out := ""
			for _, inc := range f.store.ActiveIncidents() {
				out += fmt.Sprintf("%s %s %s %s %v\n", inc.Key, inc.Severity, inc.Title, inc.Detail, *inc.Affects)
			}
			return out
		}
		before := texts()
		for _, name := range []string{"shop.example", "nginx.service"} {
			if !strings.Contains(before, name) {
				t.Fatalf("incidents = %s", before)
			}
		}
		for range 3 {
			f.certs["node-a"] = []testCert{noUseSeen(due)}
			f.sent("agent started", f.minute())
			if got := texts(); got != before {
				t.Fatalf("changed from\n%s to\n%s", before, got)
			}
			f.certs["node-a"] = []testCert{due}
			f.sent("links", f.minutes(2))
		}
	})
	t.Run("the server started as well", func(t *testing.T) {
		for _, scheduled := range []string{"true", "false"} {
			f, due := setup(t, 3*testDay-time.Hour)
			due.scheduled = scheduled
			f.units("node-a", running("nginx.service"))
			f.certs["node-a"] = []testCert{due}
			f.minutes(2)
			before := f.incidents("?state=open")[0]
			f.restart()
			f.certs["node-a"] = []testCert{noUseSeen(due)}
			f.sent("no links yet", f.minute())
			if got := f.incidents("?state=open")[0]; got.Detail != before.Detail || got.Severity != before.Severity || got.Affects.Status != "named" {
				t.Fatalf("scheduled %s: incident = %+v", scheduled, got)
			}
		}
	})
	t.Run("certbot's own incident names the same hosts", func(t *testing.T) {
		f, healthy := setup(t, 80*testDay)
		f.units("node-a", failed("certbot.service"), running("nginx.service"))
		f.certs["node-a"] = []testCert{healthy}
		f.sent("open", f.minutes(3), "service.failed: certbot.service on name-node-a failed")
		before := f.incidents("?state=open")[0]
		f.certs["node-a"] = []testCert{noUseSeen(healthy)}
		f.sent("agent started", f.minute())
		if got := f.incidents("?state=open")[0]; !strings.Contains(before.Detail, "shop.example") || got.Detail != before.Detail {
			t.Fatalf("detail = %q, was %q", got.Detail, before.Detail)
		}
	})
}

func TestNoUseSeenTakesTwoReportsOfTheAgent(t *testing.T) {
	const opened = "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 9 days left"
	setup := func(t *testing.T) (*attentionFixture, testCert) {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", running("nginx.service"))
		return f, noUseSeen(f.certExpiring("shop.example", 10*testDay-time.Hour))
	}
	t.Run("the second one is only a hash", func(t *testing.T) {
		f, due := setup(t)
		f.certs["node-a"] = []testCert{due}
		f.clock.advance(time.Minute)
		hash := f.postCerts("node-a")
		delete(f.certs, "node-a")
		f.sent("one report", f.minutes(5))
		batch := model.FactBatch{NodeID: "node-a", Collector: "certs", Schema: model.GraphSchemaV1, TTLSec: 3600, Hash: hash, ObservedAt: f.clock.now()}
		if rec := doAgentRaw(t, f.handler, http.MethodPost, "/api/agent/facts", string(mustJSON(t, batch)), f.tokens["node-a"]); !strings.Contains(rec.Body.String(), `"skipped":true`) {
			t.Fatalf("hash-only report = %s", rec.Body)
		}
		f.sent("two reports", f.minute(), opened)
	})
	t.Run("they have to agree about the schedule", func(t *testing.T) {
		f, due := setup(t)
		blind := due
		blind.scheduled = ""
		for range 3 {
			f.certs["node-a"] = []testCert{due}
			f.sent("scheduled", f.minute())
			f.certs["node-a"] = []testCert{blind}
			f.sent("cannot tell", f.minutes(2))
		}
		f.certs["node-a"] = []testCert{due}
		f.sent("scheduled twice", f.minutes(2), opened)
	})
	t.Run("in a row", func(t *testing.T) {
		f, due := setup(t)
		f.certs["node-a"] = []testCert{due}
		f.sent("one", f.minute())
		delete(f.certs, "node-a")
		f.clock.advance(3 * time.Hour)
		f.certs["node-a"] = []testCert{due}
		f.sent("one more after hours of silence", f.minute())
		f.sent("two", f.minute(), opened)
	})
	t.Run("one report without a schedule sends nothing", func(t *testing.T) {
		f, _ := setup(t)
		list := func(scheduled string) []testCert {
			var out []testCert
			for _, name := range []string{"a.example", "b.example", "c.example"} {
				c := noUseSeen(f.certExpiring(name, -3*testDay))
				c.scheduled = scheduled
				out = append(out, c)
			}
			return out
		}
		f.certs["node-a"] = list("false")
		f.sent("quiet", f.minutes(3))
		f.certs["node-a"] = list("")
		f.sent("systemctl did not answer", f.minutes(3))
		f.certs["node-a"] = list("false")
		f.sent("it answers again", f.minutes(3))
		if got := f.active(); len(got) != 0 {
			t.Fatalf("incidents = %v", got)
		}
	})
}

func TestAUseThatWasSeenKeepsACertificateOffTheCleanupListForOneReport(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("nginx.service"))
	old := f.certExpiring("shop.example", -8*testDay)
	f.certs["node-a"] = []testCert{old}
	f.minutes(2)
	f.certs["node-a"] = []testCert{noUseSeen(old)}
	f.minute()
	if got := f.cleanupNames(); len(got) != 0 {
		t.Fatalf("after one report without the use: %v", got)
	}
	f.minute()
	if got := f.cleanupNames(); len(got) != 1 {
		t.Fatalf("after two: %v", got)
	}
}

func TestAWatchedEndpointCountsAsUsed(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	target := noUseSeen(f.certExpiring("shop.example", 2*testDay+time.Hour))
	target.manager, target.scheduled = "target", ""
	f.certs["node-a"] = []testCert{target}
	f.sent("one critical message", f.minutes(3), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 2 days left")
	if inc := f.incidents("?state=open")[0]; inc.Severity != "critical" || strings.Contains(inc.Detail, "No service was seen") {
		t.Fatalf("incident = %+v", inc)
	}
	f.clock.advance(12 * testDay)
	f.minute()
	if got := f.cleanupNames(); len(got) != 0 {
		t.Fatalf("clean-up = %v", got)
	}
}

func TestAnAbsentCoreIsRetiredAfterADay(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	loose := unit("sing-box", "sing-box", "active", "session", "tcp/0.0.0.0:443")
	loose.path, loose.labels = "process/0/sing-box", map[string]string{"supervisor": "process", "uid": "0", "exe": "sing-box"}
	f.units("node-a", loose)
	f.probeCore(true)
	f.minutes(2)
	f.units("node-a", running("web.service"))
	f.sent("died", f.coreMinutes(10), "service.down: sing-box down on name-node-a")
	opened := f.incidents("?state=open")[0].OpenedAt
	f.clock.set(opened.Add(24*time.Hour - 2*time.Minute))
	if got := f.coreMinutes(2); slices.Contains(got, "service.recovered: sing-box on name-node-a is retired") {
		t.Fatalf("within a day: %q", got)
	}
	f.sent("older than a day", f.coreMinutes(1), "service.recovered: sing-box on name-node-a is retired")
}

func TestADisabledNodeEndsItsAttentionIncidents(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	for _, id := range []string{"node-a", "node-b"} {
		f.gated(id).ForeignTables = nil
		f.units(id, failed("backup.service"), looping("worker.service", 7), running("nginx.service"))
		f.certs[id] = []testCert{f.certExpiring("shop.example", 20*testDay)}
	}
	f.minutes(5)
	if got := f.active(); len(got) != 8 {
		t.Fatalf("incidents = %v", got)
	}
	disable := func(disabled bool) {
		res := doJSON(t, f.handler, http.MethodPost, "/api/nodes/disable", fmt.Sprintf(`{"node_id":"node-a","disabled":%t}`, disabled), f.cookies, f.csrf)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("disable = %d", res.StatusCode)
		}
	}
	lists, certs, guard := f.lists["node-a/units"], f.certs["node-a"], f.guards["node-a"]
	disable(true)
	f.silence("node-a")
	f.sent("retired", f.minute(), "cert.renewed: Certificate shop.example on name-node-a is retired", "control.restored: SSH knock gate on name-node-a is retired",
		"service.fixed: backup.service on name-node-a is retired", "service.stable: worker.service on name-node-a is retired")
	if got := f.active(); len(got) != 4 || slices.ContainsFunc(got, func(key string) bool { return strings.Contains(key, "node-a") }) {
		t.Fatalf("incidents = %v", got)
	}
	f.sent("only the other node is reminded of", f.minutes(35), "control.lost: Not acknowledged after 30 min: SSH knock gate on name-node-b is missing")

	disable(false)
	f.lists["node-a/units"], f.certs["node-a"], f.guards["node-a"] = lists, certs, guard
	if got := f.minutes(5); len(got) != 4 {
		t.Fatalf("enabled again: %q", got)
	}
}

// Agents before the lineages name a certificate by its fingerprint. Such a list
// says nothing about lineages, however short it is.
func TestAListOfOldCertificateIDsIsNotAWholeList(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("nginx.service"))
	f.certs["node-a"] = []testCert{f.certExpiring("shop.example", 20*testDay)}
	f.sent("open", f.minutes(2), "cert.renewal_failing: Certificate shop.example on name-node-a is not being renewed: 19 days left")
	delete(f.certs, "node-a")
	f.units("node-a", running("nginx.service"), failed("certbot.service"))
	const old = "cert:node-a/5f1c2a"
	for range 3 {
		f.clock.advance(time.Minute)
		f.post(model.FactBatch{NodeID: "node-a", Collector: "certs", Schema: model.GraphSchemaV1, TTLSec: 3600,
			Entities: []model.GraphEntity{{ID: old, Kind: "cert"}},
			Facts:    []model.GraphFact{{Entity: old, Key: "tls.not_after", Value: json.RawMessage(`"2027-01-01T00:00:00Z"`)}}})
		f.reportAll()
		f.sent("an agent rolled back", f.sweep())
	}
	if got := f.active(); !slices.Equal(got, []string{"cert.renewal_failing/node-a/lineage/certbot/shop.example"}) {
		t.Fatalf("incidents = %v", got)
	}

	// Without an incident of a certificate, nothing says why certbot fails.
	g := newAttentionFixture(t, "node-a")
	g.units("node-a", failed("certbot.service"))
	for range 3 {
		g.clock.advance(time.Minute)
		g.post(model.FactBatch{NodeID: "node-a", Collector: "certs", Schema: model.GraphSchemaV1, TTLSec: 3600, Entities: []model.GraphEntity{{ID: old, Kind: "cert"}}})
		g.reportAll()
		g.sent("certbot waits for the list", g.sweep())
	}
}

// Several nodes were hardened before task results reached the approvals. Their
// only arm wrote an sshd drop-in, and both records were later dismissed as
// superseded. Lattice never put a gate there.
func TestAHardeningOnlyArmPromisesNoGate(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	enrolSSHGuard(t, f.store, "node-a")
	enrolSSHGuard(t, f.store, "node-b")
	at := f.clock.now().Add(-30 * testDay)
	arm := func(node string, ports []int, mgmt []string) {
		seedSSHGuardArm(t, f.store, model.Approval{ID: "arm-" + node, NodeID: node, Status: model.ApprovalApproved, CreatedAt: at, UpdatedAt: at}, ports, mgmt)
		seedSSHGuardConfirm(t, f.store, model.Approval{ID: "confirm-" + node, NodeID: node, Status: model.ApprovalApproved, CreatedAt: at.Add(time.Minute), UpdatedAt: at.Add(time.Minute)})
		dismissAsSuperseded(t, f.handler, f.cookies, f.csrf, "arm-"+node)
		dismissAsSuperseded(t, f.handler, f.cookies, f.csrf, "confirm-"+node)
		f.guards[node] = &model.GuardNodeReality{NFTVersion: "1.0.9", ForeignTables: []string{"inet docker"}}
	}
	arm("node-a", nil, nil)
	arm("node-b", knockTestPorts, []string{"203.0.113.5"}) // the same history with a gate
	f.sent("only the gate that was installed", f.minutes(10), "control.lost: SSH knock gate on name-node-b is missing")
	if got := f.active(); !slices.Equal(got, []string{"control.lost/node-b/knock-gate"}) {
		t.Fatalf("incidents = %v", got)
	}
}

// A newer server can leave incidents of a kind this one does not know. Whether
// their text names something on a node is not known either, so without node:read
// they say no more than that something is wrong there.
func TestAnIncidentOfAnUnknownKindIsHiddenWithoutNodeRead(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	now := f.clock.now()
	if err := f.store.PutIncidents(
		store.Incident{ID: "inc-new", Key: "future.kind/node-a/process/0/secretd", Kind: "future.kind", Severity: "warning", NodeID: "node-a",
			Subject: "secretd on name-node-a", State: store.IncidentStateOpen, Title: "secretd listens", Detail: "secretd listens on tcp 4444", Line: "secretd: tcp 4444",
			SubjectKind: "service", SubjectID: "service:node-a/process/0/secretd", Advice: "secretd", Result: "4444", OpenedAt: now, FirstOpenedAt: now, UpdatedAt: now},
		store.Incident{ID: "inc-over", Key: "future.kind/node-a/process/0/secretd2", Kind: "future.kind", Severity: "warning", NodeID: "node-a",
			Subject: "secretd2 on name-node-a", State: store.IncidentStateResolved, Title: "secretd2 listens", RecoveryTitle: "secretd2 is gone", RecoveryDetail: "secretd2", RecoveryLine: "secretd2",
			OpenedAt: now, FirstOpenedAt: now, ResolvedAt: now, UpdatedAt: now},
		store.Incident{ID: "inc-offline", Key: "node.offline/node-a", Kind: EventNodeOffline, Severity: "critical", NodeID: "node-a",
			Subject: "name-node-a", State: store.IncidentStateOpen, Title: "Lattice node offline: name-node-a", OpenedAt: now, FirstOpenedAt: now, UpdatedAt: now},
	); err != nil {
		t.Fatal(err)
	}
	see := func(scopes ...string) string {
		res := doBearerJSON(t, f.handler, http.MethodGet, "/api/incidents", "", createPAT(t, f.handler, f.cookies, f.csrf, scopes, nil))
		var out incidentListResponse
		decodeOK(t, res, "incidents", &out)
		if len(out.Incidents) != 3 {
			t.Fatalf("%v sees %d incidents", scopes, len(out.Incidents))
		}
		return string(mustJSON(t, out.Incidents))
	}
	hidden := see("monitor:read")
	if strings.Contains(hidden, "secretd") || strings.Contains(hidden, "4444") {
		t.Errorf("without node:read: %s", hidden)
	}
	if !strings.Contains(hidden, "Lattice node offline: name-node-a") {
		t.Errorf("a known kind that names only its node lost its text: %s", hidden)
	}
	if shown := see("monitor:read", "node:read"); !strings.Contains(shown, "secretd listens on tcp 4444") {
		t.Errorf("with node:read: %s", shown)
	}
}
