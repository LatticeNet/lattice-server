package server

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

// These hold that "two reports in a row" means reports and not evaluations. What
// comes between two of them counts, also when nobody looked at it.

// between reports once without an evaluation, half a minute after the last one.
func (f *attentionFixture) between(b model.FactBatch) {
	f.t.Helper()
	f.clock.advance(30 * time.Second)
	f.post(b)
}

// after evaluates half a minute later, with what every node reports then.
func (f *attentionFixture) after() []string {
	f.t.Helper()
	f.clock.advance(30 * time.Second)
	f.reportAll()
	return f.sweep()
}

func (f *attentionFixture) level(nodeID, level string) {
	f.t.Helper()
	f.clock.advance(time.Second)
	if rec := doAgentRaw(f.t, f.handler, http.MethodPost, "/api/agent/hello", fmt.Sprintf(`{"node_id":%q,"version":"0.4.0","level":%q}`, nodeID, level), f.tokens[nodeID]); rec.Code != http.StatusOK {
		f.t.Fatalf("hello = %d %s", rec.Code, rec.Body)
	}
}

func TestWhatNobodyEvaluatedBreaksARow(t *testing.T) {
	const opened = "exposure.unexpected: web.service on name-node-a listens on an undeclared port"
	quiet, open := listening("web.service", "tcp/*:80"), listening("web.service", "tcp/*:80", "tcp/*:81")
	undated := func(f *attentionFixture, o observed) {
		b := f.batch("node-a", "units", o)
		b.Hash = "undated"
		f.clock.advance(30 * time.Second)
		f.deliver(b)
	}
	for name, between := range map[string]func(f *attentionFixture, same, other observed){
		"a report that says otherwise": func(f *attentionFixture, _, other observed) { f.between(f.batch("node-a", "units", other)) },
		"a cut list": func(f *attentionFixture, same, _ observed) {
			f.between(f.batch("node-a", "units", append(many(499), same)...))
		},
		"a report without a time": func(f *attentionFixture, same, _ observed) { undated(f, same) },
		"a private moment": func(f *attentionFixture, _, _ observed) {
			f.clock.advance(28 * time.Second)
			f.level("node-a", model.AgentLevelPrivate)
			f.level("node-a", model.AgentLevelOpen)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttentionFixture(t, "node-a")
			f.units("node-a", quiet)
			f.containers("node-a")
			f.minutes(2)
			f.signBaseline("node-a")
			f.minutes(2)

			f.units("node-a", open)
			f.sent("once", f.minute())
			between(f, open, quiet)
			f.sent("and once after it", f.after())
			f.sent("twice", f.minute(), opened)

			f.units("node-a", quiet)
			f.sent("closed once", f.minute())
			between(f, quiet, open)
			f.sent("and once after it", f.after())
			if len(f.active()) != 1 {
				t.Fatalf("incidents = %v", f.active())
			}
			f.sent("closed twice", f.minute(), "exposure.closed: web.service on name-node-a no longer listens on an undeclared port")
		})
	}
}

// The same rule for a unit that failed.
func TestAFailureIsCountedByReports(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	f.units("node-a", running("job.service"))
	f.minutes(2)
	f.units("node-a", failed("job.service"))
	f.sent("once", f.minute())
	f.between(f.batch("node-a", "units", running("job.service")))
	f.sent("and once after it worked", f.after())
	f.sent("twice", f.minute(), "service.failed: job.service on name-node-a failed")
	f.units("node-a", running("job.service"))
	f.sent("works once", f.minute())
	f.between(f.batch("node-a", "units", failed("job.service")))
	f.sent("and once after it failed", f.after())
	f.sent("works twice", f.minute(), "service.fixed: job.service on name-node-a is running again")
}

// A capture that cannot be right is no evidence for a signature, however often it
// is delivered, and none for the report after it.
func TestADoubtedCaptureSignsNothing(t *testing.T) {
	for name, ahead := range map[string]time.Duration{"a little ahead": 5*time.Minute + 30*time.Second, "an hour ahead": time.Hour} {
		t.Run(name, func(t *testing.T) {
			f := newAttentionFixture(t, "node-a")
			f.units("node-a", listening("web.service", "tcp/*:80"))
			f.minutes(3)
			delete(f.lists, "node-a/units")
			f.minutes(6) // the last report expires
			doubted := f.batch("node-a", "units", listening("web.service", "tcp/*:80", "tcp/*:81"))
			doubted.Hash, doubted.ObservedAt = "doubted", f.clock.now().Add(ahead)
			unsignable := func(when string) {
				t.Helper()
				if s := f.row("node-a/systemd/web.service"); s.Signable {
					t.Errorf("%s: signable, proposed %+v", when, s.Proposed)
				}
			}
			for i := range 4 {
				f.deliver(doubted)
				unsignable(fmt.Sprintf("delivery %d", i+1))
				f.clock.advance(time.Minute)
			}
			f.units("node-a", listening("web.service", "tcp/*:80", "tcp/*:81"))
			f.minute()
			unsignable("one good report after it")
			f.minute()
			if s := f.row("node-a/systemd/web.service"); !s.Signable {
				t.Errorf("two good reports: %s", s.SignableReason)
			}
		})
	}
}

// A port that is signed stays signed while it is missing from one report only.
func TestARenewalKeepsWhatOneReportMissed(t *testing.T) {
	f := newAttentionFixture(t, "node-a")
	pool := func(ports ...string) { f.units("node-a", listening("pool.service", ports...)) }
	f.containers("node-a")
	pool("tcp/*:20000-20999")
	f.minutes(2)
	f.signBaseline("node-a")
	f.minute()
	for _, hole := range []int{20011, 20500} {
		pool(fmt.Sprintf("tcp/*:20000-%d", hole-1), fmt.Sprintf("tcp/*:%d-20999", hole+1))
		f.sent("one is missing", f.minute())
		f.signBaseline("node-a")
		f.sign("node-a/systemd/pool.service")
		pool("tcp/*:20000-20999")
		f.sent("it is back", f.minute())
		if p := f.row("node-a/systemd/pool.service").Proposed; p == nil || len(p.SeenOnce) != 0 || !slices.Equal(p.Listen, []string{"tcp/*:20000-20999"}) {
			t.Errorf("proposed = %+v", p)
		}
		f.signBaseline("node-a")
		f.sign("node-a/systemd/pool.service")
		f.sent("nothing is news", f.minutes(4))
	}
	// A port that is new is still seen once, and one that is gone twice is given up.
	pool("tcp/*:20000-20998", "tcp/*:30000")
	f.minute()
	if p := f.row("node-a/systemd/pool.service").Proposed; p == nil || !slices.Equal(p.SeenOnce, []string{"tcp/*:30000"}) || !slices.Equal(p.Listen, []string{"tcp/*:20000-20999"}) {
		t.Errorf("once: %+v", p)
	}
	f.minute()
	if p := f.row("node-a/systemd/pool.service").Proposed; p == nil || len(p.SeenOnce) != 0 || !slices.Equal(p.Listen, []string{"tcp/*:20000-20998", "tcp/*:30000"}) {
		t.Errorf("twice: %+v", p)
	}
}

// systemd holds the socket of ssh until a connection starts the service, and is
// not listed while the service has it.
func TestARenewalKeepsWhatIsNotListed(t *testing.T) {
	const holderID = "service:node-a/systemd/init.scope"
	f := newAttentionFixture(t, "node-a")
	f.containers("node-a")
	packaged := func(o observed, enabled string) observed {
		o.labels["origin"], o.enabled = "package", enabled
		return o
	}
	holder := packaged(unit("init.scope", "systemd", "active", "running", "tcp/*:2222"), "static")
	idle := packaged(unit("ssh.service", "", "inactive", "dead"), "disabled")
	busy := packaged(unit("ssh.service", "sshd", "active", "running", "tcp/*:2222"), "disabled")
	signNow := func(leftOut ...services.LeftOut) {
		t.Helper()
		b := f.ledger("").Baselines[0]
		if !slices.Equal(b.LeftOut, leftOut) {
			t.Errorf("left out = %v, want %v", b.LeftOut, leftOut)
		}
		if status := f.call(http.MethodPost, "/api/services/baseline", map[string]string{"node_id": "node-a", "hash": b.Hash}, nil); status != http.StatusOK {
			t.Fatalf("baseline %+v = %d", b, status)
		}
	}
	held := func(want ...string) {
		t.Helper()
		if got := f.store.ServiceLedger().Baselines["node-a"].SystemListen["systemd/init.scope"]; !slices.Equal(got, want) {
			t.Errorf("systemd listens on %v, want %v", got, want)
		}
	}
	unlisted := services.LeftOut{ID: holderID, Reason: services.ReasonNotListedNow}

	f.units("node-a", running("web.service"), holder, idle)
	f.minutes(2)
	signNow(services.LeftOut{ID: "service:node-a/systemd/ssh.service", Reason: services.ReasonNotRunning})
	f.units("node-a", running("web.service"), busy)
	f.sent("a connection", f.minute())
	signNow(services.LeftOut{ID: "service:node-a/systemd/ssh.service", Reason: services.ReasonStarting}, unlisted)
	held("tcp/*:2222")
	f.units("node-a", running("web.service"), holder, idle)
	f.sent("systemd has it again", f.minutes(4))

	// However long it is not listed.
	f.units("node-a", running("web.service"))
	f.minutes(5)
	signNow(unlisted)
	signNow(unlisted)
	held("tcp/*:2222")
	f.units("node-a", running("web.service"), holder)
	f.sent("back after a while", f.minutes(4))

	// Without the baseline nothing is kept.
	f.units("node-a", running("web.service"))
	f.minutes(2)
	if status := f.call(http.MethodDelete, "/api/services/baseline?node_id=node-a", nil, nil); status != http.StatusOK {
		t.Fatalf("remove = %d", status)
	}
	signNow()
	held()
}

// What an operator decides ends an incident whether or not the node reports.
func TestADecisionEndsAnIncidentOfANodeThatWithholds(t *testing.T) {
	setup := func(t *testing.T) *attentionFixture {
		f := newAttentionFixture(t, "node-a")
		f.units("node-a", listening("web.service", "tcp/*:80"), running("api.service"), running("old.service"))
		f.containers("node-a")
		f.minutes(2)
		f.signBaseline("node-a")
		f.minute()
		f.units("node-a", listening("web.service", "tcp/*:80", "tcp/*:81"), unit("api.service", "other", "active", "running"), unit("old.service", "other", "active", "running"))
		if got := f.minutes(2); len(got) != 2 || len(f.active()) != 3 {
			t.Fatalf("open: %q %v", got, f.active())
		}
		f.silence("node-a")
		f.level("node-a", model.AgentLevelPrivate)
		f.sent("withheld", f.minutes(3))
		return f
	}
	f := setup(t)
	do := func(method, path string, body any) {
		t.Helper()
		if status := f.call(method, path, body, nil); status != http.StatusOK {
			t.Fatalf("%s %s = %d", method, path, status)
		}
	}
	do(http.MethodDelete, "/api/services/baseline?node_id=node-a", nil)
	f.sent("the baseline is removed", f.minute(), "exposure.closed: web.service on name-node-a is retired")
	do(http.MethodPost, "/api/services/undeclare", map[string]string{"id": "service:node-a/systemd/api.service"})
	f.sent("undeclared", f.minute(), "ledger.balanced: api.service on name-node-a is retired")
	do(http.MethodPost, "/api/services/retire", map[string]string{"id": "service:node-a/systemd/old.service"})
	f.sent("retired", f.minute(), "ledger.balanced: old.service on name-node-a is retired")
	if len(f.active()) != 0 {
		t.Errorf("incidents = %v", f.active())
	}
}
