package server

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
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
