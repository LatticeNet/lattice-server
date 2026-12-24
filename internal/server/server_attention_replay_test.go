package server

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// outage is what a node queues while it cannot reach the server. Its clock is an
// hour ahead.
type outage struct {
	f      *attentionFixture
	nodeID string
	queue  []model.FactBatch
	last   string // hash of the last full batch
}

const outageSkew = time.Hour

// scan queues what an agent keeps of one look: the whole list when it changed, and
// its hash alone when it did not.
func (o *outage) scan(list ...observed) {
	o.f.t.Helper()
	b := o.f.batch(o.nodeID, "units", list...)
	b.Hash = fmt.Sprintf("%x", sha256.Sum256(mustJSON(o.f.t, b)))
	if b.Hash == o.last {
		b.Entities, b.Edges, b.Facts, b.HashOnly = nil, nil, nil, true
	}
	o.last = b.Hash
	b.ObservedAt = o.f.clock.now().Add(outageSkew)
	o.queue = append(o.queue, b)
}

// reconnect sends the queue, the oldest one first.
func (o *outage) reconnect() {
	o.f.t.Helper()
	for _, b := range o.queue {
		b.SentAt = o.f.clock.now().Add(outageSkew)
		o.f.deliver(b)
	}
	o.queue = nil
}

func TestAReplayedFaultIsAsOldAsTheFault(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	f.skew = outageSkew
	f.units("node-a", running("web.service"), running("backup.service"))
	f.units("node-b", failed("other.service"))
	f.sent("before", f.minutes(2), "service.failed: other.service on name-node-b failed")

	f.silence("node-a")
	node := &outage{f: f, nodeID: "node-a"}
	f.clock.advance(time.Minute)
	fault := f.clock.now()
	node.scan(failed("web.service"), running("backup.service"))
	f.clock.advance(time.Minute)
	node.scan(failed("web.service"), running("backup.service"))
	f.sent("while it is away", f.minutes(13))
	back := f.clock.now()
	node.reconnect()

	incs := f.store.ActiveIncidents()
	i := slices.IndexFunc(incs, func(inc store.Incident) bool { return inc.NodeID == "node-a" })
	if len(incs) != 2 || i < 0 {
		t.Fatalf("incidents = %+v", incs)
	}
	if inc := incs[i]; inc.Kind != EventServiceFailed || inc.Since.Sub(fault).Abs() > 5*time.Second || !inc.OpenedAt.Equal(back) {
		t.Fatalf("%s since %s opened at %s, want %s and %s", inc.Kind, inc.Since, inc.OpenedAt, fault, back)
	}

	// The first live report is in order, and the incident goes on from there.
	f.units("node-a", failed("web.service"), running("backup.service"))
	f.sent("live again", f.minute(), "service.failed: web.service on name-node-a failed")
	if got := serviceNamed(t, f.list(""), "web.service"); got.Health != "failed" {
		t.Fatalf("the live report was not taken: %+v", got)
	}
	f.units("node-a", running("web.service"), running("backup.service"))
	f.sent("repaired", f.minutes(2), "service.fixed: web.service on name-node-a is running again")
}

// A fault that came and went during the outage is told and closed, and what the
// other nodes have open stays as it is.
func TestAReplayEndsWhatEndedOnItsNode(t *testing.T) {
	f := newAttentionFixture(t, "node-a", "node-b")
	f.skew = outageSkew
	f.units("node-a", running("web.service"))
	f.units("node-b", running("other.service"))
	f.minutes(2)

	f.silence("node-a")
	node := &outage{f: f, nodeID: "node-a"}
	for _, state := range []observed{failed("web.service"), failed("web.service"), running("web.service"), running("web.service")} {
		f.clock.advance(time.Minute)
		node.scan(state)
	}
	f.units("node-b", failed("other.service"))
	f.minutes(9)
	other := f.active()
	node.reconnect()
	if got := f.active(); len(other) != 1 || !slices.Equal(got, other) {
		t.Fatalf("active = %v, before the replay %v", got, other)
	}
	all := f.incidents("?state=resolved")
	if len(all) != 1 || all[0].NodeID != "node-a" || !all[0].Since.Before(f.clock.now().Add(-11*time.Minute)) || !all[0].ResolvedAt.Equal(f.clock.now()) {
		t.Fatalf("resolved = %+v", all)
	}
}
