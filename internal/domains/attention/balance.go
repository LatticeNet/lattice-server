package attention

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// This file reports where the services differ from what an operator signed
// (ledger.drift) and where a node with a baseline listens on a port that nothing
// names (exposure.unexpected). Both take two reports in a row to open and two to
// end, and a report that is stale or cut counts for neither.

// series notices which reports are new and which of them follow each other.
type series struct{ last time.Time }

// next reports whether at is a report that was not seen yet, and whether it is
// too far from the one before to count as in a row.
func (r *series) next(at time.Time, expires *time.Time) (isNew, broken bool) {
	if !at.After(r.last) {
		return false, false
	}
	broken = expires != nil && !r.last.IsZero() && apart(r.last, at, expires.Sub(at))
	r.last = at
	return true, broken
}

// run counts reports in a row.
type run struct {
	reports int
	since   time.Time
}

// Two states of a service that count like a field that differs.
const (
	isGone     = services.BalanceGone
	isReturned = services.BalanceReturned
)

// standing is how the last reports compared one service with its declaration.
type standing struct {
	series
	signedAt time.Time // of the declaration the runs belong to
	differs  map[string]run
	// balanced counts reports without a difference, and balancedUp those of them
	// that had ports to compare. A service that is stopped proves nothing about
	// the port it will take next time.
	balanced, balancedUp int
}

func (t *standing) observe(s *services.Service) {
	if !t.signedAt.Equal(s.Declaration.SignedAt) {
		*t = standing{series: t.series, signedAt: s.Declaration.SignedAt}
	}
	if s.Balance == services.BalanceUnknown {
		return
	}
	isNew, broken := t.next(s.ObservedAt, s.ExpiresAt)
	if !isNew {
		return
	}
	if broken {
		*t = standing{series: t.series, signedAt: t.signedAt}
	}
	if s.Balance == services.BalanceOK {
		t.balanced++
		if s.Up() {
			t.balancedUp++
		}
	} else {
		t.balanced, t.balancedUp = 0, 0
	}
	var next map[string]run
	keep := func(name string, reports int, since time.Time) {
		if next == nil {
			next = map[string]run{}
		}
		next[name] = run{reports, since}
	}
	count := func(name string) {
		r := t.differs[name]
		if r.reports == 0 {
			r.since = s.ObservedAt
		}
		keep(name, r.reports+1, r.since)
	}
	if s.Balance == services.BalanceGone || s.Balance == services.BalanceReturned {
		count(s.Balance)
	}
	for _, d := range s.Drift {
		count(d.Field)
	}
	if r, ok := t.differs[services.FieldListen]; ok && s.Balance != services.BalanceGone && !s.Up() {
		keep(services.FieldListen, r.reports, r.since) // not compared this time
	}
	t.differs = next
}

func (t *standing) confirmed(name string) bool { return t.differs[name].reports >= confirmScans }

// listening is where the last reports found a service on ports that nothing
// names.
type listening struct {
	series
	open      []string // in the last report
	confirmed []string // in the last two
	since     time.Time
	closed    int // reports in a row without any
}

func (t *listening) observe(ports []string, at time.Time, expires *time.Time) {
	isNew, broken := t.next(at, expires)
	if !isNew {
		// The same report can read differently after a signature.
		t.open, t.confirmed = services.Common(t.open, ports), services.Common(t.confirmed, ports)
		return
	}
	if broken {
		*t = listening{series: t.series}
	}
	if len(ports) == 0 {
		t.open, t.confirmed = nil, nil
		t.closed++
		return
	}
	if len(t.open) == 0 {
		t.since = at
	}
	t.confirmed = services.Common(t.open, ports)
	t.open, t.closed = ports, 0
}

// weigh compares every service with the ledger. failing holds the services whose
// failure is told or about to be.
func (w *Watch) weigh(l *ledger, in Input, out *Outcome, open openIncidents, failing map[string]bool) {
	named := map[string]services.Named{}
	for nodeID := range in.Ledger.Baselines {
		if n, ok := services.NamedPorts(in.Ledger, nodeID); ok {
			named[nodeID] = n
		}
	}
	standings, ports := map[string]*standing{}, map[string]*listening{}
	each := func(s *services.Service, present bool) {
		exposed := false
		n, watched := named[s.NodeID]
		if watched && present {
			t := w.ports[s.ID]
			if t == nil {
				t = &listening{}
			}
			ports[s.ID] = t
			p, e := l.exposure(s, n, t, in, open.exposure[s.ID])
			out.add(p, e)
			exposed = p != nil || open.exposure[s.ID] != nil && e == nil
		}
		if s.Declaration == nil {
			return
		}
		t := w.standings[s.ID]
		if t == nil {
			t = &standing{}
		}
		standings[s.ID] = t
		t.observe(s)
		w.drift(l, s, t, in, out, open, failing[s.ID], exposed)
	}
	for i := range l.services {
		if s := &l.services[i]; s.Declaration != nil || len(named) > 0 {
			each(s, true)
		}
	}
	for i := range l.absent {
		each(&l.absent[i], false)
	}
	for id, inc := range open.drift {
		if _, declared := in.Ledger.Declarations[services.LedgerKey(id)]; !declared && l.watches(inc) {
			out.add(nil, retired(inc, "It is no longer declared."))
		}
	}
	var lists services.Lists
	for id, inc := range open.exposure {
		if !l.watches(inc) {
			continue
		}
		if _, watched := named[inc.NodeID]; !watched {
			out.add(nil, retired(inc, "Its node no longer has a baseline."))
			continue
		}
		if l.byID[id] != nil {
			continue
		}
		t := w.ports[id]
		if t == nil {
			t = &listening{}
		}
		ports[id] = t
		if lists == nil {
			lists = services.ListsOf(in.Nodes, in.Snapshot, l.services)
		}
		if list, whole := lists.Whole(inc.NodeID, SubjectKey(inc.NodeID, id)); whole {
			t.observe(nil, list.ObservedAt, &list.ExpiresAt)
			if t.closed >= confirmScans {
				out.add(nil, recovered(inc, "is gone, and its port with it", "Two complete lists in a row do not have it."))
			}
		}
	}
	w.standings, w.ports = standings, ports
}

func (w *Watch) drift(l *ledger, s *services.Service, t *standing, in Input, out *Outcome, open openIncidents, failing, exposed bool) {
	inc := open.drift[s.ID]
	if inc != nil && !s.Declaration.SignedAt.Before(inc.OpenedAt) {
		if s.Declaration.State == store.ServiceRetired {
			out.add(nil, retired(inc, "It was declared as gone."))
		} else {
			out.add(nil, recovered(inc, "is signed as it runs now", "Its declaration was signed again after the difference was found."))
		}
		return
	}
	if failing {
		// The failure is what the operator has to know, and one message says it.
		if inc != nil {
			out.add(nil, superseded(inc, "It failed, which has an incident of its own."))
		}
		return
	}
	if inc == nil && w.mayBeFailing(s) {
		return
	}
	p := l.driftProblem(s, t, in.Networks[s.NodeID])
	switch {
	case p == nil && inc != nil && t.balanced >= confirmScans &&
		(t.balancedUp >= confirmScans || !strings.Contains(inc.Result, services.FieldListen) && t.differs[services.FieldListen].reports == 0):
		out.add(nil, balanced(inc, s))
	case p == nil:
	case inc == nil && exposed && p.Result == services.FieldListen:
		// The new port is told already.
	default:
		out.add(p, nil)
		// Its failure ended with it.
		if failure := open.other[s.ID]; failure != nil && t.confirmed(isGone) {
			out.add(nil, superseded(failure, "The node no longer lists it, which has an incident of its own."))
		}
	}
}

// mayBeFailing reports a service whose last scan found it down and whose failure
// is not decided yet.
func (w *Watch) mayBeFailing(s *services.Service) bool {
	if s.Health != services.HealthFailed && s.Health != services.HealthFlapping {
		return false
	}
	t := w.services[s.ID]
	return isCore(s) || t == nil || t.failed < confirmScans && t.looping < confirmScans
}

func balanced(inc *store.Incident, s *services.Service) *Ending {
	if s.Ownership == services.OwnershipRetired {
		return recovered(inc, "no longer runs", "It is declared as gone.")
	}
	detail := "Two reports in a row found no difference."
	if !s.Up() {
		detail += " It does not run now."
	}
	return recovered(inc, "matches its declaration again", detail)
}

// superseded ends an incident without a message, because another one about the
// same service says what matters now.
func superseded(inc *store.Incident, why string) *Ending {
	e := Retire(*inc, why)
	e.Silent = true
	return &e
}

// fieldWords are the names of the compared fields in a text.
var fieldWords = map[string]string{
	services.FieldSupervisor: "supervisor", services.FieldOrigin: "unit file", services.FieldEnabled: "enabled",
	services.FieldExe: "program", services.FieldImage: "image", services.FieldListen: "ports",
}

// driftProblem writes the differences that two reports in a row had.
func (l *ledger) driftProblem(s *services.Service, t *standing, networks map[string]string) *Problem {
	p := &Problem{
		Kind: KindLedgerDrift, NodeID: s.NodeID, SubjectKind: SubjectService, SubjectID: s.ID,
		SubjectName: s.LocalName + " on " + s.NodeName,
	}
	state, line, why := "", "", ""
	switch {
	case t.confirmed(isGone) && s.Balance == services.BalanceGone:
		p.Advice, p.Since = AdviceServiceGone, t.differs[isGone].since
		state, line, why = "is gone", "gone", "It is declared, and the node no longer lists it."
	case t.confirmed(isReturned) && s.Balance == services.BalanceReturned:
		p.Advice, p.Since = AdviceServiceReturned, t.differs[isReturned].since
		state, line, why = "runs although it is retired", "runs although it is retired", "It is declared as gone."
	default:
		var fields, words, details []string
		for _, d := range s.Drift {
			if !t.confirmed(d.Field) {
				continue
			}
			if since := t.differs[d.Field].since; p.Since.IsZero() || since.Before(p.Since) {
				p.Since = since
			}
			fields, words = append(fields, d.Field), append(words, fieldWords[d.Field])
			details = append(details, fieldWords[d.Field]+": "+difference(d, networks)+".")
		}
		if len(fields) == 0 {
			return nil
		}
		p.Advice, p.Result = AdviceDrifted, strings.Join(fields, ",")
		state, line, why = "differs from its declaration", "different "+strings.Join(words, ", "), strings.Join(details, " ")
	}
	p.Affects = l.affectedByService(s)
	p.Text = Text{
		Title:  p.SubjectName + " " + state,
		Detail: p.SubjectName + " " + state + ". " + why + " " + affectsSentence(p.Affects),
		Line:   p.SubjectName + ": " + line,
	}
	return p
}

func difference(d services.Difference, networks map[string]string) string {
	if d.Field != services.FieldListen {
		word := func(v any) string {
			if v == "" {
				return "none"
			}
			return fmt.Sprint(v)
		}
		return "declared " + word(d.Declared) + ", now " + word(d.Observed)
	}
	lost, gained := d.ListenChange()
	var parts []string
	if len(lost) > 0 {
		parts = append(parts, "no longer "+describePorts(lost, networks))
	}
	if len(gained) > 0 {
		parts = append(parts, "not declared "+describePorts(gained, networks))
	}
	return strings.Join(parts, "; ")
}

// exposure judges the ports of one service on a node with a baseline.
func (l *ledger) exposure(s *services.Service, named services.Named, t *listening, in Input, open *store.Incident) (*Problem, *Ending) {
	ports, settled := named.Unexpected(s)
	if !settled {
		return nil, nil
	}
	t.observe(ports, s.ObservedAt, s.ExpiresAt)
	if open != nil && len(ports) == 0 {
		signedAt := in.Ledger.Baselines[s.NodeID].SignedAt
		if s.Declaration != nil && s.Declaration.SignedAt.After(signedAt) {
			signedAt = s.Declaration.SignedAt
		}
		if !signedAt.Before(open.OpenedAt) {
			return nil, recovered(open, "has its ports declared", "They were signed after the message.")
		}
		if t.closed >= confirmScans {
			return nil, recovered(open, "no longer listens on an undeclared port", "Two reports in a row did not have one.")
		}
		return nil, nil
	}
	if len(t.confirmed) == 0 {
		return nil, nil
	}
	p := &Problem{
		Kind: KindExposureUnexpected, NodeID: s.NodeID, SubjectKind: SubjectService, SubjectID: s.ID,
		SubjectName: s.LocalName + " on " + s.NodeName, Since: t.since, Affects: l.affectedByService(s),
		Advice: AdvicePortUnexpected, Result: firstOf(t.confirmed),
	}
	where := describePorts(t.confirmed, in.Networks[s.NodeID])
	p.Text = Text{
		Title: p.SubjectName + " listens on an undeclared port",
		Detail: p.SubjectName + " listens on " + where + ". Neither its declaration nor the catalogue names this. " +
			"Whether another machine can connect is not known: a firewall may stop it, and Lattice does not see every firewall.",
		Line: p.SubjectName + ": " + where,
	}
	return p, nil
}

// describePorts writes listeners for a person: "tcp 8080 on every address".
func describePorts(list []string, networks map[string]string) string {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		l, ok := services.ParseListener(raw)
		if !ok {
			out = append(out, raw)
			continue
		}
		ports := fmt.Sprint(l.First)
		if l.Last > l.First {
			ports += fmt.Sprintf("-%d", l.Last)
		}
		text := l.Proto + " " + ports + " on " + describeAddress(l.Host, networks)
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return firstOf(out)
}

// The networks an address can belong to, as Input.Networks names them.
const (
	NetworkTailnet   = "tailnet"
	NetworkWireGuard = "WireGuard"
)

var (
	sharedAddresses  = netip.MustParsePrefix("100.64.0.0/10")
	tailnetAddresses = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func describeAddress(host string, networks map[string]string) string {
	switch host {
	case "*", "":
		return "every address"
	case "0.0.0.0":
		return "every IPv4 address"
	case "::":
		return "every IPv6 address"
	}
	if network := networks[host]; network != "" {
		return host + " (" + network + " address)"
	}
	addr, err := netip.ParseAddr(host)
	switch {
	case err != nil:
	case tailnetAddresses.Contains(addr):
		return host + " (" + NetworkTailnet + " address)"
	case sharedAddresses.Contains(addr.Unmap()):
		return host + " (tailnet or carrier address)" // providers use the range too
	case addr.IsPrivate():
		return host + " (private address)"
	}
	return host
}
