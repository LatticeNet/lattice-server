package attention

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// This file reports where the services differ from what an operator signed
// (ledger.drift) and where a node with a baseline listens on a port that nothing
// names (exposure.unexpected). Both take two reports in a row to open and two to
// end. A report that is stale or cut counts for neither: it breaks a row that is
// not complete yet, and changes nothing about an incident that is open.

// ranges holds ports by how long they are there. What matters is that a port
// stays: a proxy or a file transfer can have another one open in every report.
type ranges struct {
	last   []string  // in the last report
	stayed []string  // in the last two
	since  time.Time // when those of stayed were first seen
	// told are the ports an incident is about: the last ones that stayed, or after
	// a restart of the server the first ones seen.
	told []string
	// clear says that the last report had none of told. A port that is missing
	// from one report and back in the next was never away.
	clear bool
}

func (r *ranges) observe(ports []string, at time.Time) {
	r.stayed = services.Common(r.last, ports)
	if len(r.stayed) == 0 {
		r.since = at
	}
	r.last = ports
	switch {
	case len(r.stayed) > 0:
		r.told, r.clear = r.stayed, false
	case len(ports) == 0:
		r.clear = true
	case len(r.told) == 0:
		r.told, r.clear = ports, false
	default:
		r.clear = len(services.Common(r.told, ports)) == 0
	}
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
	scan     graph.Count // the last report that was looked at
	signedAt time.Time   // of the declaration the rows belong to
	differs  map[string]run
	// lost and gained are the ports that are declared and not there, and the other
	// way round.
	lost, gained ranges
	// balanced counts reports in a row without a difference that lasts, and
	// balancedUp those of them that had ports to compare. A service that is stopped
	// proves nothing about the port it will take next time.
	balanced, balancedUp int
}

// start is the last start of a unit that a report named.
type start struct {
	since string    // as the node wrote it
	seen  time.Time // when this server learned of it; zero for the first one it saw
}

func (t start) observe(s *services.Service) start {
	if s.Since == "" || s.Since == t.since {
		return t
	}
	next := start{since: s.Since}
	if t.since != "" {
		next.seen = s.Scan.Arrived
	}
	return next
}

// recent reports a service that started a moment ago, by the clock of its node or
// by that of this server. The first one alone is wrong on a machine that corrects
// its clock while its services start, the second one after a restart of this
// server. Containers do not say when they started.
func (t start) recent(s *services.Service) bool {
	return !t.seen.IsZero() && s.Scan.Arrived.Sub(t.seen) < services.StartGrace || s.JustStarted()
}

func (t *standing) observe(s *services.Service, justStarted bool) {
	if !t.signedAt.Equal(s.Declaration.SignedAt) {
		*t = standing{scan: t.scan, signedAt: s.Declaration.SignedAt}
	}
	isNew, inARow := s.Scan.After(t.scan)
	if !isNew {
		return
	}
	t.scan = s.Scan.Count
	if !inARow || s.Balance == services.BalanceUnknown {
		*t = standing{scan: t.scan, signedAt: t.signedAt}
	}
	if s.Balance == services.BalanceUnknown {
		return
	}
	at := s.Scan.Arrived
	next := map[string]run{}
	count := func(name string) {
		r := t.differs[name]
		if r.reports == 0 {
			r.since = at
		}
		next[name] = run{r.reports + 1, r.since}
	}
	if s.Balance == services.BalanceGone || s.Balance == services.BalanceReturned {
		count(s.Balance)
	}
	var lost, gained []string
	for _, d := range s.Drift {
		if d.Field == services.FieldListen {
			lost, gained = d.ListenChange()
		} else {
			count(d.Field)
		}
	}
	t.differs = next
	if justStarted {
		t.lost.observe(nil, at)
	} else {
		t.lost.observe(lost, at)
	}
	t.gained.observe(gained, at)
	// On its way down a service can be in the middle of a restart.
	if len(next)+len(lost) > 0 || !t.gained.clear || s.Active == "deactivating" {
		t.balanced, t.balancedUp = 0, 0
		return
	}
	t.balanced++
	if s.Up() && !justStarted {
		t.balancedUp++
	}
}

func (t *standing) confirmed(name string) bool { return t.differs[name].reports >= confirmScans }

// listening is where the last reports found a service on ports that nothing
// names.
type listening struct {
	scan   graph.Count // the last report that was looked at
	open   ranges
	closed int // reports in a row without the ports of the incident
}

// observe takes a report whose evidence is complete, interrupt one whose is not.
func (t *listening) observe(ports []string, scan services.Scan) {
	isNew, inARow := scan.After(t.scan)
	if !isNew {
		// The same report can read differently after a signature.
		t.open.last, t.open.stayed = services.Common(t.open.last, ports), services.Common(t.open.stayed, ports)
		return
	}
	if !inARow {
		*t = listening{}
	}
	t.scan = scan.Count
	t.open.observe(ports, scan.Arrived)
	t.closed++
	if !t.open.clear {
		t.closed = 0
	}
}

func (t *listening) interrupt(scan services.Scan) {
	if isNew, _ := scan.After(t.scan); isNew {
		*t = listening{scan: scan.Count}
	}
}

// decided ends the incidents about something that an operator has taken back since
// then, whether or not the node reports now, and takes them out of open. What is
// left is a matter of evidence.
func (l *ledger) decided(in Input, open openIncidents, out *Outcome) {
	end := func(group map[string]*store.Incident, id, why string) {
		out.add(nil, retired(group[id], why))
		delete(group, id)
	}
	for id, inc := range open.drift {
		d, declared := in.Ledger.Declarations[services.LedgerKey(id)]
		switch {
		case !declared:
			end(open.drift, id, "It is no longer declared.")
		case d.State == store.ServiceRetired && !d.SignedAt.Before(inc.OpenedAt):
			end(open.drift, id, "It was declared as gone.")
		}
	}
	for id, inc := range open.exposure {
		if _, watched := in.Ledger.Baselines[inc.NodeID]; !watched {
			end(open.exposure, id, "Its node no longer has a baseline.")
		}
	}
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
	standings, ports, starts := map[string]*standing{}, map[string]*listening{}, map[string]start{}
	each := func(s *services.Service, present bool) {
		justStarted, exposed := starts[s.ID].recent(s), false
		n, watched := named[s.NodeID]
		if watched && present {
			t := w.ports[s.ID]
			if t == nil {
				t = &listening{}
			}
			ports[s.ID] = t
			p, e := l.exposure(s, n, t, justStarted, in, open.exposure[s.ID])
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
		t.observe(s, justStarted)
		w.drift(l, s, t, in, out, open, failing[s.ID], exposed)
	}
	for i := range l.services {
		s := &l.services[i]
		starts[s.ID] = w.starts[s.ID].observe(s)
		if s.Declaration != nil || len(named) > 0 {
			each(s, true)
		}
	}
	for i := range l.absent {
		s := &l.absent[i]
		starts[s.ID] = w.starts[s.ID].observe(s)
		each(s, false)
	}
	lists := sync.OnceValue(func() services.Lists { return services.ListsOf(in.Nodes, in.Snapshot) })
	for id, inc := range open.exposure {
		if !l.watches(inc) || l.byID[id] != nil {
			continue
		}
		t := w.ports[id]
		if t == nil {
			t = &listening{}
		}
		ports[id] = t
		scan, doubt := lists().Absent(inc.NodeID, SubjectKey(inc.NodeID, id))
		if doubt != "" {
			t.interrupt(scan)
			continue
		}
		t.observe(nil, scan)
		if t.closed >= confirmScans {
			out.add(nil, recovered(inc, "is gone, and its port with it", "Two complete lists in a row do not have it."))
		}
	}
	w.standings, w.ports, w.starts = standings, ports, starts
}

func (w *Watch) drift(l *ledger, s *services.Service, t *standing, in Input, out *Outcome, open openIncidents, failing, exposed bool) {
	inc := open.drift[s.ID]
	if inc != nil && !s.Declaration.SignedAt.Before(inc.OpenedAt) {
		out.add(nil, recovered(inc, "is signed as it runs now", "Its declaration was signed again after the difference was found."))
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
	// While it does not run, nobody knows whether it still takes the wrong port.
	portsPending := inc != nil && !s.Up() && strings.Contains(inc.Result, services.FieldListen)
	p := l.driftProblem(s, t, in.Networks[s.NodeID], portsPending)
	switch {
	case p == nil && inc != nil && t.balanced >= confirmScans &&
		(t.balancedUp >= confirmScans || !strings.Contains(inc.Result, services.FieldListen)):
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
	detail := "Two reports in a row found no difference that lasts."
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
func (l *ledger) driftProblem(s *services.Service, t *standing, networks map[string]string, portsPending bool) *Problem {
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
		add := func(field string, since time.Time, detail string) {
			if p.Since.IsZero() || since.Before(p.Since) {
				p.Since = since
			}
			fields, words = append(fields, field), append(words, fieldWords[field])
			details = append(details, fieldWords[field]+": "+detail+".")
		}
		for _, d := range s.Drift {
			if t.confirmed(d.Field) {
				add(d.Field, t.differs[d.Field].since, difference(d))
			}
		}
		if s.Balance == services.BalanceDrifted && len(t.lost.stayed)+len(t.gained.stayed) > 0 {
			since := t.gained.since
			if len(t.lost.stayed) > 0 && (len(t.gained.stayed) == 0 || t.lost.since.Before(since)) {
				since = t.lost.since
			}
			add(services.FieldListen, since, portChange(t.lost.stayed, t.gained.stayed, networks))
		}
		if len(fields) == 0 {
			return nil
		}
		if portsPending {
			fields = append(fields, services.FieldListen)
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

func difference(d services.Difference) string {
	word := func(v any) string {
		if v == "" {
			return "none"
		}
		return fmt.Sprint(v)
	}
	return "declared " + word(d.Declared) + ", now " + word(d.Observed)
}

func portChange(lost, gained []string, networks map[string]string) string {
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
func (l *ledger) exposure(s *services.Service, named services.Named, t *listening, justStarted bool, in Input, open *store.Incident) (*Problem, *Ending) {
	ports, settled := named.Unexpected(s)
	if !settled {
		t.interrupt(s.Scan)
		return nil, nil
	}
	t.observe(ports, s.Scan)
	if s.Up() && justStarted {
		t.closed = 0
	}
	if len(t.open.stayed) == 0 {
		if open == nil {
			return nil, nil
		}
		signedAt := in.Ledger.Baselines[s.NodeID].SignedAt
		if s.Declaration != nil && s.Declaration.SignedAt.After(signedAt) {
			signedAt = s.Declaration.SignedAt
		}
		if len(ports) == 0 && !signedAt.Before(open.OpenedAt) {
			return nil, recovered(open, "has its ports declared", "They were signed after the message.")
		}
		if t.closed >= confirmScans {
			return nil, recovered(open, "no longer listens on an undeclared port", "Two reports in a row did not have it.")
		}
		return nil, nil
	}
	p := &Problem{
		Kind: KindExposureUnexpected, NodeID: s.NodeID, SubjectKind: SubjectService, SubjectID: s.ID,
		SubjectName: s.LocalName + " on " + s.NodeName, Since: t.open.since, Affects: l.affectedByService(s),
		Advice: AdvicePortUnexpected, Result: firstOf(t.open.stayed),
	}
	where := describePorts(t.open.stayed, in.Networks[s.NodeID])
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
