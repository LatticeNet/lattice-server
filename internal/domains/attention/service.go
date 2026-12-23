package attention

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	// confirmScans is how many scans in a row have to agree. One scan can fall
	// into a restart that an operator just ordered.
	confirmScans = 2
	// Restarting restartsToLoop times within loopWindow is a crash loop, also
	// when every scan finds the service up. It has to stay up for as long before
	// the loop counts as over.
	restartsToLoop = 3
	loopWindow     = 15 * time.Minute

	systemdSupervisor = "systemd"
	originRuntime     = "runtime"
	originPackage     = "package"
	activeActivating  = "activating"
	activeInactive    = "inactive"

	kindSingBox = "sing-box"
	coreUnit    = "sing-box.service"
	kindCertbot = "certbot"
)

// track is what the last scans said about one service.
type track struct {
	scan                           graph.Count // the last report that was looked at
	seen                           time.Time   // when it arrived
	failed, looping, good, stopped int         // scans in a row
	badSince                       time.Time
	steadySince                    time.Time // up since then without a restart
	restarts                       []restartCount
	restartCount                   int
	activeSince                    string

	// wasOn says that some scan found the unit not switched off, and offWhileUp
	// that it was switched off when it last ran. They tell a unit that somebody
	// switched off from one that runs without being enabled and then fails.
	wasOn, offWhileUp bool
}

type restartCount struct {
	count int
	seen  time.Time // last scan that reported it
}

func (w *Watch) observe(l *ledger) {
	next := make(map[string]*track, len(l.services))
	for i := range l.services {
		s := &l.services[i]
		t := w.services[s.ID]
		if t == nil {
			t = &track{}
		}
		if isNew, inARow := s.Scan.After(t.scan); isNew {
			t.scan = s.Scan.Count
			if !inARow || s.Health == services.HealthUnknown {
				t.failed, t.looping, t.good, t.stopped = 0, 0, 0, 0
			}
			if s.Health != services.HealthUnknown && !s.Scan.Captured.IsZero() {
				t.observe(s)
			}
		}
		next[s.ID] = t
		if s.Health == services.HealthFailed && s.Oneshot && s.Origin == originPackage {
			if w.jobs == nil {
				w.jobs = map[string]bool{}
			}
			w.jobs[s.ID] = true
		}
	}
	w.services = next
}

func (t *track) observe(s *services.Service) {
	// After a silence nobody knows since when it is as it is.
	if s.ExpiresAt != nil && !t.seen.IsZero() && apart(t.seen, s.ObservedAt, s.ExpiresAt.Sub(s.ObservedAt)) {
		*t = track{scan: t.scan, wasOn: t.wasOn, offWhileUp: t.offWhileUp}
	}
	t.seen = s.ObservedAt
	count := func(n *int, holds bool) {
		if holds {
			*n++
		} else {
			*n = 0
		}
	}
	up, stopped := isUp(s), s.Active == activeInactive
	t.wasOn = t.wasOn || !unitOff(s)
	if up {
		t.offWhileUp = unitOff(s)
	}
	count(&t.failed, s.Health == services.HealthFailed)
	count(&t.looping, s.Health == services.HealthFlapping)
	count(&t.good, up || stopped)
	count(&t.stopped, stopped)
	switch {
	case up || stopped:
		t.badSince = time.Time{}
	case t.badSince.IsZero():
		t.badSince = t.seen
	}
	switch {
	case !up:
		t.steadySince = time.Time{}
	case t.steadySince.IsZero(), s.Restarts != t.restartCount, s.Since != t.activeSince:
		t.steadySince = t.seen
	}
	t.restartCount, t.activeSince = s.Restarts, s.Since

	if n := len(t.restarts); n > 0 && s.Restarts < t.restarts[n-1].count {
		t.restarts = nil // systemd starts to count again when a unit is reset
	}
	if n := len(t.restarts); n > 0 && t.restarts[n-1].count == s.Restarts {
		t.restarts[n-1].seen = t.seen
	} else {
		t.restarts = append(t.restarts, restartCount{s.Restarts, t.seen})
	}
	for t.seen.Sub(t.restarts[0].seen) > loopWindow {
		t.restarts = t.restarts[1:]
	}
}

// isUp leaves out a unit that is still starting. A job that fails on every run
// would otherwise look fixed each time it is tried again.
func isUp(s *services.Service) bool {
	return s.Health == services.HealthRunning && s.Active != activeActivating
}

// proven is how many restarts the window holds at least. Agents cut a count to
// two digits, so 110 after 100 can be a single restart.
func (t *track) proven() int {
	if len(t.restarts) == 0 {
		return 0
	}
	first, last := t.restarts[0].count, t.restarts[len(t.restarts)-1].count
	unit := 1
	for first/unit >= 100 {
		unit *= 10
	}
	return last - first - (unit - 1)
}

// unitOff reports a unit that does not start with the machine because somebody
// decided so: it is disabled or masked, or its file was deleted.
func unitOff(s *services.Service) bool {
	return s.Enabled == "disabled" || strings.HasPrefix(s.Enabled, "masked") || noFile(s)
}

// noFile reports a unit that systemd still remembers without a file on disk.
func noFile(s *services.Service) bool { return s.Supervisor == systemdSupervisor && s.Origin == "" }

func (w *Watch) service(l *ledger, s *services.Service, open *store.Incident) (*Problem, *Ending) {
	if s.Health == services.HealthUnknown || s.Scan.Captured.IsZero() {
		return nil, nil
	}
	t := w.services[s.ID]
	looping := t.looping >= confirmScans || t.proven() >= restartsToLoop
	if open == nil {
		switch {
		case s.System, isCore(s):
			return nil, nil
		case t.failed >= confirmScans && s.Origin != originRuntime && !noFile(s) && (!unitOff(s) || t.offWhileUp):
			return l.serviceProblem(KindServiceFailed, AdviceUnitFailed, s, t), nil
		case looping:
			return l.serviceProblem(KindServiceCrashLoop, AdviceCrashLoop, s, t), nil
		}
		return nil, nil
	}

	wasLooping := open.Kind == KindServiceCrashLoop || open.Advice == AdviceCrashLoop
	switch {
	case noFile(s) && !isUp(s):
		return nil, retired(open, "Its unit file was deleted.")
	// Switching a failed unit off leaves it failed. Whether that happened, or
	// the unit was already off when it ran and failed, only earlier scans can
	// tell.
	case unitOff(s) && (s.Active == activeInactive || s.Health == services.HealthFailed && t.wasOn && !t.offWhileUp):
		return nil, retired(open, "It is disabled and does not run.")
	case s.Health == services.HealthFailed:
		return l.serviceProblem(open.Kind, AdviceUnitFailed, s, t), nil
	case looping, s.Health == services.HealthFlapping:
		return l.serviceProblem(open.Kind, AdviceCrashLoop, s, t), nil
	case t.stopped >= confirmScans:
		return nil, recovered(open, "is stopped and no longer failing", "It was stopped.")
	case wasLooping && isUp(s) && t.seen.Sub(t.steadySince) >= loopWindow:
		return nil, recovered(open, "stopped restarting", fmt.Sprintf("It has been up for %d minutes without a restart.", int(loopWindow/time.Minute)))
	case !wasLooping && isUp(s) && t.good >= confirmScans:
		return nil, recovered(open, "is running again", "Two scans in a row found it running.")
	}
	return nil, nil
}

func recovered(inc *store.Incident, state, detail string) *Ending {
	return &Ending{Key: inc.Key, Text: Text{
		Title:  inc.Subject + " " + state,
		Detail: inc.Subject + " " + state + ". " + detail,
		Line:   inc.Subject + ": " + state,
	}}
}

func (l *ledger) serviceProblem(kind, advice string, s *services.Service, t *track) *Problem {
	p := &Problem{
		Kind: kind, NodeID: s.NodeID, SubjectKind: SubjectService, SubjectID: s.ID,
		SubjectName: s.LocalName + " on " + s.NodeName,
		Since:       t.badSince, Affects: l.affectedByService(s), Advice: advice, Result: s.Result, Restarts: s.Restarts,
	}
	if p.Since.IsZero() {
		p.Since = t.restarts[0].seen
	}
	if p.Result == "" && s.ExitCode != 0 {
		p.Result = fmt.Sprintf("exit status %d", s.ExitCode)
	}
	state, extra := "failed", p.Result
	if advice == AdviceCrashLoop {
		state = "keeps restarting"
		if s.Restarts > 0 {
			extra = strings.TrimPrefix(extra+fmt.Sprintf(", %d restarts so far", s.Restarts), ", ")
		}
	}
	if extra != "" {
		extra = " (" + extra + ")"
	}
	p.Text = Text{
		Title:  p.SubjectName + " " + state,
		Detail: p.SubjectName + " " + state + extra + ". " + affectsSentence(p.Affects),
		Line:   p.SubjectName + ": " + state + extra,
	}
	return p
}

// isCore reports the unit the agent's sing-box probe watches. That probe has its
// own incident, service.down.
func isCore(s *services.Service) bool {
	return s.Supervisor == systemdSupervisor && s.Unit == coreUnit
}

// CoreState is what the unit list of a node shows of its sing-box core.
type CoreState int

const (
	// CorePresent: something that runs sing-box is on the list, up or failed.
	CorePresent CoreState = iota
	// CoreOff: its unit is on the list, disabled and stopped. Only a person does
	// that.
	CoreOff
	// CoreAbsent: a complete list has nothing that runs sing-box. The core may
	// have been removed. It may also have been a bare process that just died.
	CoreAbsent
)

// coreStates looks at everything on a node that runs sing-box, because the probe
// follows the process and not only the usual unit.
func coreStates(l *ledger) map[string]CoreState {
	out, unknown := map[string]CoreState{}, map[string]bool{}
	for nodeID := range l.nodeNames {
		if l.whole[[2]string{nodeID, services.SourceUnits}] {
			out[nodeID] = CoreAbsent
		}
	}
	for i := range l.services {
		s := &l.services[i]
		state, listed := out[s.NodeID]
		if s.Kind != kindSingBox || !listed || noFile(s) && !isUp(s) {
			continue
		}
		switch {
		case s.Health == services.HealthUnknown:
			unknown[s.NodeID] = true
		case !unitOff(s) || s.Active != activeInactive:
			out[s.NodeID] = CorePresent
		case state == CoreAbsent:
			out[s.NodeID] = CoreOff
		}
	}
	for nodeID := range unknown {
		if out[nodeID] != CorePresent {
			delete(out, nodeID)
		}
	}
	return out
}

// affectedByService names what is known to depend on a service: the hostnames of
// the fronts that link to it, or its own when it is a front, the names on the
// certificates it serves, and what the catalogue says it provides. That a
// service has no dependant cannot be proven, so the answer is never "none",
// except for certbot, whose dependants are the certificates it renews.
func (l *ledger) affectedByService(s *services.Service) store.IncidentAffects {
	if s.Kind == kindCertbot {
		return l.affectedByCertbot(s.NodeID)
	}
	var found dependants
	for _, i := range l.linksOf[s.ID] {
		e := l.links[i]
		if e.Rel == services.RelSecuredBy {
			if c := l.certByID[e.To]; c != nil {
				found.hostnames(c.names(), c.id)
			}
			continue
		}
		if name := e.Attrs["server_name"]; name != "" {
			found.add(store.AffectedHostname, name, e.From)
			continue
		}
		other := l.byID[e.From]
		if e.From == s.ID {
			other = l.byID[e.To]
		}
		if other != nil && other.ID != s.ID {
			found.add(store.AffectedService, other.LocalName, other.ID)
		}
	}
	if s.Provides != "" {
		found.add(store.AffectedCapability, s.Provides, cmp.Or(s.Kind, s.ID))
	}
	return found.affects()
}
