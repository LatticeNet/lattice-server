package attention

import (
	"time"

	"github.com/LatticeNet/lattice-server/internal/store"
)

const controlEntityKind = "control"

// The protections Lattice installs outside any service.
const (
	ControlKnockGate       = "knock-gate"
	ControlInboundFirewall = "inbound-firewall"
)

// controlMissingFor is how far apart two reports without the protection have to
// be. Something that reloads the ruleset takes seconds.
const controlMissingFor = 3 * time.Minute

// ControlReportTTL is how old a firewall report may be to prove that a
// protection is or is not there. Agents send one every ten seconds.
const ControlReportTTL = 5 * time.Minute

// miss is a run of reports without a protection.
type miss struct{ first, last time.Time }

type ControlState int

const (
	// ControlUnknown: no current report, a report whose look at the firewall
	// failed, or nothing applied and confirmed that could be missing.
	ControlUnknown ControlState = iota
	ControlPresent
	ControlMissing
	ControlRetired
)

// Control is one protection of one node, as its last firewall report shows it.
type Control struct {
	NodeID     string
	Name       string
	State      ControlState
	ReportedAt time.Time
	// RetiredWhy completes the message when State is ControlRetired.
	RetiredWhy string
}

func (c Control) subjectID() string { return ControlID(c.NodeID, c.Name) }

// ControlID is the subject id of a protection.
func ControlID(nodeID, name string) string { return controlEntityKind + ":" + nodeID + "/" + name }

func (w *Watch) control(l *ledger, c Control, open *store.Incident) (*Problem, *Ending) {
	id := c.subjectID()
	if c.State == ControlPresent || c.State == ControlRetired {
		delete(w.misses, id)
	}
	switch c.State {
	case ControlPresent:
		if open != nil {
			return nil, recovered(open, "is back", "The node's firewall report lists it again.")
		}
	case ControlRetired:
		if open != nil {
			return nil, retired(open, c.RetiredWhy)
		}
	case ControlMissing:
		m, seen := w.misses[id]
		if !seen || apart(m.last, c.ReportedAt, ControlReportTTL) {
			m.first = c.ReportedAt
		}
		m.last = c.ReportedAt
		w.misses[id] = m
		if open != nil {
			return l.controlProblem(c, open.Since), nil
		}
		if c.ReportedAt.Sub(m.first) >= controlMissingFor {
			return l.controlProblem(c, m.first), nil
		}
	}
	return nil, nil
}

func (l *ledger) controlProblem(c Control, since time.Time) *Problem {
	name, advice := "SSH knock gate", AdviceGateMissing
	what := "SSH Guard installed and confirmed this gate, and the node's firewall reports no longer list its table, so SSH answers without a knock unless another firewall stops it."
	item := store.IncidentAffected{Kind: store.AffectedCapability, Name: "SSH login", ID: "sshd"}
	if c.Name == ControlInboundFirewall {
		name, advice = "Inbound firewall", AdviceFirewallMissing
		what = "Lattice applied this firewall, and the node's firewall reports no longer list its table, so its rules do not filter anything."
		item = store.IncidentAffected{Kind: store.AffectedCapability, Name: "inbound traffic", ID: "lattice-guard-firewall"}
	}
	p := &Problem{
		Kind: KindControlLost, NodeID: c.NodeID, SubjectKind: SubjectControl, SubjectID: c.subjectID(),
		SubjectName: name + " on " + l.nodeNames[c.NodeID], Critical: true, Since: since, Advice: advice,
		Affects: store.IncidentAffects{Status: store.AffectsNamed, Items: []store.IncidentAffected{item}},
	}
	p.Text = Text{
		Title:  p.SubjectName + " is missing",
		Detail: p.SubjectName + " is missing. " + what + " " + affectsSentence(p.Affects),
		Line:   p.SubjectName + ": missing",
	}
	return p
}
