package attention

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	certEntityKind = "cert"
	managerCertbot = "certbot"

	factCert      = "tls.cert"
	factRenewal   = "tls.renewal"
	factConsumers = "tls.consumers"
	reasonPending = "pending"

	day = 24 * time.Hour
	// A renewer starts when a third of the lifetime is left, at most 30 days.
	// It then has a third of that time, at most maxRenewalGrace, to get it done
	// before that alone is a problem.
	maxRenewalWindow = 30 * day
	maxRenewalGrace  = 3 * day
	certCritical     = 5 * day
)

// certificate is one lineage on a node.
type certificate struct {
	id, nodeID, name string
	manager          string
	known            bool // the certificate itself was read
	fact             struct {
		SubjectCN string    `json:"subject_cn"`
		DNSNames  []string  `json:"dns_names"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
	}
	scheduled *bool // nil when the agent cannot tell
	checked   bool  // every service that could serve it was looked at
	pending   bool  // the agent has not finished its first look for them
	servedBy  []*services.Service
	// When the answer about the uses came in, and for how long it is valid.
	askedAt  time.Time
	validFor time.Duration
}

// unknownUse counts the batches in a row that could not tell whether a
// certificate is used.
type unknownUse struct {
	batch time.Time
	count int
}

// parseCertID reads "cert:<node>/lineage/<manager>/<name>". Agents before the
// lineages name a certificate by its fingerprint; that has no manager.
func parseCertID(id string) certificate {
	path, ok := strings.CutPrefix(id, certEntityKind+":")
	nodeID, rest, _ := strings.Cut(path, "/")
	lineage, isLineage := strings.CutPrefix(rest, "lineage/")
	manager, _, _ := strings.Cut(lineage, "/")
	if !ok || !isLineage {
		return certificate{nodeID: nodeID}
	}
	return certificate{id: id, nodeID: nodeID, manager: manager}
}

func (l *ledger) readCertificates(snap graph.NodeSnapshot) {
	listed, foreign := map[string]int{}, map[string]bool{}
	for _, e := range snap.Entities {
		if e.Kind != certEntityKind {
			continue
		}
		c := parseCertID(e.ID)
		if c.id == "" {
			foreign[c.nodeID] = true
			continue
		}
		c.name = cmp.Or(e.Name, SubjectKey(c.nodeID, c.id))
		listed[c.nodeID]++
		l.certs = append(l.certs, c)
	}
	for i := range l.certs {
		l.certByID[l.certs[i].id] = &l.certs[i]
	}
	for _, src := range snap.Sources {
		if src.Collector == sourceCerts {
			l.whole[[2]string{src.NodeID, sourceCerts}] = src.Status == graph.StatusFresh &&
				!foreign[src.NodeID] && listed[src.NodeID] < services.MaxReported
		}
	}
	for _, f := range snap.Facts {
		c := l.certByID[f.Entity]
		if c == nil || f.Origin != graph.OriginObserved || f.Status != graph.StatusFresh {
			continue
		}
		switch f.Key {
		case factCert:
			c.known = json.Unmarshal(f.Value, &c.fact) == nil && !c.fact.NotAfter.IsZero()
		case factRenewal:
			var renewal struct {
				Scheduled *bool `json:"scheduled"`
			}
			if json.Unmarshal(f.Value, &renewal) == nil {
				c.scheduled = renewal.Scheduled
			}
		case factConsumers:
			var consumers struct {
				Checked bool   `json:"checked"`
				Reason  string `json:"reason"`
			}
			if json.Unmarshal(f.Value, &consumers) != nil {
				continue
			}
			c.checked, c.pending = consumers.Checked, !consumers.Checked && consumers.Reason == reasonPending
			c.askedAt = f.ObservedAt
			if f.ExpiresAt != nil {
				c.validFor = f.ExpiresAt.Sub(f.ObservedAt)
			}
		}
	}
	for _, e := range l.links {
		if c := l.certByID[e.To]; c != nil && e.Rel == services.RelSecuredBy {
			if s := l.byID[e.From]; s != nil {
				c.servedBy = append(c.servedBy, s)
			} else {
				// The services of the node are listed by another collector and
				// can be missing for a moment. The link alone proves a use.
				c.servedBy = append(c.servedBy, &services.Service{ID: e.From, LocalName: SubjectKey(c.nodeID, e.From)})
			}
		}
	}
}

func (c certificate) names() []string {
	if len(c.fact.DNSNames) > 0 || c.fact.SubjectCN == "" {
		return c.fact.DNSNames
	}
	return []string{c.fact.SubjectCN}
}

func (c certificate) left(now time.Time) time.Duration { return c.fact.NotAfter.Sub(now) }

func (c certificate) window() time.Duration {
	if c.fact.NotBefore.IsZero() {
		return maxRenewalWindow
	}
	return min(maxRenewalWindow, c.fact.NotAfter.Sub(c.fact.NotBefore)/3)
}

func (c certificate) grace() time.Duration { return min(maxRenewalGrace, c.window()/3) }

func (c certificate) due(now time.Time) bool { return c.known && c.left(now) < c.window() }

// affects names the services that serve the certificate and the names on it. A
// link proves a use even when the search was not complete. That there is none
// takes a complete one.
func (c certificate) affects() store.IncidentAffects {
	var found dependants
	for _, s := range c.servedBy {
		found.add(store.AffectedService, s.LocalName, s.ID)
	}
	if len(found) > 0 {
		found.hostnames(c.names(), c.id)
	}
	return found.affects(c.checked)
}

// unused reports a certificate that is proven to serve nobody: the agent looked
// everywhere, and its list is current and complete.
func (l *ledger) unused(c certificate) bool {
	return c.known && l.whole[[2]string{c.nodeID, sourceCerts}] && c.affects().Status == store.AffectsNone
}

// observeUses counts how often in a row nobody could say whether a certificate
// is used. One such answer can come from a look that was cut short.
func (w *Watch) observeUses(l *ledger) {
	next := make(map[string]unknownUse, len(w.uses))
	for _, c := range l.certs {
		u, counted := w.uses[c.id]
		if c.askedAt.IsZero() { // no current answer; the next one says how long that was
			if counted {
				next[c.id] = u
			}
			continue
		}
		if c.pending || c.affects().Status != store.AffectsUnknown {
			continue
		}
		if c.askedAt.After(u.batch) {
			if !u.batch.IsZero() && apart(u.batch, c.askedAt, c.validFor) {
				u.count = 0
			}
			u.batch = c.askedAt
			u.count++
		}
		next[c.id] = u
	}
	w.uses = next
}

// judged reports that enough is known about the uses of a certificate to open an
// incident for it.
func (w *Watch) judged(c certificate) bool {
	return !c.pending && (c.affects().Status != store.AffectsUnknown || w.uses[c.id].count >= confirmScans)
}

func (w *Watch) certificate(l *ledger, c certificate, open *store.Incident) (*Problem, *Ending) {
	if !c.known || c.pending {
		return nil, nil
	}
	if !c.due(l.now) {
		if open == nil {
			return nil, nil
		}
		return nil, recovered(open, "is renewed", "It is valid until "+c.fact.NotAfter.UTC().Format(time.DateOnly)+".")
	}
	affects := c.affects()
	if affects.Status == store.AffectsNone {
		if open == nil || !l.unused(c) {
			return nil, nil
		}
		return nil, retired(open, "Nothing on the node serves this certificate any more. It can be deleted.")
	}
	if open == nil && !w.judged(c) {
		return nil, nil
	}
	left := c.left(l.now)
	advice, why := "", ""
	switch {
	case c.manager == managerCertbot && w.renewerFailed(l, c.nodeID):
		advice, why = AdviceRenewalFailed, "The last run of certbot failed."
	case c.scheduled != nil && !*c.scheduled:
		advice, why = AdviceRenewalNotScheduled, "Nothing on the node schedules a renewal."
	case left < c.window()-c.grace():
		advice, why = AdviceRenewalOverdue, "It should have been renewed by now."
	default:
		// Due, and nothing is known to be in the way. An open incident stays:
		// only a new certificate ends it.
		return nil, nil
	}
	days := int(math.Floor(float64(left) / float64(day)))
	node := l.nodeNames[c.nodeID]
	state := fmt.Sprintf("%d days left", days)
	switch {
	case left <= 0:
		state = "expired"
	case days == 0:
		state = "expires within a day"
	case days == 1:
		state = "1 day left"
	}
	p := &Problem{
		Kind: KindCertRenewalFailing, NodeID: c.nodeID, SubjectKind: SubjectCertificate, SubjectID: c.id,
		SubjectName: "Certificate " + c.name + " on " + node,
		Critical:    left < certCritical, Since: c.fact.NotAfter.Add(-c.window()),
		Affects: affects, Advice: advice, DaysLeft: &days,
	}
	p.Text = Text{
		Title: p.SubjectName + " is not being renewed: " + state,
		Detail: fmt.Sprintf("%s is valid until %s (%s). %s %s", p.SubjectName,
			c.fact.NotAfter.UTC().Format(time.DateOnly), state, why, affectsSentence(affects)),
		Line: p.SubjectName + ": " + state,
	}
	return p, nil
}

// renewerFailed reports that certbot's service ended in failure, by the rule
// that opens an incident for any other unit.
func (w *Watch) renewerFailed(l *ledger, nodeID string) bool {
	return l.anyCertbot(nodeID, func(s *services.Service) bool {
		return s.Health == services.HealthFailed && w.services[s.ID].failed >= confirmScans
	})
}

func (l *ledger) anyCertbot(nodeID string, holds func(*services.Service) bool) bool {
	for i := range l.services {
		if s := &l.services[i]; s.NodeID == nodeID && s.Kind == kindCertbot && s.Supervisor == systemdSupervisor && holds(s) {
			return true
		}
	}
	return false
}

// onlyUnusedDue reports that certbot's certificates which are due on a node are
// all proven unused. A failing certbot is then not worth a message: the
// certificates are listed for clean-up instead.
func (l *ledger) onlyUnusedDue(nodeID string) bool {
	due := false
	for _, c := range l.certs {
		if c.nodeID != nodeID || c.manager != managerCertbot {
			continue
		}
		if !c.known {
			return false
		}
		if c.due(l.now) {
			due = true
			if !l.unused(c) {
				return false
			}
		}
	}
	return due
}

// certbotJudged reports that a failure of certbot can be told apart from the
// failure to renew one certificate: the list of its certificates is current and
// complete, and what is due on it has been judged.
func (w *Watch) certbotJudged(l *ledger, nodeID string) bool {
	for _, c := range l.certs {
		if c.nodeID == nodeID && c.manager == managerCertbot && (c.pending || c.due(l.now) && !w.judged(c)) {
			return false
		}
	}
	return l.whole[[2]string{nodeID, sourceCerts}]
}

func (l *ledger) affectedByCertbot(nodeID string) store.IncidentAffects {
	var found dependants
	looked := l.whole[[2]string{nodeID, sourceCerts}]
	for _, c := range l.certs {
		if c.nodeID != nodeID || c.manager != managerCertbot {
			continue
		}
		affects := c.affects()
		looked = looked && affects.Status != store.AffectsUnknown
		for _, item := range affects.Items {
			found.add(item.Kind, item.Name, item.ID)
		}
	}
	return found.affects(looked)
}
