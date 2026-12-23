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
	managerTarget  = "target" // an endpoint the operator told the agent to watch

	factCert    = "tls.cert"
	factRenewal = "tls.renewal"

	day = 24 * time.Hour
	// A renewer starts when a third of the lifetime is left, at most 30 days.
	// It then has a third of that time, at most maxRenewalGrace, to get it done
	// before that alone is a problem.
	maxRenewalWindow = 30 * day
	maxRenewalGrace  = 3 * day
	certCritical     = 5 * day

	// maxLineages is where an agent cuts the list of a node.
	maxLineages = 100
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
	// servedBy holds the services that were seen using it. The agent cannot see
	// every use, so an empty list proves nothing.
	servedBy []*services.Service
	// unsure says that the reports so far do not settle whether to warn about a
	// certificate without a seen use.
	unsure bool
}

// certUse is what the last reports of a node said about one certificate.
type certUse struct {
	report    graph.Count // the last one that was looked at
	servedBy  []string    // services seen using it, until two reports lack them
	lacking   int         // reports in a row without a seen use
	scheduled int         // of those, the last ones in a row with a scheduled renewal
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
	undated := map[string]bool{}
	for _, src := range snap.Sources {
		if src.Collector == sourceCerts {
			undated[src.NodeID] = src.CapturedAt.IsZero()
			usable := src.Status == graph.StatusFresh && !undated[src.NodeID]
			if usable {
				l.certReports[src.NodeID] = src
			}
			l.whole[[2]string{src.NodeID, sourceCerts}] = usable && !foreign[src.NodeID] && listed[src.NodeID] < maxLineages
		}
	}
	for _, f := range snap.Facts {
		c := l.certByID[f.Entity]
		if c == nil || f.Origin != graph.OriginObserved || f.Status != graph.StatusFresh || undated[c.nodeID] {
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
		}
	}
	for _, e := range l.links {
		if c := l.certByID[e.To]; c != nil && e.Rel == services.RelSecuredBy {
			l.serve(c, e.From)
		}
	}
}

func (l *ledger) serve(c *certificate, serviceID string) {
	s := l.byID[serviceID]
	if s == nil {
		// The services of the node are listed by another collector and can be
		// missing for a moment. The link alone proves a use.
		s = &services.Service{ID: serviceID, LocalName: SubjectKey(c.nodeID, serviceID)}
	}
	c.servedBy = append(c.servedBy, s)
}

// observeUses fills in the uses that the last report lacks and the one before
// had. The first report of an agent that starts never has any, because it has
// not asked the services yet.
func (w *Watch) observeUses(l *ledger) {
	next := make(map[string]certUse, len(l.certs))
	for i := range l.certs {
		c := &l.certs[i]
		u := w.uses[c.id]
		if r, ok := l.certReports[c.nodeID]; ok {
			u.observe(c, r.Count)
		}
		next[c.id] = u
		if c.used() {
			continue
		}
		for _, id := range u.servedBy {
			l.serve(c, id)
			l.link(graph.EdgeRecord{From: id, To: c.id, Rel: services.RelSecuredBy})
		}
		c.unsure = !c.used() && (u.lacking < confirmScans || c.renewed() && u.scheduled < confirmScans)
	}
	w.uses = next
}

func (u *certUse) observe(c *certificate, report graph.Count) {
	isNew, inARow := report.After(u.report)
	if !isNew {
		return
	}
	if !inARow {
		u.lacking, u.scheduled = 0, 0
	}
	u.report = report
	if len(c.servedBy) > 0 {
		u.servedBy, u.lacking, u.scheduled = nil, 0, 0
		for _, s := range c.servedBy {
			u.servedBy = append(u.servedBy, s.ID)
		}
		return
	}
	u.lacking++
	if u.lacking >= confirmScans {
		u.servedBy = nil
	}
	if c.renewed() {
		u.scheduled++
	} else {
		u.scheduled = 0
	}
}

// InUse names the certificates with a use that still counts, for Cleanup, which
// sees only the last report.
func (w *Watch) InUse() map[string]bool {
	out := map[string]bool{}
	for id, u := range w.uses {
		if len(u.servedBy) > 0 {
			out[id] = true
		}
	}
	return out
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

func (c certificate) used() bool { return len(c.servedBy) > 0 || c.manager == managerTarget }

// renewed reports that something on the node is known to schedule a renewal.
func (c certificate) renewed() bool { return c.scheduled != nil && *c.scheduled }

// quiet reports a lineage that no service was seen using and that nothing is
// known to renew. It is most likely left over, and never worth a message.
func (c certificate) quiet() bool { return !c.used() && !c.renewed() }

// affects names the services that serve the certificate and the names on it.
func (c certificate) affects() store.IncidentAffects {
	var found dependants
	for _, s := range c.servedBy {
		found.add(store.AffectedService, s.LocalName, s.ID)
	}
	if len(found) > 0 {
		found.hostnames(c.names(), c.id)
	}
	return found.affects()
}

func (w *Watch) certificate(l *ledger, c certificate, open *store.Incident) (*Problem, *Ending) {
	if !c.known {
		return nil, nil
	}
	if !c.due(l.now) {
		if open == nil {
			return nil, nil
		}
		return nil, recovered(open, "is renewed", "It is valid until "+c.fact.NotAfter.UTC().Format(time.DateOnly)+".")
	}
	if c.unsure || open == nil && c.quiet() {
		return nil, nil
	}
	affects, used := c.affects(), affectsNobodySeen
	if c.used() {
		used = affectsSentence(affects)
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
		Critical:    left < certCritical && c.used(), Since: c.fact.NotAfter.Add(-c.window()),
		Affects: affects, Advice: advice, DaysLeft: &days,
	}
	p.Text = Text{
		Title: p.SubjectName + " is not being renewed: " + state,
		Detail: fmt.Sprintf("%s is valid until %s (%s). %s %s", p.SubjectName,
			c.fact.NotAfter.UTC().Format(time.DateOnly), state, why, used),
		Line: p.SubjectName + ": " + state,
	}
	return p, nil
}

// renewerFailed reports that certbot's service ended in failure, by the rule
// that opens an incident for any other unit.
func (w *Watch) renewerFailed(l *ledger, nodeID string) bool {
	for i := range l.services {
		s := &l.services[i]
		if s.NodeID == nodeID && s.Kind == kindCertbot && s.Supervisor == systemdSupervisor &&
			s.Health == services.HealthFailed && w.services[s.ID].failed >= confirmScans {
			return true
		}
	}
	return false
}

// holdsCertbot reports that a failing certbot is not worth a message of its own:
// a certificate that is due may still turn out to say it, or all that are due are
// quiet.
func (l *ledger) holdsCertbot(nodeID string) bool {
	due, told := false, false
	for _, c := range l.certs {
		if c.nodeID != nodeID || c.manager != managerCertbot {
			continue
		}
		if c.due(l.now) && c.unsure {
			return true
		}
		told = told || !c.known || c.due(l.now) && !c.quiet()
		due = due || c.due(l.now)
	}
	return due && !told
}

func (l *ledger) affectedByCertbot(nodeID string) store.IncidentAffects {
	var found dependants
	for _, c := range l.certs {
		if c.nodeID != nodeID || c.manager != managerCertbot {
			continue
		}
		for _, item := range c.affects().Items {
			found.add(item.Kind, item.Name, item.ID)
		}
	}
	return found.affects()
}
