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
				!foreign[src.NodeID] && listed[src.NodeID] < maxLineages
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

// quiet reports a lineage that nothing renews and no service was seen using. It
// is most likely left over, and never worth a message.
func (c certificate) quiet() bool {
	return len(c.servedBy) == 0 && c.scheduled != nil && !*c.scheduled
}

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
	if open == nil && c.quiet() {
		return nil, nil
	}
	affects, used := c.affects(), affectsNobodySeen
	if len(c.servedBy) > 0 {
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
		Critical:    left < certCritical && len(c.servedBy) > 0, Since: c.fact.NotAfter.Add(-c.window()),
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

// quietDue reports that certbot's certificates which are due on a node are all
// quiet. A failing certbot is then not worth a message either.
func (l *ledger) quietDue(nodeID string) bool {
	due := false
	for _, c := range l.certs {
		if c.nodeID != nodeID || c.manager != managerCertbot {
			continue
		}
		if !c.known || c.due(l.now) && !c.quiet() {
			return false
		}
		due = due || c.due(l.now)
	}
	return due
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
