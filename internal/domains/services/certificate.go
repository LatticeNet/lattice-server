package services

import (
	"cmp"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-server/internal/graph"
)

const (
	CertEntityKind = "cert"
	SourceCerts    = "certs"

	factCert    = "tls.cert"
	factRenewal = "tls.renewal"

	// maxLineages is where an agent cuts the list of a node.
	maxLineages = 100
)

// CertFact is what the agent read in the file of a certificate.
type CertFact struct {
	SubjectCN string    `json:"subject_cn"`
	DNSNames  []string  `json:"dns_names"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// Certificate is one lineage on a node.
type Certificate struct {
	ID, NodeID, Name string
	Manager          string
	Known            bool // the certificate itself was read
	CertFact
	Scheduled *bool // nil when the agent cannot tell
}

// Names lists the names the certificate is for.
func (c Certificate) Names() []string {
	if len(c.DNSNames) > 0 || c.SubjectCN == "" {
		return c.DNSNames
	}
	return []string{c.SubjectCN}
}

// ParseCertID reads "cert:<node>/lineage/<manager>/<name>". Agents before the
// lineages name a certificate by its fingerprint; that has no manager and no ID.
func ParseCertID(id string) Certificate {
	path, ok := strings.CutPrefix(id, CertEntityKind+":")
	nodeID, rest, _ := strings.Cut(path, "/")
	lineage, isLineage := strings.CutPrefix(rest, "lineage/")
	manager, _, _ := strings.Cut(lineage, "/")
	if !ok || !isLineage {
		return Certificate{NodeID: nodeID}
	}
	return Certificate{ID: id, NodeID: nodeID, Manager: manager}
}

// Certificates is what the last certificate reports of some nodes say.
type Certificates struct {
	List []Certificate
	// Reports holds the last report of a node while it is current and says when it
	// was captured.
	Reports map[string]graph.SourceRecord
	// Whole says for each node that reports certificates whether its list is
	// current and complete, so that what is not on it does not exist.
	Whole map[string]bool
}

func CertificatesOf(snap graph.NodeSnapshot) Certificates {
	out := Certificates{Reports: map[string]graph.SourceRecord{}, Whole: map[string]bool{}}
	listed, foreign := map[string]int{}, map[string]bool{}
	for _, e := range snap.Entities {
		if e.Kind != CertEntityKind {
			continue
		}
		c := ParseCertID(e.ID)
		if c.ID == "" {
			foreign[c.NodeID] = true
			continue
		}
		c.Name = cmp.Or(e.Name, strings.TrimPrefix(e.ID, CertEntityKind+":"+c.NodeID+"/"))
		listed[c.NodeID]++
		out.List = append(out.List, c)
	}
	byID := make(map[string]*Certificate, len(out.List))
	for i := range out.List {
		byID[out.List[i].ID] = &out.List[i]
	}
	undated := map[string]bool{}
	for _, src := range snap.Sources {
		if src.Collector == SourceCerts {
			undated[src.NodeID] = src.CapturedAt.IsZero()
			usable := src.Status == graph.StatusFresh && !undated[src.NodeID]
			if usable {
				out.Reports[src.NodeID] = src
			}
			out.Whole[src.NodeID] = usable && !foreign[src.NodeID] && listed[src.NodeID] < maxLineages
		}
	}
	for _, f := range snap.Facts {
		c := byID[f.Entity]
		if c == nil || f.Origin != graph.OriginObserved || f.Status != graph.StatusFresh || undated[c.NodeID] {
			continue
		}
		switch f.Key {
		case factCert:
			c.Known = json.Unmarshal(f.Value, &c.CertFact) == nil && !c.NotAfter.IsZero()
		case factRenewal:
			var renewal struct {
				Scheduled *bool `json:"scheduled"`
			}
			if json.Unmarshal(f.Value, &renewal) == nil {
				c.Scheduled = renewal.Scheduled
			}
		}
	}
	return out
}

// handshake is when a service presented the certificate of a secured_by edge: at
// most within before at. An agent repeats what its last round of handshakes showed
// in every report, and one that does not say when that was leaves it open for as
// long as a round is good for.
func handshake(e graph.EdgeRecord) (at time.Time, within time.Duration) {
	at, err := time.Parse(time.RFC3339, e.Attrs["at"])
	seconds, errWithin := strconv.Atoi(cmp.Or(e.Attrs["within_s"], "0"))
	if err != nil || errWithin != nil || seconds < 0 {
		return e.ObservedAt, handshakeWithin
	}
	// The clock of the machine can be ahead. Nothing happened after its report.
	if at = at.UTC(); at.After(e.ObservedAt) {
		at = e.ObservedAt
	}
	return at, time.Duration(seconds) * time.Second
}

// EarlierUse are the services that presented a certificate in a report before the
// last one. The first report of an agent that starts has no uses, because it has
// not asked the services yet.
type EarlierUse struct {
	By []string
	At time.Time // when that report arrived
}
