package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The values of Service.Balance: how what runs compares with what was signed.
const (
	BalanceOK         = "ok"
	BalanceDrifted    = "drifted"
	BalanceGone       = "gone"
	BalanceReturned   = "returned"   // retired, and it runs
	BalanceUndeclared = "undeclared" // nobody signed anything about it
	// BalanceUnknown: declared, and the evidence is stale, cut or missing. It is
	// never drift.
	BalanceUnknown = "unknown"
)

// The fields of a Difference.
const (
	FieldSupervisor = "supervisor"
	FieldOrigin     = "origin"
	FieldEnabled    = "enabled"
	FieldExe        = "exe"
	FieldImage      = "image"
	FieldListen     = "listen"
)

const (
	supervisorSystemd = "systemd"
	originLocal       = "local"
	unitEnabled       = "enabled"
	// socketHolder is the entity under which agents report the sockets that
	// systemd holds for units that are not running.
	socketHolder = supervisorSystemd + "/init.scope"
)

// Difference is one field in which a service differs from its declaration. The
// values are strings, and lists of strings for FieldListen.
type Difference struct {
	Field    string `json:"field"`
	Declared any    `json:"declared"`
	Observed any    `json:"observed"`
}

// Declaration is the part of a stored declaration that a row shows.
type Declaration struct {
	Name     string    `json:"name"`
	Note     string    `json:"note,omitempty"`
	State    string    `json:"state"`
	Version  int64     `json:"version"`
	SignedBy string    `json:"signed_by"`
	SignedAt time.Time `json:"signed_at"`
}

func viewOf(d store.ServiceDeclaration) *Declaration {
	return &Declaration{Name: d.Name, Note: d.Note, State: d.State, Version: d.Version, SignedBy: d.SignedBy, SignedAt: d.SignedAt}
}

// LedgerKey is where the declaration of a service is kept: its entity id
// without the kind.
func LedgerKey(serviceID string) string { return strings.TrimPrefix(serviceID, EntityKind+":") }

// localKey is LedgerKey without the node.
func (s *Service) localKey() string { return strings.TrimPrefix(LedgerKey(s.ID), s.NodeID+"/") }

// Up reports a service that runs and is past its start. Only then do its ports
// say something about it.
func (s *Service) Up() bool { return s.Health == HealthRunning && s.Active != "activating" }

// isJob reports a packaged one-shot unit. Agents list one only while it works or
// has failed, so its absence is how it normally looks and it cannot be declared.
func (s *Service) isJob() bool {
	return s.Oneshot && s.Supervisor == supervisorSystemd && s.Origin != originLocal
}

// snapshot is what a signature on the service would say now. It reports false
// without current evidence.
func (s *Service) snapshot() (store.ServiceSnapshot, bool) {
	if !s.known {
		return store.ServiceSnapshot{}, false
	}
	out := store.ServiceSnapshot{Supervisor: s.Supervisor, Origin: s.Origin, Enabled: s.Enabled, Exe: s.Exe, Image: s.Image}
	if !s.Truncated {
		out.Listen = portsOf(s.Ports).list()
	}
	return out, true
}

func snapshotHash(snap store.ServiceSnapshot) string { return hashOf(snap) }

func hashOf(v any) string {
	raw, err := json.Marshal(v)
	if err != nil { // strings, lists and maps of them
		panic("services: hash: " + err.Error())
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// isImageID reports an image that Docker names by its id. It does so for a
// container that runs on unchanged after its tag was pulled again.
func isImageID(image string) bool { return strings.HasPrefix(image, "sha256:") }

// compare lists what differs from a declared snapshot. unsettled says that some
// field could not be compared.
func (s *Service) compare(d store.ServiceSnapshot) (drift []Difference, unsettled bool) {
	field := func(name, declared, observed string) {
		if declared != observed {
			drift = append(drift, Difference{Field: name, Declared: declared, Observed: observed})
		}
	}
	field(FieldSupervisor, d.Supervisor, s.Supervisor)
	field(FieldOrigin, d.Origin, s.Origin)
	field(FieldEnabled, d.Enabled, s.Enabled)
	// A service that does not run has no program, and one that was signed while it
	// did not run has none on record.
	if d.Exe != "" && s.Exe != "" {
		field(FieldExe, d.Exe, s.Exe)
	}
	switch {
	case d.Image == "" || s.Image == "":
	case d.Image != s.Image && isImageID(d.Image) != isImageID(s.Image):
		unsettled = true // an id and a name can be one image
	default:
		field(FieldImage, d.Image, s.Image)
	}
	// Health speaks for a service that is not up: it has no ports to compare.
	if s.Up() {
		switch {
		case d.Listen == nil || s.Truncated:
			unsettled = true
		case !slices.Equal(d.Listen, s.Ports):
			declared, observed := portsOf(d.Listen), portsOf(s.Ports)
			if len(declared.minus(observed))+len(observed.minus(declared)) > 0 {
				drift = append(drift, Difference{Field: FieldListen, Declared: declared.list(), Observed: observed.list()})
			}
		}
	}
	return drift, unsettled
}

// ListenChange says which ports a FieldListen difference lost and gained.
func (d Difference) ListenChange() (lost, gained []string) {
	declared, _ := d.Declared.([]string)
	observed, _ := d.Observed.([]string)
	a, b := portsOf(declared), portsOf(observed)
	return a.minus(b).list(), b.minus(a).list()
}

func (s *Service) weigh(d store.ServiceDeclaration) {
	s.Declaration = viewOf(d)
	s.Ownership = OwnershipDeclared
	if d.State == store.ServiceRetired {
		s.Ownership = OwnershipRetired
		switch s.Health {
		case HealthUnknown:
			s.Balance = BalanceUnknown
		case HealthRunning, HealthFlapping:
			s.Balance = BalanceReturned
		default:
			s.Balance = BalanceOK
		}
		return
	}
	if !s.known {
		s.Balance = BalanceUnknown
		return
	}
	drift, unsettled := s.compare(d.Snapshot)
	s.Drift = drift
	switch {
	case len(drift) > 0:
		s.Balance = BalanceDrifted
	case unsettled:
		s.Balance = BalanceUnknown
	default:
		s.Balance = BalanceOK
	}
}

// Weigh sets the balance of all, which FromSnapshot made of snap, and returns a
// row for each declaration on nodes whose service has none. Such a row carries
// the time of the list that no longer has the service, and is BalanceGone only
// when that list proves it.
func Weigh(nodes []model.Node, snap graph.NodeSnapshot, all []Service, ledger store.ServiceLedger) (absent []Service) {
	present := make(map[string]bool, len(ledger.Declarations))
	for i := range all {
		s := &all[i]
		s.Balance = BalanceUndeclared
		if d, ok := ledger.Declarations[LedgerKey(s.ID)]; ok {
			s.weigh(d)
			present[LedgerKey(s.ID)] = true
		}
	}
	if len(present) == len(ledger.Declarations) {
		return nil
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.EffectiveDisplayName()
	}
	lists := ListsOf(nodes, snap, all)
	for key, d := range ledger.Declarations {
		if _, visible := names[d.NodeID]; visible && !present[key] {
			absent = append(absent, absentRow(d, names[d.NodeID], lists))
		}
	}
	return absent
}

func absentRow(d store.ServiceDeclaration, nodeName string, lists Lists) Service {
	supervisor, local, _ := strings.Cut(d.Service, "/")
	s := Service{
		ID: EntityKind + ":" + d.Key(), NodeID: d.NodeID, NodeName: nodeName,
		Name: local[strings.LastIndexByte(local, '/')+1:], LocalName: local,
		Supervisor: d.Snapshot.Supervisor, Origin: d.Snapshot.Origin, Exe: d.Snapshot.Exe, Image: d.Snapshot.Image,
		Health: HealthUnknown, Exposure: ExposureUnknown, Balance: BalanceUnknown,
		Declaration: viewOf(d), Ownership: OwnershipDeclared, Ports: []string{}, Links: []Link{},
	}
	if supervisor == supervisorSystemd || supervisor == "systemd-user" {
		s.Unit = s.Name
	}
	if supervisor == SupervisorCompose {
		s.ComposeProject, _, _ = strings.Cut(local, "/")
	}
	s.describe()
	retired := d.State == store.ServiceRetired
	if retired {
		s.Ownership = OwnershipRetired
	}
	list, whole := lists.Whole(d.NodeID, d.Service)
	if !whole {
		return s
	}
	s.ObservedAt, s.ExpiresAt = list.ObservedAt, &list.ExpiresAt
	switch {
	case retired:
		s.Balance = BalanceOK
	case supervisor == supervisorSystemd && d.Snapshot.Origin != originLocal && d.Snapshot.Enabled != unitEnabled:
		// Agents leave out a packaged unit that is idle and not enabled, such as
		// one that a socket or a timer starts. It may be there.
		return s
	default:
		s.Balance = BalanceGone
	}
	s.Health, s.Exposure = HealthStopped, ExposureNone
	return s
}

// describe fills in what the catalogue knows.
func (s *Service) describe() {
	s.Title, s.Category = s.Name, categoryOther
	if entry, ok := lookup(s.Supervisor, s.Unit, s.Exe, s.Image); ok {
		s.Title, s.Kind, s.Category, s.System = entry.Title, entry.Kind, entry.Category, entry.System
		s.Provides, s.expects = entry.Provides, entry.Expect.Public
	}
}

type nodeSource struct{ nodeID, source string }

// Lists holds the last list of each roster source that is current and complete,
// so that what is not on it does not exist.
type Lists map[nodeSource]graph.SourceRecord

// ListsOf finds the whole lists of nodes. all are the services in snap.
func ListsOf(nodes []model.Node, snap graph.NodeSnapshot, all []Service) Lists {
	out := Lists{}
	for _, c := range CoverageOf(nodes, snap) {
		if c.Status == CoverageFresh {
			out[nodeSource{c.NodeID, c.Source}] = graph.SourceRecord{}
		}
	}
	for _, rec := range snap.Sources {
		if _, whole := out[nodeSource{rec.NodeID, rec.Collector}]; whole {
			out[nodeSource{rec.NodeID, rec.Collector}] = rec
		}
	}
	units := map[string]bool{}
	for i := range all {
		if all[i].Supervisor == supervisorSystemd {
			units[all[i].NodeID] = true
		}
	}
	for at := range out {
		// An agent that cannot find systemctl sends the list of a machine without
		// systemd: complete, and without a single unit.
		if at.source == SourceUnits && !units[at.nodeID] {
			out[nodeSource{at.nodeID, sourceNoUnits}] = out[at]
			delete(out, at)
		}
	}
	return out
}

// sourceNoUnits stands for a unit list that has no unit on it. It still proves
// which loose processes there are.
const sourceNoUnits = "units without systemd"

// Whole returns the list that would have the service, when it is whole. service
// is an id without its kind and node.
func (l Lists) Whole(nodeID, service string) (graph.SourceRecord, bool) {
	supervisor, _, _ := strings.Cut(service, "/")
	source := SourceUnits
	if supervisor == SupervisorCompose || supervisor == SupervisorContainer {
		source = SourceContainers
	}
	rec, ok := l[nodeSource{nodeID, source}]
	if !ok && supervisor == SupervisorProcess {
		rec, ok = l[nodeSource{nodeID, sourceNoUnits}]
	}
	return rec, ok
}
