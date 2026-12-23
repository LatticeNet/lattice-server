package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/LatticeNet/lattice-server/internal/store"
)

// Proposal is what a signature on a service would say. A client sends back its
// hash, so everything the signature changes has to be in here.
type Proposal struct {
	store.ServiceSnapshot
	// CarriedOver names the fields that could not be seen, because the service does
	// not run, and keep the value that was signed before.
	CarriedOver []string `json:"carried_over,omitempty"`
	// Replaces is the declaration that is there now.
	Replaces *Replaced `json:"replaces,omitempty"`
}

// Replaced names one version of a declaration.
type Replaced struct {
	State   string `json:"state"`
	Version int64  `json:"version"`
}

func (p Proposal) hash() string { return hashOf(p) }

func hashOf(v any) string {
	raw, err := json.Marshal(v)
	if err != nil { // strings, numbers, lists and maps of them
		panic("services: hash: " + err.Error())
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// refusal is why the service cannot be signed, or "". A list that is cut says
// nothing about the services on it, so it is no reason.
func (s *Service) refusal() string {
	if s.gap == "" && s.isJob() {
		return RefusedJob
	}
	return s.gap
}

// propose says what a signature would replace the declaration of the service
// with. The service has no refusal.
func (s *Service) propose(ledger store.ServiceLedger) Proposal {
	p := Proposal{ServiceSnapshot: store.ServiceSnapshot{
		Supervisor: s.Supervisor, Origin: s.Origin, Enabled: s.Enabled, Exe: s.Exe, Image: s.Image, Listen: portsOf(s.Ports).list(),
	}}
	prior, ok := ledger.Declarations[LedgerKey(s.ID)]
	if !ok {
		return p
	}
	p.Replaces = &Replaced{State: prior.State, Version: prior.Version}
	if p.Exe == "" && prior.Snapshot.Exe != "" {
		p.Exe, p.CarriedOver = prior.Snapshot.Exe, append(p.CarriedOver, FieldExe)
	}
	if p.Image == "" && prior.Snapshot.Image != "" {
		p.Image, p.CarriedOver = prior.Snapshot.Image, append(p.CarriedOver, FieldImage)
	}
	if signed := portsOf(prior.Snapshot.Listen).list(); !s.Up() && !slices.Equal(signed, p.Listen) {
		p.Listen, p.CarriedOver = signed, append(p.CarriedOver, FieldListen)
	}
	return p
}

// offer fills in what a row says about signing the service.
func (s *Service) offer(ledger store.ServiceLedger) {
	if s.SignableReason = s.refusal(); s.SignableReason != "" {
		return
	}
	p := s.propose(ledger)
	s.Signable, s.Proposed, s.ObservedHash = true, &p, p.hash()
}
