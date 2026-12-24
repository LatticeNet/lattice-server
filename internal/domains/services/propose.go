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
//
// Its ports are those that two reports in a row had, and those declared ones that
// one of the two had. A data port that happens to be open would be missed a minute
// later.
type Proposal struct {
	store.ServiceSnapshot
	// SeenOnce are the new ports that only the last report had. They are shown, and
	// neither signed nor part of the hash.
	SeenOnce []string `json:"seen_once,omitempty"`
	// CarriedOver names the fields that could not be seen, because the service does
	// not run, and keep the value that was signed before.
	CarriedOver []string `json:"carried_over,omitempty"`
	// Replaces is the declaration that is there now, or the removal of the last
	// one.
	Replaces *Replaced `json:"replaces,omitempty"`
}

// StateUndeclared is Replaced.State of a declaration that was removed.
const StateUndeclared = "undeclared"

// Replaced names one state of the ledger about a service. Its Revision never
// comes back, also not when the service is undeclared and signed again.
type Replaced struct {
	State    string `json:"state"`
	Version  int64  `json:"version,omitempty"`
	Revision int64  `json:"revision"`
}

func (p Proposal) hash() string {
	p.SeenOnce = nil
	return hashOf(p)
}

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
func (s *Service) refusal(ledger store.ServiceLedger) string {
	switch {
	case s.gap != "":
		return s.gap
	case s.isJob():
		return RefusedJob
	case s.starting(declaredPorts(ledger, s)):
		return ReasonStarting
	}
	return ""
}

func declaredPorts(ledger store.ServiceLedger, s *Service) []string {
	return ledger.Declarations[LedgerKey(s.ID)].Snapshot.Listen
}

// propose says what a signature would replace the declaration of the service
// with. The service has no refusal.
func (s *Service) propose(ledger store.ServiceLedger) Proposal {
	listen, seenOnce := s.signs(declaredPorts(ledger, s))
	p := Proposal{ServiceSnapshot: store.ServiceSnapshot{
		Supervisor: s.Supervisor, Origin: s.Origin, Enabled: s.Enabled, Exe: s.Exe, Image: s.Image, Listen: listen,
	}}
	if s.Up() {
		p.SeenOnce = seenOnce
	}
	prior, ok := ledger.Declarations[LedgerKey(s.ID)]
	if !ok {
		if revision := ledger.Undeclared[LedgerKey(s.ID)]; revision != 0 {
			p.Replaces = &Replaced{State: StateUndeclared, Revision: revision}
		}
		return p
	}
	p.Replaces = &Replaced{State: prior.State, Version: prior.Version, Revision: prior.Revision}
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
	if s.SignableReason = s.refusal(ledger); s.SignableReason != "" {
		return
	}
	p := s.propose(ledger)
	s.Signable, s.Proposed, s.ObservedHash = true, &p, p.hash()
}

// withdraw says why a declared service that is on no list cannot be signed.
func (s *Service) withdraw() {
	s.SignableReason = RefusedNotFound
	if s.BalanceReason == ReasonWithheld {
		s.SignableReason = ReasonWithheld
	}
}
