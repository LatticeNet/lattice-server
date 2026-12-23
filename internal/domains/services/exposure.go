package services

import (
	"github.com/LatticeNet/lattice-server/internal/store"
)

// beyondLoopback is the part of a listen list that other machines may reach.
func beyondLoopback(list []string) []string {
	var out []string
	for _, raw := range list {
		if l, ok := ParseListener(raw); ok && l.exposure() != ExposureLocal {
			out = append(out, raw)
		}
	}
	return out
}

// Named holds the ports on which the services of one node may listen beyond
// loopback, by what names them.
type Named struct {
	ledger   store.ServiceLedger
	baseline store.ServiceBaseline
}

// NamedPorts gathers what the ledger says about the ports of a node. It reports
// false for a node without a baseline.
func NamedPorts(ledger store.ServiceLedger, nodeID string) (Named, bool) {
	baseline, ok := ledger.Baselines[nodeID]
	if !ok {
		return Named{}, false
	}
	return Named{ledger: ledger, baseline: baseline}, true
}

// Unexpected lists where s listens beyond loopback on a port that neither its
// declaration nor its catalogue entry names. It reports false when the evidence
// does not settle that.
func (n Named) Unexpected(s *Service) (ports []string, settled bool) {
	switch {
	case !s.known || s.Truncated:
		return nil, false
	case s.Health == HealthStopped, s.Health == HealthFailed:
		return nil, true
	case !s.Up():
		return nil, false // between two attempts to start
	}
	open := beyondLoopback(s.Ports)
	if len(open) == 0 {
		return nil, true
	}
	named := n.baseline.SystemListen[s.localKey()]
	if d, ok := n.ledger.Declarations[LedgerKey(s.ID)]; ok && d.State == store.ServiceDeclared {
		if d.Snapshot.Listen == nil {
			return nil, false // signed while the agent had cut the list
		}
		named = d.Snapshot.Listen
	}
	names := widths{}
	names.add(named)
	// systemd holds a socket for a unit until the unit starts, and then the unit
	// has it as well. Either of the two may have been the one that was signed.
	if s.localKey() == socketHolder {
		for _, d := range n.ledger.Declarations {
			if d.NodeID == s.NodeID && d.State == store.ServiceDeclared {
				names.add(d.Snapshot.Listen)
			}
		}
	} else if s.Supervisor == supervisorSystemd {
		names.add(n.baseline.SystemListen[socketHolder])
	}
	for _, port := range s.expects {
		for _, proto := range []string{"tcp", "udp"} {
			names[proto] = append(names[proto], namedSpan{span{port, port}, width[ExposurePublic]})
		}
	}
	rest := portSet{}
	for at, spans := range portsOf(open) {
		l, _ := ParseListener(at.proto + "/" + at.addr + ":1")
		if left := minus(spans, names.covering(at.proto, width[l.exposure()])); len(left) > 0 {
			rest[at] = left
		}
	}
	return rest.list(), true
}

type namedSpan struct {
	span
	width int
}

// widths holds named ports by protocol. A port that was signed on loopback or on
// a private address is not named on a wider one.
type widths map[string][]namedSpan

func (w widths) add(list []string) {
	for _, raw := range list {
		if l, ok := ParseListener(raw); ok {
			w[l.Proto] = append(w[l.Proto], namedSpan{span{l.First, l.Last}, width[l.exposure()]})
		}
	}
}

func (w widths) covering(proto string, atLeast int) []span {
	var out []span
	for _, s := range w[proto] {
		if s.width >= atLeast {
			out = append(out, s.span)
		}
	}
	return joined(out)
}

// Common lists the ports that are in both lists.
func Common(a, b []string) []string {
	first := portsOf(a)
	return first.minus(first.minus(portsOf(b))).list()
}
