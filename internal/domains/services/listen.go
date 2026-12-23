package services

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Exposure values, from the widest address a service listens on.
const (
	ExposurePublic  = "public"
	ExposurePrivate = "private"
	ExposureLocal   = "local"
	ExposureNone    = "none"
	// ExposureUnknown means there is no current evidence about the listeners.
	// "none" would claim that the service is closed.
	ExposureUnknown = "unknown"
)

// Listener is one entry of service.listen, such as "tcp/127.0.0.1:20000-20999".
type Listener struct {
	Proto       string
	Host        string // without brackets and zone; "*" for every address
	First, Last int
}

func ParseListener(raw string) (Listener, bool) {
	proto, addr, ok := strings.Cut(raw, "/")
	colon := strings.LastIndexByte(addr, ':')
	if !ok || colon < 0 {
		return Listener{}, false
	}
	host, _, _ := strings.Cut(strings.Trim(addr[:colon], "[]"), "%")
	low, high, isRange := strings.Cut(addr[colon+1:], "-")
	if !isRange {
		high = low
	}
	first, errFirst := strconv.Atoi(low)
	last, errLast := strconv.Atoi(high)
	if errFirst != nil || errLast != nil || first < 1 || last < first || last > 65535 {
		return Listener{}, false
	}
	return Listener{Proto: proto, Host: host, First: first, Last: last}, true
}

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10") // tailnet addresses too

func (l Listener) exposure() string {
	addr, err := netip.ParseAddr(l.Host)
	if err != nil {
		return ExposurePublic // "*", or an address that must not pass as safe
	}
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return ExposureLocal
	case addr.IsPrivate(), addr.IsLinkLocalUnicast(), addr.IsMulticast(), carrierGradeNAT.Contains(addr):
		return ExposurePrivate
	default:
		return ExposurePublic
	}
}

func exposureOf(ports []string) string {
	seen := map[string]bool{}
	for _, raw := range ports {
		if l, ok := ParseListener(raw); ok {
			seen[l.exposure()] = true
		}
	}
	for _, widest := range []string{ExposurePublic, ExposurePrivate, ExposureLocal} {
		if seen[widest] {
			return widest
		}
	}
	return ExposureNone
}

func listensOn(ports []string, port int) bool {
	for _, raw := range ports {
		if l, ok := ParseListener(raw); ok && l.First <= port && port <= l.Last {
			return true
		}
	}
	return false
}

// width orders the exposures: a listener that moves to a higher one can be
// reached by more machines than before.
var width = map[string]int{ExposureLocal: 0, ExposurePrivate: 1, ExposurePublic: 2}

// span is a run of ports.
type span struct{ first, last int }

// socketAddr is where a run of ports is bound: "tcp" and "127.0.0.1", with the
// brackets and the zone the agent reported.
type socketAddr struct{ proto, addr string }

// portSet holds a listen list so that neither its order nor the way its ranges
// are cut matters. The spans of an address are sorted and do not touch.
type portSet map[socketAddr][]span

// portsOf reads a listen list. An entry that is not a listener is kept as an
// address without ports, so that a list that has it differs from one without.
func portsOf(list []string) portSet {
	out := portSet{}
	for _, raw := range list {
		l, ok := ParseListener(raw)
		if !ok {
			out[socketAddr{addr: raw}] = nil
			continue
		}
		_, rest, _ := strings.Cut(raw, "/")
		at := socketAddr{l.Proto, rest[:strings.LastIndexByte(rest, ':')]}
		out[at] = append(out[at], span{l.First, l.Last})
	}
	for at, spans := range out {
		out[at] = joined(spans)
	}
	return out
}

func joined(spans []span) []span {
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.first, b.first) })
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n > 0 && s.first <= out[n-1].last+1 {
			out[n-1].last = max(out[n-1].last, s.last)
			continue
		}
		out = append(out, s)
	}
	return out
}

// minus returns the parts of spans that are not in taken. Both are joined.
func minus(spans, taken []span) []span {
	var out []span
	for _, s := range spans {
		for _, t := range taken {
			if t.last < s.first || t.first > s.last {
				continue
			}
			if t.first > s.first {
				out = append(out, span{s.first, t.first - 1})
			}
			s.first = t.last + 1
		}
		if s.first <= s.last {
			out = append(out, s)
		}
	}
	return out
}

// minus returns what is in p and not in other.
func (p portSet) minus(other portSet) portSet {
	out := portSet{}
	for at, spans := range p {
		taken, listed := other[at]
		if left := minus(spans, taken); len(left) > 0 || (len(spans) == 0 && !listed) {
			out[at] = left
		}
	}
	return out
}

// list writes the set the way agents do, in a fixed order. It is never nil.
func (p portSet) list() []string {
	addrs := make([]socketAddr, 0, len(p))
	for at := range p {
		addrs = append(addrs, at)
	}
	slices.SortFunc(addrs, func(a, b socketAddr) int { return cmp.Or(cmp.Compare(a.proto, b.proto), cmp.Compare(a.addr, b.addr)) })
	out := make([]string, 0, len(p))
	for _, at := range addrs {
		if len(p[at]) == 0 {
			out = append(out, at.addr)
		}
		for _, s := range p[at] {
			entry := at.proto + "/" + at.addr + ":" + strconv.Itoa(s.first)
			if s.last > s.first {
				entry += "-" + strconv.Itoa(s.last)
			}
			out = append(out, entry)
		}
	}
	return out
}
