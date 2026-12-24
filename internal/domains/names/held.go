// Package names reads the DNS records, tunnels and Access applications of the
// zones a Cloudflare token can see, and says where a name leads. It writes
// nothing at Cloudflare. What was read is a cache beside the state: it is not in
// the graph, whose reads need less than names do.
package names

import (
	"slices"
	"strings"
	"time"
)

// Part states. The console translates them and the reasons, so they are wire
// values.
const (
	PartOK     = "ok"
	PartDenied = "denied" // the token lacks the permission; nothing is kept
	PartFailed = "failed" // what was read before is kept
	PartCut    = "cut"    // there is more than was read
	PartNever  = "never"

	ReasonNever      = "never"
	ReasonPermission = "permission"
	ReasonPartFailed = "part_failed"
	ReasonPartCut    = "part_cut"
	ReasonPartOld    = "part_old"
)

const (
	partOldAfter  = 45 * time.Minute
	partDropAfter = 7 * 24 * time.Hour

	maxZones       = 50
	maxZoneRecords = 5000
	maxRecords     = 10000
	maxTunnels     = 100
	maxApps        = 500
	maxAppHosts    = 5000 // of all applications of an account
	maxRules       = 1000 // of one tunnel
	maxConnectors  = 200  // of one tunnel
	maxAddresses   = 2000
)

// Stamp says how the last attempts to read a part went.
type Stamp struct {
	Status  string    `json:"status,omitempty"`
	ReadAt  time.Time `json:"read_at,omitzero"` // of the content; zero without any
	TriedAt time.Time `json:"tried_at,omitzero"`
	Code    int       `json:"code,omitempty"`
	Message string    `json:"message,omitempty"`
}

func (s Stamp) old(now time.Time) bool {
	return !s.ReadAt.IsZero() && now.Sub(s.ReadAt) > partOldAfter
}

// gap is why the absence of something from this part proves nothing, or "".
func (s Stamp) gap(now time.Time) string {
	switch {
	case s.Status == PartDenied:
		return ReasonPermission
	case s.Status == PartFailed:
		return ReasonPartFailed
	case s.Status == PartCut:
		return ReasonPartCut
	case s.Status != PartOK:
		return ReasonNever
	case s.old(now):
		return ReasonPartOld
	}
	return ""
}

func (s *Stamp) read(now time.Time, cut bool) {
	*s = Stamp{Status: PartOK, ReadAt: now, TriedAt: now}
	if cut {
		s.Status = PartCut
	}
}

// fail notes an attempt that gave nothing, and reports whether the content that is
// there has to go.
func (s *Stamp) fail(now time.Time, e *callError) (drop bool) {
	s.Status, s.TriedAt, s.Code, s.Message = PartFailed, now, e.code, e.message
	if drop = e.denied(); drop {
		s.Status, s.ReadAt = PartDenied, time.Time{}
	}
	return drop
}

// expire reports that the content is too old to keep.
func (s *Stamp) expire(now time.Time) bool {
	if s.ReadAt.IsZero() || now.Sub(s.ReadAt) <= partDropAfter {
		return false
	}
	s.ReadAt = time.Time{}
	if s.Status != PartDenied {
		s.Status = PartFailed
	}
	return true
}

type Zone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account string `json:"account"`
	// Served: Cloudflare answers DNS questions about the zone.
	Served  bool     `json:"served"`
	Paused  bool     `json:"paused,omitempty"` // nothing is proxied
	Records []Record `json:"records,omitempty"`
	Read    Stamp    `json:"read"`
}

// Record is one DNS record. Content and Proxied are kept for A, AAAA and CNAME
// only, because others hold secrets.
type Record struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content,omitempty"`
	Proxied bool   `json:"proxied,omitempty"`
}

type Account struct {
	ID          string   `json:"id"`
	Tunnels     []Tunnel `json:"tunnels,omitempty"`
	TunnelsRead Stamp    `json:"tunnels_read"`
	Apps        []App    `json:"apps,omitempty"`
	AppsRead    Stamp    `json:"apps_read"`
}

type Tunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Up: a connector holds a connection, as far as the list of tunnels says.
	Up bool `json:"up,omitempty"`
	// Local: the rules are in a file on the machine.
	Local      bool     `json:"local,omitempty"`
	Rules      []Rule   `json:"rules,omitempty"`
	RulesRead  Stamp    `json:"rules_read"`
	Origins    []string `json:"origins,omitempty"` // addresses of the connectors
	OriginRead Stamp    `json:"origins_read"`
}

type Rule struct {
	Host    string `json:"host,omitempty"`
	Path    string `json:"path,omitempty"`
	Service string `json:"service"`
	// SendHost replaces the name in the request to the service.
	SendHost string `json:"send_host,omitempty"`
}

// App is one Access application. Hosts can have a path.
type App struct {
	Name  string   `json:"name,omitempty"`
	Hosts []string `json:"hosts,omitempty"`
	// Public lists the paths of its hosts that it lets through.
	Public    []string `json:"public,omitempty"`
	Decisions []string `json:"decisions,omitempty"`
	// Workers: it covers Workers, whose names it does not say.
	Workers bool `json:"workers,omitempty"`
	// Unclear is an application, or a destination of one, of a type this server does
	// not know.
	Unclear bool `json:"unclear,omitempty"`
}

// Holder is the last machine an address belonged to.
type Holder struct {
	NodeID string    `json:"node_id"`
	Label  string    `json:"label"`
	Until  time.Time `json:"until"`
}

// Held is everything that was read. It does not change once it is published: a
// run works on a copy.
type Held struct {
	Zones     []Zone            `json:"zones,omitempty"`
	ZonesRead Stamp             `json:"zones_read"`
	Accounts  []Account         `json:"accounts,omitempty"`
	Addresses map[string]Holder `json:"addresses,omitempty"`
	WaitUntil time.Time         `json:"wait_until,omitzero"`

	names     map[string]bool     // those with a record of any type
	leading   map[string][]Record // those that say where a name goes
	delegated map[string]bool     // names with an NS record
	parents   map[string]bool     // names that only have records below them
	byZone    map[string]*Zone
	accounts  map[string]*Account
	guards    map[string]*guards // by account
}

// index prepares the lookups that every question needs.
func (h *Held) index() *Held {
	h.names, h.leading, h.delegated, h.parents = map[string]bool{}, map[string][]Record{}, map[string]bool{}, map[string]bool{}
	h.byZone, h.accounts, h.guards = map[string]*Zone{}, map[string]*Account{}, map[string]*guards{}
	for i := range h.Zones {
		h.byZone[h.Zones[i].Name] = &h.Zones[i]
	}
	for i := range h.Zones {
		z := &h.Zones[i]
		for _, r := range z.Records {
			if h.zoneOf(r.Name) != z {
				continue // a zone further down answers for the name
			}
			h.names[r.Name] = true
			switch {
			case r.leads():
				h.leading[r.Name] = append(h.leading[r.Name], r)
			case r.Type == "NS":
				h.delegated[r.Name] = true
			}
			for up := parentOf(r.Name); len(up) > len(z.Name) && !h.parents[up]; up = parentOf(up) {
				h.parents[up] = true
			}
		}
	}
	for _, records := range h.leading {
		proxyAll(records)
	}
	for i := range h.Accounts {
		h.accounts[h.Accounts[i].ID] = &h.Accounts[i]
		h.guards[h.Accounts[i].ID] = guardsOf(h.Accounts[i].Apps)
	}
	return h
}

// proxyAll makes the A and AAAA records of a name proxied when one of them is, as
// Cloudflare does.
func proxyAll(records []Record) {
	if slices.ContainsFunc(records, func(r Record) bool { return r.Proxied && r.Type != "CNAME" }) {
		for i := range records {
			records[i].Proxied = records[i].Proxied || records[i].Type != "CNAME"
		}
	}
}

func parentOf(name string) string {
	_, up, _ := strings.Cut(name, ".")
	return up
}

// zoneOf finds the longest imported zone that a name belongs to.
func (h *Held) zoneOf(name string) *Zone {
	for up := name; up != ""; up = parentOf(up) {
		if z := h.byZone[up]; z != nil {
			return z
		}
	}
	return nil
}

func normal(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// PartView is one part of the import as GET /api/names shows it.
type PartView struct {
	Part    string     `json:"part"`
	Zones   []string   `json:"zones,omitempty"`
	Tunnel  *TunnelRef `json:"tunnel,omitempty"`
	Status  string     `json:"status"`
	ReadAt  *time.Time `json:"read_at,omitempty"`
	TriedAt *time.Time `json:"tried_at,omitempty"`
	Old     bool       `json:"old,omitempty"`
	Count   int        `json:"count"`
	Code    int        `json:"code,omitempty"`
	Message string     `json:"message,omitempty"`
}

type TunnelRef struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

func (s Stamp) view(part string, zones []string, tunnel *TunnelRef, count int, now time.Time) PartView {
	v := PartView{Part: part, Zones: zones, Tunnel: tunnel, Status: s.Status, Old: s.old(now), Count: count, Code: s.Code, Message: s.Message}
	if v.Status == "" {
		v.Status = PartNever
	}
	if at := s.ReadAt; !at.IsZero() {
		v.ReadAt = &at
	}
	if at := s.TriedAt; !at.IsZero() && !at.Equal(s.ReadAt) {
		v.TriedAt = &at
	}
	return v
}

// parts lists every part. Accounts are named by their zones: the name of an
// account often holds the address of a person.
func (h *Held) parts(now time.Time) []PartView {
	out := []PartView{h.ZonesRead.view("zones", nil, nil, len(h.Zones), now)}
	zones := map[string][]string{}
	for _, z := range h.Zones {
		out = append(out, z.Read.view("records", []string{z.Name}, nil, len(z.Records), now))
		zones[z.Account] = append(zones[z.Account], z.Name)
	}
	for _, a := range h.Accounts {
		of := zones[a.ID]
		out = append(out, a.TunnelsRead.view("tunnels", of, nil, len(a.Tunnels), now))
		for _, t := range a.Tunnels {
			ref := &TunnelRef{ID: t.ID, Label: t.Name}
			if !t.Local {
				out = append(out, t.RulesRead.view("tunnel_rules", of, ref, len(t.Rules), now))
			}
			if t.Up {
				out = append(out, t.OriginRead.view("tunnel_connectors", of, ref, len(t.Origins), now))
			}
		}
		out = append(out, a.AppsRead.view("access", of, nil, len(a.Apps), now))
	}
	return out
}
