package cffake

import (
	"encoding/json"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// Account is where a zone belongs. Its name is what Cloudflare makes of the
// address of the person who opened it.
type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Zone struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Status  string  `json:"status"`
	Type    string  `json:"type"`
	Paused  bool    `json:"paused"`
	Account Account `json:"account"`
}

// Tunnel is a cloudflared tunnel with its configuration and its connectors.
type Tunnel struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ConfigSrc string `json:"config_src"`
	Account   string `json:"-"`
	Deleted   bool   `json:"-"`
	// Rules is the ingress list of a tunnel that is configured at Cloudflare.
	Rules []Rule `json:"-"`
	// Origins are the addresses its connectors come from.
	Origins []string `json:"-"`
}

type Rule struct {
	Hostname      string         `json:"hostname,omitempty"`
	Path          string         `json:"path,omitempty"`
	Service       string         `json:"service"`
	OriginRequest map[string]any `json:"originRequest,omitempty"`
}

// Fault is what the fake answers instead of the content.
type Fault struct {
	Status     int
	Code       int
	Message    string
	RetryAfter string
	// Body is sent as it is, when it is set.
	Body string
}

// Call is one request the fake received.
type Call struct {
	Method, Path, Authorization string
}

type namesState struct {
	tunnels []Tunnel
	apps    map[string][]map[string]any // by account
	faults  map[string]Fault            // by pattern of the path
	calls   []Call
	gate    chan struct{}
	pageMax int
	phantom int
}

// Configure changes what the fake holds.
func (s *Server) Configure(change func(*Setup)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(&Setup{s})
}

// Setup is the fake while Configure holds its lock.
type Setup struct{ s *Server }

func (c *Setup) Zones() []Zone         { return c.s.zones }
func (c *Setup) SetZones(zones []Zone) { c.s.zones = zones }
func (c *Setup) ClearRecords()         { c.s.records = nil }

func (c *Setup) SetTunnels(tunnels ...Tunnel) { c.s.names.tunnels = tunnels }

// SetApps sets the Access applications of an account, as JSON objects.
func (c *Setup) SetApps(account string, apps ...map[string]any) {
	if c.s.names.apps == nil {
		c.s.names.apps = map[string][]map[string]any{}
	}
	c.s.names.apps[account] = apps
}

// SetPageMax makes the fake give fewer items a page than it was asked for.
func (c *Setup) SetPageMax(n int) { c.s.names.pageMax = n }

// SetMissing makes a list of records say that it has n more than it gives, as
// when some are deleted while it is read.
func (c *Setup) SetMissing(n int) { c.s.names.phantom = n }

// Fault answers every path that matches pattern with f; a zero f ends that.
func (s *Server) Fault(pattern string, f Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names.faults == nil {
		s.names.faults = map[string]Fault{}
	}
	if f == (Fault{}) {
		delete(s.names.faults, pattern)
		return
	}
	s.names.faults[pattern] = f
}

// Hold makes requests wait until the returned function is called.
func (s *Server) Hold() (release func()) {
	gate := make(chan struct{})
	s.mu.Lock()
	s.names.gate = gate
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.names.gate = nil
		s.mu.Unlock()
		close(gate)
	}
}

// Calls returns every request received so far.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.names.calls...)
}

func (s *Server) ForgetCalls() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names.calls = nil
}

// zoneRecordsLocked lists the records of a zone by the longest zone name that
// ends theirs.
func (s *Server) zoneRecordsLocked(zoneID string) []Record {
	out := []Record{}
	for _, r := range s.records {
		best := Zone{}
		for _, z := range s.zones {
			if (strings.EqualFold(r.Name, z.Name) || strings.HasSuffix(strings.ToLower(r.Name), "."+strings.ToLower(z.Name))) && len(z.Name) > len(best.Name) {
				best = z
			}
		}
		if best.ID == zoneID {
			out = append(out, r)
		}
	}
	return out
}

// serveNamesLocked notes the request, answers with the fault that is set for it
// and serves what only the import of names reads. It gives the lock up while a
// request is held.
func (s *Server) serveNamesLocked(w http.ResponseWriter, r *http.Request, parts []string) bool {
	s.names.calls = append(s.names.calls, Call{Method: r.Method, Path: r.URL.RequestURI(), Authorization: r.Header.Get("Authorization")})
	if gate := s.names.gate; gate != nil {
		s.mu.Unlock()
		select {
		case <-gate:
		case <-r.Context().Done():
		}
		s.mu.Lock()
	}
	for pattern, f := range s.names.faults {
		if hit, _ := path.Match(pattern, r.URL.Path); !hit {
			continue
		}
		if f.RetryAfter != "" {
			w.Header().Set("Retry-After", f.RetryAfter)
		}
		if f.Status/100 == 3 {
			w.Header().Set("Location", f.Body)
			w.WriteHeader(f.Status)
			return true
		}
		w.WriteHeader(f.Status)
		if f.Body != "" {
			_, _ = w.Write([]byte(f.Body))
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []apiError{{Code: f.Code, Message: f.Message}}, "result": nil})
		return true
	}
	if len(parts) < 3 || parts[0] != "accounts" || r.Method != http.MethodGet {
		return false
	}
	account := parts[1]
	if parts[2] == "access" && len(parts) == 4 && parts[3] == "apps" {
		apps := s.names.apps[account]
		listed(s, w, r, apps, len(apps))
		return true
	}
	if parts[2] != "cfd_tunnel" {
		return false
	}
	live, all := []Tunnel{}, 0
	for _, t := range s.names.tunnels {
		if t.Account != account {
			continue
		}
		all++
		if !t.Deleted {
			live = append(live, t)
		}
	}
	if len(parts) == 3 {
		// Cloudflare counts what a filter leaves out as well.
		listed(s, w, r, live, all)
		return true
	}
	for _, t := range live {
		if len(parts) != 5 || t.ID != parts[3] {
			continue
		}
		switch parts[4] {
		case "configurations":
			ok(w, map[string]any{"tunnel_id": t.ID, "version": 3, "source": t.ConfigSrc, "config": map[string]any{"ingress": t.Rules}})
			return true
		case "connections":
			clients := []map[string]any{}
			for i, origin := range t.Origins {
				clients = append(clients, map[string]any{"id": "connector" + strconv.Itoa(i), "version": "2026.10.0",
					"conns": []map[string]any{{"origin_ip": origin, "colo_name": "ams01"}, {"origin_ip": origin, "colo_name": "fra02"}}})
			}
			ok(w, clients)
			return true
		}
	}
	return false
}

// listed answers one page. total counts what a filter leaves out too.
func listed[T any](s *Server, w http.ResponseWriter, r *http.Request, items []T, total int) {
	number := func(name string, otherwise int) int {
		if n, err := strconv.Atoi(r.URL.Query().Get(name)); err == nil && n > 0 {
			return n
		}
		return otherwise
	}
	page, size := number("page", 1), number("per_page", 20)
	if s.names.pageMax > 0 {
		size = min(size, s.names.pageMax)
	}
	from := min((page-1)*size, len(items))
	shown := append([]T{}, items[from:min(from+size, len(items))]...)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []apiError{}, "result": shown,
		"result_info": map[string]int{"page": page, "per_page": size, "count": len(shown), "total_count": total}})
}
