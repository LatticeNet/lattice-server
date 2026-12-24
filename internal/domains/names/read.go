package names

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
)

// origin is how a tunnel talks to the service of a rule.
type origin struct {
	Host    string `json:"httpHostHeader"`
	Bastion bool   `json:"bastionMode"`
}

// lacking is an answer without a field that everything else depends on. The part
// fails: a guess would be told as a fact.
func lacking(what string) *callError {
	return &callError{status: 200, message: "the answer lacks " + what}
}

// tooLong reports a field that is longer than what it stands for can be.
func tooLong(limit int, fields ...string) *callError {
	if slices.ContainsFunc(fields, func(field string) bool { return len(field) > limit }) {
		return &callError{status: 200, code: 200, message: "a field of the answer is too long"}
	}
	return nil
}

// readAll reads every part once, in one row. It starts from old, so a part that
// fails keeps what it had. The error is the one that ended the run early.
func readAll(ctx context.Context, c *client, old *Held, clock func() time.Time) (*Held, *callError) {
	next := &Held{ZonesRead: old.ZonesRead, Addresses: old.Addresses}
	zones, cut, fail := readZones(ctx, c)
	if fail != nil {
		if !next.ZonesRead.fail(clock(), fail) {
			next.Zones, next.Accounts = old.Zones, old.Accounts
		}
		if fail.ends() {
			return next, fail
		}
		return next, nil
	}
	next.ZonesRead.read(clock(), cut)
	next.Zones = zones
	next.Accounts = accountsOf(zones, old)
	for i := range next.Zones {
		z := &next.Zones[i]
		if at := slices.IndexFunc(old.Zones, func(was Zone) bool { return was.ID == z.ID }); at >= 0 {
			z.Records, z.Read = old.Zones[at].Records, old.Zones[at].Read
		}
	}

	left := maxRecords
	for i := range next.Zones {
		z := &next.Zones[i]
		records, cut, fail := readRecords(ctx, c, z, min(left, maxZoneRecords))
		if fail != nil {
			if z.Read.fail(clock(), fail) {
				z.Records = nil
			}
			if fail.ends() {
				return next, fail
			}
			continue
		}
		left -= len(records)
		z.Records = records
		z.Read.read(clock(), cut)
	}
	for i := range next.Accounts {
		if fail := readAccount(ctx, c, &next.Accounts[i], clock); fail != nil {
			return next, fail
		}
	}
	return next, nil
}

// accountsOf lists the accounts of the zones with what was read of them before.
func accountsOf(zones []Zone, old *Held) (out []Account) {
	for _, z := range zones {
		if slices.ContainsFunc(out, func(a Account) bool { return a.ID == z.Account }) {
			continue
		}
		a := Account{ID: z.Account}
		if at := slices.IndexFunc(old.Accounts, func(was Account) bool { return was.ID == z.Account }); at >= 0 {
			a = old.Accounts[at]
			a.Tunnels = slices.Clone(a.Tunnels)
		}
		out = append(out, a)
	}
	return out
}

func readZones(ctx context.Context, c *client) ([]Zone, bool, *callError) {
	type row struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Status  string `json:"status"`
		Type    string `json:"type"`
		Paused  bool   `json:"paused"`
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
	}
	rows, total, cut, fail := list[row](ctx, c, "/zones", nil, 50, maxZones)
	if fail != nil {
		return nil, false, fail
	}
	out, seen := make([]Zone, 0, len(rows)), map[string]bool{}
	for _, r := range rows {
		if !isID(r.ID) || r.Name == "" || r.Status == "" || !isID(r.Account.ID) {
			return nil, false, lacking("a field of a zone")
		}
		if fail := tooLong(maxHost, r.Name); fail != nil {
			return nil, false, fail
		}
		if !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, Zone{ID: r.ID, Name: hostOf(r.Name), Account: r.Account.ID, Served: r.Status == "active" && r.Type != "partial", Paused: r.Paused})
		}
	}
	slices.SortFunc(out, func(a, b Zone) int { return cmp.Compare(a.Name, b.Name) })
	return out, cut || len(out) < total, nil
}

func readRecords(ctx context.Context, c *client, z *Zone, limit int) ([]Record, bool, *callError) {
	type row struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		Proxied *bool  `json:"proxied"`
	}
	if limit == 0 {
		return nil, true, nil
	}
	rows, total, cut, fail := list[row](ctx, c, "/zones/"+url.PathEscape(z.ID)+"/dns_records", nil, 100, limit)
	if fail != nil {
		return nil, false, fail
	}
	out, seen := make([]Record, 0, len(rows)), map[string]bool{}
	for _, r := range rows {
		if r.ID == "" || r.Name == "" || r.Type == "" {
			return nil, false, lacking("a field of a record")
		}
		if fail := tooLong(maxHost, r.ID, r.Name, r.Type); fail != nil {
			return nil, false, fail
		}
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		rec := Record{Name: hostOf(r.Name), Type: strings.ToUpper(label(r.Type))}
		if rec.leads() {
			if r.Content == "" || r.Proxied == nil {
				return nil, false, lacking("a field of a record")
			}
			if fail := tooLong(maxHost, r.Content); fail != nil {
				return nil, false, fail
			}
			rec.Content, rec.Proxied = exactly(r.Content), *r.Proxied
			if rec.Type == "CNAME" {
				rec.Content = hostOf(r.Content)
			}
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Content, b.Content))
	})
	// Fewer than there are: some were deleted while the pages were read, and each
	// of those can have pushed another one past the page that would have had it.
	return out, cut || len(out) < total, nil
}

// leads reports a record that says where its name goes.
func (r Record) leads() bool { return r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" }

func readAccount(ctx context.Context, c *client, a *Account, clock func() time.Time) *callError {
	base := "/accounts/" + url.PathEscape(a.ID)
	tunnels, cut, fail := readTunnels(ctx, c, base)
	if fail != nil {
		if a.TunnelsRead.fail(clock(), fail) {
			a.Tunnels = nil
		}
		if fail.ends() {
			return fail
		}
	} else {
		for i := range tunnels {
			t := &tunnels[i]
			if at := slices.IndexFunc(a.Tunnels, func(was Tunnel) bool { return was.ID == t.ID }); at >= 0 {
				was := a.Tunnels[at]
				t.Rules, t.RulesRead, t.Origins, t.OriginRead = was.Rules, was.RulesRead, was.Origins, was.OriginRead
			}
		}
		a.Tunnels = tunnels
		a.TunnelsRead.read(clock(), cut)
		for i := range a.Tunnels {
			if fail := readTunnel(ctx, c, base, &a.Tunnels[i], clock); fail != nil {
				return fail
			}
		}
	}
	apps, cut, fail := readApps(ctx, c, base)
	if fail != nil {
		if a.AppsRead.fail(clock(), fail) {
			a.Apps = nil
		}
		if fail.ends() {
			return fail
		}
		return nil
	}
	a.Apps = apps
	a.AppsRead.read(clock(), cut)
	return nil
}

func readTunnels(ctx context.Context, c *client, base string) ([]Tunnel, bool, *callError) {
	type row struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Source string `json:"config_src"`
	}
	rows, _, cut, fail := list[row](ctx, c, base+"/cfd_tunnel", url.Values{"is_deleted": {"false"}}, 100, maxTunnels)
	if fail != nil {
		return nil, false, fail
	}
	out, seen := make([]Tunnel, 0, len(rows)), map[string]bool{}
	for _, r := range rows {
		up, known := map[string]bool{"healthy": true, "degraded": true, "down": false, "inactive": false}[r.Status]
		if !isID(r.ID) || !known || r.Source != "local" && r.Source != "cloudflare" {
			return nil, false, lacking("a field of a tunnel")
		}
		if !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, Tunnel{ID: strings.ToLower(r.ID), Name: label(r.Name), Up: up, Local: r.Source == "local"})
		}
	}
	slices.SortFunc(out, func(a, b Tunnel) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out, cut, nil
}

// readTunnel reads the rules and the connectors of one tunnel. Only an error that
// ends the run is returned.
func readTunnel(ctx context.Context, c *client, base string, t *Tunnel, clock func() time.Time) *callError {
	base += "/cfd_tunnel/" + url.PathEscape(t.ID)
	if t.Local {
		t.Rules, t.RulesRead = nil, Stamp{}
	} else {
		rules, cut, fail := readRules(ctx, c, base)
		if fail == nil {
			t.Rules = rules
			t.RulesRead.read(clock(), cut)
		} else if t.RulesRead.fail(clock(), fail) {
			t.Rules = nil
		}
		if fail != nil && fail.ends() {
			return fail
		}
	}
	if !t.Up {
		t.Origins, t.OriginRead = nil, Stamp{}
		return nil
	}
	origins, fail := readOrigins(ctx, c, base)
	if fail == nil {
		t.Origins = origins
		t.OriginRead.read(clock(), false)
	} else if t.OriginRead.fail(clock(), fail) {
		t.Origins = nil
	}
	if fail != nil && fail.ends() {
		return fail
	}
	return nil
}

// readRules reads the first rules of a tunnel. What one of them settles does not
// change with those that follow.
func readRules(ctx context.Context, c *client, base string) ([]Rule, bool, *callError) {
	type ingress struct {
		Hostname string `json:"hostname"`
		Path     string `json:"path"`
		Service  string `json:"service"`
		Origin   origin `json:"originRequest"`
	}
	var answer struct {
		Config *struct {
			Ingress json.RawMessage `json:"ingress"`
			Origin  origin          `json:"originRequest"`
		} `json:"config"`
	}
	if _, fail := c.get(ctx, base+"/configurations", nil, &answer); fail != nil {
		return nil, false, fail
	}
	if answer.Config == nil {
		return nil, false, lacking("the rules of a tunnel")
	}
	rules, whole, ok := itemsOf[ingress](answer.Config.Ingress, maxRules)
	if !ok {
		return nil, false, lacking("the rules of a tunnel")
	}
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Service == "" {
			return nil, false, lacking("the service of a rule")
		}
		if fail := cmp.Or(tooLong(maxHost, r.Hostname, r.Origin.Host, answer.Config.Origin.Host), tooLong(maxField, r.Path, r.Service)); fail != nil {
			return nil, false, fail
		}
		path := label(r.Path)
		if path == "" && r.Path != "" {
			path = string(unicode.ReplacementChar) // a rule without a path takes everything
		}
		rule := Rule{Host: hostOf(r.Hostname), Path: path, Service: withoutUser(exactly(r.Service)), SendHost: cmp.Or(r.Origin.Host, answer.Config.Origin.Host)}
		if host, _, err := net.SplitHostPort(rule.SendHost); err == nil {
			rule.SendHost = host
		}
		rule.SendHost = hostOf(rule.SendHost)
		if r.Origin.Bastion || answer.Config.Origin.Bastion {
			rule.Service = "bastion" // the client says where it wants to go
		}
		out = append(out, rule)
	}
	return out, !whole, nil
}

// withoutUser drops a name and password from the address of a service.
func withoutUser(service string) string {
	if !strings.Contains(service, "@") {
		return service
	}
	u, err := url.Parse(service)
	if err != nil || u.Host == "" {
		return "unreadable:"
	}
	u.User = nil
	return u.String()
}

func readOrigins(ctx context.Context, c *client, base string) ([]string, *callError) {
	type connector struct {
		Conns []struct {
			OriginIP string `json:"origin_ip"`
		} `json:"conns"`
	}
	var raw json.RawMessage
	if _, fail := c.get(ctx, base+"/connections", nil, &raw); fail != nil {
		return nil, fail
	}
	connectors, whole, ok := itemsOf[connector](raw, maxConnectors)
	if !ok || !whole {
		return nil, lacking("a list of connectors")
	}
	seen := map[string]bool{}
	for _, one := range connectors {
		for _, conn := range one.Conns {
			addr, err := netip.ParseAddr(conn.OriginIP)
			if err != nil {
				return nil, lacking("the address of a connector")
			}
			seen[addr.Unmap().String()] = true
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// The types of Access applications that stand before a host name, and those that
// do something else. Any other type is unclear.
var (
	guardingApps = []string{"self_hosted", "ssh", "vnc", "rdp", "mcp", "mcp_portal", "end_user"}
	otherApps    = []string{"saas", "app_launcher", "warp", "biso", "bookmark", "dash_sso", "infrastructure", "proxy_endpoint"}
)

func readApps(ctx context.Context, c *client, base string) ([]App, bool, *callError) {
	type row struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Type         string `json:"type"`
		Domain       string `json:"domain"`
		Destinations []struct {
			Type      string `json:"type"`
			URI       string `json:"uri"`
			Overrides []struct {
				Behavior string `json:"behavior"`
				Path     string `json:"path_pattern"`
			} `json:"overrides"`
		} `json:"destinations"`
		SelfHosted []string `json:"self_hosted_domains"`
		Policies   *[]struct {
			Decision string `json:"decision"`
		} `json:"policies"`
	}
	rows, total, cut, fail := list[row](ctx, c, base+"/access/apps", nil, 100, maxApps)
	if fail != nil {
		return nil, false, fail
	}
	out, seen, hosts := []App{}, map[string]bool{}, 0
	for _, r := range rows {
		if r.ID == "" {
			return nil, false, lacking("the id of an application")
		}
		if fail := tooLong(maxHost, r.ID, r.Type); fail != nil {
			return nil, false, fail
		}
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		if r.Type == "" {
			return nil, false, lacking("the type of an application")
		}
		if slices.Contains(otherApps, r.Type) {
			continue
		}
		if r.Policies == nil {
			// One of them can let everybody through.
			return nil, false, lacking("the policies of an application")
		}
		app := App{Name: label(r.Name), Unclear: !slices.Contains(guardingApps, r.Type)}
		for _, d := range r.Destinations {
			switch {
			case d.Type == "public" || d.Type == "" && d.URI != "":
				if d.URI == "" {
					return nil, false, lacking("the host of an application")
				}
				app.Hosts = append(app.Hosts, appHost(d.URI))
				host, _, _ := strings.Cut(appHost(d.URI), "/")
				for _, o := range d.Overrides {
					if o.Behavior == "public" {
						app.Public = append(app.Public, host+label(o.Path))
					}
				}
			case strings.Contains(d.Type, "worker"):
				app.Workers = true
			case d.Type != "private" && d.Type != "via_mcp_server_portal":
				app.Unclear = true
			}
		}
		if len(r.Destinations) == 0 {
			for _, host := range r.SelfHosted {
				app.Hosts = append(app.Hosts, appHost(host))
			}
			if len(r.SelfHosted) == 0 && r.Domain != "" {
				app.Hosts = []string{appHost(r.Domain)}
			}
		}
		for _, p := range *r.Policies {
			if p.Decision == "" {
				return nil, false, lacking("the decision of a policy")
			}
			if word := label(p.Decision); !slices.Contains(app.Decisions, word) {
				app.Decisions = append(app.Decisions, word)
			}
		}
		if fail := cmp.Or(tooLong(maxField, app.Hosts...), tooLong(maxField, app.Public...)); fail != nil {
			return nil, false, fail
		}
		if hosts += len(app.Hosts) + len(app.Public); hosts > maxAppHosts {
			return out, true, nil
		}
		out = append(out, app)
	}
	return out, cut || len(seen) < total, nil
}

// appHost writes the host and path an application protects without a scheme. A
// path of "/" or "/*" is the whole host.
func appHost(uri string) string {
	if _, rest, ok := strings.Cut(uri, "://"); ok {
		uri = rest
	}
	host, path, _ := strings.Cut(uri, "/")
	if path == "" || path == "*" {
		return hostOf(host)
	}
	return hostOf(host) + "/" + label(path)
}
