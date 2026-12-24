package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/domains/names"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
)

const (
	namesToken = "marker-token-77ab31"
	homeTunnel = "6f1c0000-0000-4000-8000-000000000001"
	awayTunnel = "6f1c0000-0000-4000-8000-000000000002"
)

// namesFixture is the machine of the page tests behind a fake Cloudflare.
type namesFixture struct {
	*attentionFixture
	fake  *cffake.Server
	file  string // with the token of Cloudflare
	rules []cffake.Rule
	// homeFile: the tunnel of node-a is configured by a file there.
	homeFile bool
}

func newNamesFixture(t *testing.T) *namesFixture {
	t.Helper()
	f := &namesFixture{attentionFixture: newPageFixture(t), fake: cffake.New(t, "example.org"), file: filepath.Join(t.TempDir(), "token")}
	if err := os.WriteFile(f.file, []byte(namesToken+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	f.srv.names = f.srv.newNames(NamesOptions{TokenFile: f.file, DataDir: f.dir, API: f.fake.URL})
	f.units("node-a", append(slices.Clone(f.lists["node-a/units"]), listening("cloudflared.service"))...)
	f.minute()
	return f
}

func (f *namesFixture) record(typ, name, content string, proxied bool) {
	f.fake.Seed(cffake.Record{Type: typ, Name: name, Content: content, Proxied: proxied})
}

// behindTunnel makes a name lead to a service address through the tunnel of node-a.
func (f *namesFixture) behindTunnel(name, service string) {
	f.record("CNAME", name, homeTunnel+".cfargotunnel.com", true)
	f.rules = append(f.rules, cffake.Rule{Hostname: name, Service: service})
}

// read runs the import, 15 minutes after the last one.
func (f *namesFixture) read() {
	f.t.Helper()
	home := cffake.Tunnel{ID: homeTunnel, Name: "home", Status: "healthy", ConfigSrc: "cloudflare", Account: "acc1", Origins: []string{"203.0.113.10"},
		Rules: append(slices.Clone(f.rules), cffake.Rule{Service: "http_status:404"})}
	if f.homeFile {
		home.ConfigSrc, home.Rules = "local", nil
	}
	away := cffake.Tunnel{ID: awayTunnel, Name: "hidden tunnel", Status: "healthy", ConfigSrc: "cloudflare", Account: "acc1", Origins: []string{"198.51.100.77"},
		Rules: []cffake.Rule{{Hostname: "shop.example.org", Service: "http://10.66.0.10:8081"}, {Service: "http_status:404"}}}
	f.fake.Configure(func(c *cffake.Setup) { c.SetTunnels(home, away) })
	f.minutes(15)
	f.srv.names.Step(f.t.Context())
}

type namesAnswer struct {
	AsOf   time.Time    `json:"as_of"`
	Import names.Status `json:"import"`
	Names  []names.Row  `json:"names"`
}

func (f *namesFixture) names() (out namesAnswer) {
	f.t.Helper()
	f.cookies, f.csrf = loginSession(f.t, f.handler) // the clock runs
	f.get("/api/names", &out)
	return out
}

// ends gives where the ways of a name end, "end reason" or the service.
func (f *namesFixture) ends(name string) (out []string) {
	f.t.Helper()
	for _, row := range f.names().Names {
		if row.Name == name {
			out = append(out, strings.TrimSpace(row.End+" "+row.Reason+row.ServiceID))
		}
	}
	return out
}

func (f *namesFixture) leads(name string, want ...string) {
	f.t.Helper()
	if got := f.ends(name); !slices.Equal(got, want) {
		f.t.Errorf("%s ends at %q, want %q", name, got, want)
	}
}

func TestANameLeadsThroughNginxToItsService(t *testing.T) {
	f := newNamesFixture(t)
	f.record("A", "push.example.org", "203.0.113.10", true)
	f.fake.Configure(func(c *cffake.Setup) {
		c.SetApps("acc1", map[string]any{"id": "1", "name": "Push", "type": "self_hosted", "domain": "push.example.org", "policies": []map[string]any{{"decision": "allow"}}})
	})
	f.read()
	got := f.names()
	if got.Import.Status != "ok" || len(got.Names) != 1 {
		t.Fatalf("answer = %+v", got)
	}
	row := got.Names[0]
	if row.End != "service" || row.ServiceID != pageBark || row.NodeID != "node-a" || row.Zone != "example.org" || row.Content != "203.0.113.10" || !row.Proxied ||
		!slices.Equal(row.Doubt, []string{"proxied"}) || row.Access.State != "app" || row.Access.App != "Push" {
		t.Errorf("row = %+v", row)
	}
	path := row.Path
	if len(path) != 4 || path[0].Kind != "name" || path[0].Record != "A" || path[0].Proxied == nil || path[1].ID != "node-a" || path[1].How != "cloudflare" || path[1].At == nil ||
		path[2].ID != pageNginx || path[2].Listen != "443" || path[2].How != "configured" || path[3].ID != pageBark || path[3].Port != 7001 {
		t.Errorf("path = %+v", path)
	}

	// The page of the service has the same path in place of the one with a gap.
	page, _ := f.page(pageBark)
	if by := page.ReachedBy; len(by.Paths) != 1 || *by.Names != (services.Section{State: "ok"}) || by.Paths[0].Name != "push.example.org" ||
		!slices.Equal(by.Paths[0].Doubt, []string{"proxied"}) || by.Paths[0].Hops[0].Access == nil || by.Paths[0].Hops[0].Access.App != "Push" || by.Paths[0].Hops[1].Reason != "" {
		t.Errorf("reached by = %+v", by)
	}
	if nginx, _ := f.page(pageNginx); len(nginx.ReachedBy.Paths) != 1 || len(nginx.ReachedBy.Paths[0].Hops) != 3 || nginx.ReachedBy.Paths[0].Hops[1].How != "cloudflare" {
		t.Errorf("nginx is reached by %+v", nginx.ReachedBy)
	}
	var index struct{ Services []services.IndexEntry }
	f.get("/api/services/index", &index)
	for _, e := range index.Services {
		if want := e.ID == pageBark; want != slices.Equal(e.Names, []string{"push.example.org"}) || !want && e.Names != nil {
			t.Errorf("index: %s has the names %q", e.ID, e.Names)
		}
	}
}

func TestWhereARequestEndsOnAMachine(t *testing.T) {
	f := newNamesFixture(t)
	f.units("node-a", append(slices.Clone(f.lists["node-a/units"]),
		listening("twin-1.service", "tcp/127.0.0.1:7500"), listening("twin-2.service", "tcp/0.0.0.0:7500"),
		listening("resolver.service", "tcp/127.0.0.53:7600"))...)
	f.record("A", "edge.example.org", "203.0.113.10", false)
	f.record("A", "other.example.org", "203.0.113.10", false)
	f.record("A", "mesh.example.org", "10.66.0.10", false)
	f.behindTunnel("direct.example.org", "http://localhost:7001")
	f.behindTunnel("front.example.org", "https://127.0.0.1:443")
	f.behindTunnel("relay.example.org", "tcp://localhost:9000")
	f.behindTunnel("published.example.org", "http://localhost:8081")
	f.behindTunnel("nothing.example.org", "http://localhost:7777")
	f.behindTunnel("twins.example.org", "http://localhost:7500")
	f.behindTunnel("stub.example.org", "http://localhost:7600")
	f.behindTunnel("wrong.example.org", "http://10.66.0.10:7001") // it listens on loopback
	f.rules = append(f.rules, cffake.Rule{Hostname: "sent.example.org", Service: "https://localhost:443", OriginRequest: map[string]any{"httpHostHeader": "push.example.org"}})
	f.record("CNAME", "sent.example.org", homeTunnel+".cfargotunnel.com", true)
	f.read()

	f.leads("edge.example.org", "machine no_rule")
	f.leads("mesh.example.org", "machine no_rule")
	f.leads("other.example.org", "service "+pageNginx) // seen in a handshake
	f.leads("direct.example.org", "service "+pageBark)
	f.leads("front.example.org", "service "+pageNginx) // no rule of nginx names it
	f.leads("relay.example.org", "service "+pageUser)
	f.leads("published.example.org", "service "+pageShop)
	f.leads("nothing.example.org", "nowhere nobody_listens")
	f.leads("wrong.example.org", "nowhere nobody_listens")
	f.leads("stub.example.org", "nowhere nobody_listens")
	f.leads("twins.example.org", "not_known port_shared")
	f.leads("sent.example.org", "service "+pageBark)
	for _, row := range f.names().Names {
		last := row.Path[len(row.Path)-1]
		switch row.Name {
		case "other.example.org":
			if last.How != "seen" || last.WithinS != 21600 || last.At == nil {
				t.Errorf("a handshake = %+v", last)
			}
		case "direct.example.org":
			if len(row.Path) != 4 || last.How != "cloudflare" || last.Port != 7001 || row.Path[1].Kind != "tunnel" || row.Path[1].Label != "home" || row.Path[2].Port != 7001 {
				t.Errorf("behind a tunnel = %+v", row.Path)
			}
		case "nothing.example.org":
			if last.Kind != "machine" || last.Port != 7777 || row.NodeID != "node-a" {
				t.Errorf("nobody listens = %+v", row)
			}
		}
	}

	// A front that does not run is a doubt.
	f.units("node-a", append(slices.Clone(f.lists["node-a/units"][1:]), loopbackUnit("nginx.service", f.lists["node-a/units"][0].links[0], "tcp/0.0.0.0:443"))...)
	list := f.lists["node-a/units"]
	list[len(list)-1].state = `{"active":"failed","sub":"failed"}`
	f.record("A", "push.example.org", "203.0.113.10", false)
	f.read()
	f.leads("push.example.org", "service "+pageBark)
	for _, row := range f.names().Names {
		if row.Name == "push.example.org" && !slices.Equal(row.Doubt, []string{"front_not_running"}) {
			t.Errorf("behind a stopped front = %+v", row)
		}
	}
}

// What a machine does not say is told as not known, never as absent.
func TestAMachineThatCannotAnswerProvesNothing(t *testing.T) {
	start := func(t *testing.T) *namesFixture {
		f := newNamesFixture(t)
		f.record("A", "edge.example.org", "203.0.113.10", false)
		f.record("CNAME", "far.example.org", awayTunnel+".cfargotunnel.com", true)
		f.behindTunnel("nothing.example.org", "http://localhost:7777")
		f.read()
		f.leads("edge.example.org", "machine no_rule")
		f.leads("nothing.example.org", "nowhere nobody_listens")
		return f
	}
	both := func(f *namesFixture, reason string) {
		t.Helper()
		f.leads("edge.example.org", "not_known "+reason)
		f.leads("nothing.example.org", "not_known "+reason)
	}
	t.Run("its list is cut", func(t *testing.T) {
		f := start(t)
		units := f.lists["node-a/units"]
		f.units("node-a", append(slices.Clone(units), many(services.MaxReported-len(units))...)...)
		f.minutes(2)
		both(f, "list_cut")
	})
	t.Run("Docker does not answer", func(t *testing.T) {
		f := start(t)
		delete(f.lists, "node-a/containers")
		f.minutes(8)
		both(f, "source_silent")
	})
	t.Run("a service listens on more than an agent reports", func(t *testing.T) {
		f := start(t)
		o := listening("wide.service", "tcp/127.0.0.1:1000")
		o.listen = `{"ports":["tcp/127.0.0.1:1000"],"truncated":true}`
		f.units("node-a", append(slices.Clone(f.lists["node-a/units"]), o)...)
		f.minutes(2)
		f.leads("nothing.example.org", "not_known listen_cut")
		f.leads("edge.example.org", "machine no_rule")
	})
	t.Run("silent", func(t *testing.T) {
		f := start(t)
		f.silence("node-a")
		f.minutes(8)
		f.leads("edge.example.org", "not_known node_silent")
		f.leads("nothing.example.org", "not_known connector_unknown") // is cloudflared still there?
	})
	t.Run("withheld", func(t *testing.T) {
		f := start(t)
		n, _ := f.store.Node("node-a")
		n.AgentWithheld = []string{model.AgentWithheldServices}
		if err := f.store.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		f.leads("edge.example.org", "not_known withheld")
	})
	t.Run("cloudflared in a container", func(t *testing.T) {
		f := start(t)
		units := f.lists["node-a/units"]
		f.units("node-a", units[:len(units)-1]...)
		f.containers("node-a", append(slices.Clone(f.lists["node-a/containers"]), composeService("cf", "tunnel", "cloudflare/cloudflared:2026.10.0", "active", "running"))...)
		f.minutes(2)
		f.leads("nothing.example.org", "not_known connector_unknown")
	})
	t.Run("the import is old", func(t *testing.T) {
		f := start(t)
		f.minutes(46)
		f.leads("nothing.example.org", "not_known part_old")
		f.leads("edge.example.org", "machine no_rule")
	})
}

// A machine whose lists have a gap says so before it says anything about its front.
func TestAGapInTheListsOfAMachineComesFirst(t *testing.T) {
	names := []string{"push.example.org", "other.example.org", "wild.w.example.org"}
	start := func(t *testing.T) *namesFixture {
		f := newNamesFixture(t)
		units := slices.Clone(f.lists["node-a/units"])
		units[0].links = append(slices.Clone(units[0].links), model.GraphEdge{To: "systemd-user/1000/notes.service", Rel: "proxies_to",
			Attrs: map[string]string{"server_name": "*.w.example.org", "listen": "443", "target_port": "7100"}})
		f.units("node-a", units...)
		for _, name := range names {
			f.record("A", name, "203.0.113.10", false)
		}
		f.read()
		f.leads(names[0], "service "+pageBark)  // by a rule
		f.leads(names[1], "service "+pageNginx) // by a certificate
		f.leads(names[2], "not_known rule_by_wildcard")
		return f
	}
	gap := func(f *namesFixture, reason string, of ...string) {
		t.Helper()
		for _, name := range of {
			f.leads(name, "not_known "+reason)
		}
		for _, id := range []string{pageNginx, pageBark} {
			page, raw := f.page(id)
			checkSections(t, id, raw)
			if got := *page.ReachedBy.Names; got != services.NotKnown("unfollowed") {
				t.Errorf("names of %s = %+v", id, got)
			}
			for _, p := range page.ReachedBy.Paths {
				if p.Name == names[0] && len(of) == len(names) && p.Hops[1].Reason != reason {
					t.Errorf("%s is reached by %+v", id, p)
				}
			}
		}
	}
	t.Run("silent", func(t *testing.T) {
		f := start(t)
		f.silence("node-a")
		f.minutes(12)
		gap(f, "node_silent", names...)
	})
	t.Run("Docker does not answer", func(t *testing.T) {
		f := start(t)
		delete(f.lists, "node-a/containers")
		f.minutes(8)
		f.leads(names[0], "service "+pageBark) // the rule is still reported
		gap(f, "source_silent", names[1:]...)
	})
	t.Run("the listeners of the front are cut", func(t *testing.T) {
		f := start(t)
		units := slices.Clone(f.lists["node-a/units"])
		units[0].listen = `{"ports":["tcp/127.0.0.1:1000"],"truncated":true}`
		f.units("node-a", units...)
		f.minutes(2)
		gap(f, "listen_cut", names[:2]...)
	})
}

func TestBeyondTheLimitOfWaysNoNameIsDenied(t *testing.T) {
	f := newNamesFixture(t)
	f.record("A", "push.example.org", "203.0.113.10", false)
	for i := range 50 {
		f.record("A", "aa.example.org", fmt.Sprintf("192.0.2.%d", i+1), false)
	}
	f.read()
	var whole map[string]any
	if f.get("/api/services/index", &whole); whole["cut"] != nil || whole["services"] == nil {
		t.Errorf("an index with every name has cut = %v", whole["cut"])
	}
	for i := range 420 {
		f.record("CNAME", fmt.Sprintf("c%d.example.org", i), "aa.example.org", false)
	}
	f.read()
	f.cookies, f.csrf = loginSession(t, f.handler)
	var index struct{ Cut bool }
	if f.get("/api/services/index", &index); !index.Cut {
		t.Error("the index does not say that it lacks names")
	}
	page, raw := f.page(pageBark)
	checkSections(t, pageBark, raw)
	if p := page.ReachedBy.Paths; len(p) != 1 || p[0].Hops[1].Reason != "unfollowed" || *page.ReachedBy.Names != services.NotKnown("unfollowed") {
		t.Errorf("Bark is reached by %+v, names %+v", p, page.ReachedBy.Names)
	}
}

func TestThePageSaysWhyANameOfNginxIsNotFollowed(t *testing.T) {
	reason := func(f *namesFixture, want string, section services.Section) {
		t.Helper()
		f.cookies, f.csrf = loginSession(t, f.handler)
		page, raw := f.page(pageBark)
		checkSections(t, want, raw)
		if p := page.ReachedBy.Paths; len(p) != 1 || p[0].Name != "push.example.org" || p[0].Hops[1].Reason != want || p[0].Hops[1].How != "" || *page.ReachedBy.Names != section {
			t.Errorf("want %s: paths %+v, names %+v", want, p, page.ReachedBy.Names)
		}
	}
	ok := services.Section{State: "ok"}
	f := newNamesFixture(t)
	reason(f, "dns_not_read", services.NotKnown("never"))
	f.read()
	reason(f, "no_record", ok)
	f.record("A", "push.example.org", "198.51.100.77", false)
	f.read()
	reason(f, "dns_elsewhere", ok)
	f.record("A", "push.example.org", "192.0.2.10", false) // no machine is known to have it
	f.read()
	reason(f, "address_unknown", services.NotKnown("unfollowed"))
	if _, raw := f.page(pageBark); strings.Contains(string(raw), "198.51.100.77") || strings.Contains(string(raw), "192.0.2.10") {
		t.Error("the page says where else the name leads")
	}
	f.fake.Fault("/zones/*/dns_records", cffake.Fault{Status: 403, Code: 10000, Message: "Authentication error"})
	f.read()
	reason(f, "permission", services.NotKnown("permission"))
	f.fake.Configure(func(c *cffake.Setup) { c.SetZones(nil) })
	f.read()
	reason(f, "dns_not_read", ok)
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	f.srv.names.Step(t.Context())
	reason(f, "dns_not_read", services.NotKnown("off"))
	if got := f.names(); !reflect.DeepEqual(got.Import, names.Status{Status: "off", Code: "token_file_missing"}) || got.Names == nil || len(got.Names) != 0 {
		t.Errorf("names without a token = %+v", got)
	}
}

func TestWhoSeesNames(t *testing.T) {
	f := newNamesFixture(t)
	f.record("A", "push.example.org", "203.0.113.10", true)
	f.record("A", "hidden.example.org", "198.51.100.77", true)
	f.record("CNAME", "shop.example.org", awayTunnel+".cfargotunnel.com", true) // over node-b to node-a
	f.read()
	f.cookies, f.csrf = loginSession(t, f.handler)
	status := func(method, path, token string) (int, []byte) {
		t.Helper()
		res := doBearerJSON(t, f.handler, method, path, "", token)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, raw
	}

	// The way over node-b needs cloudflared there.
	f.units("node-b", append(slices.Clone(f.lists["node-b/units"]), listening("cloudflared.service"))...)
	f.minute()
	operator, raw := f.page(pageShop)
	if p := operator.ReachedBy.Paths; len(p) != 1 || len(p[0].Hops) != 5 || p[0].Hops[1].Label != "hidden tunnel" || p[0].Hops[2].ID != "node-b" || p[0].Hops[3].ID != "node-a" || len(leaks(t, raw)) == 0 {
		t.Fatalf("the operator's paths = %+v", p)
	}

	for _, scopes := range [][]string{pageScopes, {"*"}, {"node:read"}, {"node:read", "inventory:read"}, {"node:read", "monitor:read"}} {
		token := f.token(scopes, "node-a")
		for _, id := range pageServices {
			_, raw := f.pageAs(token, id)
			if found := leaks(t, raw); len(found) > 0 {
				t.Errorf("%v: %s tells %q", scopes, id, found)
			}
		}
		code, raw := status(http.MethodGet, "/api/services/index", token)
		if found := leaks(t, raw); code != http.StatusOK || len(found) > 0 {
			t.Errorf("%v: the index (%d) tells %q", scopes, code, found)
		}
		for _, call := range [][2]string{{http.MethodGet, "/api/names"}, {http.MethodPost, "/api/names/read"}} {
			if code, raw := status(call[0], call[1], token); code != http.StatusForbidden || bytes.Contains(raw, []byte("example.org")) {
				t.Errorf("%v: %s = %d %s", scopes, call[1], code, raw)
			}
		}
	}
	confined := f.token(pageScopes, "node-a")
	page, _ := f.pageAs(confined, pageShop)
	if p := page.ReachedBy.Paths; len(p) != 1 || p[0].Hops[0].Label != "shop.example.org" || !reflect.DeepEqual(p[0].Hops[2], services.Hop{Kind: "hidden"}) || p[0].Hops[1].ID != "" || p[0].Hops[1].Label != "" {
		t.Errorf("a confined caller's paths = %+v", p)
	}
	other, raw := f.pageAs(f.token(pageScopes, "node-b"), "service:node-b/systemd/hidden.service")
	if p := other.ReachedBy.Paths; len(p) != 1 || p[0].Name != "hidden.example.org" || bytes.Contains(raw, []byte("node-a")) || bytes.Contains(raw, []byte("push.example.org")) || bytes.Contains(raw, []byte("203.0.113.10")) {
		t.Errorf("a caller confined to node-b gets %s", raw)
	}
	// A name of nginx that leads to another machine: that there is one is not told.
	f.record("A", "push.example.org", "198.51.100.77", true)
	f.fake.Configure(func(c *cffake.Setup) { c.ClearRecords() })
	f.record("A", "push.example.org", "198.51.100.77", true)
	f.read()
	f.cookies, f.csrf = loginSession(t, f.handler)
	if page, _ := f.pageAs(confined, pageBark); page.ReachedBy.Paths[0].Hops[1].Reason != "confined" {
		t.Errorf("a confined caller's reason = %+v", page.ReachedBy.Paths[0].Hops[1])
	}

	// Without inventory:read there is no trace of the import on the page.
	bare, raw := f.pageAs(f.token([]string{"node:read"}), pageBark)
	if *bare.ReachedBy.Names != services.Refused("inventory:read") || bare.ReachedBy.Paths[0].Hops[1].Reason != "dns_not_read" || bytes.Contains(raw, []byte(`"record"`)) || bytes.Contains(raw, []byte(`"access"`)) {
		t.Errorf("without inventory:read: %+v", bare.ReachedBy)
	}
	if code, _ := status(http.MethodGet, "/api/names", f.token([]string{"node:read"})); code != http.StatusForbidden {
		t.Errorf("/api/names without inventory:read = %d", code)
	}
	if code, _ := status(http.MethodPost, "/api/names/read", f.token([]string{"node:read", "inventory:read"})); code != http.StatusForbidden {
		t.Errorf("reading now without inventory:admin = %d", code)
	}

	// Without node:read the names are there and the machines are not.
	code, raw := status(http.MethodGet, "/api/names", f.token([]string{"inventory:read"}))
	var out namesAnswer
	if err := json.Unmarshal(raw, &out); err != nil || code != http.StatusOK || len(out.Names) != 1 {
		t.Fatalf("/api/names with inventory:read alone = %d %s", code, raw)
	}
	if row := out.Names[0]; row.End != "not_known" || row.Reason != "forbidden" || row.NodeID != "" || row.Path[1].Kind != "hidden" || row.Path[1].ID != "" {
		t.Errorf("row = %+v", row)
	}
}

func TestReadingNamesNow(t *testing.T) {
	f := newNamesFixture(t)
	f.cookies, f.csrf = loginSession(t, f.handler)
	post := func() (*http.Response, string) {
		t.Helper()
		res := doJSON(t, f.handler, http.MethodPost, "/api/names/read", "", f.cookies, f.csrf)
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res, string(raw)
	}
	f.srv.cutoff.EngageAtStart(f.clock.now()) // the import gives no order to a node
	res, body := post()
	if res.StatusCode != http.StatusAccepted || !strings.Contains(body, `"import":{"status":"never"`) {
		t.Errorf("read now = %d %s", res.StatusCode, body)
	}
	f.srv.names.Step(t.Context())
	if got := f.names(); got.Import.Status != "ok" {
		t.Errorf("under the cut-off = %+v", got.Import)
	}
	if res, body := post(); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "60" {
		t.Errorf("at once again = %d %q %s", res.StatusCode, res.Header.Get("Retry-After"), body)
	}
	if err := os.Chmod(f.file, 0o444); err != nil {
		t.Fatal(err)
	}
	f.srv.names.Step(t.Context())
	if res, body := post(); res.StatusCode != http.StatusConflict {
		t.Errorf("with a refused file = %d %s", res.StatusCode, body)
	}
	res = doJSON(t, f.handler, http.MethodGet, "/api/names/read", "", f.cookies, f.csrf)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET = %d", res.StatusCode)
	}
}

func TestTheServerStopsWhileCloudflareDoesNotAnswer(t *testing.T) {
	f := newNamesFixture(t)
	release := f.fake.Hold()
	defer release()
	f.srv.names.Start()
	for end := time.Now().Add(5 * time.Second); len(f.fake.Calls()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no call")
		}
	}
	// A call that hangs holds nobody up.
	at := time.Now()
	f.page(pageBark)
	if got := f.names(); !got.Import.Running {
		t.Errorf("import = %+v", got.Import)
	}
	if took := time.Since(at); took > 5*time.Second {
		t.Errorf("answers took %s during a call", took)
	}
	at = time.Now()
	f.srv.names.Close(t.Context())
	if took := time.Since(at); took > time.Second {
		t.Errorf("stopping took %s", took)
	}
}

// The token of Cloudflare is in its file and in the requests to Cloudflare, and in
// nothing the server writes or answers.
func TestTheCloudflareTokenIsNowhereElse(t *testing.T) {
	f := newNamesFixture(t)
	var logged bytes.Buffer
	f.srv.logger = log.New(&logged, "", 0)
	f.srv.names = f.srv.newNames(NamesOptions{TokenFile: f.file, DataDir: f.dir, API: f.fake.URL}) // without a cipher, so that the cache can be searched
	f.record("A", "push.example.org", "203.0.113.10", true)
	f.behindTunnel("direct.example.org", "http://localhost:7001")
	state := func() []byte {
		raw, err := os.ReadFile(filepath.Join(f.dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := state()
	f.srv.names.Step(t.Context())
	if !bytes.Equal(before, state()) {
		t.Error("the import changed the state")
	}
	f.read()

	var said bytes.Buffer
	ask := func() {
		f.cookies, f.csrf = loginSession(t, f.handler)
		for _, call := range [][2]string{{http.MethodPost, "/api/names/read"}, {http.MethodGet, "/api/names"}, {http.MethodGet, itemPath(pageBark)}, {http.MethodGet, "/api/services/index"},
			{http.MethodGet, "/api/audit"}, {http.MethodGet, "/api/version"}, {http.MethodGet, "/api/system/health"}, {http.MethodGet, "/readyz"}, {http.MethodGet, "/metrics"}, {http.MethodGet, "/api/incidents"}} {
			res := doJSON(t, f.handler, call[0], call[1], "", f.cookies, f.csrf)
			_, _ = io.Copy(&said, res.Body)
			_ = res.Body.Close()
		}
	}
	ask()
	for _, fault := range []cffake.Fault{
		{Status: 403, Code: 9109, Message: "Invalid access token " + namesToken},
		{Status: 500, Body: "echo: Bearer " + namesToken},
		{Status: 302, Body: "https://elsewhere.example/?token=" + namesToken},
	} {
		f.fake.Fault("/zones", fault)
		f.read()
		ask()
	}
	f.fake.Close()
	f.read()
	ask()
	if err := os.Chmod(f.file, 0o444); err != nil {
		t.Fatal(err)
	}
	f.srv.names.Step(t.Context())
	ask()

	if !strings.Contains(said.String(), "push.example.org") || !strings.Contains(said.String(), "names.read") || !strings.Contains(logged.String(), "cloudflare names:") {
		t.Fatal("the test does not look where names, the audit and the log are")
	}
	for what, text := range map[string]string{"an answer": said.String(), "the log": logged.String()} {
		if at := strings.Index(text, namesToken); at >= 0 {
			t.Errorf("%s has the token: %.200s", what, text[max(0, at-100):])
		}
	}
	files := map[string]bool{}
	err := filepath.WalkDir(f.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files[d.Name()] = true
		if bytes.Contains(raw, []byte(namesToken)) {
			t.Errorf("%s has the token", path)
		}
		return err
	})
	if err != nil || !files["state.json"] || !files[names.CacheName] {
		t.Errorf("files = %v %v", files, err)
	}
}

// The interfaces of a machine count for as long as a report of its firewall does.
func TestAnInterfaceReportHasAnAge(t *testing.T) {
	f := newNamesFixture(t)
	f.guards["node-a"].Interfaces = []model.GuardInterface{{Name: "eth0", Addresses: []string{"203.0.113.10/24", "198.51.100.200/24"}}, {Name: "wg0", Addresses: []string{"10.66.0.10/24"}}}
	f.minute()
	of := func() names.Machine {
		t.Helper()
		for _, m := range f.srv.namesMachines() {
			if m.ID == "node-a" {
				return m
			}
		}
		t.Fatal("no node-a")
		return names.Machine{}
	}
	if m := of(); !m.Reported || len(m.Outward) != 2 || len(m.Past) != 0 || !slices.Contains(m.Public, netip.MustParseAddr("198.51.100.200")) || m.Seen.IsZero() {
		t.Errorf("with a current report = %+v", m)
	}
	delete(f.guards, "node-a")
	f.minutes(6)
	if m := of(); m.Reported || len(m.Outward) != 0 || len(m.Past) != 3 || slices.Contains(m.Public, netip.MustParseAddr("198.51.100.200")) || !slices.Contains(m.Public, netip.MustParseAddr("203.0.113.10")) {
		t.Errorf("with an old report = %+v", m)
	}
}

// nginx has a block for a.example.org and b.example.org that leads to Bark, and one
// for *.example.org that leads to the notes. The agent sends the first name of each.
func TestAWildcardRuleOfNginxProvesNoService(t *testing.T) {
	f := newNamesFixture(t)
	units := slices.Clone(f.lists["node-a/units"])
	link := func(name, to, port string) model.GraphEdge {
		return model.GraphEdge{To: to, Rel: "proxies_to", Attrs: map[string]string{"server_name": name, "listen": "443", "target_port": port}}
	}
	units[0].links = []model.GraphEdge{link("a.example.org", "systemd/bark-server.service", "7001"), link("*.example.org", "systemd-user/1000/notes.service", "7100")}
	f.units("node-a", units...)
	f.record("A", "a.example.org", "203.0.113.10", false)
	section := func(id string) services.Section {
		t.Helper()
		page, raw := f.page(id)
		checkSections(t, id, raw)
		return *page.ReachedBy.Names
	}
	ok, open := services.Section{State: "ok"}, services.NotKnown("unfollowed")
	f.read()
	f.leads("a.example.org", "service "+pageBark)
	if got := section(pageBark); got != ok {
		t.Errorf("names of Bark = %+v", got)
	}

	f.record("A", "b.example.org", "203.0.113.10", false)
	f.behindTunnel("t.example.org", "https://localhost:443")
	f.read()
	f.leads("b.example.org", "not_known rule_by_wildcard")
	f.leads("t.example.org", "not_known rule_by_wildcard")
	for _, row := range f.names().Names {
		if last := row.Path[len(row.Path)-1]; row.Name != "a.example.org" && (last.Kind != "machine" || last.ID != "node-a" || row.NodeID != "node-a" || row.ServiceID != "") {
			t.Errorf("row = %+v", row)
		}
	}
	for id, want := range map[string]services.Section{pageBark: open, pageUser: open, pageNginx: open, pageSSH: ok, pageShop: ok} {
		if got := section(id); got != want {
			t.Errorf("names of %s = %+v, want %+v", id, got, want)
		}
	}
	// The path of the wildcard rule stays on the page and says why it is a gap.
	f.record("A", "*.example.org", "203.0.113.10", false)
	f.read()
	page, _ := f.page(pageUser)
	at := slices.IndexFunc(page.ReachedBy.Paths, func(p services.Path) bool { return p.Name == "*.example.org" })
	if at < 0 || page.ReachedBy.Paths[at].Hops[1].Reason != "rule_by_wildcard" {
		t.Errorf("paths = %+v", page.ReachedBy.Paths)
	}
}

func TestAFrontThatDoesNotListenForTheRecordProvesNoService(t *testing.T) {
	f := newNamesFixture(t)
	n, _ := f.store.Node("node-a")
	n.PublicIPv6 = "2001:db8::10"
	if err := f.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	f.record("A", "push.example.org", "203.0.113.10", false)
	f.record("AAAA", "push.example.org", "2001:db8::10", false)
	f.record("AAAA", "other.example.org", "2001:db8::10", false) // known from a handshake
	ports := func(listen string, ports ...string) {
		units := slices.Clone(f.lists["node-a/units"])
		link := units[0].links[0]
		link.Attrs = map[string]string{"server_name": "push.example.org", "listen": listen, "target_port": "7001"}
		units[0] = loopbackUnit("nginx.service", link, ports...)
		f.units("node-a", units...)
		f.read()
	}
	const no = "not_known front_not_listening"
	ports("443", "tcp/0.0.0.0:443", "tcp/[::]:443")
	f.leads("push.example.org", "service "+pageBark, "service "+pageBark)
	f.leads("other.example.org", "service "+pageNginx)
	ports("443", "tcp/0.0.0.0:443")
	f.leads("push.example.org", "service "+pageBark, no)
	f.leads("other.example.org", no)
	ports("127.0.0.1:8443", "tcp/127.0.0.1:8443")
	f.leads("push.example.org", no, no)
	page, _ := f.page(pageBark)
	if p := page.ReachedBy.Paths; len(p) != 1 || p[0].Hops[1].Reason != "front_not_listening" || *page.ReachedBy.Names != services.NotKnown("unfollowed") {
		t.Errorf("Bark is reached by %+v, names %+v", p, page.ReachedBy.Names)
	}
}

func TestWithoutNodeReadNothingNamesATunnel(t *testing.T) {
	f := newNamesFixture(t)
	f.record("CNAME", "shop.example.org", awayTunnel+".cfargotunnel.com", true)
	f.behindTunnel("nothing.example.org", "http_status:503") // it ends in the tunnel, at no machine
	f.record("CNAME", "plain.example.org", "pages.example.com", false)
	f.read()
	f.cookies, f.csrf = loginSession(t, f.handler)
	ask := func(method, path string, scopes ...string) (string, namesAnswer) {
		t.Helper()
		res := doBearerJSON(t, f.handler, method, path, "", f.token(scopes))
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		var out namesAnswer
		if err != nil || res.StatusCode/100 != 2 || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s = %d %s", path, res.StatusCode, raw)
		}
		return string(raw), out
	}
	secrets := []string{homeTunnel, awayTunnel, "hidden tunnel", `"home"`, "cfargotunnel"}
	full, _ := ask(http.MethodGet, "/api/names", "inventory:read", "node:read")
	for _, secret := range secrets {
		if !strings.Contains(full, secret) {
			t.Errorf("with node:read %q is not there", secret)
		}
	}
	bare, out := ask(http.MethodGet, "/api/names", "inventory:read")
	read, _ := ask(http.MethodPost, "/api/names/read", "inventory:admin")
	for _, secret := range secrets {
		if strings.Contains(bare, secret) || strings.Contains(read, secret) {
			t.Errorf("without node:read %q is there", secret)
		}
	}
	if len(out.Import.Parts) != 8 || len(out.Names) != 3 {
		t.Fatalf("answer = %s", bare)
	}
	for _, row := range out.Names {
		want := ""
		if row.Name == "plain.example.org" {
			want = "pages.example.com"
		} else if row.Path[1].Kind != "tunnel" {
			t.Errorf("path = %+v", row.Path)
		}
		if row.Content != want {
			t.Errorf("%s has the content %q", row.Name, row.Content)
		}
	}
}

// A name that arrives at the machine and that no rule names can be a further name of
// any block of nginx.
func TestANameWithoutARuleCanLeadToAnyServiceBehindNginx(t *testing.T) {
	f := newNamesFixture(t)
	f.record("A", "push.example.org", "203.0.113.10", false)
	f.read()
	section := func(id string) services.Section {
		t.Helper()
		page, _ := f.page(id)
		return *page.ReachedBy.Names
	}
	ok, open := services.Section{State: "ok"}, services.NotKnown("unfollowed")
	f.cookies, f.csrf = loginSession(t, f.handler)
	if got := section(pageBark); got != ok {
		t.Errorf("with its own name alone = %+v", got)
	}
	f.record("A", "edge.example.org", "203.0.113.10", false)
	f.read()
	f.leads("edge.example.org", "machine no_rule")
	// realm forwards to the notes whatever the name is, and nginx does not.
	for id, want := range map[string]services.Section{pageBark: open, pageNginx: open, pageSSH: ok, pageUser: ok, pageShop: ok} {
		if got := section(id); got != want {
			t.Errorf("names of %s = %+v, want %+v", id, got, want)
		}
	}
}
