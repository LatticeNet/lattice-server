package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/mcpserver"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// What the lattice command and its MCP server tell a token that is confined to one
// node, read over HTTP with the packages of the SDK that both are made of.

// ofNodeB2 is everything that only a caller who may read node_b2 may learn.
var ofNodeB2 = []string{
	"node_b2", "farside", "198.51.100.88", "2001:db8:b2::88", "10.66.0.88", "172.31.88.1", "atlantis", "grp_b2",
	"b2only.example.org", "b2tunnel", "ledgerd", "39991", "39992", "7654321", "2027-08-19",
}

const (
	a1Web     = "service:node_a1/systemd/web.service"
	a1Nginx   = "service:node_a1/systemd/nginx.service"
	a1Core    = "service:node_a1/systemd/sing-box.service"
	b2Ledgerd = "service:node_b2/systemd/ledgerd.service"
)

var a1Services = []string{a1Web, a1Nginx, a1Core}

type confinementFixture struct {
	*attentionFixture
	metered *meteredFixture
	server  *httptest.Server

	mu      sync.Mutex
	methods map[string]bool // of the requests that arrived
}

// newConfinementFixture is node_a1 beside node_b2. Each of them leads to the other
// one by a line of sing-box, node_a1 has a front, a check and a firewall rule that
// lead to node_b2, and a tunnel of node_b2 leads to a service of node_a1.
func newConfinementFixture(t *testing.T) *confinementFixture {
	t.Helper()
	m := newMeteredFixture(t, "node_a1", "node_b2")
	f := &confinementFixture{metered: m, methods: map[string]bool{}, attentionFixture: &attentionFixture{
		servicesFixture: m.servicesFixture, srv: m.srv, dir: t.TempDir(), lists: map[string][]observed{}, certs: map[string][]testCert{},
		guards: map[string]*model.GuardNodeReality{}, read: map[string]bool{},
	}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	m.host("node_a1", func(n *model.Node) {
		n.Name, n.PublicIP, n.WireGuardIP = "nearside", "203.0.113.10", "10.66.0.10"
		n.Geo, n.Inventory = &model.NodeGeo{Country: "DE", Region: "Hesse"}, &model.NodeInventory{Notes: "bought used"}
	})
	m.host("node_b2", func(n *model.Node) {
		n.Name, n.PublicIP, n.PublicIPv6, n.WireGuardIP, n.InternalIP = "farside", "198.51.100.88", "2001:db8:b2::88", "10.66.0.88", "172.31.88.1"
		n.Geo = &model.NodeGeo{Country: "ZZ", Region: "Atlantis"}
	})
	must(f.store.UpsertMachineProfile(model.MachineProfile{ID: "m-a", NodeID: "node_a1", Region: "eu-central", PriceCents: 500, Currency: "USD", RenewalCycle: "monthly", NextRenewal: time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)}))
	must(f.store.UpsertMachineProfile(model.MachineProfile{ID: "m-b", NodeID: "node_b2", Region: "atlantis-1", PriceCents: 7654321, Currency: "USD", RenewalCycle: "monthly", NextRenewal: time.Date(2027, 8, 19, 0, 0, 0, 0, time.UTC)}))
	must(f.store.UpsertGroup(model.Group{ID: "grp_a1", Name: "near", Slug: "near", Members: []string{"node_a1"}}))
	must(f.store.UpsertGroup(model.Group{ID: "grp_b2", Name: "far", Slug: "far", Members: []string{"node_b2"}}))

	f.units("node_a1", listening("web.service", "tcp/0.0.0.0:7001"), listening("sing-box.service", "tcp/0.0.0.0:8443"), listening("cloudflared.service"), failed("broken.service"),
		func() observed {
			o := listening("nginx.service", "tcp/0.0.0.0:443")
			o.forwards = forwardRules(forwardRule("far.example.org", "443", "10.66.0.88:39991"), forwardRule("near.example.org", "443", "127.0.0.1:7001"))
			return o
		}())
	f.units("node_b2", listening("ledgerd.service", "tcp/0.0.0.0:39991"), listening("sing-box.service", "tcp/0.0.0.0:39992"), listening("cloudflared.service"), failed("ledgerd-backup.service"))
	month := 30 * 24 * time.Hour
	f.certs["node_a1"] = []testCert{{manager: "certbot", name: "near.example.org", notBefore: f.clock.now(), notAfter: f.clock.now().Add(2 * month), servedBy: []string{"systemd/nginx.service"}}}
	f.certs["node_b2"] = []testCert{{manager: "certbot", name: "b2only.example.org", notBefore: f.clock.now(), notAfter: f.clock.now().Add(2 * month), servedBy: []string{"systemd/ledgerd.service"}}}

	_, err := f.store.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: "node_a1", Managed: true, Overrides: []model.GuardRule{{ID: "peer", Action: model.NetRuleAllow,
		Direction: model.NetDirIngress, Protocol: model.NetProtoTCP, Ports: []model.GuardPortRange{{From: 7001, To: 7001}}, Remote: model.NetEndpoint{Kind: model.NetRefNode, NodeID: "node_b2"}}}})
	must(err)
	for _, mon := range []model.Monitor{
		{ID: "mon-near", Name: "Near", Type: model.MonitorTypeTCP, Target: "203.0.113.10:7001", NodeIDs: []string{"node_a1", "node_b2"}},
		{ID: "mon-far", Name: "To the farside", Type: model.MonitorTypeTCP, Target: "198.51.100.88:39991", NodeIDs: []string{"node_a1"}, TargetNode: "node_b2"},
	} {
		mon.Enabled, mon.IntervalSec, mon.TimeoutSec = true, 60, 5
		must(f.store.UpsertMonitor(mon))
	}
	f.minutes(3) // the broken units are incidents then
	now := f.clock.now()
	_, err = f.store.AddMonitorResult(model.MonitorResult{MonitorID: "mon-near", NodeID: "node_b2", Error: "refused by 198.51.100.88", At: now})
	must(err)
	must(f.store.PutIncidents(
		store.Incident{ID: "inc-far", Key: "monitor.down/node_a1/mon-far", Kind: EventMonitorDown, NodeID: "node_a1", MonitorID: "mon-far", Title: "To the farside is down",
			State: store.IncidentStateOpen, Severity: "critical", Since: now, OpenedAt: now},
		store.Incident{ID: "inc-near", Key: "monitor.down/node_b2/mon-near", Kind: EventMonitorDown, NodeID: "node_b2", MonitorID: "mon-near", Title: "Near is down from farside",
			State: store.IncidentStateOpen, Severity: "critical", Since: now, OpenedAt: now}))
	for _, w := range []store.MaintenanceWindow{{ID: "mw-both", Name: "disks", NodeIDs: []string{"node_a1", "node_b2"}}, {ID: "mw-far", Name: "farside move", NodeIDs: []string{"node_b2"}},
		{ID: "mw-group", Name: "b2tunnel work", GroupIDs: []string{"grp_b2"}}} {
		w.StartsAt, w.EndsAt = now.Add(-time.Hour), now.Add(time.Hour)
		must(f.store.PutMaintenanceWindow(w, now))
	}

	f.srv.singboxInvMu.Lock()
	f.srv.singboxInv = map[string]model.SingBoxInventory{
		"node_a1": {NodeID: "node_a1", At: now, Status: "ok", Nodes: []model.SingBoxNode{
			{Name: "in-a", Protocol: "vless", Network: "tcp", Address: "203.0.113.10", Port: "8443", OutboundRef: "x", OutboundServer: "198.51.100.88", OutboundPort: "39992", OutboundType: "vless"}}},
		"node_b2": {NodeID: "node_b2", At: now, Status: "ok", Nodes: []model.SingBoxNode{
			{Name: "in-b", Protocol: "vless", Network: "tcp", Address: "198.51.100.88", Port: "39992", OutboundRef: "y", OutboundServer: "203.0.113.10", OutboundPort: "8443", OutboundType: "vless"}}},
	}
	f.srv.singboxInvMu.Unlock()
	f.srv.invalidateLineReadModel()

	fake, tokenFile := cffake.New(t, "example.org"), filepath.Join(t.TempDir(), "token")
	must(os.WriteFile(tokenFile, []byte(namesToken+"\n"), 0o400))
	fake.Seed(cffake.Record{Type: "A", Name: "near.example.org", Content: "203.0.113.10"})
	fake.Seed(cffake.Record{Type: "A", Name: "b2only.example.org", Content: "198.51.100.88"})
	fake.Seed(cffake.Record{Type: "CNAME", Name: "web.example.org", Content: awayTunnel + ".cfargotunnel.com", Proxied: true})
	fake.Configure(func(c *cffake.Setup) {
		c.SetTunnels(cffake.Tunnel{ID: awayTunnel, Name: "b2tunnel", Status: "healthy", ConfigSrc: "cloudflare", Account: "acc1", Origins: []string{"198.51.100.88"},
			Rules: []cffake.Rule{{Hostname: "web.example.org", Service: "http://10.66.0.10:7001"}, {Service: "http_status:404"}}})
	})
	f.srv.names = f.srv.newNames(NamesOptions{TokenFile: tokenFile, DataDir: t.TempDir(), API: fake.URL})
	f.srv.names.Step(t.Context())

	for id, body := range map[string]string{"node_a1": `"services":[{"local_key":"systemd/web.service","cpu_percent":1,"mem_bytes":4096}]`,
		"node_b2": `"services":[{"local_key":"systemd/ledgerd.service","cpu_percent":2,"mem_bytes":8192}]`} {
		if code, answer := m.usage(id, body); code != http.StatusOK {
			t.Fatalf("usage of %s = %d %s", id, code, answer)
		}
	}
	m.flush()

	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.methods[r.Method] = true
		f.mu.Unlock()
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	f.cookies, f.csrf = loginSession(t, f.handler)
	return f
}

func (f *confinementFixture) client(scopes []string, nodes ...string) *apiclient.Client {
	f.t.Helper()
	file := filepath.Join(f.t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(f.token(scopes, nodes...)), 0o600); err != nil {
		f.t.Fatal(err)
	}
	c, err := apiclient.New(apiclient.Config{Server: f.server.URL, TokenFile: file})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// b2In lists what a text says about node_b2.
func b2In(text string) (found []string) {
	text = strings.ToLower(text)
	for _, marker := range ofNodeB2 {
		if strings.Contains(text, marker) {
			found = append(found, marker)
		}
	}
	return found
}

// clientReads calls the six reads of the command, with every filter that could be
// used to ask about node_b2.
func clientReads(t *testing.T, c *apiclient.Client) map[string]string {
	t.Helper()
	out := map[string]string{}
	keep := func(what string, raw json.RawMessage, err error) {
		if err != nil {
			raw = json.RawMessage("error: " + err.Error())
		}
		out[what] = string(raw)
	}
	for _, q := range []url.Values{{}, {"system": {"1"}}, {"q": {"ledgerd"}}, {"node_id": {"node_b2"}}} {
		raw, err := c.Services(t.Context(), q)
		keep("services "+q.Encode(), raw, err)
	}
	for _, id := range append(slices.Clone(a1Services), b2Ledgerd) {
		raw, err := c.ServiceItem(t.Context(), id)
		keep("service "+id, raw, err)
		raw, err = c.ServiceUsage(t.Context(), id, "24h")
		keep("usage "+id, raw, err)
	}
	raw, err := c.Names(t.Context())
	keep("names", raw, err)
	raw, err = c.Nodes(t.Context())
	keep("nodes", raw, err)
	for _, q := range []url.Values{{}, {"window": {"7d"}}, {"region": {"atlantis-1"}}, {"min_mem_mb": {"999999"}}} {
		raw, err = c.Placement(t.Context(), q)
		keep("placement "+q.Encode(), raw, err)
	}
	raw, err = c.Incidents(t.Context(), "", 0)
	keep("incidents", raw, err)
	raw, err = c.IncidentsForNode(t.Context(), "node_b2", "open", 10)
	keep("incidents node_b2", raw, err)
	return out
}

type toolCall struct {
	tool string
	args map[string]any
}

type toolAnswer struct {
	isError bool
	text    string
}

func (c toolCall) String() string { return fmt.Sprint(c.tool, " ", c.args) }

// toolSession runs one session of the MCP server and returns its whole output and
// the answer to each call.
func toolSession(t *testing.T, c *apiclient.Client, calls []toolCall) (string, map[string]toolAnswer) {
	t.Helper()
	var in, out bytes.Buffer
	enc := json.NewEncoder(&in)
	send := func(id int, method string, params any) {
		if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
			t.Fatal(err)
		}
	}
	send(1000, "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	send(1001, "tools/list", map[string]any{})
	for i, call := range calls {
		send(i, "tools/call", map[string]any{"name": call.tool, "arguments": call.args})
	}
	if err := mcpserver.Serve(t.Context(), c, &in, &out); err != nil {
		t.Fatal(err)
	}
	whole, answers := out.String(), map[string]toolAnswer{}
	dec := json.NewDecoder(strings.NewReader(whole))
	for {
		var reply struct {
			ID     int
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if err := dec.Decode(&reply); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if reply.ID >= 1000 {
			continue
		}
		if len(reply.Result.Content) != 1 {
			t.Fatalf("%s has no answer in %s", calls[reply.ID], whole)
		}
		text := reply.Result.Content[0].Text
		if !strings.HasPrefix(text, `<untrusted_fleet_data>{"untrusted_telemetry":true,`) || !strings.HasSuffix(text, "</untrusted_fleet_data>") || strings.Count(text, "untrusted_fleet_data>") != 2 {
			t.Errorf("%s is not framed: %.200s", calls[reply.ID], text)
		}
		answers[calls[reply.ID].String()] = toolAnswer{reply.Result.IsError, text}
	}
	if len(answers) != len(calls) {
		t.Fatalf("%d answers to %d calls: %s", len(answers), len(calls), whole)
	}
	return whole, answers
}

var fleetTools = []toolCall{
	{"lattice_list_services", nil}, {"lattice_list_services", map[string]any{"system": true}}, {"lattice_list_services", map[string]any{"node_id": "node_b2"}},
	{"lattice_get_service", map[string]any{"id": a1Web, "range": "24h"}}, {"lattice_get_service", map[string]any{"id": a1Nginx}}, {"lattice_get_service", map[string]any{"id": a1Core}},
	{"lattice_get_service", map[string]any{"id": b2Ledgerd, "range": "24h"}},
	{"lattice_list_names", nil}, {"lattice_list_nodes", nil}, {"lattice_list_nodes", map[string]any{"q": "farside"}},
	{"lattice_rank_placement", nil}, {"lattice_rank_placement", map[string]any{"region": "atlantis-1"}},
	{"lattice_list_incidents", nil}, {"lattice_list_incidents", map[string]any{"node_id": "node_b2"}},
}

func TestConfinementOfTheClientAndTheTools(t *testing.T) {
	f := newConfinementFixture(t)
	// The operator is told every marker, and by every read that a confined token is
	// answered: otherwise the test below would prove nothing.
	operator := f.client(pageScopes)
	told := map[string]bool{}
	reads := clientReads(t, operator)
	for what, raw := range reads {
		if strings.HasPrefix(raw, "error") && !strings.HasPrefix(what, "incidents node") {
			t.Errorf("the operator reads %s: %s", what, raw)
		}
		for _, marker := range b2In(raw) {
			told[marker] = true
		}
	}
	for _, marker := range ofNodeB2 {
		if !told[marker] {
			t.Errorf("nobody is told %q", marker)
		}
	}
	for _, what := range []string{"services ", "service " + a1Web, "service " + a1Nginx, "service " + a1Core, "names", "nodes", "placement ", "incidents"} {
		if len(b2In(reads[what])) == 0 {
			t.Errorf("%s tells the operator nothing of node_b2: %.300s", what, reads[what])
		}
	}
	if whole, _ := toolSession(t, operator, fleetTools); len(b2In(whole)) != len(ofNodeB2) {
		t.Errorf("the tools tell the operator only %q", b2In(whole))
	}

	for name, scopes := range map[string][]string{"every read scope": pageScopes, "everything": {"*"}, "nodes alone": {"node:read"}} {
		t.Run(name, func(t *testing.T) {
			c := f.client(scopes, "node_a1")
			for what, raw := range clientReads(t, c) {
				if found := b2In(raw); len(found) > 0 {
					t.Errorf("%s tells %q: %s", what, found, raw)
				}
				aboutB2 := strings.Contains(what, "node_b2")
				if failed := strings.HasPrefix(raw, "error"); failed != (aboutB2 || what == "names" || strings.HasPrefix(what, "incidents") && name == "nodes alone") {
					t.Errorf("%s = %.300s", what, raw)
				}
				if what == "names" && !strings.HasPrefix(raw, "error: GET /api/names: HTTP 403") {
					t.Errorf("names = %s", raw)
				}
			}
			whole, answers := toolSession(t, c, fleetTools)
			if found := b2In(whole); len(found) > 0 {
				t.Errorf("the tools tell %q", found)
			}
			for _, call := range fleetTools {
				refused := call.args["node_id"] == "node_b2" || call.args["id"] == b2Ledgerd || call.tool == "lattice_list_names" || call.tool == "lattice_list_incidents" && name == "nodes alone"
				if got := answers[call.String()]; got.isError != refused {
					t.Errorf("%s: error %v, %.300s", call, got.isError, got.text)
				}
			}
			// It still is told about its own node.
			if own := answers[toolCall{"lattice_list_nodes", nil}.String()].text; !strings.Contains(own, "nearside") {
				t.Errorf("nodes = %s", own)
			}
		})
	}

	// Nothing that writes is offered or passed on, not even with a token that could.
	writes := []toolCall{}
	for _, verb := range []string{"declare", "retire", "undeclare", "baseline", "deploy", "approve", "apply", "exec"} {
		writes = append(writes, toolCall{"lattice_" + verb, map[string]any{"id": a1Web}})
	}
	_, answers := toolSession(t, f.client([]string{"*"}), writes)
	for what, got := range answers {
		if !got.isError {
			t.Errorf("%s was not refused: %s", what, got.text)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.methods) != 1 || !f.methods[http.MethodGet] {
		t.Errorf("requests with %v", f.methods)
	}
}

func TestTheNodeViewNeedsAScopeForGroupsAndInventory(t *testing.T) {
	f := newConfinementFixture(t)
	for _, tc := range []struct {
		scopes            []string
		groups, inventory bool
	}{{[]string{"node:read"}, false, false}, {[]string{"node:read", "group:read"}, true, false}, {[]string{"node:read", "inventory:read"}, false, true}, {[]string{"*"}, true, true}} {
		raw, err := f.client(tc.scopes, "node_a1").Nodes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var nodes []nodeView
		if err := json.Unmarshal(raw, &nodes); err != nil || len(nodes) != 1 {
			t.Fatalf("nodes = %s %v", raw, err)
		}
		if got := nodes[0]; slices.Equal(got.GroupIDs, []string{"grp_a1"}) != tc.groups || (got.GroupIDs != nil) != tc.groups || (got.Inventory != nil) != tc.inventory {
			t.Errorf("%v: groups %v, inventory %+v", tc.scopes, got.GroupIDs, got.Inventory)
		}
	}
}
