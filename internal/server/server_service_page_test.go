package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/sshguard"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// pageScopes are all scopes that a section of the page asks for.
var pageScopes = []string{"node:read", "inventory:read", "netguard:read", "sshguard:read", "network:plan", "monitor:read", "proxy:read", "workload:admin", "group:read"}

const (
	pageBark    = "service:node-a/systemd/bark-server.service"
	pageNginx   = "service:node-a/systemd/nginx.service"
	pageRelay   = "service:node-a/systemd/realm.service"
	pageCore    = "service:node-a/systemd/sing-box.service"
	pageSSH     = "service:node-a/systemd/ssh.service"
	pageStopped = "service:node-a/systemd/backup.service"
	pageGone    = "service:node-a/systemd/retired-later.service"
	pageUser    = "service:node-a/systemd-user/1000/notes.service"
	pageShop    = "service:node-a/compose/shop/web"
	pageCache   = "service:node-a/container/cache"
)

var pageServices = []string{pageBark, pageNginx, pageRelay, pageCore, pageSSH, pageStopped, pageGone, pageUser, pageShop, pageCache}

// ofNodeB is everything that only a caller who may read node-b may learn.
var ofNodeB = []string{"node-b", "elsewhere", "198.51.100.77", "10.66.0.77", "hidden", "29991", "29992", "29993"}

func loopbackUnit(name string, link model.GraphEdge, ports ...string) observed {
	o := listening(name, ports...)
	if link.To != "" {
		o.links = []model.GraphEdge{link}
	}
	return o
}

// newPageFixture is a machine, node-a, with one service of every kind the fleet
// has and all protections of Lattice, beside node-b, of which every fact is in
// ofNodeB. sing-box lines lead from each of the two to the other.
func newPageFixture(t *testing.T) *attentionFixture {
	t.Helper()
	f := newAttentionFixture(t, "node-a", "node-b")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, _ := f.store.Node("node-a")
	a.PublicIP, a.WireGuardIP = "203.0.113.10", "10.66.0.10"
	a.Reachability = &model.NodeReachability{Mode: "nat_port_mapped", IngressHost: "nat.example.net", PortForwardings: []model.PortForwardingRule{
		{ID: "ssh", Protocol: "tcp", ExternalPort: 20022, InternalPort: 22}, {ID: "nobody", Protocol: "tcp", ExternalPort: 20099, InternalPort: 99},
	}}
	must(f.store.UpsertNode(a))
	b, _ := f.store.Node("node-b")
	b.Name, b.PublicIP, b.WireGuardIP = "elsewhere", "198.51.100.77", "10.66.0.77"
	must(f.store.UpsertNode(b))

	shop := composeService("shop", "web", "shop:1", "active", "running", "tcp/0.0.0.0:8081")
	cache := composeService("", "", "redis:7", "active", "running", "tcp/127.0.0.1:6379")
	cache.path, cache.name, cache.labels = "container/cache", "cache", map[string]string{"supervisor": "container", "image": "redis:7"}
	notes := listening("notes.service", "tcp/127.0.0.1:7100")
	notes.path, notes.labels = "systemd-user/1000/notes.service", map[string]string{"supervisor": "systemd-user", "unit": "notes.service", "uid": "1000", "origin": "local", "exe": "notes"}
	list := []observed{
		loopbackUnit("nginx.service", model.GraphEdge{To: "systemd/bark-server.service", Rel: "proxies_to",
			Attrs: map[string]string{"server_name": "push.example.org", "listen": "443", "target_port": "7001"}}, "tcp/0.0.0.0:443"),
		listening("bark-server.service", "tcp/127.0.0.1:7001"),
		loopbackUnit("realm.service", model.GraphEdge{To: "systemd-user/1000/notes.service", Rel: "forwards_to",
			Attrs: map[string]string{"listen": "0.0.0.0:9000", "target_port": "7100"}}, "tcp/0.0.0.0:9000"),
		listening("sing-box.service", "tcp/0.0.0.0:8443", "udp/0.0.0.0:8443"),
		listening("ssh.service", "tcp/0.0.0.0:22"),
		listening("retired-later.service", "tcp/0.0.0.0:7300"),
		disabledUnit("backup.service", "inactive", "dead"),
		notes,
	}
	f.units("node-a", list...)
	f.containers("node-a", shop, cache)
	f.units("node-b", listening("hidden.service", "tcp/0.0.0.0:29991"), listening("sing-box.service", "tcp/0.0.0.0:29992"))
	month := 30 * 24 * time.Hour
	f.certs["node-a"] = []testCert{
		{manager: "certbot", name: "push.example.org", notBefore: f.clock.now(), notAfter: f.clock.now().Add(2 * month), scheduled: "true", servedBy: []string{"systemd/nginx.service"}},
		{manager: "certbot", name: "other.example.org", notBefore: f.clock.now(), notAfter: f.clock.now().Add(2 * month), servedBy: []string{"systemd/nginx.service"}},
	}
	f.certs["node-b"] = []testCert{{manager: "certbot", name: "hidden.example.org", notBefore: f.clock.now(), notAfter: f.clock.now().Add(month), servedBy: []string{"systemd/hidden.service"}}}

	// The firewall: rules that were applied, and a report that shows their table.
	group := func(id string, rules ...model.GuardRule) {
		_, err := f.store.UpsertSecurityGroup(model.SecurityGroup{ID: id, Name: "Group " + id, Rules: rules})
		must(err)
	}
	ingress := func(id, action string, from, to int, remote model.NetEndpoint) model.GuardRule {
		return model.GuardRule{ID: id, Action: action, Direction: model.NetDirIngress, Protocol: model.NetProtoTCP, Ports: []model.GuardPortRange{{From: from, To: to}}, Remote: remote}
	}
	everybody := model.NetEndpoint{Kind: model.NetRefAny}
	off := ingress("off", model.NetRuleAllow, 443, 443, everybody)
	off.Disabled = true
	group("web", ingress("https", model.NetRuleAllow, 443, 443, everybody), off, ingress("lines", model.NetRuleAllow, 8000, 8999, everybody))
	_, err := f.store.UpsertNodeGuardBinding(model.NodeGuardBinding{NodeID: "node-a", Managed: true, GroupIDs: []string{"web"},
		Overrides: []model.GuardRule{ingress("block", model.NetRuleDeny, 443, 443, model.NetEndpoint{Kind: model.NetRefCIDR, CIDR: "192.0.2.0/24"})}})
	must(err)
	f.applyFirewall()

	// The gate, armed and confirmed.
	arm, err := sshguard.RenderArmPlan(sshguard.Profile{NodeID: "node-a", Hardening: sshguard.DefaultHardening(), MgmtSources: []string{"203.0.113.5"},
		ConfirmWindowSec: 900, Knock: &sshguard.KnockPolicy{Ports: knockTestPorts, SeqTimeoutSec: 15, OpenFor: "12h"}}, "node-a")
	must(err)
	for i, ap := range []model.Approval{{ID: "arm-a", Action: sshGuardArmAction, Plan: arm}, {ID: "confirm-a", Action: sshGuardConfirmAction, Plan: "confirm"}} {
		ap.NodeID, ap.Plugin, ap.Status, ap.CreatedAt = "node-a", sshGuardPlugin, model.ApprovalApplied, f.clock.now().Add(time.Duration(i-60)*time.Minute)
		must(f.store.UpsertApproval(ap))
	}

	must(f.store.UpsertMachineProfile(model.MachineProfile{ID: "m-a", NodeID: "node-a", PriceCents: 6000, Currency: "USD", RenewalCycle: "annual", NextRenewal: time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)}))
	must(f.store.UpsertMachineProfile(model.MachineProfile{ID: "m-b", NodeID: "node-b", PriceCents: 29993, Currency: "USD", RenewalCycle: "monthly", NextRenewal: time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC)}))

	for _, mon := range []model.Monitor{
		{ID: "mon-push", Name: "Push", Type: model.MonitorTypeHTTP, Target: "https://push.example.org/ping", NodeIDs: []string{"node-a", "node-b"}},
		{ID: "mon-relay", Name: "Relay", Type: model.MonitorTypeTCP, Target: "203.0.113.10:9000", NodeIDs: []string{"node-a"}},
		{ID: "mon-ssh", Name: "SSH seen from elsewhere", Type: model.MonitorTypeTCP, Target: "nat.example.net:20022", NodeIDs: []string{"node-b"}},
		{ID: "mon-hidden", Name: "hidden check", Type: model.MonitorTypeTCP, Target: "198.51.100.77:29991", NodeIDs: []string{"node-a"}, TargetNode: "node-b"},
	} {
		mon.Enabled, mon.IntervalSec, mon.TimeoutSec = true, 60, 5
		must(f.store.UpsertMonitor(mon))
	}
	f.minutes(3)
	f.sign("node-a/systemd/bark-server.service", "node-a/systemd/retired-later.service")
	f.units("node-a", slices.DeleteFunc(list, func(o observed) bool { return o.name == "retired-later.service" })...)
	f.minutes(3)

	for _, res := range []model.MonitorResult{{MonitorID: "mon-push", NodeID: "node-a", Success: true}, {MonitorID: "mon-push", NodeID: "node-b", Error: "refused by 198.51.100.77"}, {MonitorID: "mon-relay", NodeID: "node-a"}} {
		res.At = f.clock.now()
		_, err := f.store.AddMonitorResult(res)
		must(err)
	}
	must(f.store.PutIncidents(
		store.Incident{ID: "inc-hidden", Key: "monitor.down/node-b/mon-push", Kind: EventMonitorDown, NodeID: "node-b", MonitorID: "mon-push", Title: "Push on elsewhere is down",
			State: store.IncidentStateOpen, Severity: "critical", Since: f.clock.now(), OpenedAt: f.clock.now()},
		store.Incident{ID: "inc-relay", Key: "monitor.down/node-a/mon-relay", Kind: EventMonitorDown, NodeID: "node-a", MonitorID: "mon-relay", Title: "Relay is down",
			State: store.IncidentStateOpen, Severity: "critical", Since: f.clock.now(), OpenedAt: f.clock.now()}))

	f.srv.singboxInvMu.Lock()
	f.srv.singboxInv = map[string]model.SingBoxInventory{
		"node-a": {NodeID: "node-a", At: f.clock.now(), Status: "ok", Nodes: []model.SingBoxNode{
			{Name: "in-a", Protocol: "vless", Network: "tcp", Address: "203.0.113.10", Port: "8443", OutboundRef: "x", OutboundServer: "198.51.100.77", OutboundPort: "29992", OutboundType: "vless"}}},
		"node-b": {NodeID: "node-b", At: f.clock.now(), Status: "ok", Nodes: []model.SingBoxNode{
			{Name: "in-b", Protocol: "vless", Network: "tcp", Address: "198.51.100.77", Port: "29992"},
			{Name: "relay-b", Protocol: "trojan", Network: "tcp", Address: "198.51.100.77", Port: "29991", OutboundRef: "y", OutboundServer: "203.0.113.10", OutboundPort: "8443", OutboundType: "vless"}}},
	}
	f.srv.singboxInvMu.Unlock()
	f.srv.invalidateLineReadModel()
	f.cookies, f.csrf = loginSession(t, f.handler)
	return f
}

// applyFirewall records that the rules of node-a as they are now were applied, and
// lets the machine report their table and that of the gate.
func (f *attentionFixture) applyFirewall() {
	f.t.Helper()
	input, err := f.srv.compileInputForSystem("node-a")
	if err != nil {
		f.t.Fatal(err)
	}
	plan, _, err := f.srv.netGuardPreview(input, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.UpsertApproval(model.Approval{ID: "guard-" + fmt.Sprint(f.posted), NodeID: "node-a", Plugin: "nft", Action: netGuardApprovalAction, Plan: plan,
		Status: model.ApprovalApplied, CreatedAt: f.clock.now(), UpdatedAt: f.clock.now()}); err != nil {
		f.t.Fatal(err)
	}
	binding, _ := f.store.NodeGuardBinding("node-a")
	binding.AppliedTableSHA, binding.LastAppliedAt = strings.Repeat("a", 64), f.clock.now()
	if _, err := f.store.UpsertNodeGuardBinding(binding); err != nil {
		f.t.Fatal(err)
	}
	f.guards["node-a"] = &model.GuardNodeReality{NFTVersion: "1.0.9", ManagedSHA: strings.Repeat("a", 64), ForeignTables: []string{"inet lattice_knock"}}
}

// editBinding changes the firewall of node-a without applying it.
func (f *attentionFixture) editBinding(change func(*model.NodeGuardBinding)) {
	f.t.Helper()
	binding, _ := f.store.NodeGuardBinding("node-a")
	change(&binding)
	if _, err := f.store.UpsertNodeGuardBinding(binding); err != nil {
		f.t.Fatal(err)
	}
}

func itemPath(id string) string { return "/api/services/item?id=" + url.QueryEscape(id) }

// page reads one page as the operator. Its raw bytes are for comparisons.
func (f *attentionFixture) page(id string) (servicePage, []byte) {
	f.t.Helper()
	return f.read200(id, doJSON(f.t, f.handler, http.MethodGet, itemPath(id), "", f.cookies, f.csrf))
}

func (f *attentionFixture) pageAs(token, id string) (servicePage, []byte) {
	f.t.Helper()
	return f.read200(id, doBearerJSON(f.t, f.handler, http.MethodGet, itemPath(id), "", token))
}

func (f *attentionFixture) read200(id string, res *http.Response) (page servicePage, raw []byte) {
	f.t.Helper()
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		f.t.Fatalf("%s = %d %s %v", id, res.StatusCode, raw, err)
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		f.t.Fatalf("%s: %v", id, err)
	}
	return page, raw
}

func (f *attentionFixture) token(scopes []string, nodes ...string) string {
	f.t.Helper()
	return createPAT(f.t, f.handler, f.cookies, f.csrf, scopes, nodes)
}

func TestThePageOfAServiceBehindNginx(t *testing.T) {
	f := newPageFixture(t)
	page, _ := f.page(pageBark)
	if len(page.ReachedBy.Paths) != 1 {
		t.Fatalf("reached by %+v", page.ReachedBy)
	}
	path := page.ReachedBy.Paths[0]
	hops := path.Hops
	if path.Name != "push.example.org" || path.End != "service" || len(hops) != 4 ||
		hops[0].Kind != "name" || hops[1].Kind != "machine" || hops[1].Reason != "dns_not_read" || hops[1].How != "" ||
		hops[2].ID != pageNginx || hops[2].Listen != "443" || hops[2].How != "configured" || hops[2].At == nil ||
		hops[3].ID != pageBark || hops[3].Port != 7001 || hops[3].How != "configured" {
		t.Errorf("path = %+v", path)
	}
	// nginx serves two certificates, and only one of them is for the name.
	if c := page.Certificates; len(c.Items) != 1 || c.Items[0].ID != "cert:node-a/lineage/certbot/push.example.org" || c.Items[0].UsedBy != pageNginx ||
		c.Items[0].WithinS != 21600 || c.Items[0].How != "seen" || c.Items[0].Current == nil || !*c.Items[0].Current || c.Items[0].Renewal.Scheduled == nil {
		t.Errorf("certificates = %+v", c)
	}
	if fw := page.Firewall; fw.Managed == nil || !*fw.Managed || fw.Default != "drop" || fw.ConfirmedAt == nil ||
		!reflect.DeepEqual(fw.Listeners, []serviceListener{{Listen: "tcp/127.0.0.1:7001", Applies: "no", Reason: "loopback", Rules: []serviceGuardRule{}}}) {
		t.Errorf("firewall = %+v", fw)
	}
	if page.SSHGate.Section != (services.Section{State: "none"}) {
		t.Errorf("gate = %+v", page.SSHGate)
	}
	if cost := page.Machine.Cost; cost.MonthlyCents != 500 || cost.Currency != "USD" || cost.NextRenewal != "2027-01-10" {
		t.Errorf("cost = %+v", cost)
	}
	// node-a reaches the name and node-b does not.
	if c := page.Checks.Items; len(c) != 1 || c[0].ID != "mon-push" || c[0].Matched != "name" || c[0].Up == nil || *c[0].Up {
		t.Errorf("checks = %+v", page.Checks)
	}
	if i := page.Incidents.Items; len(i) != 1 || i[0].ID != "inc-hidden" {
		t.Errorf("incidents = %+v", page.Incidents)
	}
}

func TestThePageShowsTheOtherEndOfEveryRelation(t *testing.T) {
	f := newPageFixture(t)

	nginx, _ := f.page(pageNginx)
	if r := nginx.Reaches; len(r.Items) != 1 || r.Items[0].ID != pageBark || r.Items[0].Port != 7001 || r.Items[0].Label == "" {
		t.Errorf("nginx reaches %+v", r)
	}
	if p := nginx.ReachedBy.Paths; len(p) != 1 || p[0].Name != "push.example.org" || len(p[0].Hops) != 3 {
		t.Errorf("nginx is reached by %+v", p)
	}
	if len(nginx.Certificates.Items) != 2 {
		t.Errorf("certificates of nginx = %+v", nginx.Certificates)
	}
	rules := []string{}
	for _, r := range nginx.Firewall.Listeners[0].Rules {
		rules = append(rules, fmt.Sprint(r.ID, " ", r.Action, " ", r.Ports, " ", r.Remote))
	}
	if want := []string{"block deny [443] 192.0.2.0/24", "https allow [443] any"}; !slices.Equal(rules, want) || nginx.Firewall.Listeners[0].Applies != "yes" {
		t.Errorf("rules of nginx = %q, want %q", rules, want)
	}

	notes, _ := f.page(pageUser)
	if p := notes.ReachedBy.Paths; len(p) != 1 || p[0].Name != "" || p[0].Hops[0].Kind != "machine" || p[0].Hops[0].Reason != "" || p[0].Hops[1].ID != pageRelay || p[0].Hops[1].Listen != "0.0.0.0:9000" {
		t.Errorf("the user unit is reached by %+v", p)
	}
	if c := notes.Checks.Items; len(c) != 1 || c[0].ID != "mon-relay" || c[0].Matched != "port" {
		t.Errorf("checks of the user unit = %+v", c)
	}

	ssh, _ := f.page(pageSSH)
	if g := ssh.SSHGate; !slices.Equal(g.Ports, []int{22}) || g.How != "stated" || g.ConfirmedAt == nil {
		t.Errorf("gate = %+v", g)
	}
	if fw := ssh.ReachedBy.Forwards; !slices.Equal(fw, []services.Forward{{Protocol: "tcp", Host: "nat.example.net", ExternalPort: 20022, Port: 22, How: "stated"}}) {
		t.Errorf("forwards = %+v", fw)
	}
	if c := ssh.Checks.Items; len(c) != 1 || c[0].ID != "mon-ssh" || c[0].Up != nil || c[0].At != nil {
		t.Errorf("a check without a result = %+v", c)
	}

	core, _ := f.page(pageCore)
	for what, list := range map[string][]services.Hop{"reached by": core.ReachedBy.Machines, "reaches": core.Reaches.Items} {
		if len(list) != 1 || list[0].ID != "node-b" || list[0].Label != "elsewhere" || list[0].Lines != 1 || list[0].How != "configured" || list[0].At == nil {
			t.Errorf("sing-box %s %+v", what, list)
		}
	}

	for _, id := range []string{pageShop, pageCache} {
		page, _ := f.page(id)
		if l := page.Firewall.Listeners; len(l) != 1 || l[0].Applies != "not_known" || l[0].Reason != "container" || len(l[0].Rules) != 0 {
			t.Errorf("firewall of %s = %+v", id, l)
		}
	}

	gone, _ := f.page(pageGone)
	if gone.Service.Balance != "gone" || gone.Service.Declaration == nil {
		t.Errorf("a signed service that is gone = %+v", gone.Service)
	}
	for name, s := range map[string]services.Section{"reached_by": gone.ReachedBy.Section, "reaches": gone.Reaches.Section, "certificates": gone.Certificates.Section,
		"firewall": gone.Firewall.Section, "ssh_gate": gone.SSHGate.Section} {
		if s != (services.Section{State: "none"}) {
			t.Errorf("%s of a service that is gone = %+v", name, s)
		}
	}
}

// eachString walks over an answer and gives every key, text and number in it.
func eachString(v any, at string, visit func(at, text string)) {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			visit(at, key)
			eachString(value, at+"."+key, visit)
		}
	case []any:
		for i, value := range v {
			eachString(value, fmt.Sprintf("%s[%d]", at, i), visit)
		}
	case string:
		visit(at, v)
	case json.Number:
		visit(at, v.String())
	}
}

// leaks lists the places of an answer that say something about node-b. The kind of
// a hidden machine is the one thing that may.
func leaks(t *testing.T, raw []byte) (out []string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	eachString(v, "", func(at, text string) {
		for _, secret := range ofNodeB {
			if strings.Contains(strings.ToLower(text), secret) && !(text == services.HopHidden && strings.HasSuffix(at, ".kind")) {
				out = append(out, at+" = "+text)
			}
		}
	})
	return out
}

func TestACallerConfinedToOneNodeLearnsNothingAboutAnother(t *testing.T) {
	f := newPageFixture(t)
	// A group that comes through a node group, whose rule spells out an address of
	// the other machine.
	if err := f.store.UpsertGroup(model.Group{ID: "ng-1", Name: "hidden machines", Slug: "hidden-machines", Members: []string{"node-a"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpsertSecurityGroup(model.SecurityGroup{ID: "shared", Name: "Shared", Rules: []model.GuardRule{{ID: "from-elsewhere", Comment: "for elsewhere",
		Action: model.NetRuleAllow, Direction: model.NetDirIngress, Protocol: model.NetProtoTCP, Ports: []model.GuardPortRange{{From: 443, To: 443}},
		Remote: model.NetEndpoint{Kind: model.NetRefCIDR, CIDR: "198.51.100.77/32"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpsertNodeGroupGuardBinding(model.NodeGroupGuardBinding{GroupID: "ng-1", SecurityGroupIDs: []string{"shared"}}); err != nil {
		t.Fatal(err)
	}

	// The operator sees node-b on these pages, so that there is something to leak.
	told := map[string]bool{}
	for _, id := range pageServices {
		_, raw := f.page(id)
		told[id] = len(leaks(t, raw)) > 0
	}
	if !told[pageBark] || !told[pageCore] || !told[pageNginx] {
		t.Fatalf("the operator does not see the other machine: %v", told)
	}

	for _, scopes := range [][]string{pageScopes, {"*"}, {"node:read"}, {"node:read", "monitor:read"}, {"node:read", "netguard:read"}, {"node:read", "proxy:read"}} {
		token := f.token(scopes, "node-a")
		for _, id := range pageServices {
			_, raw := f.pageAs(token, id)
			if found := leaks(t, raw); len(found) > 0 {
				t.Errorf("%v: %s tells %q", scopes, id, found)
			}
		}
		res := doBearerJSON(t, f.handler, http.MethodGet, "/api/services/index", "", token)
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if found := leaks(t, raw); res.StatusCode != http.StatusOK || len(found) > 0 {
			t.Errorf("%v: the index (%d) tells %q", scopes, res.StatusCode, found)
		}
	}

	token := f.token(pageScopes, "node-a")
	core, _ := f.pageAs(token, pageCore)
	if hidden := []services.Hop{{Kind: "hidden"}}; !reflect.DeepEqual(core.ReachedBy.Machines, hidden) || !reflect.DeepEqual(core.Reaches.Items, hidden) {
		t.Errorf("machines the caller may not read = %+v and %+v", core.ReachedBy.Machines, core.Reaches.Items)
	}
	// Its own result of the check is good, and that of the other machine is not told.
	bark, _ := f.pageAs(token, pageBark)
	if c := bark.Checks.Items; len(c) != 1 || c[0].Up == nil || !*c[0].Up {
		t.Errorf("checks of a confined caller = %+v", c)
	}
	nginx, _ := f.pageAs(token, pageNginx)
	last := nginx.Firewall.Listeners[0].Rules[len(nginx.Firewall.Listeners[0].Rules)-1]
	if last.Group == nil || last.Group.ID != "shared" || last.Remote != "withheld" || last.ID != "" || last.Comment != "" {
		t.Errorf("a rule that comes through a node group = %+v", last)
	}

	// A rule that names the other machine refuses the section, and only that.
	f.editBinding(func(b *model.NodeGuardBinding) {
		b.Overrides = append(b.Overrides, model.GuardRule{ID: "peer", Action: model.NetRuleAllow, Direction: model.NetDirIngress, Protocol: model.NetProtoTCP,
			Ports: []model.GuardPortRange{{From: 1, To: 2}}, Remote: model.NetEndpoint{Kind: model.NetRefNode, NodeID: "node-b"}})
	})
	page, raw := f.pageAs(token, pageNginx)
	if !reflect.DeepEqual(page.Firewall, serviceFirewall{Section: services.Refused("netguard:read")}) || page.ReachedBy.State != "ok" {
		t.Errorf("firewall = %+v", page.Firewall)
	}
	if found := leaks(t, raw); len(found) > 0 {
		t.Errorf("the refusal tells %q", found)
	}
	if page, _ := f.page(pageNginx); page.Firewall.State != "ok" {
		t.Errorf("the operator's firewall = %+v", page.Firewall)
	}
}

var requestID = regexp.MustCompile(`req_[a-z0-9]+`)

func TestAnUnknownNodeLooksLikeOneTheCallerMayNotRead(t *testing.T) {
	f := newPageFixture(t)
	token := f.token(pageScopes, "node-a")
	var want []byte
	for _, id := range []string{"service:node-b/systemd/hidden.service", "service:node-b/systemd/nothing.service", "service:node-zz/systemd/hidden.service",
		"service:node-a/systemd/nothing.service", "cert:node-b/lineage/certbot/hidden.example.org", "node-b", ""} {
		res := doBearerJSON(t, f.handler, http.MethodGet, itemPath(id), "", token)
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		raw = requestID.ReplaceAll(raw, nil)
		if want == nil {
			want = raw
		}
		if res.StatusCode != http.StatusNotFound || !bytes.Equal(raw, want) || len(leaks(t, raw)) > 0 {
			t.Errorf("%q = %d %s, want 404 %s", id, res.StatusCode, raw, want)
		}
	}
	if page, _ := f.page("service:node-b/systemd/hidden.service"); page.Service.NodeID != "node-b" {
		t.Errorf("the operator's page = %+v", page.Service)
	}
	if res := doJSON(t, f.handler, http.MethodPost, itemPath(pageBark), "{}", f.cookies, f.csrf); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d", res.StatusCode)
	}
}

// sectionsOf finds the sections of a raw page. The cost is one inside the machine.
func sectionsOf(t *testing.T, raw []byte) map[string]map[string]any {
	t.Helper()
	var page map[string]any
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	page["cost"] = page["machine"].(map[string]any)["cost"]
	reached, _ := page["reached_by"].(map[string]any)
	page["names"] = reached["names"]
	delete(reached, "names")
	out := map[string]map[string]any{}
	for _, name := range []string{"reached_by", "reaches", "certificates", "firewall", "ssh_gate", "checks", "incidents", "cost", "names"} {
		out[name], _ = page[name].(map[string]any)
	}
	return out
}

// checkSections holds what every section promises: it says ok and shows something,
// or says why it shows nothing. It returns the states.
func checkSections(t *testing.T, what string, raw []byte) map[string]string {
	t.Helper()
	states := map[string]string{}
	for name, section := range sectionsOf(t, raw) {
		state, _ := section["state"].(string)
		reason, _ := section["reason"].(string)
		scope, _ := section["scope"].(string)
		states[name] = state
		shown, lists := 0, 0
		for key, value := range section {
			switch key {
			case "state", "reason", "scope", "not_visible":
				continue
			}
			if list, ok := value.([]any); ok {
				lists++
				if len(list) == 0 {
					continue
				}
			}
			shown++
		}
		ok := false
		switch state {
		case "ok":
			ok = (shown > 0 || name == "names") && reason == "" && scope == ""
		case "none":
			ok = shown+lists == 0 && scope == ""
		case "not_known":
			ok = shown+lists == 0 && reason != "" && scope == ""
		case "refused":
			ok = shown+lists == 0 && reason == "" && scope != "" && section["not_visible"] == nil
		}
		if !ok {
			t.Errorf("%s: %s = %v", what, name, section)
		}
		listeners, _ := section["listeners"].([]any)
		for _, l := range listeners {
			l := l.(map[string]any)
			if rules := l["rules"].([]any); l["applies"] != "yes" && (len(rules) > 0 || l["reason"] == nil) {
				t.Errorf("%s: listener %v", what, l)
			}
		}
	}
	return states
}

func TestEverySectionSaysWhyItIsEmpty(t *testing.T) {
	f := newPageFixture(t)
	seen := map[string]map[string]bool{}
	read := func(what string, tokens ...string) {
		t.Helper()
		for _, id := range pageServices {
			_, raw := f.page(id)
			pages := [][]byte{raw}
			for _, token := range tokens {
				_, raw := f.pageAs(token, id)
				pages = append(pages, raw)
			}
			for i, raw := range pages {
				for section, state := range checkSections(t, fmt.Sprintf("%s, %s, caller %d", what, id, i), raw) {
					if seen[section] == nil {
						seen[section] = map[string]bool{}
					}
					seen[section][state] = true
				}
			}
		}
	}
	bare := f.token([]string{"node:read"})
	confined := f.token(pageScopes, "node-a")
	read("a machine that reports", bare, confined)
	_, raw := f.pageAs(bare, pageBark)
	for name, scope := range map[string]string{"firewall": "netguard:read", "ssh_gate": "sshguard:read", "checks": "monitor:read", "incidents": "monitor:read", "cost": "inventory:read"} {
		if section := sectionsOf(t, raw)[name]; !reflect.DeepEqual(section, map[string]any{"state": "refused", "scope": scope}) {
			t.Errorf("%s without %s = %v", name, scope, section)
		}
	}

	if err := f.store.DeleteMachineProfile("m-a"); err != nil {
		t.Fatal(err)
	}
	f.silence("node-a")
	f.minutes(8)
	f.cookies, f.csrf = loginSession(t, f.handler)
	read("a silent machine")
	page, _ := f.page(pageNginx)
	for name, s := range map[string]services.Section{"reached_by": page.ReachedBy.Section, "reaches": page.Reaches.Section, "firewall": page.Firewall.Section, "ssh_gate": page.SSHGate.Section} {
		if s != services.NotKnown(services.ReasonNodeSilent) {
			t.Errorf("%s of a silent machine = %+v", name, s)
		}
	}
	if page.Machine.Services != nil {
		t.Errorf("a silent machine has %d services", *page.Machine.Services)
	}

	for section, want := range map[string][]string{
		"reached_by": {"ok", "none", "not_known"}, "reaches": {"ok", "none", "not_known"}, "certificates": {"ok", "none", "not_known"},
		"firewall": {"ok", "none", "not_known", "refused"}, "ssh_gate": {"ok", "none", "not_known", "refused"}, "checks": {"ok", "not_known", "refused"},
		"incidents": {"ok", "none", "not_known", "refused"}, "cost": {"ok", "not_known", "refused"}, "names": {"not_known", "refused"},
	} {
		for _, state := range want {
			if !seen[section][state] {
				t.Errorf("no page has %s %s: %v", section, state, seen[section])
			}
		}
	}
}

func TestAPageOfAMachineThatWithholdsOrCutsItsList(t *testing.T) {
	f := newPageFixture(t)
	units := f.lists["node-a/units"]
	f.units("node-a", append(slices.Clone(units), many(services.MaxReported-len(units))...)...)
	f.minutes(2)
	page, raw := f.page(pageBark)
	checkSections(t, "a cut list", raw)
	if !slices.Contains(page.ReachedBy.NotVisible, "list_cut") || page.Machine.Services != nil || page.Coverage[0].Status != "partial" {
		t.Errorf("a cut list: %+v, machine %+v, coverage %+v", page.ReachedBy, page.Machine, page.Coverage)
	}
	if page, _ := f.page(pageGone); page.ReachedBy.Section != services.NotKnown(services.ReasonListCut) || page.Firewall.Section != services.NotKnown(services.ReasonListCut) {
		t.Errorf("a signed service that a cut list lacks: %+v %+v", page.ReachedBy, page.Firewall)
	}

	n, _ := f.store.Node("node-a")
	n.AgentWithheld = []string{model.AgentWithheldServices}
	if err := f.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	page, raw = f.page(pageBark) // it is signed, so it still has a page
	checkSections(t, "withheld", raw)
	for name, s := range map[string]services.Section{"reached_by": page.ReachedBy.Section, "reaches": page.Reaches.Section, "certificates": page.Certificates.Section, "firewall": page.Firewall.Section, "ssh_gate": page.SSHGate.Section} {
		if s != services.NotKnown(services.ReasonWithheld) {
			t.Errorf("%s of a machine that withholds = %+v", name, s)
		}
	}
}

func TestTheFirewallIsConfirmedOnlyForTheseRules(t *testing.T) {
	f := newPageFixture(t)
	confirmed := func(when string, want bool) {
		t.Helper()
		page, _ := f.page(pageNginx)
		if got := page.Firewall.ConfirmedAt != nil; got != want || page.Firewall.Listeners[0].Applies != "yes" {
			t.Errorf("%s: confirmed %t, want %t: %+v", when, got, want, page.Firewall)
		}
	}
	confirmed("applied and reported", true)
	f.editBinding(func(b *model.NodeGuardBinding) { b.Overrides = nil })
	confirmed("a rule was removed and not applied", false)
	f.applyFirewall()
	f.clock.advance(time.Minute)
	f.reportAll()
	f.cookies, f.csrf = loginSession(t, f.handler)
	confirmed("applied again", true)
	f.guards["node-a"].ManagedSHA = strings.Repeat("c", 64)
	f.clock.advance(time.Minute)
	f.reportAll()
	confirmed("the machine has another table", false)

	f.editBinding(func(b *model.NodeGuardBinding) { b.Managed = false })
	page, _ := f.page(pageNginx)
	if fw := page.Firewall; fw.Managed == nil || *fw.Managed || fw.Default != "" || fw.Listeners[0].Applies != "not_known" || fw.Listeners[0].Reason != "not_managed" {
		t.Errorf("a machine Lattice does not manage = %+v", fw)
	}
}

func TestAGateThatIsMissingIsStatedAndNotConfirmed(t *testing.T) {
	f := newPageFixture(t)
	f.guards["node-a"].ForeignTables = nil
	f.minutes(4)
	f.cookies, f.csrf = loginSession(t, f.handler)
	page, _ := f.page(pageSSH)
	if g := page.SSHGate; g.State != "ok" || g.ConfirmedAt != nil || !slices.Equal(g.Ports, []int{22}) {
		t.Errorf("gate = %+v", g)
	}
	if !slices.ContainsFunc(page.Incidents.Items, func(i incidentView) bool { return i.Kind == EventControlLost }) {
		t.Errorf("incidents = %+v", page.Incidents)
	}
	// Who may not read the gate is not told that this incident is about it.
	token := f.token([]string{"node:read", "monitor:read"})
	hidden, _ := f.pageAs(token, pageSSH)
	if slices.ContainsFunc(hidden.Incidents.Items, func(i incidentView) bool { return i.Kind == EventControlLost }) {
		t.Errorf("incidents without the scope of the gate = %+v", hidden.Incidents)
	}
}

func TestACertificateUseOutlivesAnAgentRestart(t *testing.T) {
	f := newPageFixture(t)
	before, _ := f.page(pageBark)
	for i := range f.certs["node-a"] {
		f.certs["node-a"][i].servedBy = nil
	}
	f.minutes(1)
	f.cookies, f.csrf = loginSession(t, f.handler)
	page, _ := f.page(pageBark)
	if c := page.Certificates; c.State != "ok" || len(c.Items) != 1 || c.Items[0].UsedBy != pageNginx || c.Items[0].WithinS != 21600 || !c.Items[0].At.Equal(before.Certificates.Items[0].At) {
		t.Errorf("after one report without a use = %+v, before %+v", c, before.Certificates)
	}
	f.minutes(2)
	f.cookies, f.csrf = loginSession(t, f.handler)
	if page, _ := f.page(pageBark); page.Certificates.Section != services.NotKnown("no_use_seen") {
		t.Errorf("after more of them = %+v", page.Certificates)
	}
}

func TestOldIDsLeadToThePage(t *testing.T) {
	f := newPageFixture(t)
	if _, err := f.store.RekeyNode("node-a", "node-new"); err != nil {
		t.Fatal(err)
	}
	f.tokens["node-new"] = f.tokens["node-a"]
	page, _ := f.page(pageBark) // signed, so the ledger knows it before the first report
	if want := strings.Replace(pageBark, "node-a", "node-new", 1); page.Service.ID != want || page.Machine.NodeID != "node-new" {
		t.Errorf("the old id leads to %s on %s", page.Service.ID, page.Machine.NodeID)
	}
}

// The page says about each service what the routes for the same things say.
func TestThePageAgreesWithTheOtherRoutes(t *testing.T) {
	f := newPageFixture(t)
	get := func(path string, into any) {
		t.Helper()
		f.get(path, into)
	}
	var list struct {
		Services []json.RawMessage   `json:"services"`
		Coverage []services.Coverage `json:"coverage"`
		Totals   services.Totals     `json:"totals"`
	}
	get("/api/services?system=1&node_id=node-a", &list)
	var index struct {
		Services []services.IndexEntry `json:"services"`
	}
	get("/api/services/index", &index)
	var reality guardRealityDetailResponse
	get("/api/netguard/reality?node_id=node-a", &reality)
	var guard struct {
		Nodes []nodeGuardView `json:"nodes"`
	}
	get("/api/netguard/nodes", &guard)
	var monitors []monitorView
	get("/api/monitors", &monitors)
	var incidents incidentListResponse
	get("/api/incidents?state=open,acknowledged", &incidents)
	var machines []machineView
	get("/api/machines", &machines)
	var edges struct {
		Edges []struct {
			From  string            `json:"from"`
			Rel   string            `json:"rel"`
			To    string            `json:"to"`
			Attrs map[string]string `json:"attrs"`
		} `json:"edges"`
	}
	get("/api/graph/edges", &edges)

	ids := []string{}
	for _, raw := range list.Services {
		var row services.Service
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, row.ID)
		page, answer := f.page(row.ID)
		var got struct {
			Service json.RawMessage `json:"service"`
		}
		if err := json.Unmarshal(answer, &got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Service, raw) {
			t.Errorf("%s: the page has the row\n%s\nand the list\n%s", row.ID, got.Service, raw)
		}
		if !reflect.DeepEqual(page.Coverage, list.Coverage) {
			t.Errorf("%s: coverage %+v, want %+v", row.ID, page.Coverage, list.Coverage)
		}
		if page.Machine.Services == nil || *page.Machine.Services != list.Totals.Services {
			t.Errorf("%s: services of the machine %v, want %d", row.ID, page.Machine.Services, list.Totals.Services)
		}
		if i := slices.IndexFunc(index.Services, func(e services.IndexEntry) bool { return e.ID == row.ID }); i < 0 {
			t.Errorf("%s is not in the index", row.ID)
		} else if e := index.Services[i]; e.Title != row.Title || e.Name != row.Name || e.Health != row.Health || !slices.Equal(e.Ports, row.Ports) || e.System != row.System {
			t.Errorf("index entry %+v of %+v", e, row)
		}

		var fronts, targets, served []string
		for _, e := range edges.Edges {
			switch {
			case e.Rel == "secured_by" && e.From == row.ID:
				served = append(served, e.To)
			case e.Rel != "proxies_to" && e.Rel != "forwards_to":
			case e.To == row.ID:
				fronts = append(fronts, e.From+" "+e.Attrs["listen"]+" "+e.Attrs["server_name"]+" "+e.Attrs["target_port"])
			case e.From == row.ID:
				targets = append(targets, e.To+" "+e.Attrs["target_port"])
			}
		}
		var pageFronts, pageTargets, pageServed []string
		for _, p := range page.ReachedBy.Paths {
			if n := len(p.Hops); p.Hops[n-2].Kind == "service" {
				pageFronts = append(pageFronts, fmt.Sprintf("%s %s %s %d", p.Hops[n-2].ID, p.Hops[n-2].Listen, p.Name, p.Hops[n-1].Port))
			}
		}
		for _, h := range page.Reaches.Items {
			if h.Kind == "service" {
				pageTargets = append(pageTargets, fmt.Sprintf("%s %d", h.ID, h.Port))
			}
		}
		for _, c := range page.Certificates.Items {
			if c.UsedBy == row.ID {
				pageServed = append(pageServed, c.ID)
			}
		}
		for what, pair := range map[string][2][]string{"fronts": {pageFronts, fronts}, "targets": {pageTargets, targets}, "certificates": {pageServed, served}} {
			slices.Sort(pair[0])
			slices.Sort(pair[1])
			if !slices.Equal(pair[0], pair[1]) {
				t.Errorf("%s: %s %q, the graph has %q", row.ID, what, pair[0], pair[1])
			}
		}

		stated := map[string]model.GuardRule{}
		for _, n := range guard.Nodes {
			for _, r := range n.Binding.Overrides {
				stated[r.ID] = r
			}
			for _, g := range n.Groups {
				for _, r := range g.Rules {
					stated[r.ID] = r
				}
			}
		}
		for _, l := range page.Firewall.Listeners {
			parsed, _ := services.ParseListener(l.Listen)
			want := []string{}
			for id, r := range stated {
				if l.Applies == "yes" && !r.Disabled && r.Protocol == parsed.Proto && r.Ports[0].From <= parsed.Last && parsed.First <= r.Ports[0].To {
					want = append(want, id+" "+r.Action)
				}
			}
			got := []string{}
			for _, r := range l.Rules {
				got = append(got, r.ID+" "+r.Action)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s: rules of %s %q, want %q", row.ID, l.Listen, got, want)
			}
		}
		if at := page.Firewall.ConfirmedAt; at != nil && !at.Equal(reality.Node.Reality.CollectedAt) {
			t.Errorf("%s: confirmed at %s, the report is from %s", row.ID, at, reality.Node.Reality.CollectedAt)
		}
		gated := []int{}
		for _, port := range reality.Node.KnockGatedPorts {
			if slices.ContainsFunc(row.Ports, func(raw string) bool { return strings.HasSuffix(raw, fmt.Sprintf(":%d", port)) }) {
				gated = append(gated, port)
			}
		}
		if !slices.Equal(append([]int{}, page.SSHGate.Ports...), gated) {
			t.Errorf("%s: gated ports %v, want %v", row.ID, page.SSHGate.Ports, gated)
		}

		for _, c := range page.Checks.Items {
			i := slices.IndexFunc(monitors, func(m monitorView) bool { return m.ID == c.ID })
			if i < 0 || monitors[i].Target != c.Target || monitors[i].Type != c.Type || monitors[i].Name != c.Name {
				t.Errorf("%s: check %+v", row.ID, c)
				continue
			}
			up := !slices.ContainsFunc(monitors[i].Latest, func(l monitorLatestView) bool { return !l.Success })
			if (c.Up == nil) != (len(monitors[i].Latest) == 0) || c.Up != nil && *c.Up != up {
				t.Errorf("%s: check %s is up %v, latest %+v", row.ID, c.ID, c.Up, monitors[i].Latest)
			}
		}
		for _, inc := range page.Incidents.Items {
			if !slices.ContainsFunc(incidents.Incidents, func(other incidentView) bool {
				return bytes.Equal(mustJSON(t, other), mustJSON(t, inc))
			}) {
				t.Errorf("%s: incident %+v is not in /api/incidents", row.ID, inc)
			}
		}
		i := slices.IndexFunc(machines, func(m machineView) bool { return m.NodeID == "node-a" })
		if m := machines[i]; page.Machine.Cost.MonthlyCents != m.PriceCents/12 || page.Machine.Cost.Currency != m.Currency ||
			page.Machine.Cost.NextRenewal != m.NextRenewal.Format(time.DateOnly) || page.Machine.Online != m.Online {
			t.Errorf("%s: machine %+v, inventory %+v", row.ID, page.Machine, m)
		}
	}
	for _, id := range pageServices {
		if !slices.Contains(ids, id) {
			t.Errorf("the list has no %s, so nothing was compared", id)
		}
	}
}

func TestCheckEndpoint(t *testing.T) {
	for _, tc := range []struct{ kind, target, want string }{
		{model.MonitorTypeHTTP, "https://push.example.org/ping", "tcp push.example.org 443"},
		{model.MonitorTypeHTTP, "http://[2001:db8::1]:8080/", "tcp 2001:db8::1 8080"},
		{model.MonitorTypeTCP, "203.0.113.10:22", "tcp 203.0.113.10 22"},
		{model.MonitorTypeTLS, "push.example.org:443", "tcp push.example.org 443"},
		{model.MonitorTypeDNS, "udp://dns.example.org", "udp dns.example.org 53"},
		{model.MonitorTypeDNS, "https://dns.example.org/dns-query", "tcp dns.example.org 443"},
		{model.MonitorTypeICMP, "203.0.113.10", ""},
		{model.MonitorTypeTCP, "203.0.113.10", ""},
	} {
		got := ""
		if proto, host, port, ok := checkEndpoint(model.Monitor{Type: tc.kind, Target: tc.target}); ok {
			got = fmt.Sprint(proto, " ", host, " ", port)
		}
		if got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.kind, tc.target, got, tc.want)
		}
	}
}
