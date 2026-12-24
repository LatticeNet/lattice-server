package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ddns"
	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const publishBody = `{"service_id":"service:node_a1/systemd/web.service","hostname":"app.example.org","front":"nginx","access_mode":"public","health_path":"/up"}`

// publishFixture is the fleet behind a Cloudflare that notes who asks what.
type publishFixture struct {
	*deployFixture
	fake *cffake.Server

	mu     sync.Mutex
	asked  map[string][]string // methods by token
	broken bool                // every write is refused
}

func newPublishFixture(t *testing.T) *publishFixture {
	t.Helper()
	f := &publishFixture{deployFixture: newDeployFixture(t), fake: cffake.New(t, "example.org"), asked: map[string][]string{}}
	tap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.asked[token] = append(f.asked[token], r.Method)
		broken := f.broken && r.Method != http.MethodGet
		f.mu.Unlock()
		if broken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
			return
		}
		f.fake.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(tap.Close)
	f.srv.ddnsProvider = func(p model.DDNSProfile) (ddns.Provider, error) {
		provider, err := ddns.NewProvider(p, tap.Client())
		if cf, ok := provider.(*ddns.Cloudflare); ok {
			cf.BaseURL = tap.URL
		}
		return provider, err
	}
	// The import of names reads the same zones with its own token.
	file := filepath.Join(t.TempDir(), "cf-readonly.env")
	if err := os.WriteFile(file, []byte(namesToken+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	f.srv.names = f.srv.newNames(NamesOptions{TokenFile: file, DataDir: t.TempDir(), API: tap.URL})
	f.srv.names.Step(t.Context())
	return f
}

func (f *publishFixture) writer(nodeID string) {
	f.t.Helper()
	if err := f.store.UpsertDDNSProfile(model.DDNSProfile{ID: "ddns-" + nodeID, Name: nodeID, NodeID: nodeID, Provider: model.DDNSProviderCloudflare, Domains: []string{"n.example.org"}, CFAPIToken: "write-token"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *publishFixture) name() store.PublishedName {
	return f.store.ServiceLedger().Published["app.example.org"]
}

func TestAServiceIsPublishedOnceItsFrontWorks(t *testing.T) {
	f := newPublishFixture(t)
	f.writer("node_a1")
	p := f.propose(f.automation([]string{"node:read", "service:write", "ddns:admin"}, "node_a1"), "publish", publishBody)
	for _, line := range []string{"origin: http://127.0.0.1:7001\n", "dns_mode: cloudflare_auto\n", "+++ /etc/nginx/conf.d/lattice-pub-app.example.org.conf\n", `"content": "203.0.113.10"`, "Everyone who has the name reaches the service."} {
		if !strings.Contains(p.Approval.Plan, line) {
			t.Errorf("the plan lacks %q:\n%s", line, p.Approval.Plan)
		}
	}
	f.refused("another plan meanwhile", "", "/api/services/publish", publishBody, http.StatusConflict, apiErrorProposalOpen)
	task := f.approve(p)
	if n := len(f.fake.Writes()); n != 0 || f.name().Live != nil {
		t.Fatalf("%d writes before the front works, %+v", n, f.name())
	}
	f.finish("node_a1", task, 0, "", "")
	f.approval(p.ApprovalID, model.ApprovalApplied)
	records := f.fake.Find("app.example.org", "")
	name := f.name()
	if len(records) != 1 || records[0].Type != "A" || records[0].Content != "203.0.113.10" || !records[0].Proxied || records[0].Comment != "Managed by Lattice publish "+name.Live.ID {
		t.Errorf("records = %+v", records)
	}
	if name.RecordID != records[0].ID || name.DNSStatus != store.DNSActive || name.Pending != nil || name.NodeID != "node_a1" || name.Service != "systemd/web.service" {
		t.Errorf("name = %+v", name)
	}
	mon, ok := f.store.Monitor(name.MonitorID)
	if !ok || mon.Type != model.MonitorTypeHTTP || mon.Target != "https://app.example.org/up" || !mon.Enabled || !slices.Equal(mon.NodeIDs, []string{"node_a1"}) {
		t.Errorf("check = %+v", mon)
	}
	if d := f.store.ServiceLedger().Declarations[a1WebKey]; d.State != store.ServiceDeclared || d.SignedBy == "" {
		t.Errorf("declaration = %+v", d)
	}

	// Again, with another access mode: the same record and the same check.
	p = f.propose("", "publish", strings.Replace(publishBody, `"public"`, `"bearer_header","bearer_secret_ref":"app"`, 1))
	if !strings.Contains(p.Approval.Plan, "bearer_secret: /etc/lattice/secrets/app on the node\n") {
		t.Errorf("plan:\n%s", p.Approval.Plan)
	}
	f.finish("node_a1", f.approve(p), 0, "", "")
	f.approval(p.ApprovalID, model.ApprovalApplied)
	if again := f.name(); again.RecordID != name.RecordID || again.MonitorID != name.MonitorID || len(f.fake.Find("app.example.org", "")) != 1 {
		t.Errorf("name = %+v", again)
	}
	if mon, _ := f.store.Monitor(name.MonitorID); mon.ExpectStatus != "401,403" {
		t.Errorf("a check without the token expects %s", mon.ExpectStatus)
	}

	// The operator changes the record at Cloudflare. It is theirs from then on.
	other := "198.51.100.1"
	writer, _ := f.srv.dnsWriter("ddns-node_a1", "node_a1")
	changed := *name.Record
	changed.Content = other
	live := f.name()
	if _, err := writer.UpsertOwnedRecord(t.Context(), *dnsRecord("", changed), ownRecord(live)); err != nil {
		t.Fatal(err)
	}
	f.refused("a changed record", "", "/api/services/publish", publishBody, http.StatusConflict, apiErrorForeignRecord)
	f.refused("the name for another service", "", "/api/services/publish", strings.Replace(publishBody, "web.service", `two.service","origin":"127.0.0.1:7002`, 1), http.StatusConflict, apiErrorHostnameTaken)
	if got := f.fake.Find("app.example.org", ""); got[0].Content != other {
		t.Errorf("record = %+v", got)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if reads := f.asked[namesToken]; len(reads) == 0 || slices.ContainsFunc(reads, func(m string) bool { return m != http.MethodGet }) {
		t.Errorf("the token that only reads was used for %v", reads)
	}
	if !slices.Contains(f.asked["write-token"], http.MethodPost) {
		t.Errorf("the token that writes was used for %v", f.asked["write-token"])
	}
}

func TestAForeignRecordStopsAPublication(t *testing.T) {
	f := newPublishFixture(t)
	f.writer("node_a1")
	p := f.propose("", "publish", publishBody)
	f.fake.Seed(cffake.Record{Type: "TXT", Name: "app.example.org", Content: "mine"})
	f.refused("approving over a new record", "", "/api/network/approvals/approve", approveBody(p), http.StatusConflict, apiErrorForeignRecord)
	f.approval(p.ApprovalID, model.ApprovalPending)
	if n := len(f.fake.Writes()) + len(f.lease("node_a1")); n != 0 {
		t.Errorf("%d writes and orders", n)
	}
	f.refused("proposing over it", "", "/api/services/publish", strings.Replace(publishBody, "app.", "app.", 1), http.StatusConflict, apiErrorProposalOpen)
	if status, _ := f.ask("", http.MethodPost, "/api/network/approvals/reject", `{"approval_id":"`+p.ApprovalID+`"}`, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	f.refused("proposing over it", "", "/api/services/publish", publishBody, http.StatusConflict, apiErrorForeignRecord)
}

func TestARefusedRecordClosesTheFront(t *testing.T) {
	f := newPublishFixture(t)
	f.writer("node_a1")
	p := f.propose("", "publish", publishBody)
	task := f.approve(p)
	f.mu.Lock()
	f.broken = true
	f.mu.Unlock()
	f.finish("node_a1", task, 0, "", "")
	if a := f.approval(p.ApprovalID, model.ApprovalRejected); !strings.Contains(a.Reason, "Authentication error") || !strings.Contains(a.Reason, "front is closed") {
		t.Errorf("reason %q", a.Reason)
	}
	closing := f.lease("node_a1")
	if len(closing) != 1 || !strings.Contains(closing[0].Script, "lattice-unpublish") || !strings.Contains(closing[0].Script, "lattice-pub-app.example.org.conf") {
		t.Fatalf("orders = %+v", closing)
	}
	f.finish("node_a1", closing[0], 0, "", "")
	if n := f.name(); n.Live != nil || n.Pending != nil || len(f.store.Monitors()) != 0 || len(f.store.ServiceLedger().Declarations) != 0 {
		t.Errorf("name = %+v", n)
	}
}

func TestAFrontThatFailsPublishesNothing(t *testing.T) {
	f := newPublishFixture(t)
	f.writer("node_a1")
	p := f.propose("", "publish", publishBody)
	f.finish("node_a1", f.approve(p), 1, "", "the check through the front does not pass")
	f.approval(p.ApprovalID, model.ApprovalRejected)
	if _, there := f.store.ServiceLedger().Published["app.example.org"]; there || len(f.fake.Writes()) != 0 || len(f.lease("node_a1")) != 0 {
		t.Errorf("name = %+v, writes %v", f.name(), f.fake.Writes())
	}
}

func TestWithoutAWriterTheRecordIsShown(t *testing.T) {
	f := newPublishFixture(t)
	f.writer("node_b2") // the token of another node is none of this one
	f.refused("the profile of another node", "", "/api/services/publish", strings.Replace(publishBody, `"front"`, `"ddns_profile_id":"ddns-node_b2","front"`, 1), http.StatusBadRequest, model.APIErrorBadRequest)
	p := f.propose("", "publish", publishBody)
	for _, line := range []string{"dns_mode: manual_diff\n", "Create this record at Cloudflare yourself", `"type": "A"`, `"name": "app.example.org"`, `"proxied": true`, `"ttl": 1`, `"comment": "Managed by Lattice publish pub_`} {
		if !strings.Contains(p.Approval.Plan, line) {
			t.Errorf("the plan lacks %q:\n%s", line, p.Approval.Plan)
		}
	}
	f.finish("node_a1", f.approve(p), 0, "", "")
	f.approval(p.ApprovalID, model.ApprovalApplied)
	if n := f.name(); n.DNSStatus != store.DNSManualPending || n.Live == nil || n.RecordID != "" || len(f.fake.Writes()) != 0 {
		t.Errorf("name = %+v", n)
	}
	if _, declared := f.store.ServiceLedger().Declarations[a1WebKey]; !declared {
		t.Error("the service is not declared")
	}
}

func TestATunnelTakesARuleForTheName(t *testing.T) {
	f := newPublishFixture(t)
	body := strings.Replace(publishBody, "nginx", "cloudflared", 1)
	f.refused("without a tunnel", "", "/api/services/publish", body, http.StatusConflict, apiErrorNodeNotEligible)
	if err := f.store.UpsertTunnel(model.TunnelProfile{ID: "tun_1", Name: "home", NodeID: "node_a1", TunnelID: homeTunnel, Ingress: []model.TunnelIngress{{Hostname: "old.example.org", Service: "http://127.0.0.1:1"}}}); err != nil {
		t.Fatal(err)
	}
	f.writer("node_a1")
	p := f.propose("", "publish", body)
	if !strings.Contains(p.Approval.Plan, homeTunnel+".cfargotunnel.com") || strings.Contains(p.Approval.Plan, "old.example.org") {
		t.Errorf("plan:\n%s", p.Approval.Plan)
	}
	task := f.approve(p)
	if !strings.Contains(task.Script, "  - hostname: old.example.org\n") || !strings.Contains(task.Script, "  - hostname: app.example.org\n") {
		t.Errorf("script:\n%s", task.Script)
	}
	f.finish("node_a1", task, 0, "", "")
	tunnel, _ := f.store.Tunnel("tun_1")
	if len(tunnel.Ingress) != 2 || tunnel.Ingress[1] != (model.TunnelIngress{Hostname: "app.example.org", Service: "http://127.0.0.1:7001"}) {
		t.Errorf("rules = %+v", tunnel.Ingress)
	}
	if got := f.fake.Find("app.example.org", "CNAME"); len(got) != 1 || !got[0].Proxied {
		t.Errorf("records = %+v", got)
	}
}

func TestWhatCannotBePublished(t *testing.T) {
	f := newPublishFixture(t)
	change := func(from, to string) string { return strings.Replace(publishBody, from, to, 1) }
	f.refused("passkey_session", "", "/api/services/publish", change(`"public"`, `"passkey_session"`), http.StatusBadRequest, apiErrorAccessPolicy)
	f.refused("a name that is none", "", "/api/services/publish", change("app.example.org", "app; evil"), http.StatusBadRequest, model.APIErrorBadRequest)
	f.refused("a service with two ports", "", "/api/services/publish", change("web.service", "two.service"), http.StatusBadRequest, model.APIErrorBadRequest)
	f.refused("an unknown service", "", "/api/services/publish", change("web.service", "none.service"), http.StatusNotFound, model.APIErrorNotFound)
	f.refused("without a scope for DNS", f.automation([]string{"node:read", "service:write"}, "node_a1"), "/api/services/publish", publishBody, http.StatusForbidden, model.APIErrorCapabilityDenied)

	front := listening("nginx.service", "tcp/0.0.0.0:443")
	front.forwards = forwardRules(forwardRule("app.example.org", "443", "127.0.0.1:7001"))
	f.report("node_a1", "units", listening("web.service", "tcp/127.0.0.1:7001"), front)
	f.refused("a name that nginx has", "", "/api/services/publish", publishBody, http.StatusConflict, apiErrorFrontConflict)

	f.host("node_a1", func(n *model.Node) { n.AgentFrozen = true })
	f.refused("a frozen node", "", "/api/services/publish", publishBody, http.StatusConflict, apiErrorNodeNotEligible)
}
