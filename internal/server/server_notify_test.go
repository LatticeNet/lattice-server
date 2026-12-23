package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/notify"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestNotifyRuleCRUD(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	create := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"web","kind":"webhook","config":{"url":"https://example.com/hook"}}`, cookies, csrf)
	defer create.Body.Close()
	if create.StatusCode != http.StatusOK {
		t.Fatalf("create channel failed: %d", create.StatusCode)
	}
	var channel struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(create.Body).Decode(&channel); err != nil {
		t.Fatal(err)
	}
	createRule := doJSON(t, handler, http.MethodPost, "/api/notify/rules",
		`{"name":"monitor-down","event_types":["monitor.down"],"channel_ids":["`+channel.ID+`"],"title_template":"[{{event_type}}] {{title}}","body_template":"{{body}}"}`, cookies, csrf)
	defer createRule.Body.Close()
	if createRule.StatusCode != http.StatusOK {
		t.Fatalf("create rule failed: %d", createRule.StatusCode)
	}
	list := doJSON(t, handler, http.MethodGet, "/api/notify/rules", "", cookies, "")
	defer list.Body.Close()
	buf := new(bytes.Buffer)
	buf.ReadFrom(list.Body)
	if !bytes.Contains(buf.Bytes(), []byte("monitor.down")) || !bytes.Contains(buf.Bytes(), []byte(channel.ID)) {
		t.Fatalf("rule list missing event/channel: %s", buf.String())
	}
}

func TestNotifyRulesRouteMatchingEvents(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyChannel(model.NotifyChannel{ID: "ch-monitor", Name: "Monitor", Kind: "webhook", Config: map[string]string{"url": "https://example.com/monitor"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyChannel(model.NotifyChannel{ID: "ch-ssh", Name: "SSH", Kind: "webhook", Config: map[string]string{"url": "https://example.com/ssh"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyRule(model.NotifyRule{ID: "rule-monitor", Name: "Monitor", EventTypes: []string{"monitor.down"}, ChannelIDs: []string{"ch-monitor"}, TitleTemplate: "[{{event_type}}] {{title}}", BodyTemplate: "Body: {{body}}", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyRule(model.NotifyRule{ID: "rule-ssh", Name: "SSH", EventTypes: []string{"ssh.login"}, ChannelIDs: []string{"ch-ssh"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	targets := srv.planNotifyTargets("monitor.down", "Monitor down", "failed", st.EnabledNotifyChannels(), st.EnabledNotifyRules(), "", false)
	if len(targets) != 1 || targets[0].channel.ID != "ch-monitor" {
		t.Fatalf("expected one routed monitor delivery, got %+v", targets)
	}
	if targets[0].message.Title != "[monitor.down] Monitor down" || targets[0].message.Body != "Body: failed" {
		t.Fatalf("template not applied: %+v", targets[0].message)
	}
}

func TestNotifyRulesFallbackBroadcastWhenNoRules(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyChannel(model.NotifyChannel{ID: "ch-a", Name: "A", Kind: "webhook", Config: map[string]string{"url": "https://example.com/a"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotifyChannel(model.NotifyChannel{ID: "ch-b", Name: "B", Kind: "webhook", Config: map[string]string{"url": "https://example.com/b"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	targets := srv.planNotifyTargets("generic", "title", "body", st.EnabledNotifyChannels(), st.EnabledNotifyRules(), "", false)
	if len(targets) != 2 {
		t.Fatalf("expected broadcast delivery to two channels, got %+v", targets)
	}
}

func TestNotifyChannelCRUDHidesSecret(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	create := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"tg","kind":"telegram","config":{"token":"SECRET-TOKEN","chat_id":"123"}}`, cookies, csrf)
	defer create.Body.Close()
	if create.StatusCode != http.StatusOK {
		t.Fatalf("create failed: %d", create.StatusCode)
	}
	list := doJSON(t, handler, http.MethodGet, "/api/notify/channels", "", cookies, "")
	defer list.Body.Close()
	buf := new(bytes.Buffer)
	buf.ReadFrom(list.Body)
	if bytes.Contains(buf.Bytes(), []byte("SECRET-TOKEN")) {
		t.Fatalf("channel list leaked secret: %s", buf.String())
	}
	if !bytes.Contains(buf.Bytes(), []byte("config_keys")) || !bytes.Contains(buf.Bytes(), []byte("chat_id")) {
		t.Fatalf("expected config_keys with key names: %s", buf.String())
	}
}

func TestNotifyChannelUpdateKeepsID(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	create := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"web","kind":"webhook","config":{"url":"https://example.com/one"}}`, cookies, csrf)
	defer create.Body.Close()
	if create.StatusCode != http.StatusOK {
		t.Fatalf("create failed: %d", create.StatusCode)
	}
	var channel struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(create.Body).Decode(&channel); err != nil {
		t.Fatal(err)
	}
	update := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"id":"`+channel.ID+`","name":"web-updated","kind":"webhook","config":{"url":"https://example.com/two"}}`, cookies, csrf)
	defer update.Body.Close()
	if update.StatusCode != http.StatusOK {
		t.Fatalf("update failed: %d", update.StatusCode)
	}
	list := doJSON(t, handler, http.MethodGet, "/api/notify/channels", "", cookies, "")
	defer list.Body.Close()
	var channels []notifyChannelView
	if err := json.NewDecoder(list.Body).Decode(&channels); err != nil {
		t.Fatal(err)
	}
	if len(channels) != 1 || channels[0].ID != channel.ID || channels[0].Name != "web-updated" {
		t.Fatalf("channel update created duplicate or lost id: %+v", channels)
	}
}

func TestNotifyChannelRejectsBadConfig(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	// telegram without token/chat must be rejected by eager construction.
	res := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"bad","kind":"telegram","config":{}}`, cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad telegram config, got %d", res.StatusCode)
	}
}

// captureNotify swaps emitNotify for a synchronous recorder.
type captureNotify struct {
	mu     sync.Mutex
	titles []string
	bodies []string
}

func (c *captureNotify) hook() func(string, string) {
	return func(title, body string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.titles = append(c.titles, title)
		c.bodies = append(c.bodies, body)
	}
}

func TestAgentEventSSHLogin(t *testing.T) {
	srv, handler, st := newDDNSServer(t)
	cap := &captureNotify{}
	srv.emitNotify = cap.hook()
	cookies, csrf := loginSession(t, handler)
	nodeID, nodeToken := enrollNode(t, handler, cookies, csrf)
	body := `{"node_id":"` + nodeID + `","kind":"ssh_login","user":"alice","address":"203.0.113.5","method":"publickey"}`
	rec := doAgentRaw(t, handler, http.MethodPost, "/api/agent/event", body, nodeToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("event ingest failed: %d", rec.Code)
	}
	assertRecorderAuditCorrelation(t, st, rec, "ssh.login", "")
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.titles) != 1 || cap.titles[0] != "🔐 SSH login" {
		t.Fatalf("expected SSH login alert, got %v", cap.titles)
	}
	// confirm it was audited
	audit := doJSON(t, handler, http.MethodGet, "/api/audit", "", cookies, "")
	defer audit.Body.Close()
	abuf := new(bytes.Buffer)
	abuf.ReadFrom(audit.Body)
	if !bytes.Contains(abuf.Bytes(), []byte("ssh.login")) {
		t.Fatalf("expected ssh.login audit event")
	}
	_ = httptest.NewRecorder
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestBuildChannelBarkLevelAndGroup(t *testing.T) {
	ch, err := buildChannel("bark", map[string]string{"base_url": "https://bark.example", "key": "k"})
	if err != nil {
		t.Fatal(err)
	}
	if b := ch.(notify.Bark); b.Level != "" || b.Group != "" {
		t.Fatalf("level and group must stay optional (defaults applied at send), got %+v", b)
	}
	ch, err = buildChannel("bark", map[string]string{"base_url": "https://bark.example", "key": "k", "level": "critical", "group": "ops", "url": "https://lattice.example"})
	if err != nil {
		t.Fatal(err)
	}
	if b := ch.(notify.Bark); b.Level != "critical" || b.Group != "ops" || b.URL != "https://lattice.example" {
		t.Fatalf("optional fields not carried into the channel: %+v", b)
	}
	if _, err := buildChannel("bark", map[string]string{"base_url": "https://bark.example", "key": "k", "level": "loud"}); err == nil {
		t.Fatal("expected unknown bark level to be rejected")
	}
}

func TestNotifyChannelBarkRejectsUnknownLevel(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	res := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"phone","kind":"bark","config":{"base_url":"https://bark.example","key":"k","level":"loud"}}`, cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown bark level, got %d", res.StatusCode)
	}
	ok := doJSON(t, handler, http.MethodPost, "/api/notify/channels",
		`{"name":"phone","kind":"bark","config":{"base_url":"https://bark.example","key":"k"}}`, cookies, csrf)
	defer ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("bark channel without level/group must still be accepted, got %d", ok.StatusCode)
	}
}
