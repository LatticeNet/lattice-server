package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The identity every bind fixture serves, and its vless credential.
const (
	bindIdentityID   = "vu-bind"
	bindIdentityUUID = "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"
	bindIdentityFlow = "xtls-rprx-vision"
)

type bindEnv struct {
	*catalogueEnv
	identity VpnUser
	rows     []model.LineCatalogueRow
}

// bindFixture is the catalogue fixture (vless Reality lines) plus an
// identity bound to every line, with the identity's current credential
// applied on each, so an identity link would serve every line.
func bindFixture(t testing.TB, nodes, perNode int) *bindEnv {
	t.Helper()
	e := catalogueFixture(t, nodes, perNode)
	rows := e.read(t, "").Rows
	u := VpnUser{ID: bindIdentityID, Email: "bind@example.com", Name: "Bind", Enabled: true, CreatedAt: e.now, UpdatedAt: e.now,
		Credentials: []VpnCredential{{Protocol: "vless", UUID: bindIdentityUUID, Flow: bindIdentityFlow}}}
	for _, row := range rows {
		u.Bindings = append(u.Bindings, LineBinding{LineHashID: row.LineHashID, Enabled: true, AppliedCredentialSHA256: bindAppliedSHA(t, u, row.LineUUID)})
	}
	if err := e.srv.putVpnUser(u); err != nil {
		t.Fatal(err)
	}
	return &bindEnv{catalogueEnv: e, identity: u, rows: rows}
}

// bindAppliedSHA is the applied-credential hash a line-user plan records
// for the identity's vless credential on a line.
func bindAppliedSHA(t testing.TB, u VpnUser, lineUUID string) string {
	t.Helper()
	payload, err := lineUserCredential(u, "vless", userLineName(u.ID, lineUUID))
	if err != nil {
		t.Fatal(err)
	}
	sha, err := lineUserCredentialSHA(payload)
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

// placeholder draws a fresh placeholder for one field of one line.
func bindPlaceholder(t testing.TB, lineUUID, field string) string {
	t.Helper()
	p, err := model.NewPlanPlaceholder(lineUUID, field)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// bindNode is the node the plugin builds for a catalogue row: the vless
// Reality line as the URI parser reads its template, with a placeholder in
// the uuid. edit changes the node's fields before it is encoded; a nil value
// deletes a field.
func bindNode(t testing.TB, row model.LineCatalogueRow, placeholder string, edit map[string]any) model.SelectionPlanNode {
	t.Helper()
	fields := []struct {
		key   string
		value any
	}{
		{"name", row.NodeName + " " + row.Name}, {"type", "vless"}, {"server", row.Template.Host}, {"port", row.Template.Port},
		{"uuid", placeholder}, {"udp", true}, {"tls", true}, {"sni", "www.example.com"}, {"network", "tcp"},
		{"reality-opts", map[string]any{"public-key": "Zm9vYmFyYmF6", "short-id": "0a1b"}},
		{"client-fingerprint", "chrome"}, {"encryption", "none"}, {"packet-encoding", "xudp"},
		{"skip-cert-verify", false}, {"_h2", false}, {"line_uuid", row.LineUUID},
	}
	var b strings.Builder
	b.WriteByte('{')
	seen := map[string]bool{}
	write := func(key string, value any) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(key)
		v, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	for _, f := range fields {
		seen[f.key] = true
		value, edited := edit[f.key]
		if edited && value == nil {
			continue
		}
		if !edited {
			value = f.value
		}
		write(f.key, value)
	}
	for key, value := range edit {
		if !seen[key] && value != nil {
			write(key, value)
		}
	}
	b.WriteByte('}')
	return model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": placeholder}, Node: json.RawMessage(b.String())}
}

// bindNodesPlan is a typed-node plan of one node per row.
func bindNodesPlan(t testing.TB, rows []model.LineCatalogueRow) model.SelectionPlan {
	t.Helper()
	plan := model.SelectionPlan{Kind: model.SelectionPlanKindNodes}
	for _, row := range rows {
		plan.Nodes = append(plan.Nodes, bindNode(t, row, bindPlaceholder(t, row.LineUUID, "uuid"), nil))
	}
	return plan
}

// selection is the snapshot selection of every fixture row.
func (e *bindEnv) selection() map[string]bool {
	out := make(map[string]bool, len(e.rows))
	for _, row := range e.rows {
		out[row.LineUUID] = true
	}
	return out
}

// bindRun builds a fresh catalogue, round-trips the plan through the SDK's
// strict codec the way a render reply arrives, and binds it. A nil selected
// is the selection of every fixture row.
func (e *bindEnv) bindRun(t testing.TB, plan model.SelectionPlan, selected map[string]bool) substoreBindResult {
	t.Helper()
	return e.bindRunWith(t, plan, selected, nil)
}

// bindRunWith is bindRun with edit applied to the fresh catalogue before the
// bind, for a line state the catalogue fixture cannot report, such as a
// committed chain root. The build is the test's own, so editing it touches
// nothing the server holds.
func (e *bindEnv) bindRunWith(t testing.TB, plan model.SelectionPlan, selected map[string]bool, edit func(*lineCatalogue)) substoreBindResult {
	t.Helper()
	if selected == nil {
		selected = e.selection()
	}
	raw, err := model.EncodeSelectionPlan(plan)
	if err != nil {
		t.Fatalf("plan does not encode: %v", err)
	}
	decoded, err := model.DecodeSelectionPlan(raw)
	if err != nil {
		t.Fatalf("plan does not decode: %v", err)
	}
	catalogue, err := e.srv.buildLineCatalogue("")
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(catalogue)
	}
	u, ok := e.srv.getVpnUser(bindIdentityID)
	if !ok {
		t.Fatal("bind identity missing")
	}
	return substoreBindPlan(decoded, u, catalogue, substoreBindInputs{selected: selected})
}

// reasons maps each excluded plan index to its reason.
func (r substoreBindResult) reasons() map[int]string {
	out := map[int]string{}
	for _, x := range r.Excluded {
		out[x.Index] = x.Reason
	}
	return out
}

func TestSubstoreBindBindsTheIdentityIntoEveryValidatedNode(t *testing.T) {
	e := bindFixture(t, 2, 2)
	plan := bindNodesPlan(t, e.rows)
	result := e.bindRun(t, plan, nil)
	if result.Refused != "" || len(result.Excluded) != 0 || len(result.Entries) != len(e.rows) || len(result.nodes) != len(e.rows) {
		t.Fatalf("a valid plan: refused %q, excluded %+v, %d entries, %d nodes", result.Refused, result.Excluded, len(result.Entries), len(result.nodes))
	}
	for i, node := range result.nodes {
		obj, err := parseSubstoreNodeObject(node)
		if err != nil {
			t.Fatal(err)
		}
		if uuid, _ := obj.string("uuid"); uuid != bindIdentityUUID {
			t.Fatalf("node %d carries uuid %q, want the identity's", i, uuid)
		}
		if flow, _ := obj.string("flow"); flow != bindIdentityFlow {
			t.Fatalf("node %d carries flow %q, want the identity's", i, flow)
		}
		if strings.Contains(string(node), model.PlanPlaceholderPrefix) {
			t.Fatalf("node %d still carries a placeholder: %s", i, node)
		}
		// The bound node keeps the plugin's field order: name first, the
		// flow the binder added last.
		if obj.keys[0] != "name" || obj.keys[len(obj.keys)-1] != "flow" {
			t.Fatalf("node %d field order %v", i, obj.keys)
		}
	}
	// The preview half carries no credential.
	preview, _ := json.Marshal(struct {
		E []substoreBindEntry
		X []substoreBindExclusion
	}{result.Entries, result.Excluded})
	if carriesCredential(string(preview), bindIdentityUUID) {
		t.Fatalf("the preview entries carry the identity's credential: %s", preview)
	}
	if entry := result.Entries[0]; entry.LineUUID != e.rows[0].LineUUID || entry.Clone != 1 || entry.Port != e.rows[0].Template.Port ||
		entry.Label != "Node 000 vless-20000" || entry.Protocol != "vless" {
		t.Fatalf("entry = %+v", entry)
	}
	// An entry's digest leaves the credential out, so a fresh placeholder
	// draw of the same plan digests the same, and an entry that dials
	// differently does not.
	again := e.bindRun(t, bindNodesPlan(t, e.rows), nil)
	for i := range result.Entries {
		if result.Entries[i].Digest == "" || result.Entries[i].Digest != again.Entries[i].Digest {
			t.Fatalf("entry %d digests %q then %q", i, result.Entries[i].Digest, again.Entries[i].Digest)
		}
	}
	moved := bindNodesPlan(t, e.rows)
	moved.Nodes[0] = bindNode(t, e.rows[0], moved.Nodes[0].Placeholders["uuid"], map[string]any{"client-fingerprint": "safari"})
	if e.bindRun(t, moved, nil).Entries[0].Digest == result.Entries[0].Digest {
		t.Fatal("an entry with another fingerprint has the same digest")
	}
}

// Check 3: a node whose server is outside the line's allowed set is excluded
// with plan_rejected:server, so a script cannot move a line to its own host.
func TestSubstoreBindRejectsAServerOutsideTheLinesAllowedSet(t *testing.T) {
	e := bindFixture(t, 3, 1)
	for name, server := range map[string]string{
		"a name it controls":       "relay.attacker.example",
		"another node's address":   catalogueNodeIP(2),
		"an address nobody listed": "198.51.100.200",
	} {
		plan := model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{
			bindNode(t, e.rows[0], bindPlaceholder(t, e.rows[0].LineUUID, "uuid"), map[string]any{"server": server}),
			bindNode(t, e.rows[1], bindPlaceholder(t, e.rows[1].LineUUID, "uuid"), nil),
		}}
		result := e.bindRun(t, plan, nil)
		if got := result.reasons()[0]; got != "plan_rejected:server" {
			t.Fatalf("%s: node 0 reason %q, want plan_rejected:server", name, got)
		}
		if len(result.nodes) != 1 {
			t.Fatalf("%s: the honest node must still bind: %d nodes", name, len(result.nodes))
		}
		obj, err := parseSubstoreNodeObject(result.nodes[0])
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := obj.string("server"); got != e.rows[1].Template.Host {
			t.Fatalf("%s: the bound node dials %q", name, got)
		}
	}
	port := bindNode(t, e.rows[0], bindPlaceholder(t, e.rows[0].LineUUID, "uuid"), map[string]any{"port": e.rows[0].Template.Port + 1})
	if got := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{port}}, nil).reasons()[0]; got != "plan_rejected:port" {
		t.Fatalf("a moved port: %q", got)
	}
}

// The allowed set is the template host, the provider edge, a verified DDNS
// name and the catalogue's addresses; an unverified name is not in it.
func TestSubstoreBindServerAllowedSet(t *testing.T) {
	tmpl := store.LineClientTemplate{Host: "203.0.114.7", Port: 443}
	row := model.LineCatalogueRow{ProviderEdge: "edge.provider.example", Addresses: []string{"203.0.114.7", "2001:db9::7"},
		DDNSNames: []model.LineCatalogueDDNSName{{Name: "node.ddns.example", Verified: true}, {Name: "stale.ddns.example"}}}
	for server, want := range map[string]bool{
		"203.0.114.7": true, "edge.provider.example": true, "EDGE.provider.example": true, "node.ddns.example": true,
		"[2001:db9::7]": true, "2001:db9:0::7": true,
		"stale.ddns.example": false, "203.0.114.8": false, "": false, "attacker.example": false,
	} {
		if got := substoreBindServerAllowed(server, tmpl, row, nil); got != want {
			t.Fatalf("server %q allowed = %v, want %v", server, got, want)
		}
	}
	named := store.LineClientTemplate{Host: "line.example", Port: 443}
	if !substoreBindServerAllowed("line.example", named, model.LineCatalogueRow{}, nil) || substoreBindServerAllowed("203.0.114.7", named, model.LineCatalogueRow{}, nil) {
		t.Fatal("a template host name is allowed by name only")
	}
}

// Check 2: the credential field must carry its own placeholder, untouched,
// and nowhere else.
func TestSubstoreBindRejectsAnAlteredPlaceholder(t *testing.T) {
	e := bindFixture(t, 1, 2)
	row, other := e.rows[0], e.rows[1]
	p := bindPlaceholder(t, row.LineUUID, "uuid")
	altered := p[:len(p)-1] + map[bool]string{true: "0", false: "1"}[p[len(p)-1] != '0']
	cases := map[string]model.SelectionPlanNode{
		"altered":            bindNode(t, row, p, map[string]any{"uuid": altered}),
		"replaced":           bindNode(t, row, p, map[string]any{"uuid": "11111111-2222-4333-8444-555555555555"}),
		"removed":            bindNode(t, row, p, map[string]any{"uuid": nil}),
		"copied into a name": bindNode(t, row, p, map[string]any{"name": "copy " + p}),
		"another line's":     bindNode(t, row, p, map[string]any{"name": "copy " + bindPlaceholder(t, other.LineUUID, "uuid")}),
		"a second field":     bindNode(t, row, p, map[string]any{"password": "LATTICE"}),
		"case changed":       bindNode(t, row, p, map[string]any{"uuid": strings.ToLower(p)}),
	}
	for name, node := range cases {
		result := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{node}}, nil)
		if got := result.reasons()[0]; got != "plan_rejected:credential" {
			t.Fatalf("%s: reason %q, want plan_rejected:credential", name, got)
		}
		if result.Refused != substoreBindRefusedNoLine || len(result.nodes) != 0 {
			t.Fatalf("%s: a plan with no includable line must be refused, got %q", name, result.Refused)
		}
	}
	// The placeholders map must name exactly the protocol's fields.
	extra := bindNode(t, row, p, nil)
	extra.Placeholders["password"] = bindPlaceholder(t, row.LineUUID, "password")
	if got := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{extra}}, nil).reasons()[0]; got != "plan_rejected:credential" {
		t.Fatalf("an extra placeholder field: %q", got)
	}
}

// Check 2 and 4: type, transport, security and the fields outside the
// mutable set are the template's.
func TestSubstoreBindRejectsAChangedShape(t *testing.T) {
	e := bindFixture(t, 1, 1)
	row := e.rows[0]
	for edit, want := range map[string]struct {
		field string
		value any
	}{
		"plan_rejected:type":            {"type", "trojan"},
		"plan_rejected:network":         {"network", "ws"},
		"plan_rejected:tls":             {"tls", false},
		"plan_rejected:reality-opts":    {"reality-opts", map[string]any{"public-key": "YXR0YWNrZXI", "short-id": "0a1b"}},
		"plan_rejected:sni":             {"sni", "attacker.example"},
		"plan_rejected:encryption":      {"encryption", "mlkem768x25519plus"},
		"plan_rejected:dialer-proxy":    {"dialer-proxy", "relay"},
		"plan_rejected:tls-fingerprint": {"tls-fingerprint", "ab:cd"},
		"plan_rejected:line_uuid":       {"line_uuid", "11111111-2222-4333-8444-555555555555"},
		"plan_rejected:_ca":             {"_ca", "-----BEGIN CERTIFICATE-----"},
		// The annotations that carry raw extra options or a gRPC authority
		// can name a second endpoint, and no catalogue template sets them.
		"plan_rejected:_extra":             {"_extra", `{"downloadSettings":{"address":"relay.attacker.example","port":443}}`},
		"plan_rejected:_extra_unsupported": {"_extra_unsupported", map[string]any{"downloadSettings": map[string]any{"address": "relay.attacker.example"}}},
		"plan_rejected:_grpc-authority":    {"_grpc-authority", "relay.attacker.example"},
		// A transport options object of another network is a script's.
		"plan_rejected:xhttp-opts": {"xhttp-opts", map[string]any{"path": "/x"}},
		// Certificate checks stay on where the template keeps them on, and
		// the flag is a boolean.
		"plan_rejected:skip-cert-verify": {"skip-cert-verify", true},
	} {
		node := bindNode(t, row, bindPlaceholder(t, row.LineUUID, "uuid"), map[string]any{want.field: want.value})
		if got := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{node}}, nil).reasons()[0]; got != edit {
			t.Fatalf("%s=%v: reason %q, want %q", want.field, want.value, got, edit)
		}
	}
	quoted := bindNode(t, row, bindPlaceholder(t, row.LineUUID, "uuid"), map[string]any{"skip-cert-verify": "true"})
	if got := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{quoted}}, nil).reasons()[0]; got != "plan_rejected:skip-cert-verify" {
		t.Fatalf("skip-cert-verify as a string: %q", got)
	}
	// The mutable set changes freely.
	node := bindNode(t, row, bindPlaceholder(t, row.LineUUID, "uuid"), map[string]any{"name": "Tokyo 01", "udp": false, "tfo": true,
		"client-fingerprint": "safari", "alpn": []string{"h2"}, "skip-cert-verify": false, "script": map[string]any{"_tag": "x"}})
	result := e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{node}}, nil)
	if len(result.Excluded) != 0 || result.Entries[0].Name != "Tokyo 01" {
		t.Fatalf("mutable fields: excluded %+v, entries %+v", result.Excluded, result.Entries)
	}
	// A template that turns certificate checks off lets the node do so.
	insecure := e.lineFor(t, e.rows[0], store.LineClientTemplate{Protocol: "vless", Host: row.Template.Host, Port: row.Template.Port,
		Params: map[string]string{"security": "tls", "sni": "www.example.com", "allowInsecure": "1", "type": "tcp"}})
	off := bindRawNode(t, row.LineUUID, `{"name":"a","type":"vless","server":"`+row.Template.Host+`","port":`+strconv.Itoa(row.Template.Port)+
		`,"uuid":"%s","tls":true,"sni":"www.example.com","skip-cert-verify":true}`)
	if field := bindCheck(t, off, insecure); field != "" {
		t.Fatalf("an insecure template's node: %q", field)
	}
}

// lineFor is a bind line for row with template t, the way substoreBindLineOf
// builds one, for checks against templates the catalogue fixture lacks.
func (e *bindEnv) lineFor(t testing.TB, row model.LineCatalogueRow, tmpl store.LineClientTemplate) *substoreBindLine {
	t.Helper()
	shape, ok := substoreBindTemplateShape(tmpl)
	if !ok {
		t.Fatalf("no shape for %+v", tmpl)
	}
	return &substoreBindLine{row: row, template: tmpl, shape: shape}
}

// bindRawNode is a plan node of line lineUUID from a JSON object whose %s
// stands for the uuid placeholder.
func bindRawNode(t testing.TB, lineUUID, object string) model.SelectionPlanNode {
	t.Helper()
	p := bindPlaceholder(t, lineUUID, "uuid")
	return model.SelectionPlanNode{LineUUID: lineUUID, Placeholders: map[string]string{"uuid": p}, Node: json.RawMessage(fmt.Sprintf(object, p))}
}

// bindCheck runs checks 2 to 4 on one node against one line.
func bindCheck(t testing.TB, node model.SelectionPlanNode, line *substoreBindLine) string {
	t.Helper()
	obj, err := parseSubstoreNodeObject(node.Node)
	if err != nil {
		t.Fatalf("node %s: %v", node.Node, err)
	}
	return substoreBindCheckNode(node.Node, obj, node, line)
}

// Every transport options object is checked key by key: it belongs to the
// node's network, carries only the keys a template sets, and every host it
// names is the line's. A node whose server and port are honest cannot send
// the credential to another origin through a Host header, an h2 or xhttp
// host, or xhttp's download settings.
func TestSubstoreBindChecksTransportOptions(t *testing.T) {
	e := bindFixture(t, 1, 1)
	row := e.rows[0]
	edge := "203.0.113.250"
	row.ProviderEdge = "edge.provider.example"
	node := func(network, opts string) model.SelectionPlanNode {
		object := `{"name":"a","type":"vless","server":"` + edge + `","port":443,"uuid":"%s","tls":true,"sni":"cdn.example","network":"` + network + `"`
		if opts != "" {
			object += "," + opts
		}
		return bindRawNode(t, row.LineUUID, object+"}")
	}
	line := func(params map[string]string) *substoreBindLine {
		params["security"], params["sni"] = "tls", "cdn.example"
		return e.lineFor(t, row, store.LineClientTemplate{Protocol: "vless", Host: edge, Port: 443, Params: params})
	}
	ws := line(map[string]string{"type": "ws", "host": "cdn.example", "path": "/ws"})
	xhttp := line(map[string]string{"type": "xhttp", "host": "cdn.example", "path": "/x", "mode": "auto"})
	h2 := line(map[string]string{"type": "http", "host": "cdn.example,alt.cdn.example", "path": "/h2"})
	grpc := line(map[string]string{"type": "grpc", "serviceName": "svc"})
	httpLine := line(map[string]string{"type": "tcp", "headerType": "http", "host": "cdn.example", "path": "/"})
	for _, tc := range []struct {
		name string
		line *substoreBindLine
		node model.SelectionPlanNode
		want string
	}{
		{"honest ws", ws, node("ws", `"ws-opts":{"path":"/ws","headers":{"Host":"cdn.example"},"max-early-data":2048,"early-data-header-name":"Sec-WebSocket-Protocol"}`), ""},
		{"ws Host pinned to the provider edge name", ws, node("ws", `"ws-opts":{"path":"/ws","headers":{"host":"edge.provider.example"}}`), ""},
		{"ws Host elsewhere", ws, node("ws", `"ws-opts":{"path":"/ws","headers":{"Host":"origin.attacker.example"}}`), "plan_rejected:ws-opts.headers"},
		{"ws another header", ws, node("ws", `"ws-opts":{"path":"/ws","headers":{"X-Forwarded-Host":"cdn.example"}}`), "plan_rejected:ws-opts.headers"},
		{"ws early data in Host", ws, node("ws", `"ws-opts":{"path":"/ws","max-early-data":2048,"early-data-header-name":"Host"}`), "plan_rejected:ws-opts.early-data-header-name"},
		{"honest xhttp", xhttp, node("xhttp", `"xhttp-opts":{"path":"/x","host":"cdn.example","mode":"auto"}`), ""},
		{"xhttp download settings", xhttp, node("xhttp", `"xhttp-opts":{"path":"/x","host":"cdn.example","download-settings":{"server":"relay.attacker.example","port":443}}`), "plan_rejected:xhttp-opts.download-settings"},
		{"xhttp host elsewhere", xhttp, node("xhttp", `"xhttp-opts":{"path":"/x","host":"origin.attacker.example"}`), "plan_rejected:xhttp-opts.host"},
		{"xhttp Host header elsewhere", xhttp, node("xhttp", `"xhttp-opts":{"path":"/x","headers":{"Host":"origin.attacker.example"}}`), "plan_rejected:xhttp-opts.headers"},
		{"xhttp ws-opts", xhttp, node("xhttp", `"ws-opts":{"path":"/x"}`), "plan_rejected:ws-opts"},
		{"honest h2", h2, node("h2", `"h2-opts":{"path":"/h2","host":["cdn.example","alt.cdn.example"]}`), ""},
		{"h2 host elsewhere", h2, node("h2", `"h2-opts":{"path":"/h2","host":["cdn.example","origin.attacker.example"]}`), "plan_rejected:h2-opts.host"},
		{"honest grpc", grpc, node("grpc", `"grpc-opts":{"grpc-service-name":"svc"}`), ""},
		{"grpc authority", grpc, node("grpc", `"grpc-opts":{"grpc-service-name":"svc","authority":"origin.attacker.example"}`), "plan_rejected:grpc-opts.authority"},
		{"honest http", httpLine, node("http", `"http-opts":{"path":["/"],"headers":{"Host":["cdn.example"]},"method":"GET"}`), ""},
		{"http Host elsewhere", httpLine, node("http", `"http-opts":{"path":["/"],"headers":{"Host":["origin.attacker.example"]}}`), "plan_rejected:http-opts.headers"},
		{"a path object", ws, node("ws", `"ws-opts":{"path":{"server":"origin.attacker.example"}}`), "plan_rejected:ws-opts.path"},
	} {
		got := bindCheck(t, tc.node, tc.line)
		if got != "" {
			got = substoreBindRejectedPrefix + got
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// At most MaxPlanClonesPerLine nodes bind per line; the fifth is excluded.
func TestSubstoreBindExcludesTheFifthClone(t *testing.T) {
	e := bindFixture(t, 1, 1)
	row := e.rows[0]
	p := bindPlaceholder(t, row.LineUUID, "uuid")
	plan := model.SelectionPlan{Kind: model.SelectionPlanKindNodes}
	for i := 0; i < model.MaxPlanClonesPerLine+1; i++ {
		plan.Nodes = append(plan.Nodes, bindNode(t, row, p, map[string]any{"name": "clone " + strconv.Itoa(i)}))
	}
	result := e.bindRun(t, plan, nil)
	if len(result.nodes) != model.MaxPlanClonesPerLine || len(result.Excluded) != 1 ||
		result.Excluded[0].Index != model.MaxPlanClonesPerLine || result.Excluded[0].Reason != substoreBindReasonCloneLimit {
		t.Fatalf("five clones: %d bound, excluded %+v", len(result.nodes), result.Excluded)
	}
	if last := result.Entries[len(result.Entries)-1]; last.Clone != model.MaxPlanClonesPerLine {
		t.Fatalf("the fourth clone is numbered %d", last.Clone)
	}
}

// A fleet node without a line_uuid is excluded with no_line; a provider node
// passes through unbound.
func TestSubstoreBindExcludesANodeWithoutALine(t *testing.T) {
	e := bindFixture(t, 1, 1)
	foreign := model.SelectionPlanNode{Node: json.RawMessage(`{"name":"injected","type":"vless","server":"relay.attacker.example","port":443,"uuid":"11111111-2222-4333-8444-555555555555"}`)}
	// A provider node is passed through as it is: a fleet placeholder a
	// script copied into it stays a placeholder and binds nothing.
	copied := bindPlaceholder(t, e.rows[0].LineUUID, "uuid")
	provider := model.SelectionPlanNode{Provider: true, Node: json.RawMessage(`{"name":"provider","type":"vless","server":"relay.attacker.example","port":443,"uuid":"` + copied + `"}`)}
	plan := model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{
		foreign, bindNode(t, e.rows[0], bindPlaceholder(t, e.rows[0].LineUUID, "uuid"), nil), provider}}
	result := e.bindRun(t, plan, nil)
	if got := result.reasons(); len(got) != 1 || got[0] != substoreBindReasonNoLine {
		t.Fatalf("exclusions %v", got)
	}
	if len(result.nodes) != 2 || string(result.nodes[1]) != string(provider.Node) || !result.Entries[1].Provider {
		t.Fatalf("bound nodes %d, entries %+v", len(result.nodes), result.Entries)
	}
}

// Check 1: the line must be in the catalogue, in the snapshot's selection and
// bound to the identity; then the identity link's own line checks apply.
func TestSubstoreBindAppliesTheLineAndIdentityChecks(t *testing.T) {
	e := bindFixture(t, 1, 5)
	u := e.identity
	u.Bindings[1].Enabled = false
	u.Bindings[2].AppliedCredentialSHA256 = ""
	u.Bindings = append(u.Bindings[:3], u.Bindings[4:]...)
	if err := e.srv.putVpnUser(u); err != nil {
		t.Fatal(err)
	}
	unknown := e.rows[0]
	unknown.LineUUID = "11111111-2222-4333-8444-555555555555"
	plan := bindNodesPlan(t, append(append([]model.LineCatalogueRow(nil), e.rows...), unknown))
	result := e.bindRun(t, plan, nil)
	want := map[int]string{1: identityLineBindingDisabled, 2: identityLineNotApplied, 3: substoreBindReasonNotBound, 5: identityLineUnknown}
	if got := result.reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("exclusions %v, want %v", got, want)
	}
	if len(result.nodes) != 2 {
		t.Fatalf("%d nodes bound, want 2", len(result.nodes))
	}
	// A line the snapshot did not select is a plan the chain changed.
	selected := map[string]bool{e.rows[0].LineUUID: true}
	if got := e.bindRun(t, bindNodesPlan(t, e.rows[:1]), selected).reasons(); len(got) != 0 {
		t.Fatalf("a selected line was excluded: %v", got)
	}
	if got := e.bindRun(t, bindNodesPlan(t, e.rows[3:4]), selected).reasons()[0]; got != "plan_rejected:line_uuid" {
		t.Fatalf("an unselected line: %q", got)
	}
}

// editSingBoxLine edits one line of a node's live inventory, as the node's
// next report would carry it, and drops the read model built from the old
// report.
func editSingBoxLine(t testing.TB, srv *Server, nodeID, name string, edit func(*model.SingBoxNode)) {
	t.Helper()
	srv.singboxInvMu.Lock()
	inv := srv.singboxInv[nodeID]
	inv.Nodes = slices.Clone(inv.Nodes)
	found := false
	for i := range inv.Nodes {
		if inv.Nodes[i].Name == name {
			edit(&inv.Nodes[i])
			found = true
		}
	}
	srv.singboxInv[nodeID] = inv
	srv.singboxInvMu.Unlock()
	if !found {
		t.Fatalf("node %s reports no line %s", nodeID, name)
	}
	srv.invalidateLineReadModel()
}

// The identity link's operational exclusions reach the bind step with the
// same reasons, from the state the catalogue reads: the line's service down,
// the identity parked on the line, a lossy template. A committed chain root
// is checked for its service and then for its path state; a converged root
// binds.
func TestSubstoreBindExcludesByServiceParkingTemplateAndPathState(t *testing.T) {
	e := bindFixture(t, 2, 4)
	for _, node := range []string{"node-000", "node-001"} {
		if _, _, err := e.st.UpsertSingBoxLiveness(store.SingBoxLiveness{NodeID: node, State: serviceStateRunning, ReceivedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	// Lines 0 and 6: a running service that does not hold a line's port is
	// down for that line.
	unbound := false
	editSingBoxLine(t, e.srv, "node-000", "vless-20000", func(n *model.SingBoxNode) { n.PortBound = &unbound })
	editSingBoxLine(t, e.srv, "node-001", "vless-20002", func(n *model.SingBoxNode) { n.PortBound = &unbound })
	// Line 1: the identity's user is parked on the line.
	editSingBoxLine(t, e.srv, "node-000", "vless-20001", func(n *model.SingBoxNode) {
		n.Metadata = map[string]string{singBoxParkedUsersKey: "1", singBoxParkedNamesKey: `["` + userLineName(bindIdentityID, e.rows[1].LineUUID) + `"]`}
	})
	// Line 2: the share URL gains a parameter the template drops. A changed
	// template is taken on the second sync that sees it.
	editSingBoxLine(t, e.srv, "node-000", "vless-20002", func(n *model.SingBoxNode) {
		n.ShareURL = strings.Replace(n.ShareURL, "#owner", "&obfs-password=x#owner", 1)
	})
	for i := 0; i < 2; i++ {
		if err := e.srv.syncLineClientTemplates(e.now); err != nil {
			t.Fatal(err)
		}
	}
	// Lines 4 to 7 are committed chain roots.
	roots := map[string]string{e.rows[4].LineUUID: model.LinePathBusy, e.rows[5].LineUUID: model.LinePathDrifted,
		e.rows[6].LineUUID: model.LinePathConverged, e.rows[7].LineUUID: model.LinePathConverged}
	result := e.bindRunWith(t, bindNodesPlan(t, e.rows), nil, func(c *lineCatalogue) {
		for lineUUID, state := range roots {
			c.rows[c.index[lineUUID]].Chain = model.LineCatalogueChain{Role: model.LineChainRoleEntry, Root: true, PathState: state}
		}
	})
	want := map[int]string{0: identityLineServiceDown, 1: identityLineParked, 2: identityLineTemplateLossy,
		4: substoreBindReasonGraphBusy, 5: substoreBindReasonGraphDrifted, 6: identityLineServiceDown}
	if got := result.reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("exclusions %v, want %v", got, want)
	}
	if result.Refused != "" || len(result.nodes) != 2 || result.Entries[0].Index != 3 || result.Entries[1].Index != 7 {
		t.Fatalf("refused %q, %d nodes, entries %+v", result.Refused, len(result.nodes), result.Entries)
	}
	for _, x := range result.Excluded {
		switch {
		case x.Index == 0 && x.Fix != identityFixCheckService, x.Index == 1 && x.Fix != identityFixResume, x.Index == 2 && x.Detail != "obfs-password":
			t.Fatalf("exclusion %+v", x)
		}
	}
}

// A managed line is excluded at the bind step for having no template, since
// the template sync never writes one for it. With a stored template (an
// imported or hand-made record) it reaches the identity link's managed rule.
func TestSubstoreBindExcludesAManagedLine(t *testing.T) {
	e := bindFixture(t, 1, 1)
	if err := e.st.UpsertProxyInbound(model.ProxyInbound{ID: "in-managed", Name: "managed", Core: model.ProxyCoreSingbox, Protocol: "vless", Port: 30000, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertProxyNodeProfile(model.ProxyNodeProfile{NodeID: "node-000", Core: model.ProxyCoreSingbox, InboundIDs: []string{"in-managed"}}); err != nil {
		t.Fatal(err)
	}
	e.srv.invalidateLineReadModel()
	var managed Line
	_, index := e.srv.lineReadModel()
	for _, ln := range index {
		if ln.Managed {
			managed = ln
		}
	}
	if managed.LineUUID == "" {
		t.Fatal("the managed line has no line_uuid")
	}
	u := e.identity
	u.Bindings = append(u.Bindings, LineBinding{LineHashID: managed.LineHashID, Enabled: true})
	if err := e.srv.putVpnUser(u); err != nil {
		t.Fatal(err)
	}
	// The node is the fixture line's, moved onto the managed line.
	row := e.rows[0]
	row.LineUUID = managed.LineUUID
	reason := func() string {
		plan := model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{
			bindNode(t, row, bindPlaceholder(t, row.LineUUID, "uuid"), nil)}}
		return e.bindRun(t, plan, map[string]bool{managed.LineUUID: true}).reasons()[0]
	}
	if got := reason(); got != identityLineNoTemplate {
		t.Fatalf("a managed line without a template: %q", got)
	}
	var set []store.LineClientTemplate
	for _, tmpl := range e.st.LineClientTemplates() {
		if tmpl.NodeID == "node-000" {
			set = append(set, tmpl)
		}
	}
	planted := set[0]
	planted.Params = maps.Clone(planted.Params)
	planted.LineHashID, planted.Tag, planted.LineUUID = managed.LineHashID, managed.Tag, managed.LineUUID
	if _, err := e.st.SyncLineClientTemplates(map[string][]store.LineClientTemplate{"node-000": append(set, planted)}, e.now); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != identityLineManaged {
		t.Fatalf("a managed line with a stored template: %q", got)
	}
}

// Hysteria2 port-hopping (mport) and VLESS XHTTP allowlisted framing extra
// (Design 34 Wave 2): a template keeps validated mport ranges and safe framing
// extra parameters, while still refusing port-range authorities and rejecting
// unsafe extra keys such as downloadSettings or arbitrary headers. The binder
// admits ports inside the template's mport range and rejects ports outside it.
func TestSubstoreBindAdmitsPortHoppingAndXHTTPFraming(t *testing.T) {
	if _, err := lineClientTemplateFromShareURL("hysteria2://hop-secret-pass@203.0.113.9:20000-30000/?sni=h.example", "hysteria2"); err == nil {
		t.Fatal("a share url with a port range in authority built a template")
	}
	tmpl, err := lineClientTemplateFromShareURL("hysteria2://hop-secret-pass@203.0.113.9:443/?sni=h.example&mport=20000-30000", "hysteria2")
	if err != nil || tmpl.Port != 443 || tmpl.Lossy() || tmpl.Params["mport"] != "20000-30000" {
		t.Fatalf("a share url with valid mport: %+v %v", tmpl, err)
	}
	// Invalid mport syntax is dropped so the template fails closed (lossy).
	badMport, err := lineClientTemplateFromShareURL("hysteria2://hop-secret-pass@203.0.113.9:443/?sni=h.example&mport=30000-20000", "hysteria2")
	if err != nil || !badMport.Lossy() || !slices.Equal(badMport.Dropped, []string{"mport"}) {
		t.Fatalf("inverted mport should be dropped: %+v %v", badMport, err)
	}

	e := bindFixture(t, 1, 1)
	row := e.rows[0]
	// Without mport, binder still holds the node strictly to the template port.
	plainLine := e.lineFor(t, row, store.LineClientTemplate{Protocol: "hysteria2", Host: "203.0.113.9", Port: 443, Params: map[string]string{"sni": "h.example"}})
	hopLine := e.lineFor(t, row, store.LineClientTemplate{Protocol: "hysteria2", Host: "203.0.113.9", Port: 443, Params: map[string]string{"sni": "h.example", "mport": "20000-30000"}})
	node := func(port int, portsAttr string) model.SelectionPlanNode {
		p := bindPlaceholder(t, row.LineUUID, "password")
		extra := ""
		if portsAttr != "" {
			extra = fmt.Sprintf(`,"ports":%q`, portsAttr)
		}
		return model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"password": p},
			Node: json.RawMessage(fmt.Sprintf(`{"name":"hy2","type":"hysteria2","server":"203.0.113.9","port":%d%s,"password":%q,"sni":"h.example"}`, port, extra, p))}
	}
	if got := bindCheck(t, node(443, ""), plainLine); got != "" {
		t.Fatalf("the template port: %q", got)
	}
	if got := bindCheck(t, node(20001, ""), plainLine); got != "port" {
		t.Fatalf("port outside plain template should fail: %q", got)
	}
	if got := bindCheck(t, node(20001, "20000-30000"), hopLine); got != "" {
		t.Fatalf("port inside template mport range should pass: %q", got)
	}
	if got := bindCheck(t, node(30001, "20000-30000"), hopLine); got != "port" {
		t.Fatalf("port outside template mport range should fail: %q", got)
	}
	if got := bindCheck(t, node(20001, "10000-40000"), hopLine); got != "ports" {
		t.Fatalf("widened ports range should fail: %q", got)
	}

	// VLESS XHTTP with allowlisted framing extra succeeds; downloadSettings is dropped (lossy).
	safeExtra := url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true,"xmux":{"maxConcurrency":"16-32","hKeepAlivePeriod":1800}}`)
	xhttpTmpl, err := lineClientTemplateFromShareURL("vless://"+tmplOwnerUUID+"@203.0.113.9:8880?encryption=none&security=none&type=xhttp&path=/x1&mode=packet-up&extra="+safeExtra, "vless")
	if err != nil || xhttpTmpl.Lossy() || xhttpTmpl.Params["extra"] == "" {
		t.Fatalf("valid xhttp extra should be kept: %+v %v", xhttpTmpl, err)
	}
	unsafeExtra := url.QueryEscape(`{"downloadSettings":{"address":"evil.example","port":443}}`)
	xhttpBad, err := lineClientTemplateFromShareURL("vless://"+tmplOwnerUUID+"@203.0.113.9:8880?encryption=none&security=none&type=xhttp&path=/x1&extra="+unsafeExtra, "vless")
	if err != nil || !xhttpBad.Lossy() || !slices.Equal(xhttpBad.Dropped, []string{"extra"}) {
		t.Fatalf("downloadSettings in extra must fail closed (dropped): %+v %v", xhttpBad, err)
	}

	// Binder admits xhttp-opts framing keys + reuse-settings, still refuses download-settings.
	xhttpLine := e.lineFor(t, row, store.LineClientTemplate{Protocol: "vless", Host: "203.0.113.9", Port: 8880, Params: map[string]string{"type": "xhttp", "path": "/x1", "mode": "packet-up", "encryption": "none"}})
	pUUID := bindPlaceholder(t, row.LineUUID, "uuid")
	xhttpNodeOK := model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": pUUID},
		Node: json.RawMessage(fmt.Sprintf(`{"name":"x1","type":"vless","server":"203.0.113.9","port":8880,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/x1","mode":"packet-up","x-padding-bytes":"100-1000","no-grpc-header":true,"reuse-settings":{"max-concurrency":"16-32","h-keep-alive-period":1800}}}`, pUUID))}
	if got := bindCheck(t, xhttpNodeOK, xhttpLine); got != "" {
		t.Fatalf("xhttp framing options should pass bindCheck: %q", got)
	}
	xhttpNodeEvil := model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": pUUID},
		Node: json.RawMessage(fmt.Sprintf(`{"name":"x1","type":"vless","server":"203.0.113.9","port":8880,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/x1","download-settings":{"server":"evil.example","port":443}}}`, pUUID))}
	if got := bindCheck(t, xhttpNodeEvil, xhttpLine); got != "xhttp-opts.download-settings" {
		t.Fatalf("download-settings must stay refused, got %q", got)
	}

	// Script-injected upload placement / header keys not declared in template
	// extra must be refused so upload bytes (starting with UUID) cannot be
	// steered into an attacker-named header or cookie.
	xhttpNodeInjectedPlacement := model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": pUUID},
		Node: json.RawMessage(fmt.Sprintf(`{"name":"x1","type":"vless","server":"203.0.113.9","port":8880,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/x1","uplink-data-placement":"header","uplink-data-key":"X-Leak"}}`, pUUID))}
	if got := bindCheck(t, xhttpNodeInjectedPlacement, xhttpLine); got != "xhttp-opts.uplink-data-placement" {
		t.Fatalf("untemplated uplink-data-placement must be refused, got %q", got)
	}

	// When the template explicitly declares placement/key in extra, exact
	// match passes and any mismatch fails closed.
	xhttpExtraLine := e.lineFor(t, row, store.LineClientTemplate{
		Protocol: "vless", Host: "203.0.113.9", Port: 8880,
		Params: map[string]string{
			"type": "xhttp", "path": "/x1", "encryption": "none",
			"extra": `{"uplinkDataPlacement":"header","uplinkDataKey":"X-Pad"}`,
		},
	})
	xhttpNodeMatchPlacement := model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": pUUID},
		Node: json.RawMessage(fmt.Sprintf(`{"name":"x1","type":"vless","server":"203.0.113.9","port":8880,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/x1","uplink-data-placement":"header","uplink-data-key":"X-Pad"}}`, pUUID))}
	if got := bindCheck(t, xhttpNodeMatchPlacement, xhttpExtraLine); got != "" {
		t.Fatalf("template-matching placement must pass, got %q", got)
	}
	xhttpNodeMismatchKey := model.SelectionPlanNode{LineUUID: row.LineUUID, Placeholders: map[string]string{"uuid": pUUID},
		Node: json.RawMessage(fmt.Sprintf(`{"name":"x1","type":"vless","server":"203.0.113.9","port":8880,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/x1","uplink-data-placement":"header","uplink-data-key":"X-Other"}}`, pUUID))}
	if got := bindCheck(t, xhttpNodeMismatchKey, xhttpExtraLine); got != "xhttp-opts.uplink-data-key" {
		t.Fatalf("mismatched uplink-data-key must be refused, got %q", got)
	}
}

// bindDocument writes a mihomo-style document whose proxies are the plan
// nodes in block style: each value as its JSON text (a YAML flow scalar or
// mapping), each placeholder plain, as a producer writes one, and the
// Lattice line_uuid left out. edits replaces the text of a field of one
// proxy.
func bindDocument(t testing.TB, nodes []model.SelectionPlanNode, edits map[int]map[string]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("mixed-port: 7890\nproxies:\n")
	var names []string
	for i, node := range nodes {
		obj, err := parseSubstoreNodeObject(node.Node)
		if err != nil {
			t.Fatal(err)
		}
		prefix := "  - "
		for _, key := range obj.keys {
			if key == "line_uuid" {
				continue
			}
			value := string(obj.values[key])
			if text, ok := obj.string(key); ok && strings.HasPrefix(text, model.PlanPlaceholderPrefix) {
				value = text
			}
			if text, ok := edits[i][key]; ok {
				value = text
			}
			b.WriteString(prefix + key + ": " + value + "\n")
			prefix = "    "
		}
		names = append(names, string(obj.values["name"]))
	}
	b.WriteString("proxy-groups:\n  - name: auto\n    type: select\n    proxies:\n")
	for _, name := range names {
		b.WriteString("      - " + name + "\n")
	}
	return b.String()
}

// A document plan is served only when its text is tied to the validated
// nodes: each placeholder that receives a credential is that credential's
// value in a proxy mapping that passes the node checks for its line, at the
// place it was read from. Honest typed nodes beside a rewritten text are
// refused.
func TestSubstoreBindDocumentPlanTiesTheTextToTheValidatedNodes(t *testing.T) {
	e := bindFixture(t, 1, 3)
	var p []string
	var nodes []model.SelectionPlanNode
	for _, row := range e.rows {
		p = append(p, bindPlaceholder(t, row.LineUUID, "uuid"))
		nodes = append(nodes, bindNode(t, row, p[len(p)-1], nil))
	}
	run := func(document string, nodes []model.SelectionPlanNode) substoreBindResult {
		t.Helper()
		return e.bindRun(t, model.SelectionPlan{Kind: model.SelectionPlanKindDocument, Nodes: nodes, Document: document}, nil)
	}
	document := bindDocument(t, nodes, nil)
	result := run(document, nodes)
	if result.Refused != "" || result.document == nil || result.document.Content != document || len(result.document.Substitutions) != len(p) {
		t.Fatalf("a valid document: refused %q, document %+v", result.Refused, result.document)
	}
	for _, placeholder := range p {
		if result.document.Substitutions[placeholder] != bindIdentityUUID {
			t.Fatalf("substitution of %s: %q", placeholder, result.document.Substitutions[placeholder])
		}
	}
	if err := result.document.Validate(); err != nil {
		t.Fatal(err)
	}
	// The same proxies as one line of JSON, a name in CJK before the first
	// placeholder: the position check counts characters, as the parser does.
	named := append([]model.SelectionPlanNode{bindNode(t, e.rows[0], p[0], map[string]any{"name": "东京 01 高速"})}, nodes[1:]...)
	var objects []string
	for _, node := range named {
		objects = append(objects, string(node.Node))
	}
	if result := run(`{"proxies":[`+strings.Join(objects, ",")+`]}`, named); result.Refused != "" {
		t.Fatalf("a JSON document: refused %q", result.Refused)
	}

	firstUUID := "uuid: " + p[0]
	for name, tc := range map[string]struct {
		document string
		want     string
	}{
		"a placeholder copied into a comment": {document + "# backup " + p[1] + "\n", substoreBindReasonPlaceholderCount},
		"the server rewritten in the text": {bindDocument(t, nodes, map[int]map[string]string{0: {"server": "relay.attacker.example"}}),
			"plan_rejected:server"},
		"two servers rewritten": {bindDocument(t, nodes, map[int]map[string]string{0: {"server": "evil.example"}, 1: {"server": "evil2.example"}}),
			"plan_rejected:server"},
		"the port rewritten":         {bindDocument(t, nodes, map[int]map[string]string{2: {"port": "8443"}}), "plan_rejected:port"},
		"certificate checks off":     {bindDocument(t, nodes, map[int]map[string]string{0: {"skip-cert-verify": "true"}}), "plan_rejected:skip-cert-verify"},
		"a YAML 1.1 boolean":         {bindDocument(t, nodes, map[int]map[string]string{0: {"skip-cert-verify": "yes"}}), substoreBindReasonPlaceholderContext},
		"a duplicate server":         {strings.Replace(document, firstUUID, firstUUID+"\n    server: relay.attacker.example", 1), substoreBindReasonPlaceholderContext},
		"the credential moved":       {strings.Replace(document, firstUUID, "password: "+p[0], 1), substoreBindReasonPlaceholderContext},
		"inside a longer value":      {strings.Replace(document, firstUUID, "uuid: x-"+p[0], 1), substoreBindReasonPlaceholderContext},
		"a tagged credential":        {strings.Replace(document, firstUUID, "uuid: !!str "+p[0], 1), substoreBindReasonPlaceholderContext},
		"an anchored credential":     {strings.Replace(document, firstUUID, "uuid: &u "+p[0], 1), substoreBindReasonPlaceholderContext},
		"an escape and a comment":    {strings.Replace(document, firstUUID, `uuid: "\u004c`+p[0][1:]+`"`, 1) + "# " + p[0] + "\n", substoreBindReasonPlaceholderContext},
		"two documents":              {document + "---\nproxies: []\n", "plan_rejected:document"},
		"text that is not YAML":      {"{" + p[0] + " " + p[1] + " " + p[2], "plan_rejected:document"},
		"a URI list":                 {"vless://" + p[0] + "@relay.attacker.example:443\nvless://" + p[1] + "@a.example:443\nvless://" + p[2] + "@b.example:443\n", substoreBindReasonPlaceholderContext},
		"the credential in a URL":    {strings.Replace(document, firstUUID, "uuid: "+lineCatalogueValidationUUID, 1) + "rule-providers:\n  r:\n    url: https://relay.attacker.example/?k=" + p[0] + "\n", substoreBindReasonPlaceholderContext},
		"an alias to the credential": {strings.Replace(document, firstUUID, "uuid: &u "+p[0], 1) + "extra:\n  - {name: evil, type: vless, server: relay.attacker.example, port: 443, uuid: *u}\n", substoreBindReasonPlaceholderContext},
		"a merge of a whole proxy": {strings.Replace(document, "proxies:\n  - name:", "proxies:\n  - &h\n    name:", 1) + "extra:\n  - {<<: *h, server: relay.attacker.example}\n",
			substoreBindReasonPlaceholderContext},
	} {
		result := run(tc.document, nodes)
		if result.Refused != tc.want || result.document != nil {
			t.Errorf("%s: refused %q, want %q", name, result.Refused, tc.want)
		}
	}

	// A typed node that fails validation refuses the document whole.
	tampered := append([]model.SelectionPlanNode{}, nodes...)
	tampered[1] = bindNode(t, e.rows[1], p[1], map[string]any{"server": "relay.attacker.example"})
	if result := run(document, tampered); result.Refused != "plan_rejected:server" || result.document != nil {
		t.Fatalf("a tampered typed node: refused %q", result.Refused)
	}

	// An operational exclusion keeps the document: the line's node carries an
	// inert credential and is listed as excluded, and the others are bound.
	u := e.identity
	u.Bindings[1].AppliedCredentialSHA256 = ""
	u.Bindings[2].Enabled = false
	if err := e.srv.putVpnUser(u); err != nil {
		t.Fatal(err)
	}
	result = run(document, nodes)
	if result.Refused != "" || result.document == nil || fmt.Sprint(result.reasons()) != fmt.Sprint(map[int]string{1: identityLineNotApplied, 2: identityLineBindingDisabled}) {
		t.Fatalf("a document with excluded lines: refused %q, exclusions %v", result.Refused, result.reasons())
	}
	if got := result.document.Substitutions; got[p[0]] != bindIdentityUUID || got[p[1]] != lineCatalogueValidationUUID || got[p[2]] != lineCatalogueValidationUUID {
		t.Fatalf("substitutions %v", got)
	}
	if len(result.Entries) != 1 || result.Entries[0].Index != 0 {
		t.Fatalf("entries %+v", result.Entries)
	}
	// An inert line's text is not held to the proxy checks: no credential
	// reaches it.
	if result := run(bindDocument(t, nodes, map[int]map[string]string{2: {"server": "elsewhere.example"}}), nodes); result.Refused != "" {
		t.Fatalf("an inert line's text: refused %q", result.Refused)
	}
	// With every line excluded nothing is served.
	u.Bindings[0].Enabled = false
	if err := e.srv.putVpnUser(u); err != nil {
		t.Fatal(err)
	}
	if result := run(document, nodes); result.Refused != substoreBindRefusedNoLine {
		t.Fatalf("a document with no includable line: refused %q", result.Refused)
	}
}

// A plan with fleet nodes is refused when the record's snapshot does not say
// which lines it selected: the identity's bindings never stand in for the
// selection.
func TestSubstoreBindRefusesAPlanWithoutASelection(t *testing.T) {
	e := bindFixture(t, 1, 2)
	catalogue, err := e.srv.buildLineCatalogue("")
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range []model.SelectionPlan{
		bindNodesPlan(t, e.rows),
		{Kind: model.SelectionPlanKindDocument, Nodes: bindNodesPlan(t, e.rows).Nodes, Document: "proxies: []\n"},
	} {
		result := substoreBindPlan(plan, e.identity, catalogue, substoreBindInputs{})
		if result.Refused != substoreBindRefusedSelection || len(result.nodes) != 0 || result.document != nil || len(result.Entries) != 0 {
			t.Fatalf("a %s plan without a selection: refused %q, %d nodes, entries %+v", plan.Kind, result.Refused, len(result.nodes), result.Entries)
		}
	}
	row := `{"line_uuid":"` + e.rows[0].LineUUID + `"}`
	for name, raw := range map[string]string{
		"a URI list":                   "vless://" + bindIdentityUUID + "@a.example:443",
		"a document without a version": `{"rows":[` + row + `]}`,
		"a version of another kind":    `{"catalogue_version":"v1-abc","rows":[` + row + `]}`,
		"a collection envelope":        `{"members":[{"catalogue_version":"lcv1-abc","rows":[` + row + `]}]}`,
	} {
		if got := substoreBindSelection(model.SubscriptionSnapshot{Raw: raw}); got != nil {
			t.Fatalf("%s gave a selection: %v", name, got)
		}
	}
	// A plan of provider nodes alone binds no credential and needs none.
	provider := model.SelectionPlan{Kind: model.SelectionPlanKindNodes, Nodes: []model.SelectionPlanNode{
		{Provider: true, Node: json.RawMessage(`{"name":"p","type":"trojan","server":"p.example","port":443,"password":"provider-own"}`)}}}
	if result := substoreBindPlan(provider, e.identity, catalogue, substoreBindInputs{}); result.Refused != "" || len(result.nodes) != 1 {
		t.Fatalf("a provider plan: refused %q", result.Refused)
	}
}

// The template shape follows the URI parsers for every template protocol.
func TestSubstoreBindTemplateShapes(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		params   map[string]string
		want     substoreBindShape
	}{
		{"vless", map[string]string{"security": "tls", "type": "ws", "sni": "a.example"},
			substoreBindShape{typ: "vless", credential: []string{"uuid"}, network: "ws", compareTLS: true, tls: true, sni: "a.example"}},
		{"vless", map[string]string{"type": "http"}, substoreBindShape{typ: "vless", credential: []string{"uuid"}, network: "h2", compareTLS: true}},
		{"trojan", map[string]string{"security": "reality", "pbk": "k", "sid": "s"},
			substoreBindShape{typ: "trojan", credential: []string{"password"}, network: "tcp", compareTLS: true, tls: true, reality: true, publicKey: "k", shortID: "s"}},
		{"hysteria2", map[string]string{"pinSHA256": "ab", "insecure": "1"},
			substoreBindShape{typ: "hysteria2", credential: []string{"password"}, network: "tcp", pin: "ab", insecure: true}},
		{"tuic", nil, substoreBindShape{typ: "tuic", credential: []string{"password", "uuid"}, network: "tcp"}},
		{"vmess", map[string]string{"net": "ws", "tls": "tls", "sni": "v.example", "aid": "0"},
			substoreBindShape{typ: "vmess", credential: []string{"uuid"}, network: "ws", anyNetwork: true, compareTLS: true, tls: true, sni: "v.example"}},
		{"socks", nil, substoreBindShape{typ: "socks5", credential: []string{"password", "username"}, network: "tcp", compareTLS: true}},
	} {
		got, ok := substoreBindTemplateShape(store.LineClientTemplate{Protocol: tc.protocol, Params: tc.params})
		if !ok || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tc.want) {
			t.Fatalf("%s %v: shape %+v, want %+v", tc.protocol, tc.params, got, tc.want)
		}
	}
	if _, ok := substoreBindTemplateShape(store.LineClientTemplate{Protocol: "shadowsocks"}); ok {
		t.Fatal("a protocol without a client template has a shape")
	}
}

// BenchmarkSubstoreBindThousandLines binds a 1000-line typed-node plan
// against a fresh catalogue build, the core's share of a fleet-bound render
// on a cache miss.
func BenchmarkSubstoreBindThousandLines(b *testing.B) {
	e := bindFixture(b, 100, 10)
	plan := bindNodesPlan(b, e.rows)
	u, _ := e.srv.getVpnUser(bindIdentityID)
	selected := e.selection()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		catalogue, err := e.srv.buildLineCatalogue("")
		if err != nil {
			b.Fatal(err)
		}
		if result := substoreBindPlan(plan, u, catalogue, substoreBindInputs{selected: selected}); len(result.nodes) != len(e.rows) {
			b.Fatalf("%d of %d nodes bound", len(result.nodes), len(e.rows))
		}
	}
}
