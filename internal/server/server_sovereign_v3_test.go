package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestSovereignV3RekeyGraphParityOnlineBackupAndAutomationTokenFence(t *testing.T) {
	dir := t.TempDir()
	// Write a simulated master.key next to state.json to prove HTTP online backup NEVER exfiltrates it.
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	gs, err := graph.Open(filepath.Join(dir, "graph.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gs.Close() })

	srv, err := New(Options{
		Store:                   st,
		GraphStore:              gs,
		AdminUsername:           "admin",
		AdminPassword:           testAdminPass,
		DisableRenewalScheduler: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	cookies, csrf := loginSession(t, handler)

	// 1. Enroll a bracketed legacy node ID (`[team-a]-Origin-sg`).
	res := doJSON(t, handler, http.MethodPost, "/api/nodes/enroll-token",
		`{"node_id":"[team-a]-Origin-sg","name":"[team-a]-Origin-sg","role":"relay"}`, cookies, csrf)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enroll bracketed node: %d", res.StatusCode)
	}
	var enrolled struct {
		NodeID string `json:"node_id"`
		Token  string `json:"token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	// Before rekey, /api/graph/summary surfaces the missing malformed bracketed node!
	gSumBefore := decodeBody[struct {
		ExpectedNodes    int `json:"expected_nodes"`
		ProjectedNodes   int `json:"projected_nodes"`
		MissingNodes     int `json:"missing_nodes"`
		ProjectionErrors int `json:"projection_errors"`
	}](t, doJSON(t, handler, http.MethodGet, "/api/graph/summary", "", cookies, ""))
	if gSumBefore.ExpectedNodes != 1 || gSumBefore.MissingNodes != 1 || gSumBefore.ProjectionErrors == 0 {
		t.Fatalf("expected 1 missing malformed node before rekey, got %+v", gSumBefore)
	}

	// Empty POST without all_malformed:true refuses accidental bulk rekey.
	accidentalRekey := doJSON(t, handler, http.MethodPost, "/api/nodes/rekey", `{}`, cookies, csrf)
	if accidentalRekey.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected accidental empty rekey to return 400, got %d", accidentalRekey.StatusCode)
	}
	_ = accidentalRekey.Body.Close()

	// 2. Run online /api/nodes/rekey with all_malformed:true and verify 100% graph projection parity + alias auth.
	rekeyRes := doJSON(t, handler, http.MethodPost, "/api/nodes/rekey", `{"all_malformed":true}`, cookies, csrf)
	if rekeyRes.StatusCode != http.StatusOK {
		t.Fatalf("rekey status = %d", rekeyRes.StatusCode)
	}
	rekeyBody := decodeBody[struct {
		Remapped map[string]string `json:"remapped"`
	}](t, rekeyRes)
	canonID := rekeyBody.Remapped["[team-a]-Origin-sg"]
	if !sdkid.ValidNodeID(canonID) {
		t.Fatalf("expected canonical node_* ID, got %q", canonID)
	}

	gSumAfter := decodeBody[struct {
		ExpectedNodes    int `json:"expected_nodes"`
		ProjectedNodes   int `json:"projected_nodes"`
		MissingNodes     int `json:"missing_nodes"`
		ProjectionErrors int `json:"projection_errors"`
	}](t, doJSON(t, handler, http.MethodGet, "/api/graph/summary", "", cookies, ""))
	if gSumAfter.ExpectedNodes != 1 || gSumAfter.ProjectedNodes != 1 || gSumAfter.MissingNodes != 0 || gSumAfter.ProjectionErrors != 0 {
		t.Fatalf("expected 100%% graph parity after rekey, got %+v", gSumAfter)
	}

	// Legacy agent still authenticating with old ID `[team-a]-Origin-sg` succeeds and learns CanonicalNodeID!
	cfgRec := doAgentRaw(t, handler, http.MethodGet, "/api/agent/config?node_id=%5Bteam-a%5D-Origin-sg", "", enrolled.Token)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("agent config via legacy alias failed: %d (%s)", cfgRec.Code, cfgRec.Body.String())
	}
	var agentCfg model.AgentConfig
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &agentCfg); err != nil {
		t.Fatal(err)
	}
	if agentCfg.CanonicalNodeID != canonID {
		t.Fatalf("AgentConfig.CanonicalNodeID = %q, want %q", agentCfg.CanonicalNodeID, canonID)
	}

	// 3. Automation token structural fence: cannot hold network:apply, task:run, or backup:admin.
	for _, forbiddenScope := range []string{"network:apply", "task:run", "backup:admin", "network:*"} {
		badTok := doJSON(t, handler, http.MethodPost, "/api/tokens",
			`{"name":"mcp-bad","tier":"automation","scopes":["`+forbiddenScope+`"]}`, cookies, csrf)
		if badTok.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected automation token with %s to be rejected with 400, got %d", forbiddenScope, badTok.StatusCode)
		}
		_ = badTok.Body.Close()
	}

	autoTokRes := doJSON(t, handler, http.MethodPost, "/api/tokens",
		`{"name":"mcp-plan","tier":"automation","scopes":["node:read","network:plan"]}`, cookies, csrf)
	if autoTokRes.StatusCode != http.StatusOK {
		t.Fatalf("mint automation token: %d", autoTokRes.StatusCode)
	}
	autoTok := decodeBody[struct {
		Token string `json:"token"`
	}](t, autoTokRes)

	// Any direct task via automation token (even with capability set) must fail closed with 403.
	rootTaskRes := doBearerJSON(t, handler, http.MethodPost, "/api/tasks",
		`{"targets":["`+canonID+`"],"capability":"nft","script":"id"}`, autoTok.Token)
	if rootTaskRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected direct task from automation token to return 403, got %d", rootTaskRes.StatusCode)
	}
	_ = rootTaskRes.Body.Close()

	// Broad "*" legacy token CANNOT exercise explicit-only backup:admin.
	starTokRes := doJSON(t, handler, http.MethodPost, "/api/tokens",
		`{"name":"star-legacy","scopes":["*"],"ttl_hours":24}`, cookies, csrf)
	if starTokRes.StatusCode != http.StatusOK {
		t.Fatalf("mint star token: %d", starTokRes.StatusCode)
	}
	starTok := decodeBody[struct {
		Token string `json:"token"`
	}](t, starTokRes)
	starBackupRes := doBearerJSON(t, handler, http.MethodPost, "/api/system/backup", `{}`, starTok.Token)
	if starBackupRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected broad * token without explicit backup:admin to be denied /api/system/backup, got %d", starBackupRes.StatusCode)
	}
	_ = starBackupRes.Body.Close()

	// Mark node online first so sole-gateway blast radius triggers.
	n, _ := st.Node(canonID)
	n.Online = true
	_ = st.UpsertNode(n)

	validCorrID := sdkid.New(sdkid.PrefixCorrelation)
	csReq := httptest.NewRequest(http.MethodPost, "/api/changesets", strings.NewReader(
		`{"name":"update relay firewall","targets":["`+canonID+`"],"script":"nft -f /etc/lattice/guard.nft"}`))
	csReq.Header.Set("Authorization", "Bearer "+autoTok.Token)
	csReq.Header.Set("Content-Type", "application/json")
	csReq.Header.Set("X-Lattice-Correlation-ID", validCorrID)
	csRec := httptest.NewRecorder()
	handler.ServeHTTP(csRec, csReq)
	if csRec.Code != http.StatusOK {
		t.Fatalf("create changeset: %d (%s)", csRec.Code, csRec.Body.String())
	}
	var csOut struct {
		ChangeSet   model.ChangeSet       `json:"changeset"`
		BlastRadius BlastRadiusAssessment `json:"blast_radius"`
	}
	if err := json.Unmarshal(csRec.Body.Bytes(), &csOut); err != nil {
		t.Fatal(err)
	}
	if !csOut.BlastRadius.TouchesSoleGateway || !csOut.BlastRadius.RequiresBreakGlass {
		t.Fatalf("expected BlastRadiusGuard to detect sole online relay gateway, got %+v", csOut.BlastRadius)
	}

	// Unified correlation timeline returns sanitized ChangeSet + bounded audit trail.
	tlRes := doJSON(t, handler, http.MethodGet, "/api/correlations/"+validCorrID, "", cookies, "")
	if tlRes.StatusCode != http.StatusOK {
		t.Fatalf("correlation timeline: %d", tlRes.StatusCode)
	}
	tl := decodeBody[struct {
		ChangeSets  []model.ChangeSet  `json:"changesets"`
		AuditEvents []model.AuditEvent `json:"audit_events"`
	}](t, tlRes)
	if len(tl.ChangeSets) != 1 || len(tl.AuditEvents) == 0 {
		t.Fatalf("unexpected correlation timeline: %+v", tl)
	}
	if tl.ChangeSets[0].Script != "" {
		t.Fatal("correlation timeline must strip raw ChangeSet script")
	}

	// 4. Witness maintenance lease signature verification + Declared Expiry (`example.org`) + `CHY->CNY` renewal receipt.
	leaseRes := doJSON(t, handler, http.MethodPost, "/api/notify/witness/maintenance-lease",
		`{"duration_minutes":20,"reason":"v3 cutover"}`, cookies, csrf)
	if leaseRes.StatusCode != http.StatusOK {
		t.Fatalf("witness lease: %d", leaseRes.StatusCode)
	}
	leaseOut := decodeBody[struct {
		Lease        model.WitnessMaintenanceLease `json:"lease"`
		PublicKey    string                        `json:"public_key"`
		SignedString string                        `json:"signed_string"`
	}](t, leaseRes)
	pubBytes, _ := base64.StdEncoding.DecodeString(leaseOut.PublicKey)
	sigBytes, _ := base64.StdEncoding.DecodeString(leaseOut.Lease.SignatureEd25519)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(leaseOut.SignedString), sigBytes) {
		t.Fatal("witness maintenance lease ed25519 signature failed verification")
	}

	declRes := doJSON(t, handler, http.MethodPost, "/api/inventory/declared-expiries",
		`{"category":"domain","name":"example.org","vendor":"Cloudflare","expires_at":"2027-01-15T00:00:00Z"}`,
		cookies, csrf)
	if declRes.StatusCode != http.StatusOK {
		t.Fatalf("declared expiry create: %d", declRes.StatusCode)
	}
	decl := decodeBody[model.DeclaredExpiryItem](t, declRes)

	rcptRes := doJSON(t, handler, http.MethodPost, "/api/inventory/renewals",
		`{"subject_kind":"domain","subject_id":"`+decl.ID+`","amount_cents":1044,"currency":"chy","new_expiry_date":"2028-01-15T00:00:00Z"}`,
		cookies, csrf)
	if rcptRes.StatusCode != http.StatusOK {
		t.Fatalf("renewal receipt create: %d", rcptRes.StatusCode)
	}
	rcpt := decodeBody[model.RenewalReceipt](t, rcptRes)
	if rcpt.Currency != "CNY" {
		t.Fatalf("expected CHY -> CNY normalization, got %q", rcpt.Currency)
	}

	// 5. Online hot-backup bundle (`/api/system/backup`) requires step-up (or break_glass backup:admin) and NEVER includes master.key!
	noStepUpRes := doJSON(t, handler, http.MethodPost, "/api/system/backup", `{}`, cookies, csrf)
	if noStepUpRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /api/system/backup without step-up to return 403, got %d", noStepUpRes.StatusCode)
	}
	_ = noStepUpRes.Body.Close()

	stepUpGrant, _, err := srv.issueStepUpGrant(principal{
		Principal: srv.mustAdminPrincipalForTest(),
		sessionID: extractSessionIDForTest(t, st, cookies),
	})
	if err != nil {
		t.Fatal(err)
	}

	backupRes := doJSON(t, handler, http.MethodPost, "/api/system/backup", `{"step_up_grant":"`+stepUpGrant+`"}`, cookies, csrf)
	if backupRes.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(backupRes.Body)
		_ = backupRes.Body.Close()
		t.Fatalf("online backup status = %d (%s)", backupRes.StatusCode, string(b))
	}
	rawTarGz, err := io.ReadAll(backupRes.Body)
	_ = backupRes.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(rawTarGz))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	foundFiles := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		foundFiles[hdr.Name] = true
	}
	_ = gz.Close()
	if foundFiles["master.key"] {
		t.Fatal("CRITICAL: online HTTP backup leaked master.key!")
	}
	for _, want := range []string{"MANIFEST.json", "state.json", "graph.db"} {
		if !foundFiles[want] {
			t.Fatalf("online backup tar.gz missing %q (got %v)", want, foundFiles)
		}
	}
}

func (s *Server) mustAdminPrincipalForTest() (out rbac.Principal) {
	for _, u := range s.store.Users() {
		if u.Username == "admin" {
			out.ActorID = u.ID
			out.Scopes = u.Scopes
			return out
		}
	}
	return out
}

func extractSessionIDForTest(t *testing.T, st *store.Store, cookies []*http.Cookie) string {
	t.Helper()
	for _, c := range cookies {
		if c.Name == "lattice_session" {
			sess, ok := st.Session(c.Value)
			if !ok {
				t.Fatal("session cookie not found in store")
			}
			return sess.ID
		}
	}
	t.Fatal("lattice_session cookie missing")
	return ""
}
