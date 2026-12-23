package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// passkeyFixture is a server whose admin has one passkey and no authenticator.
func newPasskeyFixture(t *testing.T) *sessionCodeFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass, PublicURL: "https://console.example", DisableRenewalScheduler: true, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	f := &sessionCodeFixture{srv: srv, st: st, handler: srv.Handler()}
	srv.emitNotify = func(string, string) {}
	f.cookies, f.csrf = loginSession(t, f.handler)
	f.addPasskey(t, "wacred_1")
	return f
}

func (f *sessionCodeFixture) addPasskey(t *testing.T, id string) {
	t.Helper()
	admin, _ := f.st.UserByUsername("admin")
	if err := f.st.UpsertWebAuthnCredential(auth.WebAuthnCredential{ID: id, UserID: admin.ID, CredentialID: []byte(id)}); err != nil {
		t.Fatal(err)
	}
}

// grant is what a completed step-up in the fixture's session hands out.
func (f *sessionCodeFixture) grant(t *testing.T) string {
	t.Helper()
	admin, _ := f.st.UserByUsername("admin")
	grant, _, err := f.srv.issueStepUpGrant(principal{Principal: rbac.Principal{ActorID: admin.ID}, sessionID: f.cookies[0].Value})
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestChangingFactorsNeedsAGrantOnceThereIsOne(t *testing.T) {
	changes := []struct{ name, path, body string }{
		{"authenticator enroll", "/api/2fa/totp/enroll", `{}`},
		{"authenticator activate", "/api/2fa/totp/activate", `{"code":"000000"}`},
		{"passkey register begin", "/api/security/webauthn/register/begin", `{}`},
		{"passkey register finish", "/api/security/webauthn/register/finish", `{"challenge_id":"c","credential":{}}`},
		{"passkey delete", "/api/security/webauthn/credentials/delete", `{"id":"wacred_1"}`},
	}
	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			f := newPasskeyFixture(t)
			res := f.post(t, c.path, c.body)
			if res.StatusCode != http.StatusForbidden || errorCodeFromHTTPResponse(t, res) != apiErrorStepUpRequired {
				t.Fatalf("without a grant: %d", res.StatusCode)
			}
			res = f.post(t, c.path, withGrant(t, c.body, f.grant(t)))
			if raw, _ := io.ReadAll(res.Body); strings.Contains(string(raw), apiErrorStepUpRequired) {
				t.Fatalf("with a grant: %d %s", res.StatusCode, raw)
			}
		})
	}
}

func TestTheFirstFactorAsksForNone(t *testing.T) {
	f := newPasskeyFixture(t)
	if res := f.post(t, "/api/security/webauthn/credentials/delete", withGrant(t, `{"id":"wacred_1"}`, f.grant(t))); res.StatusCode != http.StatusOK {
		t.Fatalf("delete the last factor with a grant: %d", res.StatusCode)
	}
	if got := orderStepUpOf(t, f.handler, f.cookies); got != orderStepUpNoSecondFactor {
		t.Fatalf("order_step_up %q", got)
	}
	if res := f.post(t, "/api/security/webauthn/register/begin", `{}`); res.StatusCode != http.StatusOK {
		t.Fatalf("first passkey: %d", res.StatusCode)
	}
	res := f.post(t, "/api/2fa/totp/enroll", "")
	var out struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.Secret == "" {
		t.Fatalf("first authenticator: %d %v", res.StatusCode, err)
	}
	f.secret = out.Secret
	code := f.code(t, 0)
	if res := f.post(t, "/api/2fa/totp/activate", `{"code":"`+code+`"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("activate: %d", res.StatusCode)
	}
	if res := f.post(t, "/api/2fa/totp/disable", `{"code":"`+f.code(t, 1)+`"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("disable asks for its own code only: %d", res.StatusCode)
	}
}

func TestDeletingAPasskeyEndsTheAccountsGrants(t *testing.T) {
	f := newPasskeyFixture(t)
	f.addPasskey(t, "wacred_2")
	other, grant := f.grant(t), f.grant(t)
	if res := f.post(t, "/api/security/webauthn/credentials/delete", withGrant(t, `{"id":"wacred_1"}`, grant)); res.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	for _, g := range []string{other, grant} {
		if res := f.post(t, "/api/security/webauthn/credentials/delete", withGrant(t, `{"id":"wacred_2"}`, g)); res.StatusCode != http.StatusForbidden {
			t.Fatalf("a grant from before still works: %d", res.StatusCode)
		}
	}
}

func TestLoginAttemptsLeaveTheSessionsBudgetAlone(t *testing.T) {
	f := newSessionCodeFixture(t)
	limited := false
	for i := range 12 {
		from := "198.51.100." + strconv.Itoa(i+1) + ":1000"
		_, challenge, _ := passwordLogin(t, f.handler, from)
		res := doLoginFrom(t, f.handler, "/api/login/totp", `{"challenge_id":"`+challenge+`","code":"000000"}`, from)
		limited = limited || res.StatusCode == http.StatusTooManyRequests
		res.Body.Close()
	}
	if !limited {
		t.Fatal("the login budget did not run out")
	}
	if res := f.post(t, "/api/security/step-up", `{"code":"`+f.code(t, 0)+`"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("step-up with the right code: %d, want 200", res.StatusCode)
	}
}
