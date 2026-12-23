package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// sessionCodeFixture is a server whose admin has an authenticator and an open
// session.
type sessionCodeFixture struct {
	srv     *Server
	st      *store.Store
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
	secret  string
	notices atomic.Int32
}

func newSessionCodeFixture(t *testing.T) *sessionCodeFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass, DisableRenewalScheduler: true, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	f := &sessionCodeFixture{srv: srv, st: st, handler: srv.Handler()}
	srv.emitNotify = func(string, string) { f.notices.Add(1) }
	f.cookies, f.csrf = loginSession(t, f.handler)
	f.secret = enableAdminTOTP(t, st)
	return f
}

// enableAdminTOTP turns the authenticator on for the admin account directly,
// leaving its sessions open.
func enableAdminTOTP(t *testing.T, st *store.Store) string {
	t.Helper()
	admin, ok := st.UserByUsername("admin")
	if !ok {
		t.Fatal("admin missing")
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	admin.TOTPSecret, admin.TOTPEnabled = secret, true
	if err := st.UpsertUser(admin); err != nil {
		t.Fatal(err)
	}
	return secret
}

// code is the passcode offset steps away from now.
func (f *sessionCodeFixture) code(t *testing.T, offset int) string {
	t.Helper()
	code, err := auth.TOTPCodeAt(f.secret, f.srv.now().Add(time.Duration(offset)*30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (f *sessionCodeFixture) post(t *testing.T, path, body string) *http.Response {
	t.Helper()
	res := doJSON(t, f.handler, http.MethodPost, path, body, f.cookies, f.csrf)
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestSessionCodeAttemptsAreCapped(t *testing.T) {
	for _, path := range []string{"/api/security/step-up", "/api/2fa/totp/disable"} {
		t.Run(path, func(t *testing.T) {
			f := newSessionCodeFixture(t)
			for i := 0; i < 5; i++ {
				if res := f.post(t, path, `{"code":"wrong"}`); res.StatusCode != http.StatusUnauthorized {
					t.Fatalf("attempt %d: got %d, want 401", i, res.StatusCode)
				}
			}
			for i := 0; i < 3; i++ {
				// The right code is refused too, or the cap would not cap.
				res := f.post(t, path, `{"code":"`+f.code(t, 0)+`"}`)
				if res.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("over the cap: got %d, want 429", res.StatusCode)
				}
				if after, err := strconv.Atoi(res.Header.Get("Retry-After")); err != nil || after < 1 || after > 720 {
					t.Fatalf("Retry-After = %q, want 1 to 720 seconds", res.Header.Get("Retry-After"))
				}
			}
			if n := f.notices.Load(); n != 1 {
				t.Fatalf("sent %d messages, want 1", n)
			}
			// Signing in again with the right code still works.
			_, challenge, _ := passwordLogin(t, f.handler, "198.51.100.40:1000")
			res := doLoginFrom(t, f.handler, "/api/login/totp", `{"challenge_id":"`+challenge+`","code":"`+f.code(t, 0)+`"}`, "198.51.100.40:1000")
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("login with the right code: got %d, want 200", res.StatusCode)
			}
		})
	}
}

func TestSessionCodeConcurrentAttemptsStayInsideTheBudget(t *testing.T) {
	f := newSessionCodeFixture(t)
	var refused, limited atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := doJSON(t, f.handler, http.MethodPost, "/api/security/step-up", `{"code":"wrong"}`, f.cookies, f.csrf)
			defer res.Body.Close()
			switch res.StatusCode {
			case http.StatusUnauthorized:
				refused.Add(1)
			case http.StatusTooManyRequests:
				limited.Add(1)
			}
		}()
	}
	wg.Wait()
	if refused.Load() != 5 || limited.Load() != 15 {
		t.Fatalf("checked %d and limited %d codes, want 5 and 15", refused.Load(), limited.Load())
	}
	if n := f.notices.Load(); n != 1 {
		t.Fatalf("sent %d messages, want 1", n)
	}
}

func TestSessionCodeWorksOnceAndSuccessIsFree(t *testing.T) {
	f := newSessionCodeFixture(t)
	code := f.code(t, 0)
	res := f.post(t, "/api/security/step-up", `{"code":"`+code+`"}`)
	var out struct {
		Grant string `json:"grant"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&out) != nil || out.Grant == "" {
		t.Fatalf("step-up: got %d, grant %q", res.StatusCode, out.Grant)
	}
	if res := f.post(t, "/api/2fa/totp/disable", `{"code":"`+code+`"}`); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a used code turned the authenticator off: %d", res.StatusCode)
	}
	// One failure so far: four more are left before the cap.
	for i := 0; i < 4; i++ {
		if res := f.post(t, "/api/security/step-up", `{"code":"wrong"}`); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d: got %d, want 401", i+2, res.StatusCode)
		}
	}
	if res := f.post(t, "/api/security/step-up", `{"code":"wrong"}`); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429", res.StatusCode)
	}
}
