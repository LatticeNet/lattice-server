package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestPublicStatusGivesDetailsOnlyToALoginOrTheMachineItself(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newClockedServer(t, Options{Store: st, AdminPassword: testAdminPass, TrustProxy: true, DisableRenewalScheduler: true,
		Build: BuildInfo{ServerVersion: "v1.2.3", ServerCommit: "abc123"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	cookies, csrf := loginSession(t, handler)
	token := createPAT(t, handler, cookies, csrf, []string{"audit:read"}, nil)
	get := func(path, remote string, header map[string]string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = remote
		for k, v := range header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s from %s: %d", path, remote, rec.Code)
		}
		raw, _ := io.ReadAll(rec.Body)
		return strings.TrimSpace(string(raw))
	}
	const public, gateway = "198.51.100.9:4000", "172.18.0.1:4000"
	forwarded := map[string]string{"X-Forwarded-For": "198.51.100.9"}
	cookie := map[string]string{"X-Forwarded-For": "198.51.100.9", "Cookie": "lattice_session=" + cookies[0].Value}
	for _, tc := range []struct {
		name, remote string
		header       map[string]string
		details      bool
	}{
		{"a stranger", public, nil, false},
		{"a stranger through the proxy", gateway, forwarded, false},
		{"a stranger through a local proxy", "127.0.0.1:4000", forwarded, false},
		{"a wrong token", public, map[string]string{"Authorization": "Bearer nobody.nothing"}, false},
		{"a wrong session", public, map[string]string{"Cookie": "lattice_session=nothing"}, false},
		{"a session", gateway, cookie, true},
		{"a token", public, map[string]string{"Authorization": "Bearer " + token}, true},
		{"the machine itself", "127.0.0.1:4000", nil, true},
		{"the machine itself through the container network", gateway, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version, ready := get("/api/version", tc.remote, tc.header), get("/readyz", tc.remote, tc.header)
			if !tc.details {
				if version != `{"status":"ok"}` || ready != `{"status":"ok"}` {
					t.Fatalf("answers %s and %s", version, ready)
				}
				return
			}
			// The spellings the deploy tools look for.
			if !strings.Contains(version, `"server_version":"v1.2.3"`) || !strings.Contains(ready, `"status":"ok"`) || !strings.Contains(ready, `"audit_wal":`) {
				t.Fatalf("answers %s and %s", version, ready)
			}
		})
	}
}

func TestWithoutATrustedProxyOnlyLoopbackIsTheMachineItself(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	for remote, want := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "10.0.0.5:1": false, "198.51.100.9:1": false} {
		req.RemoteAddr = remote
		if got := srv.fromThisMachine(req); got != want {
			t.Errorf("%s: %t, want %t", remote, got, want)
		}
	}
}

// The witness has no login and takes the lease from the header.
func TestReadyzHandsTheWitnessItsLeaseWithoutALogin(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	res := doJSON(t, handler, http.MethodPost, "/api/notify/witness/maintenance-lease", `{"duration_minutes":10,"reason":"upgrade"}`, cookies, csrf)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("lease: %d %s", res.StatusCode, raw)
	}
	ready := doJSON(t, handler, http.MethodGet, "/readyz", "", nil, "")
	defer ready.Body.Close()
	body, _ := io.ReadAll(ready.Body)
	if strings.Contains(string(body), "witness_lease") || strings.Contains(string(body), "checks") {
		t.Fatalf("public body %s", body)
	}
	decoded, err := base64.StdEncoding.DecodeString(ready.Header.Get("X-Lattice-Witness-Lease"))
	if err != nil {
		t.Fatal(err)
	}
	var lease model.WitnessMaintenanceLease
	if err := json.Unmarshal(decoded, &lease); err != nil || lease.ID == "" || lease.SignatureEd25519 == "" || !lease.ExpiresAt.After(time.Now()) {
		t.Fatalf("lease in the header: %+v %v", lease, err)
	}
}
