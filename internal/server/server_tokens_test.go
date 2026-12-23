package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

type createdToken struct {
	ID    string    `json:"id"`
	Token string    `json:"token"`
	View  tokenView `json:"view"`
}

func mustCreateToken(t *testing.T, h http.Handler, cookies []*http.Cookie, csrf, body string) createdToken {
	t.Helper()
	res := doJSON(t, h, http.MethodPost, "/api/tokens", body, cookies, csrf)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token create: %d", res.StatusCode)
	}
	return decodeBody[createdToken](t, res)
}

func bearerFrom(t *testing.T, h http.Handler, method, path, body, token, address string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.RemoteAddr = address + ":4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func TestTokenLifetimeIsBounded(t *testing.T) {
	handler, _ := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	for body, want := range map[string]int{
		`{"name":"none","scopes":["node:read"]}`:                                                 http.StatusBadRequest,
		`{"name":"long","scopes":["node:read"],"ttl_hours":2161}`:                                http.StatusBadRequest,
		`{"name":"most","scopes":["node:read"],"ttl_hours":2160}`:                                http.StatusOK,
		`{"name":"agent","tier":"automation","scopes":["node:read"]}`:                            http.StatusOK,
		`{"name":"bad net","scopes":["node:read"],"ttl_hours":1,"allowed_networks":["nowhere"]}`: http.StatusBadRequest,
	} {
		res := doJSON(t, handler, http.MethodPost, "/api/tokens", body, cookies, csrf)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: got %d, want %d", body, res.StatusCode, want)
		}
	}
}

func TestTokenWithoutExpiryKeepsWorkingAndIsMarked(t *testing.T) {
	handler, st := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	made := mustCreateToken(t, handler, cookies, csrf, `{"name":"old","scopes":["node:read"],"ttl_hours":1}`)
	if made.View.NoExpiry {
		t.Fatal("a token with an expiry is marked as having none")
	}
	tok, _ := st.Token(made.ID)
	tok.ExpiresAt = time.Time{}
	if err := st.UpsertToken(tok); err != nil {
		t.Fatal(err)
	}
	res := bearerFrom(t, handler, http.MethodGet, "/api/nodes", "", made.Token, "192.0.2.8")
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a token without an expiry answered %d", res.StatusCode)
	}
	views := decodeBody[[]tokenView](t, doJSON(t, handler, http.MethodGet, "/api/tokens", "", cookies, ""))
	if len(views) != 1 || !views[0].NoExpiry || views[0].LastUsedAt == nil || views[0].LastUsedAddress != "192.0.2.8" {
		t.Fatalf("token list = %+v", views)
	}
}

func TestTokenIsAcceptedOnlyFromItsNetworks(t *testing.T) {
	handler, st := newTestServer(t)
	cookies, csrf := loginSession(t, handler)
	made := mustCreateToken(t, handler, cookies, csrf,
		`{"name":"confined","scopes":["*"],"ttl_hours":1,"allowed_networks":["198.51.100.0/24","2001:db8::1"]}`)
	for address, want := range map[string]int{
		"198.51.100.9": http.StatusOK, "[2001:db8::1]": http.StatusOK,
		"192.0.2.9": http.StatusUnauthorized, "[2001:db8::2]": http.StatusUnauthorized,
	} {
		res := bearerFrom(t, handler, http.MethodGet, "/api/nodes", "", made.Token, address)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("from %s: got %d, want %d", address, res.StatusCode, want)
		}
	}
	ev := auditByActionAndScope(t, st, "token.auth", "")
	if ev.Decision != "deny" || ev.TokenID != made.ID || ev.Metadata["source_ip"] == "" {
		t.Fatalf("refusal audit = %+v", ev)
	}
	if got := st.TokenAccess(made.ID).LastUsedAddress; got != "198.51.100.9" && got != "2001:db8::1" {
		t.Fatalf("a refused address was recorded as a use: %q", got)
	}

	// Its own tokens stay inside the same networks.
	mint := func(networks string) *http.Response {
		return bearerFrom(t, handler, http.MethodPost, "/api/tokens", `{"name":"child","scopes":["node:read"],"ttl_hours":1`+networks+`}`, made.Token, "198.51.100.9")
	}
	wider := mint(`,"allowed_networks":["198.51.0.0/16"]`)
	wider.Body.Close()
	if wider.StatusCode != http.StatusForbidden {
		t.Fatalf("a wider child token: got %d, want 403", wider.StatusCode)
	}
	if child := decodeBody[createdToken](t, mint(`,"allowed_networks":["198.51.100.7"]`)); len(child.View.AllowedNetworks) != 1 {
		t.Fatalf("narrower child: %+v", child.View)
	}
	if child := decodeBody[createdToken](t, mint("")); len(child.View.AllowedNetworks) != 2 {
		t.Fatalf("a child without networks should take over the parent's: %+v", child.View)
	}
}

func TestAccountChangesShowAndRevokeTokens(t *testing.T) {
	type answer struct {
		Tokens        []tokenView `json:"tokens"`
		TokensRevoked int         `json:"tokens_revoked"`
	}
	usable := func(t *testing.T, h http.Handler, token string) bool {
		t.Helper()
		res := bearerFrom(t, h, http.MethodGet, "/api/me", "", token, "192.0.2.1")
		defer res.Body.Close()
		return res.StatusCode == http.StatusOK
	}
	for _, revoke := range []bool{false, true} {
		handler, st := newTestServer(t)
		cookies, csrf := loginSession(t, handler)
		body := map[string]any{"current_password": testAdminPass, "new_password": "new correct horse battery staple"}
		if revoke {
			body["revoke_tokens"] = true
		}
		made := mustCreateToken(t, handler, cookies, csrf, `{"name":"a","scopes":["node:read"],"ttl_hours":1}`)
		assertSettled := func(what string, got answer, token string) {
			t.Helper()
			if revoke && (got.TokensRevoked != 1 || len(got.Tokens) != 0) || !revoke && (got.TokensRevoked != 0 || len(got.Tokens) != 1) {
				t.Fatalf("%s, revoke=%t: %+v", what, revoke, got)
			}
			if usable(t, handler, token) == revoke {
				t.Fatalf("%s, revoke=%t: the token's state does not match the answer", what, revoke)
			}
		}

		if err := st.UpsertUser(model.User{ID: "user-b", Username: "b", Scopes: []string{"node:read", "task:run"}}); err != nil {
			t.Fatal(err)
		}
		other := mustCreateToken(t, handler, cookies, csrf, `{"name":"b","scopes":["node:read"],"ttl_hours":1}`)
		tok, _ := st.Token(other.ID)
		tok.ActorID = "user-b"
		if err := st.UpsertToken(tok); err != nil {
			t.Fatal(err)
		}
		demote, _ := json.Marshal(map[string]any{"id": "user-b", "scopes": []string{"node:read"}, "revoke_tokens": revoke})
		res := doJSON(t, handler, http.MethodPost, "/api/users/update", string(demote), cookies, csrf)
		assertSettled("demotion", decodeBody[answer](t, res), other.Token)

		res = doJSON(t, handler, http.MethodPost, "/api/auth/password", string(mustJSON(t, body)), cookies, csrf)
		assertSettled("password change", decodeBody[answer](t, res), made.Token)
	}
}

func TestNetworkWithin(t *testing.T) {
	parents := []string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.4"}
	for network, want := range map[string]bool{
		"10.1.0.0/16": true, "10.1.2.3": true, "2001:db8:1::/48": true, "192.0.2.4": true, "192.0.2.4/32": true,
		"0.0.0.0/0": false, "192.0.2.0/24": false, "11.0.0.1": false, "::/0": false,
	} {
		if got := networkWithin(parents, network); got != want {
			t.Errorf("networkWithin(%s) = %t, want %t", network, got, want)
		}
	}
}
