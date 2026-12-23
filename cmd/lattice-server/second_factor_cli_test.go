package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func TestSecondFactorsAreRemovedOffline(t *testing.T) {
	for _, hot := range []bool{false, true} {
		dir := t.TempDir()
		state, hotPath := filepath.Join(dir, "state.json"), ""
		if hot {
			hotPath = filepath.Join(dir, "hot.db")
		}
		open := func() *store.Store {
			t.Helper()
			key, err := secret.Resolve(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			st, err := store.OpenWithCipher(state, key.Cipher)
			if err != nil {
				t.Fatal(err)
			}
			if hot {
				if err := st.EnableRuntimeBoltHotStore(hotPath); err != nil {
					t.Fatal(err)
				}
			}
			return st
		}
		st := open()
		for _, name := range []string{"op", "other"} {
			if err := st.UpsertUser(model.User{ID: "user-" + name, Username: name, PasswordHash: "kept", TOTPEnabled: true, TOTPSecret: "secret", RecoveryCodeHashes: []string{"h"}, SecurityEpoch: 3}); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"1", "2"} {
				if err := st.UpsertWebAuthnCredential(auth.WebAuthnCredential{ID: name + key, UserID: "user-" + name, CredentialID: []byte(name + key)}); err != nil {
					t.Fatal(err)
				}
			}
		}
		run := func(user string) (string, error) {
			var out, errOut bytes.Buffer
			err := runSecondFactorCLI([]string{"remove", "-user", user, "-data", state, "-runtime-bolt-hot-store", hotPath}, &out, &errOut)
			return out.String() + errOut.String(), err
		}

		// A server holds the lock for as long as it runs.
		serving, err := lockState(state, false)
		if err != nil {
			t.Fatal(err)
		}
		second, err := lockState(state, false)
		if err != nil {
			t.Fatalf("a server that takes over cannot start: %v", err)
		}
		_ = second.Close()
		if _, err := run("op"); err == nil || !strings.Contains(err.Error(), "stop the server") {
			t.Fatalf("while the server runs: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		_ = serving.Close()

		if _, err := run("nobody"); err == nil {
			t.Fatal("an unknown account was accepted")
		}
		if out, err := run("op"); err != nil || !strings.Contains(out, "passkeys removed: 2") {
			t.Fatalf("remove: %v %s", err, out)
		}
		st = open()
		op, _ := st.User("user-op")
		if op.TOTPEnabled || op.TOTPSecret != "" || len(op.RecoveryCodeHashes) != 0 || st.CountWebAuthnCredentialsByUser("user-op") != 0 {
			t.Fatalf("factors left: %+v", op)
		}
		if op.PasswordHash != "kept" || op.SecurityEpoch != 4 {
			t.Fatalf("password %q, epoch %d", op.PasswordHash, op.SecurityEpoch)
		}
		other, _ := st.User("user-other")
		if !other.TOTPEnabled || st.CountWebAuthnCredentialsByUser("user-other") != 2 {
			t.Fatal("another account changed")
		}
		audited := false
		for _, ev := range st.AuditEvents() {
			audited = audited || ev.Action == "second_factor.remove" && ev.Metadata["target"] == "user-op"
		}
		if !audited {
			t.Fatal("no audit record")
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
