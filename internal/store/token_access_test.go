package store

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/secret"
)

// A token's networks survive a restart and the offline migrate round trip:
// losing them would open the token to every address.
func TestTokenAccessPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s, err := OpenWithCipher(path, secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(model.Token{ID: "token-a", ActorID: "user-a"}, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchToken("token-a", "192.0.2.7", time.Now()); err != nil {
		t.Fatal(err)
	}
	want := TokenAccess{AllowedNetworks: []string{"192.0.2.0/24"}, LastUsedAddress: "192.0.2.7"}
	reopened, err := OpenWithCipher(path, secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.TokenAccess("token-a"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen: %+v, want %+v", got, want)
	}
	bolt, err := OpenBoltState(filepath.Join(dir, "state.db"), secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	if err := bolt.ImportState(reopened.state); err != nil {
		t.Fatal(err)
	}
	exported, err := bolt.ExportState()
	if err != nil {
		t.Fatal(err)
	}
	if got := exported.TokenAccess["token-a"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("after the migrate round trip: %+v, want %+v", got, want)
	}
}

func TestTokenUseWritesAtMostOnceAMinute(t *testing.T) {
	s, err := OpenWithCipher(filepath.Join(t.TempDir(), "state.json"), secret.Disabled())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(model.Token{ID: "token-a"}, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	before := s.testPersistCalls
	// Two addresses taking turns every second for three minutes.
	for i := 0; i < 180; i++ {
		address := []string{"192.0.2.1", "198.51.100.1"}[i%2]
		if err := s.TouchToken("token-a", address, at.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if got := s.TokenAccess("token-a").LastUsedAddress; got != address {
			t.Fatalf("last address %q, want %q", got, address)
		}
	}
	if n := s.testPersistCalls - before; n < 1 || n > 3 {
		t.Fatalf("three minutes of use wrote the state %d times, want 1 to 3", n)
	}
	// The same address writes nothing of its own; Close or the next write
	// carries it.
	before = s.testPersistCalls
	last := at.Add(time.Hour)
	if err := s.TouchToken("token-a", "198.51.100.1", last); err != nil {
		t.Fatal(err)
	}
	if s.testPersistCalls != before || !s.clocksUnflushed {
		t.Fatal("a use from the known address should ride the next write")
	}
	if tok, _ := s.Token("token-a"); !tok.LastUsedAt.Equal(last) {
		t.Fatalf("last used at %s, want %s", tok.LastUsedAt, last)
	}
}
