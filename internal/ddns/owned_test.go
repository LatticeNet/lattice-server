package ddns

import (
	"errors"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
)

func TestAnOwnedRecordIsTheOnlyOneThatChanges(t *testing.T) {
	const name = "app.example.com"
	want := OwnedRecord{Type: "A", Name: name, Content: "203.0.113.7", Proxied: true, TTL: 300, Comment: "Managed by Lattice publish pub_1"}

	t.Run("created, changed by its id, and left alone once somebody else changed it", func(t *testing.T) {
		fake, cf := fakeCloudflare(t)
		id, err := cf.UpsertOwnedRecord(t.Context(), want, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rec := onlyRecord(t, fake, name); rec.ID != id || rec.Content != want.Content || !rec.Proxied || rec.TTL != 1 || rec.Comment != want.Comment {
			t.Fatalf("record = %+v", rec)
		}
		own := want
		own.ID = id
		next := want
		next.Content = "203.0.113.8"
		if again, err := cf.UpsertOwnedRecord(t.Context(), next, &own); err != nil || again != id {
			t.Fatalf("id %q, %v", again, err)
		}
		// own still says .7, as if somebody had changed the record since.
		var foreign *ForeignRecordError
		if err := cf.CheckOwned(t.Context(), name, &own); !errors.As(err, &foreign) || !foreign.Changed {
			t.Fatalf("a changed record: %v", err)
		}
		if _, err := cf.UpsertOwnedRecord(t.Context(), want, &own); !errors.As(err, &foreign) {
			t.Fatalf("a changed record was written: %v", err)
		}
		if rec := onlyRecord(t, fake, name); rec.Content != "203.0.113.8" {
			t.Fatalf("record = %+v", rec)
		}
	})
	t.Run("another record at the name", func(t *testing.T) {
		fake, cf := fakeCloudflare(t)
		fake.Seed(cffake.Record{Type: "TXT", Name: name, Content: "v=spf1 -all"})
		var foreign *ForeignRecordError
		if _, err := cf.UpsertOwnedRecord(t.Context(), want, nil); !errors.As(err, &foreign) || foreign.Changed || Classify(err) != FailureConflict {
			t.Fatalf("got %v", err)
		}
		if n := len(fake.Writes()); n != 0 {
			t.Fatalf("%d writes", n)
		}
	})
	t.Run("a zone the token does not reach", func(t *testing.T) {
		_, cf := fakeCloudflare(t)
		if ok, err := cf.Covers(t.Context(), "app.elsewhere.net"); ok || err != nil {
			t.Fatalf("covers %v, %v", ok, err)
		}
		if ok, err := cf.Covers(t.Context(), name); !ok || err != nil {
			t.Fatalf("covers %v, %v", ok, err)
		}
	})
}
