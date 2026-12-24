package ddns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// OwnedRecord is a record that Lattice creates for one name and changes later by
// its id, never by its name: whatever else is at the name belongs to somebody.
type OwnedRecord struct {
	ID      string
	Type    string
	Name    string
	Content string
	Proxied bool
	TTL     int
	Comment string
}

// ForeignRecordError says that a name has a record which Lattice did not write, or
// which was changed after Lattice wrote it.
type ForeignRecordError struct {
	Name    string
	Record  ExistingRecord
	Changed bool
}

func (e *ForeignRecordError) Error() string {
	typ := strings.ToUpper(e.Record.Type)
	if e.Changed {
		return fmt.Sprintf("the record of Lattice at %s was changed in Cloudflare and is now %s %s record with %s; Lattice leaves it alone", e.Name, article(typ), typ, oneLine(e.Record.Content, cfErrorMessageMax))
	}
	return fmt.Sprintf("%s already has %s %s record with %s that Lattice did not create", e.Name, article(typ), typ, oneLine(e.Record.Content, cfErrorMessageMax))
}

// Covers reports whether the token reaches the zone of name.
func (c *Cloudflare) Covers(ctx context.Context, name string) (bool, error) {
	_, err := c.zoneFor(ctx, name)
	var none *ConfigError
	if errors.As(err, &none) {
		return false, nil
	}
	return err == nil, err
}

// CheckOwned refuses a name with anything on it but own, as Lattice wrote it. own
// is nil when Lattice has no record there. It only reads.
func (c *Cloudflare) CheckOwned(ctx context.Context, name string, own *OwnedRecord) error {
	zone, err := c.zoneFor(ctx, name)
	if err != nil {
		return err
	}
	_, err = c.owned(ctx, zone.ID, name, own)
	return err
}

// owned reports whether own is still there.
func (c *Cloudflare) owned(ctx context.Context, zoneID, name string, own *OwnedRecord) (bool, error) {
	recs, err := c.listAt(ctx, zoneID, name)
	if err != nil {
		return false, err
	}
	found := false
	for _, rec := range recs {
		if own == nil || rec.ID != own.ID {
			return false, &ForeignRecordError{Name: name, Record: rec.existing()}
		}
		if !strings.EqualFold(rec.Type, own.Type) || NormalizeHost(rec.Content) != NormalizeHost(own.Content) {
			return false, &ForeignRecordError{Name: name, Record: rec.existing(), Changed: true}
		}
		found = true
	}
	return found, nil
}

// UpsertOwnedRecord creates want, or changes own into it, and returns the id of the
// record. It looks at the name again first, and writes nothing beside a foreign
// record.
func (c *Cloudflare) UpsertOwnedRecord(ctx context.Context, want OwnedRecord, own *OwnedRecord) (string, error) {
	zone, err := c.zoneFor(ctx, want.Name)
	if err != nil {
		return "", err
	}
	exists, err := c.owned(ctx, zone.ID, want.Name, own)
	if err != nil {
		return "", err
	}
	if want.Proxied {
		want.TTL = 1 // how Cloudflare spells automatic, the only one a proxied record has
	}
	payload := cfWrite{Type: want.Type, Name: want.Name, Content: want.Content, TTL: want.TTL, Proxied: &want.Proxied, Comment: &want.Comment}
	method, path := http.MethodPost, fmt.Sprintf("/zones/%s/dns_records", zone.ID)
	if exists {
		method, path = http.MethodPatch, path+"/"+own.ID
	}
	var written cfRecord
	if err := c.do(ctx, method, path, payload, &written); err != nil {
		return "", c.explainConflict(ctx, zone.ID, Record{Type: want.Type, Name: want.Name}, err)
	}
	if written.ID == "" {
		return "", errors.New("cloudflare: the answer to a write names no record")
	}
	return written.ID, nil
}
