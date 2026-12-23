package store

import (
	"encoding/json"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// newerState holds the fields that the next release adds to the state. This one
// gives them no meaning: it writes back what it read, so going back to it and
// forward again keeps them. That release replaces this type with its own.
type newerState struct {
	ServiceLedger       json.RawMessage `json:"service_ledger,omitempty"`
	ServiceLedgerSealed json.RawMessage `json:"service_ledger_sealed,omitempty"`
}

// The meta keys keep the fields through the offline migrate round trip.
var (
	boltKeyServiceLedger       = []byte("service_ledger")
	boltKeyServiceLedgerSealed = []byte("service_ledger_sealed")
)

func putBoltNewerState(tx *bolt.Tx, n newerState) error {
	meta := tx.Bucket(boltBucketMeta)
	put := func(key []byte, raw json.RawMessage) error {
		if len(raw) == 0 {
			return meta.Delete(key)
		}
		return meta.Put(key, raw)
	}
	if err := put(boltKeyServiceLedger, n.ServiceLedger); err != nil {
		return err
	}
	return put(boltKeyServiceLedgerSealed, n.ServiceLedgerSealed)
}

func readBoltNewerState(tx *bolt.Tx) newerState {
	meta := tx.Bucket(boltBucketMeta)
	if meta == nil {
		return newerState{}
	}
	// A bbolt value is valid only inside its transaction.
	return newerState{ServiceLedger: slices.Clone(meta.Get(boltKeyServiceLedger)), ServiceLedgerSealed: slices.Clone(meta.Get(boltKeyServiceLedgerSealed))}
}
