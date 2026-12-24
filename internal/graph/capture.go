package graph

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// This file alone decides which reports follow each other. A batch is identified
// by when the agent captured it, by the clock of the node. That clock can be set,
// and a batch can be held up on its way, and one capture out of order looks the
// same in both cases. Two of them tell: after a clock was set they rise as they
// arrive.

// Count is the place of a report among those of its collector. Whoever needs two
// reports in a row goes by it and never by times, or by how often it looked.
type Count struct {
	// Seq is one more for every batch that is not just a repetition, also for one
	// that proves nothing.
	Seq int64
	// Row is how many reports up to this one came in a row: 1 for the first one
	// after anything that breaks a row, and 0 while the stored report is not to be
	// counted.
	Row int64
}

// After compares a report with the last one that was looked at. inARow is false
// also when one between them was missed.
func (c Count) After(last Count) (isNew, inARow bool) {
	return c.Seq != last.Seq, c.Row >= 2 && c.Seq == last.Seq+1
}

// captureOrder is what is known about the captures of one node and collector.
// It outlives the rows of the collector, and collectors that replace each other
// share it.
type captureOrder struct {
	Count
	known, knownAt int64 // the last capture that counted and when it arrived, in milliseconds
	// candidate is a capture out of order that arrived since then, at candidateAt.
	// The next one that rises with it starts a new order.
	candidate, candidateAt int64
}

// placement is what becomes of a batch.
type placement int

const (
	placeSkip  placement = iota // it changes no rows
	placeStore                  // it is the latest
	// placeDoubt: it is shown, because nothing better is there, and stored as
	// expired, so that every reader takes it for unknown.
	placeDoubt
	// placeInterrupt: it does not say when it was captured. The rows stay, and
	// nothing is concluded from them until the next report.
	placeInterrupt
)

// place decides about a batch that arrives now and counts it. ttl is how long it
// is valid, current says that the stored one still is, and same that the stored
// one is of the same collector and not of one that this one replaces. All times
// are in milliseconds.
func (o *captureOrder) place(captured, now, ttl int64, current, same bool) placement {
	if captured != 0 && (captured == o.known || captured == o.candidate) {
		return placeSkip // a repetition, whatever became of it the first time
	}
	o.Seq++
	take := func(row int64) placement {
		*o = captureOrder{Count: Count{o.Seq, row}, known: captured, knownAt: now}
		return placeStore
	}
	// One that is ahead by more than the time that passed was taken by another
	// clock: the clock was set forward, or it was set back while the batch was on
	// its way.
	if captured != 0 && (o.known == 0 || captured > o.known && captured-o.known <= now-o.knownAt+ttl) {
		if o.known != 0 && same && o.Row > 0 && captured-o.known <= 2*ttl && now-o.knownAt <= 2*ttl {
			return take(o.Row + 1)
		}
		return take(1) // the first one, or nobody knows what happened since the last
	}
	// A clock runs as fast as its batches arrive. Those that were held up do not
	// keep their distance: they arrive together, or long after each other.
	rise, gap := captured-o.candidate, now-o.candidateAt
	if captured != 0 && o.candidate != 0 && rise > 0 && gap <= 2*rise && rise <= 2*gap && gap <= 2*ttl {
		return take(1)
	}
	o.Row = 0
	switch {
	case captured == 0 && o.known == 0:
		return placeStore // an agent that never says when
	case captured == 0 && current:
		return placeInterrupt
	case captured != 0:
		o.candidate, o.candidateAt = captured, now
		if current {
			return placeSkip
		}
	}
	return placeDoubt
}

// ReplayedAfter is how long a batch has to wait on its node to count as replayed.
const ReplayedAfter = 30 * time.Second

// waited is how long a batch was held on its node, by the clock of the node, before
// it was sent. An agent that does not say sent it at once.
func waited(batch model.FactBatch) time.Duration {
	if batch.SentAt.IsZero() || batch.ObservedAt.IsZero() {
		return 0
	}
	return min(max(batch.SentAt.Sub(batch.ObservedAt), 0), MaxFactTTLSec*time.Second)
}

// countsFrom is when a batch would have arrived without the wait, by the clock of
// this server, so what it says is as old as it is, and place sees the batches of an
// outage as far apart as they were captured. Both clocks may be wrong: it is never
// before the last batch that counted, nor after now.
func countsFrom(batch model.FactBatch, order captureOrder, now time.Time) time.Time {
	at := max(order.knownAt, now.UnixMilli()-waited(batch).Milliseconds())
	return time.UnixMilli(min(at, now.UnixMilli())).UTC()
}

// captureFamily names a collector and the one it replaces alike.
func captureFamily(collector string) string {
	if other, ok := replacedCollectors[collector]; ok {
		return min(collector, other)
	}
	return collector
}

func readCaptureOrder(ctx context.Context, tx *sql.Tx, nodeID, collector string) (captureOrder, error) {
	var o captureOrder
	err := tx.QueryRowContext(ctx, `SELECT seq, row_count, known, known_at, candidate, candidate_at FROM capture_order WHERE node_id = ? AND collector = ?`,
		nodeID, captureFamily(collector)).Scan(&o.Seq, &o.Row, &o.known, &o.knownAt, &o.candidate, &o.candidateAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return o, fmt.Errorf("graph: read capture order: %w", err)
	}
	return o, nil
}

func (o captureOrder) store(ctx context.Context, tx *sql.Tx, nodeID, collector string) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO capture_order (node_id, collector, seq, row_count, known, known_at, candidate, candidate_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id, collector) DO UPDATE SET
	seq=excluded.seq, row_count=excluded.row_count, known=excluded.known, known_at=excluded.known_at, candidate=excluded.candidate, candidate_at=excluded.candidate_at
`, nodeID, captureFamily(collector), o.Seq, o.Row, o.known, o.knownAt, o.candidate, o.candidateAt)
	if err != nil {
		return fmt.Errorf("graph: store capture order: %w", err)
	}
	return nil
}

// keptFacts are the facts whose value in the report before the last one is kept,
// for what has to hold twice.
const keptFacts = `('service.listen', 'service.state')`

type factID struct{ entity, key string }

func readKeptFacts(ctx context.Context, tx *sql.Tx, source string) (map[factID]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT entity, fact_key, value_json FROM fact_current WHERE source = ? AND origin = ? AND fact_key IN `+keptFacts, source, OriginObserved)
	if err != nil {
		return nil, fmt.Errorf("graph: read the last report: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[factID]string{}
	for rows.Next() {
		var id factID
		var value string
		if err := rows.Scan(&id.entity, &id.key, &value); err != nil {
			return nil, err
		}
		out[id] = value
	}
	return out, rows.Err()
}

// addColumns brings the tables of an older server up to date. A server that does
// not know the columns leaves them alone and at their default.
func addColumns(db *sql.DB) error {
	for _, c := range []struct{ table, name, definition string }{
		{"collector_state", "captured_at", "INTEGER NOT NULL DEFAULT 0"},
		{"collector_state", "previous_at", "INTEGER NOT NULL DEFAULT 0"},
		{"fact_current", "previous_json", "TEXT NOT NULL DEFAULT ''"},
	} {
		var has int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.name).Scan(&has); err != nil {
			return fmt.Errorf("graph: read columns: %w", err)
		}
		if has > 0 {
			continue
		}
		if _, err := db.Exec(strings.Join([]string{"ALTER TABLE", c.table, "ADD COLUMN", c.name, c.definition}, " ")); err != nil {
			return fmt.Errorf("graph: add %s: %w", c.name, err)
		}
	}
	return nil
}
