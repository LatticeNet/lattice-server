package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// SourceRecord is the last report the server accepted from one collector of
// one node. Status is "unknown" once that report has expired.
type SourceRecord struct {
	Count
	NodeID     string
	Collector  string
	Status     string
	ObservedAt time.Time // when it arrived
	ExpiresAt  time.Time
	// CapturedAt is when the agent looked, by its own clock, to compare with other
	// times of that clock. It is zero for an agent that does not say, and when such
	// a report came after this one.
	CapturedAt time.Time
	// PreviousAt is when the report arrived that FactRecord.Previous comes from. It
	// is zero when there is none.
	PreviousAt time.Time
}

// NodeSnapshot is everything the graph holds about some kinds of entity on a
// set of nodes. Edges are the outgoing ones.
type NodeSnapshot struct {
	Entities []EntityRecord
	Facts    []FactRecord
	Edges    []EdgeRecord
	Sources  []SourceRecord
}

// NodeSnapshot reads the entities of kinds that belong to nodeIDs, with their
// facts and edges, and what each collector of those nodes last reported. It has
// no row limit: the node set bounds it, and a cut list would read as "this
// service does not exist".
func (s *Store) NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (NodeSnapshot, error) {
	return s.nodeSnapshot(ctx, s.now(), nodeIDs, true, kinds)
}

// NodeSnapshotAt is NodeSnapshot with everything fresh that was so at an earlier
// instant. The rows are those of now.
func (s *Store) NodeSnapshotAt(ctx context.Context, at time.Time, nodeIDs []string, kinds ...string) (NodeSnapshot, error) {
	return s.nodeSnapshot(ctx, at, nodeIDs, true, kinds)
}

// NodeEntities is NodeSnapshot without the facts and edges, which are most of it.
func (s *Store) NodeEntities(ctx context.Context, nodeIDs []string, kinds ...string) (NodeSnapshot, error) {
	return s.nodeSnapshot(ctx, s.now(), nodeIDs, false, kinds)
}

func (s *Store) nodeSnapshot(ctx context.Context, at time.Time, nodeIDs []string, whole bool, kinds []string) (NodeSnapshot, error) {
	var out NodeSnapshot
	// One transaction, so a batch that lands between two reads cannot leave an
	// entity without its facts. Read-only, or it would take the write lock.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("graph: begin snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowUnix := at.UTC().Unix()
	for _, nodeID := range nodeIDs {
		for _, kind := range kinds {
			// "0" is the byte after "/": the range holds exactly the ids that start
			// with "<kind>:<node>/", and unlike LIKE it uses the index and has no
			// wildcard for the "_" in node ids.
			from, to := kind+":"+nodeID+"/", kind+":"+nodeID+"0"

			if out.Entities, err = appendRows(ctx, tx, out.Entities, scanEntity, `
SELECT id, source, kind, name, scope, labels_json, declared, origin, observed_at, expires_at
FROM entity WHERE id >= ? AND id < ? ORDER BY id, source`, from, to); err != nil {
				return NodeSnapshot{}, fmt.Errorf("graph: snapshot entities of %s: %w", nodeID, err)
			}
			if !whole {
				continue
			}
			if out.Facts, err = appendRows(ctx, tx, out.Facts, func(rows *sql.Rows) (FactRecord, error) {
				var previous string
				f, err := scanFact(rows, nowUnix, &previous)
				if previous != "" && f.Status == StatusFresh {
					f.Previous = json.RawMessage(previous)
				}
				return f, err
			}, `
SELECT entity, fact_key, origin, source, value_json, observed_at, expires_at, previous_json
FROM fact_current WHERE entity >= ? AND entity < ? ORDER BY entity, fact_key, origin, source`, from, to); err != nil {
				return NodeSnapshot{}, fmt.Errorf("graph: snapshot facts of %s: %w", nodeID, err)
			}
			if out.Edges, err = appendRows(ctx, tx, out.Edges, scanEdge, `
SELECT from_id, rel, to_id, seq, source, attrs_json, origin, observed_at, expires_at
FROM edge WHERE from_id >= ? AND from_id < ? ORDER BY from_id, rel, seq, to_id`, from, to); err != nil {
				return NodeSnapshot{}, fmt.Errorf("graph: snapshot edges of %s: %w", nodeID, err)
			}
		}
		from := len(out.Sources)
		if out.Sources, err = appendRows(ctx, tx, out.Sources, func(rows *sql.Rows) (SourceRecord, error) {
			return scanSource(rows, nowUnix)
		}, `
SELECT node_id, collector, observed_at, expires_at, captured_at, previous_at
FROM collector_state WHERE node_id = ? ORDER BY collector`, nodeID); err != nil {
			return NodeSnapshot{}, fmt.Errorf("graph: snapshot sources of %s: %w", nodeID, err)
		}
		for i := range out.Sources[from:] {
			src := &out.Sources[from+i]
			order, err := readCaptureOrder(ctx, tx, nodeID, src.Collector)
			if err != nil {
				return NodeSnapshot{}, err
			}
			src.Count = order.Count
		}
	}
	out.dropPrevious()
	return out, nil
}

// StartRow says that the last report of a source stands alone, whatever came
// before it.
func (n *NodeSnapshot) StartRow(alone func(SourceRecord) bool) {
	for i := range n.Sources {
		if n.Sources[i].Row > 1 && alone(n.Sources[i]) {
			n.Sources[i].Row = 1
		}
	}
	n.dropPrevious()
}

// dropPrevious keeps FactRecord.Previous only where Row says that there is a
// report before the last one, so that the two can never disagree.
func (n *NodeSnapshot) dropPrevious() {
	follows := map[string]bool{}
	for _, src := range n.Sources {
		follows["agent:"+src.NodeID+"/"+src.Collector] = src.Row >= 2
	}
	for i := range n.Facts {
		if !follows[n.Facts[i].Source] {
			n.Facts[i].Previous = nil
		}
	}
}

func appendRows[T any](ctx context.Context, tx *sql.Tx, out []T, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		rec, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanSource(rows *sql.Rows, nowUnix int64) (SourceRecord, error) {
	var (
		rec                                  SourceRecord
		obsUnix, expUnix, captured, previous int64
	)
	if err := rows.Scan(&rec.NodeID, &rec.Collector, &obsUnix, &expUnix, &captured, &previous); err != nil {
		return SourceRecord{}, err
	}
	rec.ObservedAt = time.Unix(obsUnix, 0).UTC()
	rec.ExpiresAt = time.Unix(expUnix, 0).UTC()
	if captured != 0 {
		rec.CapturedAt = time.UnixMilli(captured).UTC()
	}
	if previous != 0 {
		rec.PreviousAt = time.Unix(previous, 0).UTC()
	}
	rec.Status = StatusFresh
	if nowUnix > expUnix {
		rec.Status = StatusUnknown
	}
	return rec, nil
}
