package tracestore

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	// retainBatch is how many rows one delete statement removes. Retention runs
	// against a store that is being written to, and a single unbounded DELETE
	// would hold the write lock for as long as it takes to walk millions of
	// rows, stalling ingest. Batching releases the lock between statements.
	retainBatch = 500
	// maxRetainBatches bounds one Retain call so a sweeper tick cannot turn into
	// an unbounded run. Hitting it sets RetainResult.Truncated; the next tick
	// continues where this one stopped.
	maxRetainBatches = 400
)

// RetainResult is what one Retain call removed.
type RetainResult struct {
	// Expired counts come from the three TTLs.
	RecordsExpired int64 `json:"records_expired"`
	LinesExpired   int64 `json:"lines_expired"`
	RollupsExpired int64 `json:"rollups_expired"`
	// Evicted counts come from the MaxBytes ceiling, oldest first.
	RecordsEvicted int64 `json:"records_evicted"`
	LinesEvicted   int64 `json:"lines_evicted"`

	BytesBefore int64 `json:"bytes_before"`
	BytesAfter  int64 `json:"bytes_after"`
	// Truncated reports that the batch ceiling was reached with work left. It is
	// surfaced rather than hidden: a store that never gets back under its cap
	// should be visible, not quietly growing.
	Truncated bool `json:"truncated"`
}

// Retain enforces the three TTLs and then the total size ceiling, deleting
// oldest first, and reports what it removed. now is passed in rather than read
// from the clock so the sweeper and the tests drive the same code path.
func (s *Store) Retain(now time.Time) (RetainResult, error) {
	var res RetainResult
	before, err := s.sizeBytes()
	if err != nil {
		return res, err
	}
	res.BytesBefore = before

	// One snapshot of the limits for the whole pass, so an edit landing midway
	// applies from the next pass rather than splitting this one.
	limits := s.Limits()
	budget := maxRetainBatches

	n, spent, err := s.deleteOldest(`DELETE FROM conn_records WHERE rowid IN (
		SELECT rowid FROM conn_records WHERE started_at < ? ORDER BY started_at LIMIT ?)`,
		nanos(now.Add(-limits.RecordTTL)), budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: retain records: %w", err)
	}
	res.RecordsExpired, budget = n, budget-spent

	n, spent, err = s.deleteOldest(`DELETE FROM trace_lines WHERE rowid IN (
		SELECT rowid FROM trace_lines WHERE at < ? ORDER BY at LIMIT ?)`,
		nanos(now.Add(-limits.LineTTL)), budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: retain lines: %w", err)
	}
	res.LinesExpired, budget = n, budget-spent

	n, spent, err = s.deleteOldest(`DELETE FROM rollups_5m WHERE rowid IN (
		SELECT rowid FROM rollups_5m WHERE bucket_start < ? ORDER BY bucket_start LIMIT ?)`,
		nanos(now.Add(-limits.RollupTTL)), budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: retain rollups: %w", err)
	}
	res.RollupsExpired, budget = n, budget-spent

	if err := s.reclaim(); err != nil {
		return res, err
	}
	if err := s.evictToMaxBytes(limits.MaxBytes, &res, &budget); err != nil {
		return res, err
	}

	after, err := s.sizeBytes()
	if err != nil {
		return res, err
	}
	res.BytesAfter = after
	if budget <= 0 {
		res.Truncated = true
	}
	return res, nil
}

// evictToMaxBytes deletes oldest-first until the database is under the ceiling.
// Records go first because they are the bulk and the oldest ones are the least
// useful; only when there are none left does it fall back to raw lines, so the
// sweep still converges on a store that holds nothing but session lines.
func (s *Store) evictToMaxBytes(maxBytes int64, res *RetainResult, budget *int) error {
	for *budget > 0 {
		size, err := s.sizeBytes()
		if err != nil {
			return err
		}
		if size <= maxBytes {
			return nil
		}
		n, spent, err := s.deleteOldest(`DELETE FROM conn_records WHERE rowid IN (
			SELECT rowid FROM conn_records ORDER BY started_at LIMIT ?)`, nil, 1)
		if err != nil {
			return fmt.Errorf("tracestore: evict records: %w", err)
		}
		*budget -= spent
		res.RecordsEvicted += n
		if n == 0 {
			m, spent, err := s.deleteOldest(`DELETE FROM trace_lines WHERE rowid IN (
				SELECT rowid FROM trace_lines ORDER BY at LIMIT ?)`, nil, 1)
			if err != nil {
				return fmt.Errorf("tracestore: evict lines: %w", err)
			}
			*budget -= spent
			res.LinesEvicted += m
			if m == 0 {
				// Nothing left to delete and still over the ceiling. That means
				// the floor is schema and free-page overhead, not data; report
				// rather than spin.
				return nil
			}
		}
		if err := s.reclaim(); err != nil {
			return err
		}
	}
	return nil
}

// deleteOldest runs a batched delete and returns the rows removed and the
// batches spent. cutoff is nil for the size-driven sweep, which has no time
// bound and deletes the oldest rows outright.
func (s *Store) deleteOldest(query string, cutoff any, budget int) (int64, int, error) {
	var (
		total   int64
		batches int
	)
	for batches < budget {
		s.mu.Lock()
		var (
			args []any
		)
		if cutoff != nil {
			args = []any{cutoff, retainBatch}
		} else {
			args = []any{retainBatch}
		}
		out, err := s.db.Exec(query, args...)
		s.mu.Unlock()
		if err != nil {
			return total, batches, err
		}
		n, err := out.RowsAffected()
		if err != nil {
			return total, batches, err
		}
		batches++
		total += n
		if n < retainBatch {
			break
		}
	}
	return total, batches, nil
}

// reclaim hands freed pages back to the filesystem. Without it a delete only
// marks pages free inside the file, the file never shrinks, and the MaxBytes
// sweep would delete forever without the measured size moving. It is a no-op on
// a database that predates incremental auto-vacuum, which is why Open records
// whether the mode took.
func (s *Store) reclaim() error {
	if !s.autoVacuum {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("PRAGMA incremental_vacuum"); err != nil {
		return fmt.Errorf("tracestore: incremental vacuum: %w", err)
	}
	return nil
}

// PruneResult reports what an explicit prune call removed.
type PruneResult struct {
	RecordsDeleted int64 `json:"records_deleted"`
	LinesDeleted   int64 `json:"lines_deleted"`
	RollupsDeleted int64 `json:"rollups_deleted"`
	Truncated      bool  `json:"truncated,omitempty"`
}

// deleteBatched deletes rows matching where in bounded batches of retainBatch,
// releasing s.mu between batches so concurrent ingest is never stalled.
func (s *Store) deleteBatched(ctx context.Context, table, where string, args []any, budget *int) (int64, error) {
	query := "DELETE FROM " + table + " WHERE rowid IN (SELECT rowid FROM " + table
	if where != "" {
		query += " WHERE " + where
	}
	query += " LIMIT ?)"
	callArgs := append(append([]any(nil), args...), retainBatch)
	var total int64
	for *budget > 0 {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		s.mu.Lock()
		out, err := s.db.ExecContext(ctx, query, callArgs...)
		s.mu.Unlock()
		if err != nil {
			return total, err
		}
		n, err := out.RowsAffected()
		if err != nil {
			return total, err
		}
		*budget--
		total += n
		if n < retainBatch {
			break
		}
	}
	return total, nil
}

// PruneSessions deletes the raw lines and connection records that belong to the
// named capture sessions in bounded batches, and reclaims freed pages.
func (s *Store) PruneSessions(ctx context.Context, sessionIDs []string) (PruneResult, error) {
	clause, args := inClause("session_id", sessionIDs)
	if clause == "" {
		return PruneResult{}, nil
	}
	var res PruneResult
	budget := maxRetainBatches
	n, err := s.deleteBatched(ctx, "trace_lines", clause, args, &budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: prune session lines: %w", err)
	}
	res.LinesDeleted = n

	csClause, csArgs := inClause("cs.session_id", sessionIDs)
	recWhere := `EXISTS (
		SELECT 1 FROM conn_record_sessions cs
		WHERE cs.node_id = conn_records.node_id
		  AND cs.core_generation = conn_records.core_generation
		  AND cs.log_id = conn_records.log_id
		  AND cs.started_at = conn_records.started_at
		  AND ` + csClause + `)`
	m, err := s.deleteBatched(ctx, "conn_records", recWhere, csArgs, &budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: prune session records: %w", err)
	}
	res.RecordsDeleted = m
	res.Truncated = budget <= 0
	_ = s.reclaim()
	return res, nil
}

// PruneFilter selects connection records (and optionally rollups) to delete.
type PruneFilter struct {
	Before       time.Time
	NodeIDs      []string
	SessionIDs   []string
	CloseReasons []string
	DstContains  string
	All          bool
	ClearRollups bool
}

// PruneRecords deletes connection records matching f in bounded batches and
// reclaims freed pages.
func (s *Store) PruneRecords(ctx context.Context, f PruneFilter) (PruneResult, error) {
	where := []string{}
	args := []any{}
	if !f.All {
		if !f.Before.IsZero() {
			where = append(where, "started_at < ?")
			args = append(args, nanos(f.Before))
		}
		addIn := func(column string, values []string) {
			clause, in := inClause(column, values)
			if clause == "" {
				return
			}
			where = append(where, clause)
			args = append(args, in...)
		}
		addIn("node_id", f.NodeIDs)
		addIn("close_reason", f.CloseReasons)
		if needle := strings.TrimSpace(f.DstContains); needle != "" {
			where = append(where, `dst_host LIKE ? ESCAPE '\'`)
			args = append(args, "%"+escapeLike(needle)+"%")
		}
		if clause, in := inClause("cs.session_id", f.SessionIDs); clause != "" {
			where = append(where, `EXISTS (SELECT 1 FROM conn_record_sessions cs
				WHERE cs.node_id = conn_records.node_id
				  AND cs.core_generation = conn_records.core_generation
				  AND cs.log_id = conn_records.log_id
				  AND cs.started_at = conn_records.started_at
				  AND `+clause+`)`)
			args = append(args, in...)
		}
	}

	var res PruneResult
	budget := maxRetainBatches
	n, err := s.deleteBatched(ctx, "conn_records", strings.Join(where, " AND "), args, &budget)
	if err != nil {
		return res, fmt.Errorf("tracestore: prune records: %w", err)
	}
	res.RecordsDeleted = n

	if f.All {
		m, err := s.deleteBatched(ctx, "trace_lines", "", nil, &budget)
		if err != nil {
			return res, fmt.Errorf("tracestore: prune lines: %w", err)
		}
		res.LinesDeleted = m
	} else if lClause, lArgs := inClause("session_id", f.SessionIDs); lClause != "" {
		lWhere := []string{lClause}
		if nClause, nArgs := inClause("node_id", f.NodeIDs); nClause != "" {
			lWhere = append(lWhere, nClause)
			lArgs = append(lArgs, nArgs...)
		}
		m, err := s.deleteBatched(ctx, "trace_lines", strings.Join(lWhere, " AND "), lArgs, &budget)
		if err != nil {
			return res, fmt.Errorf("tracestore: prune session lines: %w", err)
		}
		res.LinesDeleted = m
	}

	if f.ClearRollups {
		rWhere := []string{}
		rArgs := []any{}
		if !f.All {
			if !f.Before.IsZero() {
				rWhere = append(rWhere, "bucket_start < ?")
				rArgs = append(rArgs, nanos(f.Before))
			}
			if clause, in := inClause("node_id", f.NodeIDs); clause != "" {
				rWhere = append(rWhere, clause)
				rArgs = append(rArgs, in...)
			}
		}
		ro, err := s.deleteBatched(ctx, "rollups_5m", strings.Join(rWhere, " AND "), rArgs, &budget)
		if err != nil {
			return res, fmt.Errorf("tracestore: prune rollups: %w", err)
		}
		res.RollupsDeleted = ro
	}

	res.Truncated = budget <= 0
	_ = s.reclaim()
	return res, nil
}
