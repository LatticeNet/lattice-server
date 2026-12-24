// Package graph implements the rebuildable SQLite-backed universal asset,
// relation, fact, cost, and drift read projection for Lattice (Design 34).
//
// Core principles enforced here:
//   - Core never switches on Entity.Kind; kinds are open, relations are closed.
//   - Fact keys are strictly validated against an explicit allowlist registry so
//     an agent bug or stray payload can never smuggle secrets into the graph.
//   - Expired facts read as status "unknown" rather than stale last-known-good.
//   - Every row is reconstructible from authoritative sources (state.json, plans,
//     and agent/import fact batches), so graph.db is never a second write truth.
package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	_ "modernc.org/sqlite"
)

const (
	MaxDeclaredBytes  = 4 << 10 // 4 KiB cap on operator-declared metadata
	MaxFactValueBytes = 16 << 10
	MaxBatchEntities  = 512
	MaxBatchEdges     = 1024
	MaxBatchFacts     = 2048
	MaxNameBytes      = 192
	MaxScopeBytes     = 64
	MaxLabelsPerItem  = 32
	MaxLabelValBytes  = 256
	MinFactTTLSec     = 10
	MaxFactTTLSec     = 86400 // 24h ceiling; prevents overflow or immortal facts
	DefaultFactTTLSec = 300
	OriginObserved    = "observed"
	OriginDeclared    = "declared"
	OriginDerived     = "derived"
	StatusFresh       = "fresh"
	StatusUnknown     = "unknown"
)

// Closed relation vocabulary (Design 34 + v3 edge/cloud extensions). Traversal
// stays generic while preventing ad-hoc relation sprawl.
var AllowedRelations = map[string]bool{
	"runs_on":            true,
	"listens_on":         true,
	"proxies_to":         true,
	"forwards_to":        true,
	"connects_to":        true,
	"hop_of":             true,
	"secured_by":         true,
	"terminates_tls":     true,
	"resolves_to":        true,
	"authenticates_with": true,
	"billed_by":          true,
	"member_of":          true,
	"grants":             true,
	"routes_subnet":      true,
	"bridges_to":         true,
	"attached_to":        true,
}

// AllowedFactKeys is the strict key allowlist per Design 34 + v3 sovereign
// platform extensions. Secrets and raw credentials are never allowed here;
// tokens/credentials appear only as metadata (scope, expiry, fingerprint,
// reference ID).
var AllowedFactKeys = map[string]bool{
	"kernel.sysctl":         true,
	"socket.skmem":          true,
	"nft.summary":           true,
	"service.spec":          true,
	"service.state":         true,
	"service.listen":        true,
	"service.forwards":      true,
	"service.presence":      true,
	"tls.cert":              true,
	"tls.not_after":         true,
	"tls.fingerprint":       true,
	"tls.renewal":           true,
	"tls.consumers":         true, // read by nobody; an agent that sends it must not lose its batch
	"cost.monthly":          true,
	"node.status":           true,
	"node.role":             true,
	"node.region":           true,
	"node.provider":         true,
	"node.kernel":           true,
	"node.fitness":          true,
	"node.reachability":     true,
	"node.renewal_proof":    true,
	"line.slot":             true,
	"line.probe":            true,
	"line.segment":          true,
	"domain.dns":            true,
	"token.expiry":          true,
	"token.scope":           true,
	"aws.sg":                true,
	"aws.instance":          true,
	"aws.snapshot_age":      true,
	"cf.zone":               true,
	"cf.r2_usage":           true,
	"cf.r2_public":          true,
	"wg.peer_handshake":     true,
	"wg.rx_tx_bytes":        true,
	"ts.gateway_status":     true,
	"pub.route_health":      true,
	"workload.unit_state":   true,
	"workload.image_digest": true,
	"backup.heartbeat":      true,
	"net.routes":            true,
	"net.interfaces":        true,
	"net.nat_type":          true,
	"edge.power":            true,
	"edge.radio":            true,
	"bridge.state":          true,
	"sensor.reading":        true,
}

// replacedCollectors pairs the collectors of agent v0.3.13 with the older ones
// that did their job (design 35). A source's rows leave only when that source
// reports again, and an agent sends one of a pair: the new one after an
// upgrade, the old one after a rollback.
var replacedCollectors = map[string]string{
	"units": "services", "services": "units",
	"containers": "docker", "docker": "containers",
}

var (
	identRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,191}$`)
	kindRe     = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	labelKeyRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// EntityRecord is a stored entity row returned by query APIs.
type EntityRecord struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name,omitempty"`
	Scope      string            `json:"scope,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Declared   json.RawMessage   `json:"declared,omitempty"`
	Origin     string            `json:"origin"`
	Source     string            `json:"source"`
	ObservedAt time.Time         `json:"observed_at"`
	ExpiresAt  *time.Time        `json:"expires_at,omitempty"`
}

// EdgeRecord is a stored edge row returned by query APIs.
type EdgeRecord struct {
	From       string            `json:"from"`
	To         string            `json:"to"`
	Rel        string            `json:"rel"`
	Seq        int               `json:"seq,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	Origin     string            `json:"origin"`
	Source     string            `json:"source"`
	ObservedAt time.Time         `json:"observed_at"`
	ExpiresAt  *time.Time        `json:"expires_at,omitempty"`
}

// FactRecord is a stored fact row annotated with freshness at query time.
// When expired, Status is "unknown" and Value is omitted so callers never
// mistake stale evidence for current truth.
type FactRecord struct {
	Entity     string          `json:"entity"`
	Key        string          `json:"key"`
	Origin     string          `json:"origin"`
	Source     string          `json:"source"`
	Status     string          `json:"status"` // fresh | unknown
	Value      json.RawMessage `json:"value,omitempty"`
	ObservedAt time.Time       `json:"observed_at"`
	ExpiresAt  *time.Time      `json:"expires_at,omitempty"`
	// Previous is the value in the report before, when that one was in a row with
	// this one. Only NodeSnapshot reads it, and only for keptFacts.
	Previous json.RawMessage `json:"-"`
}

// DriftRecord is an entity/key pair whose fresh observed value differs from the
// declared one.
type DriftRecord struct {
	Entity        string          `json:"entity"`
	Key           string          `json:"key"`
	Reason        string          `json:"reason"` // mismatch
	DeclaredValue json.RawMessage `json:"declared_value,omitempty"`
	ObservedValue json.RawMessage `json:"observed_value,omitempty"`
	ObservedAt    *time.Time      `json:"observed_at,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
}

// CostLine records one periodic spend figure in minor currency units without
// silent cross-currency conversion.
type CostLine struct {
	Entity      string    `json:"entity"`
	Period      string    `json:"period"` // e.g. "2026-12"
	AmountMinor int64     `json:"amount_minor"`
	Currency    string    `json:"currency"` // e.g. "CNY", "USD"
	Basis       string    `json:"basis"`    // invoice | estimate | declared
	Source      string    `json:"source"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Store owns the SQLite graph.db database.
type Store struct {
	db   *sql.DB
	path string
	now  func() time.Time
}

// Open initializes (or opens) graph.db at path with WAL mode and incremental vacuum.
func Open(path string, now func() time.Time) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("graph: path is required")
	}
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("graph: mkdir %s: %w", filepath.Dir(path), err)
	}
	if _, statErr := os.Stat(path); errors.Is(statErr, fs.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- server-owned data dir
		if err != nil {
			return nil, fmt.Errorf("graph: create %s: %w", path, err)
		}
		_ = f.Close()
	}
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("graph: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("graph: ping %s: %w", path, err)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, path: path, now: now}, nil
}

// Close closes the underlying SQLite pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// VacuumInto writes an atomic, consistent point-in-time copy of graph.db into
// destPath without stopping the server or blocking concurrent readers.
func (s *Store) VacuumInto(ctx context.Context, destPath string) error {
	if s == nil || s.db == nil {
		return nil
	}
	_ = os.Remove(destPath)
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	return err
}

// DeleteNodeCascade purges all entities, edges, facts, cost lines, and
// collector watermarks belonging to nodeID (e.g. on hard node decommission or
// rekey cleanup).
func (s *Store) DeleteNodeCascade(ctx context.Context, nodeID string) error {
	if s == nil || s.db == nil || strings.TrimSpace(nodeID) == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	nodeEntity := "node:" + nodeID
	srcPrefix := "agent:" + nodeID + "/%"
	likeSubtree := "%:" + nodeID + "/%"

	for _, stmt := range []string{`DELETE FROM collector_state WHERE node_id = ?`, `DELETE FROM capture_order WHERE node_id = ?`} {
		if _, err := tx.ExecContext(ctx, stmt, nodeID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fact_current WHERE entity = ? OR entity LIKE ? OR source LIKE ?`, nodeEntity, likeSubtree, srcPrefix); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM edge WHERE from_id = ? OR to_id = ? OR from_id LIKE ? OR to_id LIKE ? OR source LIKE ?`, nodeEntity, nodeEntity, likeSubtree, likeSubtree, srcPrefix); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cost_line WHERE entity = ? OR entity LIKE ?`, nodeEntity, likeSubtree); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM entity WHERE id = ? OR id LIKE ? OR source LIKE ?`, nodeEntity, likeSubtree, srcPrefix); err != nil {
		return err
	}
	return tx.Commit()
}

func dsn(path string) string {
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	q.Add("_pragma", "auto_vacuum(incremental)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return u.String()
}

func migrate(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS collector_state (
	source      TEXT PRIMARY KEY,
	node_id     TEXT NOT NULL,
	collector   TEXT NOT NULL,
	schema_ver  TEXT NOT NULL,
	last_hash   TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	captured_at INTEGER NOT NULL DEFAULT 0,
	previous_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_collector_node ON collector_state(node_id, collector);

CREATE TABLE IF NOT EXISTS capture_order (
	node_id      TEXT NOT NULL,
	collector    TEXT NOT NULL,
	seq          INTEGER NOT NULL,
	row_count    INTEGER NOT NULL,
	known        INTEGER NOT NULL,
	known_at     INTEGER NOT NULL,
	candidate    INTEGER NOT NULL,
	candidate_at INTEGER NOT NULL,
	PRIMARY KEY (node_id, collector)
);

CREATE TABLE IF NOT EXISTS entity (
	id          TEXT NOT NULL,
	source      TEXT NOT NULL,
	kind        TEXT NOT NULL,
	name        TEXT NOT NULL,
	scope       TEXT NOT NULL,
	labels_json TEXT NOT NULL,
	declared    TEXT NOT NULL,
	origin      TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	PRIMARY KEY (id, source)
);
CREATE INDEX IF NOT EXISTS idx_entity_kind ON entity(kind);
CREATE INDEX IF NOT EXISTS idx_entity_scope ON entity(scope);
CREATE INDEX IF NOT EXISTS idx_entity_source ON entity(source);

CREATE TABLE IF NOT EXISTS edge (
	from_id     TEXT NOT NULL,
	rel         TEXT NOT NULL,
	to_id       TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	source      TEXT NOT NULL,
	attrs_json  TEXT NOT NULL,
	origin      TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	PRIMARY KEY (from_id, rel, to_id, seq, source)
);
CREATE INDEX IF NOT EXISTS idx_edge_from ON edge(from_id, rel);
CREATE INDEX IF NOT EXISTS idx_edge_to ON edge(to_id, rel);
CREATE INDEX IF NOT EXISTS idx_edge_source ON edge(source);

CREATE TABLE IF NOT EXISTS fact_current (
	entity      TEXT NOT NULL,
	fact_key    TEXT NOT NULL,
	origin      TEXT NOT NULL,
	source      TEXT NOT NULL,
	value_json  TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	previous_json TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (entity, fact_key, origin, source)
);
CREATE INDEX IF NOT EXISTS idx_fact_entity ON fact_current(entity);
CREATE INDEX IF NOT EXISTS idx_fact_key ON fact_current(fact_key);
CREATE INDEX IF NOT EXISTS idx_fact_source ON fact_current(source);

CREATE TABLE IF NOT EXISTS cost_line (
	entity       TEXT NOT NULL,
	period       TEXT NOT NULL,
	currency     TEXT NOT NULL,
	basis        TEXT NOT NULL,
	source       TEXT NOT NULL,
	amount_minor INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL,
	PRIMARY KEY (entity, period, currency, basis, source)
);
CREATE INDEX IF NOT EXISTS idx_cost_period ON cost_line(period, currency);
`
	_, err := db.Exec(ddl)
	if err != nil {
		return fmt.Errorf("graph: migrate: %w", err)
	}
	return addColumns(db)
}

// entityBelongsToNode enforces node isolation on agent-originated writes: a
// node may only write about itself ("node:<nodeID>") or child entities scoped
// under its own ID ("<kind>:<nodeID>/...").
func entityBelongsToNode(entityID, nodeID string) bool {
	if entityID == "node:"+nodeID {
		return true
	}
	kind, rest, ok := strings.Cut(entityID, ":")
	if !ok || !kindRe.MatchString(kind) {
		return false
	}
	return strings.HasPrefix(rest, nodeID+"/")
}

func validateKVMap(m map[string]string, fieldName string) error {
	if len(m) > MaxLabelsPerItem {
		return fmt.Errorf("%s count %d exceeds limit %d", fieldName, len(m), MaxLabelsPerItem)
	}
	for k, v := range m {
		if !labelKeyRe.MatchString(k) {
			return fmt.Errorf("invalid %s key %q", fieldName, k)
		}
		if len(v) > MaxLabelValBytes {
			return fmt.Errorf("%s[%q] exceeds %d bytes", fieldName, k, MaxLabelValBytes)
		}
	}
	return nil
}

func clampTTLSec(ttlSec int) int {
	if ttlSec <= 0 {
		return DefaultFactTTLSec
	}
	if ttlSec < MinFactTTLSec {
		return MinFactTTLSec
	}
	if ttlSec > MaxFactTTLSec {
		return MaxFactTTLSec
	}
	return ttlSec
}

// ValidateFactBatch enforces schema, identifier, node-ownership, size,
// relation, label, TTL, and fact-key allowlists before touching the database.
func ValidateFactBatch(batch model.FactBatch) error {
	if err := validateBatchHeader(batch); err != nil {
		return err
	}
	return validateBatchRows(batch)
}

func validateBatchHeader(batch model.FactBatch) error {
	nodeID := strings.TrimSpace(batch.NodeID)
	if nodeID == "" || !identRe.MatchString(nodeID) {
		return errors.New("valid node_id is required")
	}
	if !kindRe.MatchString(strings.TrimSpace(batch.Collector)) {
		return fmt.Errorf("invalid collector %q", batch.Collector)
	}
	if batch.Schema != model.GraphSchemaV1 {
		return fmt.Errorf("unsupported schema %q", batch.Schema)
	}
	if strings.TrimSpace(batch.Hash) == "" || len(batch.Hash) > 128 {
		return errors.New("valid hash is required")
	}
	if batch.TTLSec < 0 || batch.TTLSec > MaxFactTTLSec {
		return fmt.Errorf("batch ttl_sec %d out of range [0, %d]", batch.TTLSec, MaxFactTTLSec)
	}
	return nil
}

func validateBatchRows(batch model.FactBatch) error {
	nodeID := strings.TrimSpace(batch.NodeID)
	if batch.HashOnly {
		if len(batch.Entities) > 0 || len(batch.Edges) > 0 || len(batch.Facts) > 0 {
			return errors.New("hash_only batch must not carry entities, edges, or facts")
		}
		return nil
	}
	if len(batch.Entities) > MaxBatchEntities {
		return fmt.Errorf("entity count %d exceeds limit %d", len(batch.Entities), MaxBatchEntities)
	}
	if len(batch.Edges) > MaxBatchEdges {
		return fmt.Errorf("edge count %d exceeds limit %d", len(batch.Edges), MaxBatchEdges)
	}
	if len(batch.Facts) > MaxBatchFacts {
		return fmt.Errorf("fact count %d exceeds limit %d", len(batch.Facts), MaxBatchFacts)
	}
	for _, e := range batch.Entities {
		if !identRe.MatchString(e.ID) {
			return fmt.Errorf("invalid entity id %q", e.ID)
		}
		if !entityBelongsToNode(e.ID, nodeID) {
			return fmt.Errorf("entity %q does not belong to node %q", e.ID, nodeID)
		}
		if !kindRe.MatchString(e.Kind) {
			return fmt.Errorf("invalid entity kind %q", e.Kind)
		}
		if len(e.Name) > MaxNameBytes {
			return fmt.Errorf("entity %q name exceeds %d bytes", e.ID, MaxNameBytes)
		}
		if len(e.Scope) > MaxScopeBytes {
			return fmt.Errorf("entity %q scope exceeds %d bytes", e.ID, MaxScopeBytes)
		}
		if err := validateKVMap(e.Labels, "labels"); err != nil {
			return fmt.Errorf("entity %q: %w", e.ID, err)
		}
		// Agents only submit observed facts; declared intent belongs strictly to
		// operator plans and approved control-plane mutations.
		if len(e.Declared) > 0 {
			return fmt.Errorf("entity %q: agent batch must not set declared metadata", e.ID)
		}
	}
	for _, ed := range batch.Edges {
		if !identRe.MatchString(ed.From) || !identRe.MatchString(ed.To) {
			return fmt.Errorf("invalid edge endpoints %q -> %q", ed.From, ed.To)
		}
		if !entityBelongsToNode(ed.From, nodeID) || !entityBelongsToNode(ed.To, nodeID) {
			return fmt.Errorf("edge %q -> %q crosses outside node %q scope", ed.From, ed.To, nodeID)
		}
		if !AllowedRelations[ed.Rel] {
			return fmt.Errorf("unregistered relation %q", ed.Rel)
		}
		if err := validateKVMap(ed.Attrs, "attrs"); err != nil {
			return fmt.Errorf("edge %q -> %q: %w", ed.From, ed.To, err)
		}
	}
	for _, f := range batch.Facts {
		if !identRe.MatchString(f.Entity) {
			return fmt.Errorf("invalid fact entity %q", f.Entity)
		}
		if !entityBelongsToNode(f.Entity, nodeID) {
			return fmt.Errorf("fact entity %q does not belong to node %q", f.Entity, nodeID)
		}
		if !AllowedFactKeys[f.Key] {
			return fmt.Errorf("unregistered fact key %q", f.Key)
		}
		if f.TTLSec < 0 || f.TTLSec > MaxFactTTLSec {
			return fmt.Errorf("fact %s/%s ttl_sec %d out of range [0, %d]", f.Entity, f.Key, f.TTLSec, MaxFactTTLSec)
		}
		if len(f.Value) == 0 || len(f.Value) > MaxFactValueBytes || !json.Valid(f.Value) {
			return fmt.Errorf("invalid fact value for %s/%s", f.Entity, f.Key)
		}
	}
	return nil
}

// knownCollectors are the collectors an agent has or had. A batch from another
// one is acknowledged and not stored, so an agent newer than this server keeps
// quiet about it; once the server knows the name, the hash the agent sends next
// asks for the full snapshot. "kernelnet" is one that agents had: its counters go
// to POST /api/agent/usage now, and what older agents still send is not stored.
var knownCollectors = map[string]bool{
	"certs": true, "containers": true, "docker": true,
	"services": true, "sockmem": true, "units": true,
}

// expiredRetention is how long the rows of a collector stay after they
// expired. Until then they answer "last seen then"; a collector that is quiet
// for longer is gone from its node.
const expiredRetention = 7 * 24 * time.Hour

// dropGoneCollectors deletes the rows of the node's other collectors that are
// past expiredRetention, and of those that are not known. It reads the few
// collector_state rows of this node by index and deletes by source, never
// scanning a table. A node that reports nothing keeps its rows.
func dropGoneCollectors(ctx context.Context, tx *sql.Tx, nodeID, reporting string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT source, collector, expires_at FROM collector_state WHERE node_id = ?`, nodeID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var gone []string
	for rows.Next() {
		var source, collector string
		var expires int64
		if err := rows.Scan(&source, &collector, &expires); err != nil {
			return err
		}
		if collector != reporting && (!knownCollectors[collector] || expires < now.Add(-expiredRetention).Unix()) {
			gone = append(gone, source)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, source := range gone {
		if err := deleteSource(ctx, tx, source); err != nil {
			return err
		}
	}
	return nil
}

// IngestFactBatch atomically reconciles one collector's snapshot for a node.
// When the incoming hash matches the stored hash for (node, collector), it
// refreshes expiry timestamps without rewriting entity/edge/fact rows and sets
// Ack.Skipped=true. A hash-only batch against a missing or mismatched stored
// hash returns Ack.NeedsFull=true so the agent resends the full snapshot.
//
// What identifies a report is when the agent captured it, not when it arrived;
// see captureOrder.place for one that is not the latest. A batch that changes
// nothing does not extend the expiry either.
//
// A batch that waited on the node counts from when it was captured, see
// countsFrom.
func (s *Store) IngestFactBatch(ctx context.Context, batch model.FactBatch) (model.FactBatchAck, error) {
	var from time.Time
	return s.ingest(ctx, batch, &from)
}

// ingest is IngestFactBatch. It sets from to when the batch counts from, if that
// became the latest report of its collector.
func (s *Store) ingest(ctx context.Context, batch model.FactBatch, from *time.Time) (model.FactBatchAck, error) {
	if err := validateBatchHeader(batch); err != nil {
		return model.FactBatchAck{}, err
	}
	// Before the rows: a collector that is not known may use keys that are not.
	if !knownCollectors[batch.Collector] {
		return model.FactBatchAck{OK: true, Skipped: true, StoredHash: batch.Hash}, nil
	}
	if err := validateBatchRows(batch); err != nil {
		return model.FactBatchAck{}, err
	}
	now := s.now().UTC()
	ttlSec := clampTTLSec(batch.TTLSec)
	source := fmt.Sprintf("agent:%s/%s", batch.NodeID, batch.Collector)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.FactBatchAck{}, fmt.Errorf("graph: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		storedHash     string
		storedObserved int64
	)
	err = tx.QueryRowContext(ctx, `SELECT last_hash, observed_at FROM collector_state WHERE source = ?`, source).
		Scan(&storedHash, &storedObserved)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return model.FactBatchAck{}, fmt.Errorf("graph: read collector state: %w", err)
	}

	if batch.HashOnly && batch.Hash != storedHash {
		return model.FactBatchAck{
			OK:         true,
			NeedsFull:  true,
			StoredHash: storedHash,
		}, nil
	}

	replaced := ""
	if other, ok := replacedCollectors[batch.Collector]; ok {
		replaced = fmt.Sprintf("agent:%s/%s", batch.NodeID, other)
	}
	var valid int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM collector_state WHERE source IN (?, ?) AND expires_at >= ?`, source, replaced, now.Unix()).Scan(&valid); err != nil {
		return model.FactBatchAck{}, fmt.Errorf("graph: read collector state: %w", err)
	}
	order, err := readCaptureOrder(ctx, tx, batch.NodeID, batch.Collector)
	if err != nil {
		return model.FactBatchAck{}, err
	}
	captured, ttl := int64(0), time.Duration(ttlSec)*time.Second
	if !batch.ObservedAt.IsZero() {
		captured = batch.ObservedAt.UnixMilli()
	}
	observed := countsFrom(batch, order, now)
	expires := observed.Add(ttl)
	place := order.place(captured, observed.UnixMilli(), ttl.Milliseconds(), valid > 0, storedHash != "")
	if err := order.store(ctx, tx, batch.NodeID, batch.Collector); err != nil {
		return model.FactBatchAck{}, err
	}
	switch place {
	case placeInterrupt:
		if _, err := tx.ExecContext(ctx, `UPDATE collector_state SET captured_at = 0 WHERE source IN (?, ?)`, source, replaced); err != nil {
			return model.FactBatchAck{}, err
		}
		fallthrough
	case placeSkip:
		if err := tx.Commit(); err != nil {
			return model.FactBatchAck{}, err
		}
		return model.FactBatchAck{OK: true, Skipped: true, StoredHash: storedHash}, nil
	case placeDoubt:
		expires = observed.Add(-time.Second)
	case placeStore:
		*from = observed
	}
	follows := order.Row >= 2 // so the stored report is the one before this one
	previousAt := int64(0)
	if follows {
		previousAt = storedObserved
	}

	if err := dropGoneCollectors(ctx, tx, batch.NodeID, batch.Collector, now); err != nil {
		return model.FactBatchAck{}, fmt.Errorf("graph: drop expired rows: %w", err)
	}
	// Before the unchanged-hash shortcut: an agent that was rolled back and
	// upgraded again may resend the snapshot the server already holds.
	if replaced != "" {
		if err := deleteSource(ctx, tx, replaced); err != nil {
			return model.FactBatchAck{}, fmt.Errorf("graph: retire %s: %w", replaced, err)
		}
	}

	if storedHash != "" && storedHash == batch.Hash {
		// Unchanged snapshot: refresh timestamps only, avoid full row churn.
		obsUnix := observed.Unix()
		expUnix := expires.Unix()
		if _, err := tx.ExecContext(ctx, `UPDATE collector_state SET observed_at = ?, expires_at = ?, captured_at = ?, previous_at = ? WHERE source = ?`, obsUnix, expUnix, captured, previousAt, source); err != nil {
			return model.FactBatchAck{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE entity SET observed_at = ?, expires_at = ? WHERE source = ?`, obsUnix, expUnix, source); err != nil {
			return model.FactBatchAck{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE edge SET observed_at = ?, expires_at = ? WHERE source = ?`, obsUnix, expUnix, source); err != nil {
			return model.FactBatchAck{}, err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE fact_current SET observed_at = ?, expires_at = ?,
	previous_json = CASE WHEN ? AND fact_key IN `+keptFacts+` THEN value_json ELSE '' END
WHERE source = ? AND origin = ?`, obsUnix, expUnix, follows, source, OriginObserved); err != nil {
			return model.FactBatchAck{}, err
		}
		if err := tx.Commit(); err != nil {
			return model.FactBatchAck{}, err
		}
		return model.FactBatchAck{
			OK:         true,
			Skipped:    true,
			StoredHash: storedHash,
		}, nil
	}

	previous := map[factID]string{}
	if follows {
		if previous, err = readKeptFacts(ctx, tx, source); err != nil {
			return model.FactBatchAck{}, err
		}
	}

	// Replace this collector's owned slice cleanly so vanished listeners or edges disappear.
	for _, stmt := range []string{
		`DELETE FROM entity WHERE source = ?`,
		`DELETE FROM edge WHERE source = ?`,
		`DELETE FROM fact_current WHERE source = ? AND origin = ?`,
	} {
		if strings.Contains(stmt, "origin = ?") {
			if _, err := tx.ExecContext(ctx, stmt, source, OriginObserved); err != nil {
				return model.FactBatchAck{}, err
			}
		} else {
			if _, err := tx.ExecContext(ctx, stmt, source); err != nil {
				return model.FactBatchAck{}, err
			}
		}
	}

	obsUnix := observed.Unix()
	defaultExpUnix := expires.Unix()

	for _, e := range batch.Entities {
		labelsJSON := "{}"
		if len(e.Labels) > 0 {
			raw, err := json.Marshal(e.Labels)
			if err != nil {
				return model.FactBatchAck{}, err
			}
			labelsJSON = string(raw)
		}
		declared := ""
		if len(e.Declared) > 0 {
			declared = string(e.Declared)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entity (id, source, kind, name, scope, labels_json, declared, origin, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id, source) DO UPDATE SET
	kind=excluded.kind, name=excluded.name, scope=excluded.scope,
	labels_json=excluded.labels_json, declared=excluded.declared,
	observed_at=excluded.observed_at, expires_at=excluded.expires_at
`, e.ID, source, e.Kind, e.Name, e.Scope, labelsJSON, declared, OriginObserved, obsUnix, defaultExpUnix); err != nil {
			return model.FactBatchAck{}, err
		}
	}

	for _, ed := range batch.Edges {
		attrsJSON := "{}"
		if len(ed.Attrs) > 0 {
			raw, err := json.Marshal(ed.Attrs)
			if err != nil {
				return model.FactBatchAck{}, err
			}
			attrsJSON = string(raw)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO edge (from_id, rel, to_id, seq, source, attrs_json, origin, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(from_id, rel, to_id, seq, source) DO UPDATE SET
	attrs_json=excluded.attrs_json, observed_at=excluded.observed_at, expires_at=excluded.expires_at
`, ed.From, ed.Rel, ed.To, ed.Seq, source, attrsJSON, OriginObserved, obsUnix, defaultExpUnix); err != nil {
			return model.FactBatchAck{}, err
		}
	}

	for _, f := range batch.Facts {
		expUnix := defaultExpUnix
		if f.TTLSec > 0 && place != placeDoubt {
			expUnix = observed.Add(time.Duration(clampTTLSec(f.TTLSec)) * time.Second).Unix()
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO fact_current (entity, fact_key, origin, source, value_json, observed_at, expires_at, previous_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(entity, fact_key, origin, source) DO UPDATE SET
	value_json=excluded.value_json, observed_at=excluded.observed_at, expires_at=excluded.expires_at, previous_json=excluded.previous_json
`, f.Entity, f.Key, OriginObserved, source, string(f.Value), obsUnix, expUnix, previous[factID{f.Entity, f.Key}]); err != nil {
			return model.FactBatchAck{}, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO collector_state (source, node_id, collector, schema_ver, last_hash, observed_at, expires_at, captured_at, previous_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source) DO UPDATE SET
	schema_ver=excluded.schema_ver, last_hash=excluded.last_hash,
	observed_at=excluded.observed_at, expires_at=excluded.expires_at, captured_at=excluded.captured_at, previous_at=excluded.previous_at
`, source, batch.NodeID, batch.Collector, batch.Schema, batch.Hash, obsUnix, defaultExpUnix, captured, previousAt); err != nil {
		return model.FactBatchAck{}, err
	}

	if err := tx.Commit(); err != nil {
		return model.FactBatchAck{}, err
	}
	return model.FactBatchAck{
		OK:          true,
		StoredHash:  batch.Hash,
		EntityCount: len(batch.Entities),
		EdgeCount:   len(batch.Edges),
		FactCount:   len(batch.Facts),
	}, nil
}

// deleteSource removes everything a source reported, its stored hash included:
// with the hash left behind, the same source could come back and be told that
// nothing changed while its rows are gone.
func deleteSource(ctx context.Context, tx *sql.Tx, source string) error {
	for _, stmt := range []string{
		`DELETE FROM entity WHERE source = ?`,
		`DELETE FROM edge WHERE source = ?`,
		`DELETE FROM fact_current WHERE source = ?`,
		`DELETE FROM collector_state WHERE source = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, source); err != nil {
			return err
		}
	}
	return nil
}

// UpsertDeclaredFact writes an operator- or plan-declared desired fact (never
// expires on its own; expires_at = 0). Drift queries compare this against
// observed facts on the same (entity, key).
func (s *Store) UpsertDeclaredFact(ctx context.Context, entity, key string, value json.RawMessage, source string) error {
	if !identRe.MatchString(entity) {
		return fmt.Errorf("invalid entity %q", entity)
	}
	if !AllowedFactKeys[key] {
		return fmt.Errorf("unregistered fact key %q", key)
	}
	if len(value) == 0 || len(value) > MaxFactValueBytes || !json.Valid(value) {
		return fmt.Errorf("invalid declared fact value for %s/%s", entity, key)
	}
	if strings.TrimSpace(source) == "" {
		source = "operator:declared"
	}
	nowUnix := s.now().UTC().Unix()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO fact_current (entity, fact_key, origin, source, value_json, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, 0)
ON CONFLICT(entity, fact_key, origin, source) DO UPDATE SET
	value_json=excluded.value_json, observed_at=excluded.observed_at
`, entity, key, OriginDeclared, source, string(value), nowUnix)
	return err
}

// UpsertProjectedEntities replaces all entities and facts owned by a projection
// source (such as "projection:state-nodes"). Because the graph is a rebuildable
// read projection, re-running this is idempotent. One fact that the graph would
// refuse fails the whole projection and leaves the rows as they were: a fact
// that is dropped in silence looks like one that nobody wrote.
func (s *Store) UpsertProjectedEntities(ctx context.Context, source string, entities []model.GraphEntity, facts []model.GraphFact) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("projection source is required")
	}
	nowUnix := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM entity WHERE source = ?`, source); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fact_current WHERE source = ? AND origin = ?`, source, OriginDerived); err != nil {
		return err
	}
	for _, e := range entities {
		if !identRe.MatchString(e.ID) || !kindRe.MatchString(e.Kind) {
			return fmt.Errorf("graph projection %s: invalid entity id %q or kind %q", source, e.ID, e.Kind)
		}
		labelsJSON := "{}"
		if len(e.Labels) > 0 {
			if raw, err := json.Marshal(e.Labels); err == nil {
				labelsJSON = string(raw)
			}
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entity (id, source, kind, name, scope, labels_json, declared, origin, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, 0)
ON CONFLICT(id, source) DO UPDATE SET
	kind=excluded.kind, name=excluded.name, scope=excluded.scope,
	labels_json=excluded.labels_json, observed_at=excluded.observed_at
`, e.ID, source, e.Kind, e.Name, e.Scope, labelsJSON, OriginDerived, nowUnix); err != nil {
			return err
		}
	}
	for _, f := range facts {
		switch {
		case !AllowedFactKeys[f.Key]:
			return fmt.Errorf("graph projection %s: unregistered fact key %q on %s", source, f.Key, f.Entity)
		case !identRe.MatchString(f.Entity), !json.Valid(f.Value):
			return fmt.Errorf("graph projection %s: invalid entity or value of fact %q on %q", source, f.Key, f.Entity)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO fact_current (entity, fact_key, origin, source, value_json, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, 0)
ON CONFLICT(entity, fact_key, origin, source) DO UPDATE SET
	value_json=excluded.value_json, observed_at=excluded.observed_at
`, f.Entity, f.Key, OriginDerived, source, string(f.Value), nowUnix); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpsertCostLine stores a periodic spend line (minor units, explicit currency).
func (s *Store) UpsertCostLine(ctx context.Context, line CostLine) error {
	if !identRe.MatchString(line.Entity) {
		return fmt.Errorf("invalid entity %q", line.Entity)
	}
	if strings.TrimSpace(line.Period) == "" || strings.TrimSpace(line.Currency) == "" {
		return errors.New("period and currency are required")
	}
	if line.Basis == "" {
		line.Basis = "declared"
	}
	if line.Source == "" {
		line.Source = "operator:cost"
	}
	at := s.now().UTC().Unix()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO cost_line (entity, period, currency, basis, source, amount_minor, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(entity, period, currency, basis, source) DO UPDATE SET
	amount_minor=excluded.amount_minor, updated_at=excluded.updated_at
`, line.Entity, line.Period, strings.ToUpper(line.Currency), line.Basis, line.Source, line.AmountMinor, at)
	return err
}

// ReplaceProjectedCostLines atomically replaces all cost lines owned by a
// projection source for a specific period (YYYY-MM), leaving historical periods
// and other sources untouched.
func (s *Store) ReplaceProjectedCostLines(ctx context.Context, source, period string, lines []CostLine) error {
	source = strings.TrimSpace(source)
	period = strings.TrimSpace(period)
	if source == "" || period == "" {
		return errors.New("projection source and period are required")
	}
	at := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM cost_line WHERE source = ? AND period = ?`, source, period); err != nil {
		return err
	}
	for _, line := range lines {
		if !identRe.MatchString(line.Entity) || strings.TrimSpace(line.Currency) == "" || line.AmountMinor <= 0 {
			continue
		}
		basis := strings.TrimSpace(line.Basis)
		if basis == "" {
			basis = "declared"
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO cost_line (entity, period, currency, basis, source, amount_minor, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(entity, period, currency, basis, source) DO UPDATE SET
	amount_minor=excluded.amount_minor, updated_at=excluded.updated_at
`, line.Entity, period, strings.ToUpper(strings.TrimSpace(line.Currency)), basis, source, line.AmountMinor, at); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// QueryEntities filters entities by optional kind, scope, and id prefix.
func (s *Store) QueryEntities(ctx context.Context, kind, scope, idPrefix string, limit int) ([]EntityRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	idLike := ""
	if idPrefix != "" {
		idLike = idPrefix + "%"
	}
	const q = `
SELECT id, source, kind, name, scope, labels_json, declared, origin, observed_at, expires_at
FROM entity
WHERE (? = '' OR kind = ?)
  AND (? = '' OR scope = ?)
  AND (? = '' OR id LIKE ?)
ORDER BY id ASC, source ASC
LIMIT ?`

	rows, err := s.db.QueryContext(ctx, q, kind, kind, scope, scope, idPrefix, idLike, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EntityRecord
	for rows.Next() {
		rec, err := scanEntity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanEntity(rows *sql.Rows) (EntityRecord, error) {
	var (
		rec        EntityRecord
		labelsJSON string
		declared   string
		obsUnix    int64
		expUnix    int64
	)
	if err := rows.Scan(&rec.ID, &rec.Source, &rec.Kind, &rec.Name, &rec.Scope, &labelsJSON, &declared, &rec.Origin, &obsUnix, &expUnix); err != nil {
		return EntityRecord{}, err
	}
	if labelsJSON != "" && labelsJSON != "{}" {
		_ = json.Unmarshal([]byte(labelsJSON), &rec.Labels)
	}
	if declared != "" {
		rec.Declared = json.RawMessage(declared)
	}
	rec.ObservedAt = time.Unix(obsUnix, 0).UTC()
	if expUnix > 0 {
		t := time.Unix(expUnix, 0).UTC()
		rec.ExpiresAt = &t
	}
	return rec, nil
}

// QueryEdges filters edges by optional from, to, and rel.
func (s *Store) QueryEdges(ctx context.Context, fromID, toID, rel string, limit int) ([]EdgeRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	const q = `
SELECT from_id, rel, to_id, seq, source, attrs_json, origin, observed_at, expires_at
FROM edge
WHERE (? = '' OR from_id = ?)
  AND (? = '' OR to_id = ?)
  AND (? = '' OR rel = ?)
ORDER BY from_id ASC, rel ASC, seq ASC, to_id ASC
LIMIT ?`

	rows, err := s.db.QueryContext(ctx, q, fromID, fromID, toID, toID, rel, rel, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EdgeRecord
	for rows.Next() {
		rec, err := scanEdge(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanEdge(rows *sql.Rows) (EdgeRecord, error) {
	var (
		rec       EdgeRecord
		attrsJSON string
		obsUnix   int64
		expUnix   int64
	)
	if err := rows.Scan(&rec.From, &rec.Rel, &rec.To, &rec.Seq, &rec.Source, &attrsJSON, &rec.Origin, &obsUnix, &expUnix); err != nil {
		return EdgeRecord{}, err
	}
	if attrsJSON != "" && attrsJSON != "{}" {
		_ = json.Unmarshal([]byte(attrsJSON), &rec.Attrs)
	}
	rec.ObservedAt = time.Unix(obsUnix, 0).UTC()
	if expUnix > 0 {
		t := time.Unix(expUnix, 0).UTC()
		rec.ExpiresAt = &t
	}
	return rec, nil
}

// QueryFacts returns current facts for an optional entity and/or key. Any fact
// whose expires_at > 0 and <= now reads as status "unknown" with Value cleared,
// honoring Lattice's "unknown over false green" axiom.
func (s *Store) QueryFacts(ctx context.Context, entity, key string, limit int) ([]FactRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	nowUnix := s.now().UTC().Unix()
	const q = `
SELECT entity, fact_key, origin, source, value_json, observed_at, expires_at
FROM fact_current
WHERE (? = '' OR entity = ?)
  AND (? = '' OR fact_key = ?)
ORDER BY entity ASC, fact_key ASC, origin ASC, source ASC
LIMIT ?`

	rows, err := s.db.QueryContext(ctx, q, entity, entity, key, key, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FactRecord
	for rows.Next() {
		rec, err := scanFact(rows, nowUnix)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanFact(rows *sql.Rows, nowUnix int64, more ...any) (FactRecord, error) {
	var (
		rec     FactRecord
		valJSON string
		obsUnix int64
		expUnix int64
	)
	if err := rows.Scan(append([]any{&rec.Entity, &rec.Key, &rec.Origin, &rec.Source, &valJSON, &obsUnix, &expUnix}, more...)...); err != nil {
		return FactRecord{}, err
	}
	rec.ObservedAt = time.Unix(obsUnix, 0).UTC()
	if expUnix > 0 {
		t := time.Unix(expUnix, 0).UTC()
		rec.ExpiresAt = &t
	}
	if expUnix > 0 && nowUnix > expUnix {
		rec.Status = StatusUnknown
	} else {
		rec.Status = StatusFresh
		rec.Value = json.RawMessage(valJSON)
	}
	return rec, nil
}

// QueryDrift lists the declared facts whose fresh observed value differs. A fact
// that is missing or has expired says nothing about the node, so it is not drift:
// an offline node would otherwise differ in everything. How services compare with
// what was signed is not here but in GET /api/services.
func (s *Store) QueryDrift(ctx context.Context, entityFilter string) ([]DriftRecord, error) {
	const q = `
SELECT d.entity, d.fact_key, d.value_json, o.value_json, o.observed_at, o.expires_at
FROM fact_current d
JOIN fact_current o
  ON o.entity = d.entity AND o.fact_key = d.fact_key AND o.origin = ?
WHERE d.origin = ?
  AND (? = '' OR d.entity = ?)
  AND (o.expires_at = 0 OR o.expires_at >= ?)
ORDER BY d.entity ASC, d.fact_key ASC`

	rows, err := s.db.QueryContext(ctx, q, OriginObserved, OriginDeclared, entityFilter, entityFilter, s.now().UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DriftRecord
	for rows.Next() {
		var (
			entity, key, declared, observed string
			obsUnix, expUnix                int64
		)
		if err := rows.Scan(&entity, &key, &declared, &observed, &obsUnix, &expUnix); err != nil {
			return nil, err
		}
		if normalizeJSON(declared) == normalizeJSON(observed) {
			continue
		}
		observedAt := time.Unix(obsUnix, 0).UTC()
		rec := DriftRecord{Entity: entity, Key: key, Reason: "mismatch", DeclaredValue: json.RawMessage(declared),
			ObservedValue: json.RawMessage(observed), ObservedAt: &observedAt}
		if expUnix > 0 {
			expiresAt := time.Unix(expUnix, 0).UTC()
			rec.ExpiresAt = &expiresAt
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func normalizeJSON(raw string) string {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return strings.TrimSpace(raw)
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return string(canon)
}

// CostSummaryRow aggregates spend for one (currency, basis) pair in the
// queried period without implicit cross-currency conversion or double-counting
// across invoice/estimate/declared bases.
type CostSummaryRow struct {
	Period     string `json:"period,omitempty"`
	Currency   string `json:"currency"`
	Basis      string `json:"basis"`
	TotalMinor int64  `json:"total_minor"`
	LineCount  int    `json:"line_count"`
}

// GraphSummary provides high-level counts across entities, edges, drift,
// fleet coverage, and (when the caller holds inventory:read) multi-currency spend.
type GraphSummary struct {
	EntityCounts     map[string]int   `json:"entity_counts"`
	ExpectedNodes    int              `json:"expected_nodes,omitempty"`
	ProjectedNodes   int              `json:"projected_nodes,omitempty"`
	MissingNodes     int              `json:"missing_nodes,omitempty"`
	ProjectionErrors int              `json:"projection_errors,omitempty"`
	EdgeCount        int              `json:"edge_count"`
	FreshFacts       int              `json:"fresh_facts"`
	UnknownFacts     int              `json:"unknown_facts"`
	DriftCount       int              `json:"drift_count"`
	CostPeriod       string           `json:"cost_period,omitempty"`
	CostTotals       []CostSummaryRow `json:"cost_totals,omitempty"`
}

// QueryCostLines returns stored cost lines filtered by optional entity, period,
// and currency.
func (s *Store) QueryCostLines(ctx context.Context, entity, period, currency string, limit int) ([]CostLine, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	upperCurrency := strings.ToUpper(currency)
	const q = `
SELECT entity, period, currency, basis, source, amount_minor, updated_at
FROM cost_line
WHERE (? = '' OR entity = ?)
  AND (? = '' OR period = ?)
  AND (? = '' OR currency = ?)
ORDER BY period DESC, currency ASC, entity ASC
LIMIT ?`

	rows, err := s.db.QueryContext(ctx, q, entity, entity, period, period, upperCurrency, upperCurrency, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CostLine
	for rows.Next() {
		var (
			rec   CostLine
			updAt int64
		)
		if err := rows.Scan(&rec.Entity, &rec.Period, &rec.Currency, &rec.Basis, &rec.Source, &rec.AmountMinor, &updAt); err != nil {
			return nil, err
		}
		rec.UpdatedAt = time.Unix(updAt, 0).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Summary computes aggregate counts by entity kind, fact freshness, drift, and
// (when includeCosts is true) per-(currency, basis) cost totals for the
// specified period (or the latest recorded period when period is empty).
func (s *Store) Summary(ctx context.Context, period string, includeCosts bool) (GraphSummary, error) {
	nowUnix := s.now().UTC().Unix()
	sum := GraphSummary{
		EntityCounts: map[string]int{},
	}

	rows, err := s.db.QueryContext(ctx, `SELECT kind, COUNT(DISTINCT id) FROM entity GROUP BY kind`)
	if err != nil {
		return sum, err
	}
	for rows.Next() {
		var kind string
		var cnt int
		if err := rows.Scan(&kind, &cnt); err != nil {
			_ = rows.Close()
			return sum, err
		}
		sum.EntityCounts[kind] = cnt
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return sum, err
	}
	_ = rows.Close()

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM edge`).Scan(&sum.EdgeCount); err != nil {
		return sum, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fact_current WHERE expires_at = 0 OR expires_at >= ?`, nowUnix).Scan(&sum.FreshFacts); err != nil {
		return sum, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fact_current WHERE expires_at > 0 AND expires_at < ?`, nowUnix).Scan(&sum.UnknownFacts); err != nil {
		return sum, err
	}

	drifts, err := s.QueryDrift(ctx, "")
	if err != nil {
		return sum, err
	}
	sum.DriftCount = len(drifts)

	if !includeCosts {
		return sum, nil
	}

	sum.CostTotals = []CostSummaryRow{}
	effectivePeriod := strings.TrimSpace(period)
	if effectivePeriod == "" {
		var maxPeriod sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(period) FROM cost_line`).Scan(&maxPeriod); err != nil {
			return sum, err
		}
		if !maxPeriod.Valid || maxPeriod.String == "" {
			return sum, nil
		}
		effectivePeriod = maxPeriod.String
	}
	sum.CostPeriod = effectivePeriod

	crows, err := s.db.QueryContext(ctx, `
SELECT currency, basis, SUM(amount_minor), COUNT(*)
FROM cost_line
WHERE period = ?
GROUP BY currency, basis
ORDER BY currency ASC, basis ASC`, effectivePeriod)
	if err != nil {
		return sum, err
	}
	defer crows.Close()
	for crows.Next() {
		var row CostSummaryRow
		row.Period = effectivePeriod
		if err := crows.Scan(&row.Currency, &row.Basis, &row.TotalMinor, &row.LineCount); err != nil {
			return sum, err
		}
		sum.CostTotals = append(sum.CostTotals, row)
	}
	return sum, crows.Err()
}

// SortedAllowedFactKeys returns a sorted copy of registered keys for diagnostics/docs.
func SortedAllowedFactKeys() []string {
	keys := make([]string, 0, len(AllowedFactKeys))
	for k := range AllowedFactKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
