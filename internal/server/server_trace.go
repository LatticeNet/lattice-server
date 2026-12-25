package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/tracestore"
)

// sing-box connection tracing. Design: Lattice/SINGBOX-TRACE-DESIGN.md.
//
// Scopes are deliberately the existing log:read and log:admin rather than a new
// pair. What this subsystem exposes is the same class of data the log viewer
// already exposes, from the same nodes, so a second scope would only create a
// way for the two to drift apart.
const (
	// traceSessionDefaultTTL and traceSessionMaxTTL bound a capture. The ceiling
	// is enforced here AND independently on the agent, so a session still ends
	// if the control plane disappears mid-capture. An unbounded trace left
	// running on a node is a privacy and disk problem nobody would notice.
	traceSessionDefaultTTL = 15 * time.Minute
	traceSessionMaxTTL     = 2 * time.Hour

	traceBatchBodyLimit = 8 << 20

	// A policy's budget_lines_per_sec of 0 means "the agent's own default",
	// and it travels to the agent as 0. That default is 500 lines a second on
	// agents up to 0.3.10-alpha.3 and 5,000 parsed lines on 0.3.10-alpha.4,
	// which sheds whole connections instead of cutting lines. Pinning a
	// number here would hand old agents ten times today's parse load on hosts
	// nobody has measured, or hold new agents at a tenth of theirs.

	// traceMaxActiveSessions and traceMaxSessionsPerNode bound concurrency.
	// One operator should not be able to multiply a node's collection cost by
	// starting captures that all match everything.
	traceMaxActiveSessions  = 16
	traceMaxSessionsPerNode = 8

	// singBoxLogPathPrefix marks the virtual log source that carries a node's
	// ordinary sing-box lines. Like agent-debug://, it is managed here rather
	// than through operator CRUD and is never a real file on the node.
	singBoxLogPathPrefix = "singbox://"
	// The raw path is where volume lives, so its per-line and per-batch caps
	// are the general log defaults rather than the smaller debug ones.
	singBoxLogMaxLineBytes  = 8192
	singBoxLogMaxBatchLines = 500

	// traceDefaultLevel is the floor a node gets when its policy does not say.
	//
	// It is debug, not info, and that is a correctness requirement rather than
	// a preference. sing-box logs EVERY close line at debug or trace and none
	// at info: "connection download finished" and "connection closed: <err>"
	// are debug, "connection upload closed" is trace. At an info subscription a
	// connection can therefore be opened but never completed from its log
	// lines, so records only settle when the connection table drops them
	// (sampled connections only) or the orphan sweep publishes them as unknown
	// ten minutes later. info still feeds the raw log path, which is why it
	// stays selectable, but it cannot be the default for a feature whose unit
	// of work is a finished connection.
	traceDefaultLevel = model.TraceLevelDebug
)

func (s *Server) traceStoreReady(w http.ResponseWriter) bool {
	if s.traceStore == nil {
		writeError(w, http.StatusServiceUnavailable, apiError(model.APIErrorInternal, "connection tracing is not enabled on this server"))
		return false
	}
	return true
}

// visibleNodeIDs narrows a requested node set to what this principal may see,
// and when nothing was requested returns every node it may see. Returning the
// allowed set rather than filtering after the query keeps a node allowlist from
// leaking existence through result counts.
func (s *Server) visibleNodeIDs(p principal, scope string, requested []string) []string {
	if len(requested) > 0 {
		out := make([]string, 0, len(requested))
		for _, n := range requested {
			if rbac.Allows(p.Principal, scope, n) {
				out = append(out, n)
			}
		}
		return out
	}
	nodes := s.store.Nodes()
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if rbac.Allows(p.Principal, scope, n.ID) {
			out = append(out, n.ID)
		}
	}
	return out
}

func csvParam(q map[string][]string, key string) []string {
	raw := ""
	if v, ok := q[key]; ok && len(v) > 0 {
		raw = v[0]
	}
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func rfc3339Param(q map[string][]string, key string) (time.Time, error) {
	v, ok := q[key]
	if !ok || len(v) == 0 || strings.TrimSpace(v[0]) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(v[0]))
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be RFC3339", key)
	}
	return t, nil
}

func boolParam(q map[string][]string, key string) bool {
	v, ok := q[key]
	if !ok || len(v) == 0 {
		return false
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v[0]))
	return err == nil && b
}

func intParam(q map[string][]string, key string) (int, error) {
	v, ok := q[key]
	if !ok || len(v) == 0 || strings.TrimSpace(v[0]) == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v[0]))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", key)
	}
	return n, nil
}

// --- operator endpoints --------------------------------------------------

func (s *Server) handleTraceConnections(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.requireScope(w, p, "log:read") || !s.traceStoreReady(w) {
		return
	}
	q := r.URL.Query()
	since, err := rfc3339Param(q, "since")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	until, err := rfc3339Param(q, "until")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	limit, err := intParam(q, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	nodes := s.visibleNodeIDs(p, "log:read", csvParam(q, "node_id"))
	if len(nodes) == 0 {
		// No visible nodes is an empty result, not a 403: the operator may
		// legitimately hold a narrow allowlist.
		writeJSON(w, http.StatusOK, tracestore.RecordPage{Records: []model.ConnRecord{}})
		return
	}
	// What the store holds for everything this caller may see, before the
	// operator's own filter narrows it. The page carries it so an empty result
	// can say whether anything was ever collected.
	visible := s.visibleNodeIDs(p, "log:read", nil)
	if len(visible) == 0 {
		// A requested node the store no longer lists still passed the scope
		// check; count for those rather than for the whole store.
		visible = nodes
	}
	collected, newest, err := s.traceStore.Collected(visible)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	page, err := s.traceStore.QueryRecords(tracestore.Filter{
		Since:        since,
		Until:        until,
		NodeIDs:      nodes,
		UserIDs:      csvParam(q, "user_id"),
		LineUUIDs:    csvParam(q, "line_uuid"),
		SessionIDs:   csvParam(q, "session_id"),
		DstContains:  strings.TrimSpace(q.Get("dst")),
		CloseReasons: csvParam(q, "close_reason"),
		UserKinds:    csvParam(q, "user_kind"),
		OnlyStalled:  boolParam(q, "stalled"),
		IncludeOpen:  boolParam(q, "include_open"),
		Limit:        limit,
		Cursor:       strings.TrimSpace(q.Get("cursor")),
	})
	if err != nil {
		// A bad cursor is the caller's fault, not the server's. Everything else
		// is ours.
		if strings.Contains(err.Error(), "cursor") {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	page.CollectedTotal = collected
	page.CollectedNewestAt = newest
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleTraceLines(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.requireScope(w, p, "log:read") || !s.traceStoreReady(w) {
		return
	}
	q := r.URL.Query()
	sessionID := strings.TrimSpace(q.Get("session_id"))
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, errors.New("session_id is required"))
		return
	}
	sess, ok := s.store.TraceSession(sessionID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("trace session not found"))
		return
	}
	// A session's captured lines are visible only if every node it targeted is
	// visible. A session with no node filter spans the fleet, so it needs fleet
	// visibility.
	if !s.traceSessionVisible(p, sess) {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
		return
	}
	afterSeq, err := intParam(q, "after_seq")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	limit, err := intParam(q, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	lines, err := s.traceStore.QueryLines(sessionID, uint64(afterSeq), limit) // #nosec G115 -- intParam rejects negative values
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Second boundary: authorising the session is not the same as authorising
	// every node whose lines ended up in it. Filter by the line's own node so a
	// session-scoped reader cannot receive data from a node outside its reach.
	visible := lines[:0]
	for _, l := range lines {
		if l.NodeID == "" || rbac.Allows(p.Principal, "log:read", l.NodeID) {
			visible = append(visible, l)
		}
	}
	lines = visible
	// The cursor never goes backwards. A quiet interval returns no lines, and
	// reporting next_seq=0 there would send the client back to the beginning
	// and re-deliver everything it already has. Floor it at what was asked for.
	next := uint64(afterSeq) // #nosec G115 -- intParam rejects negative values
	for _, l := range lines {
		if l.Seq > next {
			next = l.Seq
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "next_seq": next})
}

// traceSessionVisible reports whether the principal may see this session. A
// session that named no nodes captured from every node it could reach, so it
// requires visibility of the whole fleet rather than of none.
func (s *Server) traceSessionVisible(p principal, sess model.TraceSession) bool {
	targets := sess.Filter.NodeIDs
	if len(targets) == 0 {
		for _, n := range s.store.Nodes() {
			if !rbac.Allows(p.Principal, "log:read", n.ID) {
				return false
			}
		}
		return true
	}
	for _, n := range targets {
		if !rbac.Allows(p.Principal, "log:read", n) {
			return false
		}
	}
	return true
}

func (s *Server) handleTraceSessions(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "log:read") || !s.traceStoreReady(w) {
			return
		}
		// Expire on read so a session cannot outlive its deadline just because a
		// sweeper did not run.
		if _, err := s.store.ExpireTraceSessions(s.now()); err != nil {
			s.logger.Printf("trace: expire sessions: %v", err)
		}
		all := s.store.TraceSessions()
		out := make([]model.TraceSession, 0, len(all))
		for _, sess := range all {
			if s.traceSessionVisible(p, sess) {
				out = append(out, sess)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	case http.MethodPost:
		s.createTraceSession(w, r, p)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) createTraceSession(w http.ResponseWriter, r *http.Request, p principal) {
	if !s.traceStoreReady(w) {
		return
	}
	var req struct {
		Name       string            `json:"name"`
		Filter     model.TraceFilter `json:"filter"`
		Level      model.TraceLevel  `json:"level"`
		TTLSeconds int               `json:"ttl_seconds"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, errors.New("name is required"))
		return
	}
	if req.Level == "" {
		req.Level = model.TraceLevelDebug
	}
	if !model.ValidTraceLevel(req.Level) {
		writeError(w, http.StatusBadRequest, fmt.Errorf("level %q must be info, debug or trace", req.Level))
		return
	}
	// Every targeted node must be writable by this principal. A capture is a
	// read of user traffic metadata, so it is gated at admin level rather than
	// read level.
	targets := req.Filter.NodeIDs
	if len(targets) == 0 {
		targets = s.visibleNodeIDs(p, "log:admin", nil)
		if len(targets) == 0 {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "no nodes are in scope for log:admin"))
			return
		}
	}
	for _, n := range req.Filter.NodeIDs {
		if !s.requireNodeScope(w, p, "log:admin", n) {
			return
		}
	}
	if len(req.Filter.NodeIDs) == 0 && !s.requireScope(w, p, "log:admin") {
		return
	}

	// Cap concurrent sessions. Matching is per session per line and each match
	// stores the line again, so N overlapping unfiltered sessions multiply CPU,
	// storage and network by N on the node without ever exceeding the per-second
	// line budget. The TTL bounds how long one capture runs, not how many run.
	active := s.store.ActiveTraceSessions(s.now())
	if len(active) >= traceMaxActiveSessions {
		writeError(w, http.StatusConflict, fmt.Errorf(
			"%d capture sessions are already running, which is the limit; stop one before starting another",
			len(active)))
		return
	}
	perNode := map[string]int{}
	for _, sess := range active {
		for _, n := range sess.Filter.NodeIDs {
			perNode[n]++
		}
	}
	for _, n := range targets {
		if perNode[n] >= traceMaxSessionsPerNode {
			writeError(w, http.StatusConflict, fmt.Errorf(
				"node %s already has %d capture sessions, which is the limit", n, perNode[n]))
			return
		}
	}

	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = traceSessionDefaultTTL
	}
	if ttl > traceSessionMaxTTL {
		ttl = traceSessionMaxTTL
	}
	now := s.now()
	// Persist the RESOLVED target set, never the request's empty node list.
	//
	// An empty Filter.NodeIDs means "every node" everywhere it is later read:
	// traceAgentConfig ships the session to any node that polls, and
	// traceSessionVisible and the stop path both treat it as fleet scope. An
	// operator confined to one node who leaves the node filter blank, which is
	// the dashboard default, would otherwise have authorised a capture of one
	// node and started a capture of the fleet. Freezing the authorised set here
	// makes every later read agree with what was actually permitted.
	filter := req.Filter
	filter.NodeIDs = append([]string(nil), targets...)
	sess := model.TraceSession{
		ID:            id.New("trace"),
		Name:          req.Name,
		Filter:        filter,
		Level:         req.Level,
		StartedAt:     now,
		ExpiresAt:     now.Add(ttl),
		State:         model.TraceSessionRunning,
		StartedBy:     p.ActorID,
		CorrelationID: correlationOrNew(p),
	}
	if err := s.store.UpsertTraceSession(sess); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:            id.New("audit"),
		Action:        "trace.session.start",
		Scope:         "log:admin",
		CorrelationID: sess.CorrelationID,
		Metadata: map[string]string{
			"session_id": sess.ID,
			"level":      string(sess.Level),
			"ttl":        ttl.String(),
			"users":      strings.Join(sess.Filter.UserIDs, ","),
			"lines":      strings.Join(sess.Filter.LineUUIDs, ","),
			"nodes":      strings.Join(sess.Filter.NodeIDs, ","),
			"dst":        strings.Join(sess.Filter.DstPatterns, ","),
		},
	})
	s.pushTraceConfig(targets)
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleTraceSessionStop(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.traceStoreReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	sess, ok := s.store.TraceSession(strings.TrimSpace(req.ID))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("trace session not found"))
		return
	}
	for _, n := range sess.Filter.NodeIDs {
		if !s.requireNodeScope(w, p, "log:admin", n) {
			return
		}
	}
	if len(sess.Filter.NodeIDs) == 0 && !s.requireScope(w, p, "log:admin") {
		return
	}
	if sess.State == model.TraceSessionRunning {
		sess.State = model.TraceSessionStopped
		sess.EndedAt = s.now()
		if err := s.store.UpsertTraceSession(sess); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:            id.New("audit"),
		Action:        "trace.session.stop",
		Scope:         "log:admin",
		CorrelationID: sess.CorrelationID,
		Metadata:      map[string]string{"session_id": sess.ID},
	})
	s.pushTraceConfig(s.traceSessionNodes(sess))
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleTraceSessionDelete(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.traceStoreReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" {
		writeError(w, http.StatusBadRequest, errors.New("id is required"))
		return
	}
	sess, ok := s.store.TraceSession(req.ID)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lines_deleted": 0, "records_deleted": 0})
		return
	}
	for _, n := range sess.Filter.NodeIDs {
		if !s.requireNodeScope(w, p, "log:admin", n) {
			return
		}
	}
	if len(sess.Filter.NodeIDs) == 0 && s.refuseConfinedFleetWrite(w, p, "trace.session.delete", "log:admin") {
		return
	}
	now := s.now()
	wasActive := sess.Active(now)
	// Delete the session definition first so concurrent ingest rejects any late
	// lines for this session instead of re-inserting or resurrecting it.
	if err := s.store.DeleteTraceSession(req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if wasActive {
		s.pushTraceConfig(s.traceSessionNodes(sess))
	}
	res, err := s.traceStore.PruneSessions(r.Context(), []string{req.ID})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:            id.New("audit"),
		Action:        "trace.session.delete",
		Scope:         "log:admin",
		CorrelationID: sess.CorrelationID,
		Metadata: map[string]string{
			"session_id":      req.ID,
			"lines_deleted":   strconv.FormatInt(res.LinesDeleted, 10),
			"records_deleted": strconv.FormatInt(res.RecordsDeleted, 10),
			"truncated":       strconv.FormatBool(res.Truncated),
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"lines_deleted":   res.LinesDeleted,
		"records_deleted": res.RecordsDeleted,
		"truncated":       res.Truncated,
	})
}

func (s *Server) handleTracePrune(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.traceStoreReady(w) {
		return
	}
	var req struct {
		Before       string   `json:"before"`
		NodeIDs      []string `json:"node_ids"`
		SessionIDs   []string `json:"session_ids"`
		CloseReasons []string `json:"close_reasons"`
		Dst          string   `json:"dst"`
		All          bool     `json:"all"`
		ClearRollups bool     `json:"clear_rollups"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	var before time.Time
	if raw := strings.TrimSpace(req.Before); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("before must be RFC3339"))
			return
		}
		before = t
	}
	nodes := cleanStrings(req.NodeIDs)
	sessions := cleanStrings(req.SessionIDs)
	reasons := cleanStrings(req.CloseReasons)
	dst := strings.TrimSpace(req.Dst)
	hasFilter := !before.IsZero() || len(nodes) > 0 || len(sessions) > 0 || len(reasons) > 0 || dst != ""
	if !req.All && !hasFilter {
		writeError(w, http.StatusBadRequest, errors.New("specify at least one prune filter or set all:true"))
		return
	}
	if req.All && hasFilter {
		writeError(w, http.StatusBadRequest, errors.New("all:true cannot be combined with individual filters"))
		return
	}
	if req.ClearRollups && !req.All && before.IsZero() && len(nodes) == 0 {
		writeError(w, http.StatusBadRequest, errors.New("clear_rollups requires all:true, before, or node_ids"))
		return
	}
	if len(nodes) > 0 {
		for _, n := range nodes {
			if !s.requireNodeScope(w, p, "log:admin", n) {
				return
			}
		}
	} else if s.refuseConfinedFleetWrite(w, p, "trace.store.prune", "log:admin") {
		return
	}
	for _, sid := range sessions {
		sess, ok := s.store.TraceSession(sid)
		if !ok {
			if len(nodes) == 0 {
				continue
			}
			writeError(w, http.StatusNotFound, fmt.Errorf("trace session %q not found", sid))
			return
		}
		for _, n := range sess.Filter.NodeIDs {
			if !s.requireNodeScope(w, p, "log:admin", n) {
				return
			}
		}
		if len(sess.Filter.NodeIDs) == 0 && s.refuseConfinedFleetWrite(w, p, "trace.store.prune", "log:admin") {
			return
		}
	}
	res, err := s.traceStore.PruneRecords(r.Context(), tracestore.PruneFilter{
		Before:       before,
		NodeIDs:      nodes,
		SessionIDs:   sessions,
		CloseReasons: reasons,
		DstContains:  dst,
		All:          req.All,
		ClearRollups: req.ClearRollups,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:     id.New("audit"),
		Action: "trace.store.prune",
		Scope:  "log:admin",
		Metadata: map[string]string{
			"all":             strconv.FormatBool(req.All),
			"clear_rollups":   strconv.FormatBool(req.ClearRollups),
			"before":          strings.TrimSpace(req.Before),
			"nodes":           strings.Join(nodes, ","),
			"sessions":        strings.Join(sessions, ","),
			"close_reasons":   strings.Join(reasons, ","),
			"dst":             dst,
			"records_deleted": strconv.FormatInt(res.RecordsDeleted, 10),
			"lines_deleted":   strconv.FormatInt(res.LinesDeleted, 10),
			"rollups_deleted": strconv.FormatInt(res.RollupsDeleted, 10),
			"truncated":       strconv.FormatBool(res.Truncated),
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"records_deleted": res.RecordsDeleted,
		"lines_deleted":   res.LinesDeleted,
		"rollups_deleted": res.RollupsDeleted,
		"truncated":       res.Truncated,
	})
}

func cleanStrings(in []string) []string {
	var out []string
	for _, v := range in {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) traceSessionNodes(sess model.TraceSession) []string {
	if len(sess.Filter.NodeIDs) > 0 {
		return sess.Filter.NodeIDs
	}
	nodes := s.store.Nodes()
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.ID)
	}
	return out
}

// pushTraceConfig nudges the named nodes to re-read their trace config. It is a
// latency optimisation only: an agent that misses the push picks the same state
// up on its next poll, so a failed delivery is never retried and never an error.
func (s *Server) pushTraceConfig(nodeIDs []string) {
	for _, nodeID := range nodeIDs {
		cfg, err := s.traceAgentConfig(nodeID)
		if err != nil || s.workCutOff(nodeID) {
			continue
		}
		s.agentControlHub.notifyTraceConfig(nodeID, cfg)
	}
}

// tracePolicyView is a node's policy as the console reads it: the stored
// policy (raw as stored, nil on a pre-switch policy), whether raw lines take
// effect under it, and the collector's readiness.
type tracePolicyView struct {
	model.TracePolicy
	RawEffective bool                `json:"raw_effective"`
	Collector    *traceCollectorView `json:"collector,omitempty"`
}

func (s *Server) tracePolicyViewFor(n model.Node, active []model.TraceSession, now time.Time) tracePolicyView {
	pol := n.Trace
	pol.NodeID = n.ID
	return tracePolicyView{
		TracePolicy:  pol,
		RawEffective: pol.RawLinesEnabled(),
		Collector:    s.traceCollectorViewFor(n, s.traceCaptureCoverageFor(n.ID, active), now),
	}
}

func (s *Server) handleTracePolicy(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireScope(w, p, "log:read") || !s.traceStoreReady(w) {
			return
		}
		requested := strings.TrimSpace(r.URL.Query().Get("node_id"))
		now := s.now()
		active := s.store.ActiveTraceSessions(now)
		out := []tracePolicyView{}
		for _, n := range s.store.Nodes() {
			if requested != "" && n.ID != requested {
				continue
			}
			if !rbac.Allows(p.Principal, "log:read", n.ID) {
				continue
			}
			out = append(out, s.tracePolicyViewFor(n, active, now))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
		writeJSON(w, http.StatusOK, map[string]any{"policies": out})
	case http.MethodPost:
		if !s.traceStoreReady(w) {
			return
		}
		var req struct {
			NodeID  string           `json:"node_id"`
			Enabled *bool            `json:"enabled"`
			Level   model.TraceLevel `json:"level"`
			// BudgetLinesPerSec absent keeps the stored budget, 0 returns
			// the node to the agent's own default, and a positive number
			// pins it.
			BudgetLinesPerSec *int                 `json:"budget_lines_per_sec"`
			ClashAPIAddr      string               `json:"clash_api_addr"`
			SecretPath        string               `json:"secret_path"`
			Raw               *model.RawLinePolicy `json:"raw"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
			return
		}
		if !s.requireNodeScope(w, p, "log:admin", req.NodeID) {
			return
		}
		node, ok := s.store.Node(req.NodeID)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		old := node.Trace
		pol := node.Trace
		pol.NodeID = req.NodeID
		if req.Level != "" {
			if !model.ValidTraceLevel(req.Level) {
				writeError(w, http.StatusBadRequest, fmt.Errorf("level %q must be info, debug or trace", req.Level))
				return
			}
			pol.Level = req.Level
		}
		if pol.Level == "" {
			pol.Level = traceDefaultLevel
		}
		if req.Enabled != nil {
			pol.Enabled = *req.Enabled
		}
		if req.BudgetLinesPerSec != nil {
			if *req.BudgetLinesPerSec < 0 {
				writeError(w, http.StatusBadRequest, errors.New("budget_lines_per_sec must be 0 (the agent's default) or positive"))
				return
			}
			pol.BudgetLinesPerSec = *req.BudgetLinesPerSec
		}
		// Raw lines are stored on every write, so no policy this server
		// writes is left to the nil rule. A request that does not say keeps
		// what the stored policy meant before it: an explicit switch as it
		// is, and a pre-switch policy's "raw follows records" frozen at its
		// old records value, so a level edit never changes the raw stream.
		// The switch is kept independently of Enabled; RawLinesEnabled is
		// what takes effect, and turning records off and on again restores
		// the operator's raw choice. Always a fresh value: a policy copy
		// shares the pointer with the stored node.
		switch {
		case req.Raw != nil:
			pol.Raw = &model.RawLinePolicy{Enabled: req.Raw.Enabled}
		case old.Raw != nil:
			pol.Raw = &model.RawLinePolicy{Enabled: old.Raw.Enabled}
		default:
			pol.Raw = &model.RawLinePolicy{Enabled: old.Enabled}
		}
		if addr := strings.TrimSpace(req.ClashAPIAddr); addr != "" {
			if err := validateLoopbackHostPort(addr); err != nil {
				writeError(w, http.StatusBadRequest, fmt.Errorf("clash_api_addr: %w", err))
				return
			}
			pol.ClashAPIAddr = addr
		}
		if sp := strings.TrimSpace(req.SecretPath); sp != "" {
			pol.SecretPath = sp
		}
		pol.UpdatedAt = s.now()
		node.Trace = pol
		// The source goes first, so a failure answers 500 with the policy
		// unchanged rather than storing a raw switch that has not taken.
		if err := s.syncSingBoxLogSource(node); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("raw log source: %w", err))
			return
		}
		if err := s.store.UpsertNode(node); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:     id.New("audit"),
			NodeID: req.NodeID,
			Action: "trace.policy.set",
			Scope:  "log:admin",
			Metadata: map[string]string{
				"enabled": strconv.FormatBool(pol.Enabled),
				"level":   string(pol.Level),
				"budget":  strconv.Itoa(pol.BudgetLinesPerSec),
				"raw":     strconv.FormatBool(pol.RawLinesEnabled()),
			},
		})
		s.pushTraceConfig([]string{req.NodeID})
		// The view rather than the bare policy, so the caller sees readiness
		// (inferred at once for older agents, pending for newer ones) on the
		// save's own response. It embeds the policy, so a reader of the old
		// shape still decodes it.
		now := s.now()
		writeJSON(w, http.StatusOK, s.tracePolicyViewFor(node, s.store.ActiveTraceSessions(now), now))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (s *Server) handleTraceStats(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.requireScope(w, p, "log:read") || !s.traceStoreReady(w) {
		return
	}
	stats, err := s.traceStore.Stats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Server-local diagnostics are for whoever administers the server, not for
	// anyone holding log:read on one node. The path, size, schema version and
	// cipher state say nothing about that node, and the counts cover the whole
	// fleet, which is activity outside the caller's allowlist.
	if !rbac.Allows(p.Principal, "log:read", "") || !s.principalSeesEveryNode(p) {
		writeJSON(w, http.StatusOK, map[string]any{
			"scoped":         true,
			"schema_version": stats.SchemaVersion,
			"cipher_enabled": stats.CipherEnabled,
		})
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// --- agent endpoints -----------------------------------------------------

// traceAgentConfig expands the stored policy and every active session into the
// node-local predicates one agent can evaluate: user ids become the u_<hex>
// names that node actually renders, and line uuids become inbound tags.
func (s *Server) traceAgentConfig(nodeID string) (model.TraceAgentConfig, error) {
	node, ok := s.store.Node(nodeID)
	if !ok {
		return model.TraceAgentConfig{}, errors.New("node not found")
	}
	pol := node.Trace
	pol.NodeID = nodeID
	if pol.Level == "" {
		pol.Level = traceDefaultLevel
	}
	now := s.now()
	cfg := model.TraceAgentConfig{Policy: pol, ServerTime: now}
	// The raw source id is the switch every agent version obeys: an agent
	// ships raw lines only when it is handed one, and none has ever read the
	// policy's raw field to decide. Withholding it makes a node with raw
	// lines off ship none, from 0.3.9 as much as from 0.3.10-alpha.4, and
	// the disabled source refuses with 409 whatever a stale agent still
	// holds. This path only reads: the audited policy write creates,
	// repairs or disables the source (syncSingBoxLogSource), so an agent
	// poll can never change it, nor undo a write it raced. A source that is
	// missing or disabled while the policy says raw on fails closed.
	if pol.RawLinesEnabled() && s.logStore != nil {
		if ls, ok := s.store.LogSource(singBoxLogSourceID(nodeID)); ok && ls.Enabled {
			cfg.RawSourceID = ls.ID
		}
	}
	for _, sess := range s.store.ActiveTraceSessions(now) {
		if agentSess, ok := s.traceAgentSessionFor(nodeID, sess); ok {
			cfg.Sessions = append(cfg.Sessions, agentSess)
		}
	}
	return cfg, nil
}

// traceAgentSessionFor expands a capture into what one node evaluates, and
// reports false when the capture does not cover that node.
func (s *Server) traceAgentSessionFor(nodeID string, sess model.TraceSession) (model.TraceAgentSession, bool) {
	if len(sess.Filter.NodeIDs) > 0 && !containsString(sess.Filter.NodeIDs, nodeID) {
		return model.TraceAgentSession{}, false
	}
	agentSess := model.TraceAgentSession{
		ID:          sess.ID,
		Level:       sess.Level,
		ExpiresAt:   sess.ExpiresAt,
		DstPatterns: sess.Filter.DstPatterns,
		UserNames:   s.traceUserNamesForNode(nodeID, sess.Filter),
		InboundTags: s.traceInboundTagsForNode(nodeID, sess.Filter),
	}
	// A session that named users or lines but resolved to nothing on this
	// node must NOT degrade into "capture everything here". Skip it instead.
	if len(sess.Filter.UserIDs) > 0 && len(agentSess.UserNames) == 0 {
		return model.TraceAgentSession{}, false
	}
	if len(sess.Filter.LineUUIDs) > 0 && len(agentSess.InboundTags) == 0 {
		return model.TraceAgentSession{}, false
	}
	return agentSess, true
}

func (s *Server) handleAgentTraceConfig(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	node, ok := s.authenticateNode(r, nodeID, bearerToken(r))
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	nodeID = node.ID
	if s.traceStore == nil || s.workCutOff(nodeID) {
		// Tracing off means "collect nothing", expressed as a disabled policy
		// rather than an error, so an older or newer agent behaves the same.
		writeJSON(w, http.StatusOK, model.TraceAgentConfig{
			Policy:     model.TracePolicy{NodeID: nodeID, Enabled: false, Level: model.TraceLevelInfo},
			ServerTime: s.now(),
		})
		return
	}
	cfg, err := s.traceAgentConfig(nodeID)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleAgentTrace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		agentAuthRequest
		Batch model.TraceBatch `json:"batch"`
	}
	if !decodeJSONBody(w, r, &req, traceBatchBodyLimit, false) {
		return
	}
	node, ok := s.authenticateAgentRequest(r, req.NodeID)
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	rawReqNodeID := req.NodeID
	req.NodeID = node.ID
	if s.traceStore == nil {
		writeError(w, http.StatusServiceUnavailable, apiError(model.APIErrorInternal, "connection tracing is not enabled"))
		return
	}
	// Reject a bare TraceBatch sent where the {node_id, batch} envelope belongs.
	// TraceBatch carries its own node_id, so the wrong shape authenticates
	// cleanly and then decodes to an EMPTY batch, and the node is told 200 OK
	// with zero records accepted. A collector could ship into that void
	// indefinitely. Detecting it costs one check; not detecting it cost a live
	// debugging round.
	if req.Batch.SourceLooksBare() {
		writeError(w, http.StatusBadRequest, errors.New(`trace batch must be sent as {"node_id":...,"batch":{...}}; a bare batch was received`))
		return
	}
	// Fail closed on cross-node writes: a node may only report its own traffic.
	for i := range req.Batch.Records {
		if req.Batch.Records[i].NodeID != "" && req.Batch.Records[i].NodeID != rawReqNodeID && req.Batch.Records[i].NodeID != node.ID {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "record node_id does not match the reporting node"))
			return
		}
		req.Batch.Records[i].NodeID = node.ID
	}
	for i := range req.Batch.Lines {
		if req.Batch.Lines[i].NodeID != "" && req.Batch.Lines[i].NodeID != rawReqNodeID && req.Batch.Lines[i].NodeID != node.ID {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "line node_id does not match the reporting node"))
			return
		}
		req.Batch.Lines[i].NodeID = node.ID
	}
	// A line may only join a session that actually targeted this node.
	//
	// The handler verified the reporting node, and AppendLines checked only
	// that a session id was non-empty. A compromised node could therefore post
	// lines carrying another node's session id: fabricated evidence inside
	// someone else's capture, readable by an operator authorised for that
	// session but not for this node. Unknown ids also created durable rows
	// until retention.
	for i := range req.Batch.Lines {
		sessionID := strings.TrimSpace(req.Batch.Lines[i].SessionID)
		if sessionID == "" {
			writeError(w, http.StatusBadRequest, errors.New("trace line is missing its session id"))
			return
		}
		sess, ok := s.store.TraceSession(sessionID)
		if !ok || !containsString(sess.Filter.NodeIDs, req.NodeID) {
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied,
				"trace line references a session this node is not a target of"))
			return
		}
	}
	for i := range req.Batch.Records {
		kept := req.Batch.Records[i].SessionIDs[:0]
		for _, sessionID := range req.Batch.Records[i].SessionIDs {
			sess, ok := s.store.TraceSession(strings.TrimSpace(sessionID))
			if ok && containsString(sess.Filter.NodeIDs, req.NodeID) {
				kept = append(kept, sessionID)
			}
		}
		// A record whose membership does not check out keeps the record and
		// drops the claim, because the connection itself was still observed.
		req.Batch.Records[i].SessionIDs = kept
	}

	// Charge by size as well as by count. A limiter that counts items lets one
	// nearly-body-sized record cost the same as one tiny one, so a node can
	// spend encryption CPU, database space and audit fsync far more cheaply
	// than the budget implies. Each 4 KiB is charged as one more item.
	weight := float64(len(req.Batch.Records) + len(req.Batch.Lines))
	if n := approximateBatchBytes(req.Batch); n > 0 {
		weight += float64(n) / 4096
	}
	if !s.logIngestLimiter.AllowN("trace:"+req.NodeID, weight) {
		w.Header().Set("Retry-After", logIngestRetryAfter)
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   req.NodeID,
			Action:   "trace.ingest.throttled",
			Decision: "deny",
			Reason:   "per-node trace ingest budget exceeded",
		})
		writeError(w, http.StatusTooManyRequests, apiError(model.APIErrorRateLimited, "ingest rate exceeded"))
		return
	}

	// A restart that swept nothing still happened. Recording the generation
	// transition means an idle node's restart is not invisible just because it
	// had no live connections to kill.
	s.noteTraceCoreGeneration(req.NodeID, req.Batch)

	s.attributeTraceRecords(req.Batch.Records)

	records, err := s.traceStore.AppendRecords(req.Batch.Records)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	lines, err := s.traceStore.AppendLines(req.Batch.Lines)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Session counters are rendered by the interface and nothing was updating
	// them, so every capture reported zero evidence and zero loss no matter
	// what it stored. Attribute what this batch actually delivered.
	s.updateTraceSessionCounters(req.Batch, records, lines)

	if req.Batch.Dropped > 0 || req.Batch.Unparsed > 0 || req.Batch.ShedConnections > 0 {
		// Every one of these numbers is evidence of a gap, and a gap that is
		// not recorded reads later as a quiet network. Unparsed in particular
		// means sing-box changed its log format, which is the failure most
		// easily mistaken for "nothing is happening". Shed connections are
		// whole connections the agent's budget refused to observe; the agent
		// also counts them in dropped, so the session counters already charge
		// them and a server that predates the field still audits the gap.
		s.recordRequestAudit(r, model.AuditEvent{
			ID:     id.New("audit"),
			NodeID: req.NodeID,
			Action: "trace.ingest.gap",
			Reason: "the agent reported dropped or unparsed lines, or shed connections",
			Metadata: map[string]string{
				"dropped":          strconv.FormatUint(req.Batch.Dropped, 10),
				"unparsed":         strconv.FormatUint(req.Batch.Unparsed, 10),
				"shed_connections": strconv.FormatUint(req.Batch.ShedConnections, 10),
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"accepted_records": records,
		"accepted_lines":   lines,
	})
}

// correlationOrNew ties a session to the request that started it when there is
// one, so the existing correlation view can show the capture inside the wider
// operation instead of as an orphan.
func correlationOrNew(p principal) string {
	if c := strings.TrimSpace(p.CorrelationID); c != "" {
		return c
	}
	return id.New("corr")
}

// traceRetentionInterval is how often the trace store is swept. The TTLs are
// measured in days and the size cap in gigabytes, so sweeping hourly is ample
// and keeps each pass small enough not to hold a long write lock.
const traceRetentionInterval = time.Hour

// startTraceRetention runs the trace store's retention sweep on an interval.
//
// Without it the TTLs and the size cap are inert: Open honours them as
// configuration and nothing ever enforces them, so trace.db grows until the
// disk fills. Connection records accumulate on every node at the always-on
// info floor, so this is not a slow leak on a busy fleet.
//
// A sweep that reports it could not get under the cap is retried promptly
// rather than waiting a full interval, because at that point the store is
// already over budget.
func (s *Server) startTraceRetention() {
	if s.traceStore == nil {
		return
	}
	go func() {
		for {
			wait := traceRetentionInterval
			res, err := s.traceStore.Retain(s.now())
			if err != nil {
				s.logger.Printf("trace retention: %v", err)
			} else if res.Truncated {
				// Still above the cap after a bounded pass. Come back sooner.
				s.logger.Printf("trace retention: still above the size cap after a pass; sweeping again shortly")
				wait = traceRetentionRetryDelay
			}
			s.waitTraceRetention(wait)
		}
	}()
}

// waitTraceRetention sleeps until the next retention pass is due, or until an
// evidence settings save that lowered a cap or a TTL kicks the loop, so the
// new limit is enforced now rather than within the hour or the retry delay.
func (s *Server) waitTraceRetention(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.traceRetentionKick:
	}
}

const traceRetentionRetryDelay = time.Minute

// principalSeesEveryNode reports whether this principal is unrestricted across
// the fleet. Fleet-wide aggregates are only honest to show to someone who may
// see every node that contributed to them.
func (s *Server) principalSeesEveryNode(p principal) bool {
	for _, n := range s.store.Nodes() {
		if !rbac.Allows(p.Principal, "log:read", n.ID) {
			return false
		}
	}
	return true
}

// singBoxLogSourceID is the stable id of a node's raw sing-box log source.
func singBoxLogSourceID(nodeID string) string {
	sum := sha256.Sum256([]byte("singbox|" + nodeID))
	return "singbox-" + hex.EncodeToString(sum[:8])
}

func isSingBoxLogSource(ls model.LogSource) bool {
	return strings.HasPrefix(ls.Path, singBoxLogPathPrefix)
}

// ensureSingBoxLogSource creates or repairs the virtual source that receives a
// node's ordinary sing-box lines.
//
// Without it the only thing that survives outside an active capture session is
// the assembled record, so there is no parser evidence to go back to and the
// existing Logs view shows nothing for a traced node. It mirrors the
// agent-debug source: managed here, invisible to operator CRUD, and never a
// path anyone tails.
func (s *Server) ensureSingBoxLogSource(node model.Node) (model.LogSource, error) {
	if strings.TrimSpace(node.ID) == "" {
		return model.LogSource{}, errors.New("node id is required")
	}
	now := s.now().UTC()
	sourceID := singBoxLogSourceID(node.ID)
	ls, ok := s.store.LogSource(sourceID)
	changed := !ok
	if !ok {
		ls = model.LogSource{ID: sourceID, CreatedAt: now}
	}
	name := "sing-box"
	if nodeName := strings.TrimSpace(node.Name); nodeName != "" {
		name = "sing-box - " + nodeName
	}
	if ls.Name != name {
		ls.Name, changed = name, true
	}
	if ls.NodeID != node.ID {
		ls.NodeID, changed = node.ID, true
	}
	if path := singBoxLogPathPrefix + node.ID; ls.Path != path {
		ls.Path, changed = path, true
	}
	if !ls.Enabled {
		ls.Enabled, changed = true, true
	}
	if ls.MaxLineBytes != singBoxLogMaxLineBytes {
		ls.MaxLineBytes, changed = singBoxLogMaxLineBytes, true
	}
	if ls.MaxBatchLines != singBoxLogMaxBatchLines {
		ls.MaxBatchLines, changed = singBoxLogMaxBatchLines, true
	}
	if !changed {
		return ls, nil
	}
	ls.UpdatedAt = now
	if err := s.store.UpsertLogSource(ls); err != nil {
		return model.LogSource{}, err
	}
	return ls, nil
}

// syncSingBoxLogSource makes a node's raw sing-box source follow the policy
// being written: created, repaired and enabled while raw lines take effect,
// disabled otherwise. Only the policy write calls it, where trace.policy.set
// is audited; agent polls read the source and never change it.
func (s *Server) syncSingBoxLogSource(node model.Node) error {
	if !node.Trace.RawLinesEnabled() {
		return s.quiesceSingBoxLogSource(node.ID)
	}
	if s.logStore == nil {
		return nil
	}
	_, err := s.ensureSingBoxLogSource(node)
	return err
}

// quiesceSingBoxLogSource disables a node's raw sing-box source while raw
// lines are off, so /api/agent/logs refuses an agent that still holds the
// source id with 409. Lines already stored stay until the per-source cap
// evicts them: purging them would be deleting data, which is the
// operator's call. It writes only on a change.
func (s *Server) quiesceSingBoxLogSource(nodeID string) error {
	ls, ok := s.store.LogSource(singBoxLogSourceID(nodeID))
	if !ok || !ls.Enabled {
		return nil
	}
	ls.Enabled = false
	ls.UpdatedAt = s.now().UTC()
	return s.store.UpsertLogSource(ls)
}

// approximateBatchBytes sizes a batch without re-encoding it. It is a charge
// basis for the rate limiter, not an accounting figure, so a close estimate
// from the fields that actually carry bulk is enough.
func approximateBatchBytes(b model.TraceBatch) int {
	n := 0
	for _, r := range b.Records {
		n += len(r.DstHost) + len(r.CloseError) + len(r.RuleText) + len(r.UserName) + 128
	}
	for _, l := range b.Lines {
		n += len(l.Message) + len(l.Raw) + len(l.Tag) + 64
	}
	return n
}

// updateTraceSessionCounters credits a batch to the sessions it belongs to.
//
// Loss is charged to every session the batch touched rather than split between
// them: the agent drops lines before it knows which session wanted them, so
// dividing the number would invent a precision that does not exist. An
// operator needs to know a capture lost data, not to reconcile two figures.
func (s *Server) updateTraceSessionCounters(batch model.TraceBatch, records, lines int) {
	touched := map[string]struct{}{}
	for _, l := range batch.Lines {
		if id := strings.TrimSpace(l.SessionID); id != "" {
			touched[id] = struct{}{}
		}
	}
	for _, r := range batch.Records {
		for _, id := range r.SessionIDs {
			if id = strings.TrimSpace(id); id != "" {
				touched[id] = struct{}{}
			}
		}
	}
	if len(touched) == 0 {
		return
	}
	perSessionLines := map[string]uint64{}
	for _, l := range batch.Lines {
		perSessionLines[strings.TrimSpace(l.SessionID)]++
	}
	perSessionRecords := map[string]uint64{}
	for _, r := range batch.Records {
		if r.Open {
			// An open snapshot is the same connection reported again; counting
			// it would inflate the total every minute the connection lives.
			continue
		}
		for _, id := range r.SessionIDs {
			perSessionRecords[strings.TrimSpace(id)]++
		}
	}
	for id := range touched {
		if err := s.store.AddTraceSessionCounters(id, perSessionLines[id], perSessionRecords[id], batch.Dropped); err != nil {
			s.logger.Printf("trace: session counters for %s: %v", id, err)
		}
	}
}

// noteTraceCoreGeneration audits a change in a node's reported core generation.
func (s *Server) noteTraceCoreGeneration(nodeID string, batch model.TraceBatch) {
	if batch.CoreGeneration == 0 {
		return
	}
	node, ok := s.store.Node(nodeID)
	if !ok {
		return
	}
	if node.Trace.LastCoreGeneration == batch.CoreGeneration {
		return
	}
	previous := node.Trace.LastCoreGeneration
	node.Trace.LastCoreGeneration = batch.CoreGeneration
	node.Trace.LastCoreStartedAt = batch.CoreStartedAt
	if err := s.store.UpsertNode(node); err != nil {
		s.logger.Printf("trace: recording core generation for %s: %v", nodeID, err)
		return
	}
	if previous == 0 {
		// First sighting is not a restart, it is the agent introducing itself.
		return
	}
	s.recordNodeReport(model.AuditEvent{
		ID:     id.New("audit"),
		NodeID: nodeID,
		Action: "trace.core.restart",
		Scope:  "log:read",
		Reason: "the node reported a new sing-box process generation",
		Metadata: map[string]string{
			"previous_generation": strconv.FormatUint(previous, 10),
			"generation":          strconv.FormatUint(batch.CoreGeneration, 10),
		},
	})
}
