package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
)

const (
	agentDebugPathPrefix           = "agent-debug://"
	defaultAgentDebugMaxLineBytes  = 4096
	defaultAgentDebugMaxBatchLines = 100
	agentDebugBatchBodyLimit       = 1 << 20
	agentDebugRotID                = "agent-debug"
)

func (s *Server) handleNodeDebugPolicy(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID  string `json:"node_id"`
		Enabled *bool  `json:"enabled"`
		Collect *bool  `json:"collect"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, errors.New("enabled is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	node, ok := s.store.Node(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	collect := *req.Enabled
	if req.Collect != nil {
		collect = *req.Collect
	}
	if !*req.Enabled {
		collect = false
	}
	node.AgentDebug = model.AgentDebugPolicy{
		Enabled:   *req.Enabled,
		Collect:   collect,
		UpdatedAt: s.now().UTC(),
	}
	if err := s.upsertGraphNode(node); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:     id.New("audit"),
		NodeID: node.ID,
		Action: "node.debug.update",
		Scope:  "node:admin",
		Metadata: map[string]string{
			"enabled": strconv.FormatBool(node.AgentDebug.Enabled),
			"collect": strconv.FormatBool(node.AgentDebug.Collect),
		},
	})
	writeJSON(w, http.StatusOK, s.toNodeView(node))
}

func (s *Server) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	node, ok := s.authenticateNode(r, nodeID, bearerToken(r))
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	if strings.TrimSpace(node.LatticeIdentityUUID) == "" {
		identity, err := s.ensureNodeIdentityUUID(node.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		node.LatticeIdentityUUID = identity
	}
	if s.workCutOff(node.ID) {
		s.noteBeaconEgress(node.ID, s.clientIP(r))
		writeJSON(w, http.StatusOK, s.cutOffAgentConfig(node, s.now()))
		return
	}
	collect := node.AgentDebug.Enabled && node.AgentDebug.Collect && s.logStore != nil
	// The beacon companion admits a source's egress address when it is not
	// one of the node's pinned ones (design 29 D12), as seen here.
	s.noteBeaconEgress(node.ID, s.clientIP(r))
	prefetch := s.agentPrefetchPlanFor(node, false).config
	writeJSON(w, http.StatusOK, model.AgentConfig{
		CanonicalNodeID:     node.ID,
		FallbackServers:     s.fallbackServerURLs(),
		LatticeIdentityUUID: node.LatticeIdentityUUID,
		Debug: model.AgentDebugConfig{
			Enabled:       node.AgentDebug.Enabled,
			Collect:       collect,
			MaxLineBytes:  defaultAgentDebugMaxLineBytes,
			MaxBatchLines: defaultAgentDebugMaxBatchLines,
		},
		TerminalTransport: normalizeNodeTerminalTransport(node.TerminalTransport),
		IPConfig:          s.agentIPConfig(node.ID, node.IPConfig),
		Beacon:            s.agentBeaconConfig(node, s.now()),
		// The agent update prefetch (design 31, S4), always present so the
		// agent can tell this server from one that predates it.
		AgentUpdate: &prefetch,
	})
}

func (s *Server) agentIPConfig(nodeID string, cfg *model.NodeIPConfig) *model.NodeIPConfig {
	if cfg != nil && cfg.Mode == model.NodeIPModeScript && s.workCutOff(nodeID) {
		return nil
	}
	return cfg
}

// normalizeNodeTerminalTransport clamps a stored per-node transport to the wire
// vocabulary the agent understands. An unrecognized or empty value yields ""
// (no override), so the agent keeps its startup transport.
func normalizeNodeTerminalTransport(transport string) string {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "stream":
		return "stream"
	case "poll":
		return "poll"
	default:
		return ""
	}
}

// handleNodeTerminalTransport sets (or clears) a node's terminal transport
// override — the per-node rollout lever for promoting the streaming terminal.
// An empty transport clears the override so the node falls back to its agent's
// startup default. Mirrors handleNodeDebugPolicy's node:admin gating and audit.
func (s *Server) handleNodeTerminalTransport(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID    string `json:"node_id"`
		Transport string `json:"transport"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	switch transport {
	case "", "poll", "stream":
	default:
		writeError(w, http.StatusBadRequest, errors.New(`transport must be "poll", "stream", or "" to clear`))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	node, ok := s.store.Node(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	node.TerminalTransport = transport
	if err := s.upsertGraphNode(node); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:     id.New("audit"),
		NodeID: node.ID,
		Action: "node.terminal.transport",
		Scope:  "node:admin",
		Metadata: map[string]string{
			"transport": transport,
		},
	})
	writeJSON(w, http.StatusOK, s.toNodeView(node))
}

// handleNodeIPConfig sets (or clears) a node's public-IP discovery override —
// the per-node IP config the agent polls via AgentConfig. An empty mode clears
// the override so the node falls back to its agent's startup flags. Mirrors
// handleNodeTerminalTransport's node:admin gating and audit.
func (s *Server) handleNodeIPConfig(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		NodeID     string   `json:"node_id"`
		Mode       string   `json:"mode"`
		StaticIPv4 string   `json:"static_ipv4"`
		StaticIPv6 string   `json:"static_ipv6"`
		Resolvers  []string `json:"resolvers"`
		Script     string   `json:"script"`
		// StepUpGrant is asked for in script mode only.
		StepUpGrant string `json:"step_up_grant"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeError(w, http.StatusBadRequest, errors.New("node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "node:admin", req.NodeID) {
		return
	}
	node, ok := s.store.Node(req.NodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	cfg, err := validateNodeIPConfig(req.Mode, req.StaticIPv4, req.StaticIPv6, req.Resolvers, req.Script, node.IPConfig)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if cfg != nil && cfg.Mode == model.NodeIPModeScript {
		if !s.requireNodeScope(w, p, "network:plan", req.NodeID) ||
			!s.requireOrderStepUp(w, p, req.StepUpGrant, model.AuditEvent{NodeID: req.NodeID, Action: "node.ip.config", Scope: "node:admin", Metadata: nodeIPConfigAuditMetadata(cfg)}) {
			return
		}
	}
	if cfg != nil && cfg.Mode == model.NodeIPModeScript && s.workCutOff(node.ID) {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   node.ID,
			Action:   "node.ip.config",
			Scope:    "node:admin",
			Decision: "deny",
			Reason:   errTaskExecutionDisabled.Error(),
			Metadata: nodeIPConfigAuditMetadata(cfg),
		})
		writeTaskExecutionDisabled(w)
		return
	}
	if cfg != nil {
		cfg.UpdatedAt = s.now().UTC()
	}
	node.IPConfig = cfg
	if err := s.upsertGraphNode(node); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   node.ID,
		Action:   "node.ip.config",
		Scope:    "node:admin",
		Metadata: nodeIPConfigAuditMetadata(cfg),
	})
	writeJSON(w, http.StatusOK, s.toNodeView(node))
}

func nodeIPConfigAuditMetadata(cfg *model.NodeIPConfig) map[string]string {
	metadata := map[string]string{"mode": ""}
	if cfg == nil {
		return metadata
	}
	metadata["mode"] = cfg.Mode
	if cfg.Mode == model.NodeIPModeScript {
		metadata["script_sha256"] = cfg.ScriptSHA256
		metadata["script_size_bytes"] = strconv.Itoa(len([]byte(cfg.Script)))
	}
	return metadata
}

// validateNodeIPConfig validates an operator-supplied per-node IP override. An
// empty mode returns (nil, nil) meaning "clear the override". Static addresses
// must parse for their family; static mode requires at least one; resolver URLs
// must be http(s). Script mode requires a script body on first save, but an
// empty body preserves the existing script so the UI can show only a hash and
// still let operators change metadata without re-pasting secret-bearing code.
// Trimmed/cleaned values are returned ready to persist.
func validateNodeIPConfig(mode, v4, v6 string, resolvers []string, script string, existing *model.NodeIPConfig) (*model.NodeIPConfig, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	v4 = strings.TrimSpace(v4)
	v6 = strings.TrimSpace(v6)
	switch mode {
	case "":
		return nil, nil
	case model.NodeIPModeAuto, model.NodeIPModeStatic, model.NodeIPModeResolver, model.NodeIPModeScript:
	default:
		return nil, errors.New("mode must be auto, static, resolver, script, or empty to clear")
	}
	if v4 != "" {
		if ip := net.ParseIP(v4); ip == nil || ip.To4() == nil {
			return nil, errors.New("static_ipv4 is not a valid IPv4 address")
		}
	}
	if v6 != "" {
		if ip := net.ParseIP(v6); ip == nil || ip.To4() != nil {
			return nil, errors.New("static_ipv6 is not a valid IPv6 address")
		}
	}
	if mode == model.NodeIPModeStatic && v4 == "" && v6 == "" {
		return nil, errors.New("static mode requires static_ipv4 and/or static_ipv6")
	}
	cleaned := make([]string, 0, len(resolvers))
	for _, raw := range resolvers {
		r := strings.TrimSpace(raw)
		if r == "" {
			continue
		}
		if !strings.HasPrefix(r, "http://") && !strings.HasPrefix(r, "https://") {
			return nil, fmt.Errorf("resolver %q must be an http(s) URL", r)
		}
		cleaned = append(cleaned, r)
	}
	script = strings.TrimSpace(script)
	scriptSHA := ""
	if mode == model.NodeIPModeScript {
		if script == "" && existing != nil && existing.Mode == model.NodeIPModeScript {
			script = existing.Script
			scriptSHA = existing.ScriptSHA256
		}
		if script == "" {
			return nil, errors.New("script mode requires a script body")
		}
		if len(script) > 16*1024 {
			return nil, errors.New("script body must be 16 KiB or smaller")
		}
		if scriptSHA == "" {
			scriptSHA = shortSHA256(script)
		}
	}
	return &model.NodeIPConfig{
		Mode:         mode,
		StaticIPv4:   v4,
		StaticIPv6:   v6,
		Resolvers:    cleaned,
		Script:       script,
		ScriptSHA256: scriptSHA,
	}, nil
}

func redactNodeIPConfig(cfg *model.NodeIPConfig) *model.NodeIPConfig {
	if cfg == nil {
		return nil
	}
	out := *cfg
	out.Script = ""
	if out.Mode == model.NodeIPModeScript && out.ScriptSHA256 == "" && cfg.Script != "" {
		out.ScriptSHA256 = shortSHA256(cfg.Script)
	}
	return &out
}

func shortSHA256(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *Server) handleAgentDebugEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		agentAuthRequest
		Batch model.AgentDebugBatch `json:"batch"`
	}
	if !decodeJSONBody(w, r, &req, agentDebugBatchBodyLimit, false) {
		return
	}
	node, ok := s.authenticateAgentRequest(r, req.NodeID)
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	if req.Batch.NodeID != "" && req.Batch.NodeID != req.NodeID && req.Batch.NodeID != node.ID {
		writeError(w, http.StatusBadRequest, errors.New("batch node_id does not match request node_id"))
		return
	}
	req.NodeID = node.ID
	req.Batch.NodeID = node.ID
	if len(req.Batch.Lines) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accepted": 0})
		return
	}
	if !node.AgentDebug.Enabled || !node.AgentDebug.Collect || s.logStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accepted": 0})
		return
	}
	ls, err := s.ensureAgentDebugLogSource(node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	maxBatch := ls.MaxBatchLines
	if maxBatch <= 0 {
		maxBatch = defaultAgentDebugMaxBatchLines
	}
	rawLines := req.Batch.Lines
	if len(rawLines) > maxBatch {
		rawLines = rawLines[:maxBatch]
	}
	if !s.logIngestLimiter.AllowN(ls.ID, float64(len(rawLines))) {
		w.Header().Set("Retry-After", logIngestRetryAfter)
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   req.NodeID,
			Action:   "agent.debug.throttled",
			Decision: "deny",
			Reason:   "per-source ingest budget exceeded",
			Metadata: map[string]string{"source_id": ls.ID, "lines": strconv.Itoa(len(rawLines))},
		})
		writeError(w, http.StatusTooManyRequests, apiError(model.APIErrorRateLimited, "debug ingest rate exceeded"))
		return
	}
	at := req.Batch.CapturedAt
	if at.IsZero() {
		at = s.now()
	}
	maxLine := ls.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultAgentDebugMaxLineBytes
	}
	lines := make([]model.LogLine, 0, len(rawLines))
	for _, raw := range rawLines {
		truncated := false
		if len(raw) > maxLine {
			raw = raw[:maxLine]
			truncated = true
		}
		lines = append(lines, model.LogLine{
			SourceID:  ls.ID,
			NodeID:    req.NodeID,
			Path:      ls.Path,
			At:        at.UTC(),
			Line:      raw,
			Truncated: truncated,
		})
	}
	lastOff := uint64(at.UTC().UnixNano())
	if _, err := s.logStore.Append(ls.ID, lines, agentDebugRotID, lastOff, at); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accepted": len(lines), "source_id": ls.ID})
}

func (s *Server) ensureAgentDebugLogSource(node model.Node) (model.LogSource, error) {
	if strings.TrimSpace(node.ID) == "" {
		return model.LogSource{}, fmt.Errorf("node id is required")
	}
	sourceID := agentDebugSourceID(node.ID)
	now := s.now().UTC()
	ls, ok := s.store.LogSource(sourceID)
	changed := !ok
	if !ok {
		ls = model.LogSource{
			ID:        sourceID,
			CreatedAt: now,
		}
	}
	sourceName := "Agent debug"
	if nodeName := firstNonEmpty(node.Name, node.ID); nodeName != "" {
		sourceName = "Agent debug - " + nodeName
	}
	if ls.Name != sourceName {
		ls.Name = sourceName
		changed = true
	}
	if ls.NodeID != node.ID {
		ls.NodeID = node.ID
		changed = true
	}
	path := agentDebugPathPrefix + node.ID
	if ls.Path != path {
		ls.Path = path
		changed = true
	}
	if !ls.Enabled {
		ls.Enabled = true
		changed = true
	}
	if ls.MaxLineBytes != defaultAgentDebugMaxLineBytes {
		ls.MaxLineBytes = defaultAgentDebugMaxLineBytes
		changed = true
	}
	if ls.MaxBatchLines != defaultAgentDebugMaxBatchLines {
		ls.MaxBatchLines = defaultAgentDebugMaxBatchLines
		changed = true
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

func agentDebugSourceID(nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return "agent-debug-" + hex.EncodeToString(sum[:8])
}

func isAgentDebugLogSource(ls model.LogSource) bool {
	return strings.HasPrefix(ls.Path, agentDebugPathPrefix)
}
