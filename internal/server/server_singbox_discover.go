package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

// Adoption bridge — discovery side (read-only). Agents that run with
// -singbox-discover report the sing-box nodes already present on the machine
// (via read-only `sb --json list`). The server holds the latest report per node
// in memory as a live mirror (singboxInv) and exposes it so the dashboard can
// see proxies on machines provisioned out-of-band — without Lattice owning or
// mutating them. Nothing here writes node config.

const singBoxDiscoveryAuditInterval = 6 * time.Hour

type singBoxDiscoveryAuditState struct {
	fingerprint string
	auditedAt   time.Time
}

// handleAgentSingBoxInventory ingests one node's on-box sing-box inventory.
func (s *Server) handleAgentSingBoxInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		agentAuthRequest
		Inventory model.SingBoxInventory `json:"inventory"`
	}
	if !decodeAgentJSON(w, r, &req) {
		return
	}
	node, ok := s.authenticateAgentRequest(r, req.NodeID)
	if !ok {
		writeError(w, http.StatusUnauthorized, apiError(model.APIErrorInvalidNodeToken, "invalid node token"))
		return
	}
	req.NodeID = node.ID
	inv := req.Inventory
	inv.NodeID = node.ID // force from auth; never trust the body's node id
	// The mirror's freshness is the control plane's to judge, so the inventory
	// carries the time it arrived, not the time the node's clock printed.
	// liveSingBoxInventories and the line-chain snapshot drop an inventory
	// older than nodeOfflineThreshold; judged by the agent's stamp, a node
	// whose clock runs 90 s behind had every report dropped on arrival, its
	// lines vanished from the read model, its usage went unattributed, and
	// every relay naming one of its lines as a downstream lost that name
	// (origin-sg, 2026-10-03: about 130 s behind). The agent's stamp is only
	// compared to say the clock is off.
	receivedAt := s.now().UTC()
	s.noteSingBoxInventoryClock(req.NodeID, inv.At, receivedAt)
	inv.At = receivedAt
	if inv.Nodes == nil {
		inv.Nodes = []model.SingBoxNode{}
	}
	if err := s.withSubscriptionGraphWriteErr(vpnCorePluginID, func() error {
		s.singboxInvMu.Lock()
		if s.singboxInv == nil {
			s.singboxInv = map[string]model.SingBoxInventory{}
		}
		s.singboxInv[req.NodeID] = inv
		s.singboxInvMu.Unlock()
		s.invalidateLineReadModel()
		return s.reconcileLineChainsForNodeUnlocked(req.NodeID)
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	// design-19: the liveness half of the report is derived, persisted, and
	// debounce-notified separately from the volatile inventory mirror.
	s.noteSingBoxLiveness(req.NodeID, inv.Runtime)

	// design-15 D2: a changed line set queues a sidecar sync (pending approval —
	// discovery still never mutates the node by itself).
	s.maybeQueueLineMetaSyncOnDiscovery(req.NodeID, inv)

	if s.shouldAuditSingBoxDiscovery(req.NodeID, inv, s.now()) {
		s.recordRequestAudit(r, model.AuditEvent{
			ID:       id.New("audit"),
			Action:   "singbox.discover.report",
			Decision: "allow",
			NodeID:   req.NodeID,
			Metadata: map[string]string{
				"nodes":  strconv.Itoa(len(inv.Nodes)),
				"status": inv.Status,
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": len(inv.Nodes)})
}

func (s *Server) shouldAuditSingBoxDiscovery(nodeID string, inv model.SingBoxInventory, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	fingerprint := singBoxDiscoveryFingerprint(inv)
	s.singboxDiscoverAuditMu.Lock()
	defer s.singboxDiscoverAuditMu.Unlock()
	if s.singboxDiscoverAudit == nil {
		s.singboxDiscoverAudit = map[string]singBoxDiscoveryAuditState{}
	}
	prev, ok := s.singboxDiscoverAudit[nodeID]
	if !ok || prev.fingerprint != fingerprint || now.Sub(prev.auditedAt) >= singBoxDiscoveryAuditInterval {
		s.singboxDiscoverAudit[nodeID] = singBoxDiscoveryAuditState{
			fingerprint: fingerprint,
			auditedAt:   now,
		}
		return true
	}
	return false
}

func singBoxDiscoveryFingerprint(inv model.SingBoxInventory) string {
	inv.NodeID = ""
	inv.At = time.Time{}
	// Runtime.ProbedAt moves on every probe, so leaving it in the hash made
	// every report look new and this whole gate a no-op: 25 nodes reporting
	// every ten seconds wrote 217,000 audit events a day, two thirds of the
	// log. Copy before clearing, since Runtime is a pointer into the caller's
	// inventory. ProbeError stays: it is a state, not a clock.
	if inv.Runtime != nil {
		runtime := *inv.Runtime
		runtime.ProbedAt = time.Time{}
		inv.Runtime = &runtime
	}
	inv.Nodes = append([]model.SingBoxNode(nil), inv.Nodes...)
	sort.Slice(inv.Nodes, func(i, j int) bool {
		a, b := inv.Nodes[i], inv.Nodes[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.ShareURL < b.ShareURL
	})
	data, _ := json.Marshal(inv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// singBoxInventory returns the latest discovered inventory for a node.
func (s *Server) singBoxInventory(nodeID string) (model.SingBoxInventory, bool) {
	s.singboxInvMu.RLock()
	inv, ok := s.singboxInv[nodeID]
	// Released first: a result commit takes this lock while it holds the Store's.
	s.singboxInvMu.RUnlock()
	if !ok || !s.store.EvidenceCounts(nodeID, model.AgentWithheldInventory, inv.At) {
		return model.SingBoxInventory{}, false
	}
	return inv, true
}

// liveSingBoxInventories returns discovered inventories for nodes that still
// exist AND reported within the liveness threshold, sorted by node id. It
// OPPORTUNISTICALLY EVICTS stale/orphaned entries from the in-memory map so a
// deleted or silent node drops out — the map is a live mirror, not history (the
// same correctness rule as the node-liveness sweep; without this a deleted node's
// discovery lingered, e.g. a duplicate node that was removed).
func (s *Server) liveSingBoxInventories(now time.Time) []model.SingBoxInventory {
	live := s.liveSingBoxInventoriesWithNodeExists(now, func(nodeID string) bool {
		_, ok := s.store.Node(nodeID)
		return ok
	})
	return slices.DeleteFunc(live, func(inv model.SingBoxInventory) bool {
		return !s.store.EvidenceCounts(inv.NodeID, model.AgentWithheldInventory, inv.At)
	})
}

// liveSingBoxInventoriesWithNodeExists keeps Store lookups outside
// singboxInvMu. Line-chain result classification intentionally holds the Store
// lock while reading the inventory mirror, so taking these locks in the reverse
// order here would deadlock result commits against inventory pruning.
func (s *Server) liveSingBoxInventoriesWithNodeExists(now time.Time, nodeExists func(string) bool) []model.SingBoxInventory {
	s.singboxInvMu.RLock()
	snapshot := make(map[string]model.SingBoxInventory, len(s.singboxInv))
	for id, inv := range s.singboxInv {
		inv.Nodes = append([]model.SingBoxNode(nil), inv.Nodes...)
		snapshot[id] = inv
	}
	s.singboxInvMu.RUnlock()

	live := make(map[string]model.SingBoxInventory, len(snapshot))
	stale := make(map[string]model.SingBoxInventory)
	staleNodeExists := make(map[string]bool)
	for id, inv := range snapshot {
		exists := nodeExists(id)
		if !exists || (!inv.At.IsZero() && now.Sub(inv.At) > nodeOfflineThreshold) {
			stale[id] = inv
			staleNodeExists[id] = exists
			continue
		}
		live[id] = inv
	}

	// Delete only the exact entry inspected above. Pruning is optional read-path
	// hygiene, so it must never attempt an R-to-W upgrade when a subscription
	// preview/save already holds graph authority. If a writer cannot be acquired
	// immediately, return the copied live view and let a later read prune.
	graph := s.subscriptionGraphAuthorityFor(vpnCorePluginID)
	if graph.mu.TryLock() {
		s.singboxInvMu.Lock()
		for id, inspected := range stale {
			current, ok := s.singboxInv[id]
			if !ok {
				continue
			}
			if reflect.DeepEqual(current, inspected) {
				delete(s.singboxInv, id)
				continue
			}
			if staleNodeExists[id] && (current.At.IsZero() || now.Sub(current.At) <= nodeOfflineThreshold) {
				current.Nodes = append([]model.SingBoxNode(nil), current.Nodes...)
				live[id] = current
			}
		}
		s.singboxInvMu.Unlock()
		graph.mu.Unlock()
	} else if skipped := s.subscriptionGraphPruneSkipped; skipped != nil {
		select {
		case skipped <- struct{}{}:
		default:
		}
	}

	out := make([]model.SingBoxInventory, 0, len(live))
	for _, inv := range live {
		out = append(out, inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// removeSingBoxInventory drops a node's discovered inventory (called on delete).
func (s *Server) removeSingBoxInventory(nodeID string) {
	_ = s.withSubscriptionGraphWriteErr(vpnCorePluginID, func() error {
		s.singboxInvMu.Lock()
		delete(s.singboxInv, nodeID)
		s.singboxInvMu.Unlock()
		return nil
	})
	s.singboxDiscoverAuditMu.Lock()
	delete(s.singboxDiscoverAudit, nodeID)
	s.singboxDiscoverAuditMu.Unlock()
	s.singboxClockMu.Lock()
	delete(s.singboxClockNoted, nodeID)
	s.singboxClockMu.Unlock()
}

// handleProxyDiscovered lists every live node's discovered on-box sing-box
// inventory, sorted by node id. proxy:read.
//
// Each line's share_url is the full client URI with the line's first
// credential in it, the line owner's (core.sh builds vless://<uuid>@...,
// trojan://<password>@..., and so on), whatever the SDK comment on the field
// says. Every caller gets the link with its credential replaced by the fixed
// marker, administrators included: this is a list, and a list is not a
// reveal. The whole link comes from POST /api/proxy/managed/reveal-line,
// one line at a time, through the reveal gate (secret_reveal.go).
func (s *Server) handleProxyDiscovered(w http.ResponseWriter, _ *http.Request, p principal) {
	if !s.requireScope(w, p, "proxy:read") {
		return
	}
	inventories := filterSingBoxInventoriesForPrincipal(s.liveSingBoxInventories(s.now()), p)
	for i := range inventories {
		// liveSingBoxInventories copies Nodes, so this edits the reply only.
		for j := range inventories[i].Nodes {
			if raw := inventories[i].Nodes[j].ShareURL; raw != "" {
				inventories[i].Nodes[j].ShareURL, _ = redactLinkCredential(raw)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inventories": inventories})
}

func filterSingBoxInventoriesForPrincipal(inventories []model.SingBoxInventory, p principal) []model.SingBoxInventory {
	out := make([]model.SingBoxInventory, 0, len(inventories))
	for _, inv := range inventories {
		if rbac.Allows(p.Principal, "proxy:read", inv.NodeID) {
			out = append(out, inv)
		}
	}
	return out
}

// singBoxClockSkewNotice is how far a node's stamp may sit from the control
// plane's clock before the server says so, and singBoxClockSkewRelog how long
// an unchanged notice stays quiet.
const (
	singBoxClockSkewNotice = 30 * time.Second
	singBoxClockSkewRelog  = time.Hour
)

// noteSingBoxInventoryClock logs, at most once an hour per node, that the
// node's clock is off by more than singBoxClockSkewNotice. Freshness never
// depends on it; the log is there so the operator fixes the node's time sync
// before something that does read node time (task and monitor stamps) is
// misread.
func (s *Server) noteSingBoxInventoryClock(nodeID string, stamped, receivedAt time.Time) {
	if stamped.IsZero() {
		return
	}
	skew := receivedAt.Sub(stamped)
	if skew < singBoxClockSkewNotice && skew > -singBoxClockSkewNotice {
		return
	}
	s.singboxClockMu.Lock()
	last, seen := s.singboxClockNoted[nodeID]
	if seen && receivedAt.Sub(last) < singBoxClockSkewRelog {
		s.singboxClockMu.Unlock()
		return
	}
	if s.singboxClockNoted == nil {
		s.singboxClockNoted = map[string]time.Time{}
	}
	s.singboxClockNoted[nodeID] = receivedAt
	s.singboxClockMu.Unlock()
	direction := "behind"
	if skew < 0 {
		direction, skew = "ahead of", -skew
	}
	s.logger.Printf("singbox: node %s stamps its inventory %s %s the control plane; freshness uses the receive time, but the node's clock needs fixing (time sync)",
		nodeID, skew.Round(time.Second), direction)
}
