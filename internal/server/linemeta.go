package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
)

// design-15 D1/§4: line_uuid is the durable, control-plane-assigned identity of a
// Line (line_hash_id stays the recomputable topology fingerprint). The mapping is
// persisted in the KV bucket below, and the schema-v2 sidecar file rendered here
// carries it onto each sing-box node.
const (
	lineUUIDKVBucket      = "vpnmeta/lineuuid"
	lineUUIDOwnerKVBucket = "vpnmeta/lineuuid-owner"
	lineMetadataSchemaV2  = "lattice.singbox-metadata.v2"
	lineMetadataWriter    = "lattice-server"
	// lineMetadataPath is the on-box sidecar location. It must stay OUTSIDE the
	// sing-box -C directory's *.json glob — stock sing-box rejects unknown config
	// keys, so the metadata file is never consumed by the core (design-15 §4.3).
	lineMetadataPath = "/etc/sing-box/lattice-metadata.json"
	// realityPublicKeyOutboundPrefix is the tag prefix the sing-box helper script
	// uses to park a Reality public key in a dummy `direct` outbound. It is a
	// storage slot, never a routing target.
	realityPublicKeyOutboundPrefix = "public_key_"
)

// ensureLineUUID returns the persisted line_uuid for a line_hash_id, allocating
// and persisting a fresh UUIDv4 on first sight. Idempotent; serialized by
// s.lineUUIDMu so concurrent read-model builds cannot double-allocate.
func (s *Server) ensureLineUUID(lineHashID, nodeID string) (string, error) {
	lineHashID = strings.TrimSpace(lineHashID)
	nodeID = strings.TrimSpace(nodeID)
	if lineHashID == "" || nodeID == "" {
		return "", errors.New("line_hash_id and node_id are required")
	}
	s.lineUUIDMu.Lock()
	defer s.lineUUIDMu.Unlock()
	uuidByHash, ownerByHash := s.store.LineUUIDAuthoritySnapshot()
	if uuid := strings.TrimSpace(uuidByHash[lineHashID]); uuid != "" {
		if owner := strings.TrimSpace(ownerByHash[lineHashID]); owner != "" && owner != nodeID {
			return "", fmt.Errorf("line_uuid authority belongs to node %s", owner)
		}
		if err := s.putLineUUIDAuthority(lineHashID, uuid, nodeID); err != nil {
			return "", err
		}
		return uuid, nil
	}
	uuid, err := newProxyUUID()
	if err != nil {
		return "", err
	}
	if err := s.putLineUUIDAuthority(lineHashID, uuid, nodeID); err != nil {
		return "", err
	}
	return uuid, nil
}

// ── schema-v2 sidecar rendering (contract lattice.singbox-metadata.v2) ───────

type lineMetadataDocV2 struct {
	Schema    string                  `json:"schema"`
	NodeID    string                  `json:"node_id"`
	NodeUUID  string                  `json:"node_uuid,omitempty"`
	UpdatedAt string                  `json:"updated_at"`
	Writer    string                  `json:"writer"`
	Inbounds  []lineMetadataInboundV2 `json:"inbounds"`
	Reserved  lineMetadataReservedV2  `json:"reserved"`
}

type lineMetadataInboundV2 struct {
	// Tag is the conf file's name, not a sing-box inbound tag, despite the
	// word. The helper script's create() writes the file name into the
	// inbound's own tag field, so on a line it created the two are the same
	// string and the difference is invisible; a hand-written file, or one
	// holding a relay pair, carries tags of its own. This slot is the sidecar's
	// line identity key, unique per document and paired with one line_uuid, so
	// it has to stay the file name. The tags sing-box actually loaded, which
	// its stats counters and its connection log are keyed by, are carried by
	// Line.InboundTags instead.
	Tag        string               `json:"tag"`
	LineUUID   string               `json:"line_uuid"`
	LineHashID string               `json:"line_hash_id,omitempty"`
	Chain      *lineMetadataChainV2 `json:"chain,omitempty"`
}

// lineMetadataChainV2 is emitted whenever a line has a declared or resolvable
// downstream; downstream_line_uuid serializes as explicit null when unknown (the
// contract requires the key, nullable).
type lineMetadataChainV2 struct {
	DownstreamLineUUID *string `json:"downstream_line_uuid"`
	// DownstreamNode is a label for a person reading the file: the agent and
	// the sb script join on tag, line_uuid and downstream_line_uuid. A render
	// takes it from the exits that have reported so far, so on the discovery
	// path it neither opens a plan nor follows the reports
	// (lineMetaContentSHA, nameLineMetaExits).
	DownstreamNode string `json:"downstream_node,omitempty"`
}

// lineMetadataReservedV2 is the frozen documentation-only block: no writer emits
// `_lattice` into sing-box config, no reader requires it (design-15 §4.4).
type lineMetadataReservedV2 struct {
	InConfigKey string                     `json:"in_config_key"`
	Fields      lineMetadataReservedFields `json:"fields"`
}

type lineMetadataReservedFields struct {
	LineUUID   string `json:"line_uuid"`
	NodeUUID   string `json:"node_uuid"`
	LineHashID string `json:"line_hash_id"`
}

// lineOutboundLeavesBox reports whether a line's outbound actually forwards to a
// remote endpoint, which is the only honest trigger for a chain block.
//
// A non-empty outbound_ref is not evidence on its own. The sing-box helper
// script stores a Reality public key by parking it in a second `direct` outbound
// and reusing that outbound's tag as the storage slot ("public_key_<key>"), and
// `sb inspect` reports that tag as the line's outbound. Gating the chain block on
// the tag alone therefore rendered a chain for every Reality inbound in the
// fleet, and flipped it on and off as the per-line inspect enrichment came and
// went, re-queueing a metadata approval on every sweep.
//
// The downstream server is read from this node's own config, so it is stable.
// Deliberately not keyed off JumpEdges: those resolve against other nodes' live
// inventories, so a downstream going quiet would flip the block back off and
// reintroduce exactly the churn this replaces.
func lineOutboundLeavesBox(ln Line) bool {
	ref := strings.TrimSpace(ln.OutboundRef)
	switch strings.ToLower(ref) {
	case "", "direct", "block", "dns":
		return false
	}
	if strings.HasPrefix(ref, realityPublicKeyOutboundPrefix) {
		return false
	}
	return strings.TrimSpace(ln.OutboundServer) != ""
}

// renderLineMetadataJSON renders the schema-v2 sidecar for one node from the
// current line read model. Output is deterministic (inbounds sorted by tag, fixed
// field order) so re-renders of unchanged state are byte-identical. A line whose
// line_uuid allocation degraded fails the render: a schema-invalid sidecar must
// never reach the box.
func (s *Server) renderLineMetadataJSON(nodeID string) ([]byte, error) {
	doc, err := s.renderLineMetadataDoc(nodeID)
	if err != nil {
		return nil, err
	}
	return doc.encode()
}

func (d lineMetadataDocV2) encode() ([]byte, error) {
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func (s *Server) renderLineMetadataDoc(nodeID string) (lineMetadataDocV2, error) {
	if _, ok := s.store.Node(nodeID); !ok {
		return lineMetadataDocV2{}, fmt.Errorf("node %q not found", nodeID)
	}
	groups := s.buildLineGroups()
	lineOwner := map[string]string{} // line_hash_id -> node_id, for naming resolved downstreams
	var lines []Line
	for _, g := range groups {
		for _, ln := range g.Lines {
			lineOwner[ln.LineHashID] = g.NodeID
		}
		if g.NodeID == nodeID {
			lines = g.Lines
		}
	}
	inbounds := make([]lineMetadataInboundV2, 0, len(lines))
	for _, ln := range lines {
		tag := firstNonEmpty(ln.Tag, ln.Name)
		if tag == "" {
			return lineMetadataDocV2{}, fmt.Errorf("line %s has no tag", ln.LineHashID)
		}
		if !validLineUUIDv4(ln.LineUUID) {
			return lineMetadataDocV2{}, fmt.Errorf("line %s has invalid line_uuid %q (want UUIDv4)", ln.LineHashID, ln.LineUUID)
		}
		ib := lineMetadataInboundV2{Tag: tag, LineUUID: ln.LineUUID, LineHashID: ln.LineHashID}
		ds := strings.TrimSpace(ln.DownstreamLineUUID)
		if ds != "" || lineOutboundLeavesBox(ln) {
			chain := &lineMetadataChainV2{}
			if ds != "" {
				chain.DownstreamLineUUID = &ds
			}
			// Name the known downstream node when the relay edge resolved fleet-wide.
			for _, edge := range ln.JumpEdges {
				if owner, ok := lineOwner[edge]; ok && owner != nodeID {
					chain.DownstreamNode = s.nodeDisplayName(owner)
					break
				}
			}
			ib.Chain = chain
		}
		inbounds = append(inbounds, ib)
	}
	sort.Slice(inbounds, func(i, j int) bool { return inbounds[i].Tag < inbounds[j].Tag })
	return lineMetadataDocV2{
		Schema:    lineMetadataSchemaV2,
		NodeID:    nodeID,
		NodeUUID:  s.nodeIdentityUUID(nodeID),
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
		Writer:    lineMetadataWriter,
		Inbounds:  inbounds,
		Reserved: lineMetadataReservedV2{
			InConfigKey: "_lattice",
			Fields:      lineMetadataReservedFields{LineUUID: "string", NodeUUID: "string", LineHashID: "string"},
		},
	}, nil
}

// nameLineMetaExits sets the downstream_node of every line from stored facts
// only, so the result is the same whichever nodes have reported: the node that
// owns the declared downstream line, else the name the last plan gave the
// line, else none. A line repointed to an exit nobody can name therefore keeps
// its last name until a manual sync.
func (s *Server) nameLineMetaExits(doc *lineMetadataDocV2, last *model.Approval) {
	names := map[string]string{} // tag -> downstream_node of the last plan
	if last != nil {
		var was lineMetadataDocV2
		if json.Unmarshal([]byte(last.Plan), &was) == nil {
			for _, ib := range was.Inbounds {
				if ib.Chain != nil {
					names[ib.Tag] = ib.Chain.DownstreamNode
				}
			}
		}
	}
	uuidByHash, nodeByHash := s.store.LineUUIDAuthoritySnapshot()
	owner := map[string]string{} // line_uuid -> node_id; "" when two nodes claim it
	for hash, uuid := range uuidByHash {
		uuid = strings.ToLower(strings.TrimSpace(uuid))
		if prior, seen := owner[uuid]; seen && prior != nodeByHash[hash] {
			owner[uuid] = ""
			continue
		}
		owner[uuid] = nodeByHash[hash]
	}
	for _, ib := range doc.Inbounds {
		if ib.Chain == nil {
			continue
		}
		ib.Chain.DownstreamNode = names[ib.Tag]
		if ib.Chain.DownstreamLineUUID == nil {
			continue
		}
		nodeID := owner[strings.ToLower(*ib.Chain.DownstreamLineUUID)]
		if _, known := s.store.Node(nodeID); known && nodeID != doc.NodeID {
			ib.Chain.DownstreamNode = s.nodeDisplayName(nodeID)
		}
	}
}

// ── sidecar apply task (reviewed script; trigger wiring is a later slice) ─────

// lineMetadataApplyScript renders the on-box apply script for the v2 sidecar:
// validated JSON merge, atomic tmp+mv write, sibling .bak backup, 0644
// root:root. sing-box never reads the file, so no service reload follows.
func lineMetadataApplyScript(payload []byte) string {
	return lineMetadataApplyScriptForTarget(payload, lineMetadataPath)
}

// lineMetadataApplyScriptForTarget keeps the production path fixed at the
// caller while allowing execution tests to prove the reviewed shell workflow
// without touching /etc. When a prior document exists its unknown top-level
// fields survive; the freshly rendered canonical v2 fields always win.
func lineMetadataApplyScriptForTarget(payload []byte, target string) string {
	generated := target + ".lattice-generated"
	candidate := target + ".lattice-new"
	backup := target + ".bak"
	validateV2 := "type == \"object\" and " +
		".schema == \"" + lineMetadataSchemaV2 + "\" and " +
		"(.node_id | type == \"string\") and " +
		"((has(\"node_uuid\") | not) or (.node_uuid | type == \"string\")) and " +
		"(.updated_at | type == \"string\") and " +
		".writer == \"" + lineMetadataWriter + "\" and " +
		"(.inbounds | type == \"array\") and " +
		"all(.inbounds[]; type == \"object\" and (.tag | type == \"string\") and (.line_uuid | type == \"string\")) and " +
		"(.reserved | type == \"object\") and " +
		".reserved.in_config_key == \"_lattice\" and " +
		"(.reserved.fields | type == \"object\")"
	return "set -e\n" +
		"umask 022\n" +
		"TARGET=" + shellQuote(target) + "\n" +
		"GENERATED=" + shellQuote(generated) + "\n" +
		"CANDIDATE=" + shellQuote(candidate) + "\n" +
		"BACKUP=" + shellQuote(backup) + "\n" +
		"mkdir -p " + shellQuote(path.Dir(target)) + "\n" +
		"trap 'rm -f \"$GENERATED\" \"$CANDIDATE\"' 0\n" +
		"command -v jq >/dev/null 2>&1 || { echo 'lattice linemeta: jq is required' >&2; exit 1; }\n" +
		heredocWrite("\"$GENERATED\"", "LATTICE_LINEMETA", string(payload)) +
		"jq -e '" + validateV2 + "' \"$GENERATED\" >/dev/null\n" +
		"if [ -f \"$TARGET\" ]; then\n" +
		"  jq -e 'type == \"object\"' \"$TARGET\" >/dev/null\n" +
		"  cp -p \"$TARGET\" \"$BACKUP\"\n" +
		"  jq -s '.[0] + .[1]' \"$TARGET\" \"$GENERATED\" >\"$CANDIDATE\"\n" +
		"else\n" +
		"  cp \"$GENERATED\" \"$CANDIDATE\"\n" +
		"fi\n" +
		"jq -e '" + validateV2 + "' \"$CANDIDATE\" >/dev/null\n" +
		"chmod 0644 \"$CANDIDATE\"\n" +
		"chown root:root \"$CANDIDATE\" 2>/dev/null || true\n" +
		"mv -f \"$CANDIDATE\" \"$TARGET\"\n" +
		"trap - 0\n" +
		"rm -f \"$GENERATED\"\n" +
		"echo " + shellQuote("lattice linemeta: "+target+" applied") + "\n"
}

// newLineMetadataApplyTask builds (but does NOT queue) the reviewed task that
// applies the rendered sidecar on one node. plan→approve→apply trigger wiring is
// a later design-15 slice; this helper only fixes the task shape.
func (s *Server) newLineMetadataApplyTask(p principal, nodeID string) (model.Task, error) {
	payload, err := s.renderLineMetadataJSON(nodeID)
	if err != nil {
		return model.Task{}, err
	}
	return model.Task{
		ID:          id.New("task"),
		ActorID:     p.ActorID,
		TokenID:     p.TokenID,
		Targets:     []string{nodeID},
		Interpreter: "sh",
		Script:      lineMetadataApplyScript(payload),
		TimeoutSec:  defaultTaskTimeoutSec,
		OutputLimit: defaultTaskOutputLimit,
		Status:      model.TaskQueued,
		CreatedAt:   s.now(),
	}, nil
}
