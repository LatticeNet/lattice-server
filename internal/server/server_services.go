package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// serviceHost gives the services domain the state it reads and signs.
type serviceHost struct {
	*store.Store
	graph  *graph.Store
	logger *log.Logger
}

func (s *Server) serviceHost() serviceHost { return serviceHost{s.store, s.graphStore, s.logger} }

// UpdateServiceLedger reports a change that is stored as stored, as the guard
// reality route does: it is in effect and a restart reads it, so the caller is
// answered and the audit written. Readiness says that the directory of the state
// was not synced.
func (h serviceHost) UpdateServiceLedger(change func(*store.ServiceLedger) error) error {
	err := h.Store.UpdateServiceLedger(change)
	if errors.Is(err, store.ErrServiceLedgerDurabilityDegraded) {
		h.logger.Printf("services: %v", err)
		return nil
	}
	return err
}

// NodeSnapshot leaves out the rows that say nothing about now, because their
// node withholds its services or withheld them after it sent the rows.
func (h serviceHost) NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error) {
	snap, err := h.graph.NodeSnapshot(ctx, nodeIDs, kinds...)
	return h.current(snap), err
}

// NodeSnapshotAt is NodeSnapshot with everything fresh that was so at an instant.
func (h serviceHost) NodeSnapshotAt(ctx context.Context, at time.Time, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error) {
	snap, err := h.graph.NodeSnapshotAt(ctx, at, nodeIDs, kinds...)
	return h.current(snap), err
}

// NodeEntities is NodeSnapshot without the facts and edges.
func (h serviceHost) NodeEntities(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error) {
	snap, err := h.graph.NodeEntities(ctx, nodeIDs, kinds...)
	return h.current(snap), err
}

func (h serviceHost) current(snap graph.NodeSnapshot) graph.NodeSnapshot {
	stale := func(nodeID string, observed time.Time) bool {
		// The graph keeps whole seconds: a row counts for all of its second.
		return !h.EvidenceCounts(nodeID, model.AgentWithheldServices, observed.Add(time.Second-time.Nanosecond))
	}
	// Nor does a report from before the node withheld them count as the one before
	// the first new one.
	snap.StartRow(func(r graph.SourceRecord) bool { return stale(r.NodeID, r.PreviousAt) })
	snap.Entities = slices.DeleteFunc(snap.Entities, func(e graph.EntityRecord) bool { return stale(entityNodeID(e.ID), e.ObservedAt) })
	snap.Facts = slices.DeleteFunc(snap.Facts, func(f graph.FactRecord) bool { return stale(entityNodeID(f.Entity), f.ObservedAt) })
	snap.Edges = slices.DeleteFunc(snap.Edges, func(e graph.EdgeRecord) bool { return stale(entityNodeID(e.From), e.ObservedAt) })
	snap.Sources = slices.DeleteFunc(snap.Sources, func(r graph.SourceRecord) bool { return stale(r.NodeID, r.ObservedAt) })
	return snap
}

// entityNodeID is the node in an entity id, "<kind>:<node>/<rest>".
func entityNodeID(entityID string) string {
	_, rest, _ := strings.Cut(entityID, ":")
	nodeID, _, _ := strings.Cut(rest, "/")
	return nodeID
}

// handleServices answers GET /api/services. Unlike the /api/graph reads it
// serves a node-restricted token, which sees its own nodes and nothing that
// hints at another one.
func (s *Server) handleServices(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	params := r.URL.Query()
	query := services.Query{
		Text:       params.Get("q"),
		Health:     params.Get("health"),
		Category:   params.Get("category"),
		Supervisor: params.Get("supervisor"),
		System:     params.Get("system") == "1",
		Fleet:      params.Get("node_id") == "" && !principalHasNodeRestriction(p),
	}
	if raw := params.Get("node_id"); raw != "" {
		query.NodeID = s.store.ResolveNodeID(raw)
		if _, ok := s.store.Node(query.NodeID); !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
	}
	report, err := services.List(r.Context(), s.serviceHost(), func(nodeID string) bool {
		return rbac.Allows(p.Principal, "node:read", nodeID)
	}, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	ledger := s.store.ServiceLedger()
	for i := range report.Services {
		s.addServiceUsage(&report.Services[i])
		s.addServiceTrial(ledger, &report.Services[i])
	}
	writeJSON(w, http.StatusOK, report)
}

// addServiceUsage adds the last reading of what a service uses, unless its node
// withholds its metrics or did so since then.
func (s *Server) addServiceUsage(svc *services.Service) {
	_, key, _ := services.SplitID(svc.ID)
	u, ok := s.selfmon.serviceUsage(svc.NodeID, key, s.now())
	if ok && s.store.EvidenceCounts(svc.NodeID, model.AgentWithheldMetrics, u.at) {
		svc.Usage = &services.Usage{CPUPercent: u.CPUPercent, MemBytes: u.MemBytes, IOBps: u.IOBps, At: u.at.UTC()}
	}
}

// handleServiceUsage answers GET /api/services/usage?id=&range=24h: what a service
// used, as handleNodeHistory does for a node. A service that is not listed and not
// declared is answered for as long as something is recorded of it. An unknown one
// and one of a node that the caller may not read get the same answer.
func (s *Server) handleServiceUsage(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	notFound := func() { writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "service not found")) }
	rawNodeID, key, ok := services.SplitID(r.URL.Query().Get("id"))
	nodeID := s.store.ResolveNodeID(rawNodeID)
	if ok = ok && rbac.Allows(p.Principal, "node:read", nodeID); ok {
		_, ok = s.store.Node(nodeID)
	}
	if !ok {
		notFound()
		return
	}
	if s.selfmon == nil {
		writeError(w, http.StatusServiceUnavailable, s.metricsUnavailable())
		return
	}
	from, to, _, points, err := parseMetricsWindow(r.URL.Query(), s.now(), "24h")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.selfmon.db.Query(selfMonOwnerServicePrefix+nodeID, []string{key + seriesServiceCPU, key + seriesServiceMem, key + seriesServiceIO}, from, to, points)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if len(res.Series) == 0 {
		known, err := s.serviceKnown(r.Context(), nodeID, key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !known {
			notFound()
			return
		}
	}
	writeJSON(w, http.StatusOK, metricsQuery(res))
}

// serviceKnown reports a service that its node lists or that is declared.
func (s *Server) serviceKnown(ctx context.Context, nodeID, key string) (bool, error) {
	if _, declared := s.store.ServiceLedger().Declarations[nodeID+"/"+key]; declared || s.graphStore == nil {
		return declared, nil
	}
	snap, err := s.serviceHost().NodeEntities(ctx, []string{nodeID}, services.EntityKind)
	return slices.ContainsFunc(snap.Entities, func(e graph.EntityRecord) bool { return e.ID == services.EntityKind+":"+nodeID+"/"+key }), err
}

// DiscoveredWorkloadCandidate is an observed service that can be adopted into
// Cloud Services without touching it.
type DiscoveredWorkloadCandidate struct {
	EntityID       string `json:"entity_id"`
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	ServiceName    string `json:"service_name"`
	SuggestedKind  string `json:"suggested_kind"`
	State          string `json:"state,omitempty"`
	ListenPort     int    `json:"listen_port,omitempty"`
	AlreadyAdopted bool   `json:"already_adopted"`
	AdoptedID      string `json:"adopted_id,omitempty"`
}

// DiscoveredDNSCandidate is a DNS server running on a node, whether or not
// /api/dns/deployments tracks it.
type DiscoveredDNSCandidate struct {
	NodeID            string              `json:"node_id"`
	NodeName          string              `json:"node_name"`
	PublicIP          string              `json:"public_ip,omitempty"`
	EngineProcess     string              `json:"engine_process"`
	DetectedListeners []model.DNSListener `json:"detected_listeners"`
	AlreadyRegistered bool                `json:"already_registered"`
	DeploymentID      string              `json:"deployment_id,omitempty"`
}

func (s *Server) handleCloudDiscover(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !rbac.Allows(p.Principal, "workload:read", "") && !rbac.Allows(p.Principal, "node:read", "") {
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
		return
	}
	out := []DiscoveredWorkloadCandidate{}
	if s.graphStore == nil || principalHasNodeRestriction(p) {
		writeJSON(w, http.StatusOK, out)
		return
	}
	roster, err := services.Roster(r.Context(), s.serviceHost(), func(string) bool { return true })
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	for _, svc := range roster {
		if svc.System {
			continue
		}
		out = append(out, DiscoveredWorkloadCandidate{
			EntityID:       svc.ID,
			NodeID:         svc.NodeID,
			NodeName:       svc.NodeName,
			ServiceName:    svc.LocalName,
			SuggestedKind:  suggestedWorkloadKind(svc),
			State:          svc.Health,
			AlreadyAdopted: svc.WorkloadID != "" || svc.Declaration != nil,
			AdoptedID:      svc.WorkloadID,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return !out[i].AlreadyAdopted && out[j].AlreadyAdopted })
	writeJSON(w, http.StatusOK, out)
}

func suggestedWorkloadKind(svc services.Service) string {
	switch {
	case svc.Supervisor == services.SupervisorCompose, svc.Supervisor == services.SupervisorContainer:
		return model.WorkloadKindDockerCompose
	case svc.Kind == "nginx", svc.Kind == "caddy":
		return model.WorkloadKindNativePages
	default:
		return model.WorkloadKindSystemd
	}
}

func (s *Server) handleDNSDiscover(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	candidates := []DiscoveredDNSCandidate{}
	if s.graphStore == nil || principalHasNodeRestriction(p) {
		writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
		return
	}
	roster, err := services.Roster(r.Context(), s.serviceHost(), func(nodeID string) bool {
		return rbac.Allows(p.Principal, "dns:admin", nodeID)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	deployments := map[string]string{}
	for _, dep := range s.store.DNSDeployments() {
		deployments[s.store.ResolveNodeID(dep.NodeID)] = dep.ID
	}
	// A node has one candidate, because it has one DNS deployment. The roster is
	// sorted by node, so the services of a node follow each other.
	for _, svc := range roster {
		if svc.Category != "dns" || svc.Health != services.HealthRunning {
			continue
		}
		if n := len(candidates); n == 0 || candidates[n-1].NodeID != svc.NodeID {
			node, _ := s.store.Node(svc.NodeID)
			candidates = append(candidates, DiscoveredDNSCandidate{
				NodeID:            svc.NodeID,
				NodeName:          svc.NodeName,
				PublicIP:          node.PublicIP,
				EngineProcess:     engineProcess(svc),
				DetectedListeners: []model.DNSListener{},
				AlreadyRegistered: deployments[svc.NodeID] != "",
				DeploymentID:      deployments[svc.NodeID],
			})
		}
		last := &candidates[len(candidates)-1]
		last.DetectedListeners = append(last.DetectedListeners, dnsListeners(svc.Ports)...)
	}
	for i := range candidates {
		candidates[i].DetectedListeners = dedupeDNSListeners(candidates[i].DetectedListeners)
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
}

func engineProcess(svc services.Service) string {
	if svc.Exe != "" {
		return svc.Exe
	}
	return svc.LocalName
}

func dnsListeners(ports []string) []model.DNSListener {
	var out []model.DNSListener
	for _, raw := range ports {
		l, ok := services.ParseListener(raw)
		// Neighbouring ports arrive as a range. A long one is a port pool, not
		// something a DNS deployment can list.
		if !ok || l.Last-l.First >= 16 {
			continue
		}
		for port := l.First; port <= l.Last; port++ {
			out = append(out, model.DNSListener{Protocol: l.Proto, Port: port})
		}
	}
	return out
}

// dedupeDNSListeners folds the same port on several addresses into one. The
// console reads the length of the list, so it is never null.
func dedupeDNSListeners(in []model.DNSListener) []model.DNSListener {
	seen := map[model.DNSListener]bool{}
	out := []model.DNSListener{}
	for _, l := range in {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

// The writes of the service ledger. Each of them needs workload:admin on the
// node of the service, so a token that is confined to some nodes can sign there.
//
//	POST   /api/services/declare            sign services as they run now
//	POST   /api/services/retire             say that a service should be gone
//	POST   /api/services/undeclare          remove a declaration, or dismiss an old record
//	POST   /api/services/baseline           declare everything a node runs
//	DELETE /api/services/baseline?node_id=  stop the watch for new listeners

const maxServiceNoteLen = 500

func (s *Server) serviceSigner(p principal) services.Signer {
	return services.Signer{
		Name:    principalLabel(p),
		May:     func(nodeID string) bool { return rbac.Allows(p.Principal, "workload:admin", nodeID) },
		MayRead: func(nodeID string) bool { return rbac.Allows(p.Principal, "node:read", nodeID) },
		Now:     s.now().UTC(),
	}
}

func (s *Server) auditService(p principal, action, nodeID, serviceID string, d *services.Declaration) {
	ev := model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: action, Scope: "workload:admin", Decision: "allow",
		Metadata: map[string]string{"service": serviceID}}
	if d != nil {
		// Not the note: it is private like the rest of the ledger, and the audit is
		// not encrypted.
		ev.Metadata["name"], ev.Metadata["version"] = d.Name, strconv.FormatInt(d.Version, 10)
	}
	s.recordPrincipalAudit(p, ev)
}

func (s *Server) auditSigned(p principal, signed []store.ServiceDeclaration, how string) {
	for _, d := range signed {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: d.NodeID, Action: "service.declare", Scope: "workload:admin", Decision: "allow",
			Metadata: map[string]string{"service": services.EntityKind + ":" + d.Key(), "name": d.Name, "version": strconv.FormatInt(d.Version, 10), "by": how}})
	}
}

func checkServiceText(name, note *string) error {
	if name != nil {
		*name = strings.TrimSpace(*name)
		if err := sdkid.ValidateDisplayName(*name); err != nil {
			return fieldError("name", err)
		}
	}
	if note != nil {
		*note = strings.TrimSpace(*note)
		if utf8.RuneCountInString(*note) > maxServiceNoteLen {
			return fieldErrorf("note", "a note is at most %d characters", maxServiceNoteLen)
		}
	}
	return nil
}

// handleServiceDeclare answers with one result per item. When all items have one
// status it is that of the response, so a single stale item is a plain 409.
func (s *Server) handleServiceDeclare(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Items []services.SignItem `json:"items"`
		Name  *string             `json:"name,omitempty"`
		Note  *string             `json:"note,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	switch {
	case len(req.Items) == 0 || len(req.Items) > services.MaxSigned:
		writeError(w, http.StatusBadRequest, fieldErrorf("items", "between 1 and %d services can be declared at once", services.MaxSigned))
		return
	case req.Name != nil && len(req.Items) > 1:
		writeError(w, http.StatusBadRequest, fieldErrorf("name", "a name is for one service"))
		return
	}
	if err := checkServiceText(req.Name, req.Note); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	results, err := services.Declare(r.Context(), s.serviceHost(), s.serviceSigner(p), req.Items, req.Name, req.Note)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	status := results[0].Status
	for _, res := range results {
		switch res.Status {
		case http.StatusOK:
			s.auditService(p, "service.declare", res.NodeID, res.ID, res.Declaration)
		case http.StatusForbidden:
			s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: res.NodeID, Action: "service.declare", Scope: "workload:admin",
				Decision: "deny", Reason: "missing scope or server allowlist denied", Metadata: map[string]string{"service": res.ID}})
		}
		if res.Status != status {
			status = http.StatusMultiStatus
		}
	}
	body := map[string]any{"results": results}
	if status >= http.StatusBadRequest {
		body["error"] = model.APIError{Code: results[0].Error, Message: "no service was declared"}
	}
	writeJSON(w, status, body)
}

// serviceTarget finds the node of a service id and checks that p may sign there.
func (s *Server) serviceTarget(w http.ResponseWriter, p principal, serviceID string) (nodeID string, ok bool) {
	nodeID, _, ok = services.SplitID(serviceID)
	if !ok {
		writeError(w, http.StatusBadRequest, fieldErrorf("id", "not the id of a service"))
		return "", false
	}
	return nodeID, s.requireNodeScope(w, p, "workload:admin", nodeID)
}

func (s *Server) handleServiceRetire(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID   string `json:"id"`
		Note string `json:"note"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID, ok := s.serviceTarget(w, p, req.ID)
	if !ok {
		return
	}
	if err := checkServiceText(nil, &req.Note); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	d, err := services.Retire(r.Context(), s.serviceHost(), s.serviceSigner(p), req.ID, req.Note)
	if err != nil {
		writeLedgerError(w, err)
		return
	}
	s.auditService(p, "service.retire", nodeID, req.ID, d)
	writeJSON(w, http.StatusOK, map[string]any{"id": req.ID, "declaration": d})
}

func (s *Server) handleServiceUndeclare(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID       string `json:"id"`
		RecordID string `json:"record_id"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.RecordID != "" {
		if req.ID != "" {
			writeError(w, http.StatusBadRequest, fieldErrorf("record_id", "name a service or a record, not both"))
			return
		}
		s.dismissRecord(w, p, req.RecordID)
		return
	}
	nodeID, ok := s.serviceTarget(w, p, req.ID)
	if !ok {
		return
	}
	if err := services.Undeclare(r.Context(), s.serviceHost(), req.ID); err != nil {
		writeLedgerError(w, err)
		return
	}
	s.auditService(p, "service.undeclare", nodeID, req.ID, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// dismissRecord takes an old adopted record off the pending list. It signs
// nothing.
func (s *Server) dismissRecord(w http.ResponseWriter, p principal, recordID string) {
	nodeID, ok := services.RecordNode(s.serviceHost(), recordID)
	if !ok {
		writeLedgerError(w, services.ErrNoRecord)
		return
	}
	if !s.requireNodeScope(w, p, "workload:admin", nodeID) {
		return
	}
	if err := services.DismissRecord(s.serviceHost(), recordID); err != nil {
		writeLedgerError(w, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: "service.undeclare", Scope: "workload:admin", Decision: "allow",
		Metadata: map[string]string{"record": recordID}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeLedgerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrNotDeclared):
		writeError(w, http.StatusNotFound, apiError(services.RefusedNotDeclared, err.Error()))
	case errors.Is(err, services.ErrNoRecord):
		writeError(w, http.StatusNotFound, apiError(services.RefusedNotFound, err.Error()))
	case errors.Is(err, services.ErrNoBaseline):
		writeError(w, http.StatusNotFound, err)
	default:
		writeError(w, http.StatusInternalServerError, err)
	}
}

func (s *Server) handleServiceBaseline(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		NodeID string `json:"node_id"`
		Hash   string `json:"hash"`
	}
	switch r.Method {
	case http.MethodPost:
		if !decodeClientJSON(w, r, &req) {
			return
		}
	case http.MethodDelete:
		req.NodeID = r.URL.Query().Get("node_id")
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	nodeID := s.store.ResolveNodeID(strings.TrimSpace(req.NodeID))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, fieldErrorf("node_id", "node_id is required"))
		return
	}
	if !s.requireNodeScope(w, p, "workload:admin", nodeID) {
		return
	}
	if _, ok := s.store.Node(nodeID); !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	host, signer := s.serviceHost(), s.serviceSigner(p)
	audited := func(action string, meta map[string]string) {
		s.recordPrincipalAudit(p, model.AuditEvent{ID: id.New("audit"), NodeID: nodeID, Action: action, Scope: "workload:admin", Decision: "allow", Metadata: meta})
	}
	if r.Method == http.MethodDelete {
		if err := services.RemoveBaseline(host, nodeID); err != nil {
			writeLedgerError(w, err)
			return
		}
		audited("service.baseline.remove", nil)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	signed, offer, refused, err := services.SignBaseline(r.Context(), host, signer, nodeID, req.Hash)
	switch {
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
		return
	case refused != "":
		body := map[string]any{"error": model.APIError{Code: refused, Message: "the baseline was not signed"}}
		if offer.Hash != "" && signer.MayRead(nodeID) {
			body["observed"] = offer
		}
		writeJSON(w, http.StatusConflict, body)
		return
	}
	s.auditSigned(p, signed, "baseline")
	audited("service.baseline.sign", map[string]string{"hash": offer.Hash, "services": strconv.Itoa(len(offer.Services)), "signed": strconv.Itoa(len(signed))})
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "hash": offer.Hash, "signed_by": signer.Name, "signed_at": signer.Now,
		"services": len(offer.Services), "signed": len(signed)})
}
