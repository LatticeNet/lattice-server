package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/ddns"
	"github.com/LatticeNet/lattice-server/internal/domains/cloudservices"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Publishing a service on a hostname. The token that writes DNS is the one of a
// DDNS profile of the node. The one that the import of names reads with
// (internal/domains/names) is never used here.

const (
	apiErrorAccessPolicy  = "unsupported_auth_policy"
	apiErrorForeignRecord = "foreign_dns_record"
	apiErrorFrontConflict = "front_conflict"
	apiErrorHostnameTaken = "hostname_taken"
	apiErrorDNSUnread     = "dns_provider_unavailable"

	cloudflareTimeout = 30 * time.Second
)

// ownedDNS is the part of a DNS provider that publishing needs. A webhook cannot
// say what is at a name, so it has none of it.
type ownedDNS interface {
	Covers(ctx context.Context, name string) (bool, error)
	CheckOwned(ctx context.Context, name string, own *ddns.OwnedRecord) error
	UpsertOwnedRecord(ctx context.Context, want ddns.OwnedRecord, own *ddns.OwnedRecord) (string, error)
}

// dnsWriter opens the DDNS profile if it belongs to the node and writes to
// Cloudflare.
func (s *Server) dnsWriter(profileID, nodeID string) (ownedDNS, bool) {
	profile, ok := s.store.DDNSProfile(profileID)
	if !ok || s.store.ResolveNodeID(profile.NodeID) != nodeID || profile.Provider != model.DDNSProviderCloudflare || profile.CFAPIToken == "" {
		return nil, false
	}
	provider, err := s.ddnsProvider(profile)
	if err != nil {
		return nil, false
	}
	writer, ok := provider.(ownedDNS)
	return writer, ok
}

// findDNSWriter looks for the profile of the node whose token reaches the zone of a
// name. An empty id says that there is none. When a token could not be asked and no
// other one fits, that is an error: the name may well have a writer.
func (s *Server) findDNSWriter(ctx context.Context, hostname, nodeID, wanted string) (string, error) {
	candidates := []string{wanted}
	if wanted == "" {
		candidates = nil
		for _, profile := range s.store.DDNSProfiles() {
			candidates = append(candidates, profile.ID)
		}
	}
	var unread error
	for _, profileID := range candidates {
		writer, ok := s.dnsWriter(profileID, nodeID)
		if !ok {
			continue
		}
		covers, err := writer.Covers(ctx, hostname)
		if covers {
			return profileID, nil
		}
		if err != nil {
			unread = err
		}
	}
	return "", unread
}

// dnsProblem is what an error of the provider may say to a client.
func dnsProblem(err error) error {
	var foreign *ddns.ForeignRecordError
	switch {
	case errors.As(err, &foreign):
		return apiError(apiErrorForeignRecord, foreign.Error())
	case ddns.Classify(err) == ddns.FailureInternal:
		return apiError(apiErrorDNSUnread, "Cloudflare could not be asked about this name; try again, or use dns_mode manual_diff")
	}
	return apiError(apiErrorDNSUnread, err.Error())
}

func ownRecord(name store.PublishedName) *ddns.OwnedRecord {
	if name.RecordID == "" || name.Record == nil {
		return nil
	}
	return dnsRecord(name.RecordID, *name.Record)
}

func dnsRecord(recordID string, r store.DNSRecord) *ddns.OwnedRecord {
	return &ddns.OwnedRecord{ID: recordID, Type: r.Type, Name: r.Name, Content: r.Content, Proxied: r.Proxied, TTL: r.TTL, Comment: r.Comment}
}

// tunnelOf finds the profile of a cloudflared front, which has to be the only one
// of the node.
func (s *Server) tunnelOf(nodeID string) (model.TunnelProfile, error) {
	var found []model.TunnelProfile
	for _, t := range s.store.Tunnels() {
		if t.NodeID == nodeID {
			found = append(found, t)
		}
	}
	if len(found) != 1 {
		return model.TunnelProfile{}, fmt.Errorf("a cloudflared front needs exactly one tunnel profile on the node, and this one has %d", len(found))
	}
	return found[0], nil
}

func (s *Server) handleServicePublish(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var raw model.ServicePublishProposalRequest
	if !decodeClientJSON(w, r, &raw) {
		return
	}
	rawNodeID, key, ok := services.SplitID(strings.TrimSpace(raw.ServiceID))
	if !ok {
		writeError(w, http.StatusBadRequest, fieldErrorf("service_id", "not the id of a service"))
		return
	}
	nodeID := s.store.ResolveNodeID(rawNodeID)
	if !rbac.Allows(p.Principal, "ddns:admin", nodeID) && !s.requireNodeScope(w, p, "dns:admin", nodeID) {
		return
	}
	if !s.serviceProposer(w, r, p, nodeID) {
		return
	}
	req, err := services.NormalizePublish(raw)
	if errors.Is(err, services.ErrAccessPolicy) {
		writeError(w, http.StatusBadRequest, apiError(apiErrorAccessPolicy, err.Error()))
		return
	} else if err != nil {
		writeServiceProblem(w, err)
		return
	}
	req.ServiceID = services.EntityKind + ":" + nodeID + "/" + key
	origin, known, err := services.OriginOf(r.Context(), s.serviceHost(), req.ServiceID)
	switch {
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
		return
	case !known:
		writeError(w, http.StatusNotFound, apiError(model.APIErrorNotFound, "service not found"))
		return
	case req.Origin == "" && origin == "":
		writeError(w, http.StatusBadRequest, fieldErrorf("origin", "the service does not listen on exactly one TCP port; say where the front reaches it"))
		return
	case req.Origin != "":
		origin = req.Origin
	}
	if req.Origin, err = services.NormalizeOrigin(origin, req.Front); err != nil {
		writeServiceProblem(w, err)
		return
	}
	if err := cloudservices.ValidatePublishedRouteSpec(model.PublishedRoute{Hostname: req.Hostname, PathPrefix: req.PathPrefix, OriginRef: req.Origin}); err != nil {
		writeError(w, http.StatusBadRequest, fieldError("hostname", err))
		return
	}

	refuse := func(code, why string) { writeError(w, http.StatusConflict, apiError(code, why)) }
	last, exists := s.store.ServiceLedger().Published[req.Hostname]
	switch {
	case exists && (last.Live != nil || last.RecordID != "" || last.Pending != nil && !s.proposalClosed(last.Pending.ApprovalID)) && (last.NodeID != nodeID || last.Service != key):
		// It does not say where: the caller may not read that node.
		refuse(apiErrorHostnameTaken, "this hostname cannot be published here")
		return
	case exists && last.Pending != nil && !s.proposalClosed(last.Pending.ApprovalID):
		refuse(apiErrorProposalOpen, "another plan for this hostname is not decided yet")
		return
	}
	if last.Live == nil || last.Live.Request.Front != req.Front {
		fronted, err := services.Fronted(r.Context(), s.serviceHost(), nodeID, req.Hostname)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if fronted || last.Live != nil {
			refuse(apiErrorFrontConflict, "a front of this node already answers for this hostname")
			return
		}
	}

	spec := store.PublishSpec{ID: id.New("pub"), ApprovalID: id.New("approval"), Request: req, DNSMode: services.DNSModeManual}
	node, _ := s.store.Node(nodeID)
	var tunnel *model.TunnelProfile
	if req.Front == services.FrontCloudflared {
		profile, err := s.tunnelOf(nodeID)
		if err != nil {
			refuse(apiErrorNodeNotEligible, err.Error())
			return
		}
		for _, rule := range profile.Ingress {
			if strings.EqualFold(rule.Hostname, req.Hostname) && last.Live == nil {
				refuse(apiErrorFrontConflict, "the tunnel of this node already has a rule for this hostname")
				return
			}
		}
		tunnel, spec.TunnelID = &profile, profile.ID
	}
	if spec.Record, err = services.RecordFor(req.Hostname, spec.ID, *req.Proxied, node, tunnel); err != nil {
		refuse(apiErrorNodeNotEligible, err.Error())
		return
	}
	if req.DNSMode != services.DNSModeManual {
		ctx, cancel := context.WithTimeout(r.Context(), cloudflareTimeout)
		defer cancel()
		if req.DDNSProfileID != "" {
			if _, ok := s.dnsWriter(req.DDNSProfileID, nodeID); !ok {
				writeError(w, http.StatusBadRequest, fieldErrorf("ddns_profile_id", "is no DDNS profile of this node with a token of Cloudflare"))
				return
			}
		}
		profileID, err := s.findDNSWriter(ctx, req.Hostname, nodeID, req.DDNSProfileID)
		if err != nil {
			writeDNSError(w, err)
			return
		}
		if spec.Request.DDNSProfileID = profileID; profileID != "" {
			spec.DNSMode = services.DNSModeAuto
			writer, _ := s.dnsWriter(profileID, nodeID)
			if err := writer.CheckOwned(ctx, req.Hostname, ownRecord(last)); err != nil {
				writeDNSError(w, err)
				return
			}
		}
	} else {
		spec.Request.DDNSProfileID = ""
	}

	plan, err := services.PublishPlan(services.Publication{Hostname: req.Hostname, NodeID: nodeID, Spec: spec, Tunnel: tunnel})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.serviceHost().UpdateServiceLedger(func(l *store.ServiceLedger) error {
		name, ok := l.Published[req.Hostname]
		if ok != exists || pendingID(name) != pendingID(last) || (name.Live == nil) != (last.Live == nil) {
			return errLedgerMoved
		}
		if name.Live == nil && name.RecordID == "" {
			name.NodeID, name.Service = nodeID, key
		}
		name.Hostname, name.Pending = req.Hostname, &spec
		l.Published[req.Hostname] = name
		return nil
	}); err != nil {
		writeProposalError(w, err)
		return
	}
	s.fileServicePlan(w, r, p, model.Approval{ID: spec.ApprovalID, NodeID: nodeID, Action: servicePublishAction, Plan: plan, Reason: req.Reason},
		"Publish "+strings.TrimPrefix(key, "systemd/")+" on "+req.Hostname, model.ServiceProposalResult{})
}

func pendingID(name store.PublishedName) string {
	if name.Pending == nil {
		return ""
	}
	return name.Pending.ID
}

func writeDNSError(w http.ResponseWriter, err error) {
	var foreign *ddns.ForeignRecordError
	if errors.As(err, &foreign) {
		writeError(w, http.StatusConflict, dnsProblem(err))
		return
	}
	writeError(w, http.StatusBadGateway, codedAPIError{code: apiErrorDNSUnread, err: clientFacingError{dnsProblem(err)}})
}

// publicationOf finds the name that an approval publishes.
func (s *Server) publicationOf(a model.Approval) (services.Publication, store.PublishedName, error) {
	for _, name := range s.store.ServiceLedger().Published {
		if name.Pending == nil || name.Pending.ApprovalID != a.ID || name.NodeID != a.NodeID {
			continue
		}
		p := services.Publication{Hostname: name.Hostname, NodeID: name.NodeID, Spec: *name.Pending}
		if p.Spec.TunnelID != "" {
			tunnel, ok := s.store.Tunnel(p.Spec.TunnelID)
			if !ok {
				break
			}
			p.Tunnel = &tunnel
		}
		return p, name, nil
	}
	return services.Publication{}, store.PublishedName{}, errServicePlanStale
}

// publishPlanNow makes the plan again with the address and the tunnel that the node
// has now.
func (s *Server) publishPlanNow(a model.Approval) (plan, script string, err error) {
	p, _, err := s.publicationOf(a)
	if err != nil {
		return "", "", err
	}
	node, _ := s.store.Node(p.NodeID)
	if p.Spec.Record, err = services.RecordFor(p.Hostname, p.Spec.ID, *p.Spec.Request.Proxied, node, p.Tunnel); err != nil {
		return "", "", err
	}
	if plan, err = services.PublishPlan(p); err != nil {
		return "", "", err
	}
	script, err = services.PublishScript(p)
	return plan, script, err
}

// requirePublishable looks at Cloudflare again before the front opens, so that a
// record somebody made since then stops the plan and not only its last step.
func (s *Server) requirePublishable(ctx context.Context, a model.Approval) error {
	p, name, err := s.publicationOf(a)
	if err != nil || p.Spec.DNSMode != services.DNSModeAuto {
		return err
	}
	writer, ok := s.dnsWriter(p.Spec.Request.DDNSProfileID, p.NodeID)
	if !ok {
		return apiError(model.APIErrorApprovalStale, "the DDNS profile of this plan is gone; propose it again")
	}
	ctx, cancel := context.WithTimeout(ctx, cloudflareTimeout)
	defer cancel()
	if err := writer.CheckOwned(ctx, p.Hostname, ownRecord(name)); err != nil {
		return dnsProblem(err)
	}
	return nil
}

// handleServicePublishTaskResult goes on once the front works on the node: the
// record at Cloudflare, the ledger, and a check from outside. Without the record the
// front is closed again.
func (s *Server) handleServicePublishTaskResult(r *http.Request, a model.Approval, task model.Task, result model.TaskResult, done bool) error {
	p, name, err := s.publicationOf(a)
	if err != nil {
		for _, n := range s.store.ServiceLedger().Published {
			if n.Pending != nil && n.Pending.ApprovalID == a.ID && n.NodeID == a.NodeID {
				p = services.Publication{Hostname: n.Hostname, NodeID: n.NodeID, Spec: *n.Pending}
				if done {
					return s.closeFront(r, a, task, result, p, "the tunnel profile of this plan is gone")
				}
				_ = s.changePublished(p, func(np *store.PublishedName, _ *store.ServiceLedger) { np.Pending = nil })
				return s.closeServiceApproval(r, a, task, result, "")
			}
		}
		return fmt.Errorf("approval %s publishes no name: %w", a.ID, err)
	}
	if !done {
		if err := s.changePublished(p, func(n *store.PublishedName, _ *store.ServiceLedger) { n.Pending = nil }); err != nil {
			return err
		}
		return s.closeServiceApproval(r, a, task, result, "")
	}
	recordID, status := name.RecordID, store.DNSManualPending
	if p.Spec.DNSMode == services.DNSModeAuto {
		// The agent may hang up while Cloudflare thinks.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cloudflareTimeout)
		defer cancel()
		writer, ok := s.dnsWriter(p.Spec.Request.DDNSProfileID, p.NodeID)
		err := errors.New("the DDNS profile of this plan is gone")
		if ok {
			recordID, err = writer.UpsertOwnedRecord(ctx, *dnsRecord("", p.Spec.Record), ownRecord(name))
		}
		if err != nil {
			why := err.Error()
			if ok {
				why = dnsProblem(err).Error()
			}
			return s.closeFront(r, a, task, result, p, why)
		}
		status = store.DNSActive
	}
	vouch, err := services.Vouch(r.Context(), s.serviceHost(), p.Spec.Request.ServiceID, nil)
	if err != nil {
		s.logger.Printf("publish %s: the service is not declared: %v", p.Hostname, err)
	}
	monitorID := name.MonitorID
	if monitorID == "" {
		monitorID = id.New("mon")
	}
	// First of all the id of the record: without it the next plan would take the
	// record for somebody else's.
	var signed *store.ServiceDeclaration
	if err := s.changePublished(p, func(n *store.PublishedName, l *store.ServiceLedger) {
		live := p.Spec
		n.Live, n.Pending, n.DNSStatus, n.MonitorID, n.UpdatedAt = &live, nil, status, monitorID, s.now().UTC()
		if status == store.DNSActive {
			n.RecordID, n.Record = recordID, &live.Record
		}
		// A declaration that is there stays: this plan did not show how the service
		// differs from it.
		if *live.Request.Declare && vouch != nil && l.Declarations[p.NodeID+"/"+n.Service].State != store.ServiceDeclared {
			d := vouch(l, "", "", a.ApprovedBy, s.now().UTC())
			signed = &d
		}
	}); err != nil {
		return fmt.Errorf("record %s of %s is not noted: %w", recordID, p.Hostname, err)
	}
	if signed != nil {
		s.auditVouched(r, a, *signed)
	}
	if p.Tunnel != nil {
		if err := s.store.UpsertTunnel(services.WithRoute(*p.Tunnel, p.Hostname, p.Spec.Request.Origin, p.Spec.Request.PathPrefix)); err != nil {
			return fmt.Errorf("note the rule of %s on its tunnel: %w", p.Hostname, err)
		}
	}
	if err := s.watchPublished(p, monitorID); err != nil {
		return fmt.Errorf("check %s from outside: %w", p.Hostname, err)
	}
	return s.closeServiceApproval(r, a, task, result, "")
}

func (s *Server) changePublished(p services.Publication, change func(*store.PublishedName, *store.ServiceLedger)) error {
	return s.serviceHost().UpdateServiceLedger(func(l *store.ServiceLedger) error {
		name, ok := l.Published[p.Hostname]
		if !ok || pendingID(name) != p.Spec.ID {
			return errLedgerMoved
		}
		change(&name, l)
		if name.Live == nil && name.Pending == nil && name.RecordID == "" {
			delete(l.Published, p.Hostname)
			return nil
		}
		l.Published[p.Hostname] = name
		return nil
	})
}

// closeFront takes the front away again after Cloudflare refused the record, and
// fails the approval.
func (s *Server) closeFront(r *http.Request, a model.Approval, task model.Task, result model.TaskResult, p services.Publication, why string) error {
	script, err := services.CloseScript(p)
	if err == nil {
		err = s.queueTaskFor(servicePlugin, model.Task{ID: id.New("task"), Capability: servicePlugin, ActorID: a.ApprovedBy, Targets: []string{p.NodeID}, Interpreter: "sh", Script: script,
			TimeoutSec: approvalApplyTaskTimeoutSec(servicePlugin, serviceRevertAction), OutputLimit: defaultTaskOutputLimit, Status: model.TaskQueued, CreatedAt: s.now().UTC()})
	}
	what := "no DNS record, and the front is closed again: "
	if err != nil {
		s.logger.Printf("publish %s: the front on %s stays open: %v", p.Hostname, p.NodeID, err)
		what = "no DNS record, and the front on the node is STILL OPEN: "
	}
	if err := s.changePublished(p, func(n *store.PublishedName, _ *store.ServiceLedger) {
		n.Live, n.Pending, n.DNSStatus, n.UpdatedAt = nil, nil, store.DNSClosed, s.now().UTC()
	}); err != nil {
		return err
	}
	return s.closeServiceApproval(r, a, task, result, what+why)
}

// watchPublished keeps a check on the name as visitors reach it.
func (s *Server) watchPublished(p services.Publication, monitorID string) error {
	s.monitorSaves.Lock()
	defer s.monitorSaves.Unlock()
	mon, ok := s.store.Monitor(monitorID)
	if !ok {
		mon = model.Monitor{ID: monitorID, Type: model.MonitorTypeHTTP, IntervalSec: 60, TimeoutSec: 10, NodeIDs: []string{p.NodeID}, Enabled: true, Alert: model.MonitorAlertDown}
	}
	mon.Name = "Published: " + p.Hostname
	mon.Target = "https://" + p.Hostname + p.Spec.Request.HealthPath
	mon.ExpectStatus = services.ExpectedStatus(p.Spec.Request.AccessMode)
	mon.Version++
	if err := normalizeHTTPMonitor(&mon, true); err != nil {
		return err
	}
	return s.store.UpsertMonitor(mon)
}
