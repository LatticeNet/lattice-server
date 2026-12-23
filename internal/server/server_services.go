package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// serviceHost gives the services domain the state it reads.
type serviceHost struct {
	*store.Store
	graph *graph.Store
}

func (s *Server) serviceHost() serviceHost { return serviceHost{s.store, s.graphStore} }

// NodeSnapshot leaves out the rows that say nothing about now, because their
// node withholds its services or withheld them after it sent the rows.
func (h serviceHost) NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error) {
	snap, err := h.graph.NodeSnapshot(ctx, nodeIDs, kinds...)
	stale := func(nodeID string, observed time.Time) bool {
		// The graph keeps whole seconds: a row counts for all of its second.
		return !h.EvidenceCounts(nodeID, model.AgentWithheldServices, observed.Add(time.Second-time.Nanosecond))
	}
	snap.Entities = slices.DeleteFunc(snap.Entities, func(e graph.EntityRecord) bool { return stale(entityNodeID(e.ID), e.ObservedAt) })
	snap.Facts = slices.DeleteFunc(snap.Facts, func(f graph.FactRecord) bool { return stale(entityNodeID(f.Entity), f.ObservedAt) })
	snap.Edges = slices.DeleteFunc(snap.Edges, func(e graph.EdgeRecord) bool { return stale(entityNodeID(e.From), e.ObservedAt) })
	snap.Sources = slices.DeleteFunc(snap.Sources, func(r graph.SourceRecord) bool { return stale(r.NodeID, r.ObservedAt) })
	return snap, err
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
	writeJSON(w, http.StatusOK, report)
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
			AlreadyAdopted: svc.WorkloadID != "",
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
