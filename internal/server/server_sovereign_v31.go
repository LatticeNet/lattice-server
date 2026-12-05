package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

const (
	defaultAssessmentIntervalHours = 24
	maxHostFactShort               = 96
	maxHostFactLong                = 192
	maxHostCPUCores                = 4096
	maxHostMemory                  = uint64(16) << 50 // 16 PiB: reject obviously corrupt node-reported facts.
)

func normalizeHostFacts(in model.HostFacts, now time.Time) (model.HostFacts, bool) {
	if hostFactsEmpty(in) {
		return model.HostFacts{}, false
	}
	out := model.HostFacts{
		Hostname:        clampPrintable(in.Hostname, maxHostFactShort),
		OS:              clampPrintable(in.OS, maxHostFactShort),
		Platform:        clampPrintable(in.Platform, maxHostFactShort),
		PlatformVersion: clampPrintable(in.PlatformVersion, maxHostFactShort),
		KernelVersion:   clampPrintable(in.KernelVersion, maxHostFactShort),
		Arch:            clampPrintable(in.Arch, maxHostFactShort),
		CPUModel:        clampPrintable(in.CPUModel, maxHostFactLong),
		Virtualization:  clampPrintable(in.Virtualization, maxHostFactShort),
		InitSystem:      clampPrintable(in.InitSystem, maxHostFactShort),
		FlashStorage:    in.FlashStorage,
	}
	if in.CPUCores > 0 && in.CPUCores <= maxHostCPUCores {
		out.CPUCores = in.CPUCores
	}
	if in.MemoryTotal <= maxHostMemory {
		out.MemoryTotal = in.MemoryTotal
	}
	if in.SwapTotal <= maxHostMemory {
		out.SwapTotal = in.SwapTotal
	}
	if in.CPUMHz > 0 && in.CPUMHz <= 20000 {
		out.CPUMHz = in.CPUMHz
	}
	if in.CPUBogoMIPS > 0 && in.CPUBogoMIPS <= 200000 {
		out.CPUBogoMIPS = in.CPUBogoMIPS
	}
	if len(in.CPUFlags) > 0 {
		for _, fl := range in.CPUFlags {
			c := clampPrintable(fl, 24)
			if c != "" {
				out.CPUFlags = append(out.CPUFlags, c)
			}
			if len(out.CPUFlags) >= 16 {
				break
			}
		}
	}
	out.TCPCongestion = clampPrintable(in.TCPCongestion, 32)
	out.DefaultQdisc = clampPrintable(in.DefaultQdisc, 32)
	if in.MPTCPDisabled != nil {
		v := *in.MPTCPDisabled
		out.MPTCPDisabled = &v
	}
	if in.IPv4Forwarding != nil {
		v := *in.IPv4Forwarding
		out.IPv4Forwarding = &v
	}
	if len(in.Users) > 0 {
		for _, u := range in.Users {
			uname := clampPrintable(u.Username, 64)
			if uname == "" || u.UID < 0 || u.UID > 1_000_000 {
				continue
			}
			var groups []string
			for _, g := range u.Groups {
				if cg := clampPrintable(g, 48); cg != "" {
					groups = append(groups, cg)
				}
				if len(groups) >= 16 {
					break
				}
			}
			out.Users = append(out.Users, model.HostUserSummary{
				Username:   uname,
				UID:        u.UID,
				Home:       clampPrintable(u.Home, 128),
				Shell:      clampPrintable(u.Shell, 96),
				Groups:     groups,
				Privileged: u.Privileged,
			})
			if len(out.Users) >= 32 {
				break
			}
		}
	}
	if !in.BootTime.IsZero() && !in.BootTime.After(now.Add(5*time.Minute)) {
		out.BootTime = in.BootTime.UTC()
	}
	// Server receipt time wins over the node clock for freshness display.
	out.ReportedAt = now.UTC()
	return out, true
}

func hostFactsEmpty(f model.HostFacts) bool {
	return f.Hostname == "" && f.OS == "" && f.Platform == "" &&
		f.PlatformVersion == "" && f.KernelVersion == "" && f.Arch == "" &&
		f.CPUCores == 0 && f.CPUModel == "" && f.MemoryTotal == 0 &&
		f.SwapTotal == 0 && f.Virtualization == "" && f.InitSystem == "" && !f.FlashStorage &&
		f.TCPCongestion == "" && len(f.Users) == 0 && f.BootTime.IsZero() &&
		f.ReportedAt.IsZero()
}

func clampPrintable(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// computeNodeAssessment synthesizes a deterministic posture, compute-tier, and
// network-readiness assessment for a node from its HostFacts, Metrics, Geo, and
// Reachability, without mutating anything on the node.
func computeNodeAssessment(n model.Node, now time.Time) model.NodeEnvironmentAssessment {
	interval := n.AssessmentIntervalHours
	if interval <= 0 {
		interval = defaultAssessmentIntervalHours
	}
	if interval > 720 {
		interval = 720
	}

	score := 100
	var checks []model.NodeAssessmentCheck

	// 1. CPU tier & hardware crypto acceleration
	aesHW := slices.Contains(n.HostFacts.CPUFlags, "aes") || slices.Contains(n.HostFacts.CPUFlags, "pmull") || slices.Contains(n.HostFacts.CPUFlags, "asimd")
	cpuTier := classifyCPUTier(n.HostFacts)
	if aesHW {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "cpu_crypto", Category: "compute", Status: "pass",
			Title: "Hardware crypto acceleration", Detail: strings.Join(n.HostFacts.CPUFlags, ", "),
		})
	} else if len(n.HostFacts.CPUFlags) > 0 {
		score -= 6
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "cpu_crypto", Category: "compute", Status: "warn",
			Title: "No AES-NI / ARMv8 crypto extension reported", Detail: "TLS and WireGuard cipher throughput relies on software paths",
		})
	}

	// 2. Kernel TCP congestion control (BBR)
	cc := strings.ToLower(strings.TrimSpace(n.HostFacts.TCPCongestion))
	if cc == "bbr" || cc == "bbr2" || cc == "bbrplus" {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "tcp_bbr", Category: "network", Status: "pass",
			Title: "TCP BBR congestion control active", Detail: cc,
		})
	} else if cc != "" {
		score -= 10
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "tcp_bbr", Category: "network", Status: "warn",
			Title: "Legacy TCP congestion control (" + cc + ")", Detail: "Enable net.ipv4.tcp_congestion_control=bbr for cross-border relay/exit throughput",
		})
	}

	// 3. Packet scheduler (fq / fq_codel / cake)
	qdisc := strings.ToLower(strings.TrimSpace(n.HostFacts.DefaultQdisc))
	if qdisc == "fq" || qdisc == "fq_codel" || qdisc == "cake" {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "qdisc_fq", Category: "network", Status: "pass",
			Title: "Fair-queueing packet scheduler active", Detail: qdisc,
		})
	} else if qdisc != "" {
		score -= 5
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "qdisc_fq", Category: "network", Status: "warn",
			Title: "Sub-optimal default qdisc (" + qdisc + ")", Detail: "Pair BBR with net.core.default_qdisc=fq",
		})
	}

	// 4. MPTCP safety (prevents home-broadband DPI / tunnel fingerprint leaks)
	if n.HostFacts.MPTCPDisabled != nil {
		if *n.HostFacts.MPTCPDisabled {
			checks = append(checks, model.NodeAssessmentCheck{
				ID: "mptcp_disabled", Category: "network", Status: "pass",
				Title: "Multipath TCP disabled", Detail: "net.mptcp.enabled=0",
			})
		} else {
			score -= 6
			checks = append(checks, model.NodeAssessmentCheck{
				ID: "mptcp_disabled", Category: "network", Status: "warn",
				Title: "Multipath TCP enabled", Detail: "Set net.mptcp.enabled=0 on proxy/exit nodes to avoid subflow leaks",
			})
		}
	}

	// 5. Storage headroom across all mounted disks
	worstDiskPct := 0.0
	worstMount := "/"
	if n.Metrics.DiskTotal > 0 {
		worstDiskPct = float64(n.Metrics.DiskUsed) / float64(n.Metrics.DiskTotal) * 100
	}
	for _, d := range n.Metrics.Disks {
		if d.TotalBytes == 0 {
			continue
		}
		pct := float64(d.UsedBytes) / float64(d.TotalBytes) * 100
		if pct > worstDiskPct {
			worstDiskPct = pct
			worstMount = d.MountPoint
		}
	}
	if worstDiskPct >= 88 {
		score -= 15
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "disk_headroom", Category: "storage", Status: "warn",
			Title:  fmt.Sprintf("High disk utilization on %s (%.0f%%)", worstMount, worstDiskPct),
			Detail: "Prune logs/containers or expand volume before write pressure stalls services",
		})
	} else if n.Metrics.DiskTotal > 0 {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "disk_headroom", Category: "storage", Status: "pass",
			Title: fmt.Sprintf("Storage headroom healthy (peak %.0f%% on %s)", worstDiskPct, worstMount),
		})
	}

	// 6. Memory & Swap posture
	if n.Metrics.MemoryTotal > 0 && n.Metrics.MemoryTotal <= (1536<<20) && n.HostFacts.SwapTotal == 0 && n.Metrics.SwapTotal == 0 {
		score -= 8
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "swap_headroom", Category: "compute", Status: "warn",
			Title: "Small-RAM instance without swap", Detail: "<=1.5 GiB RAM with 0 Swap risks OOM kills during bursts or updates",
		})
	} else if n.Metrics.MemoryTotal > 0 {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "swap_headroom", Category: "compute", Status: "pass",
			Title: "Memory & swap envelope nominal",
		})
	}

	// 7. Privileged user surface
	privCount := 0
	for _, u := range n.HostFacts.Users {
		if u.Privileged {
			privCount++
		}
	}
	if privCount > 4 {
		score -= 5
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "user_surface", Category: "security", Status: "warn",
			Title:  fmt.Sprintf("%d privileged local accounts present", privCount),
			Detail: "Review sudo/wheel/docker group memberships",
		})
	} else if len(n.HostFacts.Users) > 0 {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "user_surface", Category: "security", Status: "pass",
			Title: fmt.Sprintf("%d login account(s), %d privileged", len(n.HostFacts.Users), privCount),
		})
	}

	// 8. Seal key readiness
	if strings.HasPrefix(n.SealPublicKey, "age1") {
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "seal_key", Category: "security", Status: "pass",
			Title: "X25519 SecretEnvelope seal key enrolled",
		})
	} else {
		score -= 4
		checks = append(checks, model.NodeAssessmentCheck{
			ID: "seal_key", Category: "security", Status: "info",
			Title: "Awaiting X25519 seal key report",
		})
	}

	if score < 0 {
		score = 0
	}
	grade := "S"
	switch {
	case score >= 94:
		grade = "S"
	case score >= 84:
		grade = "A"
	case score >= 70:
		grade = "B"
	default:
		grade = "C"
	}

	evalAt := now.UTC()
	if n.Assessment != nil && !n.Assessment.EvaluatedAt.IsZero() && now.Sub(n.Assessment.EvaluatedAt) < time.Duration(interval)*time.Hour {
		evalAt = n.Assessment.EvaluatedAt
	}

	return model.NodeEnvironmentAssessment{
		Score:            score,
		Grade:            grade,
		CPUTier:          cpuTier,
		CPUBogoMIPS:      n.HostFacts.CPUBogoMIPS,
		CPUMHz:           n.HostFacts.CPUMHz,
		AESHardware:      aesHW,
		TCPCongestion:    n.HostFacts.TCPCongestion,
		DefaultQdisc:     n.HostFacts.DefaultQdisc,
		MPTCPDisabled:    n.HostFacts.MPTCPDisabled,
		IPv4Forwarding:   n.HostFacts.IPv4Forwarding,
		IPv6Available:    n.PublicIPv6 != "",
		Checks:           checks,
		EvaluatedAt:      evalAt,
		NextEvaluationAt: evalAt.Add(time.Duration(interval) * time.Hour),
		IntervalHours:    interval,
	}
}

func classifyCPUTier(f model.HostFacts) string {
	m := strings.ToLower(f.CPUModel)
	arch := strings.ToLower(f.Arch)
	switch {
	case strings.Contains(m, "epyc") || strings.Contains(m, "ryzen 9") || strings.Contains(m, "ryzen 7") || strings.Contains(m, "apple m") || strings.Contains(m, "platinum") || strings.Contains(m, "gold"):
		return "high-perf"
	case arch == "arm64" || arch == "aarch64" || strings.Contains(m, "neoverse") || strings.Contains(m, "graviton"):
		return "arm-efficient"
	case f.CPUCores == 1 && f.MemoryTotal > 0 && f.MemoryTotal <= (1536<<20):
		return "burstable"
	default:
		return "standard"
	}
}

// DiscoveredWorkloadCandidate represents a passive systemd/container/listener
// service already observed in graph.db on a node that can be adopted into
// Cloud Services with zero traffic interruption.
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

// DiscoveredDNSCandidate represents an out-of-band DNS resolver process
// (dnsproxy, unbound, coredns, AdGuardHome) detected on a fleet node that is
// not yet tracked in /api/dns/deployments.
type DiscoveredDNSCandidate struct {
	NodeID            string              `json:"node_id"`
	NodeName          string              `json:"node_name"`
	PublicIP          string              `json:"public_ip,omitempty"`
	EngineProcess     string              `json:"engine_process"`
	DetectedListeners []model.DNSListener `json:"detected_listeners"`
	AlreadyRegistered bool                `json:"already_registered"`
	DeploymentID      string              `json:"deployment_id,omitempty"`
}

func (s *Server) handleNodeAssessment(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		nodeID := s.store.ResolveNodeID(strings.TrimSpace(r.URL.Query().Get("node_id")))
		n, ok := s.store.Node(nodeID)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		if !s.requireNodeScope(w, p, "node:read", n.ID) {
			return
		}
		assess := computeNodeAssessment(n, s.now())
		writeJSON(w, http.StatusOK, assess)
	case http.MethodPost:
		var req struct {
			NodeID        string `json:"node_id"`
			IntervalHours *int   `json:"interval_hours,omitempty"`
		}
		if !decodeClientJSON(w, r, &req) {
			return
		}
		nodeID := s.store.ResolveNodeID(strings.TrimSpace(req.NodeID))
		n, ok := s.store.Node(nodeID)
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("node not found"))
			return
		}
		if !s.requireNodeScope(w, p, "node:admin", n.ID) {
			return
		}
		if req.IntervalHours != nil {
			if *req.IntervalHours < 1 || *req.IntervalHours > 720 {
				writeError(w, http.StatusBadRequest, errors.New("interval_hours must be between 1 and 720"))
				return
			}
			n.AssessmentIntervalHours = *req.IntervalHours
		}
		n.Assessment = nil // force fresh timestamp
		assess := computeNodeAssessment(n, s.now())
		n.Assessment = &assess
		if err := s.store.UpsertNode(n); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID:       id.New("audit"),
			NodeID:   n.ID,
			Action:   "node.assessment.refresh",
			Scope:    "node:admin",
			Decision: "allow",
			Metadata: map[string]string{
				"score":          fmt.Sprintf("%d", assess.Score),
				"grade":          assess.Grade,
				"interval_hours": fmt.Sprintf("%d", assess.IntervalHours),
			},
		})
		writeJSON(w, http.StatusOK, assess)
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

var systemInfraServiceSkip = map[string]bool{
	"sshd": true, "ssh": true, "systemd-resolved": true, "systemd-timesyncd": true,
	"systemd-networkd": true, "systemd-udevd": true, "systemd-journald": true,
	"systemd-logind": true, "dbus": true, "cron": true, "crond": true,
	"rsyslog": true, "chrony": true, "chronyd": true, "agetty": true,
	"lattice-agent": true, "multipathd": true, "polkit": true, "unattended-upgrades": true,
	"rpcbind": true, "irqbalance": true, "acpid": true, "atd": true,
}

func (s *Server) discoverGraphWorkloadCandidates(ctx context.Context) []DiscoveredWorkloadCandidate {
	if s.graphStore == nil {
		return []DiscoveredWorkloadCandidate{}
	}
	s.projectNodesToGraph()
	entities, err := s.graphStore.QueryEntities(ctx, "service", "", "", 500)
	if err != nil {
		return []DiscoveredWorkloadCandidate{}
	}
	existingWorkloads := s.store.WorkloadUnits()
	byNodeAndSvc := map[string]string{}
	for _, wl := range existingWorkloads {
		key := wl.Placement.NodeID + "\x00" + strings.ToLower(strings.TrimSuffix(wl.ServiceUnitName, ".service"))
		byNodeAndSvc[key] = wl.ID
		byNodeAndSvc[wl.Placement.NodeID+"\x00"+strings.ToLower(wl.Slug)] = wl.ID
	}

	out := make([]DiscoveredWorkloadCandidate, 0, len(entities))
	for _, ent := range entities {
		// Entity ID shape: "service:<nodeID>/<serviceName>"
		rest := strings.TrimPrefix(ent.ID, "service:")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 || slash >= len(rest)-1 {
			continue
		}
		rawNodeID := rest[:slash]
		svcName := rest[slash+1:]
		baseSvc := strings.TrimSuffix(strings.ToLower(svcName), ".service")
		if systemInfraServiceSkip[baseSvc] {
			continue
		}
		nodeID := s.store.ResolveNodeID(rawNodeID)
		node, ok := s.store.Node(nodeID)
		if !ok {
			continue
		}
		kind := model.WorkloadKindSystemd
		if strings.Contains(baseSvc, "nginx") || strings.Contains(baseSvc, "caddy") {
			kind = model.WorkloadKindNativePages
		} else if strings.Contains(baseSvc, "docker") || strings.Contains(baseSvc, "container") {
			kind = model.WorkloadKindDockerCompose
		}
		adoptedID := byNodeAndSvc[nodeID+"\x00"+baseSvc]
		out = append(out, DiscoveredWorkloadCandidate{
			EntityID:       ent.ID,
			NodeID:         nodeID,
			NodeName:       node.EffectiveDisplayName(),
			ServiceName:    svcName,
			SuggestedKind:  kind,
			State:          "running",
			AlreadyAdopted: adoptedID != "",
			AdoptedID:      adoptedID,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AlreadyAdopted != out[j].AlreadyAdopted {
			return !out[i].AlreadyAdopted
		}
		if out[i].NodeName != out[j].NodeName {
			return out[i].NodeName < out[j].NodeName
		}
		return out[i].ServiceName < out[j].ServiceName
	})
	return out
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
	if principalHasNodeRestriction(p) {
		writeJSON(w, http.StatusOK, []DiscoveredWorkloadCandidate{})
		return
	}
	writeJSON(w, http.StatusOK, s.discoverGraphWorkloadCandidates(r.Context()))
}

func (s *Server) handleCloudAdopt(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.requireScope(w, p, "workload:admin") {
		return
	}
	if s.refuseConfinedFleetWrite(w, p, "cloud.workload.adopt", "workload:admin") {
		return
	}
	var req struct {
		NodeID          string `json:"node_id"`
		ServiceUnitName string `json:"service_unit_name"`
		Name            string `json:"name,omitempty"`
		Slug            string `json:"slug,omitempty"`
		Kind            string `json:"kind,omitempty"`
		ListenPort      int    `json:"listen_port,omitempty"`
		ListenProto     string `json:"listen_proto,omitempty"`
		InspectEndpoint string `json:"inspect_endpoint,omitempty"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	nodeID := s.store.ResolveNodeID(strings.TrimSpace(req.NodeID))
	node, ok := s.store.Node(nodeID)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("node not found"))
		return
	}
	unit := strings.TrimSpace(req.ServiceUnitName)
	if unit == "" {
		writeError(w, http.StatusBadRequest, errors.New("service_unit_name is required"))
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" {
		base := strings.TrimSuffix(strings.ToLower(unit), ".service")
		var clean []rune
		for _, ch := range base {
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' {
				clean = append(clean, ch)
			} else {
				clean = append(clean, '-')
			}
		}
		slug = strings.Trim(string(clean), "-")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = fmt.Sprintf("%s (%s)", unit, node.EffectiveDisplayName())
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = model.WorkloadKindSystemd
	}
	wl := model.WorkloadUnit{
		Name:            name,
		Slug:            slug,
		Kind:            kind,
		Origin:          model.WorkloadOriginAdopted,
		ServiceUnitName: unit,
		InspectEndpoint: strings.TrimSpace(req.InspectEndpoint),
		ListenPort:      req.ListenPort,
		ListenProto:     strings.TrimSpace(req.ListenProto),
		Placement: model.PlacementSpec{
			Mode:          model.PlacementPinned,
			NodeID:        nodeID,
			AllowNATNodes: true,
		},
		Enabled:       true,
		LastAppliedAt: s.now().UTC(),
	}
	if err := validateWorkloadSpecBridge(wl); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	saved, err := s.store.UpsertWorkloadUnit(wl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	invalidateGraphProjectCache(s.graphStore)
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID:       id.New("audit"),
		NodeID:   nodeID,
		Action:   "cloud.workload.adopt",
		Scope:    "workload:admin",
		Decision: "allow",
		Metadata: map[string]string{"workload_id": saved.ID, "service": unit},
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDNSDiscover(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if s.graphStore == nil || principalHasNodeRestriction(p) {
		writeJSON(w, http.StatusOK, map[string]any{"candidates": []DiscoveredDNSCandidate{}})
		return
	}
	s.projectNodesToGraph()
	ctx := r.Context()
	svcs, _ := s.graphStore.QueryEntities(ctx, "service", "", "", 500)
	listeners, _ := s.graphStore.QueryEntities(ctx, "listener", "", "", 2000)

	dnsNodes := map[string]string{} // nodeID -> process name
	for _, ent := range svcs {
		rest := strings.TrimPrefix(ent.ID, "service:")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			continue
		}
		nid := s.store.ResolveNodeID(rest[:slash])
		proc := strings.ToLower(rest[slash+1:])
		if strings.Contains(proc, "dnsproxy") || strings.Contains(proc, "coredns") || strings.Contains(proc, "unbound") || strings.Contains(proc, "adguard") {
			dnsNodes[nid] = rest[slash+1:]
		}
	}

	// Collect DNS-related listeners per node from graph facts.
	portsByNode := map[string][]model.DNSListener{}
	for _, lent := range listeners {
		rest := strings.TrimPrefix(lent.ID, "listener:")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			continue
		}
		nid := s.store.ResolveNodeID(rest[:slash])
		if _, ok := dnsNodes[nid]; !ok {
			continue
		}
		facts, err := s.graphStore.QueryFacts(ctx, lent.ID, "", 32)
		if err != nil {
			continue
		}
		var proto, proc string
		var port int
		for _, f := range facts {
			switch f.Key {
			case "proto":
				_ = json.Unmarshal(f.Value, &proto)
			case "port":
				_ = json.Unmarshal(f.Value, &port)
			case "process":
				_ = json.Unmarshal(f.Value, &proc)
			}
		}
		lp := strings.ToLower(proc)
		if port > 0 && (strings.Contains(lp, "dnsproxy") || strings.Contains(lp, "coredns") || strings.Contains(lp, "unbound") || port == 53 || port == 853 || port == 2053 || port == 2096 || port == 8443 || port == 10053) {
			if proto == "tcp" || proto == "udp" {
				portsByNode[nid] = append(portsByNode[nid], model.DNSListener{Protocol: proto, Port: port})
			}
		}
	}

	existingByNode := map[string]string{}
	for _, dep := range s.store.DNSDeployments() {
		existingByNode[s.store.ResolveNodeID(dep.NodeID)] = dep.ID
	}

	var candidates []DiscoveredDNSCandidate
	for nid, proc := range dnsNodes {
		node, ok := s.store.Node(nid)
		if !ok || !rbac.Allows(p.Principal, "dns:admin", nid) {
			continue
		}
		depID := existingByNode[nid]
		ls := dedupeDNSListeners(portsByNode[nid])
		if len(ls) == 0 {
			ls = []model.DNSListener{{Protocol: "udp", Port: 53}, {Protocol: "tcp", Port: 53}}
		}
		candidates = append(candidates, DiscoveredDNSCandidate{
			NodeID:            nid,
			NodeName:          node.EffectiveDisplayName(),
			PublicIP:          node.PublicIP,
			EngineProcess:     proc,
			DetectedListeners: ls,
			AlreadyRegistered: depID != "",
			DeploymentID:      depID,
		})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].NodeName < candidates[j].NodeName })
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
}

func dedupeDNSListeners(in []model.DNSListener) []model.DNSListener {
	seen := map[string]bool{}
	var out []model.DNSListener
	for _, l := range in {
		key := fmt.Sprintf("%s/%d", l.Protocol, l.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

type NetworkTopologyEdge struct {
	FromNodeID string `json:"from_node_id"`
	ToNodeID   string `json:"to_node_id"`
	LineCount  int    `json:"line_count"`
	Kind       string `json:"kind"` // "committed" | "declared" | "inferred"
}

// handleNetworkLinesTopology returns node-to-node VPN relay edges derived from
// both committed line-chain definitions and discovered/inferred JumpEdges,
// filtered so the caller can read both endpoint nodes.
func (s *Server) handleNetworkLinesTopology(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	groups, _ := s.lineReadModel()
	ownerByHash := map[string]string{}
	ownerByUUID := map[string]string{}
	for _, g := range groups {
		for _, ln := range g.Lines {
			ownerByHash[ln.LineHashID] = g.NodeID
			if u := strings.ToLower(strings.TrimSpace(ln.LineUUID)); u != "" {
				ownerByUUID[u] = g.NodeID
			}
		}
	}

	type pairKey struct{ from, to string }
	edges := map[pairKey]*NetworkTopologyEdge{}
	addEdge := func(from, to, kind string) {
		if from == "" || to == "" || from == to {
			return
		}
		if !rbac.Allows(p.Principal, "proxy:read", from) || !rbac.Allows(p.Principal, "proxy:read", to) {
			return
		}
		k := pairKey{from: from, to: to}
		cur := edges[k]
		if cur == nil {
			cur = &NetworkTopologyEdge{FromNodeID: from, ToNodeID: to, Kind: kind}
			edges[k] = cur
		}
		cur.LineCount++
		if kind == "committed" || (kind == "declared" && cur.Kind == "inferred") {
			cur.Kind = kind
		}
	}

	for _, g := range groups {
		for _, ln := range g.Lines {
			declaredSet := map[string]bool{}
			for _, dh := range ln.DeclaredJumpEdges {
				declaredSet[dh] = true
			}
			for _, targetHash := range ln.JumpEdges {
				kind := "inferred"
				if declaredSet[targetHash] {
					kind = "declared"
				}
				addEdge(g.NodeID, ownerByHash[targetHash], kind)
			}
		}
	}
	for srcUUID, def := range s.store.LineChainSnapshot().Definitions {
		from := ownerByUUID[strings.ToLower(strings.TrimSpace(srcUUID))]
		to := ownerByUUID[strings.ToLower(strings.TrimSpace(def.TargetLineUUID))]
		addEdge(from, to, "committed")
	}

	out := make([]NetworkTopologyEdge, 0, len(edges))
	for _, e := range edges {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FromNodeID != out[j].FromNodeID {
			return out[i].FromNodeID < out[j].FromNodeID
		}
		return out[i].ToNodeID < out[j].ToNodeID
	})
	writeJSON(w, http.StatusOK, map[string]any{"edges": out})
}
