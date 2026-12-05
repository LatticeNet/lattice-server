package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestNodeAssessmentAndFreeBillingModeAndWorkloadAdopt(t *testing.T) {
	_, handler, st := newInventoryServer(t)
	cookies, csrf := loginSession(t, handler)

	yes := true
	if err := st.UpsertNode(model.Node{
		ID:            "node_btgyr2awchlfref7",
		Name:          "epyc-tokyo",
		DisplayName:   "EPYC Tokyo",
		Online:        true,
		SealPublicKey: "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqct2p2p",
		Metrics: model.Metrics{
			MemoryUsed:  1 << 30,
			MemoryTotal: 8 << 30,
			DiskUsed:    10 << 30,
			DiskTotal:   80 << 30,
			Disks: []model.DiskMount{
				{MountPoint: "/", Role: "system", UsedBytes: 10 << 30, TotalBytes: 80 << 30},
				{MountPoint: "/opt/lattice", Role: "attached", UsedBytes: 20 << 30, TotalBytes: 200 << 30},
			},
		},
		HostFacts: model.HostFacts{
			OS: "linux", Arch: "amd64", CPUCores: 4, CPUModel: "AMD EPYC 9654",
			CPUFlags: []string{"aes", "avx2"}, TCPCongestion: "bbr", DefaultQdisc: "fq",
			MPTCPDisabled: &yes,
			Users:         []model.HostUserSummary{{Username: "root", UID: 0, Privileged: true}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Node assessment GET & POST interval customization
	res := doJSON(t, handler, http.MethodPost, "/api/nodes/assessment", `{"node_id":"node_btgyr2awchlfref7","interval_hours":12}`, cookies, csrf)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("assessment post failed: %d", res.StatusCode)
	}
	var assess model.NodeEnvironmentAssessment
	if err := json.NewDecoder(res.Body).Decode(&assess); err != nil {
		t.Fatal(err)
	}
	if assess.Grade != "S" || assess.Score < 95 || assess.IntervalHours != 12 || assess.CPUTier != "high-perf" {
		t.Fatalf("unexpected assessment: %+v", assess)
	}

	// 2. Free billing mode creates a valid zero-cost profile and increments free_count
	mpRes := doJSON(t, handler, http.MethodPost, "/api/machines", `{"node_id":"node_btgyr2awchlfref7","vendor":"Self-Owned","billing_mode":"free"}`, cookies, csrf)
	defer mpRes.Body.Close()
	if mpRes.StatusCode != http.StatusOK {
		t.Fatalf("create free machine profile failed: %d", mpRes.StatusCode)
	}
	spendRes := doJSON(t, handler, http.MethodGet, "/api/inventory/spend-summary", "", cookies, csrf)
	defer spendRes.Body.Close()
	var spend map[string]any
	_ = json.NewDecoder(spendRes.Body).Decode(&spend)
	if spend["free_count"] != float64(1) {
		t.Fatalf("expected free_count=1, got %+v", spend)
	}

	// 3. Adopt live host systemd workload non-disruptively
	adoptRes := doJSON(t, handler, http.MethodPost, "/api/cloud/adopt", `{
		"node_id":"node_btgyr2awchlfref7",
		"service_unit_name":"dnsproxy-server.service",
		"name":"Malibu DoH/DoT Resolver",
		"kind":"systemd",
		"listen_port":8443,
		"listen_proto":"tcp"
	}`, cookies, csrf)
	defer adoptRes.Body.Close()
	if adoptRes.StatusCode != http.StatusOK {
		t.Fatalf("adopt workload failed: %d", adoptRes.StatusCode)
	}
	var adopted model.WorkloadUnit
	_ = json.NewDecoder(adoptRes.Body).Decode(&adopted)
	if adopted.Origin != model.WorkloadOriginAdopted || adopted.ServiceUnitName != "dnsproxy-server.service" || adopted.Placement.NodeID != "node_btgyr2awchlfref7" {
		t.Fatalf("unexpected adopted workload: %+v", adopted)
	}
	_ = time.Now()
}

func TestMultiExitRelayJumpEdgesAndOutboundFallbackUsage(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	srv := usageTestServer(t, now)
	st := srv.store

	for _, n := range []model.Node{
		{ID: "relay-hub", Name: "[Metix]-DMIT-3", PublicIP: "154.21.95.189", Online: true, LastSeen: now},
		{ID: "exit-sg", Name: "zoro-sg", PublicIP: "61.13.236.35", Online: true, LastSeen: now},
		{
			ID: "exit-nat", Name: "xz-can-nat", PublicIP: "142.189.151.83", Online: true, LastSeen: now,
			Reachability: &model.NodeReachability{
				Mode:        model.ReachabilityNATPortMapped,
				IngressHost: "oldyyz03451.vgrapi.xyz",
				PortForwardings: []model.PortForwardingRule{
					{ID: "pf_vless", Protocol: "tcp", ExternalPort: 51737, InternalPort: 10584, Purpose: "proxy_inbound"},
				},
			},
		},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}

	srv.singboxInvMu.Lock()
	srv.singboxInv = map[string]model.SingBoxInventory{
		"relay-hub": {
			NodeID: "relay-hub", At: now, Status: "ok",
			Nodes: []model.SingBoxNode{{
				Name: "zz-manual-hy2-salamander.json", Protocol: "hysteria2", Port: "37443",
				OutboundRef: "out-sg", OutboundServer: "61.13.236.35", OutboundPort: "54101",
				Metadata: map[string]string{
					"inbound_tags":       `["HY2-SALAMANDER-37443","LOCAL-SOCKS-FOR-XRAY"]`,
					"downstream_targets": `[{"tag":"out-sg","server":"61.13.236.35","server_port":54101},{"tag":"out-can","server":"oldyyz03451.vgrapi.xyz","server_port":51737}]`,
				},
			}},
		},
		"exit-sg": {
			NodeID: "exit-sg", At: now, Status: "ok",
			Nodes: []model.SingBoxNode{{
				Name: "vless-reality-exit", Protocol: "vless", Address: "61.13.236.35", Port: "54101", OutboundRef: "direct",
			}},
		},
		"exit-nat": {
			NodeID: "exit-nat", At: now, Status: "ok",
			Nodes: []model.SingBoxNode{{
				Name: "vless-reality-exit", Protocol: "vless", Address: "142.189.151.83", Port: "10584", OutboundRef: "direct",
			}},
		},
	}
	srv.singboxInvMu.Unlock()
	srv.invalidateLineReadModel()

	groups, _ := srv.lineReadModel()
	var hubLine *Line
	for i := range groups {
		if groups[i].NodeID == "relay-hub" && len(groups[i].Lines) == 1 {
			hubLine = &groups[i].Lines[0]
		}
	}
	if hubLine == nil || len(hubLine.JumpEdges) != 2 {
		t.Fatalf("expected 2 resolved jump edges (direct IP + NAT Reachability spec), got %+v", hubLine)
	}

	// Verify outbound-only fallback usage recording when InboundTraffic is empty
	mustApplyUsage(t, srv, model.ProxyUsageSnapshot{
		NodeID: "relay-hub", At: now, CoreUptimeSec: 100, CollectorSource: "singbox-stats", CollectorStatus: "ok",
		OutboundTraffic: map[string]model.ProxyTrafficCounter{
			"out-sg":            {Uplink: 100, Downlink: 200},
			"public_key_abc123": {Uplink: 999, Downlink: 999},
		},
	})
	mustApplyUsage(t, srv, model.ProxyUsageSnapshot{
		NodeID: "relay-hub", At: now.Add(10 * time.Second), CoreUptimeSec: 110, CollectorSource: "singbox-stats", CollectorStatus: "ok",
		OutboundTraffic: map[string]model.ProxyTrafficCounter{
			"out-sg":            {Uplink: 150, Downlink: 300},
			"public_key_abc123": {Uplink: 9999, Downlink: 9999},
		},
	})

	ctx := srv.usageAttributionContext()
	report, _ := srv.buildUsageLines(ctx, usageWindow{From: now.AddDate(0, 0, -1), To: now, Label: "7d"})
	var hubBytes int64
	for _, row := range report.Rows {
		if row.NodeID == "relay-hub" {
			hubBytes += row.UsedBytes
		}
	}
	if hubBytes != 150 {
		t.Fatalf("expected 150 bytes recorded via outbound fallback (ignoring dummy public_key_*), got %d (%+v)", hubBytes, report.Rows)
	}
}
