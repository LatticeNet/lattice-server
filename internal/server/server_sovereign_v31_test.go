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
