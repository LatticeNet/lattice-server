package ngdomain

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

type stubHost struct {
	lastReviewQuery  url.Values
	lastRealityQuery url.Values
}

func (h *stubHost) ListGroups(context.Context) ([]byte, error) {
	return []byte(`{"groups":["g1"]}`), nil
}
func (h *stubHost) ListZones(context.Context) ([]byte, error) { return []byte(`{"zones":["z1"]}`), nil }
func (h *stubHost) ListNodes(context.Context) ([]byte, error) { return []byte(`{"nodes":["n1"]}`), nil }
func (h *stubHost) UpsertGroup(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) DeleteGroup(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) UpsertZone(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) DeleteZone(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) UpsertBinding(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) Adopt(_ context.Context, req []byte) ([]byte, error) { return req, nil }
func (h *stubHost) Plan(_ context.Context, req []byte) ([]byte, error)  { return req, nil }
func (h *stubHost) ListNodeGroupBindings(context.Context) ([]byte, error) {
	return []byte(`{"bindings":[]}`), nil
}
func (h *stubHost) UpsertNodeGroupBinding(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) DeleteNodeGroupBinding(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) PlanNodeGroups(_ context.Context, req []byte) ([]byte, error) {
	return req, nil
}
func (h *stubHost) Review(_ context.Context, q url.Values) ([]byte, error) {
	h.lastReviewQuery = q
	return []byte(`{"ok":true}`), nil
}
func (h *stubHost) Reality(_ context.Context, q url.Values) ([]byte, error) {
	h.lastRealityQuery = q
	return []byte(`{"ok":true}`), nil
}

func TestNetGuardDomainOverviewReviewAndReality(t *testing.T) {
	reg := plugin.NewRPCRegistry()
	host := &stubHost{}
	if err := Register(reg, host); err != nil {
		t.Fatalf("Register: %v", err)
	}

	raw, err := reg.CallOperator(context.Background(), FirewallService, "overview", nil)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	var ov map[string][]string
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(ov["groups"]) != 1 || len(ov["zones"]) != 1 || len(ov["nodes"]) != 1 {
		t.Fatalf("overview mismatch: %+v", ov)
	}

	if _, err := reg.CallOperator(context.Background(), FirewallService, "review", []byte(`{"node_id":"node-hk"}`)); err != nil {
		t.Fatalf("review: %v", err)
	}
	if host.lastReviewQuery.Get("node_id") != "node-hk" {
		t.Fatalf("review query mismatch: %v", host.lastReviewQuery)
	}

	if _, err := reg.CallOperator(context.Background(), FirewallService, "reality", []byte(`{"limit":25,"cursor":"c1"}`)); err != nil {
		t.Fatalf("reality: %v", err)
	}
	if host.lastRealityQuery.Get("limit") != "25" || host.lastRealityQuery.Get("cursor") != "c1" {
		t.Fatalf("reality query mismatch: %v", host.lastRealityQuery)
	}
}
