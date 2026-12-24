package services

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// oneHost is a machine "n" whose units report the forwarding rules in edges.
type oneHost struct {
	units  []string
	edges  []graph.EdgeRecord
	health map[string]string // of a unit, "active" when empty
	ports  map[string]string // of a unit, JSON strings; 7001 on loopback when empty
	// What only a newer agent sends: more labels of a unit, its service.forwards, and
	// the certificates it presented.
	labels   map[string]map[string]string
	forwards map[string]string
	certs    []graph.EdgeRecord
}

var oneNow = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

func (h oneHost) Nodes() []model.Node                 { return []model.Node{{ID: "n", Name: "edge-1"}} }
func (h oneHost) ResolveNodeID(raw string) string     { return raw }
func (h oneHost) WorkloadUnits() []model.WorkloadUnit { return nil }
func (h oneHost) ServiceLedger() store.ServiceLedger  { return store.ServiceLedger{} }

func (h oneHost) NodeSnapshot(context.Context, []string, ...string) (graph.NodeSnapshot, error) {
	expires := oneNow.Add(5 * time.Minute)
	snap := graph.NodeSnapshot{Edges: slices.Concat(h.edges, h.certs), Sources: []graph.SourceRecord{{Count: graph.Count{Seq: 2, Row: 2}, NodeID: "n", Collector: SourceUnits,
		Status: graph.StatusFresh, ObservedAt: oneNow, CapturedAt: oneNow, ExpiresAt: expires}}}
	for _, name := range h.units {
		id := "service:n/systemd/" + name
		labels := map[string]string{"supervisor": "systemd", "unit": name, "origin": "local"}
		maps.Copy(labels, h.labels[name])
		if rules := h.forwards[name]; rules != "" {
			snap.Facts = append(snap.Facts, graph.FactRecord{Entity: id, Key: factForwards, Origin: graph.OriginObserved, Status: graph.StatusFresh, Value: json.RawMessage(`{"rules":[` + rules + `]}`), ObservedAt: oneNow, ExpiresAt: &expires})
		}
		snap.Entities = append(snap.Entities, graph.EntityRecord{ID: id, Kind: EntityKind, Name: name, Source: "agent:n/units",
			Labels: labels, ObservedAt: oneNow})
		state := h.health[name]
		if state == "" {
			state = "active"
		}
		for key, value := range map[string]string{factState: fmt.Sprintf(`{"active":%q,"sub":"x"}`, state), factSpec: `{"enabled":"enabled"}`, factListen: `{"ports":[` + cmp.Or(h.ports[name], `"tcp/127.0.0.1:7001"`) + `]}`} {
			snap.Facts = append(snap.Facts, graph.FactRecord{Entity: id, Key: key, Origin: graph.OriginObserved, Status: graph.StatusFresh, Value: json.RawMessage(value), ObservedAt: oneNow, ExpiresAt: &expires})
		}
	}
	if len(h.certs) > 0 {
		snap.Sources = append(snap.Sources, graph.SourceRecord{Count: graph.Count{Seq: 2, Row: 2}, NodeID: "n", Collector: SourceCerts, Status: graph.StatusFresh, ObservedAt: oneNow, CapturedAt: oneNow, ExpiresAt: expires})
	}
	for _, c := range h.certs {
		snap.Entities = append(snap.Entities, graph.EntityRecord{ID: c.To, Kind: CertEntityKind, Name: "x", Source: "agent:n/certs", ObservedAt: oneNow})
		snap.Facts = append(snap.Facts, graph.FactRecord{Entity: c.To, Key: factCert, Origin: graph.OriginObserved, Status: graph.StatusFresh, ObservedAt: oneNow, ExpiresAt: &expires,
			Value: json.RawMessage(`{"dns_names":["*.example.org"],"not_after":"2027-02-24T00:00:00Z"}`)})
	}
	return snap, nil
}

func (h oneHost) NodeEntities(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error) {
	snap, err := h.NodeSnapshot(ctx, nodeIDs, kinds...)
	snap.Facts, snap.Edges = nil, nil
	return snap, err
}

func rule(from, rel, to, name, listen string, port int) graph.EdgeRecord {
	attrs := map[string]string{"listen": listen, "target_port": fmt.Sprint(port)}
	if name != "" {
		attrs["server_name"] = name
	}
	return graph.EdgeRecord{From: "service:n/systemd/" + from, Rel: rel, To: "service:n/systemd/" + to, Attrs: attrs, ObservedAt: oneNow}
}

func (h oneHost) one(t *testing.T, service string) Item {
	t.Helper()
	item, ok, err := One(t.Context(), h, h.Nodes()[0], "systemd/"+service, nil)
	if !ok || err != nil {
		t.Fatalf("One(%s) = %v %v", service, ok, err)
	}
	item.ReachedBy.Settle()
	item.Reaches.Settle()
	return item
}

// written puts a path into one line: "name > machine? > front@listen > service:port".
func written(paths []Path) (out []string) {
	for _, p := range paths {
		var steps []string
		for _, h := range p.Hops {
			step := h.Label
			if h.Port != 0 {
				step += fmt.Sprintf(":%d", h.Port)
			}
			if h.Listen != "" {
				step += "@" + h.Listen
			}
			if h.Reason != "" {
				step += "?"
			}
			steps = append(steps, step)
		}
		out = append(out, strings.Join(append(steps, p.Doubt...), " > "))
	}
	return out
}

func TestPathsFollowTheFrontsOfTheMachine(t *testing.T) {
	proxies, forwards := relProxiesTo, relForwardsTo
	units := []string{"nginx.service", "realm.service", "app.service", "other.service"}
	for _, tc := range []struct {
		name   string
		edges  []graph.EdgeRecord
		health map[string]string
		of     string
		want   []string
	}{
		{"a name", []graph.EdgeRecord{rule("nginx.service", proxies, "app.service", "push.example.org", "443", 7001)}, nil, "app.service",
			[]string{"push.example.org > edge-1? > nginx@443 > app.service:7001"}},
		{"the same rule for two locations", []graph.EdgeRecord{
			rule("nginx.service", proxies, "app.service", "push.example.org", "443", 7001), rule("nginx.service", proxies, "app.service", "push.example.org", "443", 7001),
		}, nil, "app.service", []string{"push.example.org > edge-1? > nginx@443 > app.service:7001"}},
		{"a relay in front of nginx", []graph.EdgeRecord{
			rule("nginx.service", proxies, "app.service", "push.example.org", "443", 7001),
			rule("nginx.service", proxies, "app.service", "old.example.org", "80", 7001),
			rule("realm.service", forwards, "nginx.service", "", "0.0.0.0:8443", 443),
		}, nil, "app.service", []string{
			"old.example.org > edge-1? > nginx@80 > app.service:7001",
			"push.example.org > edge-1? > nginx@443 > app.service:7001",
			"push.example.org > edge-1? > realm relay@0.0.0.0:8443 > nginx:443@443 > app.service:7001",
		}},
		{"nginx on loopback behind the relay", []graph.EdgeRecord{
			rule("nginx.service", proxies, "app.service", "", "127.0.0.1:8080", 7001),
			rule("realm.service", forwards, "nginx.service", "", "0.0.0.0:80", 8080),
		}, nil, "app.service", []string{"edge-1 > realm relay@0.0.0.0:80 > nginx:8080@127.0.0.1:8080 > app.service:7001"}},
		{"the front itself", []graph.EdgeRecord{
			rule("nginx.service", proxies, "app.service", "push.example.org", "443", 7001),
			rule("nginx.service", proxies, "other.service", "push.example.org", "443", 7002),
		}, nil, "nginx.service", []string{"push.example.org > edge-1? > nginx@443"}},
		{"a stopped front", []graph.EdgeRecord{rule("realm.service", forwards, "app.service", "", "[::]:9000", 7001)}, map[string]string{"realm.service": "inactive"}, "app.service",
			[]string{"edge-1 > realm relay@[::]:9000 > app.service:7001 > front_not_running"}},
		{"two fronts that point at each other", []graph.EdgeRecord{
			rule("nginx.service", proxies, "realm.service", "", "80", 81), rule("realm.service", forwards, "nginx.service", "", "0.0.0.0:81", 80),
			rule("nginx.service", proxies, "app.service", "", "80", 7001),
		}, nil, "app.service", []string{"edge-1 > nginx@80 > app.service:7001", "edge-1 > realm relay@0.0.0.0:81 > nginx:80@80 > app.service:7001"}},
	} {
		item := oneHost{units: units, edges: tc.edges, health: tc.health}.one(t, tc.of)
		if got := written(item.ReachedBy.Paths); !slices.Equal(got, tc.want) || item.ReachedBy.State != StateOK {
			t.Errorf("%s: %s %q, want %q", tc.name, item.ReachedBy.State, got, tc.want)
		}
	}
}

// An agent decides how many rules there are. They must not decide how long one
// answer takes.
func TestThePathsOfOneServiceAreBounded(t *testing.T) {
	h := oneHost{units: []string{"nginx.service", "realm.service", "a.service", "b.service", "app.service"}}
	chain := []string{"a.service", "b.service", "realm.service", "nginx.service", "app.service"}
	for i := range len(chain) - 1 {
		for n := range 100 {
			h.edges = append(h.edges, rule(chain[i], relProxiesTo, chain[i+1], fmt.Sprintf("%d-%d.example.org", i, n), "443", 443))
		}
	}
	start := time.Now()
	item := h.one(t, "app.service")
	if len(item.ReachedBy.Paths) > maxPaths || !slices.Contains(item.ReachedBy.NotVisible, "more_paths") {
		t.Fatalf("%d paths, not visible %v", len(item.ReachedBy.Paths), item.ReachedBy.NotVisible)
	}
	t.Logf("%d paths in %s", len(item.ReachedBy.Paths), time.Since(start))
}

func TestNothingFoundIsNotNothingThere(t *testing.T) {
	item := oneHost{units: []string{"app.service"}}.one(t, "app.service")
	for name, got := range map[string]Section{"reached_by": item.ReachedBy.Section, "reaches": item.Reaches.Section} {
		if got != NotKnown(ReasonNotVisible) {
			t.Errorf("%s = %+v", name, got)
		}
	}
	if item.Certificates.Section != NotKnown(ReasonSourceSilent) {
		t.Errorf("certificates = %+v", item.Certificates.Section)
	}
}

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"push.example.org", "PUSH.example.org.", true}, {"*.example.org", "push.example.org", true},
		{"*.example.org", "example.org", false}, {"*.example.org", "a.push.example.org", false},
		{"", "", false}, {"*.", "push", false}, {"push.example.org", "example.org", false},
	} {
		if got := Covers(tc.pattern, tc.host); got != tc.want {
			t.Errorf("Covers(%q, %q) = %t", tc.pattern, tc.host, got)
		}
	}
}
