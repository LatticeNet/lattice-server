package server

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/domains/names"
)

// namesFleet is pageFleet behind the largest import: 10,000 records in two zones, of
// which every second leads to a machine, a quarter through a CNAME, some through 100
// tunnels, and the rest elsewhere, and 500 Access applications. The front of node-00
// answers for 99 of the names.
func namesFleet(tb testing.TB) *Server {
	tb.Helper()
	srv := pageFleet(tb)
	fake := cffake.New(tb, "example.org", "example.net")
	tunnels, apps := []cffake.Tunnel{}, []map[string]any{}
	for i := range 100 {
		t := cffake.Tunnel{ID: fmt.Sprintf("tunnel-%d", i), Name: fmt.Sprintf("t%d", i), Status: "healthy", ConfigSrc: "local", Account: "acc1"}
		if i < 40 { // a run has 200 calls
			t.ConfigSrc, t.Origins = "cloudflare", []string{fmt.Sprintf("203.0.113.%d", i+1)}
			for n := range 20 {
				t.Rules = append(t.Rules, cffake.Rule{Hostname: fmt.Sprintf("h%d.example.net", n), Service: "http://10.0.0.1:80"})
			}
			t.Rules = append(t.Rules, cffake.Rule{Service: "http://localhost:7001"})
		} else {
			t.Status = "down"
		}
		tunnels = append(tunnels, t)
	}
	for i := range 500 {
		apps = append(apps, map[string]any{"id": fmt.Sprint(i), "name": "app", "type": "self_hosted", "domain": fmt.Sprintf("h%d.example.org", i*7), "policies": []map[string]any{{"decision": "allow"}}})
	}
	fake.Configure(func(c *cffake.Setup) { c.SetTunnels(tunnels...); c.SetApps("acc1", apps...) })
	for z, zone := range []string{"example.org", "example.net"} {
		for i := range 5000 {
			rec := cffake.Record{Type: "A", Name: fmt.Sprintf("h%d.%s", i, zone), Content: fmt.Sprintf("203.0.113.%d", i%44+1), Proxied: i%3 > 0}
			switch {
			case z == 0 && i < 100:
				rec.Name, rec.Content = fmt.Sprintf("job-%03d.service.example.org", i), "203.0.113.1"
			case i%8 == 1:
				rec.Content = "198.51.100.7"
			case i%4 == 2:
				rec.Type, rec.Content = "CNAME", fmt.Sprintf("h%d.example.net", i-2)
			case i%8 == 3:
				rec.Type, rec.Content, rec.Proxied = "CNAME", fmt.Sprintf("tunnel-%d.cfargotunnel.com", i%100), true
			}
			fake.Seed(rec)
		}
	}
	token := filepath.Join(tb.TempDir(), "token")
	if err := os.WriteFile(token, []byte("x"), 0o400); err != nil {
		tb.Fatal(err)
	}
	srv.names = srv.newNames(NamesOptions{TokenFile: token, DataDir: tb.TempDir(), API: fake.URL})
	srv.names.Step(tb.Context())
	if s := srv.names.Resolver().Status(); s.Status != names.ImportOK {
		tb.Fatalf("import = %+v", s)
	}
	return srv
}

func BenchmarkServiceItemWithNames(b *testing.B) {
	srv := namesFleet(b)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	for b.Loop() {
		srv.invalidateLineReadModel()
		answer(b, srv.handleServiceItem, itemPath(fleetFront))
	}
}

func BenchmarkServiceIndexWithNames(b *testing.B) {
	srv := namesFleet(b)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	for b.Loop() {
		answer(b, srv.handleServiceIndex, "/api/services/index")
	}
}

func BenchmarkNames(b *testing.B) {
	srv := namesFleet(b)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	for b.Loop() {
		answer(b, srv.handleNames, "/api/names")
	}
}

func TestTheNamesOfTheBenchmarksLeadSomewhere(t *testing.T) {
	srv := namesFleet(t)
	f := &attentionFixture{servicesFixture: &servicesFixture{t: t}}
	page, _ := f.read200(fleetFront, answer(t, srv.handleServiceItem, itemPath(fleetFront)).Result())
	followed := 0
	for _, p := range page.ReachedBy.Paths {
		if p.Hops[1].How == "cloudflare" {
			followed++
		}
	}
	index := answer(t, srv.handleServiceIndex, "/api/services/index").Body.String()
	all := answer(t, srv.handleNames, "/api/names").Body.String()
	if followed < 99 || strings.Count(index, `"names":`) < 99 || strings.Count(all, `"zone":`) < 10000 {
		t.Errorf("%d paths of %d, %d services with names, %d rows", followed, len(page.ReachedBy.Paths), strings.Count(index, `"names":`), strings.Count(all, `"zone":`))
	}
}
