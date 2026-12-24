package names

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-server/internal/ddns/cffake"
	"github.com/LatticeNet/lattice-server/internal/secret"
)

const (
	marker  = "marker-token-5f2c9e"
	tunnelA = "6f1c0000-0000-4000-8000-000000000001"
)

// fixture is an importer on the fake Cloudflare, with a clock and a log.
type fixture struct {
	*Importer
	t    *testing.T
	fake *cffake.Server
	file string
	dir  string

	mu       sync.Mutex
	at       time.Time
	log      strings.Builder
	machines []Machine
	cipher   secret.Cipher
}

func newFixture(t *testing.T, zones ...string) *fixture {
	t.Helper()
	cipher, err := secret.NewAESGCM([]byte(strings.Repeat("k", secret.KeySize)))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, fake: cffake.New(t, zones...), dir: t.TempDir(), at: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), cipher: cipher}
	f.file = filepath.Join(t.TempDir(), "token")
	f.writeToken(marker+"\n", 0o400)
	f.open()
	return f
}

// open starts over with what is on the disk.
func (f *fixture) open() {
	f.Importer = NewImporter(Options{TokenFile: f.file, DataDir: f.dir, Cipher: f.cipher, API: f.fake.URL},
		func() []Machine {
			out := slices.Clone(f.machines)
			for i := range out {
				if out[i].Seen.IsZero() {
					out[i].Seen = f.clock()
				}
			}
			return out
		}, f.clock, func(format string, args ...any) {
			f.mu.Lock()
			defer f.mu.Unlock()
			fmt.Fprintf(&f.log, format+"\n", args...)
		})
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at
}

func (f *fixture) later(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = f.at.Add(d)
}

func (f *fixture) writeToken(text string, mode os.FileMode) {
	f.t.Helper()
	if err := os.Remove(f.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.file, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.file, mode); err != nil {
		f.t.Fatal(err)
	}
}

// run reads Cloudflare now, whatever the clock says.
func (f *fixture) run() Status {
	f.t.Helper()
	f.Importer.mu.Lock()
	f.nextAt = time.Time{}
	f.Importer.mu.Unlock()
	f.Step(context.Background())
	return f.shown()
}

func (f *fixture) shown() Status { return f.status(f.view(), f.clock()) }

func (f *fixture) part(name string) PartView {
	f.t.Helper()
	for _, p := range f.shown().Parts {
		if p.Part == name {
			return p
		}
	}
	f.t.Fatalf("no part %s in %+v", name, f.shown().Parts)
	return PartView{}
}

func (f *fixture) cache() string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.dir, CacheName))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

// seed fills the fake with one of everything the import reads.
func (f *fixture) seed() {
	f.fake.Seed(cffake.Record{Type: "A", Name: "www.example.org", Content: "203.0.113.10", Proxied: true})
	f.fake.Seed(cffake.Record{Type: "TXT", Name: "example.org", Content: "secret-verification-text"})
	f.fake.Seed(cffake.Record{Type: "CNAME", Name: "home.example.org", Content: tunnelA + ".cfargotunnel.com", Proxied: true})
	f.fake.Configure(func(c *cffake.Setup) {
		c.SetTunnels(cffake.Tunnel{ID: tunnelA, Name: "home", Status: "healthy", ConfigSrc: "cloudflare", Account: "acc1", Origins: []string{"203.0.113.10"},
			Rules: []cffake.Rule{{Hostname: "home.example.org", Service: "http://person:password@localhost:8080"}, {Service: "http_status:404"}}},
			cffake.Tunnel{ID: "gone", Account: "acc1", Deleted: true})
		c.SetApps("acc1", map[string]any{"id": "a1", "name": "Home", "type": "self_hosted", "domain": "home.example.org",
			"destinations": []map[string]any{{"type": "public", "uri": "home.example.org"}},
			"policies":     []map[string]any{{"decision": "allow", "name": "staff", "include": []map[string]any{{"email": map[string]any{"email": "someone@example.com"}}}}}})
	})
}

func TestARunReadsEveryPartWithGETOnly(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	if s := f.shown(); s.Status != ImportNever || s.Parts != nil {
		t.Errorf("before the first run = %+v", s)
	}
	s := f.run()
	if s.Status != ImportOK || s.ReadAt == nil || s.NextAt == nil || !s.NextAt.Equal(f.clock().Add(15*time.Minute)) || len(s.Parts) != 6 {
		t.Fatalf("status = %+v\n%s", s, f.log.String())
	}
	calls := f.fake.Calls()
	// The tunnels take two: Cloudflare counts the deleted one, which it leaves out.
	if len(calls) != 7 {
		t.Errorf("%d calls: %+v", len(calls), calls)
	}
	for _, c := range calls {
		if c.Method != http.MethodGet || c.Authorization != "Bearer "+marker {
			t.Errorf("call %+v", c)
		}
	}
	h := f.view()
	want := []Record{{Name: "example.org", Type: "TXT"}, {Name: "home.example.org", Type: "CNAME", Content: tunnelA + ".cfargotunnel.com", Proxied: true},
		{Name: "www.example.org", Type: "A", Content: "203.0.113.10", Proxied: true}}
	if !reflect.DeepEqual(h.Zones[0].Records, want) {
		t.Errorf("records = %+v", h.Zones[0].Records)
	}
	if len(h.Accounts[0].Tunnels) != 1 || h.Accounts[0].Tunnels[0].Rules[0].Service != "http://localhost:8080" {
		t.Errorf("tunnels = %+v", h.Accounts[0].Tunnels)
	}
	// People, secrets and the account name, which is an address, are not kept.
	plain, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := json.Marshal(s)
	for _, text := range []string{string(plain), string(parts)} {
		for _, secret := range []string{marker, "secret-verification-text", "password", "someone", "staff"} {
			if strings.Contains(text, secret) {
				t.Errorf("%q is kept in %s", secret, text)
			}
		}
	}
}

func TestTheCacheIsSealedAndReadAfterARestart(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	f.run()
	raw := f.cache()
	if !secret.IsEnvelope(raw) || strings.Contains(raw, "example") || strings.Contains(raw, marker) {
		t.Errorf("cache = %.80s", raw)
	}
	plain, err := f.cipher.Decrypt(raw)
	if err != nil || strings.Contains(plain, marker) || !strings.Contains(plain, "www.example.org") {
		t.Errorf("the cache holds %.200s (%v)", plain, err)
	}
	if info, err := os.Stat(filepath.Join(f.dir, CacheName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v %v", info.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(f.dir, "*")); len(left) != 1 {
		t.Errorf("files = %v", left)
	}
	before := f.view().Zones
	f.fake.ForgetCalls()
	f.later(5 * time.Minute)
	f.open()
	f.Step(t.Context())
	if !reflect.DeepEqual(f.view().Zones, before) || len(f.fake.Calls()) != 0 {
		t.Errorf("after a restart: %+v, %d calls", f.view().Zones, len(f.fake.Calls()))
	}
	f.later(10 * time.Minute)
	f.Step(t.Context())
	if len(f.fake.Calls()) == 0 {
		t.Error("no run 15 minutes after the last one")
	}

	// A cache that cannot be read is replaced.
	if err := os.WriteFile(filepath.Join(f.dir, CacheName), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.open()
	f.Step(t.Context())
	if f.shown().Status != ImportOK || !secret.IsEnvelope(f.cache()) {
		t.Errorf("after a damaged cache: %+v", f.shown())
	}
}

func TestTheTokenFileIsRefusedUnlessItIsPrivate(t *testing.T) {
	f := newFixture(t, "example.org")
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, path, text string
		mode             os.FileMode
		state, code      string
	}{
		{"read-only for its owner", f.file, marker, 0o400, "", ""},
		{"readable by the group", f.file, marker, 0o440, ImportRefused, "token_file_mode"},
		{"readable by all", f.file, marker, 0o604, ImportRefused, "token_file_mode"},
		{"not readable", f.file, marker, 0o000, ImportRefused, "token_file_unreadable"},
		{"two words", f.file, marker + " x", 0o400, ImportRefused, "token_file_invalid"},
		{"too long", f.file, strings.Repeat("x", 5000), 0o400, ImportRefused, "token_file_invalid"},
		{"empty", f.file, " \n", 0o400, ImportOff, "token_file_empty"},
		{"missing", f.file + ".not", "", 0, ImportOff, "token_file_missing"},
		{"a directory, as Docker makes one", f.dir, "", 0, ImportOff, "token_file_missing"},
		{"a pipe", pipe, "", 0, ImportRefused, "token_file_invalid"},
		{"not configured", "", "", 0, ImportOff, "not_configured"},
	} {
		if c.mode == 0 && c.what == "not readable" && os.Geteuid() == 0 {
			continue
		}
		if c.path == f.file {
			f.writeToken(c.text, c.mode)
		}
		token, state, code := readToken(c.path)
		if state != c.state || code != c.code || (token != "") != (c.state == "") {
			t.Errorf("%s: %q %q %q", c.what, token, state, code)
		}
	}
}

func TestAFileOfSomebodyElseIsRefused(t *testing.T) {
	f := newFixture(t)
	info, err := os.Stat(f.file)
	if err != nil {
		t.Fatal(err)
	}
	if mine, other := notPrivate(info, os.Geteuid()), notPrivate(info, os.Geteuid()+1); mine != "" || other != "token_file_owner" {
		t.Errorf("mine %q, of somebody else %q", mine, other)
	}
}

func TestARefusedFileKeepsWhatWasRead(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	f.run()
	if err := os.Chmod(f.file, 0o444); err != nil {
		t.Fatal(err)
	}
	f.fake.ForgetCalls()
	f.later(time.Hour)
	f.Step(t.Context())
	s := f.shown()
	if s.Status != ImportRefused || s.Code != "token_file_mode" || len(f.view().Zones) != 1 || !s.Parts[0].Old || len(f.fake.Calls()) != 0 || s.NextAt != nil {
		t.Errorf("status = %+v, %d calls", s, len(f.fake.Calls()))
	}
	if _, err := f.ReadNow(); !errors.Is(err, ErrNotReading) {
		t.Errorf("read now = %v", err)
	}
}

// As in a container into which the file is mounted by itself.
func TestAFileThatWasDeletedOutsideIsMissing(t *testing.T) {
	f := newFixture(t)
	open, err := os.Open(f.file)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	for _, want := range []bool{false, true} {
		if info, err := open.Stat(); err != nil || deleted(info) != want {
			t.Errorf("deleted = %t, want %t (%v)", !want, want, err)
		}
		_ = os.Remove(f.file)
	}
}

func TestTheTokenTakenAwayDeletesEverything(t *testing.T) {
	if lookEvery+callTimeout > time.Minute {
		t.Errorf("looking every %s, with calls of %s, is too slow", lookEvery, callTimeout)
	}
	f := newFixture(t, "example.org")
	f.seed()
	f.run()
	if f.cache() == "" {
		t.Fatal("no cache")
	}
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	f.Step(t.Context())
	if s := f.shown(); !reflect.DeepEqual(s, Status{Status: ImportOff, Code: "token_file_missing"}) || f.cache() != "" || len(f.view().Zones) != 0 {
		t.Errorf("status = %+v, cache %q", s, f.cache())
	}

	// In the middle of a run: nothing of it is kept, and no further call is made.
	f.writeToken(marker, 0o400)
	f.fake.ForgetCalls()
	release := f.fake.Hold()
	done := make(chan struct{})
	go func() { f.run(); close(done) }()
	waitFor(t, func() bool { return len(f.fake.Calls()) == 1 })
	if !f.shown().Running {
		t.Error("the status does not say that a run is on")
	}
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	release()
	<-done
	if s := f.shown(); s.Status != ImportOff || f.cache() != "" || len(f.view().Zones) != 0 || len(f.fake.Calls()) != 1 {
		t.Errorf("status = %+v, cache %q, calls %d", s, f.cache(), len(f.fake.Calls()))
	}

	// A start without the variable deletes a cache from before.
	f.writeToken(marker, 0o400)
	f.run()
	f.file = ""
	f.open()
	f.Step(t.Context())
	if f.cache() != "" || f.shown().Code != "not_configured" {
		t.Errorf("after a start without the variable: %+v %q", f.shown(), f.cache())
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited too long")
		}
	}
}

func TestCloseStopsACallWithinASecond(t *testing.T) {
	f := newFixture(t, "example.org")
	release := f.fake.Hold()
	defer release()
	f.Start()
	waitFor(t, func() bool { return len(f.fake.Calls()) == 1 })
	at := time.Now()
	f.Close(context.Background())
	if took := time.Since(at); took > time.Second {
		t.Errorf("Close took %s", took)
	}
	select {
	case <-f.done:
	default:
		t.Error("the import still runs")
	}
	if f.cache() != "" {
		t.Error("half a run was kept")
	}
	(*Importer)(nil).Close(context.Background())
	NewImporter(Options{}, nil, f.clock, t.Logf).Close(context.Background())
}

func TestPagesAreReadToTheEnd(t *testing.T) {
	f := newFixture(t, "example.org")
	for i := range 250 {
		f.fake.Seed(cffake.Record{Type: "A", Name: fmt.Sprintf("h%03d.example.org", i), Content: "203.0.113.10"})
	}
	f.run()
	if p := f.part("records"); p.Status != PartOK || p.Count != 250 {
		t.Errorf("records = %+v", p)
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetPageMax(30) }) // fewer than were asked for
	f.run()
	if p := f.part("records"); p.Status != PartOK || p.Count != 250 {
		t.Errorf("records from short pages = %+v", p)
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetMissing(1) })
	f.run()
	if p := f.part("records"); p.Status != PartCut || p.Count != 250 {
		t.Errorf("a list that lacks one = %+v", p)
	}
}

func TestListsOverTheirLimitAreCut(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	zones, tunnels, apps := []cffake.Zone{}, []cffake.Tunnel{}, []map[string]any{}
	for i := range maxZones + 1 {
		zones = append(zones, cffake.Zone{ID: fmt.Sprintf("z%d", i), Name: fmt.Sprintf("z%02d.example", i), Status: "active", Type: "full", Account: cffake.Account{ID: "acc1"}})
	}
	for i := range maxTunnels + 1 {
		tunnels = append(tunnels, cffake.Tunnel{ID: fmt.Sprintf("t%d", i), Name: "t", Status: "down", ConfigSrc: "local", Account: "acc1"})
	}
	for i := range maxApps + 1 {
		apps = append(apps, map[string]any{"id": fmt.Sprint(i), "type": "bookmark"})
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetZones(zones); c.SetTunnels(tunnels...); c.SetApps("acc1", apps...) })
	f.run()
	for part, count := range map[string]int{"zones": maxZones, "tunnels": maxTunnels, "access": 0} {
		if p := f.part(part); p.Status != PartCut || p.Count != count {
			t.Errorf("%s = %+v", part, p)
		}
	}
	if s := f.shown(); s.Status != ImportPartial {
		t.Errorf("status = %s", s.Status)
	}

	f.fake.Configure(func(c *cffake.Setup) { c.SetZones(zones[:3]); c.ClearRecords() })
	for z := range 3 {
		for i := range maxZoneRecords + 1 {
			f.fake.Seed(cffake.Record{Type: "TXT", Name: fmt.Sprintf("r%d.z%02d.example", i, z)})
		}
	}
	f.run()
	total := 0
	for _, z := range f.view().Zones {
		total += len(z.Records)
		if z.Read.Status != PartCut {
			t.Errorf("%s = %+v", z.Name, z.Read)
		}
	}
	if total != maxRecords {
		t.Errorf("%d records are held", total)
	}
}

func TestEachCallThatIsDeniedDropsItsPartOnly(t *testing.T) {
	for _, c := range []struct{ path, part string }{
		{"/zones/zone1/dns_records", "records"},
		{"/accounts/acc1/cfd_tunnel", "tunnels"},
		{"/accounts/acc1/cfd_tunnel/*/configurations", "tunnel_rules"},
		{"/accounts/acc1/cfd_tunnel/*/connections", "tunnel_connectors"},
		{"/accounts/acc1/access/apps", "access"},
		{"/zones", "zones"},
	} {
		f := newFixture(t, "example.org")
		f.seed()
		f.run()
		f.fake.Fault(c.path, cffake.Fault{Status: 403, Code: 10000, Message: "Authentication error"})
		f.later(15 * time.Minute)
		s := f.run()
		p := f.part(c.part)
		if p.Status != PartDenied || p.Code != 10000 || p.Message != "Authentication error" || p.Count != 0 || p.ReadAt != nil || p.TriedAt == nil {
			t.Errorf("%s = %+v", c.part, p)
		}
		want := ImportPartial
		if c.part == "zones" {
			want = ImportFailed
		}
		if s.Status != want {
			t.Errorf("%s denied: status %s", c.part, s.Status)
		}
		for _, other := range s.Parts {
			if other.Part != c.part && other.Status != PartOK {
				t.Errorf("%s denied: %+v", c.part, other)
			}
		}
	}
}

func TestAFailureKeepsThePartUntilItIsTooOld(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	f.run()
	read := f.clock()
	f.fake.Fault("/zones/zone1/dns_records", cffake.Fault{Status: 502, Body: "<html>bad gateway</html>"})
	f.later(50 * time.Minute)
	f.fake.ForgetCalls()
	f.run()
	p := f.part("records")
	if p.Status != PartFailed || p.Count != 3 || !p.ReadAt.Equal(read) || !p.Old || p.Code != 502 || p.Message != "status 502, undecodable body" {
		t.Errorf("records = %+v", p)
	}
	if n := len(f.fake.Calls()); n != 2 {
		t.Errorf("%d calls after a 502", n)
	}
	f.later(partDropAfter)
	f.Step(t.Context())
	if p := f.part("zones"); p.Status != PartOK || p.Count != 1 {
		t.Errorf("zones = %+v", p)
	}
	if p := f.part("records"); p.Status != PartFailed || p.Count != 0 || p.ReadAt != nil {
		t.Errorf("records after a week = %+v", p)
	}
}

func TestAnAnswerWithoutAFieldFailsThePart(t *testing.T) {
	for path, c := range map[string]struct{ part, body string }{
		"/zones":                                     {"zones", `{"success":true,"result":[{"id":"zone1","name":"example.org"}]}`},
		"/zones/zone1/dns_records":                   {"records", `{"success":true,"result":[{"id":"r","name":"a.example.org","type":"A","content":"203.0.113.1"}]}`},
		"/accounts/acc1/cfd_tunnel":                  {"tunnels", `{"success":true,"result":[{"id":"t","name":"home","status":"sleeping","config_src":"cloudflare"}]}`},
		"/accounts/acc1/cfd_tunnel/*/configurations": {"tunnel_rules", `{"success":true,"result":{"config":null}}`},
		"/accounts/acc1/cfd_tunnel/*/connections":    {"tunnel_connectors", `{"success":true,"result":[{"conns":[{"colo_name":"ams01"}]}]}`},
		"/accounts/acc1/access/apps":                 {"access", `{"success":true,"result":[{"id":"a","name":"x"}]}`},
	} {
		f := newFixture(t, "example.org")
		f.seed()
		f.run()
		f.fake.Fault(path, cffake.Fault{Status: 200, Body: c.body})
		f.run()
		if p := f.part(c.part); p.Status != PartFailed || p.Message == "" || p.Count == 0 {
			t.Errorf("%s = %+v", c.part, p)
		}
	}
}

func TestCloudflareSaysHowLongToWait(t *testing.T) {
	for header, wait := range map[string]time.Duration{"1800": 30 * time.Minute, "": 5 * time.Minute, "999999": time.Hour} {
		f := newFixture(t, "example.org")
		f.seed()
		f.run()
		f.fake.Fault("/zones", cffake.Fault{Status: 429, Code: 971, Message: "Please wait and consider throttling your request speed", RetryAfter: header})
		s := f.run()
		if s.WaitUntil == nil || !s.WaitUntil.Equal(f.clock().Add(wait)) || s.Status != ImportFailed || s.NextAt.Before(*s.WaitUntil) || len(f.view().Zones) != 1 {
			t.Errorf("%q: %+v", header, s)
		}
		if left, err := f.ReadNow(); err != nil || left != wait {
			t.Errorf("%q: read now = %s %v", header, left, err)
		}
		f.fake.Fault("/zones", cffake.Fault{})
		f.fake.ForgetCalls()
		f.later(wait - time.Second)
		f.open() // a restart does not forget it
		f.Step(t.Context())
		if n := len(f.fake.Calls()); n != 0 {
			t.Errorf("%q: %d calls while waiting", header, n)
		}
		f.later(15 * time.Minute)
		f.Step(t.Context())
		if s := f.shown(); s.Status != ImportOK || s.WaitUntil != nil {
			t.Errorf("%q: afterwards %+v", header, s)
		}
	}
}

func TestReadNowAtMostOnceAMinute(t *testing.T) {
	f := newFixture(t, "example.org")
	f.run()
	f.later(time.Minute)
	f.fake.ForgetCalls()
	if wait, err := f.ReadNow(); wait != 0 || err != nil {
		t.Fatalf("read now = %s %v", wait, err)
	}
	f.Step(t.Context())
	if len(f.fake.Calls()) == 0 {
		t.Error("it did not read")
	}
	f.later(20 * time.Second)
	if wait, err := f.ReadNow(); wait != 40*time.Second || err != nil {
		t.Errorf("again = %s %v", wait, err)
	}
}

func TestTheClientStaysOnOneHost(t *testing.T) {
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	f := newFixture(t, "example.org")
	f.fake.Fault("/zones", cffake.Fault{Status: 302, Body: other.URL + "/zones"})
	f.run()
	if p := f.part("zones"); p.Status != PartFailed || p.Code != 302 || elsewhere != 0 {
		t.Errorf("after a redirect: %+v, %d calls elsewhere", p, elsewhere)
	}

	c := newClient(apiBase, marker, func() bool { return true })
	tr := c.http.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || !strings.HasPrefix(apiBase, "https://api.cloudflare.com/") {
		t.Error("a proxy or an unchecked certificate")
	}
	// A server whose certificate nobody signed gets no request.
	asked := false
	liar := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer liar.Close()
	liar.Config.ErrorLog = log.New(io.Discard, "", 0)
	var out []Zone
	if _, fail := newClient(liar.URL, marker, func() bool { return true }).get(t.Context(), "/zones", nil, &out); fail == nil || asked {
		t.Errorf("a server with its own certificate: %v, asked %t", fail, asked)
	}
}

func TestNoErrorRepeatsTheToken(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	for _, fault := range []cffake.Fault{
		{Status: 403, Code: 9109, Message: "Invalid token " + marker[:4] + "\u200b" + marker[4:] + "\nsecond line " + strings.Repeat("é", 300)},
		{Status: 500, Body: "Bearer " + marker},
		{Status: 200, Body: `{"success":true,"result":"` + marker + `"}`},
	} {
		f.fake.Fault("/zones", fault)
		f.run()
		raw, _ := json.Marshal(f.shown())
		p := f.part("zones")
		if strings.Contains(string(raw), marker) || strings.Contains(p.Message, "\n") || len(p.Message) > 200 || p.Message == "" {
			t.Errorf("message = %q", p.Message)
		}
	}
	f.fake.Close()
	f.run()
	if p := f.part("zones"); p.Status != PartFailed || strings.Contains(p.Message, "/zones") {
		t.Errorf("without an answer: %+v", p)
	}
	plain, _ := f.cipher.Decrypt(f.cache())
	if strings.Contains(f.log.String(), marker) || strings.Contains(plain, marker) || f.log.Len() == 0 {
		t.Errorf("log:\n%s\ncache:\n%s", f.log.String(), plain)
	}
}

func TestWhatWasReadIsNotChangedByTheNextRun(t *testing.T) {
	f := newFixture(t, "example.org")
	f.seed()
	f.machines = []Machine{machine("a", "edge-01", "203.0.113.10")}
	f.run()
	h := f.view()
	before, _ := json.Marshal(h)
	f.fake.Fault("/accounts/acc1/cfd_tunnel/*/connections", cffake.Fault{Status: 403, Code: 1, Message: "x"})
	f.machines = []Machine{machine("b", "edge-02", "203.0.113.10")}
	f.later(partDropAfter + time.Hour)
	f.run()
	if after, _ := json.Marshal(h); !slices.Equal(before, after) {
		t.Errorf("before %s\nafter %s", before, after)
	}
}

func machine(id, label string, addresses ...string) Machine {
	m := Machine{ID: id, Label: label}
	for _, a := range addresses {
		m.AddAddress(a, strings.HasPrefix(a, "10.66."))
	}
	return m
}

func TestAListWithFewerItemsThanItSaysIsCut(t *testing.T) {
	zone := `{"id":"zone1","name":"example.org","status":"active","account":{"id":"acc1"}}`
	saas := `{"id":"a","type":"saas"}`
	for _, c := range []struct{ path, part, items string }{
		{"/zones", "zones", ""}, {"/zones", "zones", zone + "," + zone + "," + zone},
		{"/accounts/acc1/access/apps", "access", ""}, {"/accounts/acc1/access/apps", "access", saas + "," + saas + "," + saas},
	} {
		f := newFleet(t, "example.org")
		f.proxied("A", "www.example.org", "203.0.113.10")
		f.record("CNAME", "blog.example.org", "pages.example.com")
		f.run()
		f.fake.Fault(c.path, cffake.Fault{Status: 200, Body: `{"success":true,"result":[` + c.items + `],"result_info":{"total_count":3}}`})
		f.run()
		if p := f.part(c.part); p.Status != PartCut || f.shown().Status != ImportPartial {
			t.Errorf("%s of %q = %+v", c.part, c.items, p)
		}
		if c.part == "access" {
			ways, _ := f.resolver().Name("www.example.org")
			if a := f.resolver().Access(ways[0]); a.State != EndNotKnown || a.Reason != ReasonPartCut {
				t.Errorf("access = %+v", a)
			}
		} else if c.items != "" {
			f.leads("blog.example.org", "not_known part_cut |")
		}
	}
}

func TestAnApplicationWithoutItsPoliciesFailsThePart(t *testing.T) {
	f := newFixture(t, "example.org")
	for _, c := range []struct{ apps, status string }{
		{`{"id":"1","type":"self_hosted","domain":"www.example.org"}`, PartFailed},
		{`{"id":"1","type":"self_hosted","domain":"www.example.org","policies":null}`, PartFailed},
		{`{"id":"1","type":"self_hosted","domain":"www.example.org","policies":[]}`, PartOK},
		{`{"id":"1","type":"warp"},{"id":"2","type":"bookmark","domain":"www.example.org"}`, PartOK}, // they stand before no host
	} {
		f.fake.Fault("/accounts/acc1/access/apps", cffake.Fault{Status: 200, Body: fmt.Sprintf(`{"success":true,"result":[%s],"result_info":{"total_count":%d}}`, c.apps, strings.Count(c.apps, `"id"`))})
		f.run()
		if p := f.part("access"); p.Status != c.status || c.status == PartFailed && p.Message != "the answer lacks the policies of an application" {
			t.Errorf("%s: %+v", c.apps, p)
		}
	}
}

func TestTextsOfCloudflareLoseTheirUnprintableCharacters(t *testing.T) {
	const odd = "\x1b[31m\u202e\u2028\u2029\u200b\u0085"
	f := newFleet(t, "example.org")
	f.proxied("A", "www"+odd+".example.org", "203.0.113.10")
	f.record("A", "www.example.org", "203.0.113.20")
	f.record("CNAME", "to.example.org", "pages"+odd+".example.com")
	f.proxied("CNAME", "app.example.org", tunnelA+".cfargotunnel.com")
	f.fake.Configure(func(c *cffake.Setup) {
		c.SetApps("acc1", map[string]any{"id": "1", "name": "Push" + odd, "type": "self_hosted", "domain": "*.example.org", "policies": []map[string]any{{"decision": "allow" + odd}},
			"destinations": []map[string]any{{"type": "public", "uri": "*.example.org"}, {"type": "public", "uri": "app.example.org/a" + odd}}})
	})
	f.tunnel(func(t *cffake.Tunnel) { t.Name = "ho" + odd + "me" }, cffake.Rule{Hostname: "app.example.org", Path: "^/a" + odd, Service: "http://10.9.9.9:80"},
		cffake.Rule{Hostname: "app.example.org", Service: "http://nas" + odd + ".lan:80"})
	f.fake.Fault("/accounts/acc1/cfd_tunnel/*/connections", cffake.Fault{Status: 403, Code: 1, Message: "Not" + odd + " allowed"})
	f.run()

	list, _ := f.resolver().Rows(nil, func(string) bool { return true }, true)
	rows, _ := json.Marshal(list)
	status, _ := json.Marshal(f.shown())
	held, _ := json.Marshal(f.view())
	for what, text := range map[string]string{"names": string(rows), "status": string(status), "cache": string(held), "log": strings.ReplaceAll(f.log.String(), "\n", "")} {
		var plain any
		if what != "log" {
			if err := json.Unmarshal([]byte(text), &plain); err != nil {
				t.Fatal(err)
			}
			text = fmt.Sprintf("%v", plain)
		}
		if at := strings.IndexFunc(text, unprintable); at >= 0 {
			t.Errorf("%s has %q", what, text[max(0, at-20):at+4])
		}
	}
	if p := f.part("tunnel_connectors"); p.Message != "Not[31m allowed" || p.Tunnel.Label != "ho[31mme" {
		t.Errorf("connectors = %+v %+v", p, p.Tunnel)
	}
	// The name with them is not taken for the one without.
	f.leads("www.example.org", "arrives b | machine:edge-02")
}

func TestAnIDOfCloudflareIsAWord(t *testing.T) {
	for id, want := range map[string]bool{tunnelA: true, "023e105f4ecef8ad9ca31a8372d0c353": true, "": false, "a/../b": false, "a b": false, "\u202ea": false, strings.Repeat("a", 65): false} {
		if isID(id) != want {
			t.Errorf("%q = %t", id, !want)
		}
	}
}

func TestAnAnswerIsMeasuredBeforeItIsKept(t *testing.T) {
	long := strings.Repeat("x", 5000)
	record := `{"id":"r%d","name":"%s","type":"A","content":"203.0.113.1","proxied":false}`
	many := []string{}
	for i := range 101 {
		many = append(many, fmt.Sprintf(record, i, "a.example.org"))
	}
	for _, c := range []struct{ what, path, part, result string }{
		{"more records than were asked for", "/zones/zone1/dns_records", "records", "[" + strings.Join(many, ",") + "]"},
		{"a long name", "/zones/zone1/dns_records", "records", "[" + fmt.Sprintf(record, 1, long) + "]"},
		{"a large item", "/zones/zone1/dns_records", "records", `[{"id":"r","name":"a.example.org","type":"TXT","comment":"` + strings.Repeat("x", maxItem) + `"}]`},
		{"a large answer", "/zones/zone1/dns_records", "records", `["` + strings.Repeat("x", maxBody) + `"]`},
		{"a long zone", "/zones", "zones", `[{"id":"zone1","name":"` + long + `","status":"active","account":{"id":"acc1"}}]`},
		{"a long service", "/accounts/acc1/cfd_tunnel/*/configurations", "tunnel_rules", `{"config":{"ingress":[{"service":"http://` + long + `:80"}]}}`},
		{"many connectors", "/accounts/acc1/cfd_tunnel/*/connections", "tunnel_connectors", `[{}` + strings.Repeat(",{}", maxConnectors) + `]`},
		{"a long host", "/accounts/acc1/access/apps", "access", `[{"id":"1","type":"self_hosted","policies":[],"domain":"` + long + `"}]`},
	} {
		f := newFixture(t, "example.org")
		f.seed()
		f.run()
		f.fake.Fault(c.path, cffake.Fault{Status: 200, Body: `{"success":true,"result":` + c.result + `,"result_info":{"total_count":1}}`})
		f.run()
		if p := f.part(c.part); p.Status != PartFailed || p.Count == 0 {
			t.Errorf("%s: %+v", c.what, p)
		}
	}

	// A text that is not kept can be as long as it likes.
	f := newFixture(t, "example.org")
	f.fake.Seed(cffake.Record{Type: "TXT", Name: "example.org", Content: long})
	f.run()
	if p := f.part("records"); p.Status != PartOK {
		t.Errorf("a long TXT record: %+v", p)
	}
}

func TestTheRulesOfATunnelHaveALimit(t *testing.T) {
	f := newFleet(t, "example.org")
	f.proxied("CNAME", "first.example.org", tunnelA+".cfargotunnel.com")
	f.proxied("CNAME", "last.example.org", tunnelA+".cfargotunnel.com")
	rules := []cffake.Rule{{Hostname: "first.example.org", Service: "http://localhost:80"}}
	for i := range maxRules {
		rules = append(rules, cffake.Rule{Hostname: fmt.Sprintf("r%d.example.org", i), Service: "http://localhost:80"})
	}
	f.tunnel(nil, append(rules, cffake.Rule{Hostname: "last.example.org", Service: "http://localhost:80"})...)
	if p := f.part("tunnel_rules"); p.Status != PartCut || p.Count != maxRules {
		t.Errorf("rules = %+v", p)
	}
	f.leads("first.example.org", "arrives a | tunnel:home > machine:edge-01")
	f.leads("last.example.org", "not_known part_cut | tunnel:home")

	apps := []map[string]any{}
	for i := range 30 {
		to := []map[string]any{}
		for n := range 200 {
			to = append(to, map[string]any{"type": "public", "uri": fmt.Sprintf("a%d-%d.example.org", i, n)})
		}
		apps = append(apps, map[string]any{"id": fmt.Sprint(i), "type": "self_hosted", "policies": []any{}, "destinations": to})
	}
	f.fake.Configure(func(c *cffake.Setup) { c.SetApps("acc1", apps...) })
	f.run()
	if p := f.part("access"); p.Status != PartCut || p.Count != maxAppHosts/200 {
		t.Errorf("applications = %+v", p)
	}
}

func TestATokenFileThatIsEmptyForAMoment(t *testing.T) {
	f := newFleet(t, "example.org")
	f.record("A", "www.example.org", "203.0.113.10")
	f.run()
	cache := f.cache()
	off := func(code string) {
		t.Helper()
		if s := f.shown(); !reflect.DeepEqual(s, Status{Status: ImportOff, Code: code}) {
			t.Errorf("status = %+v", s)
		}
		if rows, _ := f.Resolver().Rows(nil, func(string) bool { return true }, true); len(rows) != 0 {
			t.Errorf("names = %+v", rows)
		}
	}

	// Off at once, and the cache stays for a minute.
	f.writeToken("", 0o400)
	f.Step(t.Context())
	off("token_file_empty")
	f.later(40 * time.Second)
	f.Step(t.Context())
	off("token_file_empty")
	if f.cache() != cache {
		t.Error("the cache was deleted at once")
	}
	// A new token is used at once.
	f.fake.ForgetCalls()
	f.writeToken(marker, 0o400)
	f.Step(t.Context())
	if s := f.shown(); s.Status != ImportOK || len(f.fake.Calls()) == 0 || len(f.view().Addresses) == 0 {
		t.Errorf("with a token again: %+v, %d calls", s, len(f.fake.Calls()))
	}

	// Empty again: the minute counts from here.
	for _, end := range []func(){func() { f.writeToken("", 0o400) }, func() { _ = os.Remove(f.file) }} {
		f.writeToken("\n", 0o400)
		f.Step(t.Context())
		f.later(30 * time.Second)
		end()
		f.Step(t.Context())
		if f.cache() == "" {
			t.Error("the cache was deleted after 30 seconds")
		}
		f.later(30 * time.Second)
		f.Step(t.Context())
		if f.cache() != "" || len(f.view().Zones) != 0 {
			t.Error("the cache is there after a minute")
		}
		f.writeToken(marker, 0o400)
		f.run()
	}

	// The same after a start with an empty file.
	f.writeToken("", 0o400)
	f.open()
	f.Step(t.Context())
	off("token_file_empty")
	if f.cache() == "" {
		t.Error("a start deleted the cache at once")
	}
	f.writeToken(marker, 0o400)
	f.fake.Fault("/zones", cffake.Fault{Status: 500, Body: "x"})
	f.Step(t.Context())
	if len(f.view().Zones) != 1 {
		t.Error("the cache was not read")
	}
}
