package names

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/LatticeNet/lattice-server/internal/secret"
)

const (
	// CacheName is the file beside the state that keeps what was read.
	CacheName = "cloudflare.json"

	runEvery     = 15 * time.Minute
	runTimeout   = time.Minute
	readNowEvery = time.Minute
	// lookEvery is how often the token file is looked at. It has to be gone from
	// the server within a minute after it is gone from the disk.
	lookEvery = 20 * time.Second
	// emptyFor is how long the token file can be empty before the cache is deleted.
	// Writing a new token into the file empties it for a moment.
	emptyFor = time.Minute
	// blockedFor is how long Cloudflare blocks every call of a user after a 429.
	blockedFor = 5 * time.Minute
	stopWithin = time.Second
	maxToken   = 4096
)

// Import states.
const (
	ImportOff     = "off"
	ImportRefused = "refused"
	ImportNever   = "never"
	ImportOK      = "ok"
	ImportPartial = "partial"
	ImportFailed  = "failed"

	codeNotConfigured = "not_configured"
	codeMissing       = "token_file_missing"
	codeEmpty         = "token_file_empty"
	codeMode          = "token_file_mode"
	codeOwner         = "token_file_owner"
	codeUnreadable    = "token_file_unreadable"
	codeInvalid       = "token_file_invalid"
)

type Options struct {
	// TokenFile names the file that holds the token. Without it nothing is read.
	TokenFile string
	// DataDir is where the cache is kept; without it the cache is in memory only.
	DataDir string
	Cipher  secret.Cipher
	// API replaces the address of Cloudflare in tests.
	API string
}

// Importer keeps what Cloudflare says about the names of the fleet. Nobody waits
// for it: a run works on its own copy, without a lock.
type Importer struct {
	opts     Options
	machines func() []Machine
	now      func() time.Time
	logf     func(string, ...any)
	path     string // of the cache, or ""
	// Used by the one goroutine that calls Step.
	loaded     bool
	emptySince time.Time // when the token file was first seen empty

	held atomic.Pointer[Held]

	mu      sync.Mutex // for the fields below, never across a call or a file
	state   string     // ImportOff, ImportRefused or "" when the token can be used
	code    string
	running bool
	nextAt  time.Time
	askedAt time.Time
	told    string // the last line in the log

	kick   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
}

func NewImporter(opts Options, machines func() []Machine, now func() time.Time, logf func(string, ...any)) *Importer {
	im := &Importer{opts: opts, machines: machines, now: now, logf: logf, kick: make(chan struct{}, 1), state: ImportOff, code: codeNotConfigured,
		told: "off (" + codeNotConfigured + ")"} // which is no news
	if opts.TokenFile != "" {
		im.state, im.code = "", ""
	}
	if opts.API == "" {
		im.opts.API = apiBase
	}
	if opts.Cipher == nil {
		im.opts.Cipher = secret.Disabled()
	}
	if opts.DataDir != "" {
		im.path = filepath.Join(opts.DataDir, CacheName)
	}
	return im
}

// Start runs the import until Close.
func (im *Importer) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	im.cancel, im.done = cancel, make(chan struct{})
	go func() {
		defer close(im.done)
		tick := time.NewTicker(lookEvery)
		defer tick.Stop()
		for {
			im.Step(ctx)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-im.kick:
			}
		}
	}()
}

// Close stops the import, in the middle of a call if need be.
func (im *Importer) Close(ctx context.Context) {
	if im == nil || im.cancel == nil {
		return
	}
	im.cancel()
	ctx, cancel := context.WithTimeout(ctx, stopWithin)
	defer cancel()
	select {
	case <-im.done:
	case <-ctx.Done():
	}
}

// Step looks at the token file and reads Cloudflare when that is due. One
// goroutine calls it.
func (im *Importer) Step(ctx context.Context) {
	token, state, code := readToken(im.opts.TokenFile)
	im.mu.Lock()
	im.state, im.code = state, code
	im.mu.Unlock()
	if state == ImportOff {
		if code == codeEmpty && im.emptySince.IsZero() {
			im.emptySince = im.now()
		}
		if im.emptySince.IsZero() || im.now().Sub(im.emptySince) >= emptyFor {
			im.forget()
		} else {
			// The next token can be another one, so it reads at once.
			im.mu.Lock()
			im.nextAt = time.Time{}
			im.mu.Unlock()
		}
		im.tell("off (" + code + ")")
		return
	}
	im.emptySince = time.Time{}
	if !im.loaded {
		im.loaded = true
		im.load()
	}
	now := im.now()
	im.expire(now)
	if state == ImportRefused {
		im.tell("refused (" + code + ")")
		return
	}
	im.mu.Lock()
	due := !now.Before(im.nextAt) && !now.Before(im.view().WaitUntil)
	im.running = due
	im.mu.Unlock()
	if !due {
		return
	}
	im.run(ctx, token)
	im.mu.Lock()
	im.running = false
	im.mu.Unlock()
}

func (im *Importer) run(ctx context.Context, token string) {
	present := func() bool {
		info, err := os.Stat(im.opts.TokenFile)
		return err == nil && info.Mode().IsRegular() && !deleted(info)
	}
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	c := newClient(im.opts.API, token, present)
	defer c.close()
	started := im.now()
	next, stop := readAll(runCtx, c, im.view(), im.now)
	if ctx.Err() != nil {
		return // shutting down; what was read half is not worth keeping
	}
	if !present() {
		im.mu.Lock()
		im.state, im.code = ImportOff, codeMissing
		im.mu.Unlock()
		im.forget()
		im.tell("off (" + codeMissing + ")")
		return
	}
	now := im.now()
	if stop != nil {
		wait := stop.retry
		if wait == 0 && stop.status == 429 {
			wait = blockedFor
		}
		if wait > 0 {
			next.WaitUntil = now.Add(wait)
		}
	}
	next.Addresses = addressesNow(next.Addresses, im.machines(), now)
	im.held.Store(next.index())
	im.mu.Lock()
	if !im.askedAt.After(started) {
		im.nextAt = started.Add(runEvery)
	}
	im.mu.Unlock()
	im.save(next)
	im.tell(next.summary(now))
}

// view is what is held now. It is never nil and must not be changed.
func (im *Importer) view() *Held {
	if h := im.held.Load(); h != nil {
		return h
	}
	return (&Held{}).index()
}

// expire drops the parts that nobody could read for a week.
func (im *Importer) expire(now time.Time) {
	h := *im.view()
	h.Zones, h.Accounts = slices.Clone(h.Zones), slices.Clone(h.Accounts)
	dropped := false
	drop := func(s *Stamp, content func()) {
		if s.expire(now) {
			content()
			dropped = true
		}
	}
	for i := range h.Zones {
		drop(&h.Zones[i].Read, func() { h.Zones[i].Records = nil })
	}
	for i := range h.Accounts {
		a := &h.Accounts[i]
		a.Tunnels = slices.Clone(a.Tunnels)
		for j := range a.Tunnels {
			t := &a.Tunnels[j]
			drop(&t.RulesRead, func() { t.Rules = nil })
			drop(&t.OriginRead, func() { t.Origins = nil })
		}
		drop(&a.TunnelsRead, func() { a.Tunnels = nil })
		drop(&a.AppsRead, func() { a.Apps = nil })
	}
	drop(&h.ZonesRead, func() { h.Zones, h.Accounts = nil, nil })
	if dropped {
		im.held.Store(h.index())
		im.save(&h)
	}
}

// addressesNow notes to whom each public address belongs and until when, and keeps the last
// machine of those that belong to nobody any more.
func addressesNow(before map[string]Holder, machines []Machine, now time.Time) map[string]Holder {
	out := maps.Clone(before)
	if out == nil {
		out = map[string]Holder{}
	}
	for _, m := range machines {
		// The address of a machine that is offline is the one it had when it was seen.
		until := m.Seen
		if until.IsZero() {
			continue
		}
		if until.After(now) {
			until = now
		}
		for _, addr := range m.Public {
			if last, had := out[addr.String()]; !had || !until.Before(last.Until) {
				out[addr.String()] = Holder{NodeID: m.ID, Label: m.Label, Until: until}
			}
		}
	}
	if len(out) > maxAddresses {
		oldest := slices.SortedFunc(maps.Keys(out), func(a, b string) int { return out[a].Until.Compare(out[b].Until) })
		for _, addr := range oldest[:len(out)-maxAddresses] {
			delete(out, addr)
		}
	}
	return out
}

// forget deletes everything that was read, in memory and on the disk.
func (im *Importer) forget() {
	im.held.Store(nil)
	im.mu.Lock()
	im.nextAt = time.Time{}
	im.mu.Unlock()
	im.loaded = true // there is nothing to load any more
	if im.path == "" {
		return
	}
	for _, path := range []string{im.path, im.path + ".tmp"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			im.logf("cloudflare names: the cache could not be deleted: %v", err)
		}
	}
}

func (im *Importer) load() {
	if im.path == "" {
		return
	}
	raw, err := os.ReadFile(im.path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var h Held
	if err == nil {
		var plain string
		if plain, err = im.opts.Cipher.Decrypt(string(raw)); err == nil {
			err = json.Unmarshal([]byte(plain), &h)
		}
	}
	if err != nil {
		// It is a cache: the next run makes a new one.
		im.logf("cloudflare names: the cache cannot be read and is ignored: %v", err)
		return
	}
	im.held.Store(h.index())
	im.mu.Lock()
	im.nextAt = h.ZonesRead.TriedAt.Add(runEvery)
	im.mu.Unlock()
}

func (im *Importer) save(h *Held) {
	if im.path == "" {
		return
	}
	err := func() error {
		plain, err := json.Marshal(h)
		if err != nil {
			return err
		}
		sealed, err := im.opts.Cipher.Encrypt(string(plain))
		if err != nil {
			return err
		}
		tmp := im.path + ".tmp"
		if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.WriteFile(tmp, []byte(sealed), 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, im.path)
	}()
	if err != nil {
		im.logf("cloudflare names: the cache was not written: %v", err)
	}
}

// tell writes a line when it says something new.
func (im *Importer) tell(line string) {
	im.mu.Lock()
	again := im.told == line
	im.told = line
	im.mu.Unlock()
	if !again {
		im.logf("cloudflare names: %s", line)
	}
}

func (h *Held) summary(now time.Time) string {
	line := fmt.Sprintf("%d zones, %d names", len(h.Zones), len(h.names))
	for _, p := range h.parts(now) {
		if p.Status != PartOK {
			line += fmt.Sprintf("; %s %s (%d %s)", p.Part, p.Status, p.Code, p.Message)
		}
	}
	return line
}

// readToken reads the token file, or says why it is not used.
func readToken(path string) (token, state, code string) {
	if path == "" {
		return "", ImportOff, codeNotConfigured
	}
	// O_NONBLOCK, or a named pipe in its place would hold the import forever.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the operator names the file
	if errors.Is(err, fs.ErrNotExist) {
		return "", ImportOff, codeMissing
	}
	if err != nil {
		return "", ImportRefused, codeUnreadable
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", ImportRefused, codeUnreadable
	}
	if info.IsDir() || deleted(info) {
		// Docker mounts a directory when the file is not on the host.
		return "", ImportOff, codeMissing
	}
	if code := notPrivate(info, os.Geteuid()); code != "" {
		return "", ImportRefused, code
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxToken+1))
	if err != nil {
		return "", ImportRefused, codeUnreadable
	}
	token = strings.TrimSpace(string(raw))
	switch {
	case token == "":
		return "", ImportOff, codeEmpty
	case len(raw) > maxToken || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }):
		return "", ImportRefused, codeInvalid
	}
	return token, "", ""
}

// deleted reports a file without a name. A file that is mounted by itself into a
// container can still be opened there after it was deleted or replaced outside.
func deleted(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 0
}

// notPrivate is why a file is not one that only the user uid can read, or "".
func notPrivate(info fs.FileInfo, uid int) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		return codeInvalid
	case info.Mode().Perm()&0o077 != 0:
		return codeMode
	case !ok || int(stat.Uid) != uid:
		return codeOwner
	}
	return ""
}

// Status is the import as GET /api/names shows it.
type Status struct {
	Status    string     `json:"status"`
	Code      string     `json:"code,omitempty"`
	Running   bool       `json:"running"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	NextAt    *time.Time `json:"next_at,omitempty"`
	WaitUntil *time.Time `json:"wait_until,omitempty"`
	Parts     []PartView `json:"parts,omitempty"`
}

// WithoutTunnels is the status for a caller that may not know the tunnels.
func (s Status) WithoutTunnels() Status {
	s.Parts = slices.Clone(s.Parts)
	for i := range s.Parts {
		s.Parts[i].Tunnel = nil
	}
	return s
}

func (im *Importer) status(h *Held, now time.Time) Status {
	im.mu.Lock()
	out := Status{Status: im.state, Code: im.code, Running: im.running}
	next := im.nextAt
	im.mu.Unlock()
	if out.Status == ImportOff {
		return out
	}
	if h.WaitUntil.After(now) {
		out.WaitUntil = &h.WaitUntil
		if next.Before(h.WaitUntil) {
			next = h.WaitUntil
		}
	}
	if !next.IsZero() && out.Status == "" {
		out.NextAt = &next
	}
	if !h.ZonesRead.ReadAt.IsZero() {
		out.ReadAt = &h.ZonesRead.ReadAt
	}
	if h.ZonesRead.Status != "" {
		out.Parts = h.parts(now)
	}
	switch {
	case out.Status != "":
	case h.ZonesRead.Status == "":
		out.Status = ImportNever
	case h.ZonesRead.Status == PartFailed || h.ZonesRead.Status == PartDenied:
		out.Status = ImportFailed
	case slices.ContainsFunc(out.Parts, func(p PartView) bool { return p.Status != PartOK || p.Old }):
		out.Status = ImportPartial
	default:
		out.Status = ImportOK
	}
	return out
}

// ErrNotReading: there is no token to read with.
var ErrNotReading = errors.New("names are not read from Cloudflare now")

// ReadNow makes the next run due at once. It returns how long to wait when that is
// not possible yet.
func (im *Importer) ReadNow() (wait time.Duration, err error) {
	now := im.now()
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.state != "" {
		return 0, ErrNotReading
	}
	if until := im.view().WaitUntil; until.After(now) {
		return until.Sub(now), nil
	}
	if again := im.askedAt.Add(readNowEvery); again.After(now) {
		return again.Sub(now), nil
	}
	im.askedAt, im.nextAt = now, time.Time{}
	select {
	case im.kick <- struct{}{}:
	default:
	}
	return 0, nil
}

func parseAddr(raw string) (netip.Addr, bool) {
	raw, _, _ = strings.Cut(strings.TrimSpace(raw), "/")
	raw, _, _ = strings.Cut(strings.Trim(raw, "[]"), "%")
	addr, err := netip.ParseAddr(raw)
	return addr.Unmap(), err == nil
}
