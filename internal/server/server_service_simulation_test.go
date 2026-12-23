package server

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The simulation is a fleet that lives through a day in which nothing happens
// that an operator has to know, and everything that looks like it does: agents,
// services, container engines and machines restart, reports come late, twice,
// cut or not at all, clocks jump, a proxy pool and a file server change ports in
// every report, a user logs out, a clock is set back, a node gets a new id and the
// server itself restarts. All of this goes on while an operator signs what runs,
// and signs it again now and then. The nodes report and the server evaluates by
// clocks of their own, so that some reports are evaluated twice or never. A
// container has its ports as soon as it runs or one report later; a unit can take
// four.

// simFull is the variable that asks for 44 nodes and 24 hours. Without it a few
// nodes have a short day in which everything happens more often.
const simFull = "LATTICE_SIM_FULL"

type simService struct {
	name, exe string
	user      string            // whose session it runs in
	labels    map[string]string // origin, and for containers project and image
	enabled   string
	ports     []string
	since     time.Time // when it got active, by the clock of its node
	started   bool      // and it did so since the last report
	// phases are what the next minutes show instead of the service that runs.
	phases  []string
	hidden  bool // not on the list
	pool    bool // a thousand ports, a few of them missing at any moment
	ftp     bool // a data port that is another one in every report
	image   string
	offset  int // of the last data port or hole
	created int // minute in which the container was last recreated
}

type simNode struct {
	id         string
	units      []*simService
	containers []*simService
	silent     int           // minutes without any report
	dockerDown int           // minutes in which Docker does not answer
	cut        int           // reports with a cut list
	skew       time.Duration // of its clock
	guests     []observed    // loose processes in the next report only
	guestAt    int           // minute of the last one that listened
	commandAt  int           // minute of the last one that a new agent took for a process
	at         time.Duration // second of the minute in which it reports
	// again is a guest that comes back, and so is in two reports that are not in a
	// row: another one is between them, or the node was private for a moment.
	again                []observed
	againReady, isPublic bool
	updateAt             int // minute of the agent update
	silentAt             int // minute in which it falls silent for a while
	backAt               int // minute in which its user logs in again
	lastHash             map[string]string
	held                 []simDelivery
}

type simDelivery struct {
	minute int
	batch  model.FactBatch
}

type simulation struct {
	*attentionFixture
	rng     *rand.Rand
	nodes   []*simNode
	minuteN int
	sent    []string
	noise   map[string]int
	hours   int
	rate    float64   // how much more often than usual everything happens
	moveAt  int       // minute in which the maintenance of a node began
	tick    time.Time // when the server looks at the fleet next
}

func newSimulation(t *testing.T, seed uint64) *simulation {
	nodes, hours, rate := 6, 2, 12.0
	if os.Getenv(simFull) != "" {
		nodes, hours, rate = 44, 24, 1
	}
	ids := make([]string, nodes)
	for i := range ids {
		ids[i] = fmt.Sprintf("node-%02d", i)
	}
	sim := &simulation{attentionFixture: newAttentionFixture(t), rng: rand.New(rand.NewPCG(seed, 35)), noise: map[string]int{}, hours: hours, rate: rate}
	for i, id := range ids {
		if err := sim.store.UpsertNode(model.Node{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
		n := &simNode{id: id, updateAt: hours*15 + sim.rng.IntN(4), lastHash: map[string]string{}, at: time.Duration(sim.rng.IntN(56000)) * time.Millisecond, skew: time.Duration(sim.rng.IntN(240)-120) * time.Second}
		add := func(name, exe, origin, enabled string, ports ...string) *simService {
			s := &simService{name: name, exe: exe, enabled: enabled, ports: ports, labels: map[string]string{"origin": origin}}
			n.units = append(n.units, s)
			return s
		}
		add("lattice-agent.service", "lattice-agent", "local", "enabled")
		add("app.service", "appd", "local", "enabled", "tcp/127.0.0.1:7001")
		add("helper.service", "helperd", "local", "enabled")
		add("nginx.service", "nginx", "package", "enabled", "tcp/0.0.0.0:443", "tcp/0.0.0.0:80", "tcp/0.0.0.0:8443", "tcp/[::]:80")
		add("rpcbind.service", "rpcbind", "package", "enabled", "tcp/*:111", "udp/*:111")
		add("ssh.service", "sshd", "package", "enabled", "tcp/*:2222")
		// It is started by a socket now and then, and systemd has the socket until then.
		add("render.service", "renderd", "package", "static", "tcp/*:6010")
		add("init.scope", "systemd", "package", "static", "tcp/*:6010").hidden = true
		if i%5 == 1 {
			add("ftp.service", "vsftpd", "local", "enabled", "tcp/*:21").ftp = true
		}
		if i%11 == 2 {
			add("pool.service", "poold", "local", "enabled", "tcp/0.0.0.0:20000-20999").pool = true
		}
		if i%3 == 1 {
			add("syncthing.service", "syncthing", "", "", "tcp/*:22000").user = "1000"
			add("bar.service", "bar", "", "").user = "1000"
		}
		if i%2 == 0 {
			add("docker.service", "dockerd", "package", "enabled")
			for _, name := range []string{"web", "db"} {
				ports := []string{"tcp/0.0.0.0:8080", "tcp/[::]:8080"}
				if name == "db" {
					ports = nil
				}
				n.containers = append(n.containers, &simService{name: name, image: "example/" + name + ":1.4", ports: ports})
			}
		}
		sim.nodes = append(sim.nodes, n)
	}
	return sim
}

func (n *simNode) unit(name string) *simService {
	i := slices.IndexFunc(n.units, func(s *simService) bool { return s.name == name })
	return n.units[i]
}

// restart shows a service on its way down, on its way up, or up without its
// ports.
func (sim *simulation) restart(s *simService) {
	if s.user != "" || s.name == "init.scope" {
		return // it is not listed while it does not run, or always runs
	}
	s.phases = nil
	for _, phase := range []string{"stopping", "stopped", "starting", "no ports yet"} {
		if sim.rng.IntN(3) == 0 {
			s.phases = append(s.phases, phase)
		}
	}
	if s.image == "" && sim.rng.IntN(4) == 0 {
		s.phases = append(s.phases, slices.Repeat([]string{"no ports yet"}, 1+sim.rng.IntN(3))...)
	}
	s.started = true
}

// next lets a minute pass for a service, whether or not somebody reports it.
func (s *simService) next(now time.Time) string {
	phase := ""
	if len(s.phases) > 0 {
		phase, s.phases = s.phases[0], s.phases[1:]
	}
	if s.started && (phase == "" || phase == "no ports yet") {
		s.since, s.started = now.Add(-10*time.Second), false
	}
	return phase
}

// rotate returns another offset below n than in the last reports. By the rule, the
// same port in two reports in a row is news, also when chance picked it twice.
func (sim *simulation) rotate(s *simService, n int) int {
	s.offset = (s.offset + 1 + sim.rng.IntN(n/10)) % n
	return s.offset
}

func (sim *simulation) observe(s *simService, captured time.Time) observed {
	phase := s.next(captured)
	active, sub, exe := "active", "running", s.exe
	ports := slices.Clone(s.ports)
	switch phase {
	case "stopping":
		active, sub, ports = "deactivating", "stop-sigterm", nil
	case "stopped":
		active, sub, exe, ports = "inactive", "dead", "", nil
	case "starting":
		active, sub, ports = "activating", "start", nil
	case "no ports yet":
		ports = nil
	}
	if ports == nil {
		ports = []string{}
	}
	truncated := false
	if len(ports) > 0 && s.ftp && sim.rng.IntN(3) > 0 {
		ports = append(ports, fmt.Sprintf("tcp/*:%d", 30000+sim.rotate(s, 20000)))
	}
	if len(ports) > 0 && s.pool {
		switch chance := sim.rng.IntN(20); {
		case chance == 0:
			truncated, ports = true, ports[:0]
		case chance < 8:
			hole := 20001 + sim.rotate(s, 997)
			ports = []string{fmt.Sprintf("tcp/0.0.0.0:20000-%d", hole-1), fmt.Sprintf("tcp/0.0.0.0:%d-20999", hole+1)}
		}
	}
	o := s.listed(active, sub, exe, ports)
	if truncated {
		o.listen = `{"ports":["tcp/0.0.0.0:20000"],"truncated":true}`
	}
	return o
}

func (s *simService) listed(active, sub, exe string, ports []string) observed {
	switch {
	case s.image != "":
		if active == "deactivating" || active == "inactive" {
			sub = "exited"
		}
		return composeService("shop", s.name, s.image, active, sub, ports...)
	case s.user != "":
		o := unit(s.name, exe, active, sub, ports...)
		o.path, o.labels = "systemd-user/"+s.user+"/"+s.name, map[string]string{"supervisor": "systemd-user", "unit": s.name, "uid": s.user, "exe": exe}
		return o
	}
	o := unit(s.name, exe, active, sub, ports...)
	o.labels["origin"], o.enabled = s.labels["origin"], s.enabled
	if exe == "" {
		delete(o.labels, "exe")
	}
	o.state = fmt.Sprintf(`{"active":%q,"sub":%q,"since":%q}`, active, sub, s.since.UTC().Format(time.RFC3339))
	return o
}

func (sim *simulation) deliver(b model.FactBatch) {
	sim.t.Helper()
	ack, err := sim.graph.IngestFactBatch(sim.t.Context(), b)
	if err != nil {
		sim.t.Fatal(err)
	}
	if ack.NeedsFull {
		sim.t.Fatalf("%s/%s was asked for a full batch", b.NodeID, b.Collector)
	}
}

func (sim *simulation) chance(oncePer time.Duration) bool {
	return sim.rng.Float64() < sim.rate*float64(time.Minute)/float64(oncePer)
}

// report lets the agent of one node take and send its reports of this minute.
func (sim *simulation) report(n *simNode) {
	n.held = slices.DeleteFunc(n.held, func(d simDelivery) bool {
		if d.minute <= sim.minuteN {
			sim.deliver(d.batch)
			return true
		}
		return false
	})
	if n.isPublic && len(n.again) > 0 && len(n.guests) == 0 {
		// Private and back, in a moment that no evaluation sees.
		n.isPublic, n.againReady = false, true
		sim.noise["private for a moment"]++
		for _, level := range []string{model.AgentLevelPrivate, model.AgentLevelOpen} {
			sim.clock.advance(time.Second)
			if err := sim.store.SetNodeAgentLevel(n.id, agentlevel.Clean(model.AgentLevelReport{Level: level}), sim.clock.now()); err != nil {
				sim.t.Fatal(err)
			}
		}
	}
	captured := sim.clock.now().Add(n.skew - time.Duration(sim.rng.IntN(5000))*time.Millisecond)
	if n.silent > 0 {
		n.silent--
		for _, s := range slices.Concat(n.units, n.containers) {
			s.next(captured)
		}
		return
	}
	guests := n.guests
	if n.againReady {
		guests, n.again, n.againReady, n.guestAt = append(guests, n.again...), nil, false, sim.minuteN
	}
	delivered := func(collector string) {
		if collector != "units" || len(n.again) == 0 {
			return
		}
		if len(guests) == 0 {
			n.againReady = true // something else was reported since then
		}
	}
	send := func(collector string, list []observed) {
		b := sim.batch(n.id, collector, list...)
		raw, err := json.Marshal(b)
		if err != nil {
			sim.t.Fatal(err)
		}
		b.Hash, b.ObservedAt = fmt.Sprintf("%x", sha256.Sum256(raw)), captured
		switch {
		case sim.chance(4 * time.Hour): // held up, so that later ones overtake it
			sim.noise["late"]++
			n.held = append(n.held, simDelivery{sim.minuteN + 1 + sim.rng.IntN(12), b})
			return
		case sim.chance(2 * time.Hour): // delivered, and delivered again
			sim.noise["repeated"]++
			for range 1 + sim.rng.IntN(3) {
				n.held = append(n.held, simDelivery{sim.minuteN + sim.rng.IntN(6), b})
			}
		case sim.chance(3 * time.Hour):
			sim.noise["lost"]++
			return
		}
		if n.lastHash[collector] == b.Hash {
			keepalive := b
			keepalive.HashOnly, keepalive.Entities, keepalive.Edges, keepalive.Facts = true, nil, nil, nil
			ack, err := sim.graph.IngestFactBatch(sim.t.Context(), keepalive)
			if err != nil {
				sim.t.Fatal(err)
			}
			if !ack.NeedsFull {
				delivered(collector)
				return
			}
		}
		sim.deliver(b)
		n.lastHash[collector] = b.Hash
		delivered(collector)
	}
	var units []observed
	for _, s := range n.units {
		if s.hidden {
			continue
		}
		units = append(units, sim.observe(s, captured))
	}
	units = append(units, guests...)
	n.guests = nil
	if n.cut > 0 {
		n.cut--
		// What is on a cut list and what it shows are both a matter of luck.
		sim.rng.Shuffle(len(units), func(i, j int) { units[i], units[j] = units[j], units[i] })
		units = append(units[:len(units)/2], many(services.MaxReported-len(units)/2)...)
	}
	send("units", units)

	if n.dockerDown > 0 {
		n.dockerDown--
		for _, s := range n.containers {
			s.next(captured)
		}
		return
	}
	containers := []observed{}
	for _, s := range n.containers {
		if s.hidden {
			s.hidden, s.created = false, sim.minuteN // recreated
			continue
		}
		containers = append(containers, sim.observe(s, captured))
	}
	send("containers", containers)
}

// disturb is what one minute does to a node without changing it.
func (sim *simulation) disturb(n *simNode) {
	did := func(what string, oncePer time.Duration) bool {
		// Every kind happens at least once, also in a short day.
		if sim.chance(oncePer) || sim.noise[what] == 0 && sim.minuteN > sim.hours*30 {
			sim.noise[what]++
			return true
		}
		return false
	}
	// A port that somebody opens for a moment is in one report. The same one in
	// two reports in a row would be news.
	guest := func(o observed) {
		if sim.minuteN-n.guestAt > 20 && len(n.again) == 0 {
			n.guestAt = sim.minuteN
			n.guests = append(n.guests, o)
		}
	}
	agentRestarts := func() {
		n.silent = sim.rng.IntN(3)
		n.unit("lattice-agent.service").started = true
		clear(n.lastHash)
		// The first look of a new agent takes every command for a process that
		// stays.
		if n.commandAt == 0 || sim.minuteN-n.commandAt > 20 { // not in two reports in a row
			n.commandAt = sim.minuteN
			n.guests = append(n.guests, looseProcess("rsync"))
		}
		guest(looseProcess("python3", "tcp/0.0.0.0:8000"))
	}
	if did("agent restarts", 12*time.Hour) || sim.minuteN == n.updateAt {
		agentRestarts() // after a quarter of the day an update reaches the whole fleet
	}
	if did("machine restarts", 48*time.Hour) {
		agentRestarts()
		for _, s := range n.units {
			sim.restart(s)
		}
		n.dockerDown = sim.rng.IntN(3)
	}
	for _, s := range n.units {
		if did("service restarts", 12*time.Hour) {
			sim.restart(s)
		}
	}
	if len(n.containers) > 0 && did("docker restarts", 12*time.Hour) {
		sim.restart(n.unit("docker.service"))
		n.dockerDown = sim.rng.IntN(9)
		for _, s := range n.containers {
			sim.restart(s)
		}
	}
	recreate := func(s *simService) { // missing from one list, not from two
		// Reports up to ten minutes apart are in a row, whatever was lost between.
		if sim.minuteN-s.created > 15 {
			s.hidden, s.created = true, sim.minuteN
		}
	}
	for _, s := range n.containers {
		if did("compose recreates", 12*time.Hour) {
			recreate(s)
		}
		if tag := "example/" + s.name + ":1.4"; s.image == tag && did("tag is pulled", 24*time.Hour) {
			s.image = "sha256:" + strings.Repeat("ab", 32)
		} else if strings.HasPrefix(s.image, "sha256:") && did("container of the new tag", 2*time.Hour) {
			s.image = tag
			recreate(s)
		}
	}
	if did("list is cut", 48*time.Hour) {
		n.cut = 1 + sim.rng.IntN(3)
	}
	if did("node is silent", 24*time.Hour) {
		n.silent = 2 + sim.rng.IntN(min(180, sim.hours*8))
	}
	// Reports that were held up for an hour, by a clock that was set back by an hour
	// meanwhile, look exactly like current ones. That is not simulated.
	if n.silentAt == 0 && did("clock jumps", 48*time.Hour) {
		n.skew += time.Duration(sim.rng.IntN(120)-60) * time.Minute
	}
	if did("somebody uses a port", 6*time.Hour) {
		guest(looseProcess("croc", "tcp/0.0.0.0:9009-9013"))
		if len(n.guests) > 0 && len(n.again) == 0 {
			n.again = []observed{looseProcess("croc", "tcp/0.0.0.0:9009-9013")}
			if sim.noise["private for a moment"] == 0 || sim.rng.IntN(3) == 0 {
				n.isPublic = true
			}
		}
	}
	users := slices.DeleteFunc(slices.Clone(n.units), func(s *simService) bool { return s.user == "" })
	if len(users) > 0 && n.backAt == 0 && did("user logs out", 8*time.Hour) {
		n.backAt = sim.minuteN + 1 + sim.rng.IntN(60)
	}
	for _, s := range users {
		s.hidden = n.backAt > sim.minuteN
		if n.backAt == sim.minuteN && sim.rng.IntN(2) == 0 {
			s.phases = []string{"no ports yet"}
		}
	}
	if n.backAt <= sim.minuteN {
		n.backAt = 0
	}
	if n.silentAt != 0 && n.silentAt == sim.minuteN {
		n.silent = max(n.silent, 8)
	}
	if s := n.unit("render.service"); did("socket unit comes or goes", 3*time.Hour) {
		// It has the socket from its start.
		s.hidden, s.started, s.phases = !s.hidden, true, nil
		n.unit("init.scope").hidden = !s.hidden
	}
}

// pass is one minute of the fleet and of the server.
func (sim *simulation) pass(calm bool) {
	sim.minuteN++
	begin := sim.clock.now()
	order := slices.SortedFunc(slices.Values(sim.nodes), func(a, b *simNode) int { return cmp.Compare(a.at, b.at) })
	for _, n := range order {
		sim.until(begin.Add(n.at + time.Duration(sim.rng.IntN(1500))*time.Millisecond))
		if !calm {
			sim.disturb(n)
		}
		sim.report(n)
	}
	sim.until(begin.Add(time.Minute))
}

// until lets the server run up to an instant. It looks at the fleet every twenty
// seconds and a little more, and now and then not at all.
func (sim *simulation) until(to time.Time) {
	if sim.tick.IsZero() {
		sim.tick = sim.clock.now().Add(time.Duration(sim.rng.IntN(20000)) * time.Millisecond)
	}
	for !sim.tick.After(to) {
		if sim.tick.After(sim.clock.now()) {
			sim.clock.set(sim.tick)
		}
		sim.tick = sim.tick.Add(20*time.Second + time.Duration(sim.rng.IntN(300))*time.Millisecond)
		if sim.rng.IntN(12) == 0 {
			sim.noise["evaluation skipped"]++
			continue
		}
		sim.sent = append(sim.sent, sim.sweep()...)
	}
	if to.After(sim.clock.now()) {
		sim.clock.set(to)
	}
}

// sign is an operator who signs everything a node runs, in the middle of what
// happens there. It reports false when that is not possible now: the list says
// what cannot be signed yet, and the operator misses what is not on it.
func (sim *simulation) sign(n *simNode) bool {
	sim.t.Helper()
	only := func(id string) bool { return id == n.id }
	report, err := services.List(sim.t.Context(), sim.srv.serviceHost(), only, services.Query{System: true})
	if err != nil {
		sim.t.Fatal(err)
	}
	b := report.Baselines[0]
	if b.Hash == "" || len(b.LeftOut) > 0 && b.SignedAt == nil {
		return false
	}
	running := map[string]bool{}
	for _, s := range report.Services {
		running[s.LocalName[strings.LastIndexByte(s.LocalName, '/')+1:]] = s.Health == services.HealthRunning
	}
	for _, name := range []string{"web", "db", "syncthing.service", "bar.service", "nginx.service", "ssh.service", "rpcbind.service", "app.service", "helper.service", "ftp.service", "pool.service", "old.service"} {
		has := slices.ContainsFunc(slices.Concat(n.units, n.containers), func(s *simService) bool { return s.name == name })
		if has && !running[name] && b.SignedAt == nil {
			return false
		}
	}
	if slices.ContainsFunc(n.containers, func(s *simService) bool { return strings.HasPrefix(s.image, "sha256:") }) {
		return false // an image that is signed by its id cannot be compared with a tag
	}
	beside := slices.ContainsFunc(report.Services, func(s services.Service) bool { return s.Proposed != nil && len(s.Proposed.SeenOnce) > 0 })
	if !beside && b.SignedAt == nil && slices.ContainsFunc(n.units, func(s *simService) bool { return s.ftp }) {
		return false // it is signed while a data port is open
	}
	// A pool that is signed while one of its ports is missing has that port as news
	// later: a first signature can only go by what two reports have.
	if b.SignedAt == nil && slices.ContainsFunc(report.Services, func(s services.Service) bool {
		return s.LocalName == "pool.service" && (s.Proposed == nil || !slices.Equal(s.Proposed.Listen, []string{"tcp/0.0.0.0:20000-20999"}))
	}) {
		return false
	}
	if beside {
		sim.noise["signed beside a data port"]++
	}
	yes := func(string) bool { return true }
	signer := services.Signer{Name: "admin", May: yes, MayRead: yes, Now: sim.clock.now()}
	if _, _, refused, err := services.SignBaseline(sim.t.Context(), sim.srv.serviceHost(), signer, n.id, b.Hash); refused != "" || err != nil {
		sim.t.Fatalf("baseline of %s: %s %v", n.id, refused, err)
	}
	return true
}

// renew is an operator who signs again what a node runs, all of it or one service.
func (sim *simulation) renew(n *simNode) {
	sim.t.Helper()
	if sim.noise["baseline renewed"] <= sim.noise["signatures renewed"] {
		if sim.sign(n) {
			sim.noise["baseline renewed"]++
		}
		return
	}
	yes := func(string) bool { return true }
	report, err := services.List(sim.t.Context(), sim.srv.serviceHost(), func(id string) bool { return id == n.id }, services.Query{})
	if err != nil {
		sim.t.Fatal(err)
	}
	items := []services.SignItem{}
	for _, s := range report.Services {
		if s.Signable && s.Declaration != nil && !strings.HasPrefix(s.Image, "sha256:") {
			items = append(items, services.SignItem{ID: s.ID, ObservedHash: s.ObservedHash})
		}
	}
	if len(items) == 0 {
		return
	}
	signer := services.Signer{Name: "admin", May: yes, MayRead: yes, Now: sim.clock.now()}
	results, err := services.Declare(sim.t.Context(), sim.srv.serviceHost(), signer, items, nil, nil)
	if err != nil || slices.ContainsFunc(results, func(r services.SignResult) bool { return r.Status != http.StatusOK }) {
		sim.t.Fatalf("renew %s: %+v %v", n.id, results, err)
	}
	sim.noise["signatures renewed"]++
}

// run simulates a day. changes are what really happens, by minute.
func (sim *simulation) run(changes map[int]func()) {
	sim.t.Helper()
	open := slices.Clone(sim.nodes)
	for sim.minuteN < 2 || len(open) > 0 {
		sim.pass(false)
		open = slices.DeleteFunc(open, func(n *simNode) bool {
			return sim.minuteN >= 2 && sim.sign(n)
		})
		if sim.minuteN > 480 { // the operator waits until nothing is left out
			sim.t.Fatalf("%d nodes cannot be signed", len(open))
		}
	}
	begin, length := sim.minuteN, sim.hours*60
	at := func(minute int) bool { return sim.minuteN == begin+minute*sim.hours/24 }
	moved, movedAt := sim.nodes[2], 0
	for sim.minuteN < begin+length+25 {
		calm := sim.minuteN >= begin+length // what is due can still be told
		// The changes of a day, spread over as many minutes as there are.
		for minute, change := range changes {
			if at(minute) {
				change()
			}
		}
		switch {
		case at(5 * 60):
			sim.noise["clock set back"]++
			sim.nodes[0].skew -= time.Hour
		case at(9 * 60):
			sim.holdForAnHour(sim.nodes[5])
		case at(12 * 60):
			sim.attentionFixture.restart()
		case at(13 * 60):
			now := sim.clock.now()
			window := store.MaintenanceWindow{ID: "mw_move", Name: "move", NodeIDs: []string{moved.id}, StartsAt: now, EndsAt: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now}
			if err := sim.store.PutMaintenanceWindow(window, now); err != nil {
				sim.t.Fatal(err)
			}
			sim.moveAt = sim.minuteN
			moved.unit("app.service").ports = []string{"tcp/127.0.0.1:7009"}
		case sim.moveAt > 0 && movedAt == 0 && sim.holds(moved):
			sim.rekey(moved)
			movedAt = sim.minuteN
		case movedAt > 0 && sim.minuteN == movedAt+8:
			moved.unit("app.service").ports = []string{"tcp/127.0.0.1:7001"}
		}
		// An operator signs again what did not change.
		moving := sim.moveAt > 0 && (movedAt == 0 || sim.minuteN < movedAt+12)
		for i, n := range sim.nodes {
			if changed := changes != nil && i != 2 && i < 6; !changed && !(n == moved && moving) && (sim.chance(4*time.Hour) || n == moved && sim.noise["signatures renewed"] == 0) {
				sim.renew(n)
			}
		}
		sim.pass(calm)
	}
	sim.t.Logf("%d hours of %d nodes: %v", sim.hours, len(sim.nodes), sim.noise)
	for _, what := range []string{"agent restarts", "service restarts", "docker restarts", "late", "repeated", "list is cut", "clock jumps", "node is silent",
		"clock set back", "an hour late", "user logs out", "new id", "signed beside a data port",
		"signatures renewed", "baseline renewed", "socket unit comes or goes", "evaluation skipped", "private for a moment"} {
		if sim.noise[what] == 0 {
			sim.t.Errorf("the day had no %q", what)
		}
	}
}

// holdForAnHour keeps two reports back that show a port nobody signed, until
// nothing newer is valid.
func (sim *simulation) holdForAnHour(n *simNode) {
	for i := range 2 {
		captured := sim.clock.now().Add(n.skew + time.Duration(i)*time.Minute)
		list := []observed{looseProcess("croc", "tcp/0.0.0.0:9009-9013")}
		for _, s := range n.units {
			if s.user == "" && !s.hidden && !s.pool {
				list = append(list, s.listed("active", "running", s.exe, s.ports))
			}
		}
		b := sim.batch(n.id, "units", list...)
		b.Hash, b.ObservedAt = "held for an hour", captured
		n.held = append(n.held, simDelivery{sim.minuteN + 60 + i, b})
	}
	n.silentAt = sim.minuteN + 52
	sim.noise["an hour late"]++
}

// holds reports an incident of a node that the maintenance keeps from the phone.
func (sim *simulation) holds(n *simNode) bool {
	return len(sim.store.IncidentsWhere(func(inc store.Incident) bool { return inc.Active() && inc.NodeID == n.id })) > 0
}

func (sim *simulation) rekey(n *simNode) {
	sim.t.Helper()
	var out struct {
		Remapped map[string]string `json:"remapped"`
	}
	if status := sim.call(http.MethodPost, "/api/nodes/rekey", map[string]string{"old_id": n.id}, &out); status != http.StatusOK {
		sim.t.Fatalf("rekey = %d", status)
	}
	n.id, n.held = out.Remapped[n.id], nil
	clear(n.lastHash)
	sim.noise["new id"]++
}

func simSeeds(t *testing.T) []uint64 {
	if one, err := strconv.ParseUint(os.Getenv("LATTICE_SIM_SEED"), 10, 64); err == nil {
		return []uint64{one}
	}
	raw := os.Getenv("LATTICE_SIM_SEEDS") // "20" runs the seeds 1 to 20
	n, err := strconv.Atoi(raw)
	if raw != "" && err != nil {
		t.Fatal(err)
	}
	seeds := []uint64{1}
	for seed := uint64(2); seed <= uint64(max(n, 1)); seed++ {
		seeds = append(seeds, seed)
	}
	return seeds
}

func TestADayInWhichNothingHappensSendsNothing(t *testing.T) {
	for _, seed := range simSeeds(t) {
		sim := newSimulation(t, seed)
		sim.run(nil)
		if len(sim.sent) != 0 {
			t.Fatalf("seed %d: %d messages: %q", seed, len(sim.sent), sim.sent)
		}
		if active := sim.active(); len(active) != 0 {
			t.Fatalf("seed %d: open incidents: %v", seed, active)
		}
	}
}

func TestADayWithFiveChangesSendsFiveMessages(t *testing.T) {
	for _, seed := range simSeeds(t) {
		sim := newSimulation(t, seed)
		old := &simService{name: "old.service", exe: "oldd", enabled: "enabled", labels: map[string]string{"origin": "local"}}
		sim.nodes[1].units = append(sim.nodes[1].units, old)
		sim.run(map[int]func(){
			0: func() { // signed as gone, and removed
				yes := func(string) bool { return true }
				if _, err := services.Retire(t.Context(), sim.srv.serviceHost(), services.Signer{Name: "admin", May: yes, MayRead: yes, Now: sim.clock.now()}, "service:node-01/systemd/old.service", "replaced"); err != nil {
					t.Fatal(err)
				}
				old.hidden = true
			},
			3 * 60:  func() { sim.nodes[3].unit("app.service").ports = []string{"tcp/127.0.0.1:7002"} },
			8 * 60:  func() { sim.nodes[4].units = append(sim.nodes[4].units, intruderService()) },
			11 * 60: func() { sim.nodes[5].unit("helper.service").hidden = true },
			15 * 60: func() { sim.nodes[0].containers[0].image = "example/web:1.5" },
			20 * 60: func() { old.hidden = false },
		})
		slices.Sort(sim.sent)
		want := []string{
			"exposure.unexpected: miner.service on node-04 listens on an undeclared port",
			"ledger.drift: app.service on node-03 differs from its declaration",
			"ledger.drift: helper.service on node-05 is gone",
			"ledger.drift: old.service on node-01 runs although it is retired",
			"ledger.drift: shop/web on node-00 differs from its declaration",
		}
		if !slices.Equal(sim.sent, want) {
			t.Fatalf("seed %d: sent %q, want %q", seed, sim.sent, want)
		}
		if n := len(sim.store.IncidentsWhere(func(inc store.Incident) bool { return inc.Active() })); n != len(want) {
			t.Fatalf("seed %d: %d open incidents", seed, n)
		}
	}
}

func intruderService() *simService {
	return &simService{name: "miner.service", exe: "kworkerd", enabled: "enabled", labels: map[string]string{"origin": "local"}, ports: []string{"tcp/0.0.0.0:4444"}}
}
