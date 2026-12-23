package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The simulation is a fleet that lives through a day in which nothing happens
// that an operator has to know, and everything that looks like it does: agents,
// services, container engines and machines restart, reports come late, twice,
// cut or not at all, clocks jump, a proxy pool and a file server change ports in
// every report, and the server itself restarts. A container has its ports as soon
// as it runs or one report later; a unit can take four.

const (
	simSetup = 5 // minutes of quiet before everything is signed
	// simFull is the variable that asks for 44 nodes and 24 hours. Without it a
	// few nodes have a short day in which everything happens more often.
	simFull = "LATTICE_SIM_FULL"
)

type simService struct {
	name, exe string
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
	updateAt   int           // minute of the agent update
	lastHash   map[string]string
	held       []simDelivery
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
	rate    float64 // how much more often than usual everything happens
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
		n := &simNode{id: id, updateAt: hours*15 + sim.rng.IntN(4), lastHash: map[string]string{}, skew: time.Duration(sim.rng.IntN(240)-120) * time.Second}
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
		add("render.service", "renderd", "package", "static") // started by a socket now and then
		if i%5 == 1 {
			add("ftp.service", "vsftpd", "local", "enabled", "tcp/*:21").ftp = true
		}
		if i%11 == 2 {
			add("pool.service", "poold", "local", "enabled", "tcp/0.0.0.0:20000-20999").pool = true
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
		switch sim.rng.IntN(20) {
		case 0:
			truncated, ports = true, ports[:0]
		default:
			hole := 20001 + sim.rotate(s, 997)
			ports = []string{fmt.Sprintf("tcp/0.0.0.0:20000-%d", hole-1), fmt.Sprintf("tcp/0.0.0.0:%d-20999", hole+1)}
		}
	}
	var o observed
	if s.image != "" {
		if active == "deactivating" || active == "inactive" {
			sub = "exited"
		}
		o = composeService("shop", s.name, s.image, active, sub, ports...)
	} else {
		o = unit(s.name, exe, active, sub, ports...)
		o.labels["origin"], o.enabled = s.labels["origin"], s.enabled
		if exe == "" {
			delete(o.labels, "exe")
		}
		o.state = fmt.Sprintf(`{"active":%q,"sub":%q,"since":%q}`, active, sub, s.since.UTC().Format(time.RFC3339))
	}
	if truncated {
		o.listen = `{"ports":["tcp/0.0.0.0:20000"],"truncated":true}`
	}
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
func (sim *simulation) report(n *simNode, quiet bool) {
	n.held = slices.DeleteFunc(n.held, func(d simDelivery) bool {
		if d.minute <= sim.minuteN {
			sim.deliver(d.batch)
			return true
		}
		return false
	})
	captured := sim.clock.now().Add(n.skew - time.Duration(sim.rng.IntN(5000))*time.Millisecond)
	if n.silent > 0 {
		n.silent--
		for _, s := range slices.Concat(n.units, n.containers) {
			s.next(captured)
		}
		return
	}
	send := func(collector string, list []observed) {
		b := sim.batch(n.id, collector, list...)
		raw, err := json.Marshal(b)
		if err != nil {
			sim.t.Fatal(err)
		}
		b.Hash, b.ObservedAt = fmt.Sprintf("%x", sha256.Sum256(raw)), captured
		if !quiet {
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
		}
		if n.lastHash[collector] == b.Hash {
			keepalive := b
			keepalive.HashOnly, keepalive.Entities, keepalive.Edges, keepalive.Facts = true, nil, nil, nil
			ack, err := sim.graph.IngestFactBatch(sim.t.Context(), keepalive)
			if err != nil {
				sim.t.Fatal(err)
			}
			if !ack.NeedsFull {
				return
			}
		}
		sim.deliver(b)
		n.lastHash[collector] = b.Hash
	}
	var units []observed
	for _, s := range n.units {
		if s.hidden {
			continue
		}
		units = append(units, sim.observe(s, captured))
	}
	units = append(units, n.guests...)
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
			s.hidden = false // recreated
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
		if sim.minuteN-n.guestAt > 20 {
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
		n.guests = append(n.guests, looseProcess("rsync"))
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
	if did("clock jumps", 48*time.Hour) {
		n.skew += time.Duration(sim.rng.IntN(120)-60) * time.Minute
	}
	if did("somebody uses a port", 6*time.Hour) {
		guest(looseProcess("croc", "tcp/0.0.0.0:9009-9013"))
	}
	if s := n.unit("render.service"); did("socket unit comes or goes", 3*time.Hour) {
		s.hidden = !s.hidden
	}
}

// pass is one minute of the fleet and of the server.
func (sim *simulation) pass(quiet bool) {
	sim.minuteN++
	sim.clock.advance(time.Minute)
	for _, n := range sim.nodes {
		if !quiet {
			sim.disturb(n)
		}
		sim.report(n, quiet)
	}
	sim.sent = append(sim.sent, sim.sweep()...)
}

func (sim *simulation) signAll() {
	sim.t.Helper()
	yes := func(string) bool { return true }
	signer := services.Signer{Name: "admin", May: yes, MayRead: yes, Now: sim.clock.now()}
	list := func() services.Report {
		report, err := services.List(sim.t.Context(), sim.srv.serviceHost(), yes, services.Query{})
		if err != nil {
			sim.t.Fatal(err)
		}
		return report
	}
	for _, b := range list().Baselines {
		if _, _, refused, err := services.SignBaseline(sim.t.Context(), sim.srv.serviceHost(), signer, b.NodeID, b.Hash); refused != "" || err != nil || len(b.LeftOut) != 0 {
			sim.t.Fatalf("baseline of %s: %s %v, left out %v", b.NodeID, refused, err, b.LeftOut)
		}
	}
	if totals := list().Totals; totals.Undeclared != 0 || totals.Declared < 6*len(sim.nodes) {
		sim.t.Fatalf("totals = %+v", totals)
	}
}

// run simulates a day. changes are what really happens, by minute.
func (sim *simulation) run(changes map[int]func()) {
	sim.t.Helper()
	hours := sim.hours
	pools := map[*simService]bool{}
	for _, n := range sim.nodes { // everything is signed while no data port is open
		for _, s := range n.units {
			pools[s], s.ftp, s.pool = s.ftp, false, false
		}
	}
	for range simSetup {
		sim.pass(true)
	}
	sim.signAll()
	for _, n := range sim.nodes {
		for _, s := range n.units {
			s.ftp, s.pool = pools[s], s.exe == "poold"
		}
	}
	end := hours * 60
	for sim.minuteN < end {
		// The changes of a day, spread over as many minutes as there are.
		for minute, change := range changes {
			if sim.minuteN == max(minute*hours/24, simSetup) {
				change()
			}
		}
		if sim.minuteN == end/2 {
			sim.attentionFixture.restart()
		}
		sim.pass(false)
	}
	sim.t.Logf("%d hours of %d nodes: %v", hours, len(sim.nodes), sim.noise)
	for _, what := range []string{"agent restarts", "service restarts", "docker restarts", "late", "repeated", "list is cut", "clock jumps", "node is silent"} {
		if sim.noise[what] == 0 {
			sim.t.Errorf("the day had no %q", what)
		}
	}
}

func simSeeds(t *testing.T) []uint64 {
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
			simSetup: func() { // signed as gone on the first day, and removed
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
