package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
)

func (f *cutoffFixture) queue(t *testing.T, taskID string, targets ...string) {
	t.Helper()
	if err := f.st.CreateTask(model.Task{ID: taskID, Targets: targets, Interpreter: "sh", Script: "true", TimeoutSec: 60, OutputLimit: 1024, Status: model.TaskQueued, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
}

func (f *cutoffFixture) poll(t *testing.T, nodeID string) []string {
	t.Helper()
	var leased []agentTaskView
	f.agentGet(t, "/api/agent/tasks", nodeID, &leased)
	ids := []string{}
	for _, task := range leased {
		ids = append(ids, task.ID)
	}
	return ids
}

type cutoffAnswer struct {
	Fleet *struct {
		WaitingTasks *int `json:"waiting_tasks"`
	} `json:"fleet"`
	Nodes []struct {
		NodeID       string `json:"node_id"`
		WaitingTasks *int   `json:"waiting_tasks"`
	} `json:"nodes"`
	Cancelled *int `json:"tasks_cancelled"`
	Released  *int `json:"tasks_released"`
}

func (f *cutoffFixture) cutoffCall(t *testing.T, method, body string) cutoffAnswer {
	t.Helper()
	res := f.call(t, method, "/api/security/cutoff", body)
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: %d %s", method, body, res.StatusCode, raw)
	}
	var out cutoffAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *cutoffFixture) taskStatus(t *testing.T, taskID string) string {
	t.Helper()
	task, ok := f.st.Task(taskID)
	if !ok {
		t.Fatalf("task %s is gone", taskID)
	}
	return task.Status
}

func wantCount(t *testing.T, what string, got *int, want int) {
	t.Helper()
	if got == nil || *got != want {
		shown := "null"
		if got != nil {
			shown = fmt.Sprint(*got)
		}
		t.Fatalf("%s = %s, want %d", what, shown, want)
	}
}

const (
	fleetOn, nodeAOn = `{"scope":"fleet","reason":"test"}`, `{"scope":"node","node_id":"node-a","reason":"test"}`
	fleetOff         = `{"scope":"fleet"}`
	nodeAOff         = `{"scope":"node","node_id":"node-a"}`
	fleetOffKeep     = `{"scope":"fleet","keep_waiting":true}`
	nodeAOffKeep     = `{"scope":"node","node_id":"node-a","keep_waiting":true}`
)

func TestLiftingCancelsWhatWaitedUnlessAskedToKeepIt(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			f := newCutoffFixture(t, Options{})
			f.queue(t, "a", "node-a")
			f.queue(t, "b", "node-b")
			f.queue(t, "both", "node-a", "node-b")
			f.cutoffCall(t, http.MethodPost, fleetOn)
			wantCount(t, "waiting", f.cutoffCall(t, http.MethodGet, "").Fleet.WaitingTasks, 3)
			body := fleetOff
			if keep {
				body = fleetOffKeep
			}
			out := f.cutoffCall(t, http.MethodDelete, body)
			if out.Fleet != nil {
				t.Fatal("still on")
			}
			a, b := f.poll(t, "node-a"), f.poll(t, "node-b")
			if keep {
				wantCount(t, "released", out.Released, 3)
				wantCount(t, "cancelled", out.Cancelled, 0)
				if len(a) != 2 || len(b) != 2 {
					t.Fatalf("kept tasks: %v %v", a, b)
				}
				return
			}
			wantCount(t, "released", out.Released, 0)
			wantCount(t, "cancelled", out.Cancelled, 3)
			if len(a)+len(b) != 0 {
				t.Fatalf("ran after the lift: %v %v", a, b)
			}
			for _, id := range []string{"a", "b", "both"} {
				if got := f.taskStatus(t, id); got != model.TaskCancelled {
					t.Errorf("%s is %s", id, got)
				}
			}
			var view struct {
				Tasks []struct {
					ID           string `json:"id"`
					CancelReason string `json:"cancel_reason"`
				} `json:"tasks"`
			}
			decodeOK(t, f.call(t, http.MethodGet, "/api/tasks?status=cancelled", ""), "tasks", &view)
			if len(view.Tasks) != 3 || view.Tasks[0].CancelReason == "" {
				t.Fatalf("no reason shown: %+v", view.Tasks)
			}
		})
	}
}

func TestANodeSwitchDecidesOnlyAboutItsNode(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.queue(t, "a", "node-a")
	f.queue(t, "b", "node-b")
	f.queue(t, "both", "node-a", "node-b")
	f.cutoffCall(t, http.MethodPost, nodeAOn)
	view := f.cutoffCall(t, http.MethodGet, "")
	wantCount(t, "waiting", view.Nodes[0].WaitingTasks, 2)
	out := f.cutoffCall(t, http.MethodDelete, nodeAOff)
	wantCount(t, "cancelled", out.Cancelled, 2)
	if got := f.poll(t, "node-a"); len(got) != 0 {
		t.Fatalf("node-a got %v", got)
	}
	if got := f.poll(t, "node-b"); !slices.Contains(got, "b") || !slices.Contains(got, "both") {
		t.Fatalf("node-b lost its tasks: %v", got)
	}
	if got := f.taskStatus(t, "a"); got != model.TaskCancelled {
		t.Fatalf("a is %s", got)
	}
	// Lifting what is not on decides nothing.
	f.queue(t, "later", "node-a")
	out = f.cutoffCall(t, http.MethodDelete, nodeAOff)
	wantCount(t, "cancelled", out.Cancelled, 0)
	if got := f.poll(t, "node-a"); !slices.Contains(got, "later") {
		t.Fatalf("a task queued after the lift: %v", got)
	}
}

func TestFleetAndNodeSwitchTogether(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.queue(t, "a", "node-a")
	f.queue(t, "b", "node-b")
	f.cutoffCall(t, http.MethodPost, nodeAOn)
	f.cutoffCall(t, http.MethodPost, fleetOn)
	out := f.cutoffCall(t, http.MethodDelete, fleetOffKeep)
	wantCount(t, "released", out.Released, 1)
	if f.taskStatus(t, "a") != model.TaskQueued || len(f.poll(t, "node-a")) != 0 {
		t.Fatal("node-a's task does not wait behind its own switch")
	}
	f.cutoffCall(t, http.MethodPost, fleetOn)
	out = f.cutoffCall(t, http.MethodDelete, fleetOff)
	wantCount(t, "cancelled", out.Cancelled, 2)
	// The node's switch under the fleet's releases nothing.
	f.queue(t, "a2", "node-a")
	f.cutoffCall(t, http.MethodPost, fleetOn)
	out = f.cutoffCall(t, http.MethodDelete, nodeAOffKeep)
	wantCount(t, "released", out.Released, 0)
}

func TestATaskThatRunsIsNotCancelledByALift(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.queue(t, "running", "node-a", "node-b")
	if got := f.poll(t, "node-a"); len(got) != 1 {
		t.Fatal("not leased")
	}
	f.cutoffCall(t, http.MethodPost, fleetOn)
	out := f.cutoffCall(t, http.MethodDelete, fleetOff)
	wantCount(t, "cancelled", out.Cancelled, 1)
	if got := f.taskStatus(t, "running"); got != model.TaskLeased {
		t.Fatalf("the run on node-a was given up: %s", got)
	}
	if got := f.poll(t, "node-b"); len(got) != 0 {
		t.Fatalf("node-b got %v", got)
	}
}

// The file and the start option end without a request; what waited behind them
// does not run either.
func TestRemovingTheFileCancelsWhatWaited(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.srv.cutoff.Close() // the test looks at the file itself
	if err := os.WriteFile(f.file, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.startCutoff(false)
	f.queue(t, "a", "node-a")
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	f.srv.cutoff.CheckFile(time.Now())
	if got := f.poll(t, "node-a"); len(got) != 0 {
		t.Fatalf("ran after the file was removed: %v", got)
	}
	// The same when the server was not running while the file went.
	f.queue(t, "b", "node-a")
	if err := f.st.SetCutoffOutside(true); err != nil {
		t.Fatal(err)
	}
	f.srv.startCutoff(false)
	if got := f.poll(t, "node-a"); len(got) != 0 {
		t.Fatalf("ran after a start without the file: %v", got)
	}
	f.queue(t, "c", "node-a")
	f.srv.startCutoff(false)
	if got := f.poll(t, "node-a"); !slices.Contains(got, "c") {
		t.Fatal("an ordinary start cancels tasks")
	}
}

func TestOnlyTheFirstSwitchOnIsAnnounced(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.cutoffCall(t, http.MethodPost, fleetOn)
	f.cutoffCall(t, http.MethodPost, fleetOn)
	f.cutoffCall(t, http.MethodDelete, fleetOff)
	want := []string{eventCutoffOn + " Orders stopped: the fleet", eventCutoffOff + " Orders allowed again: the fleet"}
	if !slices.Equal(f.events, want) {
		t.Fatalf("messages %q", f.events)
	}
}

func TestAPollThatWaitedGetsNothingOnceOrdersStop(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.queue(t, "a", "node-a")
	waiter := make(chan struct{}, 1)
	f.srv.subscriptionGraphWriteWaiter = waiter
	graph := f.srv.subscriptionGraphAuthorityFor(vpnCorePluginID)
	graph.mu.Lock()
	var wg sync.WaitGroup
	var got []string
	wg.Go(func() { got = f.poll(t, "node-a") })
	<-waiter
	if _, err := f.srv.cutoff.Engage("", switchForTest()); err != nil {
		t.Fatal(err)
	}
	graph.mu.Unlock()
	wg.Wait()
	if len(got) != 0 || f.taskStatus(t, "a") != model.TaskQueued {
		t.Fatalf("leased %v", got)
	}
}

func TestNoTerminalInputOnceOrdersStop(t *testing.T) {
	// The clock is read between the check and the creation of the session, so
	// that is where this one stops the orders.
	var srv atomic.Pointer[Server]
	now := func() time.Time {
		pc := make([]uintptr, 1)
		if runtime.Callers(2, pc) == 1 && strings.HasSuffix(runtime.FuncForPC(pc[0]).Name(), "handleTerminalSessions") {
			_, _ = srv.Load().cutoff.Engage("", switchForTest())
		}
		return time.Now().UTC()
	}
	f := newCutoffFixture(t, Options{Now: now})
	srv.Store(f.srv)
	f.want(t, f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`), http.StatusConflict, apiErrorCutoffActive)
	for _, session := range f.srv.terminalBroker.list(time.Now()) {
		if !terminalClosedStatus(session.Status) {
			t.Fatalf("left open: %+v", session)
		}
	}
	admin, _ := f.st.UserByUsername("admin")
	session, err := f.srv.terminalBroker.create("node-a", admin.ID, "", "", 0, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.want(t, f.call(t, http.MethodPost, "/api/terminal/sessions/"+session.ID+"/input", `{"data":"id\n"}`), http.StatusConflict, apiErrorCutoffActive)
	if _, err := f.srv.terminalBroker.addInput(session.ID, "data", "id\n", 0, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Session model.TerminalSession `json:"session"`
		Inputs  []model.TerminalInput `json:"inputs"`
	}
	f.agentGet(t, "/api/agent/terminal/sessions/"+session.ID+"/inputs", "node-a", &out)
	if out.Session.Status != model.TerminalClosed || slices.ContainsFunc(out.Inputs, func(in model.TerminalInput) bool { return in.Kind == "data" }) {
		t.Fatalf("the agent got %+v", out)
	}
}

func TestDisablingANodeClosesItsTerminals(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	var session model.TerminalSession
	decodeOK(t, f.call(t, http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`), "open", &session)
	f.want(t, f.call(t, http.MethodPost, "/api/nodes/disable", `{"node_id":"node-a","disabled":true}`), http.StatusOK, "")
	if got, _ := f.srv.terminalBroker.get(session.ID, time.Now()); !terminalClosedStatus(got.Status) {
		t.Fatalf("still %s", got.Status)
	}
}

func TestFleetCutoffFreezesWhatNodesWereTold(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	bearer := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"nodes","scopes":["node:admin"],"ttl_hours":1}`)
	wild := mustCreateToken(t, f.handler, f.cookies, f.csrf, `{"name":"wild","scopes":["node:*"],"ttl_hours":1}`)
	f.want(t, f.call(t, http.MethodPost, "/api/monitors", `{"name":"m","type":"tcp","target":"192.0.2.1:443","interval_sec":60,"enabled":true,"node_ids":["node-a"]}`), http.StatusOK, "")
	mon := f.st.Monitors()[0]
	f.cutoffCall(t, http.MethodPost, fleetOn)
	for _, token := range []string{bearer.Token, wild.Token} {
		f.want(t, bearerFrom(t, f.handler, http.MethodGet, "/api/nodes", "", token, "192.0.2.10"), http.StatusForbidden, apiErrorCutoffActive)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/nodes/ip-config", `{"node_id":"node-a","mode":"resolver","resolvers":["https://ip.example"]}`},
		{http.MethodPost, "/api/nodes/ip-config", `{"node_id":"node-a","mode":"static","static_ipv4":"8.8.8.8"}`},
		{http.MethodPost, "/api/nodes/ip-config", `{"node_id":"node-a","mode":""}`},
		{http.MethodPost, "/api/monitors", `{"name":"n","type":"tcp","target":"192.0.2.2:443","enabled":true,"assign_all":true}`},
		{http.MethodPost, "/api/monitors/update", `{"id":"` + mon.ID + `","enabled":false}`},
		{http.MethodPost, "/api/monitors/delete", `{"id":"` + mon.ID + `"}`},
		{http.MethodPut, "/api/monitors/latency", `{"enabled":true}`},
		{http.MethodPost, "/api/monitors/definitions", `{"name":"d"}`},
		{http.MethodPost, "/api/monitors/definitions/update", `{"id":"d"}`},
		{http.MethodPost, "/api/monitors/definitions/delete", `{"id":"d"}`},
		{http.MethodPost, "/api/monitors/definitions/forget", `{"id":"d"}`},
		{http.MethodPost, "/api/nodes/beacon/rotate", `{"node_id":"node-a"}`},
	} {
		f.want(t, f.call(t, c.method, c.path, c.body), http.StatusConflict, apiErrorCutoffActive)
	}
	f.want(t, f.call(t, http.MethodGet, "/api/monitors", ""), http.StatusOK, "")
	if _, ok := f.st.Monitor(mon.ID); !ok || len(f.st.Monitors()) != 1 {
		t.Fatal("the checks changed")
	}
}

func switchForTest() cutoff.Switch {
	return cutoff.Switch{Source: cutoff.SourceAPI, Reason: "test", At: time.Now()}
}

// Whatever keeps the waiting tasks from being cancelled keeps the switch on.
func TestTheSwitchStaysOnUntilWhatWaitedIsCancelled(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.srv.cutoff.Close() // the test looks at the file itself
	dir := filepath.Dir(f.file)
	if err := os.WriteFile(f.file, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.cutoff.CheckFile(time.Now())
	f.queue(t, "a", "node-a")
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	setWritable := func(on bool) {
		mode := os.FileMode(0o500)
		if on {
			mode = 0o700
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { setWritable(true) })
	stays := func(when string) {
		t.Helper()
		if !f.srv.workCutOff("node-a") {
			t.Fatalf("%s: the switch went off", when)
		}
		if leased, err := f.st.LeaseTasks("node-a", 3); err != nil || len(leased) != 0 {
			t.Fatalf("%s: leased %v %v", when, leased, err)
		}
	}
	setWritable(false)
	f.srv.cutoff.CheckFile(time.Now())
	stays("after the file went")
	setWritable(true)
	f.srv.cutoff.CheckFile(time.Now())
	if f.srv.workCutOff("node-a") || f.taskStatus(t, "a") != model.TaskCancelled {
		t.Fatal("the next look did not finish it")
	}

	// The same when the file went while the server was stopped.
	f.queue(t, "b", "node-a")
	if err := f.st.SetCutoffOutside(true); err != nil {
		t.Fatal(err)
	}
	setWritable(false)
	f.srv.startCutoff(false)
	stays("after the start")
	setWritable(true)
	f.srv.cutoff.CheckFile(time.Now())
	if f.srv.workCutOff("node-a") || f.taskStatus(t, "b") != model.TaskCancelled {
		t.Fatal("the next look did not finish the start")
	}
}

func TestTurningOnASwitchThatIsOnEndsSessionsOnlyWithAGrant(t *testing.T) {
	for _, held := range []string{"request", "file"} {
		t.Run(held, func(t *testing.T) {
			f := newCutoffFixture(t, Options{})
			enableAdminTOTP(t, f.st)
			grant := adminStepUp(t, f.srv, f.st, f.cookies[0].Value)
			if held == "file" {
				if err := os.WriteFile(f.file, []byte("test"), 0o600); err != nil {
					t.Fatal(err)
				}
				f.srv.cutoff.CheckFile(time.Now())
			} else {
				f.cutoffCall(t, http.MethodPost, fleetOn)
			}
			admin, _ := f.st.UserByUsername("admin")
			if err := f.st.PutSession(auth.Session{ID: "other", ActorID: admin.ID, CSRFToken: "c", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			for _, body := range []string{fleetOn, `{"scope":"fleet","step_up_grant":"made-up"}`} {
				f.cutoffCall(t, http.MethodPost, body)
				if _, ok := f.st.Session("other"); !ok {
					t.Fatalf("%s ended a session", body)
				}
			}
			if _, stored := f.st.CutoffFleet(); stored != (held == "request") {
				t.Fatalf("stored switch %t", stored)
			}
			f.cutoffCall(t, http.MethodPost, `{"scope":"fleet","step_up_grant":"`+grant+`"}`)
			if _, ok := f.st.Session("other"); ok {
				t.Fatal("a grant ended no session")
			}
			f.want(t, f.call(t, http.MethodGet, "/api/me", ""), http.StatusOK, "")
		})
	}
}
