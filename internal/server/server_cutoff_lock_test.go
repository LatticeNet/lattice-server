package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// lockTestLimit is far above what the requests below take, and far below the
// limit of the test binary.
const lockTestLimit = 30 * time.Second

// within fails the test with every goroutine's stack when work does not return.
// work runs beside the test, so it must not call t.Fatal.
func within(t *testing.T, limit time.Duration, what string, work func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); work() }()
	select {
	case <-done:
	case <-time.After(limit):
		stacks := make([]byte, 1<<20)
		t.Fatalf("%s did not return in %s\n%s", what, limit, stacks[:runtime.Stack(stacks, true)])
	}
}

// raw sends a request and returns the status. It is safe beside the test.
func (f *cutoffFixture) raw(method, path, body, bearer string) int {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		req.Header.Set("X-Lattice-CSRF", f.csrf)
		for _, c := range f.cookies {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec.Code
}

// Every way to turn a switch returns on its own, with tasks that wait for the
// store to look at.
func TestEveryTurnOfASwitchReturns(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.queue(t, "a", "node-a")
	f.queue(t, "b", "node-b")
	for _, step := range []struct{ method, body string }{
		{http.MethodPost, nodeAOn}, {http.MethodPost, fleetOn}, {http.MethodGet, ""},
		{http.MethodDelete, fleetOffKeep}, {http.MethodDelete, nodeAOffKeep},
		{http.MethodPost, nodeAOn}, {http.MethodPost, fleetOn},
		{http.MethodDelete, nodeAOff}, {http.MethodDelete, fleetOff}, {http.MethodGet, ""},
	} {
		status := 0
		within(t, lockTestLimit, step.method+" "+step.body, func() { status = f.raw(step.method, "/api/security/cutoff", step.body, "") })
		if status != http.StatusOK {
			t.Fatalf("%s %s: %d", step.method, step.body, status)
		}
	}
}

// The switches turn while nodes poll, tasks are queued and terminals open: the
// store, the switch, the task lease and the terminals each have a lock, and no
// two requests may wait for each other's.
func TestSwitchesTurnUnderLoad(t *testing.T) {
	f := newCutoffFixture(t, Options{})
	f.srv.cutoff.Close() // a lane looks at the file itself
	f.srv.emitNotifyTyped = func(string, string, string) {}
	admin, _ := f.st.UserByUsername("admin")
	const rounds = 25
	lanes := map[string]func(int){
		"fleet": func(i int) {
			f.raw(http.MethodPost, "/api/security/cutoff", fleetOn, "")
			f.raw(http.MethodDelete, "/api/security/cutoff", []string{fleetOff, fleetOffKeep}[i%2], "")
		},
		"node": func(i int) {
			f.raw(http.MethodPost, "/api/security/cutoff", nodeAOn, "")
			f.raw(http.MethodDelete, "/api/security/cutoff", []string{nodeAOffKeep, nodeAOff}[i%2], "")
		},
		"file": func(int) {
			_ = os.WriteFile(f.file, []byte("test"), 0o600)
			f.srv.cutoff.CheckFile(time.Now())
			_ = os.Remove(f.file)
			f.srv.cutoff.CheckFile(time.Now())
		},
		"view":  func(int) { f.raw(http.MethodGet, "/api/security/cutoff", "", "") },
		"tasks": func(int) { f.raw(http.MethodPost, "/api/tasks", `{"targets":["node-a","node-b"],"script":"true"}`, "") },
		"terminal": func(int) {
			f.raw(http.MethodPost, "/api/terminal/sessions", `{"node_id":"node-a"}`, "")
			if s, err := f.srv.terminalBroker.create("node-a", admin.ID, "", "", 0, 0, time.Now()); err == nil {
				f.raw(http.MethodPost, "/api/terminal/sessions/"+s.ID+"/input", `{"data":"id\n"}`, "")
				f.raw(http.MethodGet, "/api/agent/terminal/sessions/"+s.ID+"/inputs?node_id=node-a", "", f.tokens["node-a"])
				f.srv.terminalBroker.markClosed(s.ID, model.TerminalClosed, "", time.Now())
			}
		},
	}
	for _, nodeID := range []string{"node-a", "node-b"} {
		lanes["poll "+nodeID] = func(int) { f.raw(http.MethodGet, "/api/agent/tasks?node_id="+nodeID, "", f.tokens[nodeID]) }
	}
	within(t, 2*lockTestLimit, "the switches under load", func() {
		var wg sync.WaitGroup
		for _, lane := range lanes {
			wg.Go(func() {
				for i := range rounds {
					lane(i)
				}
			})
		}
		wg.Wait()
	})
}
