package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// orderRoute is what a route asks of its caller and of the switches.
type orderRoute struct {
	// grant is the gate a session with a second factor passes: order, factor,
	// reveal, or none.
	grant string
	// cutoff says that the handler looks at the switches.
	cutoff bool
	note   string
}

// orderRoutes holds every route that queues work for a node or opens a
// terminal, and the ones that hand out access or change what a node is told. A
// route that queues work and is not here fails TestEveryOrderRouteIsListed.
var orderRoutes = map[string]orderRoute{
	"/api/tasks":                                {"order", true, "create"},
	"/api/tasks/rerun":                          {"order", true, ""},
	"/api/tasks/rerun-node":                     {"order", true, "alias of rerun"},
	"/api/terminal/sessions":                    {"order", true, "also looked at after opening and at each input"},
	"/api/network/approvals/approve":            {"order", true, "with queue_apply; mirror and beacon plans always"},
	"/api/proxy/managed/add":                    {"order", true, ""},
	"/api/proxy/managed/users":                  {"order", true, ""},
	"/api/proxy/managed/conncheck":              {"order", true, ""},
	"/api/proxy/managed/delete":                 {"reveal", true, "one-minute grant"},
	"/api/proxy/managed/probe":                  {"none", true, "fixed script that only reads"},
	"/api/agent/task-result":                    {"none", true, "the server's own probe after a node's result"},
	"/api/tokens":                               {"order", false, "create; under a fleet switch root-scope tokens are refused"},
	"/api/users":                                {"order", false, "create"},
	"/api/users/update":                         {"order", false, ""},
	"/api/users/delete":                         {"order", false, ""},
	"/api/nodes/enroll-token":                   {"order", false, "session only while the fleet switch is on"},
	"/api/nodes/rotate-token":                   {"order", false, "session only while the fleet switch is on"},
	"/api/nodes/ip-config":                      {"order", true, "grant for script mode; frozen by the switch in every mode"},
	"/api/nodes/beacon/rotate":                  {"none", true, "frozen by the switch"},
	"/api/nodes/reconfigure-command":            {"none", false, "text for the operator, without a token; not for automation tokens"},
	"/api/services/trial":                       {"none", true, "files a plan; approving it is the order"},
	"/api/services/promote":                     {"none", true, "files a plan; approving it is the order"},
	"/api/services/revert":                      {"none", true, "files a plan; approving it is the order"},
	"/api/services/publish":                     {"none", true, "files a plan; approving it is the order"},
	"/api/monitors":                             {"none", true, "frozen by the fleet switch"},
	"/api/monitors/update":                      {"none", true, "frozen by the fleet switch"},
	"/api/monitors/delete":                      {"none", true, "frozen by the fleet switch"},
	"/api/monitors/latency":                     {"none", true, "frozen by the fleet switch"},
	"/api/monitors/definitions":                 {"none", true, "frozen by the fleet switch"},
	"/api/monitors/definitions/update":          {"none", true, "frozen by the fleet switch"},
	"/api/monitors/definitions/delete":          {"none", true, "frozen by the fleet switch"},
	"/api/monitors/definitions/forget":          {"none", true, "frozen by the fleet switch"},
	"/api/2fa/totp/enroll":                      {"factor", false, "none for the first factor"},
	"/api/2fa/totp/activate":                    {"factor", false, "none for the first factor"},
	"/api/2fa/totp/disable":                     {"none", false, "takes its own code"},
	"/api/security/webauthn/register/begin":     {"factor", false, "none for the first factor"},
	"/api/security/webauthn/register/finish":    {"factor", false, "none for the first factor"},
	"/api/security/webauthn/credentials/delete": {"factor", false, ""},
	"/api/security/cutoff":                      {"order", false, "is the switch; grant for DELETE"},
}

// storeCallsOnTasks are the store calls that write a task. queues says that the
// call adds one a node can be handed.
var storeCallsOnTasks = map[string]bool{
	"CreateTask": true, "ApplyBeaconApproval": true, "ApproveLineChain": true, "ApproveNetGuard": true,
	"AddTaskResultWithContext": false, "CompleteNetGuardTaskResult": false, "completeLineChainTaskResultLocked": false,
	"CancelTask": false, "CancelWaitingTasks": false, "leaseTaskDeliveries": false, "rejectLineChainApprovalLocked": false,
	"RekeyNode": false, "buildNodeCascadeLocked": false,
}

var orderGates = map[string]string{
	"order": "Server.requireOrderStepUp", "factor": "Server.requireFactorStepUp", "reveal": "Server.requireStepUpGrant",
}

// callGraph is what each function of the package names, read from its source:
// functions as "name", methods as "Type.name" and calls on a field as
// "field.name". A call through an interface is not followed.
type callGraph struct {
	names  map[string]map[string]bool
	routes map[string]map[string]bool
}

func (g callGraph) reaches(from map[string]bool, target func(string) bool) bool {
	seen := map[string]bool{}
	var walk func(map[string]bool) bool
	walk = func(names map[string]bool) bool {
		for name := range names {
			// An auto-approve rule is a start setting of the server; what it
			// approves is not the caller's order.
			if seen[name] || name == "Server.evaluateApprovalAutoRules" {
				continue
			}
			seen[name] = true
			if target(name) || walk(g.names[name]) {
				return true
			}
		}
		return false
	}
	return walk(from)
}

func namesIn(n ast.Node, typ, recv string, into map[string]bool) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			namesIn(n.Value, typ, recv, into)
			return false
		case *ast.SelectorExpr:
			switch x := n.X.(type) {
			case *ast.Ident:
				if x.Name == recv {
					into[typ+"."+n.Sel.Name] = true
				} else if x.Name == "s" || x.Name == "srv" {
					into["Server."+n.Sel.Name] = true
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "server" || x.Sel.Name == "srv" {
					into["Server."+n.Sel.Name] = true
				} else {
					into[x.Sel.Name+"."+n.Sel.Name] = true
				}
			}
			namesIn(n.X, typ, recv, into)
			return false
		case *ast.Ident:
			into[n.Name] = true
		}
		return true
	})
}

func eachFunc(t *testing.T, dir string, visit func(fset *token.FileSet, fn *ast.FuncDecl)) {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				visit(fset, fn)
			}
		}
	}
}

func readCallGraph(t *testing.T) callGraph {
	g := callGraph{names: map[string]map[string]bool{}, routes: map[string]map[string]bool{}}
	eachFunc(t, ".", func(fset *token.FileSet, fn *ast.FuncDecl) {
		typ, recv, key := "", "", fn.Name.Name
		if fn.Recv != nil {
			e := fn.Recv.List[0].Type
			if p, ok := e.(*ast.StarExpr); ok {
				e = p.X
			}
			if id, ok := e.(*ast.Ident); ok {
				typ = id.Name
			}
			if n := fn.Recv.List[0].Names; len(n) > 0 {
				recv = n[0].Name
			}
			key = typ + "." + key
		}
		g.names[key] = map[string]bool{}
		namesIn(fn.Body, typ, recv, g.names[key])
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HandleFunc" || sel.Sel.Name == "Handle") {
				path := fset.Position(call.Pos()).String()
				if lit, ok := call.Args[0].(*ast.BasicLit); ok {
					path = strings.Trim(lit.Value, `"`)
				}
				g.routes[path] = map[string]bool{}
				namesIn(call.Args[1], typ, recv, g.routes[path])
			}
			return true
		})
	})
	return g
}

func TestEveryOrderRouteIsListed(t *testing.T) {
	seen := map[string]bool{}
	eachFunc(t, "../store", func(_ *token.FileSet, fn *ast.FuncDecl) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, left := range assign.Lhs {
				if ix, ok := left.(*ast.IndexExpr); ok {
					if sel, ok := ix.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Tasks" {
						seen[fn.Name.Name] = true
					}
				}
			}
			return true
		})
	})
	if got, want := slices.Sorted(maps.Keys(seen)), slices.Sorted(maps.Keys(storeCallsOnTasks)); !slices.Equal(got, want) {
		t.Fatalf("store calls that write a task:\n%v\nlisted:\n%v", got, want)
	}

	g := readCallGraph(t)
	if len(g.routes) < 200 {
		t.Fatalf("only %d routes found", len(g.routes))
	}
	queues := func(name string) bool {
		call, ok := strings.CutPrefix(name, "store.")
		return ok && storeCallsOnTasks[call] || name == "terminalBroker.create"
	}
	queueing := 0
	for path, names := range g.routes {
		if g.reaches(names, queues) {
			queueing++
			if _, ok := orderRoutes[path]; !ok {
				t.Errorf("%s queues work for a node and is not in orderRoutes", path)
			}
		}
	}
	if queueing < 10 {
		t.Errorf("only %d routes queue work: the call graph lost its way", queueing)
	}

	var table strings.Builder
	for _, path := range slices.Sorted(maps.Keys(orderRoutes)) {
		want, names := orderRoutes[path], g.routes[path]
		if names == nil {
			t.Errorf("%s is listed and not a route", path)
			continue
		}
		is := func(target string) func(string) bool { return func(name string) bool { return name == target } }
		if gate, ok := orderGates[want.grant]; ok && !g.reaches(names, is(gate)) {
			t.Errorf("%s does not ask for its %s grant", path, want.grant)
		}
		if want.grant == "none" {
			for grant, gate := range orderGates {
				if g.reaches(names, is(gate)) {
					t.Errorf("%s asks for an %s grant and is listed without one", path, grant)
				}
			}
		}
		if got := g.reaches(names, is("Server.workCutOff")); got != want.cutoff {
			t.Errorf("%s looks at the switches: %t, listed %t", path, got, want.cutoff)
		}
		if !g.reaches(names, func(name string) bool {
			return name == "Server.recordPrincipalAudit" || name == "Server.recordRequestAudit"
		}) {
			t.Errorf("%s writes no audit record with the source address", path)
		}
		fmt.Fprintf(&table, "| %s | %s | %t | %s |\n", path, want.grant, want.cutoff, want.note)
	}
	t.Logf("%d routes queue work\n| Route | Grant | Switches | Note |\n|---|---|---|---|\n%s", queueing, table.String())
}
