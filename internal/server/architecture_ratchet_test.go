package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// Architecture ratchet (Design 34): server.go, the Server struct, and Handler
// route wiring are frozen from further bloat. New features register from their
// own internal/<domain> packages (see internal/graph) rather than adding new
// fields or handler methods to server.go.
//
// Update these ceilings ONLY downward when refactoring removes lines or fields.
const (
	maxServerGoLines    = 11240
	maxServerStructSize = 170
)

func TestServerMonolithRatchet(t *testing.T) {
	raw, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	lines := strings.Count(string(raw), "\n") + 1
	if lines > maxServerGoLines {
		t.Fatalf("server.go grew to %d lines (ratchet ceiling %d): register new subsystems in their own internal/<domain> package instead of expanding server.go", lines, maxServerGoLines)
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", raw, 0)
	if err != nil {
		t.Fatalf("parse server.go: %v", err)
	}
	var fields int
	found := false
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Server" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			found = true
			for _, f := range st.Fields.List {
				if len(f.Names) == 0 {
					fields++
				} else {
					fields += len(f.Names)
				}
			}
		}
	}
	if !found {
		t.Fatal("type Server struct not found in server.go")
	}
	if fields > maxServerStructSize {
		t.Fatalf("Server struct grew to %d fields (ratchet ceiling %d): extract state into domain packages instead of adding fields to Server", fields, maxServerStructSize)
	}
}
