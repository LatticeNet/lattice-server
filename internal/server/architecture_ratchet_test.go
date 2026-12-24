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
	maxServerGoLines    = 11080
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

// Domain isolation lint (Design 34): only dedicated registration files in
// internal/server may import packages under internal/domains/*. This prevents
// domain handlers from creeping back into core server files.
func TestDomainImportBoundary(t *testing.T) {
	allowedImporters := map[string]bool{
		"server_attention.go":       true,
		"server_names.go":           true,
		"server_network_plugins.go": true,
		"server_placement.go":       true,
		"server_service_deploy.go":  true,
		"server_service_page.go":    true,
		"server_service_publish.go": true,
		"server_services.go":        true,
		"server_sovereign_v3.go":    true,
		"server_vpncore.go":         true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse imports %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(path, "/internal/domains/") && !allowedImporters[name] {
				t.Fatalf("%s imports domain package %q; only registration bridge files may import internal/domains/*", name, path)
			}
		}
	}
}
