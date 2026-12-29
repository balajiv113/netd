//go:build unix

package netd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// Everything that users see on pkg.go.dev says what it is.
func TestEverythingIsDocumented(t *testing.T) {
	for _, file := range []string{"netd.go", "mac.go", "vz_other.go", "vz_darwin.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		want := func(name string, docs ...*ast.CommentGroup) {
			for _, d := range docs {
				if strings.TrimSpace(d.Text()) != "" {
					return
				}
			}
			if ast.IsExported(name) {
				t.Errorf("%s: %s has no comment", file, name)
			}
		}
		for _, d := range f.Decls {
			if d, ok := d.(*ast.FuncDecl); ok {
				if d.Recv != nil {
					on := d.Recv.List[0].Type
					if p, ok := on.(*ast.StarExpr); ok {
						on = p.X
					}
					if !ast.IsExported(on.(*ast.Ident).Name) {
						continue
					}
				}
				want(d.Name.Name, d.Doc)
				continue
			}
			d := d.(*ast.GenDecl)
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for _, n := range s.Names {
						want(n.Name, s.Doc, d.Doc)
					}
				case *ast.TypeSpec:
					want(s.Name.Name, s.Doc, d.Doc)
					fields, ok := s.Type.(*ast.StructType)
					if !ok || !s.Name.IsExported() {
						continue
					}
					for _, l := range fields.Fields.List {
						for _, n := range l.Names {
							want(n.Name, l.Doc)
						}
					}
				}
			}
		}
	}
}
