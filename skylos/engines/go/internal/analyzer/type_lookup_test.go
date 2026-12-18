package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"
)

// Generated encoders assign the same few names hundreds of times, each value
// built from those names.
func TestTypesOfNamesAssignedManyTimes(t *testing.T) {
	source := "package p\n\nfunc f() {\n\ta, b, c := g(), g(), g()\n" +
		strings.Repeat("\ta = b + c\n\tb = c + a\n\tc = a + b\n", 200) +
		"\ts := a + \"x\"\n\t_ = s\n}\n"
	file, err := parser.ParseFile(token.NewFileSet(), "p.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	scope := &funcTaint{defs: collectDefs(file.Decls[0].(*ast.FuncDecl).Body)}
	done := make(chan [2]typeRef, 1)
	go func() {
		a := &Analyzer{}
		done <- [2]typeRef{a.resolveType(ast.NewIdent("a"), scope, 0), a.resolveType(ast.NewIdent("s"), scope, 0)}
	}()
	select {
	case got := <-done:
		if got[0].known() || got[1] != builtinString {
			t.Errorf("types of a and s = %+v, want unknown and string", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("resolving a name follows every chain of its assignments")
	}
}
