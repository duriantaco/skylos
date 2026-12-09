package vta

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"
)

func checkTestPkg(t *testing.T, pkgPath, src string, isMain bool) (*token.FileSet, PackageInput) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	info := &types.Info{
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Types:      map[ast.Expr]types.TypeAndValue{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Implicits:  map[ast.Node]types.Object{},
	}
	conf := types.Config{Importer: importer.Default()}
	pkg, err := conf.Check(pkgPath, fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatalf("typecheck: %v", err)
	}
	return fset, PackageInput{
		Pkg:       pkg,
		Info:      info,
		Files:     []*ast.File{file},
		FilePaths: map[*ast.File]string{file: "main.go"},
		PkgDir:    ".",
		IsMain:    isMain,
	}
}

func TestVTAInterfaceDispatchPrecision(t *testing.T) {
	src := `package main

type runner interface {
	run() int
}

type liveImpl struct{}
func (liveImpl) run() int { return 1 }

type deadImpl struct{}
func (deadImpl) run() int { return 2 }

type holder struct {
	r runner
}

func makeRunner() runner {
	return liveImpl{}
}

func main() {
	// deadImpl is allocated, never converted to runner
	d := &deadImpl{}
	_ = d
	h := holder{r: makeRunner()}
	_ = h.r.run()
}
`
	fset, inp := checkTestPkg(t, "example.com/app", src, true)
	g := Build(fset, []PackageInput{inp})

	edges := g.Edges["example.com/app.main"]
	if !edges["example.com/app.liveImpl.run"] {
		t.Fatalf("expected liveImpl.run edge from main, got %v", edges)
	}
	if edges["example.com/app.deadImpl.run"] {
		t.Fatalf("expected deadImpl.run NOT reachable from main, got %v", edges)
	}
}

func TestVTAFuncValueAndStdlibEscape(t *testing.T) {
	src := `package main

import "fmt"

type customStr struct{}
func (customStr) String() string { return "ok" }

func usedCb(x int) int { return x + 1 }
func unusedCb(x int) int { return x + 2 }

func main() {
	var fn func(int) int
	fn = usedCb
	_ = fn(42)
	_ = fmt.Sprint(customStr{})
}
`
	fset, inp := checkTestPkg(t, "example.com/app", src, true)
	g := Build(fset, []PackageInput{inp})

	edges := g.Edges["example.com/app.main"]
	if !edges["example.com/app.usedCb"] {
		t.Fatalf("expected usedCb edge from main, got %v", edges)
	}
	if edges["example.com/app.unusedCb"] {
		t.Fatalf("unexpected unusedCb edge from main: %v", edges)
	}
	if !g.EscapedMethods["example.com/app.customStr.String"] {
		t.Fatalf("expected customStr.String to escape via fmt.Sprint, got %v", g.EscapedMethods)
	}
}

func TestVTAPublicLibraryTopConservative(t *testing.T) {
	src := `package mylib

type Handler interface {
	Handle()
}

type ImplA struct{}
func (*ImplA) Handle() {}

func Dispatch(h Handler) {
	h.Handle()
}
`
	fset, inp := checkTestPkg(t, "example.com/mylib", src, false)
	g := Build(fset, []PackageInput{inp})

	edges := g.Edges["example.com/mylib.Dispatch"]
	if !edges["example.com/mylib.ImplA.Handle"] {
		t.Fatalf("expected conservative TOP resolution for public library param, got %v", edges)
	}
}
