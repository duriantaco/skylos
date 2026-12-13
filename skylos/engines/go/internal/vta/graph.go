package vta

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
)

// PackageInput describes one type-checked Go package admitted to VTA.
type PackageInput struct {
	Pkg       *types.Package
	Info      *types.Info
	Files     []*ast.File
	FilePaths map[*ast.File]string
	PkgDir    string
	IsMain    bool
	IsTestPkg bool
}

// CallSite records a source location where an external or dependency symbol is called.
type CallSite struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Graph holds the Variable Type Analysis call graph and escape facts across
// a set of type-checked Go packages.
type Graph struct {
	// Incomplete indicates that dynamic call targets could not all be resolved.
	// Its absence is required before treating a missing edge as negative proof.
	Incomplete bool
	// CallTargets maps each resolved call expression to canonical callee keys
	// ("pkgPath.Func" or "pkgPath.Recv.Method").
	CallTargets map[*ast.CallExpr][]string
	// MethodExprTargets need an explicit receiver in argument zero.
	MethodExprTargets map[*ast.CallExpr]map[string]bool
	// CallLitTargets maps call expressions that invoke concrete function literals.
	CallLitTargets map[*ast.CallExpr][]*ast.FuncLit
	// ResolvedCalls marks every dynamic interface/func call inspected by VTA
	// whose target set is precisely known (not TOP / not opaque).
	ResolvedCalls map[*ast.CallExpr]bool
	// TopCalls marks call expressions whose dynamic receiver/callee reached TOP
	// (unknown external input, reflect/unsafe, or public library interface param).
	TopCalls map[*ast.CallExpr]bool
	// Edges maps canonical caller key -> set of canonical callee keys.
	Edges map[string]map[string]bool
	// InitEdges maps package import path -> set of canonical callee keys invoked
	// during package-level var initialization.
	InitEdges map[string]map[string]bool
	// EscapedMethods marks canonical method keys on concrete types that escape
	// to external/stdlib interfaces or public exported interface returns/globals.
	EscapedMethods map[string]bool
	// ExternalCalls maps canonical caller key -> "pkgPath.Symbol" -> call sites.
	ExternalCalls map[string]map[string][]CallSite
	// InitExternal maps package import path -> "pkgPath.Symbol" -> call sites.
	InitExternal map[string]map[string][]CallSite
	// FuncDecls maps canonical function/method key -> AST declaration (when in-module).
	FuncDecls map[string]*ast.FuncDecl
	// FuncPkgDirs maps canonical function/method key -> package directory key.
	FuncPkgDirs map[string]string
	// FuncObjects maps canonical function/method key -> representative *types.Func.
	FuncObjects map[string]*types.Func
}

func newGraph() *Graph {
	return &Graph{
		CallTargets:       map[*ast.CallExpr][]string{},
		MethodExprTargets: map[*ast.CallExpr]map[string]bool{},
		CallLitTargets:    map[*ast.CallExpr][]*ast.FuncLit{},
		ResolvedCalls:     map[*ast.CallExpr]bool{},
		TopCalls:          map[*ast.CallExpr]bool{},
		Edges:             map[string]map[string]bool{},
		InitEdges:         map[string]map[string]bool{},
		EscapedMethods:    map[string]bool{},
		ExternalCalls:     map[string]map[string][]CallSite{},
		InitExternal:      map[string]map[string][]CallSite{},
		FuncDecls:         map[string]*ast.FuncDecl{},
		FuncPkgDirs:       map[string]string{},
		FuncObjects:       map[string]*types.Func{},
	}
}

// FuncKey returns a package-path-qualified canonical identifier for a *types.Func
// so symbols unify across separately type-checked packages.
func FuncKey(fn *types.Func) string {
	if fn == nil {
		return ""
	}
	fn = fn.Origin()
	pkgPath := ""
	if fn.Pkg() != nil {
		pkgPath = fn.Pkg().Path()
	}
	sig, ok := fn.Type().(*types.Signature)
	if ok && sig.Recv() != nil {
		recvName := namedTypeBaseName(sig.Recv().Type())
		if recvName != "" {
			if pkgPath != "" {
				return pkgPath + "." + recvName + "." + fn.Name()
			}
			return recvName + "." + fn.Name()
		}
	}
	if pkgPath != "" {
		return pkgPath + "." + fn.Name()
	}
	return fn.Name()
}

// TypeKey returns a canonical string key for a concrete (non-interface) Go type.
func TypeKey(t types.Type) string {
	if t == nil {
		return ""
	}
	switch u := t.(type) {
	case *types.Pointer:
		inner := TypeKey(u.Elem())
		if inner == "" {
			return ""
		}
		return "*" + inner
	case *types.Named:
		obj := u.Obj()
		if obj == nil {
			return ""
		}
		if obj.Pkg() != nil && obj.Pkg().Path() != "" {
			return obj.Pkg().Path() + "." + obj.Name()
		}
		return obj.Name()
	case *types.Alias:
		return TypeKey(types.Unalias(u))
	default:
		return t.String()
	}
}

func namedTypeBaseName(t types.Type) string {
	if t == nil {
		return ""
	}
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil {
		return named.Obj().Name()
	}
	return ""
}

func isInterfaceType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Interface)
	return ok
}

func isFuncType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

func isConcreteAllocType(t types.Type) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if isInterfaceType(t) {
		return false
	}
	if isFuncType(t) {
		_, isNamed := t.(*types.Named)
		return isNamed
	}
	if basic, ok := t.Underlying().(*types.Basic); ok {
		if basic.Info()&types.IsUntyped != 0 || basic.Kind() == types.Invalid {
			return false
		}
	}
	switch u := t.(type) {
	case *types.Pointer:
		return namedTypeBaseName(u.Elem()) != "" || isStructType(u.Elem())
	case *types.Named:
		return true
	case *types.Struct:
		return true
	}
	return false
}

func isStructType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Struct)
	return ok
}

func fieldKey(v *types.Var) string {
	if v == nil || !v.IsField() {
		return ""
	}
	pkgPath := ""
	if v.Pkg() != nil {
		pkgPath = v.Pkg().Path()
	}
	return "field:" + pkgPath + ":" + v.Name()
}

func fieldKeyOnType(structType types.Type, v *types.Var) string {
	if v == nil {
		return ""
	}
	base := TypeKey(derefType(structType))
	if base != "" {
		return "field:" + base + "." + v.Name()
	}
	return fieldKey(v)
}

func derefType(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		return types.Unalias(ptr.Elem())
	}
	return t
}

// Interface keys can hold concrete values unrelated to a map's elements.
func mapKeySlot(t types.Type) string {
	if t == nil {
		return ""
	}
	if m, ok := t.Underlying().(*types.Map); ok && isInterfaceType(m.Key()) {
		return "mapkey:" + TypeKey(m)
	}
	return ""
}

func elemKey(t types.Type) string {
	if t == nil {
		return ""
	}
	switch u := t.Underlying().(type) {
	case *types.Slice:
		return "elem:" + TypeKey(u.Elem())
	case *types.Array:
		return "elem:" + TypeKey(u.Elem())
	case *types.Map:
		return "mapelem:" + TypeKey(u.Elem())
	case *types.Chan:
		return "chanelem:" + TypeKey(u.Elem())
	case *types.Pointer:
		return "ptrelem:" + TypeKey(u.Elem())
	}
	return ""
}

func globalKey(v *types.Var) string {
	if v == nil || v.Pkg() == nil {
		return ""
	}
	return "global:" + v.Pkg().Path() + "." + v.Name()
}

func HasOpaqueImports(files []*ast.File) bool {
	for _, f := range files {
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return true
			}
			if p == "reflect" || p == "unsafe" || p == "C" {
				return true
			}
		}
	}
	return false
}

func (g *Graph) addEdge(caller, callee string) bool {
	if caller == "" || callee == "" {
		return false
	}
	if g.Edges[caller] == nil {
		g.Edges[caller] = map[string]bool{}
	}
	if g.Edges[caller][callee] {
		return false
	}
	g.Edges[caller][callee] = true
	return true
}

func (g *Graph) addInitEdge(pkgPath, callee string) bool {
	if pkgPath == "" || callee == "" {
		return false
	}
	if g.InitEdges[pkgPath] == nil {
		g.InitEdges[pkgPath] = map[string]bool{}
	}
	if g.InitEdges[pkgPath][callee] {
		return false
	}
	g.InitEdges[pkgPath][callee] = true
	return true
}

func (g *Graph) addExternalCall(caller, pkgPath, symKey string, site CallSite) {
	if symKey == "" {
		return
	}
	if caller != "" {
		if g.ExternalCalls[caller] == nil {
			g.ExternalCalls[caller] = map[string][]CallSite{}
		}
		if len(g.ExternalCalls[caller][symKey]) < 5 {
			g.ExternalCalls[caller][symKey] = append(g.ExternalCalls[caller][symKey], site)
		}
		return
	}
	if pkgPath != "" {
		if g.InitExternal[pkgPath] == nil {
			g.InitExternal[pkgPath] = map[string][]CallSite{}
		}
		if len(g.InitExternal[pkgPath][symKey]) < 5 {
			g.InitExternal[pkgPath][symKey] = append(g.InitExternal[pkgPath][symKey], site)
		}
	}
}

func lineOf(fset *token.FileSet, pos token.Pos) int {
	if fset == nil || !pos.IsValid() {
		return 0
	}
	return fset.PositionFor(pos, false).Line
}
