package analyzer

import (
	"go/ast"
	"go/token"
)

// Windows DLL procedures and NUL-terminated text (SKY-G206).
//
// syscall and golang.org/x/sys/windows declare (*Proc).Call and
// (*LazyProc).Call with //go:uintptrescapes: like a raw system call, a pointer
// converted to uintptr in their argument list stays alive and in place until
// the call returns. That holds only for those receiver types, so the receiver
// must be proven to be one of them; a Call method of another type is not.
//
// Text made by UTF16PtrFromString, StringToUTF16Ptr or BytePtrFromString ends
// in NUL, which is how the callee finds where it stops. It is the form the
// syscall package itself passes names in.

const windowsPath = "golang.org/x/sys/windows"

var dllPackages = map[string]bool{"syscall": true, windowsPath: true}

// What the package functions return: one value, or the first of (value, error).
var dllConstructors = map[string]string{
	"NewLazyDLL": "LazyDLL", "NewLazySystemDLL": "LazyDLL", "MustLoadDLL": "DLL", "LoadDLL": "DLL",
}

var dllMethods = map[string]map[string]string{
	"LazyDLL": {"NewProc": "LazyProc"},
	"DLL": {
		"MustFindProc": "Proc", "FindProc": "Proc",
		"MustFindProcByOrdinal": "Proc", "FindProcByOrdinal": "Proc",
	},
}

var dllTypes = map[string]bool{"LazyDLL": true, "DLL": true, "LazyProc": true, "Proc": true}

func (a *Analyzer) isDLLProcCall(call *ast.CallExpr, file *ast.File) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Call" {
		return false
	}
	kind := a.dllValue(sel.X, file, 0)
	return kind == "Proc" || kind == "LazyProc"
}

// dllValue: which of the DLL types an expression holds, or "".
func (a *Analyzer) dllValue(expr ast.Expr, file *ast.File, depth int) string {
	if depth > maxTypeHops {
		return ""
	}
	switch node := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		return a.dllResult(node, file, depth)
	case *ast.Ident:
		return a.dllVariable(node, file, depth)
	}
	return ""
}

func (a *Analyzer) dllResult(call *ast.CallExpr, file *ast.File, depth int) string {
	if importPath, name := importedFunction(call.Fun, a.unit.imports[file]); importPath != "" {
		if dllPackages[importPath] {
			return dllConstructors[name]
		}
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return dllMethods[a.dllValue(sel.X, file, depth+1)][sel.Sel.Name]
}

// dllVariable reads the declaration of a variable; Go fixes its type there.
// A package variable declared in another file must agree in every build
// variant.
func (a *Analyzer) dllVariable(id *ast.Ident, file *ast.File, depth int) string {
	if id.Obj != nil {
		if id.Obj.Kind != ast.Var {
			return ""
		}
		return a.dllDeclared(id.Obj, file, depth)
	}
	if _, isPackage := a.unit.imports[file][id.Name]; isPackage {
		return ""
	}
	kind := ""
	for _, other := range a.unit.files {
		object := other.Scope.Lookup(id.Name)
		if object == nil {
			continue
		}
		declared := ""
		if object.Kind == ast.Var {
			declared = a.dllDeclared(object, other, depth)
		}
		if declared == "" || (kind != "" && declared != kind) {
			return ""
		}
		kind = declared
	}
	return kind
}

func (a *Analyzer) dllDeclared(object *ast.Object, file *ast.File, depth int) string {
	switch decl := object.Decl.(type) {
	case *ast.Field:
		return dllType(decl.Type, a.unit.imports[file])
	case *ast.ValueSpec:
		if decl.Type != nil {
			return dllType(decl.Type, a.unit.imports[file])
		}
		return a.dllBound(object, identExprs(decl.Names), decl.Values, file, depth)
	case *ast.AssignStmt:
		return a.dllBound(object, decl.Lhs, decl.Rhs, file, depth)
	}
	return ""
}

func (a *Analyzer) dllBound(object *ast.Object, names, values []ast.Expr, file *ast.File, depth int) string {
	for i, name := range names {
		id, ok := name.(*ast.Ident)
		if !ok || id.Obj != object {
			continue
		}
		if len(names) == len(values) {
			return a.dllValue(values[i], file, depth+1)
		}
		if i == 0 && len(names) == 2 && len(values) == 1 {
			if call, ok := values[0].(*ast.CallExpr); ok {
				return a.dllResult(call, file, depth+1)
			}
		}
	}
	return ""
}

func dllType(kind ast.Expr, imports map[string]string) string {
	if star, ok := kind.(*ast.StarExpr); ok {
		kind = star.X
	}
	importPath, name := importedFunction(kind, imports)
	if dllPackages[importPath] && dllTypes[name] {
		return name
	}
	return ""
}

// Single-result and (pointer, error) producers of NUL-terminated text.
var terminatedText = map[string]bool{"StringToUTF16Ptr": true, "StringBytePtr": true}
var terminatedTextOrError = map[string]bool{"UTF16PtrFromString": true, "BytePtrFromString": true}

// pointsToTerminatedText: expr is such text, a local variable bound once to
// it whose address is never taken, or the result of a function of this
// package whose every return is such text.
func (a *Analyzer) pointsToTerminatedText(expr ast.Expr, file *ast.File, depth int) bool {
	if depth > maxTypeHops {
		return false
	}
	switch node := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		return a.returnsTerminatedText(node, file, depth)
	case *ast.Ident:
		return a.boundToTerminatedText(node, file, depth)
	}
	return false
}

func (a *Analyzer) returnsTerminatedText(call *ast.CallExpr, file *ast.File, depth int) bool {
	if importPath, name := importedFunction(call.Fun, a.unit.imports[file]); importPath != "" {
		return kernelTypePackages[importPath] && terminatedText[name]
	}
	name, ok := call.Fun.(*ast.Ident)
	if !ok || (name.Obj != nil && name.Obj.Kind != ast.Fun) || !a.module.completeDir(a.unit.dir) {
		return false
	}
	variants := a.unit.functionsNamed(name.Name)
	for _, fd := range variants {
		if !a.onlyReturnsTerminatedText(fd, depth+1) {
			return false
		}
	}
	return len(variants) > 0
}

func (a *Analyzer) onlyReturnsTerminatedText(fd *ast.FuncDecl, depth int) bool {
	file := a.unit.owners[fd]
	results := fd.Type.Results
	if file == nil || fd.Body == nil || results == nil || len(results.List) != 1 || len(results.List[0].Names) > 0 {
		return false
	}
	returns, proven := 0, true
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			returns++
			if len(node.Results) != 1 || !a.pointsToTerminatedText(node.Results[0], file, depth) {
				proven = false
			}
		}
		return proven
	})
	return proven && returns > 0
}

func (a *Analyzer) boundToTerminatedText(id *ast.Ident, file *ast.File, depth int) bool {
	if id.Obj == nil || id.Obj.Kind != ast.Var || a.writesOf(file)[id.Obj] != 1 {
		return false
	}
	var names, values []ast.Expr
	switch decl := id.Obj.Decl.(type) {
	case *ast.AssignStmt:
		if decl.Tok != token.DEFINE {
			return false
		}
		names, values = decl.Lhs, decl.Rhs
	case *ast.ValueSpec:
		if _, local := a.parentsOf(file)[a.parentsOf(file)[decl]].(*ast.DeclStmt); !local {
			return false
		}
		names, values = identExprs(decl.Names), decl.Values
	default:
		return false
	}
	for i, name := range names {
		if bound, ok := name.(*ast.Ident); !ok || bound.Obj != id.Obj {
			continue
		}
		if len(names) == len(values) {
			return a.pointsToTerminatedText(values[i], file, depth+1)
		}
		if i != 0 || len(names) != 2 || len(values) != 1 {
			return false
		}
		call, ok := values[0].(*ast.CallExpr)
		if !ok {
			return false
		}
		importPath, producer := importedFunction(call.Fun, a.unit.imports[file])
		return kernelTypePackages[importPath] && terminatedTextOrError[producer]
	}
	return false
}

// writesOf counts, per variable of the file, its declarations, assignments,
// increments and the places its address is taken.
func (a *Analyzer) writesOf(file *ast.File) map[*ast.Object]int {
	if writes, ok := a.fileWrites[file]; ok {
		return writes
	}
	writes := map[*ast.Object]int{}
	count := func(expr ast.Expr) {
		for {
			expr = ast.Unparen(expr)
			if star, ok := expr.(*ast.StarExpr); ok {
				expr = star.X
				continue
			}
			break
		}
		if id, ok := expr.(*ast.Ident); ok && id.Obj != nil {
			writes[id.Obj]++
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				count(lhs)
			}
		case *ast.ValueSpec:
			for _, name := range node.Names {
				count(name)
			}
		case *ast.IncDecStmt:
			count(node.X)
		case *ast.RangeStmt:
			if node.Key != nil {
				count(node.Key)
			}
			if node.Value != nil {
				count(node.Value)
			}
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				count(node.X)
			}
		}
		return true
	})
	a.fileWrites[file] = writes
	return writes
}
