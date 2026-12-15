package analyzer

import (
	"go/ast"
	"slices"
)

// Context cancel functions (SKY-G260). The cancel function of context.With*
// must run, or its timer and goroutine stay until the parent ends. A cancel
// function kept in a package variable or a field, captured by a closure or
// handed out by a bare return is stored for a later call. It is a leak when
// nothing reads the variable that holds it.

type cancelBinding struct {
	call *ast.CallExpr
	name *ast.Ident
}

func (a *Analyzer) checkLeakedContextCancel(body *ast.BlockStmt, path string) {
	for _, binding := range a.cancelBindings(body) {
		name := binding.name.Name
		switch {
		case name == "_":
			a.addFinding(binding.call, path, "SKY-G260", "MEDIUM", "Discarded Context CancelFunc",
				"The cancel function returned by context.WithCancel/WithTimeout/WithDeadline is discarded with '_'. Call defer cancel() to release resources.")
		case a.isPackageLevel(binding.name):
			if a.unreadPackageVariable(binding.name) {
				a.addFinding(binding.call, path, "SKY-G260", "MEDIUM", "Leaked Context CancelFunc",
					"The cancel function returned by context.With* is kept in the package variable '"+name+"', which nothing reads, so it is never called.")
			}
		case !returnedByName(a.file, binding.name) && !readsVariable(a.file, binding.name):
			a.addFinding(binding.call, path, "SKY-G260", "MEDIUM", "Leaked Context CancelFunc",
				"The cancel function '"+name+"' returned by context.With* is never called, returned, or stored. Call defer "+name+"() to prevent timer/goroutine leaks.")
		}
	}
}

// cancelBindings are the calls in body, outside nested functions, whose cancel
// function is assigned to a plain name.
func (a *Analyzer) cancelBindings(body *ast.BlockStmt) []cancelBinding {
	var bindings []cancelBinding
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) < 2 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		pkg, fn := a.getFuncInfo(call.Fun)
		name, plain := assign.Lhs[1].(*ast.Ident)
		if plain && pkg == "context" && contextCancelFuncs[fn] {
			bindings = append(bindings, cancelBinding{call: call, name: name})
		}
		return true
	})
	return bindings
}

// isPackageLevel: the parser leaves a name declared in another file of the
// package unresolved, and keeps the names of this file in its scope.
func (a *Analyzer) isPackageLevel(name *ast.Ident) bool {
	return name.Obj == nil || (a.file.Scope != nil && a.file.Scope.Lookup(name.Name) == name.Obj)
}

// unreadPackageVariable needs every file of the package and a name that other
// packages cannot use.
func (a *Analyzer) unreadPackageVariable(name *ast.Ident) bool {
	if name.IsExported() || a.unit == nil || !a.module.completeDir(a.unit.dir) {
		return false
	}
	for _, file := range a.unit.files {
		read := false
		eachRead(file, func(id *ast.Ident) {
			if id.Name == name.Name && (id.Obj == nil || id.Obj == file.Scope.Lookup(id.Name)) {
				read = true
			}
		})
		if read {
			return false
		}
	}
	return true
}

func readsVariable(root ast.Node, name *ast.Ident) bool {
	read := false
	eachRead(root, func(id *ast.Ident) {
		read = read || id.Obj == name.Obj
	})
	return read
}

// returnedByName: name is a named result and a bare return hands it out, also
// when a closure inside the function assigns it.
func returnedByName(file *ast.File, name *ast.Ident) bool {
	result, ok := name.Obj.Decl.(*ast.Field)
	if !ok {
		return false
	}
	returned := false
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			returned = returned || declaresResult(node.Type, result) && hasBareReturn(node.Body)
		case *ast.FuncLit:
			returned = returned || declaresResult(node.Type, result) && hasBareReturn(node.Body)
		}
		return !returned
	})
	return returned
}

func declaresResult(signature *ast.FuncType, result *ast.Field) bool {
	return signature.Results != nil && slices.Contains(signature.Results.List, result)
}

func hasBareReturn(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 0 {
			found = true
		}
		return !found
	})
	return found
}
