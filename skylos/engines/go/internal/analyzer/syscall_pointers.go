package analyzer

import (
	"go/ast"
	"go/token"
)

// Pointers handed to the kernel (SKY-G206). The unsafe package documents
// "conversion of a Pointer to a uintptr when calling syscall.Syscall" as valid
// when the conversion is written in the argument list. Such a pointer is not
// reported when it points to a variable whose type fixes its size. The same
// holds for an unsafe.Pointer given to a function of this package that only
// passes it on in that form.

const unixPath = "golang.org/x/sys/unix"

var rawSyscalls = map[string]map[string]bool{
	"syscall": {
		"Syscall": true, "Syscall6": true, "Syscall9": true, "Syscall12": true, "Syscall15": true,
		"Syscall18": true, "SyscallN": true, "RawSyscall": true, "RawSyscall6": true,
	},
	unixPath: {
		"Syscall": true, "Syscall6": true, "Syscall9": true, "SyscallNoError": true,
		"RawSyscall": true, "RawSyscall6": true, "RawSyscallNoError": true,
	},
}

var kernelTypePackages = map[string]bool{
	"syscall": true, unixPath: true, "golang.org/x/sys/windows": true,
}

// Interfaces of those packages; the others are structs, arrays and numbers.
var kernelPackageInterfaces = map[string]bool{"Sockaddr": true, "Conn": true, "RawConn": true}

// isSyscallPointer: call is unsafe.Pointer(x) in one of the two valid places.
func (a *Analyzer) isSyscallPointer(call *ast.CallExpr) bool {
	if len(call.Args) != 1 || a.unit == nil || !a.pointsToSizedVariable(call.Args[0]) {
		return false
	}
	parents := a.parentsOf(a.file)
	if isRawSyscallArgument(call, parents, a.imports) {
		return true
	}
	outer, index := argumentOf(call, parents)
	return outer != nil && a.onlyForwardsToSyscall(outer, index)
}

// isRawSyscallArgument: pointer sits in uintptr(pointer), and that conversion
// is itself an argument of a raw system call.
func isRawSyscallArgument(pointer ast.Expr, parents map[ast.Node]ast.Node, imports map[string]string) bool {
	conversion, _ := argumentOf(pointer, parents)
	if conversion == nil || len(conversion.Args) != 1 {
		return false
	}
	if name, ok := conversion.Fun.(*ast.Ident); !ok || name.Name != "uintptr" || name.Obj != nil {
		return false
	}
	syscall, _ := argumentOf(conversion, parents)
	if syscall == nil {
		return false
	}
	importPath, name := importedFunction(syscall.Fun, imports)
	return rawSyscalls[importPath][name]
}

// argumentOf returns the call that expr is an argument of, and its position.
func argumentOf(expr ast.Expr, parents map[ast.Node]ast.Node) (*ast.CallExpr, int) {
	var child ast.Node = expr
	parent := parents[child]
	for {
		paren, ok := parent.(*ast.ParenExpr)
		if !ok {
			break
		}
		child, parent = paren, parents[paren]
	}
	call, ok := parent.(*ast.CallExpr)
	if !ok {
		return nil, 0
	}
	for i, arg := range call.Args {
		if arg == child {
			return call, i
		}
	}
	return nil, 0
}

// importedFunction resolves pkg.Name; a variable named pkg is not a package.
func importedFunction(fun ast.Expr, imports map[string]string) (string, string) {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Obj != nil {
		return "", ""
	}
	return imports[id.Name], sel.Sel.Name
}

// onlyForwardsToSyscall: every build variant of the called package function
// uses the parameter at index for nothing but a raw system call.
func (a *Analyzer) onlyForwardsToSyscall(call *ast.CallExpr, index int) bool {
	name, ok := call.Fun.(*ast.Ident)
	if !ok || (name.Obj != nil && name.Obj.Kind != ast.Fun) || !a.module.completeDir(a.unit.dir) {
		return false
	}
	variants := a.packageFunctions(name.Name)
	for _, fd := range variants {
		if !a.forwardsToSyscall(fd, index) {
			return false
		}
	}
	return len(variants) > 0
}

// packageFunctions are the functions of the current package with this name,
// or none when a file declares the name as something else.
func (a *Analyzer) packageFunctions(name string) []*ast.FuncDecl {
	var found []*ast.FuncDecl
	for _, file := range a.unit.files {
		object := file.Scope.Lookup(name)
		if object == nil {
			continue
		}
		fd, ok := object.Decl.(*ast.FuncDecl)
		if !ok {
			return nil
		}
		found = append(found, fd)
	}
	return found
}

func (a *Analyzer) forwardsToSyscall(fd *ast.FuncDecl, index int) bool {
	file := a.unit.owners[fd]
	if file == nil {
		return false
	}
	name, kind := parameterAt(fd.Type.Params, index)
	if name == nil || name.Obj == nil {
		return false
	}
	if importPath, typeName := importedFunction(kind, a.unit.imports[file]); importPath != "unsafe" || typeName != "Pointer" {
		return false
	}
	parents := a.parentsOf(file)
	uses, forwarded := 0, 0
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Obj == name.Obj {
			uses++
			if isRawSyscallArgument(id, parents, a.unit.imports[file]) {
				forwarded++
			}
		}
		return true
	})
	return uses > 0 && uses == forwarded
}

func parameterAt(params *ast.FieldList, index int) (*ast.Ident, ast.Expr) {
	for _, field := range params.List {
		if index < len(field.Names) {
			return field.Names[index], field.Type
		}
		index -= max(len(field.Names), 1)
		if index < 0 {
			return nil, nil
		}
	}
	return nil, nil
}

func (a *Analyzer) parentsOf(file *ast.File) map[ast.Node]ast.Node {
	if a.fileParents[file] == nil {
		a.fileParents[file] = parentNodes(file)
	}
	return a.fileParents[file]
}

// pointsToSizedVariable: expr is &x for a variable x, or a pointer variable,
// and the type of the variable says how much memory there is. A pointer to the
// first element of a buffer, or a byte pointer, does not.
func (a *Analyzer) pointsToSizedVariable(expr ast.Expr) bool {
	expr = ast.Unparen(expr)
	if address, ok := expr.(*ast.UnaryExpr); ok && address.Op == token.AND {
		variable, ok := ast.Unparen(address.X).(*ast.Ident)
		return ok && a.hasFixedSize(declaredType(variable, 0), 0)
	}
	variable, ok := expr.(*ast.Ident)
	if !ok {
		return false
	}
	pointer, ok := declaredType(variable, 0).(*ast.StarExpr)
	if !ok {
		return false
	}
	if elem, ok := pointer.X.(*ast.Ident); ok && (elem.Name == "byte" || elem.Name == "uint8") {
		return false
	}
	return a.hasFixedSize(pointer.X, 0)
}

const maxTypeHops = 8

// declaredType reads the type of a local variable from its own declaration.
func declaredType(variable *ast.Ident, depth int) ast.Expr {
	if variable.Obj == nil || depth > maxTypeHops {
		return nil
	}
	switch decl := variable.Obj.Decl.(type) {
	case *ast.Field:
		return decl.Type
	case *ast.ValueSpec:
		if decl.Type != nil {
			return decl.Type
		}
		return typeOfInitialValue(variable, identExprs(decl.Names), decl.Values, depth)
	case *ast.AssignStmt:
		return typeOfInitialValue(variable, decl.Lhs, decl.Rhs, depth)
	}
	return nil
}

func typeOfInitialValue(variable *ast.Ident, names, values []ast.Expr, depth int) ast.Expr {
	if len(names) != len(values) {
		return nil
	}
	for i, name := range names {
		if id, ok := name.(*ast.Ident); ok && id.Obj == variable.Obj {
			return writtenType(values[i], depth+1)
		}
	}
	return nil
}

// writtenType is the type spelled out in a value, or nil.
func writtenType(value ast.Expr, depth int) ast.Expr {
	switch node := ast.Unparen(value).(type) {
	case *ast.Ident:
		return declaredType(node, depth)
	case *ast.CompositeLit:
		return node.Type
	case *ast.UnaryExpr:
		if elem := writtenType(node.X, depth); node.Op == token.AND && elem != nil {
			return &ast.StarExpr{X: elem}
		}
	case *ast.StarExpr:
		if pointer, ok := writtenType(node.X, depth).(*ast.StarExpr); ok {
			return pointer.X
		}
	case *ast.CallExpr:
		return convertedType(node)
	}
	return nil
}

// convertedType: new(T), and conversions to a predeclared number type.
func convertedType(call *ast.CallExpr) ast.Expr {
	name, ok := call.Fun.(*ast.Ident)
	if !ok || name.Obj != nil || len(call.Args) != 1 {
		return nil
	}
	if name.Name == "new" {
		return &ast.StarExpr{X: call.Args[0]}
	}
	if scalarTypes[name.Name] {
		return name
	}
	return nil
}

// hasFixedSize: a number, a struct, an array, or a type that syscall or x/sys
// declares for the kernel. Slices, strings, maps and interfaces are headers.
func (a *Analyzer) hasFixedSize(kind ast.Expr, depth int) bool {
	if depth > maxTypeHops {
		return false
	}
	switch node := kind.(type) {
	case *ast.StructType:
		return true
	case *ast.ArrayType:
		return node.Len != nil
	case *ast.SelectorExpr:
		importPath, name := importedFunction(node, a.imports)
		return kernelTypePackages[importPath] && !kernelPackageInterfaces[name]
	case *ast.Ident:
		return a.namedTypeHasFixedSize(node, depth)
	}
	return false
}

func (a *Analyzer) namedTypeHasFixedSize(name *ast.Ident, depth int) bool {
	if name.Obj != nil {
		spec, ok := name.Obj.Decl.(*ast.TypeSpec)
		return ok && spec.TypeParams == nil && a.hasFixedSize(spec.Type, depth+1)
	}
	declared := false
	for _, file := range a.unit.files {
		object := file.Scope.Lookup(name.Name)
		if object == nil {
			continue
		}
		spec, ok := object.Decl.(*ast.TypeSpec)
		if !ok || !a.declaresFixedSize(spec, file, depth+1) {
			return false
		}
		declared = true
	}
	return declared || scalarTypes[name.Name]
}

func (a *Analyzer) declaresFixedSize(spec *ast.TypeSpec, file *ast.File, depth int) bool {
	previous := a.imports
	a.imports = a.unit.imports[file]
	defer func() { a.imports = previous }()
	return spec.TypeParams == nil && a.hasFixedSize(spec.Type, depth)
}
