package analyzer

import (
	"go/ast"
	"go/token"
)

// Project functions that return escaped text (SKY-G228). json.Marshal,
// json.MarshalIndent and an Encoder write <, > and & in strings as <,
// > and &, also in the output of a RawMessage or a MarshalJSON
// method, so their text holds no markup. A project function keeps that
// property when every return statement hands out such text, or a constant.

const jsonPath = "encoding/json"

// Functions whose result is a part of their first argument.
var trimmingFuncs = map[string]bool{
	"TrimSpace": true, "Trim": true, "TrimLeft": true, "TrimRight": true, "TrimPrefix": true, "TrimSuffix": true,
}

// escapedText reads one function body in the context of its own file.
type escapedText struct {
	a       *Analyzer
	unit    *pkgUnit
	file    *ast.File
	body    *ast.BlockStmt
	imports map[string]string
	parents map[ast.Node]ast.Node
	// variables being checked: a variable trimmed into itself adds no text
	open map[*ast.Object]bool
}

type functionResult struct {
	function *ast.FuncDecl
	index    int
}

const everyResult = -1

// returnsEscapedText: every build variant of the called project function
// returns only escaped text as its result at index, or as everyResult.
func (a *Analyzer) returnsEscapedText(expr ast.Expr, index int) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	return ok && a.calleeReturnsEscapedText(call, index, a.unit, a.imports)
}

func (a *Analyzer) calleeReturnsEscapedText(call *ast.CallExpr, index int, unit *pkgUnit, imports map[string]string) bool {
	name := ""
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if fun.Obj == nil || fun.Obj.Kind == ast.Fun {
			name = fun.Name
		}
	case *ast.SelectorExpr:
		var importPath string
		importPath, name = importedFunction(fun, imports)
		unit = a.unitsByPath[importPath]
	}
	if name == "" || unit == nil || !a.module.completeDir(unit.dir) {
		return false
	}
	variants := unit.functionsNamed(name)
	for _, fd := range variants {
		if !a.resultIsEscaped(unit, fd, index) {
			return false
		}
	}
	return len(variants) > 0
}

func (a *Analyzer) resultIsEscaped(unit *pkgUnit, fd *ast.FuncDecl, index int) bool {
	key := functionResult{fd, index}
	if known, seen := a.escapedResults[key]; seen {
		return known
	}
	a.escapedResults[key] = false // a recursive call proves nothing
	file := unit.owners[fd]
	if file == nil {
		return false
	}
	text := &escapedText{
		a: a, unit: unit, file: file, body: fd.Body, imports: unit.imports[file],
		parents: a.parentsOf(file), open: map[*ast.Object]bool{},
	}
	a.escapedResults[key] = text.returned(index, fd.Type.Results.NumFields())
	return a.escapedResults[key]
}

func (e *escapedText) returned(index, count int) bool {
	if index != everyResult {
		return index < count && e.returnedAt(index, count)
	}
	for i := range count {
		if !e.returnedAt(i, count) {
			return false
		}
	}
	return count > 0
}

func (e *escapedText) returnedAt(index, count int) bool {
	returns, escaped := 0, true
	ast.Inspect(e.body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return escaped
		}
		returns++
		escaped = escaped && e.assigned(ret.Results, index, count)
		return false
	})
	return returns > 0 && escaped
}

// assigned: the value at index of a list of count targets is escaped text.
// One call can fill the whole list.
func (e *escapedText) assigned(values []ast.Expr, index, count int) bool {
	if len(values) == count {
		return e.value(values[index])
	}
	if len(values) != 1 {
		return false
	}
	call, ok := ast.Unparen(values[0]).(*ast.CallExpr)
	return ok && e.called(call, index)
}

func (e *escapedText) value(expr ast.Expr) bool {
	switch node := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		if node.Obj == nil {
			return node.Name == "nil"
		}
		return node.Obj.Kind == ast.Con || e.variable(node)
	case *ast.CallExpr:
		return e.called(node, 0)
	}
	return false
}

func (e *escapedText) called(call *ast.CallExpr, index int) bool {
	if isTextConversion(call) {
		return index == 0 && e.value(call.Args[0])
	}
	if buffer := bufferRead(call); buffer != nil {
		return index == 0 && e.jsonBuffer(buffer)
	}
	importPath, name := importedFunction(call.Fun, e.imports)
	switch {
	case importPath == jsonPath && name == "MarshalIndent":
		return index == 0 && len(call.Args) == 3 && isConstantText(call.Args[1]) && isConstantText(call.Args[2])
	case xssSanitizers[importPath][name]:
		return index == 0
	case (importPath == "strings" || importPath == "bytes") && trimmingFuncs[name]:
		return index == 0 && len(call.Args) > 0 && e.value(call.Args[0])
	}
	return e.a.calleeReturnsEscapedText(call, index, e.unit, e.imports)
}

func isTextConversion(call *ast.CallExpr) bool {
	if len(call.Args) != 1 {
		return false
	}
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return fun.Name == "string" && fun.Obj == nil
	case *ast.ArrayType:
		elem, ok := fun.Elt.(*ast.Ident)
		return ok && fun.Len == nil && elem.Name == "byte" && elem.Obj == nil
	}
	return false
}

func isConstantText(expr ast.Expr) bool {
	switch node := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return node.Obj != nil && node.Obj.Kind == ast.Con
	}
	return false
}

// variable: a local that only ever holds escaped text. Bytes can be changed in
// place, so any use that could write to them ends the proof.
func (e *escapedText) variable(id *ast.Ident) bool {
	if e.open[id.Obj] {
		return true
	}
	if _, parameter := id.Obj.Decl.(*ast.Field); parameter {
		return false
	}
	e.open[id.Obj] = true
	defer delete(e.open, id.Obj)
	return e.everyUse(id.Obj, func(use *ast.Ident) bool {
		if values, index, count, ok := writtenValues(use, e.parents[use]); ok {
			return len(values) == 0 || e.assigned(values, index, count)
		}
		if isAssigned(use, e.parents) || takesAddress(e.parents[use]) {
			return false // s += x adds text that is not checked
		}
		return isString(use) || e.onlyReads(use)
	})
}

func isAssigned(use *ast.Ident, parents map[ast.Node]ast.Node) bool {
	assign, ok := parents[use].(*ast.AssignStmt)
	return ok && indexOfIdent(assign.Lhs, use) >= 0
}

func takesAddress(parent ast.Node) bool {
	address, ok := parent.(*ast.UnaryExpr)
	return ok && address.Op == token.AND
}

// isString: the variable holds a string, which nothing can change in place.
func isString(variable *ast.Ident) bool {
	kind, ok := declaredType(variable, 0).(*ast.Ident)
	return ok && kind.Name == "string" && kind.Obj == nil
}

func (e *escapedText) everyUse(object *ast.Object, allowed func(*ast.Ident) bool) bool {
	uses, ok := 0, true
	ast.Inspect(e.file, func(n ast.Node) bool {
		if id, isIdent := n.(*ast.Ident); isIdent && id.Obj == object {
			uses++
			ok = ok && allowed(id)
		}
		return ok
	})
	return uses > 0 && ok
}

// writtenValues: use is a target of an assignment or a declaration. It returns
// the values written, the place of use and the number of targets.
func writtenValues(use *ast.Ident, parent ast.Node) ([]ast.Expr, int, int, bool) {
	switch node := parent.(type) {
	case *ast.AssignStmt:
		if node.Tok != token.ASSIGN && node.Tok != token.DEFINE {
			return nil, 0, 0, false
		}
		index := indexOfIdent(node.Lhs, use)
		return node.Rhs, index, len(node.Lhs), index >= 0
	case *ast.ValueSpec:
		names := identExprs(node.Names)
		index := indexOfIdent(names, use)
		return node.Values, index, len(names), index >= 0
	}
	return nil, 0, 0, false
}

func indexOfIdent(exprs []ast.Expr, id *ast.Ident) int {
	for i, expr := range exprs {
		if expr == id {
			return i
		}
	}
	return -1
}

func (e *escapedText) onlyReads(use *ast.Ident) bool {
	switch parent := e.parents[use].(type) {
	case *ast.ReturnStmt, *ast.BinaryExpr:
		return true
	case *ast.AssignStmt:
		return len(parent.Lhs) == len(parent.Rhs) && e.copiedAsText(parent, use)
	case *ast.CallExpr:
		if isTextConversion(parent) {
			return true
		}
		if fun, ok := parent.Fun.(*ast.Ident); ok {
			return fun.Name == "len" && fun.Obj == nil
		}
		importPath, name := importedFunction(parent.Fun, e.imports)
		return importPath == "bytes" && trimmingFuncs[name]
	}
	return false
}

// copiedAsText: `_ = x`. Another name for the same bytes could change them.
func (e *escapedText) copiedAsText(assign *ast.AssignStmt, use *ast.Ident) bool {
	target, ok := assign.Lhs[indexOfIdent(assign.Rhs, use)].(*ast.Ident)
	return ok && target.Name == "_"
}

// bufferRead returns the variable buf of buf.String() or buf.Bytes().
func bufferRead(call *ast.CallExpr) *ast.Ident {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 0 || (sel.Sel.Name != "String" && sel.Sel.Name != "Bytes") {
		return nil
	}
	buffer, ok := sel.X.(*ast.Ident)
	if !ok || buffer.Obj == nil || buffer.Obj.Kind != ast.Var {
		return nil
	}
	return buffer
}

var emptyingBufferMethods = map[string]bool{"String": true, "Bytes": true, "Len": true, "Reset": true}

// jsonBuffer: a local, initially empty buffer that only JSON encoders with
// HTML escaping write to.
func (e *escapedText) jsonBuffer(buffer *ast.Ident) bool {
	return e.everyUse(buffer.Obj, func(use *ast.Ident) bool {
		if values, index, count, ok := writtenValues(use, e.parents[use]); ok {
			return e.isEmptyBuffer(use, values, index, count)
		}
		if method, _ := e.methodCall(use); emptyingBufferMethods[method] {
			return true
		}
		var target ast.Expr = use
		if takesAddress(e.parents[use]) {
			target = e.parents[use].(*ast.UnaryExpr)
		}
		call, _ := argumentOf(target, e.parents)
		return call != nil && e.isEscapingEncoder(call)
	})
}

// isEmptyBuffer: `var buf bytes.Buffer`, or a new, empty one.
func (e *escapedText) isEmptyBuffer(use *ast.Ident, values []ast.Expr, index, count int) bool {
	kind := declaredType(use, 0)
	if len(values) != 0 {
		if len(values) != count {
			return false
		}
		literal := ast.Unparen(values[index])
		if address, ok := literal.(*ast.UnaryExpr); ok {
			literal = address.X
		}
		if composite, ok := literal.(*ast.CompositeLit); ok && len(composite.Elts) > 0 {
			return false
		}
		kind = writtenType(values[index], 0)
	}
	if pointer, ok := kind.(*ast.StarExpr); ok {
		kind = pointer.X
	}
	importPath, name := importedFunction(kind, e.imports)
	return importPath == "bytes" && name == "Buffer" || importPath == "strings" && name == "Builder"
}

// methodCall returns the method called on a value, and the call.
func (e *escapedText) methodCall(receiver ast.Expr) (string, *ast.CallExpr) {
	sel, ok := e.parents[receiver].(*ast.SelectorExpr)
	if !ok || sel.X != receiver {
		return "", nil
	}
	call, ok := e.parents[sel].(*ast.CallExpr)
	if !ok || call.Fun != sel {
		return "", nil
	}
	return sel.Sel.Name, call
}

// isEscapingEncoder: call is json.NewEncoder, and HTML escaping stays on.
func (e *escapedText) isEscapingEncoder(call *ast.CallExpr) bool {
	if importPath, name := importedFunction(call.Fun, e.imports); importPath != jsonPath || name != "NewEncoder" {
		return false
	}
	if method, _ := e.methodCall(call); method != "" {
		return method == "Encode"
	}
	assign, ok := e.parents[call].(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || assign.Tok != token.DEFINE {
		return false
	}
	encoder, ok := assign.Lhs[0].(*ast.Ident)
	return ok && encoder.Obj != nil && e.everyUse(encoder.Obj, func(use *ast.Ident) bool {
		return e.parents[use] == assign || e.keepsEscaping(use)
	})
}

func (e *escapedText) keepsEscaping(encoder *ast.Ident) bool {
	method, call := e.methodCall(encoder)
	switch method {
	case "Encode":
		return true
	case "SetIndent":
		return len(call.Args) == 2 && isConstantText(call.Args[0]) && isConstantText(call.Args[1])
	case "SetEscapeHTML":
		enabled, ok := call.Args[0].(*ast.Ident)
		return ok && enabled.Name == "true" && enabled.Obj == nil
	}
	return false
}
