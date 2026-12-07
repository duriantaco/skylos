package analyzer

import (
	"go/ast"
)

// callAt is a call evaluated in its caller's context: the call, the
// receiver of a method call, and which result is read.
type callAt struct {
	call   *ast.CallExpr
	recv   ast.Expr
	result int
	ctx    *textCtx
}

func (e *textEval) call(call *ast.CallExpr, result int, ctx *textCtx) bool {
	at := callAt{call: call, result: result, ctx: ctx}
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return e.identCall(fun, at)
	case *ast.IndexExpr, *ast.IndexListExpr:
		return e.genericCall(instantiated(fun), at)
	case *ast.ArrayType:
		return len(call.Args) == 1 && e.fixed(call.Args[0], ctx)
	case *ast.FuncLit:
		return e.literalCall(fun, at, ctx)
	case *ast.SelectorExpr:
		return e.selectorCall(fun, at)
	}
	return false
}

func (e *textEval) selectorCall(fun *ast.SelectorExpr, at callAt) bool {
	if id, ok := fun.X.(*ast.Ident); ok {
		if importPath, isImport := e.packageImport(id, at.ctx); isImport {
			return e.library(importPath, fun.Sel.Name, at)
		}
	}
	e.a.imports, e.a.scope = at.ctx.imports, at.ctx.ft
	recv := e.a.resolveType(fun.X, at.ctx.ft, 0)
	if isTextBuffer(recv) && fun.Sel.Name == "String" {
		return e.fixed(fun.X, at.ctx)
	}
	if recv.pkg != "" || !recv.known() {
		return false
	}
	at.recv = fun.X
	return e.functions(e.idx.methods[recv.name][fun.Sel.Name], at)
}

// isTextBuffer: a strings.Builder or bytes.Buffer.
func isTextBuffer(ref typeRef) bool {
	return ref.is("strings", "Builder") || ref.is("bytes", "Buffer")
}

func (e *textEval) identCall(fun *ast.Ident, at callAt) bool {
	switch {
	case fun.Obj == nil && !e.idx.otherDecls[fun.Name] && !e.idx.vars[fun.Name]:
		return e.builtin(fun.Name, at.call, at.ctx)
	case e.isConversion(fun):
		return len(at.call.Args) == 1 && e.fixed(at.call.Args[0], at.ctx)
	case fun.Obj != nil && fun.Obj.Kind == ast.Var:
		return e.closureCall(fun, at)
	}
	return e.functions(e.idx.funcs[fun.Name], at)
}

// isConversion: fun names a type declared in the package.
func (e *textEval) isConversion(fun *ast.Ident) bool {
	if fun.Obj != nil {
		return fun.Obj.Kind == ast.Typ
	}
	_, isType := e.idx.typeSpecs[fun.Name]
	return isType
}

func (e *textEval) genericCall(base ast.Expr, at callAt) bool {
	if id, ok := base.(*ast.Ident); ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
		return e.functions(e.idx.funcs[id.Name], at)
	}
	return false
}

func (e *textEval) builtin(name string, call *ast.CallExpr, ctx *textCtx) bool {
	switch name {
	case "len", "cap", "copy", "real", "imag", "complex":
		return true
	case "append", "min", "max":
		return e.allFixed(call.Args, ctx)
	case "make":
		if len(call.Args) == 0 {
			return false
		}
		switch call.Args[0].(type) {
		case *ast.ArrayType, *ast.MapType:
			return true
		}
		return false
	}
	if predeclaredTypes[name] {
		return len(call.Args) == 1 && e.fixed(call.Args[0], ctx)
	}
	return false
}

func (e *textEval) allFixed(args []ast.Expr, ctx *textCtx) bool {
	for _, arg := range args {
		if !e.fixed(arg, ctx) {
			return false
		}
	}
	return true
}

func (e *textEval) library(importPath, name string, at callAt) bool {
	if importPath == "fmt" && name == "Sprintf" {
		return e.fixedFormat(at.call, at.ctx)
	}
	if textPureFuncs[importPath][name] {
		return e.allFixed(at.call.Args, at.ctx)
	}
	if other := e.a.packageText(importPath); other != nil && ast.IsExported(name) {
		return e.functionsIn(other, other.funcs[name], at)
	}
	return false
}

// fixedFormat: fmt.Sprintf with a fixed format whose text verbs (%s, %v,
// %q...) receive fixed arguments. Number verbs print digits, as
// isStringBuiltSQL already accepts.
func (e *textEval) fixedFormat(call *ast.CallExpr, ctx *textCtx) bool {
	if len(call.Args) == 0 || !e.fixed(call.Args[0], ctx) {
		return false
	}
	format, ok := stringLiteralValue(call.Args[0])
	if !ok {
		return e.allFixed(call.Args[1:], ctx)
	}
	return !textArgument(format, call.Args, func(arg ast.Expr) bool { return !e.fixed(arg, ctx) })
}

// closureCall: a call through a local whose every value is a function
// literal returning fixed text for these arguments.
func (e *textEval) closureCall(fun *ast.Ident, at callAt) bool {
	key, ok := e.idx.keyOf(fun)
	if !ok || key.obj == nil || e.idx.escaped[key] || len(e.idx.defs[key]) == 0 || e.isParam(key) {
		return false
	}
	for _, def := range e.idx.defs[key] {
		lit, ok := ast.Unparen(def.value).(*ast.FuncLit)
		if !ok || !e.literalCall(lit, at, def.ctx) {
			return false
		}
	}
	return true
}

// literalCall: a function literal returns fixed text for this call, its
// parameters fixed where the call's arguments are.
func (e *textEval) literalCall(lit *ast.FuncLit, at callAt, litCtx *textCtx) bool {
	if e.stack[lit] {
		return false
	}
	var bound []*ast.Object
	for i, obj := range paramObjects(lit.Type.Params) {
		if obj != nil && e.argFixed(lit.Type, i, at.call, at.ctx) {
			bound = append(bound, obj)
		}
	}
	return e.withBound(bound, lit, func() bool { return e.returnsFixed(lit.Body, lit.Type, at.result, litCtx) })
}

// withBound evaluates with the given parameters bound to fixed arguments
// and fn on the stack.
func (e *textEval) withBound(bound []*ast.Object, fn ast.Node, eval func() bool) bool {
	for _, obj := range bound {
		e.env[obj] = true
	}
	e.stack[fn] = true
	fixed := eval()
	delete(e.stack, fn)
	for _, obj := range bound {
		delete(e.env, obj)
	}
	return fixed
}

// functions: every declaration (build variants included) of a package
// function or method returns fixed text for this call.
func (e *textEval) functions(decls []*ast.FuncDecl, at callAt) bool {
	return e.functionsIn(e.idx, decls, at)
}

// functionsIn is functions for declarations of the package idx indexes.
func (e *textEval) functionsIn(idx *sqlTextIndex, decls []*ast.FuncDecl, at callAt) bool {
	if len(decls) == 0 {
		return false
	}
	for _, fd := range decls {
		if !e.summary(idx, fd, at) {
			return false
		}
	}
	return true
}

// summary: fd returns fixed text when called with these arguments. A
// parameter counts as fixed exactly when its argument is.
func (e *textEval) summary(idx *sqlTextIndex, fd *ast.FuncDecl, at callAt) bool {
	calleeCtx := idx.ctx[fd]
	if fd.Body == nil || e.stack[fd] || calleeCtx == nil {
		return false
	}
	if t := resultTypeAt(fd.Type, at.result); t != nil && isScalarRef(typeOfExpr(t, calleeCtx.imports)) {
		return true
	}
	mask, bound := e.boundParams(fd, at)
	key := summaryKey{fd: fd, result: at.result, fixed: mask}
	if value, ok := idx.memo[key]; ok {
		return value
	}
	assumed := e.assumed
	fixed := e.withBound(bound, fd, func() bool {
		return e.inIndex(idx, func() bool { return e.returnsFixed(fd.Body, fd.Type, at.result, calleeCtx) })
	})
	if e.budget >= 0 && e.assumed == assumed {
		idx.memo[key] = fixed
	}
	return fixed
}

// boundParams: the parameters (and receiver) of fd whose arguments in the
// call are fixed, as a mask and as objects.
func (e *textEval) boundParams(fd *ast.FuncDecl, at callAt) (uint64, []*ast.Object) {
	var mask uint64
	var bound []*ast.Object
	for i, obj := range paramObjects(fd.Type.Params) {
		if obj != nil && i < 63 && e.argFixed(fd.Type, i, at.call, at.ctx) {
			mask |= 1 << uint(i)
			bound = append(bound, obj)
		}
	}
	recv := paramObjects(fd.Recv)
	if len(recv) > 0 && recv[0] != nil && at.recv != nil && e.fixed(at.recv, at.ctx) {
		mask |= 1 << 63
		bound = append(bound, recv[0])
	}
	return mask, bound
}

// argFixed: the argument (all of them, for a variadic parameter) passed to
// parameter i is fixed.
func (e *textEval) argFixed(ft *ast.FuncType, i int, call *ast.CallExpr, ctx *textCtx) bool {
	count := fieldCount(ft.Params)
	if i == count-1 && isVariadic(ft) && !call.Ellipsis.IsValid() {
		if i >= len(call.Args) {
			return true
		}
		return e.allFixed(call.Args[i:], ctx)
	}
	return i < len(call.Args) && e.fixed(call.Args[i], ctx)
}

func (e *textEval) returnsFixed(body *ast.BlockStmt, ft *ast.FuncType, result int, ctx *textCtx) bool {
	if body == nil {
		return false
	}
	fixed := true
	resultCount := fieldCount(ft.Results)
	ast.Inspect(body, func(n ast.Node) bool {
		if !fixed {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			fixed = e.returnFixed(node, ft, result, resultCount, ctx)
		}
		return true
	})
	return fixed
}

func (e *textEval) returnFixed(ret *ast.ReturnStmt, ft *ast.FuncType, result, resultCount int, ctx *textCtx) bool {
	switch {
	case len(ret.Results) == 0:
		names := paramObjects(ft.Results)
		if result >= len(names) || names[result] == nil {
			return false
		}
		return e.binding(textKey{obj: names[result]})
	case len(ret.Results) == 1 && resultCount > 1:
		inner, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
		return ok && e.call(inner, result, ctx)
	case result < len(ret.Results):
		return e.fixed(ret.Results[result], ctx)
	}
	return false
}

// calledWithFixed: every call of the parameter's function passes fixed
// text to it, and nothing else can call the function (callSites).
func (e *textEval) calledWithFixed(slot paramSlot) bool {
	ft, sites, ok := e.callSites(slot)
	if !ok || slot.index < 0 || len(sites) == 0 {
		return false
	}
	if value, ok := e.idx.callers[slot]; ok {
		return value
	}
	if e.params[slot] {
		e.assumed++
		return true
	}
	e.params[slot] = true
	assumed := e.assumed
	fixed := e.fresh(func() bool { return e.sitesPass(ft, slot.index, sites) })
	delete(e.params, slot)
	if e.budget >= 0 && (!fixed || e.assumed == assumed) {
		e.idx.callers[slot] = fixed
	}
	return fixed
}

// fresh evaluates outside the bindings and assumptions of the current
// function.
func (e *textEval) fresh(eval func() bool) bool {
	env, visiting, fields := e.env, e.visiting, e.fieldsOn
	e.env, e.visiting, e.fieldsOn = map[*ast.Object]bool{}, map[textKey]bool{}, map[fieldKey]bool{}
	defer func() { e.env, e.visiting, e.fieldsOn = env, visiting, fields }()
	return eval()
}

func (e *textEval) sitesPass(ft *ast.FuncType, index int, sites []textCall) bool {
	for _, site := range sites {
		if !e.argFixed(ft, index, site.call, site.ctx) {
			return false
		}
	}
	return true
}

// callSites: every call of the parameter's function, when they are all
// known.
func (e *textEval) callSites(slot paramSlot) (*ast.FuncType, []textCall, bool) {
	if slot.lit != nil {
		return e.literalSites(slot.lit)
	}
	if slot.fd == nil || slot.fd.Body == nil {
		return nil, nil, false
	}
	ref, private := e.privateRef(slot.fd)
	if !private || e.idx.funcRefs[ref] {
		return nil, nil, false
	}
	return slot.fd.Type, e.idx.calls[ref], true
}

// literalSites: the calls of a function literal held by a local that is
// only ever called.
func (e *textEval) literalSites(lit *ast.FuncLit) (*ast.FuncType, []textCall, bool) {
	obj := e.idx.closures[lit]
	key := textKey{obj: obj}
	if obj == nil || e.idx.closureRefs[obj] || e.idx.escaped[key] || len(e.idx.defs[key]) != 1 {
		return nil, nil, false
	}
	return lit.Type, e.idx.closureCalls[obj], true
}

// privateRef: the call-site key of a function or method, and whether only
// this package can call it: an unexported function (any function of a main
// package) or an unexported method. Reflection reaches exported methods,
// even in a main package.
func (e *textEval) privateRef(fd *ast.FuncDecl) (string, bool) {
	name := fd.Name.Name
	if fd.Recv != nil {
		return "." + name, !ast.IsExported(name)
	}
	return name, e.visible(name)
}

func fieldCount(fields *ast.FieldList) int {
	if fields == nil {
		return 0
	}
	count := 0
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			count++
		} else {
			count += len(field.Names)
		}
	}
	return count
}

// paramObjects lists a parameter list's objects by position (nil for an
// unnamed or blank parameter).
func paramObjects(fields *ast.FieldList) []*ast.Object {
	var objects []*ast.Object
	if fields == nil {
		return objects
	}
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			objects = append(objects, nil)
			continue
		}
		for _, name := range field.Names {
			objects = append(objects, name.Obj)
		}
	}
	return objects
}

func isVariadic(ft *ast.FuncType) bool {
	params := ft.Params
	if params == nil || len(params.List) == 0 {
		return false
	}
	_, ok := params.List[len(params.List)-1].Type.(*ast.Ellipsis)
	return ok
}
