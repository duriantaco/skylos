package analyzer

import (
	"go/ast"
	"go/token"
)

// textWalker records, for one file, every assignment to a local, a package
// variable and a struct field, every call of a package function, and every
// use that could change a value behind those assignments.
type textWalker struct {
	idx   *sqlTextIndex
	ctx   *textCtx
	stack []ast.Node
	// the type of each literal, an elided one taken from its parent's
	types map[*ast.CompositeLit]ast.Expr
}

func (w *textWalker) walk(root ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			w.stack = w.stack[:len(w.stack)-1]
			return false
		}
		w.visit(n)
		w.stack = append(w.stack, n)
		return true
	})
}

func (w *textWalker) parent(depth int) ast.Node {
	if len(w.stack) < depth {
		return nil
	}
	return w.stack[len(w.stack)-depth]
}

func (w *textWalker) visit(n ast.Node) {
	switch node := n.(type) {
	case *ast.FuncDecl:
		w.addParams(node)
		w.addResults(node.Type.Results)
	case *ast.FuncLit:
		w.addLitParams(node)
		w.addResults(node.Type.Results)
	case *ast.AssignStmt:
		w.assign(node)
	case *ast.ValueSpec:
		w.localSpec(node)
	case *ast.RangeStmt:
		w.rangeDef(node.Key, node.X, true)
		w.rangeDef(node.Value, node.X, false)
	case *ast.CompositeLit:
		w.fieldLiteral(node)
	case *ast.CallExpr:
		w.callSite(node)
		w.bufferWrite(node)
	case *ast.Ident, *ast.SelectorExpr, *ast.IndexExpr, *ast.SliceExpr, *ast.StarExpr:
		w.use(node.(ast.Expr))
	}
}

func (w *textWalker) addParams(fd *ast.FuncDecl) {
	for _, obj := range paramObjects(fd.Recv) {
		if obj != nil {
			w.idx.params[obj] = paramSlot{fd: fd, index: -1}
		}
	}
	for index, obj := range paramObjects(fd.Type.Params) {
		if obj != nil {
			w.idx.params[obj] = paramSlot{fd: fd, index: index}
		}
	}
}

func (w *textWalker) addLitParams(lit *ast.FuncLit) {
	for index, obj := range paramObjects(lit.Type.Params) {
		if obj != nil {
			w.idx.params[obj] = paramSlot{lit: lit, index: index}
		}
	}
	holder := w.litHolder(lit)
	if holder != nil && holder.Obj != nil && holder.Obj.Kind == ast.Var && !w.idx.topLevel[w.specOf(holder)] {
		w.idx.closures[lit] = holder.Obj
	}
}

// litHolder: the variable a function literal is assigned to, if any.
func (w *textWalker) litHolder(lit *ast.FuncLit) *ast.Ident {
	switch p := w.parent(1).(type) {
	case *ast.AssignStmt:
		if i := argIndex(p.Rhs, lit); i >= 0 && len(p.Lhs) == len(p.Rhs) {
			id, _ := p.Lhs[i].(*ast.Ident)
			return id
		}
	case *ast.ValueSpec:
		if i := argIndex(p.Values, lit); i >= 0 && len(p.Names) == len(p.Values) {
			return p.Names[i]
		}
	}
	return nil
}

func (w *textWalker) specOf(id *ast.Ident) *ast.ValueSpec {
	spec, _ := id.Obj.Decl.(*ast.ValueSpec)
	return spec
}

func (w *textWalker) addResults(fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			if name.Obj != nil {
				key := textKey{obj: name.Obj}
				w.idx.defs[key] = append(w.idx.defs[key], textDef{zero: true, ctx: w.ctx})
			}
		}
	}
}

func (w *textWalker) localSpec(spec *ast.ValueSpec) {
	if w.idx.topLevel[spec] {
		return
	}
	for i, name := range spec.Names {
		if name.Obj != nil {
			key := textKey{obj: name.Obj}
			w.idx.defs[key] = append(w.idx.defs[key], specDef(spec, i, w.ctx))
		}
	}
}

func (w *textWalker) assign(node *ast.AssignStmt) {
	for i, lhs := range node.Lhs {
		var def textDef
		switch {
		case len(node.Lhs) == len(node.Rhs):
			def = textDef{value: node.Rhs[i], ctx: w.ctx}
		case len(node.Rhs) == 1:
			if call, ok := ast.Unparen(node.Rhs[0]).(*ast.CallExpr); ok {
				def = textDef{call: call, index: i, ctx: w.ctx}
			} else if i == 0 {
				def = textDef{value: node.Rhs[0], ctx: w.ctx} // v, ok := m[k], x.(T) or <-ch
			} else {
				def = textDef{value: &ast.Ident{Name: "true"}, ctx: w.ctx}
			}
		default:
			def = textDef{unknown: true}
		}
		w.write(lhs, def)
	}
}

// write records def as assigned through the target expression.
func (w *textWalker) write(target ast.Expr, def textDef) {
	root, selectors := accessPath(target)
	keys := indexKeys(target, w.ctx)
	for _, sel := range selectors {
		for _, d := range append([]textDef{def}, keys...) {
			w.idx.addField(fieldKey{w.idx.fieldOwner(sel), sel.Sel.Name}, d)
		}
	}
	if root == nil {
		return
	}
	if _, deref := target.(*ast.StarExpr); deref && len(selectors) == 0 {
		return // *p = v writes what p points to; taking that address escaped it
	}
	key, ok := w.idx.keyOf(root)
	if !ok {
		return
	}
	if len(selectors) > 0 {
		def.field = selectors[len(selectors)-1].Sel.Name
	}
	w.idx.defs[key] = append(w.idx.defs[key], def)
	w.idx.defs[key] = append(w.idx.defs[key], keys...)
}

func (w *textWalker) rangeDef(target ast.Expr, over ast.Expr, key bool) {
	if target != nil {
		w.write(target, textDef{rangeOf: over, key: key, ctx: w.ctx})
	}
}

// fieldLiteral records the fields a struct literal sets.
func (w *textWalker) fieldLiteral(lit *ast.CompositeLit) {
	typ := lit.Type
	if typ == nil {
		typ = w.elidedType(lit)
	}
	w.types[lit] = typ
	owner := w.idx.structOfType(typ, 0)
	if owner == nil {
		w.unresolvedLiteral(lit, typ)
		return
	}
	names := structFieldNames(owner)
	for i, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				w.idx.addField(fieldKey{owner, key.Name}, textDef{value: kv.Value, ctx: w.ctx})
			}
		} else if i < len(names) {
			w.idx.addField(fieldKey{owner, names[i]}, textDef{value: elt, ctx: w.ctx})
		}
	}
}

// unresolvedLiteral: a literal whose type is not a struct of this package
// (a slice, a map, another package's type) sets no field this package
// declares; only a struct literal of unknown type might.
func (w *textWalker) unresolvedLiteral(lit *ast.CompositeLit, typ ast.Expr) {
	switch t := w.idx.underlying(typ, 0).(type) {
	case *ast.ArrayType, *ast.MapType, *ast.SelectorExpr:
		return
	case *ast.Ident:
		if w.idx.typeSpecs[t.Name] != nil || predeclaredTypes[t.Name] {
			return
		}
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				w.idx.addField(fieldKey{nil, key.Name}, textDef{value: kv.Value, ctx: w.ctx})
			}
			continue
		}
		w.idx.positionalUnknown = true
	}
}

// elidedType: the element type an enclosing literal gives a literal written
// without one ([]T{{...}}, map[K]T{k: {...}}).
func (w *textWalker) elidedType(lit *ast.CompositeLit) ast.Expr {
	var outer *ast.CompositeLit
	isKey := false
	switch p := w.parent(1).(type) {
	case *ast.CompositeLit:
		outer = p
	case *ast.KeyValueExpr:
		outer, _ = w.parent(2).(*ast.CompositeLit)
		isKey = p.Key == ast.Expr(lit)
	}
	if outer == nil {
		return nil
	}
	elem := w.idx.elemType(w.types[outer], isKey)
	if star, ok := elem.(*ast.StarExpr); ok {
		return star.X // []*T{{...}} is []*T{&T{...}}
	}
	return elem
}

func (w *textWalker) callSite(call *ast.CallExpr) {
	if ref, ok := w.calleeRef(call.Fun); ok {
		w.idx.calls[ref] = append(w.idx.calls[ref], textCall{call, w.ctx})
	}
}

// calleeRef names the package function (by name) or method (by "." +
// name) a call may reach.
func (w *textWalker) calleeRef(fun ast.Expr) (string, bool) {
	fun = ast.Unparen(fun)
	if generic := instantiated(fun); generic != nil {
		fun = generic
	}
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name, w.packageFunc(f)
	case *ast.SelectorExpr:
		return "." + f.Sel.Name, !w.isImportName(f.X)
	}
	return "", false
}

// instantiated: the generic function an instantiation f[T] names.
func instantiated(fun ast.Expr) ast.Expr {
	switch f := fun.(type) {
	case *ast.IndexExpr:
		return f.X
	case *ast.IndexListExpr:
		return f.X
	}
	return nil
}

// packageFunc: id names a function declared in the package.
func (w *textWalker) packageFunc(id *ast.Ident) bool {
	return len(w.idx.funcs[id.Name]) > 0 && (id.Obj == nil || id.Obj.Kind == ast.Fun)
}

// isImportName: x names an imported package.
func (w *textWalker) isImportName(x ast.Expr) bool {
	id, ok := x.(*ast.Ident)
	return ok && id.Obj == nil && w.ctx.imports[id.Name] != "" && !w.idx.vars[id.Name]
}

// use records a read of an access path (x, x.f, x[i].f...) that could change
// what it reads behind the recorded assignments: its address taken, a
// method called on it, or, for a collection, an alias or a call that could
// write into it. A function named other than as a callee is a value whose
// callers are unknown.
func (w *textWalker) use(path ast.Expr) {
	parent := w.parent(1)
	if innerPath(path, parent) {
		return
	}
	w.functionValue(path, parent)
	u, ok := w.pathUse(path)
	if !ok {
		return
	}
	if u.hasKey && u.root == path && u.key.obj != nil {
		w.closureUse(u.key.obj, path, parent)
	}
	if !w.bufferAccess(path, parent) {
		u.record(parent)
	}
}

// pathUse: the binding and fields a path reads, if it reads any.
func (w *textWalker) pathUse(path ast.Expr) (pathUse, bool) {
	root, selectors := accessPath(path)
	key, hasKey := w.idx.keyOf(root)
	u := pathUse{w: w, path: path, root: root, selectors: selectors, key: key, hasKey: hasKey}
	return u, hasKey || len(selectors) > 0
}

// innerPath: path is part of a longer access path, or a declared name,
// which the walker records instead.
func innerPath(path ast.Expr, parent ast.Node) bool {
	if outer, ok := parent.(ast.Expr); ok && pathParent(outer, path) {
		return true
	}
	if sel, ok := parent.(*ast.SelectorExpr); ok && sel.Sel == path {
		return true
	}
	_, declared := parent.(*ast.FuncDecl)
	return declared
}

// aliasedBy: parent stores the value path reads somewhere else.
func aliasedBy(parent ast.Node, path ast.Expr) bool {
	switch p := parent.(type) {
	case *ast.AssignStmt:
		return containsExpr(p.Rhs, path)
	case *ast.ValueSpec:
		return containsExpr(p.Values, path)
	case *ast.KeyValueExpr:
		return p.Value == path
	case *ast.CompositeLit, *ast.SendStmt, *ast.ReturnStmt:
		return true
	}
	return false
}

// pathUse is one read of an access path: the binding at its root and the
// fields it selects.
type pathUse struct {
	w         *textWalker
	path      ast.Expr
	root      *ast.Ident
	selectors []*ast.SelectorExpr
	key       textKey
	hasKey    bool
}

// record notes what parent does with the value the path reads.
func (u pathUse) record(parent ast.Node) {
	switch p := parent.(type) {
	case *ast.UnaryExpr:
		if p.Op == token.AND {
			u.escape(u.selectors)
		}
	case *ast.CallExpr:
		u.callArg(p)
	default:
		if aliasedBy(parent, u.path) {
			u.risky()
		}
	}
}

func (u pathUse) mark(bindings map[textKey]bool, fields map[fieldKey]bool, selectors []*ast.SelectorExpr) {
	if u.hasKey {
		bindings[u.key] = true
	}
	for _, sel := range selectors {
		fields[fieldKey{u.w.idx.fieldOwner(sel), sel.Sel.Name}] = true
	}
}

func (u pathUse) escape(selectors []*ast.SelectorExpr) {
	u.mark(u.w.idx.escaped, u.w.idx.fieldEscaped, selectors)
}

// risky: handing over text or a number copies it; only a collection can be
// written through the copy.
func (u pathUse) risky() {
	if u.root != u.path && u.w.idx.isTextType(u.w.idx.typeExprOf(u.path, 0)) {
		return
	}
	u.mark(u.w.idx.risky, u.w.idx.fieldRisky, u.selectors)
}

// callArg: a method called on the path escapes its receiver; an argument
// passed to a package function is checked against that function; any other
// call that might write into it makes it risky.
func (u pathUse) callArg(call *ast.CallExpr) {
	if call.Fun == u.path {
		if len(u.selectors) > 0 {
			u.escape(u.selectors[1:])
		}
		return
	}
	if use, ok := u.w.packageArg(call, u.path); ok {
		u.passed(use)
		return
	}
	if !u.w.readOnlyArg(call, u.path) {
		u.risky()
	}
}

func (u pathUse) passed(use argUse) {
	idx := u.w.idx
	if u.hasKey {
		idx.argUses[u.key] = append(idx.argUses[u.key], use)
	}
	for _, sel := range u.selectors {
		field := fieldKey{idx.fieldOwner(sel), sel.Sel.Name}
		idx.fieldArgUses[field] = append(idx.fieldArgUses[field], use)
	}
}

// Methods of strings.Builder and bytes.Buffer that write text into it (its
// recorded values) or read it, without exposing it to other writers.
var bufferMethods = map[string]bool{
	"Write": true, "WriteString": true, "WriteByte": true, "WriteRune": true,
	"String": true, "Len": true, "Cap": true, "Grow": true, "Reset": true,
}

// bufferWrite records the text written into an in-memory buffer as values
// of the buffer.
func (w *textWalker) bufferWrite(call *ast.CallExpr) {
	a := w.idx.a
	a.imports = w.ctx.imports
	buffer, args := a.bufferWrite(call, w.ctx.ft)
	if buffer == nil {
		return
	}
	if unary, ok := buffer.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		buffer = unary.X
	}
	root, selectors := accessPath(buffer)
	key, ok := w.idx.keyOf(root)
	if !ok || len(selectors) > 0 || !w.isBuffer(buffer) {
		return
	}
	for _, arg := range args {
		w.idx.defs[key] = append(w.idx.defs[key], textDef{value: arg, ctx: w.ctx})
	}
}

func (w *textWalker) bufferAccess(path ast.Expr, parent ast.Node) bool {
	if sel, ok := path.(*ast.SelectorExpr); ok {
		return w.bufferMethodCall(sel, parent)
	}
	if _, isIdent := path.(*ast.Ident); !isIdent || !w.isBuffer(path) {
		return false
	}
	ref, ok := parent.(*ast.UnaryExpr)
	return ok && ref.Op == token.AND && w.writesIntoBuffer(ref)
}

func (w *textWalker) bufferMethodCall(sel *ast.SelectorExpr, parent ast.Node) bool {
	call, isCall := parent.(*ast.CallExpr)
	_, isIdent := sel.X.(*ast.Ident)
	return isCall && isIdent && call.Fun == ast.Expr(sel) && bufferMethods[sel.Sel.Name] && w.isBuffer(sel.X)
}

// writesIntoBuffer: &b is the buffer a fmt.Fprint* or io.WriteString call
// writes into.
func (w *textWalker) writesIntoBuffer(ref *ast.UnaryExpr) bool {
	call, ok := w.parent(2).(*ast.CallExpr)
	if !ok || len(call.Args) == 0 || call.Args[0] != ast.Expr(ref) {
		return false
	}
	w.idx.a.imports = w.ctx.imports
	buffer, _ := w.idx.a.bufferWrite(call, w.ctx.ft)
	return buffer == ast.Expr(ref)
}

func (w *textWalker) isBuffer(expr ast.Expr) bool {
	return isTextBuffer(w.typeOf(expr))
}

// closureUse records a call through a local, or its use as a value.
func (w *textWalker) closureUse(obj *ast.Object, path ast.Expr, parent ast.Node) {
	switch p := parent.(type) {
	case *ast.CallExpr:
		if p.Fun == path {
			w.idx.closureCalls[obj] = append(w.idx.closureCalls[obj], textCall{p, w.ctx})
			return
		}
	case *ast.AssignStmt:
		if containsExpr(p.Lhs, path) {
			return
		}
	case *ast.ValueSpec:
		for _, name := range p.Names {
			if ast.Expr(name) == path {
				return
			}
		}
	}
	w.idx.closureRefs[obj] = true
}

func (w *textWalker) packageArg(call *ast.CallExpr, arg ast.Expr) (argUse, bool) {
	index := argIndex(call.Args, arg)
	if index < 0 || call.Ellipsis.IsValid() && index == len(call.Args)-1 {
		return argUse{}, false
	}
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return argUse{fun.Name, index}, w.packageFunc(fun)
	case *ast.SelectorExpr:
		recv := w.typeOf(fun.X)
		return argUse{"." + fun.Sel.Name, index}, recv.pkg == "" && len(w.idx.methods[recv.name][fun.Sel.Name]) > 0
	}
	return argUse{}, false
}

// argIndex: the position of expr in list, or -1.
func argIndex[T ast.Expr](list []ast.Expr, expr T) int {
	for i, item := range list {
		if item == ast.Expr(expr) {
			return i
		}
	}
	return -1
}

// typeOf: the declared type of expr, from the package's declarations or,
// failing that, the function's resolved types.
func (w *textWalker) typeOf(expr ast.Expr) typeRef {
	ref := typeOfExpr(w.idx.typeExprOf(expr, 0), w.ctx.imports)
	if !ref.known() {
		w.idx.a.imports = w.ctx.imports
		ref = w.idx.a.resolveType(expr, w.ctx.ft, 0)
	}
	return ref
}

func (w *textWalker) functionValue(path ast.Expr, parent ast.Node) {
	if w.isCallee(path, parent) {
		return
	}
	switch p := path.(type) {
	case *ast.Ident:
		if w.packageFunc(p) {
			w.idx.funcRefs[p.Name] = true
		}
	case *ast.SelectorExpr:
		w.idx.funcRefs["."+p.Sel.Name] = true
	}
}

// isCallee: path is called, directly or as an instantiated generic.
func (w *textWalker) isCallee(path ast.Expr, parent ast.Node) bool {
	if call, ok := parent.(*ast.CallExpr); ok && call.Fun == path {
		return true
	}
	index, ok := parent.(ast.Expr)
	if !ok || instantiated(index) != path {
		return false
	}
	call, ok := w.parent(2).(*ast.CallExpr)
	return ok && call.Fun == index
}

func containsExpr(list []ast.Expr, expr ast.Expr) bool {
	for _, item := range list {
		if item == expr {
			return true
		}
	}
	return false
}

// pathParent: outer extends the access path inner (inner.f, inner[i]...).
func pathParent(outer, inner ast.Expr) bool {
	switch o := outer.(type) {
	case *ast.SelectorExpr:
		return o.X == inner
	case *ast.IndexExpr:
		return o.X == inner
	case *ast.SliceExpr:
		return o.X == inner
	case *ast.StarExpr:
		return o.X == inner
	case *ast.ParenExpr:
		return o.X == inner
	}
	return false
}

func (w *textWalker) readOnlyArg(call *ast.CallExpr, arg ast.Expr) bool {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return fun.Obj == nil && !w.idx.otherDecls[fun.Name] && builtinReadsOnly(fun.Name, call, arg)
	case *ast.ArrayType:
		return true
	case *ast.SelectorExpr:
		if !w.isImportName(fun.X) {
			return false
		}
		importPath := w.ctx.imports[fun.X.(*ast.Ident).Name]
		return textReadOnlyPackages[importPath] && !(importPath == "slices" && slicesWriters[fun.Sel.Name])
	}
	return false
}

// builtinReadsOnly: the builtin function or conversion reads arg without
// writing into it.
func builtinReadsOnly(name string, call *ast.CallExpr, arg ast.Expr) bool {
	switch name {
	case "len", "cap", "delete", "min", "max", "string", "print", "println":
		return true
	case "append":
		// append(s[:n], v) writes v into the array s[:n] shares.
		_, resliced := ast.Unparen(arg).(*ast.SliceExpr)
		return call.Args[0] != arg || !resliced
	case "copy":
		return len(call.Args) == 2 && call.Args[1] == arg
	}
	return predeclaredTypes[name]
}
