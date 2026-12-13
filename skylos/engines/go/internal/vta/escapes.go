package vta

import (
	"go/ast"
	"go/types"
)

// escapeWalk follows values handed to code the scan cannot see: the values
// themselves, what their exported fields and elements hold, and what their
// methods and callbacks give back.
type escapeWalk struct {
	b     *builder
	state map[tpgNode]*valueSet
	// The bool says whether every exported method was kept (true) or only
	// those the standard library looks for, such as String.
	types       map[string]bool
	funcs       map[string]bool
	lits        map[*ast.FuncLit]bool
	held        map[heldValue]bool
	implemented map[typedInterface]bool
	everything  bool
}

type heldValue struct {
	node   tpgNode
	iface  *types.Interface
	byName bool
}

func (b *builder) followEscapes(state map[tpgNode]*valueSet) {
	w := &escapeWalk{
		b:           b,
		state:       state,
		types:       map[string]bool{},
		funcs:       map[string]bool{},
		lits:        map[*ast.FuncLit]bool{},
		held:        map[heldValue]bool{},
		implemented: map[typedInterface]bool{},
	}
	for _, esc := range b.escapes {
		if esc.iface != nil {
			w.value(esc.node, esc.iface, esc.byName)
		}
	}
	for _, fe := range b.funcEscapes {
		w.callback(fe)
	}
}

// value keeps what outside code can call on the values node holds, seen
// through iface.
func (w *escapeWalk) value(node tpgNode, iface *types.Interface, byName bool) {
	held := heldValue{node, iface, byName}
	vs := w.state[node]
	if vs == nil || w.held[held] {
		return
	}
	w.held[held] = true
	if vs.top && byName && !w.everything {
		w.everything = true
		for _, t := range w.b.concreteTypes {
			w.reach(t, true)
		}
	}
	for key := range vs.types {
		w.reach(w.b.concreteTypes[key], byName)
		w.interfaceMethods(key, iface)
	}
	// A function wrapped in an adapter (http.HandlerFunc) escapes with it.
	for fn := range vs.funcs {
		w.function(fn, byName)
	}
	for lit := range vs.lits {
		w.literal(lit, "", "", byName)
	}
}

func (w *escapeWalk) interfaceMethods(key string, iface *types.Interface) {
	if iface == nil || iface.NumMethods() == 0 {
		return
	}
	pair := typedInterface{key, iface}
	if w.implemented[pair] || !w.b.implements(pair) {
		return
	}
	w.implemented[pair] = true
	for i := 0; i < iface.NumMethods(); i++ {
		for _, fn := range w.b.resolveInterfaceMethods(key, iface, iface.Method(i).Name(), w.state) {
			w.function(fn, false)
		}
	}
}

// function keeps a function outside code calls, and follows what it returns.
func (w *escapeWalk) function(key string, byName bool) {
	if kept, seen := w.funcs[key]; seen && (kept || !byName) {
		return
	}
	w.funcs[key] = byName
	w.b.graph.EscapedMethods[key] = true
	fn := w.b.inModuleFuncs[key]
	if fn == nil {
		return
	}
	if signature, ok := fn.Type().(*types.Signature); ok {
		w.results(signature, func(i int) tpgNode { return w.b.nodeForRet(key, i) }, byName)
	}
}

func (w *escapeWalk) results(signature *types.Signature, node func(int) tpgNode, byName bool) {
	for i := 0; i < signature.Results().Len(); i++ {
		w.holder(signature.Results().At(i).Type(), node(i), byName)
	}
}

// holder follows a field, an element or a result of type t kept in node.
func (w *escapeWalk) holder(t types.Type, node tpgNode, byName bool) {
	if iface, ok := t.Underlying().(*types.Interface); ok {
		w.value(node, iface, byName)
	} else if isFuncType(t) {
		w.value(node, nil, byName)
	} else {
		w.reach(t, byName)
	}
}

func (w *escapeWalk) reach(t types.Type, byName bool) {
	if t == nil {
		return
	}
	base := derefType(t)
	key := types.TypeString(base, nil)
	if kept, seen := w.types[key]; (seen && (kept || !byName)) || isInterfaceType(base) {
		return
	}
	w.types[key] = byName
	outside := false
	if named, ok := types.Unalias(base).(*types.Named); ok {
		for i := 0; i < named.TypeArgs().Len(); i++ {
			w.reach(named.TypeArgs().At(i), byName)
		}
		outside = named.Obj().Pkg() == nil || !w.b.isInModulePkg(named.Obj().Pkg().Path())
	}
	if !outside {
		w.methods(base, byName)
	}
	switch u := base.Underlying().(type) {
	case *types.Struct:
		if !outside {
			w.fields(base, u, byName)
		}
	case *types.Map:
		if slot := mapKeySlot(u); slot != "" {
			w.holder(u.Key(), w.b.nodeForKey(slot), byName)
		} else {
			w.reach(u.Key(), byName)
		}
		w.element(t, u.Elem(), byName)
	case *types.Slice:
		w.element(t, u.Elem(), byName)
	case *types.Array:
		w.element(t, u.Elem(), byName)
	case *types.Chan:
		w.element(t, u.Elem(), byName)
	}
}

func (w *escapeWalk) methods(base types.Type, byName bool) {
	keep := isCommonStdlibInterfaceMethod
	if byName {
		keep = isExportedMethod
	}
	for _, t := range []types.Type{base, types.NewPointer(base)} {
		set := types.NewMethodSet(t)
		for i := 0; i < set.Len(); i++ {
			fn, ok := set.At(i).Obj().(*types.Func)
			if !ok || !keep(fn.Name()) {
				continue
			}
			if key := FuncKey(fn); key != "" {
				w.function(key, byName)
			}
		}
	}
}

func (w *escapeWalk) fields(base types.Type, u *types.Struct, byName bool) {
	for i := 0; i < u.NumFields(); i++ {
		field := u.Field(i)
		if field.Exported() || field.Embedded() {
			w.holder(field.Type(), w.b.nodeForKey(fieldKeyOnType(base, field)), byName)
		}
	}
}

func (w *escapeWalk) element(container, element types.Type, byName bool) {
	if key := elemKey(container); key != "" {
		w.holder(element, w.b.nodeForKey(key), byName)
	}
}

// callback keeps a function value outside code calls for the caller that
// handed it over.
func (w *escapeWalk) callback(fe funcEscape) {
	vs := w.state[fe.node]
	if vs == nil {
		return
	}
	for fn := range vs.funcs {
		if fe.caller != "" {
			w.b.graph.addEdge(fe.caller, fn)
		} else if fe.pkgPath != "" {
			w.b.graph.addInitEdge(fe.pkgPath, fn)
		}
		w.function(fn, fe.byName)
	}
	for lit := range vs.lits {
		w.literal(lit, fe.caller, fe.pkgPath, fe.byName)
	}
}

func (w *escapeWalk) literal(lit *ast.FuncLit, caller, pkgPath string, byName bool) {
	g := w.b.graph
	for callee := range w.b.litDirect[lit] {
		if caller != "" {
			g.addEdge(caller, callee)
		} else if pkgPath != "" {
			g.addInitEdge(pkgPath, callee)
		} else {
			g.EscapedMethods[callee] = true
		}
	}
	owner := caller
	if caller == "" && pkgPath == "" {
		owner = w.b.litOwner[lit]
	}
	for symbol, sites := range w.b.litExtCalls[lit] {
		for _, site := range sites {
			g.addExternalCall(owner, pkgPath, symbol, site)
		}
	}
	if kept, seen := w.lits[lit]; seen && (kept || !byName) {
		return
	}
	w.lits[lit] = byName
	if signature := w.b.litSigs[lit]; signature != nil {
		w.results(signature, func(i int) tpgNode { return w.b.nodeForLitRet(lit, i) }, byName)
	}
}
