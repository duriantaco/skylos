package vta

import (
	"go/token"
	"go/types"
	"strings"
)

// Standard packages that look methods up by name on the values they are given:
// net/rpc serves every suitable method of a registered receiver, and a template
// calls the methods its text names.
var byNamePackages = map[string]bool{
	"html/template": true,
	"net/rpc":       true,
	"reflect":       true,
	"text/template": true,
}

// callsMethodsByName reports whether fn may call methods of an interface
// argument that the interface does not list. Nothing is known about a package
// outside the standard library, so each of them may.
func callsMethodsByName(fn *types.Func) bool {
	if fn.Pkg() == nil {
		return false
	}
	path := fn.Pkg().Path()
	return byNamePackages[path] || strings.Contains(strings.Split(path, "/")[0], ".")
}

// escapeMethods keeps the methods of t, and of *t, that keep selects.
func (b *builder) escapeMethods(t types.Type, keep func(string) bool) {
	if t == nil {
		return
	}
	base := derefType(t)
	if isInterfaceType(base) {
		return
	}
	for _, candidate := range []types.Type{base, types.NewPointer(base)} {
		methods := types.NewMethodSet(candidate)
		for i := 0; i < methods.Len(); i++ {
			fn, ok := methods.At(i).Obj().(*types.Func)
			if !ok || !keep(fn.Name()) {
				continue
			}
			if key := FuncKey(fn); key != "" {
				b.graph.EscapedMethods[key] = true
			}
		}
	}
}

// escapeAllMethods keeps every exported method that reflection can reach from
// the values in vs: on the values themselves, and on what their exported
// fields, elements and method results hold. seen carries over between calls:
// what one call keeps, the next need not visit again.
func (b *builder) escapeAllMethods(vs *valueSet, state map[tpgNode]*valueSet, seen map[string]bool) {
	if vs.top {
		if seen["top"] {
			return
		}
		seen["top"] = true
		for _, t := range b.concreteTypes {
			b.escapeReachable(t, state, seen)
		}
		return
	}
	for key := range vs.types {
		b.escapeReachable(b.concreteTypes[key], state, seen)
	}
}

func (b *builder) escapeHeld(node tpgNode, state map[tpgNode]*valueSet, seen map[string]bool) {
	held := state[node]
	if held == nil {
		return
	}
	for key := range held.types {
		b.escapeReachable(b.concreteTypes[key], state, seen)
	}
}

func (b *builder) escapeReachable(t types.Type, state map[tpgNode]*valueSet, seen map[string]bool) {
	if t == nil {
		return
	}
	base := derefType(t)
	key := types.TypeString(base, nil)
	if seen[key] || isInterfaceType(base) {
		return
	}
	seen[key] = true
	if named, ok := types.Unalias(base).(*types.Named); ok && named.Obj().Pkg() != nil && !b.isInModulePkg(named.Obj().Pkg().Path()) {
		return
	}
	b.escapeMethods(base, isExportedMethod)
	methods := types.NewMethodSet(types.NewPointer(base))
	for i := 0; i < methods.Len(); i++ {
		signature, ok := methods.At(i).Type().(*types.Signature)
		if !ok || !isExportedMethod(methods.At(i).Obj().Name()) {
			continue
		}
		for j := 0; j < signature.Results().Len(); j++ {
			b.escapeReachable(signature.Results().At(j).Type(), state, seen)
		}
	}
	switch u := base.Underlying().(type) {
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			field := u.Field(i)
			if !field.Exported() && !field.Embedded() {
				continue
			}
			if isInterfaceType(field.Type()) {
				b.escapeHeld(b.nodeForKey(fieldKeyOnType(base, field)), state, seen)
			} else {
				b.escapeReachable(field.Type(), state, seen)
			}
		}
	case *types.Slice:
		b.escapeElement(t, u.Elem(), state, seen)
	case *types.Array:
		b.escapeElement(t, u.Elem(), state, seen)
	case *types.Map:
		b.escapeElement(t, u.Elem(), state, seen)
	case *types.Chan:
		b.escapeElement(t, u.Elem(), state, seen)
	}
}

func (b *builder) escapeElement(container, element types.Type, state map[tpgNode]*valueSet, seen map[string]bool) {
	if isInterfaceType(element) {
		if key := elemKey(container); key != "" {
			b.escapeHeld(b.nodeForKey(key), state, seen)
		}
		return
	}
	b.escapeReachable(element, state, seen)
}

func isExportedMethod(name string) bool {
	return token.IsExported(name)
}

func isUnnamedContainer(t types.Type) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).(type) {
	case *types.Slice, *types.Array, *types.Map, *types.Chan:
		return true
	}
	return false
}

// seedContainer lets a map or slice passed on as an interface lead back to its
// elements. It has no methods, so it never becomes a call target itself.
func (b *builder) seedContainer(n tpgNode, t types.Type) {
	key := TypeKey(t)
	if n == 0 || key == "" {
		return
	}
	b.concreteTypes[key] = t
	vs := b.ensureSeed(n)
	if vs.types == nil {
		vs.types = map[string]bool{}
	}
	vs.types[key] = true
}
