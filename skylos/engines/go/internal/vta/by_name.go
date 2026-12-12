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
