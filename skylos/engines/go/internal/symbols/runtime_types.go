package symbols

import (
	"go/ast"
	"go/types"
	"strconv"
)

// typeScope names objects the way the graph does, seen from one checked package.
type typeScope struct {
	name   func(types.Object) string
	inTree func(*types.Package) bool
	// outside reports that no module of the tree can hold this import path.
	outside func(path string) bool
}

// foreignPackage reports whether an expression names an imported package that
// is not part of the tree.
func (s typeScope) foreignPackage(info *types.Info, expression ast.Expr) bool {
	name, ok := expression.(*ast.Ident)
	if !ok {
		return false
	}
	imported, ok := info.Uses[name].(*types.PkgName)
	return ok && s.outside(imported.Imported().Path())
}

type typeView struct {
	t types.Type
	// api follows only what code outside the package can get at.
	api bool
}

// runtimeTypes adds a graph node for each type whose values code can hold
// without knowing the type. From such a value Go can reach, through interfaces
// and reflection, the methods of the type and of every type it is made of.
type runtimeTypes struct {
	required map[string]bool
	nodes    map[typeView]string
	link     func(from, to string)
}

func (r *runtimeTypes) node(t types.Type, api bool, scope typeScope) string {
	if t == nil {
		return ""
	}
	t = types.Unalias(t)
	switch t.(type) {
	case *types.Basic, *types.TypeParam:
		return ""
	}
	view := typeView{t, api}
	if id := r.nodes[view]; id != "" {
		return id
	}
	id := "__type:" + strconv.Itoa(len(r.nodes))
	r.nodes[view] = id
	follow := func(part types.Type) {
		if target := r.node(part, api, scope); target != "" {
			r.link(id, target)
		}
	}
	switch t := t.(type) {
	case *types.Named:
		r.named(id, t, follow, scope)
	case *types.Map:
		follow(t.Key())
		follow(t.Elem())
	case interface{ Elem() types.Type }:
		follow(t.Elem())
	case *types.Tuple:
		for i := range t.Len() {
			follow(t.At(i).Type())
		}
	case *types.Signature:
		follow(t.Params())
		follow(t.Results())
	case *types.Struct:
		for i := range t.NumFields() {
			if field := t.Field(i); !api || field.Exported() || field.Embedded() {
				follow(field.Type())
			}
		}
	case *types.Interface:
		for i := range t.NumMethods() {
			if method := t.Method(i); method.Exported() {
				follow(method.Type())
			}
		}
	}
	return id
}

func (r *runtimeTypes) named(id string, t *types.Named, follow func(types.Type), scope typeScope) {
	if arguments := t.TypeArgs(); arguments != nil {
		for i := range arguments.Len() {
			follow(arguments.At(i))
		}
	}
	if t.Origin() != t {
		follow(t.Origin())
		return
	}
	if t.Obj().Pkg() == nil || !scope.inTree(t.Obj().Pkg()) {
		return
	}
	follow(t.Underlying())
	for i := range t.NumMethods() {
		method := t.Method(i)
		if ast.IsExported(method.Name()) {
			follow(method.Type())
		} else if !r.required[method.Name()] {
			continue
		}
		if name := scope.name(method); name != "" {
			r.link(id, name)
		}
	}
}

// exposedTypes lists the types that a name spelled outside the checked code may
// give access to: the type so called, and those of the functions, variables and
// fields so called.
type exposedTypes map[string][]exposedType

type exposedType struct {
	t     types.Type
	scope typeScope
}

// held lists the type nodes that spelling a name outside the graph keeps.
func (e exposedTypes) held(name string, types *runtimeTypes) []string {
	var nodes []string
	for _, exposed := range e[name] {
		if id := types.node(exposed.t, false, exposed.scope); id != "" {
			nodes = append(nodes, id)
		}
	}
	return nodes
}

func (e exposedTypes) addPackage(check packageCheck, scope typeScope) {
	if check.info == nil {
		return
	}
	for _, object := range check.info.Defs {
		if object == nil || object.Type() == nil {
			continue
		}
		field := false
		if variable, ok := object.(*types.Var); ok {
			field = variable.IsField()
		}
		_, function := object.(*types.Func)
		if field || function || check.pkg != nil && object.Parent() == check.pkg.Scope() {
			if _, basic := types.Unalias(object.Type()).(*types.Basic); !basic {
				e[object.Name()] = append(e[object.Name()], exposedType{object.Type(), scope})
			}
		}
	}
}
