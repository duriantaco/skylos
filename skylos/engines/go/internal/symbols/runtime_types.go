package symbols

import (
	"go/ast"
	"go/types"
	"strconv"
	"strings"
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

type typeAccess uint8

const (
	allFields     typeAccess = iota
	publicAPI                // external callers can reach exported and embedded fields
	foreignResult            // a return to a missing external type may still have local callers
	privateField             // accessible only locally within such a return
)

type typeView struct {
	t      types.Type
	access typeAccess
}

// runtimeTypes adds a graph node for each type whose values code can hold
// without knowing the type. From such a value Go can reach, through interfaces
// and reflection, the methods of the type and of every type it is made of.
type runtimeTypes struct {
	required     map[string]bool
	nodes        map[typeView]string
	fieldMethods map[string][]string
	link         func(from, to string)
}

func (r *runtimeTypes) node(t types.Type, access typeAccess, scope typeScope) string {
	if t == nil {
		return ""
	}
	t = types.Unalias(t)
	switch t.(type) {
	case *types.Basic, *types.TypeParam:
		return ""
	}
	view := typeView{t, access}
	if id := r.nodes[view]; id != "" {
		return id
	}
	id := "__type:" + strconv.Itoa(len(r.nodes))
	r.nodes[view] = id
	follow := func(part types.Type) {
		if target := r.node(part, access, scope); target != "" {
			r.link(id, target)
		}
	}
	switch t := t.(type) {
	case *types.Named:
		r.named(id, t, follow, scope, access)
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
			field := t.Field(i)
			if field.Exported() || field.Embedded() || access == allFields || access == privateField {
				follow(field.Type())
			} else if access == foreignResult {
				if child := r.node(field.Type(), privateField, scope); child != "" {
					r.link(id, child)
				}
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

func (r *runtimeTypes) named(id string, t *types.Named, follow func(types.Type), scope typeScope, access typeAccess) {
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
			if access == privateField && !r.required[method.Name()] {
				r.fieldMethods[name] = append(r.fieldMethods[name], id)
			} else {
				r.link(id, name)
			}
		}
	}
}

// Keep methods named by any caller of the exact receiver, including dead
// callers whose code must still compile. Edges from type nodes themselves
// are inferred possibilities, not direct references.
func (r *runtimeTypes) keepReferencedMethods(edges map[string]map[string]bool) {
	if len(r.fieldMethods) == 0 {
		return
	}
	for caller, targets := range edges {
		if strings.HasPrefix(caller, "__type:") {
			continue
		}
		for target := range targets {
			for _, id := range r.fieldMethods[target] {
				r.link(id, target)
			}
			// The method body still references its callees. They cannot
			// be deleted independently of the method.
			for _, id := range r.fieldMethods[caller] {
				r.link(id, target)
			}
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
		if id := types.node(exposed.t, allFields, exposed.scope); id != "" {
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
