package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
)

// handedOut follows values that a package gives to code the scan cannot see.
// An RPC server, an ORM or a GUI bridge finds methods on such a value by name,
// so no call to them appears in the source.
type handedOut struct {
	info    *types.Info
	inTree  func(*types.Package) bool
	keep    func(*types.Func)
	seen    map[types.Type]bool
	results []types.Type
}

// keepHandedOutMethods marks the exported methods of values that reach code
// outside the tree. It is used where missing dependencies stop the full proof,
// with whatever types the checker could still establish.
func keepHandedOutMethods(files []reachabilityFile, info *types.Info, inTree func(*types.Package) bool, keep func(*types.Func)) {
	walker := &handedOut{info: info, inTree: inTree, keep: keep, seen: map[types.Type]bool{}}
	for _, file := range files {
		for _, decl := range file.file.Decls {
			walker.results = nil
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if object, ok := info.Defs[fn.Name].(*types.Func); ok {
					walker.results = resultTypes(object.Type())
				}
			}
			walker.walk(decl)
		}
	}
}

func resultTypes(t types.Type) []types.Type {
	signature, ok := t.(*types.Signature)
	if !ok {
		return nil
	}
	out := make([]types.Type, signature.Results().Len())
	for i := range out {
		out[i] = signature.Results().At(i).Type()
	}
	return out
}

func (w *handedOut) walk(root ast.Node) {
	ast.Inspect(root, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncLit:
			outer := w.results
			w.results = resultTypes(w.info.TypeOf(n))
			w.walk(n.Body)
			w.results = outer
			return false
		case *ast.CallExpr:
			w.call(n)
		case *ast.CompositeLit:
			w.composite(n)
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) && n.Tok != token.DEFINE {
				for i, value := range n.Rhs {
					w.give(value, w.info.TypeOf(n.Lhs[i]))
				}
			}
		case *ast.ValueSpec:
			if n.Type != nil {
				for _, value := range n.Values {
					w.give(value, w.info.TypeOf(n.Type))
				}
			}
		case *ast.ReturnStmt:
			if len(n.Results) == len(w.results) {
				for i, value := range n.Results {
					w.give(value, w.results[i])
				}
			}
		case *ast.SendStmt:
			if channel, ok := underlying(w.info.TypeOf(n.Chan)).(*types.Chan); ok {
				w.give(n.Value, channel.Elem())
			}
		}
		return true
	})
}

func (w *handedOut) call(call *ast.CallExpr) {
	callee := w.info.Types[call.Fun]
	if callee.IsType() {
		for _, arg := range call.Args {
			w.give(arg, callee.Type)
		}
		return
	}
	signature, known := underlying(callee.Type).(*types.Signature)
	if callee.IsBuiltin() {
		if len(call.Args) > 1 && !call.Ellipsis.IsValid() {
			if slice, ok := underlying(w.info.TypeOf(call.Args[0])).(*types.Slice); ok {
				for _, arg := range call.Args[1:] {
					w.give(arg, slice.Elem())
				}
			}
		}
		return
	}
	for i, arg := range call.Args {
		var target types.Type
		if known {
			target = parameterType(signature, i, call.Ellipsis.IsValid())
		}
		w.give(arg, target)
	}
}

func parameterType(signature *types.Signature, index int, spread bool) types.Type {
	params := signature.Params()
	last := params.Len() - 1
	if signature.Variadic() && index >= last && !spread {
		if slice, ok := params.At(last).Type().(*types.Slice); ok {
			return slice.Elem()
		}
	}
	if index > last {
		return nil
	}
	return params.At(index).Type()
}

func (w *handedOut) composite(lit *ast.CompositeLit) {
	switch t := underlying(derefPointer(w.info.TypeOf(lit))).(type) {
	case *types.Struct:
		for i, element := range lit.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				var target types.Type
				if key, ok := pair.Key.(*ast.Ident); ok {
					if field, ok := w.info.Uses[key].(*types.Var); ok {
						target = field.Type()
					}
				}
				w.give(pair.Value, target)
			} else if i < t.NumFields() {
				w.give(element, t.Field(i).Type())
			}
		}
	case *types.Slice:
		w.elements(lit, t.Elem())
	case *types.Array:
		w.elements(lit, t.Elem())
	case *types.Map:
		w.elements(lit, t.Elem())
	default:
		w.elements(lit, nil)
	}
}

func (w *handedOut) elements(lit *ast.CompositeLit, target types.Type) {
	for _, element := range lit.Elts {
		if pair, ok := element.(*ast.KeyValueExpr); ok {
			element = pair.Value
		}
		w.give(element, target)
	}
}

// give records value moving into a place of type target. A place whose type is
// unknown, is any, or is an interface from outside the tree hides what happens
// to the value next.
func (w *handedOut) give(value ast.Expr, target types.Type) {
	if !w.hidesValue(target) {
		return
	}
	w.reach(w.info.TypeOf(value))
}

func (w *handedOut) hidesValue(target types.Type) bool {
	if isInvalid(target) {
		return true
	}
	iface, ok := underlying(target).(*types.Interface)
	if !ok {
		return false
	}
	if iface.NumMethods() == 0 {
		return true
	}
	named, ok := types.Unalias(target).(*types.Named)
	return ok && named.Obj().Pkg() != nil && !w.inTree(named.Obj().Pkg())
}

func (w *handedOut) reach(t types.Type) {
	t = derefPointer(t)
	if isInvalid(t) || w.seen[t] {
		return
	}
	w.seen[t] = true
	if named, ok := t.(*types.Named); ok {
		if named.Obj().Pkg() == nil || !w.inTree(named.Obj().Pkg()) {
			return
		}
		methods := types.NewMethodSet(types.NewPointer(named))
		for i := 0; i < methods.Len(); i++ {
			if fn, ok := methods.At(i).Obj().(*types.Func); ok && fn.Exported() {
				w.keep(fn)
			}
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if field := u.Field(i); field.Exported() || field.Embedded() {
				w.reach(field.Type())
			}
		}
	case *types.Slice:
		w.reach(u.Elem())
	case *types.Array:
		w.reach(u.Elem())
	case *types.Map:
		w.reach(u.Elem())
	case *types.Chan:
		w.reach(u.Elem())
	}
}

func isInvalid(t types.Type) bool {
	if t == nil {
		return true
	}
	basic, ok := t.(*types.Basic)
	return ok && basic.Kind() == types.Invalid
}

func underlying(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	return types.Unalias(t).Underlying()
}

func derefPointer(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	t = types.Unalias(t)
	if pointer, ok := t.(*types.Pointer); ok {
		return types.Unalias(pointer.Elem())
	}
	return t
}
