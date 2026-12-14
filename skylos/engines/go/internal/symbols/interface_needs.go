package symbols

import (
	"go/ast"
	"go/types"
)

// interfaceNeeds links the code that uses a type as an interface to the methods
// the type must have for that, called or not. Without one of them the build
// breaks, so such a method is not unused while that code is live.
func (s typeScope) interfaceNeeds(use func(method string)) func(*types.Interface, types.Type) {
	return func(iface *types.Interface, value types.Type) {
		if iface == nil || hasUnknownPart(iface, map[types.Type]bool{}) {
			s.exportedMethods(value, use)
			return
		}
		for i := range iface.NumMethods() {
			method := iface.Method(i)
			object, _, _ := types.LookupFieldOrMethod(value, true, method.Pkg(), method.Name())
			if name := s.method(object); name != "" {
				use(name)
			}
		}
	}
}

func (s typeScope) method(object types.Object) string {
	if _, ok := object.(*types.Func); !ok {
		return ""
	}
	return s.name(object)
}

// exportedMethods are all the methods that an interface of another module could
// ask for.
func (s typeScope) exportedMethods(value types.Type, use func(method string)) {
	if _, ok := types.Unalias(value).(*types.Pointer); !ok {
		value = types.NewPointer(value)
	}
	methods := types.NewMethodSet(value)
	for i := range methods.Len() {
		object := methods.At(i).Obj()
		if name := s.method(object); name != "" && ast.IsExported(object.Name()) {
			use(name)
		}
	}
}

// hasUnknownPart reports whether an interface embeds one the checker could not
// find, so that the list of its methods is too short.
func hasUnknownPart(iface *types.Interface, seen map[types.Type]bool) bool {
	if seen[iface] {
		return false
	}
	seen[iface] = true
	for i := range iface.NumEmbeddeds() {
		embedded := iface.EmbeddedType(i)
		if unknownType(embedded) {
			return true
		}
		if part, ok := embedded.Underlying().(*types.Interface); ok && hasUnknownPart(part, seen) {
			return true
		}
	}
	return false
}

// linkInterfaceNeeds does this for a package whose every type is known.
func (pr *pkgReachability) linkInterfaceNeeds(link func(from, to string), roots map[string]bool) {
	pr.eachConversion(link, roots, func(use func(string)) conversions {
		return conversions{info: pr.info, add: func(types.Type) {}, needs: pr.scope.interfaceNeeds(use)}
	})
}

func (pr *pkgReachability) eachConversion(link func(from, to string), roots map[string]bool, rule func(use func(string)) conversions) {
	for _, file := range pr.files {
		for _, decl := range file.file.Decls {
			use := func(target string) { roots[target] = true }
			if fn, ok := decl.(*ast.FuncDecl); ok {
				use = func(target string) { link(pr.nodes[fn], target) }
			}
			rule(use).inDeclaration(decl)
		}
	}
}

// linkAssertedInterfaces covers code that asks whether a value is an interface
// without calling it, as in _, ok := x.(I). Losing a method changes the answer
// for each type that had them all and that x may hold.
func linkAssertedInterfaces(packages []*pkgReachability, link func(from, to string), roots map[string]bool) {
	var asserted []*types.Interface
	for _, pr := range packages {
		for _, file := range pr.files {
			asserted = append(asserted, assertedInterfaces(file.file, pr.info)...)
		}
	}
	if len(asserted) == 0 {
		return
	}
	for _, pr := range packages {
		pr.eachConversion(link, roots, func(use func(string)) conversions {
			needs := pr.scope.interfaceNeeds(use)
			return conversions{info: pr.info, add: func(value types.Type) {
				for _, iface := range asserted {
					if hasMethodsOf(value, iface) {
						needs(iface, value)
					}
				}
			}}
		})
	}
}

func assertedInterfaces(file *ast.File, info *types.Info) []*types.Interface {
	var found []*types.Interface
	add := func(expression ast.Expr) {
		if t := info.TypeOf(expression); !unknownType(t) {
			if iface, ok := t.Underlying().(*types.Interface); ok && iface.NumMethods() > 0 {
				found = append(found, iface)
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.TypeAssertExpr:
			if n.Type != nil {
				add(n.Type)
			}
		case *ast.TypeSwitchStmt:
			for _, statement := range n.Body.List {
				for _, choice := range statement.(*ast.CaseClause).List {
					add(choice)
				}
			}
		}
		return true
	})
	return found
}

// hasMethodsOf compares names only: packages are checked one by one, so equal
// parameter types can be different objects.
func hasMethodsOf(value types.Type, iface *types.Interface) bool {
	for i := range iface.NumMethods() {
		method := iface.Method(i)
		object, _, _ := types.LookupFieldOrMethod(value, false, method.Pkg(), method.Name())
		if _, ok := object.(*types.Func); !ok {
			return false
		}
	}
	return true
}
