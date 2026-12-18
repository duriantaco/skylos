package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
)

// Generic code in these packages moves values of its type arguments around. It
// asks them for no method beyond the ones its constraints name.
var containerPackages = map[string]bool{
	"cmp": true, "iter": true, "maps": true, "slices": true, "sync": true, "sync/atomic": true,
}

// conversions finds the types whose values become interface values in a piece of
// code. Go can call a method that nothing names only on such a value. Where the
// checker could not tell what receives a value, the value counts as converted.
type conversions struct {
	info *types.Info
	add  func(types.Type)
	// partial is set when names or types may be missing.
	partial bool
	// addForeignResult reports whether a return to an unresolved type was handled.
	addForeignResult func(ast.Expr, types.Type) bool
}

func (c conversions) inDeclaration(decl ast.Decl) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		c.walk(decl, nil, nil)
		return
	}
	var signature *types.Signature
	if object := c.info.Defs[fn.Name]; object != nil {
		signature, _ = object.Type().(*types.Signature)
	}
	c.walk(fn, signature, fn.Type.Results)
}

func (c conversions) walk(root ast.Node, enclosing *types.Signature, results *ast.FieldList) {
	ast.Inspect(root, func(node ast.Node) bool {
		if expression, ok := node.(ast.Expr); ok && c.partial && unknownType(c.info.TypeOf(expression)) {
			c.operands(expression)
		}
		switch n := node.(type) {
		case *ast.FuncLit:
			signature, _ := c.info.TypeOf(n).(*types.Signature)
			c.walk(n.Type, nil, nil)
			c.walk(n.Body, signature, n.Type.Results)
			return false
		case *ast.Ident:
			c.typeArguments(n)
		case *ast.CallExpr:
			c.call(n)
		case *ast.CompositeLit:
			c.literal(n)
		case *ast.AssignStmt:
			if n.Tok == token.ASSIGN || n.Tok == token.DEFINE {
				c.assign(c.typesOf(n.Lhs), n.Rhs, nil)
			}
		case *ast.ValueSpec:
			if n.Type != nil {
				targets := make([]ast.Expr, len(n.Names))
				for i, name := range n.Names {
					targets[i] = n.Type
					if name.Name == "_" {
						targets[i] = name
					}
				}
				c.assign(c.typesOf(targets), n.Values, nil)
			}
		case *ast.ReturnStmt:
			if enclosing != nil {
				c.assign(tupleTypes(enclosing.Results()), n.Results, results)
			} else {
				for _, result := range c.typesOf(n.Results) {
					c.add(result)
				}
			}
		case *ast.SendStmt:
			if channel, ok := underlying(c.info.TypeOf(n.Chan)).(*types.Chan); ok {
				c.convert(channel.Elem(), c.info.TypeOf(n.Value))
			} else {
				c.add(c.info.TypeOf(n.Value))
			}
		case *ast.IndexExpr:
			table := c.info.TypeOf(n.X)
			if known, ok := underlying(table).(*types.Map); ok {
				c.convert(known.Key(), c.info.TypeOf(n.Index))
			} else if _, generic := table.(*types.TypeParam); generic || !c.knows(n.X) {
				c.add(c.info.TypeOf(n.Index))
			}
		case *ast.IndexListExpr:
			if !c.knows(n.X) {
				for _, index := range n.Indices {
					c.add(c.info.TypeOf(index))
				}
			}
		case *ast.RangeStmt:
			c.rangeTargets(n)
		}
		return true
	})
}

// operands covers an expression whose own type got lost, as in sorter(x) or
// list[x] with an unknown x. Its value can only come from its parts.
func (c conversions) operands(expression ast.Expr) {
	var parts []ast.Expr
	switch e := expression.(type) {
	case *ast.CallExpr:
		parts = append(append(parts, e.Fun), e.Args...)
	case *ast.IndexExpr:
		parts = append(parts, e.X)
	case *ast.IndexListExpr:
		parts = append(parts, e.X)
	case *ast.SliceExpr:
		parts = append(parts, e.X)
	case *ast.StarExpr:
		parts = append(parts, e.X)
	case *ast.UnaryExpr:
		parts = append(parts, e.X)
	case *ast.BinaryExpr:
		parts = append(parts, e.X, e.Y)
	case *ast.TypeAssertExpr:
		parts = append(parts, e.Type)
	}
	for _, part := range parts {
		if part != nil {
			c.add(c.info.TypeOf(part))
		}
	}
}

// discarded is the target of an assignment to the blank identifier.
var discarded types.Type = types.Typ[types.UntypedNil]

func (c conversions) convert(target, value types.Type) {
	if value == nil || types.IsInterface(value) {
		return
	}
	if unknownType(target) || types.IsInterface(target) {
		c.add(value)
	}
}

func unknownType(t types.Type) bool {
	return t == nil || t == types.Typ[types.Invalid]
}

func (c conversions) knows(expression ast.Expr) bool {
	if name, ok := expression.(*ast.Ident); ok {
		return c.info.Uses[name] != nil
	}
	if selector, ok := expression.(*ast.SelectorExpr); ok && c.info.Uses[selector.Sel] != nil {
		return true
	}
	return !unknownType(c.info.TypeOf(expression))
}

func (c conversions) assign(targets []types.Type, values []ast.Expr, results *ast.FieldList) {
	given := c.typesOf(values)
	if len(values) == 1 && len(targets) > 1 {
		if tuple, ok := given[0].(*types.Tuple); ok {
			given = tupleTypes(tuple)
		}
	}
	// Only pair a result expression with its declared type when unambiguous.
	explicitResults := c.addForeignResult != nil && results != nil && len(results.List) == len(targets) && len(values) == len(targets)
	for i := range min(len(targets), len(given)) {
		if explicitResults && unknownType(targets[i]) && c.addForeignResult(results.List[i].Type, given[i]) {
			continue
		}
		c.convert(targets[i], given[i])
	}
}

func (c conversions) call(call *ast.CallExpr) {
	called, known := c.info.Types[call.Fun]
	arguments := c.typesOf(call.Args)
	if len(arguments) == 1 {
		if tuple, ok := arguments[0].(*types.Tuple); ok {
			arguments = tupleTypes(tuple)
		}
	}
	if known && called.IsType() {
		for _, argument := range arguments {
			c.convert(called.Type, argument)
		}
		return
	}
	if known && called.IsBuiltin() {
		c.builtin(call, arguments)
		return
	}
	signature, ok := underlying(called.Type).(*types.Signature)
	if !ok {
		for _, argument := range arguments {
			c.add(argument)
		}
		return
	}
	parameters := tupleTypes(signature.Params())
	for i, argument := range arguments {
		if signature.Variadic() && i >= len(parameters)-1 {
			last := parameters[len(parameters)-1]
			if rest, ok := underlying(last).(*types.Slice); ok && !call.Ellipsis.IsValid() {
				last = rest.Elem()
			}
			c.convert(last, argument)
		} else if i < len(parameters) {
			c.convert(parameters[i], argument)
		}
	}
}

// builtin treats every value handed to a built-in that may store it in an
// interface as converted, whichever built-in it is.
func (c conversions) builtin(call *ast.CallExpr, arguments []types.Type) {
	if len(arguments) == 0 || call.Ellipsis.IsValid() {
		return
	}
	if name, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && name.Name == "panic" {
		c.add(arguments[0])
		return
	}
	if unknownType(arguments[0]) {
		for _, value := range arguments[1:] {
			c.add(value)
		}
		return
	}
	switch container := underlying(arguments[0]).(type) {
	case *types.Slice:
		for _, value := range arguments[1:] {
			c.convert(container.Elem(), value)
		}
	case *types.Map:
		for _, key := range arguments[1:] {
			c.convert(container.Key(), key)
		}
	default:
		if types.IsInterface(arguments[0]) {
			for _, value := range arguments {
				c.add(value)
			}
		}
	}
}

func (c conversions) literal(literal *ast.CompositeLit) {
	switch t := underlying(dereferenced(c.info.TypeOf(literal))).(type) {
	case *types.Struct:
		for i, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				var field types.Type
				if key, ok := pair.Key.(*ast.Ident); ok && c.info.Uses[key] != nil {
					field = c.info.Uses[key].Type()
				}
				c.convert(field, c.info.TypeOf(pair.Value))
			} else if i < t.NumFields() {
				c.convert(t.Field(i).Type(), c.info.TypeOf(element))
			}
		}
	case *types.Map:
		for _, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				c.convert(t.Key(), c.info.TypeOf(pair.Key))
				c.convert(t.Elem(), c.info.TypeOf(pair.Value))
			}
		}
	case interface{ Elem() types.Type }:
		for _, element := range literal.Elts {
			c.convert(t.Elem(), c.info.TypeOf(elementValue(element)))
		}
	default:
		for _, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				c.add(c.info.TypeOf(pair.Key))
			}
			c.add(c.info.TypeOf(elementValue(element)))
		}
	}
}

func elementValue(element ast.Expr) ast.Expr {
	if pair, ok := element.(*ast.KeyValueExpr); ok {
		return pair.Value
	}
	return element
}

func (c conversions) rangeTargets(loop *ast.RangeStmt) {
	if loop.Tok != token.ASSIGN {
		return
	}
	for _, target := range []ast.Expr{loop.Key, loop.Value} {
		if target != nil && c.info.TypeOf(target) != nil && types.IsInterface(c.info.TypeOf(target)) {
			c.add(c.info.TypeOf(loop.X))
		}
	}
}

// typeArguments covers generic code, which can turn a value of its type
// parameter into an interface value or call the methods of its constraint.
func (c conversions) typeArguments(name *ast.Ident) {
	instance, ok := c.info.Instances[name]
	if !ok {
		return
	}
	object := c.info.Uses[name]
	container := object != nil && object.Pkg() != nil && containerPackages[object.Pkg().Path()]
	parameters := typeParameters(object)
	for i := range instance.TypeArgs.Len() {
		argument := instance.TypeArgs.At(i)
		if container && parameters != nil && i < parameters.Len() {
			constraint, _ := parameters.At(i).Constraint().Underlying().(*types.Interface)
			if constraint != nil && constraint.NumMethods() == 0 {
				continue
			}
		}
		if !types.IsInterface(argument) {
			c.add(argument)
		}
	}
}

func typeParameters(object types.Object) *types.TypeParamList {
	switch o := object.(type) {
	case *types.Func:
		return o.Type().(*types.Signature).TypeParams()
	case *types.TypeName:
		if named, ok := o.Type().(*types.Named); ok {
			return named.TypeParams()
		}
	}
	return nil
}

func (c conversions) typesOf(expressions []ast.Expr) []types.Type {
	list := make([]types.Type, len(expressions))
	for i, expression := range expressions {
		list[i] = c.info.TypeOf(expression)
		if name, ok := expression.(*ast.Ident); ok && name.Name == "_" {
			list[i] = discarded
		}
	}
	return list
}

func tupleTypes(tuple *types.Tuple) []types.Type {
	list := make([]types.Type, tuple.Len())
	for i := range list {
		list[i] = tuple.At(i).Type()
	}
	return list
}

func underlying(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	return t.Underlying()
}

func dereferenced(t types.Type) types.Type {
	if pointer, ok := underlying(t).(*types.Pointer); ok {
		return pointer.Elem()
	}
	return t
}

// A package-level var _ I = value requires an implementation at compile time.
// It neither exposes the rest of the method set nor calls the method body.
func (c packageCheck) requiredMethods(scope typeScope, required map[string]bool) {
	for _, file := range c.files {
		for _, declaration := range file.file.Decls {
			group, ok := declaration.(*ast.GenDecl)
			if !ok || group.Tok != token.VAR {
				continue
			}
			for _, entry := range group.Specs {
				spec := entry.(*ast.ValueSpec)
				if spec.Type != nil && len(spec.Values) > 0 {
					c.interfaceCheck(spec, scope, required)
				}
			}
		}
	}
}

func (c packageCheck) interfaceCheck(spec *ast.ValueSpec, scope typeScope, required map[string]bool) {
	iface, ok := underlying(c.info.TypeOf(spec.Type)).(*types.Interface)
	if !ok || iface.NumMethods() == 0 {
		return
	}
	values := conversions{info: c.info}.typesOf(spec.Values)
	if tuple, ok := values[0].(*types.Tuple); ok && len(values) == 1 {
		values = tupleTypes(tuple)
	}
	for i, id := range spec.Names {
		if id.Name != "_" || i >= len(values) {
			continue
		}
		value := values[i]
		if unknownType(value) || types.IsInterface(value) || !types.Implements(value, iface) {
			continue
		}
		for j := range iface.NumMethods() {
			method := iface.Method(j)
			object, _, _ := types.LookupFieldOrMethod(value, false, method.Pkg(), method.Name())
			if name := scope.name(object); name != "" {
				required[name] = true
			}
		}
	}
}
