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
	// needs is told that the build fails unless the type has the methods of the
	// interface, which is nil when the checker does not know it.
	needs func(*types.Interface, types.Type)
	// partial is set when names or types may be missing.
	partial bool
}

func (c conversions) inDeclaration(decl ast.Decl) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		c.walk(decl, nil)
		return
	}
	var signature *types.Signature
	if object := c.info.Defs[fn.Name]; object != nil {
		signature, _ = object.Type().(*types.Signature)
	}
	c.walk(fn, signature)
}

func (c conversions) walk(root ast.Node, enclosing *types.Signature) {
	ast.Inspect(root, func(node ast.Node) bool {
		if expression, ok := node.(ast.Expr); ok && c.partial && unknownType(c.info.TypeOf(expression)) {
			c.operands(expression)
		}
		switch n := node.(type) {
		case *ast.FuncLit:
			signature, _ := c.info.TypeOf(n).(*types.Signature)
			c.walk(n.Body, signature)
			return false
		case *ast.Ident:
			c.typeArguments(n)
		case *ast.CallExpr:
			c.call(n)
		case *ast.CompositeLit:
			c.literal(n)
		case *ast.AssignStmt:
			if n.Tok == token.ASSIGN || n.Tok == token.DEFINE {
				c.assign(c.typesOf(n.Lhs), n.Rhs)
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
				c.assign(c.typesOf(targets), n.Values)
				for i, value := range c.given(n.Values, len(n.Names)) {
					if i < len(n.Names) && n.Names[i].Name == "_" {
						c.require(c.info.TypeOf(n.Type), value)
					}
				}
			}
		case *ast.ReturnStmt:
			if enclosing != nil {
				c.assign(tupleTypes(enclosing.Results()), n.Results)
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
			if table, ok := underlying(c.info.TypeOf(n.X)).(*types.Map); ok {
				c.convert(table.Key(), c.info.TypeOf(n.Index))
			} else if !c.knows(n.X) {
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
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				c.compare(n.X, n.Y)
				c.compare(n.Y, n.X)
			}
		case *ast.SwitchStmt:
			if n.Tag != nil {
				c.cases(n.Tag, n.Body)
			}
		case *ast.TypeSwitchStmt:
			c.cases(switchedValue(n), n.Body)
		case *ast.TypeAssertExpr:
			if n.Type != nil {
				c.compare(n.X, n.Type)
			}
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
		c.require(target, value)
		c.add(value)
	}
}

// require covers code that gives nobody the value but only builds when its type
// satisfies the interface: a check such as var _ I = T{}, or a comparison.
func (c conversions) require(target, value types.Type) {
	if c.needs == nil || unknownType(value) || types.IsInterface(value) {
		return
	}
	if unknownType(target) {
		c.needs(nil, value)
	} else if iface, ok := target.Underlying().(*types.Interface); ok {
		c.needs(iface, value)
	}
}

// compare covers x == y, x.(T) and the cases of a switch.
func (c conversions) compare(x, y ast.Expr) {
	c.require(c.info.TypeOf(x), c.info.TypeOf(y))
}

func (c conversions) cases(value ast.Expr, body *ast.BlockStmt) {
	for _, statement := range body.List {
		if clause, ok := statement.(*ast.CaseClause); ok {
			for _, choice := range clause.List {
				c.compare(value, choice)
			}
		}
	}
}

// switchedValue is the x of switch v := x.(type).
func switchedValue(statement *ast.TypeSwitchStmt) ast.Expr {
	var value ast.Expr
	ast.Inspect(statement.Assign, func(node ast.Node) bool {
		if assertion, ok := node.(*ast.TypeAssertExpr); ok && assertion.Type == nil && value == nil {
			value = assertion.X
		}
		return value == nil
	})
	return value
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

// given lists the types of the values assigned to count targets.
func (c conversions) given(values []ast.Expr, count int) []types.Type {
	given := c.typesOf(values)
	if len(values) == 1 && count > 1 {
		if tuple, ok := given[0].(*types.Tuple); ok {
			return tupleTypes(tuple)
		}
	}
	return given
}

func (c conversions) assign(targets []types.Type, values []ast.Expr) {
	given := c.given(values, len(targets))
	for i := range min(len(targets), len(given)) {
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
		if name, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && name.Name == "panic" || types.IsInterface(arguments[0]) {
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
	given := rangeTypes(c.info.TypeOf(loop.X))
	for i, target := range []ast.Expr{loop.Key, loop.Value} {
		if target != nil && c.info.TypeOf(target) != nil && types.IsInterface(c.info.TypeOf(target)) {
			c.require(c.info.TypeOf(target), given[i])
			c.add(c.info.TypeOf(loop.X))
		}
	}
}

// rangeTypes are the types of the key and the value that a loop over t gives.
func rangeTypes(t types.Type) [2]types.Type {
	switch t := underlying(dereferenced(t)).(type) {
	case *types.Map:
		return [2]types.Type{t.Key(), t.Elem()}
	case *types.Chan:
		return [2]types.Type{t.Elem(), nil}
	case *types.Signature:
		var given [2]types.Type
		if t.Params().Len() == 1 {
			if yield, ok := t.Params().At(0).Type().Underlying().(*types.Signature); ok {
				copy(given[:], tupleTypes(yield.Params()))
			}
		}
		return given
	case interface{ Elem() types.Type }:
		return [2]types.Type{nil, t.Elem()}
	}
	return [2]types.Type{}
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
		if parameters != nil && i < parameters.Len() {
			constraint, _ := parameters.At(i).Constraint().Underlying().(*types.Interface)
			if container && constraint != nil && constraint.NumMethods() == 0 {
				continue
			}
			if constraint != nil {
				c.require(constraint, argument)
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
