package analyzer

import (
	"go/ast"
	"go/token"
)

// eachRead visits the identifiers under root whose value is read. Names being
// declared or assigned, field and label names, and a value thrown away with
// `_ = x` are not reads.
func eachRead(root ast.Node, visit func(*ast.Ident)) {
	skipped := map[*ast.Ident]bool{}
	skip := func(exprs ...ast.Expr) {
		for _, expr := range exprs {
			if expr == nil {
				continue
			}
			if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
				skipped[id] = true
			}
		}
	}
	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.ASSIGN || node.Tok == token.DEFINE {
				skip(node.Lhs...)
				skip(discardedValues(node.Lhs, node.Rhs)...)
			}
		case *ast.ValueSpec:
			names := identExprs(node.Names)
			skip(names...)
			skip(discardedValues(names, node.Values)...)
		case *ast.RangeStmt:
			skip(node.Key, node.Value)
		case *ast.Ident:
			if !skipped[node] {
				visit(node)
			}
		default:
			skip(nameOnlyIdents(n)...)
		}
		return true
	})
}

// nameOnlyIdents are the identifiers of a node that name something other than
// a variable's value.
func nameOnlyIdents(n ast.Node) []ast.Expr {
	switch node := n.(type) {
	case *ast.File:
		return []ast.Expr{node.Name}
	case *ast.Field:
		return identExprs(node.Names)
	case *ast.SelectorExpr:
		return []ast.Expr{node.Sel}
	case *ast.FuncDecl:
		return []ast.Expr{node.Name}
	case *ast.TypeSpec:
		return []ast.Expr{node.Name}
	case *ast.LabeledStmt:
		return []ast.Expr{node.Label}
	case *ast.BranchStmt:
		if node.Label != nil {
			return []ast.Expr{node.Label}
		}
	case *ast.ImportSpec:
		if node.Name != nil {
			return []ast.Expr{node.Name}
		}
	case *ast.CompositeLit:
		var keys []ast.Expr
		for _, elt := range node.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				keys = append(keys, kv.Key)
			}
		}
		return keys
	}
	return nil
}

func identExprs(names []*ast.Ident) []ast.Expr {
	exprs := make([]ast.Expr, 0, len(names))
	for _, name := range names {
		exprs = append(exprs, name)
	}
	return exprs
}

func discardedValues(targets, values []ast.Expr) []ast.Expr {
	if len(targets) != len(values) {
		return nil
	}
	var discarded []ast.Expr
	for i, target := range targets {
		if id, ok := target.(*ast.Ident); ok && id.Name == "_" {
			discarded = append(discarded, values[i])
		}
	}
	return discarded
}
