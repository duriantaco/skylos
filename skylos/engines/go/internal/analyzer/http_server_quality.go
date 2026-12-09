package analyzer

import (
	"go/ast"
	"go/token"
)

func (a *Analyzer) serverWithoutReadTimeout(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	expr = ast.Unparen(expr)
	if addr, ok := expr.(*ast.UnaryExpr); ok && addr.Op == token.AND {
		expr = ast.Unparen(addr.X)
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Server" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Obj != nil || a.imports[pkg.Name] != "net/http" {
		return false
	}
	for _, elt := range lit.Elts {
		field, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		key, ok := field.Key.(*ast.Ident)
		if !ok || key.Name == "ReadHeaderTimeout" || key.Name == "ReadTimeout" {
			return false
		}
	}
	return true
}

type serverReceiverUses struct {
	declaration *ast.Ident
	firstUse    *ast.Ident
}

func (a *Analyzer) indexServerDeclarations(file *ast.File) map[*ast.Object]serverReceiverUses {
	servers := map[*ast.Object]serverReceiverUses{}
	record := func(decl ast.Node, name *ast.Ident, init ast.Expr) {
		if name.Obj != nil && name.Obj.Decl == decl && a.serverWithoutReadTimeout(init) {
			servers[name.Obj] = serverReceiverUses{declaration: name}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE && len(node.Lhs) == len(node.Rhs) {
				for i, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						record(node, id, node.Rhs[i])
					}
				}
			}
		case *ast.DeclStmt:
			if decl, ok := node.Decl.(*ast.GenDecl); ok && decl.Tok == token.VAR {
				for _, spec := range decl.Specs {
					value := spec.(*ast.ValueSpec)
					if len(value.Names) == len(value.Values) {
						for i, id := range value.Names {
							record(value, id, value.Values[i])
						}
					}
				}
			}
		case *ast.Ident:
			if state, ok := servers[node.Obj]; ok && node != state.declaration && state.firstUse == nil {
				state.firstUse = node
				servers[node.Obj] = state
			}
		}
		return true
	})
	return servers
}

func usesServerInArguments(args []ast.Expr, object *ast.Object) bool {
	for _, arg := range args {
		used := false
		ast.Inspect(arg, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Obj == object {
				used = true
			}
			return !used
		})
		if used {
			return true
		}
	}
	return false
}

func isHTTPServerMethod(name string) bool {
	switch name {
	case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
		return true
	}
	return false
}

func (a *Analyzer) checkHTTPServerReceivers(file *ast.File, path string) {
	if a.testSupport {
		return
	}
	servers := a.indexServerDeclarations(file)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || !isHTTPServerMethod(sel.Sel.Name) {
			return true
		}
		if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
			// Earlier uses can configure the server directly or pass it to a
			// helper. The zero values are still proven at its first use.
			if servers[id.Obj].firstUse != id || usesServerInArguments(call.Args, id.Obj) {
				return true
			}
		} else if !a.serverWithoutReadTimeout(sel.X) {
			return true
		}
		a.addFinding(call, path, "SKY-L031", "MEDIUM", "HTTP Server Without Timeouts",
			"http.Server starts listening without ReadHeaderTimeout or ReadTimeout. Configure a read timeout to bound how long the server waits for clients.")
		return true
	})
}
