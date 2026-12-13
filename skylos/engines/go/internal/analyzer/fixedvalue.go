package analyzer

import (
	"go/ast"
	"go/token"
)

// A fixed value can only be text the program itself wrote: a constant, a value
// compared equal to one, or an entry of a constant table. Whoever sends the
// request can at most pick one, so it is safe for every kind of call.

// keyPresent stands in for the boolean of `_, ok := table[key]`.
var keyPresent = ast.NewIdent("key present")

func (w *valueGuardWalker) fixedValue(expr ast.Expr, s valueGuardState, depth int) bool {
	if depth > 12 || expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return w.fixedValue(e.X, s, depth+1)
	case *ast.Ident:
		name := simpleGuardName(e)
		if s.facts["fixed:"+name] {
			return true
		}
		return !s.facts["outer:"+name] && w.fixedValue(s.defs[name], s, depth+1)
	case *ast.BinaryExpr:
		return e.Op == token.ADD && w.fixedValue(e.X, s, depth+1) && w.fixedValue(e.Y, s, depth+1)
	case *ast.IndexExpr:
		return w.hasFixedItems(e.X, s, depth+1)
	case *ast.CallExpr:
		return w.fixedCall(e, s, depth+1)
	}
	return false
}

func (w *valueGuardWalker) fixedCall(call *ast.CallExpr, s valueGuardState, depth int) bool {
	for _, name := range []string{"Itoa", "FormatInt", "FormatUint", "FormatBool"} {
		if w.a.isPkgCall(call, "strconv", name) {
			return true
		}
	}
	keeps := w.a.isPkgCall(call, "fmt", "Sprintf") ||
		w.a.isPkgCall(call, "path/filepath", "Join") ||
		w.a.isPkgCall(call, "path", "Join")
	if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "string" && fn.Obj == nil {
		keeps = true
	}
	if !keeps || len(call.Args) == 0 || call.Ellipsis.IsValid() {
		return false
	}
	for _, arg := range call.Args {
		if !w.fixedValue(arg, s, depth) {
			return false
		}
	}
	return true
}

// constantTable returns the literal behind expr when nothing can change it.
func (w *valueGuardWalker) constantTable(expr ast.Expr, s valueGuardState) *ast.CompositeLit {
	if id, ok := expr.(*ast.Ident); ok {
		if !w.immutable[simpleGuardName(id)] {
			return nil
		}
		expr = s.defs[simpleGuardName(id)]
	}
	lit, _ := expr.(*ast.CompositeLit)
	return lit
}

func (w *valueGuardWalker) hasFixedItems(expr ast.Expr, s valueGuardState, depth int) bool {
	lit := w.constantTable(expr, s)
	if lit == nil {
		return false
	}
	for _, item := range lit.Elts {
		if pair, ok := item.(*ast.KeyValueExpr); ok {
			item = pair.Value
		}
		if _, literal := item.(*ast.BasicLit); !literal && !w.packageConstant(item, s, depth) {
			return false
		}
	}
	return true
}

// packageConstant: a name a table can mention without its value depending on
// the function that reads the table.
func (w *valueGuardWalker) packageConstant(expr ast.Expr, s valueGuardState, depth int) bool {
	id, ok := expr.(*ast.Ident)
	return ok && w.immutable[simpleGuardName(id)] && w.fixedValue(s.defs[simpleGuardName(id)], s, depth+1)
}

func (w *valueGuardWalker) hasLiteralKeys(expr ast.Expr, s valueGuardState) bool {
	lit := w.constantTable(expr, s)
	if lit == nil || len(lit.Elts) == 0 {
		return false
	}
	for _, item := range lit.Elts {
		pair, ok := item.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		if _, literal := w.constant(pair.Key, s, 0); !literal {
			return false
		}
	}
	return true
}

// bindLookup records `value, ok := table[key]`.
func (w *valueGuardWalker) bindLookup(value, found string, index *ast.IndexExpr, changed map[string]bool, s valueGuardState) {
	for _, name := range guardIdentNames(index) {
		if changed[name] {
			return
		}
	}
	if value != "" && value != "_" {
		s.defs[value] = index
	}
	if found != "" && found != "_" {
		s.defs[found] = &ast.CallExpr{Fun: keyPresent, Args: []ast.Expr{index.X, index.Index}}
	}
}

// update handles `x += y`, whose new value is made of both operands.
func (w *valueGuardWalker) update(node *ast.AssignStmt, s valueGuardState) {
	name := ""
	fixed := false
	if node.Tok == token.ADD_ASSIGN && len(node.Lhs) == 1 && len(node.Rhs) == 1 {
		name = simpleGuardName(node.Lhs[0])
		fixed = name != "" && w.fixedValue(node.Lhs[0], s, 0) && w.fixedValue(node.Rhs[0], s, 0)
	}
	for _, lhs := range node.Lhs {
		s.forget(w.writeRoot(lhs, s))
	}
	if fixed {
		s.facts["fixed:"+name] = true
	}
}

// leaveOuterScope: a function literal can run later, after a variable around
// it was given another value. Only variables that are never written keep theirs.
func (w *valueGuardWalker) leaveOuterScope(s valueGuardState) {
	for name := range s.defs {
		if !w.immutable[name] {
			s.facts["outer:"+name] = true
		}
	}
}

func (w *valueGuardWalker) neverReturns(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	if fn, ok := call.Fun.(*ast.Ident); ok {
		return fn.Name == "panic" && fn.Obj == nil
	}
	if w.a.isPkgCall(call, "os", "Exit") {
		return true
	}
	for _, name := range []string{"Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln"} {
		if w.a.isPkgCall(call, "log", name) {
			return true
		}
	}
	return false
}

// switchClauses walks each clause with what its case proves, and returns what
// holds after the switch.
func (w *valueGuardWalker) switchClauses(node *ast.SwitchStmt, s valueGuardState) (valueGuardState, bool) {
	before := s.clone()
	w.invalidateWrites(node.Body, before)
	next := s.clone()
	var after []valueGuardState
	hasDefault, leavesEarly := false, false
	var fallback *ast.CaseClause
	for _, item := range node.Body.List {
		clause, ok := item.(*ast.CaseClause)
		if !ok {
			continue
		}
		leavesEarly = leavesEarly || jumpsWithinSwitch(clause)
		if clause.List == nil {
			hasDefault, fallback = true, clause
			continue
		}
		var entered valueGuardState
		entered, next = w.caseStates(node.Tag, clause.List, next)
		if leavesEarly {
			entered = before.clone()
		}
		if out, exits := w.block(clause.Body, entered); !exits {
			after = append(after, out)
		}
	}
	if fallback != nil {
		entered := next.clone()
		if leavesEarly {
			entered = before.clone()
		}
		if out, exits := w.block(fallback.Body, entered); !exits {
			after = append(after, out)
		}
	}
	if leavesEarly {
		return before, false
	}
	if !hasDefault {
		after = append(after, next)
	}
	if len(after) == 0 {
		return s, true
	}
	joined := after[0]
	for _, state := range after[1:] {
		joined = w.join(joined, state)
	}
	return joined, false
}

// caseStates returns the state inside a clause and the state in which none of
// its values matched.
func (w *valueGuardWalker) caseStates(tag ast.Expr, values []ast.Expr, s valueGuardState) (valueGuardState, valueGuardState) {
	if tag == nil && len(values) == 1 {
		return w.branchCondition(values[0], true, s.clone(), 0), w.branchCondition(values[0], false, s.clone(), 0)
	}
	entered := s.clone()
	constants := true
	for _, value := range values {
		w.record(value, s)
		w.invalidateWrites(value, s)
		if _, ok := w.constant(value, s, 0); !ok {
			constants = false
		}
	}
	if name := simpleGuardName(tag); tag != nil && name != "" && constants {
		entered.facts["fixed:"+name] = true
	}
	return entered, s
}

// jumpsWithinSwitch: `break` and `fallthrough` continue somewhere the clause
// order does not show.
func jumpsWithinSwitch(clause *ast.CaseClause) bool {
	found := false
	ast.Inspect(clause, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BranchStmt:
			if node.Tok == token.BREAK || node.Tok == token.FALLTHROUGH {
				found = true
			}
		}
		return !found
	})
	return found
}

// readsFixedValues: the body makes a call that is reported for any value that
// is not constant, with or without request data in the function.
func (a *Analyzer) readsFixedValues(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				found = found || takesQueryText[sel.Sel.Name]
			}
			found = found || a.isPkgCall(call, "os/exec", "Command") || a.isPkgCall(call, "os/exec", "CommandContext")
		}
		return !found
	})
	return found
}

var takesQueryText = func() map[string]bool {
	names := map[string]bool{}
	for _, methods := range sqlMethodArgs {
		for name := range methods {
			names[name] = true
		}
	}
	return names
}()
