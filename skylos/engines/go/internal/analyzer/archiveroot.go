package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

// archiveScan holds what is known about the paths of one archive loop body.
type archiveScan struct {
	path            string
	entryVars       map[string]bool
	taintedPaths    map[string]bool
	cleanedPaths    map[string]bool
	resolvedPaths   map[string]bool
	relativeSources map[string]string
	guardVars       map[string]archiveGuardMode
	guardedPaths    map[string]bool
	root            archiveRootFacts
	// unstable names can change outside the statement order the scan follows:
	// they are written inside another closure or have their address taken.
	unstable map[string]bool
	fn       *archiveFunctionFacts
}

// archiveRootFacts are proofs from root checks on joined archive paths. A
// root check proves its variable only where it dominates, so the scan gives
// nested statements a copy and keeps afterwards only what held on every path.
type archiveRootFacts struct {
	// joinedPaths maps a filepath.Join result to the local holding the Join's
	// base. Join cleans its result, so a prefix check on it is a containment
	// check.
	joinedPaths map[string]*ast.Object
	// rootGuarded paths passed a prefix or filepath.Rel check on that same
	// variable. The check is lexical: it proves where a file is written, not
	// where a symlink resolves.
	rootGuarded map[string]bool
	relChecks   map[string]archiveRelCheck
}

// archiveRelCheck tracks rel, err := filepath.Rel(base, source).
type archiveRelCheck struct {
	source     string
	errName    string
	errChecked bool
	rejects    int
}

const (
	archiveRelRejectDotDotPrefix = 1 << iota
	archiveRelRejectParent
	archiveRelRejectParentChild
	archiveRelRejectAll = archiveRelRejectParent | archiveRelRejectParentChild
)

func newArchiveRootFacts() archiveRootFacts {
	return archiveRootFacts{
		joinedPaths: map[string]*ast.Object{},
		rootGuarded: map[string]bool{},
		relChecks:   map[string]archiveRelCheck{},
	}
}

func (f archiveRootFacts) clone() archiveRootFacts {
	out := newArchiveRootFacts()
	for k, v := range f.joinedPaths {
		out.joinedPaths[k] = v
	}
	for k, v := range f.rootGuarded {
		out.rootGuarded[k] = v
	}
	for k, v := range f.relChecks {
		out.relChecks[k] = v
	}
	return out
}

// meet keeps the facts that hold in both states.
func (f archiveRootFacts) meet(other archiveRootFacts) archiveRootFacts {
	out := newArchiveRootFacts()
	for k, v := range f.joinedPaths {
		if ov, ok := other.joinedPaths[k]; ok && ov == v {
			out.joinedPaths[k] = v
		}
	}
	for k := range f.rootGuarded {
		if other.rootGuarded[k] {
			out.rootGuarded[k] = true
		}
	}
	for k, v := range f.relChecks {
		if ov, ok := other.relChecks[k]; ok && ov == v {
			out.relChecks[k] = v
		}
	}
	return out
}

// forget drops the facts that depend on a name about to change: the checked
// path, a Join base, a Rel result or source, or a not-yet-checked error.
func (f archiveRootFacts) forget(name string) {
	if name == "" || name == "_" {
		return
	}
	delete(f.joinedPaths, name)
	delete(f.rootGuarded, name)
	delete(f.relChecks, name)
	for path, base := range f.joinedPaths {
		if base.Name == name {
			delete(f.joinedPaths, path)
		}
	}
	for rel, check := range f.relChecks {
		if check.source == name {
			delete(f.relChecks, rel)
		} else if check.errName == name && !check.errChecked {
			check.errName = ""
			f.relChecks[rel] = check
		}
	}
}

func (f archiveRootFacts) forgetAll(names map[string]bool) {
	for name := range names {
		f.forget(name)
	}
}

// restoreNames gives names that went out of scope their earlier facts back,
// and drops facts that were derived from the out-of-scope variables.
func (f archiveRootFacts) restoreNames(from archiveRootFacts, names map[string]bool) {
	for name := range names {
		if v, ok := from.joinedPaths[name]; ok {
			f.joinedPaths[name] = v
		} else {
			delete(f.joinedPaths, name)
		}
		if from.rootGuarded[name] {
			f.rootGuarded[name] = true
		} else {
			delete(f.rootGuarded, name)
		}
		if v, ok := from.relChecks[name]; ok {
			f.relChecks[name] = v
		} else {
			delete(f.relChecks, name)
		}
	}
	for path, base := range f.joinedPaths {
		if names[base.Name] && from.joinedPaths[path] != base {
			delete(f.joinedPaths, path)
		}
	}
	for rel, check := range f.relChecks {
		if (names[check.source] || names[check.errName]) && from.relChecks[rel] != check {
			delete(f.relChecks, rel)
		}
	}
}

// archiveFunctionFacts indexes the function that contains archive loops.
type archiveFunctionFacts struct {
	scope         ast.Node
	addressed     map[string]bool
	closureWrites map[*ast.FuncLit]map[string]bool
	// defs holds locals assigned exactly once, with the value assigned.
	defs map[*ast.Object]ast.Expr
}

func newArchiveFunctionFacts(scope ast.Node) *archiveFunctionFacts {
	fn := &archiveFunctionFacts{
		scope:         scope,
		addressed:     map[string]bool{},
		closureWrites: map[*ast.FuncLit]map[string]bool{},
		defs:          map[*ast.Object]ast.Expr{},
	}
	counts := map[*ast.Object]int{}
	record := func(lhs ast.Expr, value ast.Expr) {
		if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
			counts[id.Obj]++
			fn.defs[id.Obj] = value
		}
	}
	ast.Inspect(scope, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			if node != scope {
				fn.closureWrites[node] = archiveAssignedNames(node.Body)
			}
		case *ast.UnaryExpr:
			if id, ok := node.X.(*ast.Ident); ok && node.Op == token.AND {
				fn.addressed[id.Name] = true
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				var value ast.Expr
				if node.Tok == token.DEFINE || node.Tok == token.ASSIGN {
					value = archiveAssignedValue(node.Lhs, node.Rhs, i)
				}
				record(lhs, value)
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				var value ast.Expr
				if len(node.Values) == len(node.Names) {
					value = node.Values[i]
				}
				record(name, value)
			}
		case *ast.RangeStmt:
			record(node.Key, nil)
			record(node.Value, nil)
		case *ast.IncDecStmt:
			record(node.X, nil)
		}
		return true
	})
	for obj, count := range counts {
		if count != 1 || fn.defs[obj] == nil || fn.addressed[obj.Name] || !fn.local(obj) {
			delete(fn.defs, obj)
		}
	}
	for obj := range fn.defs {
		for _, writes := range fn.closureWrites {
			if writes[obj.Name] {
				delete(fn.defs, obj)
			}
		}
	}
	return fn
}

func archiveAssignedValue(lhs []ast.Expr, rhs []ast.Expr, idx int) ast.Expr {
	if len(lhs) == len(rhs) {
		return rhs[idx]
	}
	if len(rhs) == 1 && idx == 0 {
		return rhs[0]
	}
	return nil
}

// local reports a variable or parameter declared inside the function.
func (fn *archiveFunctionFacts) local(obj *ast.Object) bool {
	return obj != nil && obj.Kind == ast.Var && obj.Pos() >= fn.scope.Pos() && obj.Pos() < fn.scope.End()
}

// unstableFor lists names that can change while the loop runs without an
// assignment the scan sees: writes in closures other than the ones the loop
// sits in, and names whose address is taken.
func (fn *archiveFunctionFacts) unstableFor(loop ast.Node) map[string]bool {
	out := map[string]bool{}
	for name := range fn.addressed {
		out[name] = true
	}
	for lit, writes := range fn.closureWrites {
		if lit.Pos() <= loop.Pos() && loop.End() <= lit.End() {
			continue
		}
		for name := range writes {
			out[name] = true
		}
	}
	return out
}

// archiveAssignedNames lists the names a statement can write, at any depth.
func archiveAssignedNames(node ast.Node) map[string]bool {
	names := map[string]bool{}
	add := func(expr ast.Expr) {
		if id, ok := expr.(*ast.Ident); ok && id.Name != "_" {
			names[id.Name] = true
		}
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range s.Lhs {
				add(lhs)
			}
		case *ast.ValueSpec:
			for _, name := range s.Names {
				add(name)
			}
		case *ast.RangeStmt:
			add(s.Key)
			add(s.Value)
		case *ast.IncDecStmt:
			add(s.X)
		case *ast.UnaryExpr:
			if s.Op == token.AND {
				add(s.X)
			}
		}
		return true
	})
	return names
}

// archiveDefinedNames lists the names an if or switch init statement declares.
func archiveDefinedNames(stmt ast.Stmt) map[string]bool {
	names := map[string]bool{}
	if assign, ok := stmt.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
		for _, lhs := range assign.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
				names[id.Name] = true
			}
		}
	}
	return names
}

func (a *Analyzer) checkArchiveLoopBody(loop ast.Node, body *ast.BlockStmt, entryVars map[string]bool, fn *archiveFunctionFacts, path string) {
	if body == nil {
		return
	}

	st := &archiveScan{
		path:            path,
		entryVars:       entryVars,
		taintedPaths:    make(map[string]bool),
		cleanedPaths:    make(map[string]bool),
		resolvedPaths:   make(map[string]bool),
		relativeSources: make(map[string]string),
		guardVars:       make(map[string]archiveGuardMode),
		guardedPaths:    make(map[string]bool),
		root:            newArchiveRootFacts(),
		unstable:        fn.unstableFor(loop),
		fn:              fn,
	}
	a.scanArchiveStatements(body.List, st, false)
}

// archiveBaseObject returns the local behind a Join or Rel base, looking
// through filepath.Clean. Other bases, such as struct fields, can change
// between the Join and the check without an assignment in this function.
func (a *Analyzer) archiveBaseObject(expr ast.Expr, st *archiveScan) *ast.Object {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
			continue
		case *ast.CallExpr:
			pkg, fn := a.getFuncInfo(e.Fun)
			if (pkg == "path/filepath" || pkg == "path") && fn == "Clean" && len(e.Args) == 1 {
				expr = e.Args[0]
				continue
			}
		case *ast.Ident:
			if e.Obj != nil && st.fn.local(e.Obj) && !st.unstable[e.Name] && !st.entryVars[e.Name] && !st.taintedPaths[e.Name] {
				return e.Obj
			}
		}
		return nil
	}
}

func (a *Analyzer) recordArchiveJoinedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(lhs) != len(rhs) {
		return
	}
	for idx, expr := range rhs {
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" || st.unstable[ident.Name] {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 || !a.exprUsesArchiveEntry(call, st) {
			continue
		}
		if pkg, fn := a.getFuncInfo(call.Fun); (pkg != "path/filepath" && pkg != "path") || fn != "Join" {
			continue
		}
		if base := a.archiveBaseObject(call.Args[0], st); base != nil {
			st.root.joinedPaths[ident.Name] = base
		}
	}
}

// recordArchiveRelCheck records rel, err := filepath.Rel(base, p) for a
// joined archive path p and the same base the path was joined to.
func (a *Analyzer) recordArchiveRelCheck(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(lhs) != 2 || len(rhs) != 1 {
		return
	}
	call, ok := rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "path/filepath" || fn != "Rel" {
		return
	}
	source, ok := call.Args[1].(*ast.Ident)
	if !ok {
		return
	}
	base, joined := st.root.joinedPaths[source.Name]
	if !joined || a.archiveBaseObject(call.Args[0], st) != base {
		return
	}
	rel, ok := lhs[0].(*ast.Ident)
	errIdent, errOK := lhs[1].(*ast.Ident)
	if !ok || !errOK || rel.Name == "_" || errIdent.Name == "_" || st.unstable[rel.Name] || st.unstable[errIdent.Name] {
		return
	}
	st.root.relChecks[rel.Name] = archiveRelCheck{source: source.Name, errName: errIdent.Name}
}

func archiveDisjuncts(expr ast.Expr) []ast.Expr {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return archiveDisjuncts(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.LOR {
			return append(archiveDisjuncts(e.X), archiveDisjuncts(e.Y)...)
		}
	}
	return []ast.Expr{expr}
}

// recordArchiveRootGuards applies the condition of an if whose body always
// leaves. Past it, every disjunct of the condition is false, so each one that
// rejects an escaping path proves its variable.
func (a *Analyzer) recordArchiveRootGuards(cond ast.Expr, st *archiveScan) {
	errChecked := map[string]bool{}
	relRejects := map[string]int{}
	for _, part := range archiveDisjuncts(cond) {
		if name := archiveNilCheckedName(part); name != "" {
			errChecked[name] = true
		}
		if name := a.archivePrefixRootGuard(part, st); name != "" {
			st.root.rootGuarded[name] = true
		}
		if name, kind := a.archiveRelParentCheck(part); name != "" {
			relRejects[name] |= kind
		}
	}
	for rel, check := range st.root.relChecks {
		if check.errName != "" && errChecked[check.errName] {
			check.errChecked = true
		}
		check.rejects |= relRejects[rel]
		st.root.relChecks[rel] = check
		rejected := check.rejects&archiveRelRejectDotDotPrefix != 0 || check.rejects&archiveRelRejectAll == archiveRelRejectAll
		if check.errChecked && rejected {
			st.root.rootGuarded[check.source] = true
		}
	}
}

func archiveNilCheckedName(expr ast.Expr) string {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return ""
	}
	for _, pair := range [][2]ast.Expr{{bin.X, bin.Y}, {bin.Y, bin.X}} {
		if value, ok := pair[1].(*ast.Ident); ok && value.Name == "nil" {
			if ident, ok := pair[0].(*ast.Ident); ok {
				return ident.Name
			}
		}
	}
	return ""
}

// archivePrefixRootGuard matches !strings.HasPrefix(p, root+separator) for a
// joined archive path p.
func (a *Analyzer) archivePrefixRootGuard(expr ast.Expr, st *archiveScan) string {
	not, ok := expr.(*ast.UnaryExpr)
	if !ok || not.Op != token.NOT {
		return ""
	}
	call, ok := unparenExpr(not.X).(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return ""
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "strings" || fn != "HasPrefix" {
		return ""
	}
	subject, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return ""
	}
	base, joined := st.root.joinedPaths[subject.Name]
	if !joined || !a.archiveRootPrefix(call.Args[1], base, st, 0) {
		return ""
	}
	return subject.Name
}

func unparenExpr(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}

// archiveRootPrefix accepts a clean form of the Join base followed by a
// separator, directly or through a local assigned once. A prefix without the
// separator also admits siblings such as root-evil/, and base+separator on an
// uncleaned base admits absolute entry names when the base is empty.
func (a *Analyzer) archiveRootPrefix(prefix ast.Expr, base *ast.Object, st *archiveScan, depth int) bool {
	if depth > 4 || prefix == nil || a.exprUsesArchiveEntry(prefix, st) {
		return false
	}
	switch p := unparenExpr(prefix).(type) {
	case *ast.Ident:
		if p.Obj == nil || st.unstable[p.Name] {
			return false
		}
		return a.archiveRootPrefix(st.fn.defs[p.Obj], base, st, depth+1)
	case *ast.BinaryExpr:
		return p.Op == token.ADD && a.isPathSeparatorText(p.Y) && a.archiveCleanBase(p.X, base, st)
	}
	return false
}

// archiveCleanBase matches filepath.Clean(base), or the base itself when its
// only assignment is filepath.Abs or filepath.Clean.
func (a *Analyzer) archiveCleanBase(expr ast.Expr, base *ast.Object, st *archiveScan) bool {
	switch e := unparenExpr(expr).(type) {
	case *ast.CallExpr:
		pkg, fn := a.getFuncInfo(e.Fun)
		if (pkg != "path/filepath" && pkg != "path") || fn != "Clean" || len(e.Args) != 1 {
			return false
		}
		id, ok := unparenExpr(e.Args[0]).(*ast.Ident)
		return ok && id.Obj == base
	case *ast.Ident:
		if e.Obj != base {
			return false
		}
		call, ok := st.fn.defs[base].(*ast.CallExpr)
		if !ok {
			return false
		}
		pkg, fn := a.getFuncInfo(call.Fun)
		return (pkg == "path/filepath" && (fn == "Abs" || fn == "Clean")) || (pkg == "path" && fn == "Clean")
	}
	return false
}

// archiveJoinsRootGuardedPath matches filepath.Join(p, "fixed", ...) for a
// root-checked p. A later absolute or ".." part could leave the root.
func (a *Analyzer) archiveJoinsRootGuardedPath(call *ast.CallExpr, st *archiveScan) bool {
	if len(call.Args) == 0 || !a.archiveRootGuardedPath(call.Args[0], st, 0) {
		return false
	}
	for _, arg := range call.Args[1:] {
		value, ok := stringLiteralValue(arg)
		if !ok || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "\\") {
			return false
		}
		for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
			if part == ".." {
				return false
			}
		}
	}
	return true
}

func (a *Analyzer) archiveRootGuardedPath(expr ast.Expr, st *archiveScan, depth int) bool {
	if depth > 8 {
		return false
	}
	switch e := unparenExpr(expr).(type) {
	case *ast.Ident:
		return st.root.rootGuarded[e.Name]
	case *ast.CallExpr:
		pkg, fn := a.getFuncInfo(e.Fun)
		if (pkg == "path/filepath" || pkg == "path") && (fn == "Clean" || fn == "Dir") && len(e.Args) == 1 {
			return a.archiveRootGuardedPath(e.Args[0], st, depth+1)
		}
		if (pkg == "path/filepath" || pkg == "path") && fn == "Join" {
			return a.archiveJoinsRootGuardedPath(e, st)
		}
	}
	return false
}

// archiveRelParentCheck matches the ways a Rel result is tested for leaving
// its base: strings.HasPrefix(rel, ".."), or rel == ".." together with
// strings.HasPrefix(rel, ".."+string(os.PathSeparator)). A literal "../" only
// matches on systems whose separator is '/'.
func (a *Analyzer) archiveRelParentCheck(expr ast.Expr) (string, int) {
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.EQL {
		for _, pair := range [][2]ast.Expr{{bin.X, bin.Y}, {bin.Y, bin.X}} {
			if value, ok := stringLiteralValue(pair[1]); ok && value == ".." {
				if ident, ok := pair[0].(*ast.Ident); ok {
					return ident.Name, archiveRelRejectParent
				}
			}
		}
		return "", 0
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return "", 0
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "strings" || fn != "HasPrefix" {
		return "", 0
	}
	ident, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return "", 0
	}
	if value, ok := stringLiteralValue(call.Args[1]); ok && value == ".." {
		return ident.Name, archiveRelRejectDotDotPrefix
	}
	if bin, ok := call.Args[1].(*ast.BinaryExpr); ok && bin.Op == token.ADD && a.isOSPathSeparator(bin.Y) {
		if value, ok := stringLiteralValue(bin.X); ok && value == ".." {
			return ident.Name, archiveRelRejectParentChild
		}
	}
	return "", 0
}

// isPathSeparatorText matches string(os.PathSeparator),
// string(filepath.Separator), "/" and "\\".
func (a *Analyzer) isPathSeparatorText(expr ast.Expr) bool {
	if value, ok := stringLiteralValue(expr); ok {
		return value == "/" || value == "\\"
	}
	return a.isOSPathSeparator(expr)
}

// isOSPathSeparator matches string(os.PathSeparator) and
// string(filepath.Separator).
func (a *Analyzer) isOSPathSeparator(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "string" || fn.Obj != nil {
		return false
	}
	sel, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok || pkgIdent.Obj != nil {
		return false
	}
	switch a.imports[pkgIdent.Name] {
	case "os":
		return sel.Sel.Name == "PathSeparator"
	case "path/filepath":
		return sel.Sel.Name == "Separator"
	}
	return false
}
