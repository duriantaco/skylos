package symbols

import (
	"go/ast"
	"go/types"
	"strings"
)

// looseUses records which functions are used by files that could not be fully
// type-checked. A name the checker bound counts as a use of that object. A name
// it could not bind keeps every possible match and the values they may give.
type looseUses struct {
	byName map[string][]*Def
	defs   map[string]*Def
	edges  map[string]map[string]bool
	roots  map[string]bool
	// unbound lists the users of each name the checker could not bind.
	unbound        map[unboundUse]map[string]bool
	held           *runtimeTypes
	foreignReturns bool
}

// A struct returned as an unavailable foreign type can expose its methods
// and promoted members. Access to a private field still needs a separate
// use inside the declaring package, which has its own graph edges.
func (s typeScope) foreignStructResult(info *types.Info, result ast.Expr, value types.Type) bool {
	selector, ok := ast.Unparen(result).(*ast.SelectorExpr)
	if !ok || !s.foreignPackage(info, selector.X) || unknownType(value) {
		return false
	}
	named, ok := types.Unalias(dereferenced(value)).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || !s.inTree(named.Obj().Pkg()) {
		return false
	}
	_, ok = named.Underlying().(*types.Struct)
	return ok
}

type unboundUse struct {
	name    string
	results int // zero when the use does not constrain the result count
}

func newLooseUses(result *Result, held *runtimeTypes) *looseUses {
	uses := &looseUses{
		byName: map[string][]*Def{}, defs: map[string]*Def{},
		edges: map[string]map[string]bool{}, roots: map[string]bool{},
		unbound: map[unboundUse]map[string]bool{}, held: held,
	}
	for i := range result.Defs {
		def := &result.Defs[i]
		if def.Type != "function" && def.Type != "method" {
			continue
		}
		if uses.defs[def.Name] == nil {
			uses.defs[def.Name] = def
		}
		simple := simpleName(def.Name)
		uses.byName[simple] = append(uses.byName[simple], def)
	}
	return uses
}

// interfaceMethodNames are the method names that some interface in the tree
// asks for. Only these can be called on a value without naming its type when
// the method is private.
func interfaceMethodNames(files []reachabilityFile) map[string]bool {
	required := map[string]bool{}
	for _, file := range files {
		ast.Inspect(file.file, func(node ast.Node) bool {
			if iface, ok := node.(*ast.InterfaceType); ok && iface.Methods != nil {
				for _, field := range iface.Methods.List {
					for _, name := range field.Names {
						required[name.Name] = true
					}
				}
			}
			return true
		})
	}
	return required
}

// governs reports whether the graph can show that def is unused.
func (u *looseUses) governs(def *Def) bool {
	return def != nil && (def.Type == "function" || def.Type == "method")
}

func (u *looseUses) use(owner, target string) {
	if owner == "" {
		u.roots[target] = true
		return
	}
	if u.edges[owner] == nil {
		u.edges[owner] = map[string]bool{}
	}
	u.edges[owner][target] = true
}

func (u *looseUses) addFile(file reachabilityFile, check packageCheck, scope typeScope) {
	isTest := strings.HasSuffix(file.path, "_test.go")
	generated := generatedReachabilityFile(file)
	for _, decl := range file.file.Decls {
		owner := ""
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name := typedCallerName(fn, file.pkgDir)
			def := u.defs[name]
			owner = name
			if def == nil {
				owner = "__owner:" + file.path + ":" + name
			}
			public := def != nil && def.IsExported && !def.privateExport
			unnamed := fn.Recv != nil && def == nil
			if (isTest && (def == nil || !def.TestHelper)) || generated || fn.Body == nil || fn.Name.Name == "init" || public || unnamed || calledByTool(fn) {
				u.roots[owner] = true
			}
		}
		u.addUses(decl, owner, check, scope)
		link := func(t types.Type, access typeAccess) {
			if node := u.held.node(t, access, scope); node != "" {
				u.use(owner, node)
			}
		}
		c := conversions{info: check.info, partial: true, add: func(t types.Type) { link(t, allFields) }}
		if u.foreignReturns {
			c.addForeignResult = func(result ast.Expr, value types.Type) bool {
				if !scope.foreignStructResult(check.info, result, value) {
					return false
				}
				link(value, foreignResult)
				return true
			}
		}
		c.inDeclaration(decl)
	}
}

// A selector call supplying all values in a multiple assignment must return
// exactly one value for each destination, including blank identifiers.
func multiResultSelector(assign *ast.AssignStmt) *ast.Ident {
	if len(assign.Lhs) < 2 || len(assign.Rhs) != 1 {
		return nil
	}
	call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return nil
	}
	if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		return selector.Sel
	}
	return nil
}

func (u *looseUses) addUses(root ast.Node, owner string, check packageCheck, scope typeScope) {
	foreign := map[*ast.Ident]bool{}
	results := map[*ast.Ident]int{}
	ast.Inspect(root, func(node ast.Node) bool {
		if assign, ok := node.(*ast.AssignStmt); ok {
			if selector := multiResultSelector(assign); selector != nil {
				results[selector] = len(assign.Lhs)
			}
		}
		if call, ok := node.(*ast.CallExpr); ok {
			u.defs[owner].recordDirectCall(call, check.info, scope)
			if target := pluginLookupTarget(call, check.info); target != "" {
				u.use(owner, target)
			}
		}
		if selector, ok := node.(*ast.SelectorExpr); ok && scope.foreignPackage(check.info, selector.X) {
			foreign[selector.Sel] = true
		}
		if ident, ok := node.(*ast.Ident); ok && !foreign[ident] {
			if object := check.info.Uses[ident]; object != nil {
				if target := scope.name(object); u.defs[target] != nil {
					u.use(owner, target)
				}
			} else if _, declared := check.info.Defs[ident]; !declared {
				use := unboundUse{ident.Name, results[ident]}
				if u.unbound[use] == nil {
					u.unbound[use] = map[string]bool{}
				}
				u.unbound[use][owner] = true
			}
		}
		return true
	})
}

// settleUnbound adds the uses of the names no check could bind, once every
// package has said what it declares.
func (u *looseUses) settleUnbound(exposed exposedTypes) {
	for use, owners := range u.unbound {
		targets := exposed.held(use.name, u.held)
		for _, def := range u.byName[use.name] {
			if use.results > 0 && def.Type == "method" && def.resultCount != use.results {
				continue
			}
			targets = append(targets, def.Name)
		}
		for owner := range owners {
			for _, target := range targets {
				u.use(owner, target)
			}
		}
	}
}
