package symbols

import (
	"go/ast"
	"go/types"
	"strings"
)

// looseUses records which functions are used by files that could not be fully
// type-checked. A name the checker bound counts as a use of that object. A name
// it could not bind counts as a use of everything in the tree so called, and of
// every value those may give.
type looseUses struct {
	byName map[string][]string
	defs   map[string]*Def
	edges  map[string]map[string]bool
	roots  map[string]bool
	// unbound lists the users of each name the checker could not bind.
	unbound map[string]map[string]bool
	held    *runtimeTypes
}

func newLooseUses(result *Result, held *runtimeTypes) *looseUses {
	uses := &looseUses{
		byName: map[string][]string{}, defs: map[string]*Def{},
		edges: map[string]map[string]bool{}, roots: map[string]bool{},
		unbound: map[string]map[string]bool{}, held: held,
	}
	for i := range result.Defs {
		def := &result.Defs[i]
		if def.Type != "function" && def.Type != "method" || uses.defs[def.Name] != nil {
			continue
		}
		uses.defs[def.Name] = def
		simple := simpleName(def.Name)
		uses.byName[simple] = append(uses.byName[simple], def.Name)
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
		conversions{info: check.info, partial: true, add: func(t types.Type) {
			if node := u.held.node(t, false, scope); node != "" {
				u.use(owner, node)
			}
		}, needs: scope.interfaceNeeds(func(method string) { u.use(owner, method) })}.inDeclaration(decl)
	}
}

func (u *looseUses) addUses(root ast.Node, owner string, check packageCheck, scope typeScope) {
	foreign := map[*ast.Ident]bool{}
	ast.Inspect(root, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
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
				if u.unbound[ident.Name] == nil {
					u.unbound[ident.Name] = map[string]bool{}
				}
				u.unbound[ident.Name][owner] = true
			}
		}
		return true
	})
}

// settleUnbound adds the uses of the names no check could bind, once every
// package has said what it declares.
func (u *looseUses) settleUnbound(exposed exposedTypes) {
	for name, owners := range u.unbound {
		targets := append(exposed.held(name, u.held), u.byName[name]...)
		for owner := range owners {
			for _, target := range targets {
				u.use(owner, target)
			}
		}
	}
}
