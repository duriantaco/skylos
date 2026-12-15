package analyzer

import (
	"go/ast"
	"go/build"
	"path/filepath"
	"strings"
)

type pkgUnit struct {
	dir          string
	importPath   string
	files        []*ast.File
	active       map[*ast.File]bool
	filePaths    map[*ast.File]string
	packageFacts *pkgFacts
	facts        map[*ast.File]*pkgFacts
	funcs        []*ast.FuncDecl
	byName       map[string][]*ast.FuncDecl
	packageFuncs map[string][]*ast.FuncDecl
	scopes       map[*ast.FuncDecl]*funcTaint
	owners       map[*ast.FuncDecl]*ast.File
	imports      map[*ast.File]map[string]string
}

// functionsNamed are the functions of the package with this name, one per
// build variant, or none when a file declares the name as something else.
func (u *pkgUnit) functionsNamed(name string) []*ast.FuncDecl {
	var found []*ast.FuncDecl
	for _, file := range u.files {
		object := file.Scope.Lookup(name)
		if object == nil {
			continue
		}
		fd, ok := object.Decl.(*ast.FuncDecl)
		if !ok {
			return nil
		}
		found = append(found, fd)
	}
	return found
}

func (m *moduleText) importPathOf(dir string) string {
	if m == nil || m.path == "" {
		return ""
	}
	rel, err := filepath.Rel(m.root, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	if rel == "." {
		return m.path
	}
	return m.path + "/" + filepath.ToSlash(rel)
}

func receiverBaseTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverBaseTypeName(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return receiverBaseTypeName(e.X)
	case *ast.IndexListExpr:
		return receiverBaseTypeName(e.X)
	}
	return ""
}

func (a *Analyzer) buildPkgUnits(dirs []string) []*pkgUnit {
	var units []*pkgUnit
	for _, dir := range dirs {
		packages := map[string][]*ast.File{}
		var order []string
		for _, file := range a.parseDir(dir) {
			name := file.Name.Name
			if len(packages[name]) == 0 {
				order = append(order, name)
			}
			packages[name] = append(packages[name], file)
		}
		for _, name := range order {
			files := packages[name]
			u := a.newPkgUnit(dir, files)
			units = append(units, u)
		}
	}
	return units
}

func (a *Analyzer) newPkgUnit(dir string, files []*ast.File) *pkgUnit {
	active := make(map[*ast.File]bool, len(files))
	filePaths := make(map[*ast.File]string, len(files))
	var buildFiles []*ast.File
	for _, file := range files {
		path := a.fset.PositionFor(file.Package, false).Filename
		filePaths[file] = path
		matches := len(files) == 1
		if !matches {
			matches, _ = build.Default.MatchFile(filepath.Dir(path), filepath.Base(path))
		}
		if matches {
			active[file] = true
			buildFiles = append(buildFiles, file)
		}
	}
	facts := make(map[*ast.File]*pkgFacts, len(files))
	packageFacts := collectPackageFacts(buildFiles)
	for _, file := range files {
		if active[file] {
			facts[file] = packageFacts
		} else {
			facts[file] = collectPackageFacts([]*ast.File{file})
		}
	}

	u := &pkgUnit{
		dir:          dir,
		importPath:   a.module.importPathOf(dir),
		files:        files,
		active:       active,
		filePaths:    filePaths,
		packageFacts: packageFacts,
		facts:        facts,
		byName:       map[string][]*ast.FuncDecl{},
		packageFuncs: map[string][]*ast.FuncDecl{},
		scopes:       map[*ast.FuncDecl]*funcTaint{},
		owners:       map[*ast.FuncDecl]*ast.File{},
		imports:      map[*ast.File]map[string]string{},
	}

	for _, file := range files {
		a.imports = fileImports(file)
		u.imports[file] = a.imports
		a.facts = facts[file]
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			u.funcs = append(u.funcs, fd)
			u.owners[fd] = file
			u.byName[fd.Name.Name] = append(u.byName[fd.Name.Name], fd)
			if fd.Recv == nil && active[file] {
				u.packageFuncs[fd.Name.Name] = append(u.packageFuncs[fd.Name.Name], fd)
			}
			ft := emptyFuncTaint()
			ft.defs = collectDefs(fd.Body)
			ft.multiDefs = collectMultiDefs(fd.Body)
			ft.declTypes = collectDeclTypes(fd, a.imports)
			a.seedSourceParams(fd.Type.Params, ft.tainted)
			a.seedSourceParams(fd.Type.Params, ft.xss)
			a.seedSourceParams(fd.Type.Params, ft.pathTainted)
			for name := range ft.tainted {
				ft.paramTainted[name] = true
			}
			u.scopes[fd] = ft
		}
	}
	return u
}

// importableUnits maps an import path to its package. Two packages in one
// folder leave the path out: files that do not build are mixed in.
func importableUnits(units []*pkgUnit) map[string]*pkgUnit {
	byPath := map[string]*pkgUnit{}
	for _, u := range units {
		if _, duplicate := byPath[u.importPath]; duplicate {
			byPath[u.importPath] = nil
			continue
		}
		byPath[u.importPath] = u
	}
	delete(byPath, "")
	return byPath
}

type exportedTarget struct {
	unit *pkgUnit
	decl *ast.FuncDecl
}

func (a *Analyzer) propagateArgsToCallee(args []ast.Expr, caller *funcTaint, callee *ast.FuncDecl, target *funcTaint) bool {
	changed := false
	params := paramNames(callee.Type.Params)
	for i, arg := range args {
		idx := i
		if idx >= len(params) {
			if callee.Type.Params == nil || len(params) == 0 {
				break
			}
			idx = len(params) - 1
		}
		name := params[idx]
		if name == "" || name == "_" {
			continue
		}
		if a.isTainted(arg, caller.tainted) {
			if !target.tainted[name] {
				target.tainted[name] = true
				target.paramTainted[name] = true
				changed = true
			}
			prefix, known := a.leadingLiteral(arg, caller, 0)
			if known && fixedHostPrefixRE.MatchString(prefix) {
				if target.fixedHostArgs[name] == "" && !target.variableHostArgs[name] {
					target.fixedHostArgs[name] = prefix
					changed = true
				}
			} else if !target.variableHostArgs[name] {
				target.variableHostArgs[name] = true
				changed = true
			}
		}
		if !target.xss[name] && a.isXSSTainted(arg, caller) {
			target.xss[name] = true
			changed = true
		}
		if !target.pathTainted[name] && a.taintedIn(arg, caller.pathTainted, taintPath) {
			target.pathTainted[name] = true
			changed = true
		}
	}
	return changed
}

// enterFile selects the file whose names and imports are being read.
func (a *Analyzer) enterFile(u *pkgUnit, file *ast.File) {
	a.unit = u
	a.file = file
	a.imports = u.imports[file]
	a.facts = u.facts[file]
}

func (a *Analyzer) analyzeModulePackages(dirs []string) {
	units := a.buildPkgUnits(dirs)
	if len(units) == 0 {
		return
	}

	a.unitsByPath = importableUnits(units)
	a.allUnits = units

	// Index exported in-module functions and methods for cross-package taint.
	exportedFuncs := map[string]map[string][]exportedTarget{}
	exportedMethods := map[string]map[string]map[string][]exportedTarget{}
	for _, u := range units {
		if u.importPath == "" {
			continue
		}
		for _, fd := range u.funcs {
			if !u.active[u.owners[fd]] || !ast.IsExported(fd.Name.Name) {
				continue
			}
			if fd.Recv == nil {
				if exportedFuncs[u.importPath] == nil {
					exportedFuncs[u.importPath] = map[string][]exportedTarget{}
				}
				exportedFuncs[u.importPath][fd.Name.Name] = append(
					exportedFuncs[u.importPath][fd.Name.Name], exportedTarget{u, fd},
				)
			} else if len(fd.Recv.List) > 0 {
				recvName := receiverBaseTypeName(fd.Recv.List[0].Type)
				if recvName != "" && ast.IsExported(recvName) {
					if exportedMethods[u.importPath] == nil {
						exportedMethods[u.importPath] = map[string]map[string][]exportedTarget{}
					}
					if exportedMethods[u.importPath][recvName] == nil {
						exportedMethods[u.importPath][recvName] = map[string][]exportedTarget{}
					}
					exportedMethods[u.importPath][recvName][fd.Name.Name] = append(
						exportedMethods[u.importPath][recvName][fd.Name.Name], exportedTarget{u, fd},
					)
				}
			}
		}
	}

	vtaCtx := a.buildVTATaintContext(units)
	a.vtaCtx = vtaCtx
	defer func() { a.vtaCtx = nil }()
	if vtaCtx != nil && len(vtaCtx.deadIfaceImpls) > 0 {
		for _, u := range units {
			for fd, ft := range u.scopes {
				if vtaCtx.deadIfaceImpls[fd] {
					ft.deadIfaceImpl = true
					clear(ft.tainted)
					clear(ft.xss)
					clear(ft.pathTainted)
					clear(ft.paramTainted)
				}
			}
		}
	}

	for round := 0; round < maxTaintRounds; round++ {
		changed := false
		for _, u := range units {
			for _, fd := range u.funcs {
				if u.scopes[fd].deadIfaceImpl {
					continue
				}
				a.enterFile(u, u.owners[fd])
				if a.propagate(fd.Body, u.scopes[fd]) {
					changed = true
				}
			}
		}
		for _, u := range units {
			for _, fd := range u.funcs {
				caller := u.scopes[fd]
				if caller.deadIfaceImpl {
					continue
				}
				file := u.owners[fd]
				a.enterFile(u, file)
				a.scope = caller
				// Propagate return-value TITO on assignments & var declarations.
				if vtaCtx != nil && a.propagateCallReturnsInBody(fd.Body, caller, vtaCtx) {
					changed = true
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					// If VTA precisely resolved this call (interface, method, func value,
					// or direct call without hitting TOP), use VTA targets exclusively and
					// avoid noisy name-only fallback into unrelated implementations!
					if vtaCtx != nil {
						for _, t := range vtaCtx.targets[call] {
							if a.propagateArgsToCallee(vtaCtx.callArgs(call, t.decl), caller, t.decl, t.unit.scopes[t.decl]) {
								changed = true
							}
						}
						for _, lit := range vtaCtx.funcLitCalls[call] {
							if a.propagateArgsToLit(call, caller, lit, caller) {
								changed = true
							}
						}
						if vtaCtx.preciseCalls[call] {
							return true
						}
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						if a.isPackageIdent(sel.X, caller.tainted) {
							impPath := a.imports[sel.X.(*ast.Ident).Name]
							if targets := exportedFuncs[impPath][sel.Sel.Name]; len(targets) == 1 {
								t := targets[0]
								if a.propagateArgsToCallee(call.Args, caller, t.decl, t.unit.scopes[t.decl]) {
									changed = true
								}
							}
							return true
						}
						recvType := a.resolveType(sel.X, caller, 0)
						if recvType.pkg != "" && recvType.name != "" {
							if targets := exportedMethods[recvType.pkg][recvType.name][sel.Sel.Name]; len(targets) == 1 {
								t := targets[0]
								if a.propagateArgsToCallee(call.Args, caller, t.decl, t.unit.scopes[t.decl]) {
									changed = true
								}
								return true
							}
						}
					}
					for _, callee := range u.byName[calleeName(call.Fun)] {
						if u.owners[callee] != file {
							id, direct := call.Fun.(*ast.Ident)
							if !direct || id.Obj != nil || !u.active[file] || callee.Recv != nil ||
								len(u.packageFuncs[id.Name]) != 1 || u.packageFuncs[id.Name][0] != callee ||
								localDecl(id.Name, caller) || a.imports[id.Name] != "" {
								continue
							}
						}
						if a.propagateArgsToCallee(call.Args, caller, callee, u.scopes[callee]) {
							changed = true
						}
					}
					return true
				})
				a.scope = nil
			}
		}
		if !changed {
			break
		}
	}

	for _, u := range units {
		a.finishPackageAnalysis(u)
	}
}

func (a *Analyzer) finishPackageAnalysis(u *pkgUnit) {
	a.callTaint = make(map[*ast.CallExpr]*funcTaint)
	a.assignTaint = make(map[*ast.AssignStmt]*funcTaint)
	a.literalTaint = make(map[*ast.CompositeLit]*funcTaint)
	a.binaryTaint = make(map[*ast.BinaryExpr]*funcTaint)
	a.funcScopes = u.scopes

	metadata := map[*ast.File]guardFileFacts{}
	shared := a.sharedPackageTables(u)
	for _, fd := range u.funcs {
		file := u.owners[fd]
		a.enterFile(u, file)
		guardMetadata, exists := metadata[file]
		if !exists {
			guardMetadata = a.guardFileMetadata(file, shared)
			metadata[file] = guardMetadata
		}
		ft := u.scopes[fd]
		a.scope = ft
		a.collectValueGuards(guardMetadata, fd, ft)
		a.collectResponseFacts(fd.Body, ft)
		a.collectURLAssignments(fd.Body, ft)
		a.scope = nil
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				a.callTaint[node] = ft
			case *ast.AssignStmt:
				a.assignTaint[node] = ft
			case *ast.CompositeLit:
				a.literalTaint[node] = ft
			case *ast.BinaryExpr:
				a.binaryTaint[node] = ft
			}
			return true
		})
	}

	a.sqlText, a.sqlFiles, a.sqlFacts = nil, nil, nil
	if a.module.completeDir(u.dir) {
		a.sqlFiles, a.sqlFacts = u.files, u.packageFacts
	}
	for _, file := range u.files {
		a.enterFile(u, file)
		a.analyzeParsedFile(file, u.filePaths[file])
	}
}
