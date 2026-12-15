package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"skylos/engines/go/internal/symbols"
	"skylos/engines/go/internal/vta"
)

type vtaTaintContext struct {
	targets        map[*ast.CallExpr][]exportedTarget
	methodExprs    map[*ast.CallExpr]map[*ast.FuncDecl]bool
	preciseCalls   map[*ast.CallExpr]bool
	funcLitCalls   map[*ast.CallExpr][]*ast.FuncLit
	retFromParam   map[*ast.FuncDecl]map[int]bool
	retSlotParam   map[*ast.FuncDecl]map[int]map[int]bool
	retPathParam   map[*ast.FuncDecl]map[int]bool
	retXSSParam    map[*ast.FuncDecl]map[int]bool
	retFromRecv    map[*ast.FuncDecl]bool
	retFromSource  map[*ast.FuncDecl]bool
	retSlotSource  map[*ast.FuncDecl]map[int]bool
	literalReturns map[*ast.FuncDecl]bool
	deadIfaceImpls map[*ast.FuncDecl]bool
}

type unitImporter struct {
	std     types.Importer
	fset    *token.FileSet
	byPath  map[string]*pkgUnit
	cache   map[string]*types.Package
	failed  map[string]error
	loading map[string]bool
}

func (u *unitImporter) Import(importPath string) (*types.Package, error) {
	unit, ok := u.byPath[importPath]
	if !ok {
		return u.std.Import(importPath)
	}
	if pkg := u.cache[importPath]; pkg != nil {
		return pkg, nil
	}
	if err := u.failed[importPath]; err != nil {
		return nil, err
	}
	if u.loading[importPath] {
		return nil, fmt.Errorf("import cycle: %s", importPath)
	}
	u.loading[importPath] = true
	defer delete(u.loading, importPath)

	var files []*ast.File
	for _, f := range unit.files {
		if unit.active[f] && !strings.HasSuffix(unit.filePaths[f], "_test.go") {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		err := fmt.Errorf("no active files for %s", importPath)
		u.failed[importPath] = err
		return nil, err
	}
	conf := types.Config{Importer: u, Error: func(error) {}}
	pkg, err := conf.Check(importPath, u.fset, files, nil)
	if err != nil {
		u.failed[importPath] = err
		return nil, err
	}
	u.cache[importPath] = pkg
	return pkg, nil
}

func (a *Analyzer) buildVTATaintContext(units []*pkgUnit) *vtaTaintContext {
	if len(units) == 0 || a.fset == nil {
		return nil
	}
	byPath := map[string]*pkgUnit{}
	for _, u := range units {
		if u.importPath == "" {
			continue
		}
		if len(u.files) == 0 || strings.HasSuffix(u.files[0].Name.Name, "_test") {
			continue
		}
		byPath[u.importPath] = u
	}

	imp := &unitImporter{
		std:     symbols.SharedHostStdlibTypes(),
		fset:    a.fset,
		byPath:  byPath,
		cache:   map[string]*types.Package{},
		failed:  map[string]error{},
		loading: map[string]bool{},
	}

	var inputs []vta.PackageInput
	declToTarget := map[*ast.FuncDecl]exportedTarget{}
	allChecked := a.module != nil && !a.module.incomplete && len(a.module.incompleteDirs) == 0
	anyOpaque := false

	for _, u := range units {
		var checkFiles []*ast.File
		for _, f := range u.files {
			if strings.HasSuffix(u.filePaths[f], "_test.go") {
				continue
			}
			if !u.active[f] {
				allChecked = false
				continue
			}
			checkFiles = append(checkFiles, f)
		}
		if len(checkFiles) == 0 {
			continue
		}
		anyOpaque = anyOpaque || vta.HasOpaqueImports(checkFiles)
		pkgPath := u.importPath
		if pkgPath == "" {
			pkgPath = checkFiles[0].Name.Name
		}
		info := &types.Info{
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Types:      map[ast.Expr]types.TypeAndValue{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
			Implicits:  map[ast.Node]types.Object{},
		}
		conf := types.Config{Importer: imp, Error: func(error) {}}
		checkedPkg, err := conf.Check(pkgPath, a.fset, checkFiles, info)
		if err != nil || checkedPkg == nil {
			allChecked = false
			continue
		}
		isMain := checkFiles[0].Name.Name == "main"
		inputs = append(inputs, vta.PackageInput{
			Pkg:       checkedPkg,
			Info:      info,
			Files:     checkFiles,
			FilePaths: u.filePaths,
			PkgDir:    u.dir,
			IsMain:    isMain,
		})
		for _, fd := range u.funcs {
			declToTarget[fd] = exportedTarget{unit: u, decl: fd}
		}
	}

	if len(inputs) == 0 {
		return nil
	}

	g := vta.Build(a.fset, inputs)
	ctx := &vtaTaintContext{
		targets:        map[*ast.CallExpr][]exportedTarget{},
		methodExprs:    map[*ast.CallExpr]map[*ast.FuncDecl]bool{},
		preciseCalls:   map[*ast.CallExpr]bool{},
		funcLitCalls:   g.CallLitTargets,
		retFromParam:   map[*ast.FuncDecl]map[int]bool{},
		retSlotParam:   map[*ast.FuncDecl]map[int]map[int]bool{},
		retPathParam:   map[*ast.FuncDecl]map[int]bool{},
		retXSSParam:    map[*ast.FuncDecl]map[int]bool{},
		retFromRecv:    map[*ast.FuncDecl]bool{},
		retFromSource:  map[*ast.FuncDecl]bool{},
		retSlotSource:  map[*ast.FuncDecl]map[int]bool{},
		literalReturns: map[*ast.FuncDecl]bool{},
		deadIfaceImpls: map[*ast.FuncDecl]bool{},
	}

	for call, resolved := range g.ResolvedCalls {
		ctx.preciseCalls[call] = resolved
	}
	dispatchedMethods := map[string]bool{}
	var dispatchedFuncSigs []*types.Signature
	for call, keys := range g.CallTargets {
		if _, dynamic := g.ResolvedCalls[call]; !dynamic {
			ctx.preciseCalls[call] = true
		}
		isDynamicFuncCall := false
		if ctx.preciseCalls[call] {
			if _, isIdent := call.Fun.(*ast.Ident); isIdent {
				isDynamicFuncCall = true
			} else if _, isSel := call.Fun.(*ast.SelectorExpr); isSel {
				isDynamicFuncCall = true
			}
		}
		for _, fk := range keys {
			if fd := g.FuncDecls[fk]; fd != nil {
				if tgt, ok := declToTarget[fd]; ok {
					ctx.targets[call] = append(ctx.targets[call], tgt)
				}
				if fd.Recv != nil && ctx.preciseCalls[call] {
					dispatchedMethods[fd.Name.Name] = true
				} else if fd.Recv == nil && isDynamicFuncCall {
					if fnObj := g.FuncObjects[fk]; fnObj != nil {
						if sig, ok := fnObj.Type().(*types.Signature); ok {
							if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != fd.Name.Name {
								dispatchedFuncSigs = append(dispatchedFuncSigs, sig)
							}
						}
					}
				}
			}
		}
	}
	for call := range g.CallLitTargets {
		if _, dynamic := g.ResolvedCalls[call]; !dynamic {
			ctx.preciseCalls[call] = true
		}
	}
	for esc := range g.EscapedMethods {
		if fd := g.FuncDecls[esc]; fd != nil && fd.Recv != nil && fd.Name != nil {
			dispatchedMethods[fd.Name.Name] = true
		}
	}
	if allChecked && !anyOpaque && !g.Incomplete && (len(dispatchedMethods) > 0 || len(dispatchedFuncSigs) > 0) {
		markDeadInterfaceImpls(inputs, g, dispatchedMethods, dispatchedFuncSigs, ctx.deadIfaceImpls)
	}
	a.computeReturnSummaries(units, ctx)
	return ctx
}

func (a *Analyzer) computeReturnSummaries(units []*pkgUnit, ctx *vtaTaintContext) {
	prevVTA := a.vtaCtx
	a.vtaCtx = ctx
	defer func() { a.vtaCtx = prevVTA }()

	for pass := 0; pass < 8; pass++ {
		changed := false
		for _, u := range units {
			for _, fd := range u.funcs {
				if fd.Body == nil || fd.Type.Results == nil || len(fd.Type.Results.List) == 0 {
					continue
				}
				file := u.owners[fd]
				a.enterFile(u, file)
				params := paramNames(fd.Type.Params)

				baseFT := emptyFuncTaint()
				baseFT.defs = collectDefs(fd.Body)
				baseFT.multiDefs = collectMultiDefs(fd.Body)
				baseFT.declTypes = collectDeclTypes(fd, a.imports)
				a.propagateWithReturns(fd.Body, baseFT, ctx)
				if slots := a.funcReturnTaintedSlots(fd, baseFT.tainted, taintGeneral); len(slots) > 0 {
					if !ctx.retFromSource[fd] {
						ctx.retFromSource[fd] = true
						changed = true
					}
					if ctx.retSlotSource[fd] == nil {
						ctx.retSlotSource[fd] = map[int]bool{}
					}
					for sl := range slots {
						if !ctx.retSlotSource[fd][sl] {
							ctx.retSlotSource[fd][sl] = true
							changed = true
						}
					}
				}

				if fd.Recv != nil && !ctx.retFromRecv[fd] {
					for _, rName := range paramNames(fd.Recv) {
						if rName == "" || rName == "_" {
							continue
						}
						rFT := emptyFuncTaint()
						rFT.defs = baseFT.defs
						rFT.multiDefs = baseFT.multiDefs
						rFT.declTypes = baseFT.declTypes
						rFT.tainted[rName] = true
						rFT.pathTainted[rName] = true
						rFT.xss[rName] = true
						a.propagateWithReturns(fd.Body, rFT, ctx)
						if len(a.funcReturnTaintedSlots(fd, rFT.tainted, taintGeneral)) > 0 {
							ctx.retFromRecv[fd] = true
							changed = true
							break
						}
					}
				}
				for idx, pName := range params {
					if pName == "" || pName == "_" {
						continue
					}
					probeFT := emptyFuncTaint()
					probeFT.defs = baseFT.defs
					probeFT.multiDefs = baseFT.multiDefs
					probeFT.declTypes = baseFT.declTypes
					probeFT.tainted[pName] = true
					probeFT.pathTainted[pName] = true
					probeFT.xss[pName] = true
					a.propagateWithReturns(fd.Body, probeFT, ctx)
					if slots := a.funcReturnTaintedSlots(fd, probeFT.tainted, taintGeneral); len(slots) > 0 {
						if ctx.retFromParam[fd] == nil {
							ctx.retFromParam[fd] = map[int]bool{}
						}
						if !ctx.retFromParam[fd][idx] {
							ctx.retFromParam[fd][idx] = true
							changed = true
						}
						if ctx.retSlotParam[fd] == nil {
							ctx.retSlotParam[fd] = map[int]map[int]bool{}
						}
						for sl := range slots {
							if ctx.retSlotParam[fd][sl] == nil {
								ctx.retSlotParam[fd][sl] = map[int]bool{}
							}
							if !ctx.retSlotParam[fd][sl][idx] {
								ctx.retSlotParam[fd][sl][idx] = true
								changed = true
							}
						}
					}
					if len(a.funcReturnTaintedSlots(fd, probeFT.pathTainted, taintPath)) > 0 {
						if ctx.retPathParam[fd] == nil {
							ctx.retPathParam[fd] = map[int]bool{}
						}
						if !ctx.retPathParam[fd][idx] {
							ctx.retPathParam[fd][idx] = true
							changed = true
						}
					}
					if len(a.funcReturnTaintedSlots(fd, probeFT.xss, taintXSS)) > 0 {
						if ctx.retXSSParam[fd] == nil {
							ctx.retXSSParam[fd] = map[int]bool{}
						}
						if !ctx.retXSSParam[fd][idx] {
							ctx.retXSSParam[fd][idx] = true
							changed = true
						}
					}
				}
				if funcOnlyReturnsLiterals(fd) {
					ctx.literalReturns[fd] = true
				}
			}
		}
		if !changed {
			break
		}
	}
}

func funcOnlyReturnsLiterals(fd *ast.FuncDecl) bool {
	if fd == nil || fd.Body == nil {
		return false
	}
	sawRet := false
	allSafe := true
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if !allSafe {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		sawRet = true
		if len(ret.Results) == 0 {
			allSafe = false
			return false
		}
		for _, res := range ret.Results {
			switch r := res.(type) {
			case *ast.BasicLit:
				continue
			case *ast.Ident:
				if r.Name == "nil" || r.Name == "true" || r.Name == "false" {
					continue
				}
				allSafe = false
			default:
				allSafe = false
			}
		}
		return true
	})
	return sawRet && allSafe
}

func (a *Analyzer) funcReturnTaintedSlots(fd *ast.FuncDecl, t map[string]bool, kind taintKind) map[int]bool {
	slots := map[int]bool{}
	namedResults := paramNames(fd.Type.Results)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		if len(ret.Results) == 0 {
			for i, rName := range namedResults {
				if rName != "" && rName != "_" && t[rName] {
					slots[i] = true
				}
			}
			return true
		}
		for i, res := range ret.Results {
			if a.taintedIn(res, t, kind) {
				slots[i] = true
			}
		}
		return true
	})
	return slots
}

func (a *Analyzer) propagateWithReturns(body *ast.BlockStmt, ft *funcTaint, ctx *vtaTaintContext) {
	for i := 0; i < 4; i++ {
		ch := a.propagate(body, ft)
		if a.propagateCallReturnsInBody(body, ft, ctx) {
			ch = true
		}
		if !ch {
			break
		}
	}
}

func (a *Analyzer) propagateCallReturnsInBody(body *ast.BlockStmt, ft *funcTaint, ctx *vtaTaintContext) bool {
	if ctx == nil || body == nil {
		return false
	}
	changed := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			if len(stmt.Rhs) == 1 && len(stmt.Lhs) > 0 {
				if call, ok := stmt.Rhs[0].(*ast.CallExpr); ok {
					for slot, lhs := range stmt.Lhs {
						id, ok := lhs.(*ast.Ident)
						if !ok || id.Name == "_" || ft.tainted[id.Name] {
							continue
						}
						for _, tgt := range ctx.targets[call] {
							if a.callReturnsSlotTaintKind(call, slot, ft.tainted, taintGeneral, tgt.decl, ctx) {
								ft.tainted[id.Name] = true
								if !a.returnsEscapedText(call, slot) {
									ft.xss[id.Name] = true
								}
								ft.pathTainted[id.Name] = true
								changed = true
								break
							}
						}
					}
				}
			}
		case *ast.ValueSpec:
			if len(stmt.Values) == 1 && len(stmt.Names) > 0 {
				if call, ok := stmt.Values[0].(*ast.CallExpr); ok {
					for slot, id := range stmt.Names {
						if id.Name == "_" || ft.tainted[id.Name] {
							continue
						}
						for _, tgt := range ctx.targets[call] {
							if a.callReturnsSlotTaintKind(call, slot, ft.tainted, taintGeneral, tgt.decl, ctx) {
								ft.tainted[id.Name] = true
								if !a.returnsEscapedText(call, slot) {
									ft.xss[id.Name] = true
								}
								ft.pathTainted[id.Name] = true
								changed = true
								break
							}
						}
					}
				}
			}
		}
		return true
	})
	return changed
}

func (a *Analyzer) propagateArgsToLit(call *ast.CallExpr, caller *funcTaint, lit *ast.FuncLit, target *funcTaint) bool {
	if lit == nil || lit.Type == nil || target == nil {
		return false
	}
	changed := false
	params := paramNames(lit.Type.Params)
	for i, arg := range call.Args {
		if i >= len(params) {
			break
		}
		name := params[i]
		if name == "" || name == "_" {
			continue
		}
		if a.isTainted(arg, caller.tainted) && !target.tainted[name] {
			target.tainted[name] = true
			target.paramTainted[name] = true
			changed = true
		}
		if a.isXSSTainted(arg, caller) && !target.xss[name] {
			target.xss[name] = true
			changed = true
		}
		if a.taintedIn(arg, caller.pathTainted, taintPath) && !target.pathTainted[name] {
			target.pathTainted[name] = true
			changed = true
		}
	}
	return changed
}

func (ctx *vtaTaintContext) callArgs(call *ast.CallExpr, callee *ast.FuncDecl) []ast.Expr {
	if ctx.methodExprs[call][callee] && len(call.Args) > 0 {
		return call.Args[1:]
	}
	return call.Args
}

func (ctx *vtaTaintContext) callReceiver(call *ast.CallExpr, callee *ast.FuncDecl) ast.Expr {
	if ctx.methodExprs[call][callee] && len(call.Args) > 0 {
		return call.Args[0]
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return sel.X
	}
	return nil
}

func (a *Analyzer) callReturnsTaintKind(call *ast.CallExpr, t map[string]bool, kind taintKind, callee *ast.FuncDecl, ctx *vtaTaintContext) bool {
	if ctx == nil || callee == nil {
		return false
	}
	if ctx.retFromSource[callee] {
		return true
	}
	if ctx.retFromRecv[callee] && a.taintedIn(ctx.callReceiver(call, callee), t, kind) {
		return true
	}
	var paramMap map[int]bool
	switch kind {
	case taintPath:
		paramMap = ctx.retPathParam[callee]
	case taintXSS:
		paramMap = ctx.retXSSParam[callee]
	default:
		paramMap = ctx.retFromParam[callee]
	}
	if len(paramMap) == 0 {
		return false
	}
	params := paramNames(callee.Type.Params)
	for i, arg := range ctx.callArgs(call, callee) {
		idx := i
		if idx >= len(params) && len(params) > 0 {
			idx = len(params) - 1
		}
		if paramMap[idx] && a.taintedIn(arg, t, kind) {
			return true
		}
	}
	return false
}

func (a *Analyzer) callReturnsSlotTaintKind(call *ast.CallExpr, slot int, t map[string]bool, kind taintKind, callee *ast.FuncDecl, ctx *vtaTaintContext) bool {
	if ctx == nil || callee == nil {
		return false
	}
	if ctx.retSlotSource[callee] != nil && ctx.retSlotSource[callee][slot] {
		return true
	}
	if ctx.retFromRecv[callee] && a.taintedIn(ctx.callReceiver(call, callee), t, kind) {
		return true
	}
	if kind == taintGeneral && ctx.retSlotParam[callee] != nil {
		slotMap := ctx.retSlotParam[callee][slot]
		params := paramNames(callee.Type.Params)
		for i, arg := range ctx.callArgs(call, callee) {
			idx := i
			if idx >= len(params) && len(params) > 0 {
				idx = len(params) - 1
			}
			if slotMap[idx] && a.taintedIn(arg, t, kind) {
				return true
			}
		}
		return false
	}
	return a.callReturnsTaintKind(call, t, kind, callee, ctx)
}

func isHTTPHandlerSignature(sig *types.Signature) bool {
	if sig == nil || sig.Params() == nil {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		ts := sig.Params().At(i).Type().String()
		if strings.Contains(ts, "net/http.Request") || strings.Contains(ts, "net/http.ResponseWriter") ||
			strings.Contains(ts, "gin.Context") || strings.Contains(ts, "echo.Context") || strings.Contains(ts, "fiber.Ctx") {
			return true
		}
	}
	return false
}

func markDeadInterfaceImpls(
	inputs []vta.PackageInput,
	g *vta.Graph,
	dispatchedMethods map[string]bool,
	dispatchedFuncSigs []*types.Signature,
	out map[*ast.FuncDecl]bool,
) {
	hasMainFunc := false
	roots := map[string]bool{}
	mainHandlerRoots := map[string]bool{}
	isMainDecl := map[string]bool{}
	for _, inp := range inputs {
		pkgPath := inp.Pkg.Path()
		for _, f := range inp.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				obj, ok := inp.Info.Defs[fn.Name].(*types.Func)
				if !ok || obj == nil {
					continue
				}
				fk := vta.FuncKey(obj)
				if fk == "" {
					continue
				}
				if inp.IsMain {
					isMainDecl[fk] = true
				}
				if inp.IsMain && fn.Recv == nil && fn.Name.Name == "main" {
					hasMainFunc = true
					roots[fk] = true
					continue
				}
				if fn.Recv == nil && fn.Name.Name == "init" {
					roots[fk] = true
					continue
				}
				if inp.IsMain && fn.Recv == nil {
					if sig, ok := obj.Type().(*types.Signature); ok && isHTTPHandlerSignature(sig) {
						mainHandlerRoots[fk] = true
					}
				}
				if !inp.IsMain && obj.Exported() {
					roots[fk] = true
				}
			}
		}
		for callee := range g.InitEdges[pkgPath] {
			roots[callee] = true
		}
	}
	if !hasMainFunc {
		for fk := range mainHandlerRoots {
			roots[fk] = true
		}
	}
	if !hasMainFunc && len(roots) == 0 {
		return
	}
	for esc := range g.EscapedMethods {
		roots[esc] = true
	}

	reachable := map[string]bool{}
	queue := make([]string, 0, len(roots))
	for r := range roots {
		reachable[r] = true
		queue = append(queue, r)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for nxt := range g.Edges[cur] {
			if !reachable[nxt] {
				reachable[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}

	for fk, fd := range g.FuncDecls {
		if fd == nil || reachable[fk] {
			continue
		}
		if fd.Recv != nil {
			if !hasMainFunc && !isMainDecl[fk] {
				recvName := receiverBaseTypeName(fd.Recv.List[0].Type)
				if recvName == "" || ast.IsExported(recvName) {
					continue
				}
			}
			if dispatchedMethods[fd.Name.Name] {
				out[fd] = true
			}
			continue
		}
		if len(dispatchedFuncSigs) == 0 {
			continue
		}
		if !hasMainFunc && !isMainDecl[fk] && ast.IsExported(fd.Name.Name) {
			continue
		}
		if fnObj := g.FuncObjects[fk]; fnObj != nil {
			if sig, ok := fnObj.Type().(*types.Signature); ok {
				for _, dsig := range dispatchedFuncSigs {
					if types.Identical(sig, dsig) {
						out[fd] = true
						break
					}
				}
			}
		}
	}
}
