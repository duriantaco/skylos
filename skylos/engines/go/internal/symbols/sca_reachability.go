package symbols

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"skylos/engines/go/internal/vta"
)

// SCATarget specifies one vulnerable Go package and its affected symbols
// (e.g. "Parse", "Client.Do").
type SCATarget struct {
	Package string   `json:"package"`
	Symbols []string `json:"symbols"`
}

// SCACallSite identifies a source file and 1-based line number.
type SCACallSite struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// SCAResult reports symbol-level VTA reachability for one SCATarget.
type SCAResult struct {
	Package   string        `json:"package"`
	Symbols   []string      `json:"symbols,omitempty"`
	Tier      string        `json:"tier"`
	Verdict   string        `json:"verdict"`
	Reason    string        `json:"reason"`
	CallSites []SCACallSite `json:"call_sites,omitempty"`
	CallChain []string      `json:"call_chain,omitempty"`
}

// SCAReport is the JSON output emitted by `skylos-go reachability`.
type SCAReport struct {
	Complete bool        `json:"complete"`
	Results  []SCAResult `json:"results"`
}

// AnalyzeSCAReachability computes symbol-level Go SCA reachability using VTA
// across production (non-test) code and any local replace modules.
func AnalyzeSCAReachability(root string, targets []SCATarget) (*SCAReport, error) {
	ensureHostBuildContext()
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	root = resolvedRoot
	modulePath := readModulePath(root)
	fset := token.NewFileSet()

	var allFiles []reachabilityFile
	parseComplete := true
	_ = filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			parseComplete = false
			return nil
		}
		if info.IsDir() {
			name := info.Name()
			if name != "vendor" && (defaultSkipDirs[name] || (strings.HasPrefix(name, ".") && name != ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			parseComplete = false
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if parseErr != nil {
			parseComplete = false
			return nil
		}
		allFiles = append(allFiles, reachabilityFile{
			file:   file,
			path:   path,
			pkgDir: pkgDirKey(root, path),
		})
		return nil
	})

	typeImporter := newSCASourceImporter(root, modulePath, fset, allFiles, newHostStdlibImporter(fset))
	projectImp, _ := typeImporter.(*projectSourceImporter)

	packages := map[string][]reachabilityFile{}
	var order []string
	for _, f := range allFiles {
		key := f.pkgDir + "\x00" + f.file.Name.Name
		if len(packages[key]) == 0 {
			order = append(order, key)
		}
		packages[key] = append(packages[key], f)
	}

	var vtaInputs []vta.PackageInput
	rootModPkgs := map[string]bool{}
	allChecked := parseComplete && len(order) > 0
	anyOpaque := false
	localModDirs := map[string]bool{}
	vendorDir := filepath.Join(root, "vendor")
	if st, err := os.Stat(vendorDir); err == nil && st.IsDir() {
		localModDirs[vendorDir] = true
	}
	if projectImp != nil {
		for dir, mod := range projectImp.modules {
			if mod != modulePath {
				localModDirs[dir] = true
			}
		}
	}

	for _, key := range order {
		pkgFiles := packages[key]
		if len(pkgFiles) == 0 || packageHasAssembly(filepath.Dir(pkgFiles[0].path)) {
			allChecked = false
			continue
		}
		if vta.HasOpaqueImports(collectASTs(pkgFiles)) {
			anyOpaque = true
		}
		importPath := packageImportPath(modulePath, pkgFiles[0].pkgDir, pkgFiles[0].file.Name.Name)
		if projectImp != nil {
			if p, known := projectImp.packagePath(pkgFiles[0].pkgDir, pkgFiles[0].file.Name.Name); known {
				importPath = p
			}
		}
		if strings.HasPrefix(pkgFiles[0].pkgDir, "vendor/") {
			importPath = strings.TrimPrefix(pkgFiles[0].pkgDir, "vendor/")
		}
		isRootMod := isRootModuleDir(filepath.Dir(pkgFiles[0].path), localModDirs)
		if isRootMod {
			rootModPkgs[importPath] = true
		}
		info := &types.Info{
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Types:      map[ast.Expr]types.TypeAndValue{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
			Implicits:  map[ast.Node]types.Object{},
		}
		conf := types.Config{Importer: typeImporter, Error: func(error) {}}
		if projectImp != nil {
			conf.GoVersion = projectImp.languageVersionForDirectory(filepath.Dir(pkgFiles[0].path))
		}
		asts := make([]*ast.File, 0, len(pkgFiles))
		filePaths := make(map[*ast.File]string, len(pkgFiles))
		for _, f := range pkgFiles {
			asts = append(asts, f.file)
			filePaths[f.file] = f.path
		}
		checkedPkg, checkErr := conf.Check(importPath, fset, asts, info)
		if checkErr != nil || checkedPkg == nil {
			allChecked = false
			continue
		}
		vtaInputs = append(vtaInputs, vta.PackageInput{
			Pkg:       checkedPkg,
			Info:      info,
			Files:     asts,
			FilePaths: filePaths,
			PkgDir:    pkgFiles[0].pkgDir,
			IsMain:    pkgFiles[0].file.Name.Name == "main",
		})
	}

	// Build VTA graph over all checked packages.
	g := vta.Build(fset, vtaInputs)

	// Identify production roots strictly inside the root module (not local replace deps).
	prodRoots := map[string]bool{}
	mainHandlerRoots := map[string]bool{}
	hasMainFunc := false
	for _, inp := range vtaInputs {
		pkgPath := inp.Pkg.Path()
		if !rootModPkgs[pkgPath] {
			continue
		}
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
				if inp.IsMain && fn.Recv == nil && fn.Name.Name == "main" {
					hasMainFunc = true
				}
				isRoot := fn.Name.Name == "main" || fn.Name.Name == "init" || hasExportDirective(fn)
				if !inp.IsMain && obj.Exported() {
					isRoot = true
				}
				if isRoot {
					prodRoots[fk] = true
				} else if inp.IsMain && fn.Recv == nil {
					if sig, ok := obj.Type().(*types.Signature); ok && sig.Params() != nil {
						for i := 0; i < sig.Params().Len(); i++ {
							ts := sig.Params().At(i).Type().String()
							if strings.Contains(ts, "net/http.Request") || strings.Contains(ts, "net/http.ResponseWriter") {
								mainHandlerRoots[fk] = true
								break
							}
						}
					}
				}
			}
		}
		for callee := range g.InitEdges[pkgPath] {
			prodRoots[callee] = true
		}
	}
	if !hasMainFunc && len(prodRoots) == 0 {
		for fk := range mainHandlerRoots {
			prodRoots[fk] = true
		}
	}
	for esc := range g.EscapedMethods {
		prodRoots[esc] = true
	}
	// Go executes init() and package var initializers of every transitively imported dependency.
	importedDeps := map[string]bool{}
	var impQueue []*types.Package
	for _, inp := range vtaInputs {
		if !rootModPkgs[inp.Pkg.Path()] {
			continue
		}
		for _, imp := range inp.Pkg.Imports() {
			if !importedDeps[imp.Path()] {
				importedDeps[imp.Path()] = true
				impQueue = append(impQueue, imp)
			}
		}
	}
	for h := 0; h < len(impQueue); h++ {
		for _, imp := range impQueue[h].Imports() {
			if !importedDeps[imp.Path()] {
				importedDeps[imp.Path()] = true
				impQueue = append(impQueue, imp)
			}
		}
	}
	for _, inp := range vtaInputs {
		pkgPath := inp.Pkg.Path()
		if rootModPkgs[pkgPath] || !importedDeps[pkgPath] {
			continue
		}
		for _, f := range inp.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil || fn.Name.Name != "init" {
					continue
				}
				if obj, ok := inp.Info.Defs[fn.Name].(*types.Func); ok && obj != nil {
					if fk := vta.FuncKey(obj); fk != "" {
						prodRoots[fk] = true
					}
				}
			}
		}
		for callee := range g.InitEdges[pkgPath] {
			prodRoots[callee] = true
		}
	}

	// BFS from production roots through VTA edges to collect reachable functions & chains.
	parent := map[string]string{}
	reachable := map[string]bool{}
	queue := make([]string, 0, len(prodRoots))
	for r := range prodRoots {
		reachable[r] = true
		queue = append(queue, r)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for next := range g.Edges[cur] {
			if !reachable[next] {
				reachable[next] = true
				parent[next] = cur
				queue = append(queue, next)
			}
		}
	}

	// Collect external calls reachable from production roots or root-module var inits.
	extSites := map[string][]SCACallSite{}
	extCaller := map[string]string{}
	for fnKey := range reachable {
		for extSym, sites := range g.ExternalCalls[fnKey] {
			for _, s := range sites {
				rel := relPath(root, s.File)
				extSites[extSym] = appendUniqueSite(extSites[extSym], SCACallSite{File: rel, Line: s.Line})
			}
			if extCaller[extSym] == "" {
				extCaller[extSym] = fnKey
			}
		}
	}
	for pkgPath := range rootModPkgs {
		for extSym, sites := range g.InitExternal[pkgPath] {
			for _, s := range sites {
				rel := relPath(root, s.File)
				extSites[extSym] = appendUniqueSite(extSites[extSym], SCACallSite{File: rel, Line: s.Line})
			}
			if extCaller[extSym] == "" {
				extCaller[extSym] = pkgPath + ".<init>"
			}
		}
	}
	for depPath := range importedDeps {
		for extSym, sites := range g.InitExternal[depPath] {
			for _, s := range sites {
				rel := relPath(root, s.File)
				extSites[extSym] = appendUniqueSite(extSites[extSym], SCACallSite{File: rel, Line: s.Line})
			}
			if extCaller[extSym] == "" {
				extCaller[extSym] = depPath + ".<init>"
			}
		}
	}

	// Also compute sound AST fallback for directly imported remote packages that failed go/types.
	astFallback := buildASTSCAReachability(root, modulePath, fset, allFiles, localModDirs)

	report := &SCAReport{
		Complete: allChecked && !anyOpaque && !g.Incomplete,
		Results:  make([]SCAResult, 0, len(targets)),
	}

	for _, target := range targets {
		res := evaluateSCATarget(
			root, fset, target, g, reachable, parent, extSites, extCaller,
			report.Complete, astFallback,
		)
		report.Results = append(report.Results, res)
	}
	return report, nil
}

func evaluateSCATarget(
	root string,
	fset *token.FileSet,
	target SCATarget,
	g *vta.Graph,
	reachable map[string]bool,
	parent map[string]string,
	extSites map[string][]SCACallSite,
	extCaller map[string]string,
	vtaComplete bool,
	astFB *astSCAReach,
) SCAResult {
	pkg := strings.TrimSpace(target.Package)
	res := SCAResult{Package: pkg, Symbols: target.Symbols}
	if pkg == "" || len(target.Symbols) == 0 {
		res.Tier = "unknown"
		res.Verdict = "inconclusive"
		res.Reason = "No target Go symbols supplied for symbol-level reachability"
		return res
	}

	// 1. Check VTA-proven reachable in-module/local-replace functions and external calls.
	for _, sym := range target.Symbols {
		sym = strings.TrimSpace(sym)
		if sym == "" {
			continue
		}
		for rk := range reachable {
			if matchesGoTargetSymbol(rk, pkg, sym) {
				chain := buildChain(rk, parent)
				var sites []SCACallSite
				if callerKey := parent[rk]; callerKey != "" {
					if cfd := g.FuncDecls[callerKey]; cfd != nil && fset != nil {
						pos := fset.PositionFor(cfd.Pos(), false)
						sites = appendUniqueSite(sites, SCACallSite{
							File: relPath(root, pos.Filename),
							Line: pos.Line,
						})
					}
				}
				if len(sites) == 0 {
					if fd := g.FuncDecls[rk]; fd != nil && fset != nil {
						pos := fset.PositionFor(fd.Pos(), false)
						sites = appendUniqueSite(sites, SCACallSite{
							File: relPath(root, pos.Filename),
							Line: pos.Line,
						})
					}
				}
				res.Tier = "used"
				res.Verdict = "reachable"
				res.Reason = "VTA call graph proves production entrypoint reaches " + rk
				res.CallChain = chain
				res.CallSites = sites
				return res
			}
		}
		for extSym, sites := range extSites {
			if matchesGoTargetSymbol(extSym, pkg, sym) {
				chain := buildChain(extCaller[extSym], parent)
				chain = append(chain, extSym)
				res.Tier = "used"
				res.Verdict = "reachable"
				res.Reason = "VTA call graph proves production entrypoint calls " + extSym
				res.CallSites = sites
				res.CallChain = chain
				return res
			}
		}
	}

	// 2. If VTA completed across the entire module without opaque reflection/unsafe/cgo,
	// prove unreachability directly without falling back to imprecise name-only AST matching.
	if vtaComplete && hasAllSCASymbols(g, pkg, target.Symbols) {
		res.Tier = "unreachable"
		res.Verdict = "unreachable_static"
		res.Reason = "Go VTA call graph proves no production entrypoint reaches affected symbols in " + pkg
		return res
	}

	// 3. Only when VTA is incomplete (e.g. uninstalled remote packages), check AST fallback.
	if astFB != nil {
		for _, sym := range target.Symbols {
			if sites := astFB.reachableSites(pkg, sym); len(sites) > 0 {
				res.Tier = "used"
				res.Verdict = "reachable"
				res.Reason = "Production call graph invokes " + pkg + "." + sym
				res.CallSites = sites
				return res
			}
		}
	}

	res.Tier = "unknown"
	res.Verdict = "inconclusive"
	res.Reason = "Incomplete Go type/call-graph context; symbol-level reachability could not be proven"
	return res
}

func hasAllSCASymbols(graph *vta.Graph, pkg string, symbols []string) bool {
	for _, symbol := range symbols {
		if graph.FuncDecls[pkg+"."+normalizeGoSymbol(symbol)] == nil {
			return false
		}
	}
	return len(symbols) > 0
}

func isInternalPkgDir(pkgDir string) bool {
	for _, segment := range strings.Split(filepath.ToSlash(pkgDir), "/") {
		if segment == "internal" {
			return true
		}
	}
	return false
}

func collectASTs(files []reachabilityFile) []*ast.File {
	asts := make([]*ast.File, 0, len(files))
	for _, file := range files {
		asts = append(asts, file.file)
	}
	return asts
}

func normalizeGoSymbol(sym string) string {
	s := strings.TrimSpace(sym)
	s = strings.TrimPrefix(s, "(*")
	s = strings.TrimPrefix(s, "(")
	s = strings.TrimPrefix(s, "*")
	s = strings.ReplaceAll(s, ").", ".")
	return s
}

func matchesGoTargetSymbol(fullKey, pkgPrefix, sym string) bool {
	norm := normalizeGoSymbol(sym)
	normKey := normalizeGoSymbol(fullKey)
	if norm == "" || normKey == "" {
		return false
	}
	if normKey == pkgPrefix+"."+norm || normKey == pkgPrefix+"/"+norm {
		return true
	}
	if strings.HasPrefix(normKey, pkgPrefix+"/") && (strings.HasSuffix(normKey, "."+norm) || strings.HasSuffix(normKey, "/"+norm)) {
		return true
	}
	return false
}

func buildChain(node string, parent map[string]string) []string {
	if node == "" {
		return nil
	}
	var rev []string
	seen := map[string]bool{}
	for cur := node; cur != "" && !seen[cur]; cur = parent[cur] {
		seen[cur] = true
		rev = append(rev, cur)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func relPath(root, p string) string {
	if p == "" {
		return ""
	}
	if rel, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}

func appendUniqueSite(sites []SCACallSite, site SCACallSite) []SCACallSite {
	if site.File == "" || len(sites) >= 5 {
		return sites
	}
	for _, s := range sites {
		if s.File == site.File && s.Line == site.Line {
			return sites
		}
	}
	return append(sites, site)
}

func isRootModuleDir(dir string, localModDirs map[string]bool) bool {
	for modDir := range localModDirs {
		if dir == modDir || strings.HasPrefix(dir, modDir+string(os.PathSeparator)) {
			return false
		}
	}
	return true
}

// astSCAReach provides sound fallback symbol reachability for directly imported
// external packages whose source is not installed locally.
type astSCAReach struct {
	root string
	// reachableExt[pkgPath][sym] -> sites
	reachableExt map[string]map[string][]SCACallSite
}

func newSCASourceImporter(root, modulePath string, fset *token.FileSet, files []reachabilityFile, host types.Importer) types.Importer {
	imp := newProjectSourceImporter(root, modulePath, fset, files, host)
	pi, ok := imp.(*projectSourceImporter)
	if !ok || pi == nil || modulePath == "" {
		return imp
	}
	extra := scaLocalReplacementModules(root, modulePath)
	vendorDir := filepath.Join(root, "vendor")
	hasVendor := false
	if st, err := os.Stat(vendorDir); err == nil && st.IsDir() {
		hasVendor = true
	}
	if len(extra) <= len(pi.modules) && !hasVendor {
		return pi
	}
	for dir, mod := range extra {
		if _, exists := pi.modules[dir]; !exists {
			pi.modules[dir] = mod
		}
	}
	pi.files = map[string][]*ast.File{}
	pi.dirs = map[string]string{}
	pi.ambiguous = map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file.path, "_test.go") {
			continue
		}
		var importPath string
		var known bool
		if strings.HasPrefix(file.pkgDir, "vendor/") {
			importPath = strings.TrimPrefix(file.pkgDir, "vendor/")
			known = importPath != ""
		} else {
			importPath, known = pi.packagePath(file.pkgDir, file.file.Name.Name)
		}
		if !known {
			continue
		}
		dir := filepath.Dir(file.path)
		if previous := pi.dirs[importPath]; previous != "" && previous != dir {
			pi.ambiguous[importPath] = true
		}
		pi.dirs[importPath] = dir
		pi.files[importPath] = append(pi.files[importPath], file.file)
	}
	return pi
}

// scaLocalReplacementModules extends localReplacementModules for SCA reachability
// to admit versioned local replace directives (`replace mod v0.1.0 => ./dir`)
// strictly inside the scanned root without downloading or reading outside root.
func scaLocalReplacementModules(root, modulePath string) map[string]string {
	modules := localReplacementModules(root, modulePath)
	if modulePath == "" {
		return modules
	}
	data, ok := regularModuleFile(filepath.Join(root, "go.mod"))
	if !ok {
		return modules
	}
	block := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields, valid := moduleLineFields(line)
		if !valid || len(fields) == 0 {
			continue
		}
		if len(fields) == 1 && fields[0] == ")" {
			block = ""
			continue
		}
		kind := block
		if kind == "" {
			kind, fields = fields[0], fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				block = kind
				continue
			}
		}
		if kind != "replace" {
			continue
		}
		var prefix, replacement string
		if len(fields) == 3 && fields[1] == "=>" {
			prefix, replacement = fields[0], fields[2]
		} else if len(fields) == 4 && fields[2] == "=>" {
			prefix, replacement = fields[0], fields[3]
		} else {
			continue
		}
		if !canonicalModulePath(prefix) || prefix == modulePath {
			continue
		}
		if (!strings.HasPrefix(replacement, "./") && !strings.HasPrefix(replacement, "../")) || strings.Contains(replacement, "\\") {
			continue
		}
		dir := filepath.Clean(filepath.Join(root, filepath.FromSlash(replacement)))
		if dir == root || !safeProjectDirectory(root, dir) {
			continue
		}
		if readModulePath(dir) != prefix {
			continue
		}
		modules[dir] = prefix
	}
	return modules
}

func buildASTSCAReachability(root, modulePath string, fset *token.FileSet, files []reachabilityFile, localModDirs map[string]bool) *astSCAReach {
	ar := &astSCAReach{
		root:         root,
		reachableExt: map[string]map[string][]SCACallSite{},
	}
	// Build intra-module function & method call graph over root-module non-test files.
	edges := map[string]map[string]bool{}
	roots := map[string]bool{}
	funcExt := map[string]map[string]map[string][]SCACallSite{}
	initExt := map[string]map[string][]SCACallSite{}
	methodsByName := map[string][]string{}

	for _, rf := range files {
		if !isRootModuleDir(filepath.Dir(rf.path), localModDirs) {
			continue
		}
		for _, decl := range rf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 {
				continue
			}
			fnKey := rf.pkgDir + "." + receiverTypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
			methodsByName[fn.Name.Name] = append(methodsByName[fn.Name.Name], fnKey)
		}
	}

	addEdge := func(from, to string) {
		if edges[from] == nil {
			edges[from] = map[string]bool{}
		}
		edges[from][to] = true
	}
	recordFuncExt := func(fnKey, pkgPath, sym, file string, line int) {
		if funcExt[fnKey] == nil {
			funcExt[fnKey] = map[string]map[string][]SCACallSite{}
		}
		if funcExt[fnKey][pkgPath] == nil {
			funcExt[fnKey][pkgPath] = map[string][]SCACallSite{}
		}
		funcExt[fnKey][pkgPath][sym] = appendUniqueSite(
			funcExt[fnKey][pkgPath][sym],
			SCACallSite{File: relPath(root, file), Line: line},
		)
	}

	for _, rf := range files {
		if !isRootModuleDir(filepath.Dir(rf.path), localModDirs) {
			continue
		}
		isMain := rf.file.Name.Name == "main"
		isInternal := isInternalPkgDir(rf.pkgDir)
		impAlias := map[string]string{}
		for _, imp := range rf.file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if imp.Name != nil {
				switch imp.Name.Name {
				case ".", "_":
				default:
					impAlias[imp.Name.Name] = p
				}
			} else {
				impAlias[defaultGoIdent(p)] = p
			}
		}

		for _, decl := range rf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				ast.Inspect(decl, func(n ast.Node) bool {
					switch node := n.(type) {
					case *ast.Ident:
						roots[rf.pkgDir+"."+node.Name] = true
					case *ast.SelectorExpr:
						if id, ok := node.X.(*ast.Ident); ok {
							if p, ok := impAlias[id.Name]; ok {
								if initExt[p] == nil {
									initExt[p] = map[string][]SCACallSite{}
								}
								initExt[p][node.Sel.Name] = appendUniqueSite(
									initExt[p][node.Sel.Name],
									SCACallSite{File: relPath(root, rf.path), Line: fset.PositionFor(node.Pos(), false).Line},
								)
								if modulePath != "" && (p == modulePath || strings.HasPrefix(p, modulePath+"/")) {
									subDir := "."
									if p != modulePath {
										subDir = strings.TrimPrefix(p, modulePath+"/")
									}
									roots[subDir+"."+node.Sel.Name] = true
								}
							}
						}
					}
					return true
				})
				continue
			}
			fnKey := rf.pkgDir + "." + fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				fnKey = rf.pkgDir + "." + receiverTypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
			}
			if fn.Name.Name == "main" || fn.Name.Name == "init" || hasExportDirective(fn) ||
				(!isMain && !isInternal && ast.IsExported(fn.Name.Name)) {
				roots[fnKey] = true
			}
			if fn.Body == nil {
				continue
			}
			structFieldPkg := map[string]string{}
			for _, td := range rf.file.Decls {
				gd, ok := td.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, sp := range gd.Specs {
					ts, ok := sp.(*ast.TypeSpec)
					if !ok {
						continue
					}
					stType, ok := ts.Type.(*ast.StructType)
					if !ok || stType.Fields == nil {
						continue
					}
					for _, fld := range stType.Fields.List {
						ft := fld.Type
						for ft != nil {
							switch x := ft.(type) {
							case *ast.StarExpr:
								ft = x.X
							case *ast.ParenExpr:
								ft = x.X
							case *ast.SelectorExpr:
								if pid, ok := x.X.(*ast.Ident); ok {
									if p := impAlias[pid.Name]; p != "" {
										if len(fld.Names) == 0 {
											structFieldPkg[x.Sel.Name] = p
										}
										for _, nm := range fld.Names {
											structFieldPkg[nm.Name] = p
										}
									}
								}
								ft = nil
							default:
								ft = nil
							}
						}
					}
				}
			}
			varPkg := map[string]string{}
			pkgFromTypeExpr := func(expr ast.Expr) string {
				for expr != nil {
					switch t := expr.(type) {
					case *ast.StarExpr:
						expr = t.X
					case *ast.ParenExpr:
						expr = t.X
					case *ast.IndexExpr:
						expr = t.X
					case *ast.IndexListExpr:
						expr = t.X
					case *ast.SelectorExpr:
						if pid, ok := t.X.(*ast.Ident); ok {
							return impAlias[pid.Name]
						}
						return ""
					default:
						return ""
					}
				}
				return ""
			}
			pkgFromValueExpr := func(expr ast.Expr) string {
				for expr != nil {
					switch e := expr.(type) {
					case *ast.ParenExpr:
						expr = e.X
					case *ast.UnaryExpr:
						expr = e.X
					case *ast.CallExpr:
						if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
							if pid, ok := sel.X.(*ast.Ident); ok {
								if p := impAlias[pid.Name]; p != "" {
									return p
								}
								if vp := varPkg[pid.Name]; vp != "" {
									return vp
								}
							}
							expr = sel.X
							continue
						}
						return ""
					case *ast.SelectorExpr:
						if fp := structFieldPkg[e.Sel.Name]; fp != "" {
							return fp
						}
						expr = e.X
					case *ast.CompositeLit:
						return pkgFromTypeExpr(e.Type)
					case *ast.Ident:
						return varPkg[e.Name]
					default:
						return ""
					}
				}
				return ""
			}
			if fn.Type.Params != nil {
				for _, field := range fn.Type.Params.List {
					if p := pkgFromTypeExpr(field.Type); p != "" {
						for _, nm := range field.Names {
							varPkg[nm.Name] = p
						}
					}
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch st := n.(type) {
				case *ast.AssignStmt:
					if len(st.Lhs) >= 1 && len(st.Rhs) == 1 {
						if lhsID, ok := st.Lhs[0].(*ast.Ident); ok {
							if p := pkgFromValueExpr(st.Rhs[0]); p != "" {
								varPkg[lhsID.Name] = p
							}
						}
					}
				case *ast.ValueSpec:
					tp := pkgFromTypeExpr(st.Type)
					for i, nm := range st.Names {
						if tp != "" {
							varPkg[nm.Name] = tp
						} else if i < len(st.Values) {
							if p := pkgFromValueExpr(st.Values[i]); p != "" {
								varPkg[nm.Name] = p
							}
						}
					}
				}
				switch node := n.(type) {
				case *ast.Ident:
					addEdge(fnKey, rf.pkgDir+"."+node.Name)
				case *ast.SelectorExpr:
					if id, ok := node.X.(*ast.Ident); ok {
						if p, ok := impAlias[id.Name]; ok && id.Obj == nil {
							line := fset.PositionFor(node.Pos(), false).Line
							recordFuncExt(fnKey, p, node.Sel.Name, rf.path, line)
							if modulePath != "" && (p == modulePath || strings.HasPrefix(p, modulePath+"/")) {
								subDir := "."
								if p != modulePath {
									subDir = strings.TrimPrefix(p, modulePath+"/")
								}
								addEdge(fnKey, subDir+"."+node.Sel.Name)
							}
						} else if vp, ok := varPkg[id.Name]; ok {
							line := fset.PositionFor(node.Pos(), false).Line
							recordFuncExt(fnKey, vp, node.Sel.Name, rf.path, line)
						} else {
							for _, mKey := range methodsByName[node.Sel.Name] {
								addEdge(fnKey, mKey)
							}
						}
					} else if vp := pkgFromValueExpr(node.X); vp != "" {
						line := fset.PositionFor(node.Pos(), false).Line
						recordFuncExt(fnKey, vp, node.Sel.Name, rf.path, line)
					} else {
						for _, mKey := range methodsByName[node.Sel.Name] {
							addEdge(fnKey, mKey)
						}
					}
				}
				return true
			})
		}
	}

	// BFS from AST production roots.
	live := map[string]bool{}
	q := make([]string, 0, len(roots))
	for r := range roots {
		live[r] = true
		q = append(q, r)
	}
	for h := 0; h < len(q); h++ {
		cur := q[h]
		for nxt := range edges[cur] {
			if !live[nxt] {
				live[nxt] = true
				q = append(q, nxt)
			}
		}
	}

	for p, syms := range initExt {
		if ar.reachableExt[p] == nil {
			ar.reachableExt[p] = map[string][]SCACallSite{}
		}
		for s, sites := range syms {
			for _, st := range sites {
				ar.reachableExt[p][s] = appendUniqueSite(ar.reachableExt[p][s], st)
			}
		}
	}
	for fnKey := range live {
		for p, syms := range funcExt[fnKey] {
			if ar.reachableExt[p] == nil {
				ar.reachableExt[p] = map[string][]SCACallSite{}
			}
			for s, sites := range syms {
				for _, st := range sites {
					ar.reachableExt[p][s] = appendUniqueSite(ar.reachableExt[p][s], st)
				}
			}
		}
	}
	return ar
}

func (a *astSCAReach) reachableSites(pkgPrefix, sym string) []SCACallSite {
	norm := normalizeGoSymbol(sym)
	leaf := norm
	if idx := strings.LastIndex(norm, "."); idx >= 0 {
		leaf = norm[idx+1:]
	}
	for p, syms := range a.reachableExt {
		if p == pkgPrefix || strings.HasPrefix(p, pkgPrefix+"/") {
			if sites := syms[norm]; len(sites) > 0 {
				return sites
			}
			if leaf != norm {
				if sites := syms[leaf]; len(sites) > 0 {
					return sites
				}
			}
		}
	}
	return nil
}

func defaultGoIdent(importPath string) string {
	parts := strings.Split(strings.Trim(importPath, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	last := parts[len(parts)-1]
	if len(last) >= 2 && last[0] == 'v' && last[1] >= '2' && last[1] <= '9' && len(parts) >= 2 {
		last = parts[len(parts)-2]
	}
	if idx := strings.LastIndex(last, "-"); idx >= 0 && idx+1 < len(last) {
		return last[idx+1:]
	}
	return last
}
