package symbols

import (
	"go/ast"
	"go/build/constraint"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"

	"skylos/engines/go/internal/output"
	"skylos/engines/go/internal/vta"
)

type reachabilityFile struct {
	file   *ast.File
	path   string
	pkgDir string
}

type pkgReachability struct {
	pkgKey      string
	pkgDir      string
	pkg         *types.Package
	info        *types.Info
	files       []reachabilityFile
	defs        map[string]*Def
	owners      map[*ast.FuncDecl]string
	vtaToGraph  map[string]string
	roots       map[string]bool
	edges       map[string]map[string]bool
	refs        []Ref
	unusedField []Def
	quality     []output.Finding
	complete    bool
	// rest holds the files the complete proof does not cover, with what the
	// checker could still bind in them. They are files for other platforms when
	// complete is set, and the whole package when it is not.
	rest      []reachabilityFile
	restCheck packageCheck
	restScope typeScope
	check     packageCheck
	scope     typeScope
	// nodes names the graph node of each declared function and method.
	nodes     map[*ast.FuncDecl]string
	opaque    bool
	isMain    bool
	isTestPkg bool
}

// markFunctionReachability adds proof only for packages that fully type-check.
// The graph follows declaration uses, including function values, across module
// packages rather than counting text references from dead functions as roots.
// Local objects with the same spelling as a package function therefore cannot
// keep that function live. Files that missing imports, other platforms or type
// errors leave out of that proof go through looseUses instead.
func markFunctionReachability(result *Result, files []reachabilityFile, fset *token.FileSet, root, modulePath string, importer types.Importer) {
	packages := map[string][]reachabilityFile{}
	var order []string
	for _, file := range files {
		key := file.pkgDir + "\x00" + file.file.Name.Name
		if len(packages[key]) == 0 {
			order = append(order, key)
		}
		packages[key] = append(packages[key], file)
	}
	defsByFile := map[string][]*Def{}
	allNames := map[string]bool{}
	for i := range result.Defs {
		def := &result.Defs[i]
		defsByFile[def.File] = append(defsByFile[def.File], def)
		allNames[def.Name] = true
	}

	preciseFiles := map[string]bool{}
	preciseRefs := []Ref{}
	globalRoots := map[string]bool{}
	required := map[string]bool{}
	globalEdges := map[string]map[string]bool{}
	var completed []*pkgReachability
	var fieldDefs []Def

	link := func(from, to string) {
		if globalEdges[from] == nil {
			globalEdges[from] = map[string]bool{}
		}
		globalEdges[from][to] = true
	}
	held := &runtimeTypes{
		required:     interfaceMethodNames(files),
		nodes:        map[typeView]string{},
		fieldMethods: map[string][]string{},
		link:         link,
	}
	exposed := exposedTypes{}
	loose := newLooseUses(result, held)
	asts := collectASTs(files)
	loose.foreignReturns = !vta.HasOpaqueImports(asts) && !opaqueProjectAPI(asts)
	looseFiles := map[string]bool{}
	allComplete := true
	if project, ok := importer.(*projectSourceImporter); ok {
		allComplete = len(project.incompleteDirs) == 0
	}
	anyOpaque := false
	vtaInputs := make([]vta.PackageInput, 0, len(order))
	vtaKeyToNode := map[string]string{}

	for _, key := range order {
		pkgFiles := packages[key]
		pr := analyzePackageReachability(key, defsByFile, pkgFiles, fset, modulePath, importer, allNames)
		fieldDefs = append(fieldDefs, pr.unusedField...)
		result.Quality = append(result.Quality, pr.quality...)
		if pr.complete {
			completed = append(completed, pr)
			if pr.opaque {
				anyOpaque = true
			}
			for _, file := range pr.files {
				preciseFiles[file.path] = true
			}
			for root := range pr.roots {
				globalRoots[root] = true
			}
			for from, targets := range pr.edges {
				for to := range targets {
					link(from, to)
				}
			}
			exposed.addPackage(pr.check, pr.scope)
			pr.check.requiredMethods(pr.scope, required)
			filePaths := make(map[*ast.File]string, len(pr.files))
			asts := make([]*ast.File, 0, len(pr.files))
			for _, f := range pr.files {
				asts = append(asts, f.file)
				filePaths[f.file] = f.path
			}
			vtaInputs = append(vtaInputs, vta.PackageInput{
				Pkg:       pr.pkg,
				Info:      pr.info,
				Files:     asts,
				FilePaths: filePaths,
				PkgDir:    pr.pkgDir,
				IsMain:    pr.isMain,
				IsTestPkg: pr.isTestPkg,
			})
			for fk, gnode := range pr.vtaToGraph {
				vtaKeyToNode[fk] = gnode
			}
		} else {
			allComplete = false
		}
		if len(pr.rest) > 0 {
			exposed.addPackage(pr.restCheck, pr.restScope)
			pr.restCheck.requiredMethods(pr.restScope, required)
		}
		for _, file := range pr.rest {
			looseFiles[file.path] = true
			loose.addFile(file, pr.restCheck, pr.restScope)
		}
		if !result.privatePackages[pkgFiles[0].pkgDir] {
			for _, name := range pr.publicTypes(held, result) {
				globalRoots[name] = true
			}
		}
	}
	loose.settleUnbound(exposed)
	for name := range loose.roots {
		globalRoots[name] = true
	}
	for from, targets := range loose.edges {
		for to := range targets {
			link(from, to)
		}
	}
	for name := range mageTargets(files) {
		globalRoots[name] = true
	}
	assembly := assemblyWords(files)
	for name := range loose.defs {
		if assembly[simpleName(name)] {
			globalRoots[name] = true
		}
	}

	// Variable Type Analysis resolves each interface call, function value and
	// escape when it can see every one of them. Reflection, missing types or one
	// call it cannot resolve end that proof for the whole tree. What remains
	// true then is that Go calls a method nothing names only on a value that
	// live code turned into an interface value.
	var vtaGraph *vta.Graph
	if len(vtaInputs) > 0 && allComplete && !anyOpaque {
		vtaGraph = vta.Build(fset, vtaInputs)
	}
	if vtaGraph == nil || vtaGraph.Incomplete {
		for _, pr := range completed {
			pr.linkConversions(held, globalRoots)
		}
	} else {
		addInterfaceFallbackRoots(completed, globalRoots, resolvedInterfaceSelectors(vtaGraph))
		for callerFK, callees := range vtaGraph.Edges {
			fromNode := vtaKeyToNode[callerFK]
			if fromNode == "" {
				continue
			}
			for calleeFK := range callees {
				toNode := vtaKeyToNode[calleeFK]
				if toNode == "" {
					continue
				}
				link(fromNode, toNode)
			}
		}
		for _, callees := range vtaGraph.InitEdges {
			for calleeFK := range callees {
				if toNode := vtaKeyToNode[calleeFK]; toNode != "" {
					globalRoots[toNode] = true
				}
			}
		}
		for escFK := range vtaGraph.EscapedMethods {
			if toNode := vtaKeyToNode[escFK]; toNode != "" {
				globalRoots[toNode] = true
			}
		}
	}

	for _, name := range privateExportRoots(result, files, root, modulePath, preciseFiles, looseFiles, exposed, held) {
		globalRoots[name] = true
	}

	// Any package that did not complete type-checking may call into complete
	// packages (including `internal/` exports); retain every AST-referenced
	// target from incomplete files as a root. Also strip write-only field name
	// refs (e.g. `cfg{deadField: 2}`) when no top-level symbol shares that name.
	unreachableFieldRefs := map[string]bool{}
	for _, fd := range fieldDefs {
		if dot := strings.LastIndex(fd.Name, "."); dot >= 0 {
			fieldSimple := fd.Name[dot+1:]
			pkgPrefix := ""
			if prevDot := strings.LastIndex(fd.Name[:dot], "."); prevDot >= 0 {
				pkgPrefix = fd.Name[:prevDot]
			}
			simpleRef := fieldSimple
			if pkgPrefix != "" {
				simpleRef = pkgPrefix + "." + fieldSimple
			}
			if !allNames[simpleRef] {
				unreachableFieldRefs[simpleRef] = true
			}
		}
		unreachableFieldRefs[fd.Name] = true
	}
	refs := []Ref{}
	for _, ref := range result.Refs {
		if !preciseFiles[ref.File] {
			if unreachableFieldRefs[ref.Name] {
				continue
			}
			refs = append(refs, ref)
			if allNames[ref.Name] && !(looseFiles[ref.File] && loose.governs(loose.defs[ref.Name])) {
				globalRoots[ref.Name] = true
			}
		}
	}

	held.keepReferencedMethods(globalEdges)
	live := map[string]bool{}
	queue := make([]string, 0, len(globalRoots))
	for name := range globalRoots {
		queue = append(queue, name)
	}
	for len(queue) > 0 {
		current := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if live[current] {
			continue
		}
		live[current] = true
		for target := range globalEdges[current] {
			queue = append(queue, target)
		}
	}

	for i := range result.Defs {
		def := &result.Defs[i]
		if looseFiles[def.File] && loose.governs(def) {
			def.Reachability = "unreachable"
			if live[def.Name] || required[def.Name] {
				def.Reachability = "reachable"
			}
		}
	}
	for _, pr := range completed {
		preciseRefs = append(preciseRefs, pr.refs...)
		for _, name := range pr.owners {
			if def := pr.defs[name]; def != nil {
				def.Reachability = "unreachable"
				if live[name] || required[name] {
					def.Reachability = "reachable"
				}
			}
		}
	}

	linkDeadHelpers(result.Defs, globalEdges)
	result.Refs = append(refs, preciseRefs...)
	result.Defs = append(result.Defs, fieldDefs...)
}

func analyzePackageReachability(pkgKey string, defsByFile map[string][]*Def, files []reachabilityFile, fset *token.FileSet, modulePath string, importer types.Importer, allNames map[string]bool) *pkgReachability {
	pr := &pkgReachability{pkgKey: pkgKey, files: files}
	if len(files) == 0 {
		return pr
	}
	if project, ok := importer.(*projectSourceImporter); ok && project.incompleteDirs[filepath.Dir(files[0].path)] {
		return pr
	}
	importPath := packageImportPath(modulePath, files[0].pkgDir, files[0].file.Name.Name)
	known := true
	if project, ok := importer.(*projectSourceImporter); ok {
		if importPath, known = project.packagePath(files[0].pkgDir, files[0].file.Name.Name); !known {
			importPath = packageImportPath(modulePath, files[0].pkgDir, files[0].file.Name.Name)
		}
	}
	check := checkPackageFiles(importPath, files, fset, importer)
	check.complete = check.complete && known
	pr.quality = emptyErrorChecks(files, fset, check.info)
	if check.complete {
		pr.prove(check, definitionsIn(files, defsByFile), fset, modulePath, importer, allNames)
		return pr
	}
	defs := definitionsIn(files, defsByFile)
	markPartialLiveTestHelpers(defs, files, check.info)
	pr.unusedField = collectUnusedStructFields(files, fset, check.info, true)
	pr.rest, pr.restCheck = files, check
	pr.restScope = newTypeScope(check, files[0].pkgDir, modulePath, importer, allNames)
	if !known {
		return pr
	}
	if host := hostBuildFiles(files); len(host) > 0 && len(host) < len(files) {
		if hostCheck := checkPackageFiles(importPath, host, fset, importer); hostCheck.complete {
			fields := pr.unusedField
			pr.prove(hostCheck, definitionsIn(host, defsByFile), fset, modulePath, importer, allNames)
			pr.unusedField = fields
			pr.rest = withoutFiles(files, host)
		}
	}
	return pr
}

// graphObjectName is the graph's name for a package-level object or method of
// the checked package or of any other package in the tree.
func graphObjectName(object types.Object, checked *types.Package, pkgDir, modulePath string, names map[string]bool, importer types.Importer) string {
	if fn, ok := object.(*types.Func); ok {
		object = fn.Origin()
	}
	if object == nil || object.Pkg() == nil || object.Pkg() != checked {
		return projectObjectName(object, modulePath, names, importer)
	}
	name := ""
	if _, receiver := receiverNameFromMethod(object); receiver != "" {
		name = qname(pkgDir, receiver, object.Name())
	} else if object.Parent() == checked.Scope() {
		name = qname(pkgDir, object.Name())
	}
	if names[name] {
		return name
	}
	return ""
}

func newTypeScope(check packageCheck, pkgDir, modulePath string, importer types.Importer, names map[string]bool) typeScope {
	return typeScope{
		name: func(object types.Object) string {
			return graphObjectName(object, check.pkg, pkgDir, modulePath, names, importer)
		},
		inTree: func(pkg *types.Package) bool {
			return pkg == check.pkg || projectDirectory(pkg.Path(), modulePath, importer) != ""
		},
		outside: func(path string) bool {
			project, ok := importer.(*projectSourceImporter)
			return ok && project.outsideTree(path)
		},
	}
}

// linkConversions ties each function to the types it makes interface values of.
func (pr *pkgReachability) linkConversions(held *runtimeTypes, roots map[string]bool) {
	for _, file := range pr.files {
		for _, decl := range file.file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			conversions{info: pr.info, add: func(t types.Type) {
				node := held.node(t, allFields, pr.scope)
				if node == "" {
					return
				}
				if fn == nil {
					roots[node] = true
				} else {
					held.link(pr.nodes[fn], node)
				}
			}}.inDeclaration(decl)
		}
	}
}

// publicTypes lists the types that importers outside the tree get from this
// package. They may call any exported method of those, even of an internal type.
func (pr *pkgReachability) publicTypes(held *runtimeTypes, result *Result) []string {
	check, scope, files := pr.check, pr.scope, pr.files
	if !pr.complete {
		check, scope, files = pr.restCheck, pr.restScope, pr.rest
	}
	if check.pkg == nil || len(files) == 0 || isExternalTest(files) {
		return nil
	}
	executable := files[0].file.Name.Name == "main" && !result.pluginPackages[files[0].pkgDir]
	if executable && len(result.pluginLookups) == 0 {
		return nil
	}
	var nodes []string
	for _, name := range check.pkg.Scope().Names() {
		object := check.pkg.Scope().Lookup(name)
		// A main function can belong to another build of a plugin.
		// Only expose types when the lookup identifies one package.
		if executable && result.pluginLookups[name] != qname(files[0].pkgDir, name) {
			continue
		}
		if !object.Exported() || declaredInTest(object, files) {
			continue
		}
		if node := held.node(object.Type(), publicAPI, scope); node != "" {
			if executable {
				held.link(pluginSymbolPrefix+name, node)
			} else {
				nodes = append(nodes, node)
			}
		}
	}
	return nodes
}

func declaredInTest(object types.Object, files []reachabilityFile) bool {
	for _, file := range files {
		if file.file.FileStart <= object.Pos() && object.Pos() < file.file.FileEnd {
			return strings.HasSuffix(file.path, "_test.go")
		}
	}
	return false
}

// prove builds the call graph of files whose every name and type is known.
func (pr *pkgReachability) prove(check packageCheck, defs map[string]*Def, fset *token.FileSet, modulePath string, importer types.Importer, allNames map[string]bool) {
	files, info, checkedPkg := check.files, check.info, check.pkg
	pkgKey := pr.pkgKey
	pr.files, pr.defs, pr.check = files, defs, check
	pr.scope = newTypeScope(check, files[0].pkgDir, modulePath, importer, allNames)
	asts := collectASTs(files)
	objects := map[types.Object]string{}
	for _, object := range info.Defs {
		if object != nil && object.Parent() == checkedPkg.Scope() {
			name := qname(files[0].pkgDir, object.Name())
			if defs[name] != nil {
				objects[object] = name
			}
		}
	}
	roots := map[string]bool{}
	edges := map[string]map[string]bool{}
	owners := map[*ast.FuncDecl]string{}
	ownerNodeKey := map[*ast.FuncDecl]string{}
	vtaToGraph := map[string]string{}
	for _, file := range files {
		generated := generatedReachabilityFile(file)
		isTest := strings.HasSuffix(file.path, "_test.go")
		for _, decl := range file.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := typedCallerName(fn, file.pkgDir)
			owners[fn] = name
			def := defs[name]
			graphNode := name
			if def == nil {
				graphNode = "__owner:" + pkgKey + ":" + name
			}
			ownerNodeKey[fn] = graphNode
			if object := info.Defs[fn.Name]; object != nil {
				if def != nil {
					objects[object] = name
				}
				if fnObj, ok := object.(*types.Func); ok {
					if fk := vta.FuncKey(fnObj); fk != "" {
						vtaToGraph[fk] = graphNode
					}
				}
			}
			if (isTest && (def == nil || !def.TestHelper)) || generated || fn.Body == nil || fn.Name.Name == "init" || (def != nil && def.IsExported && !def.privateExport) || calledByTool(fn) {
				roots[graphNode] = true
			}
		}
	}
	preciseRefs := []Ref{}
	for _, file := range files {
		for _, group := range file.file.Comments {
			for _, comment := range group.List {
				fields := strings.Fields(comment.Text)
				if len(fields) >= 2 && fields[0] == "//go:linkname" {
					roots[qname(file.pkgDir, fields[1])] = true
				}
				if len(fields) >= 3 && fields[0] == "//go:linkname" {
					for name := range allNames {
						if simpleName(name) == simpleName(fields[2]) {
							roots[name] = true
						}
					}
				}
			}
		}
	}
	for _, file := range files {
		for _, decl := range file.file.Decls {
			owner := ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = ownerNodeKey[fn]
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				var target string
				switch n := node.(type) {
				case *ast.Ident:
					object := info.Uses[n]
					if fn, ok := object.(*types.Func); ok {
						object = fn.Origin()
					}
					target = objects[object]
					if target == "" {
						target = projectObjectName(object, modulePath, allNames, importer)
					}
					if target != "" {
						preciseRefs = append(preciseRefs, Ref{Name: target, File: file.path})
					}
				case *ast.CallExpr:
					defs[owner].recordDirectCall(n, info, pr.scope)
					target = pluginLookupTarget(n, info)
				}
				if target == "" {
					return true
				}
				if owner == "" {
					roots[target] = true
				} else {
					if edges[owner] == nil {
						edges[owner] = map[string]bool{}
					}
					edges[owner][target] = true
				}
				return true
			})
		}
	}
	pr.pkgDir = files[0].pkgDir
	pr.pkg = checkedPkg
	pr.info = info
	pr.owners = owners
	pr.nodes = ownerNodeKey
	pr.vtaToGraph = vtaToGraph
	pr.roots = roots
	pr.edges = edges
	pr.refs = preciseRefs
	pr.unusedField = collectUnusedStructFields(files, fset, info, false)
	pr.opaque = vta.HasOpaqueImports(asts)
	pr.isMain = files[0].file.Name.Name == "main"
	pr.isTestPkg = strings.HasSuffix(files[0].file.Name.Name, "_test")
	pr.complete = true
}

func resolvedInterfaceSelectors(graph *vta.Graph) map[*ast.SelectorExpr]bool {
	selectors := map[*ast.SelectorExpr]bool{}
	for call, known := range graph.ResolvedCalls {
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok && known && len(graph.CallTargets[call]) != 0 {
			selectors[selector] = true
		}
	}
	return selectors
}

type interfaceMethod struct {
	iface *types.Interface
	name  string
}

func interfaceReceiver(selection *types.Selection) *types.Interface {
	if iface, ok := selection.Recv().Underlying().(*types.Interface); ok {
		return iface
	}
	method, ok := selection.Obj().(*types.Func)
	if !ok {
		return nil
	}
	if recv := method.Type().(*types.Signature).Recv(); recv != nil {
		iface, _ := recv.Type().Underlying().(*types.Interface)
		return iface
	}
	return nil
}

func addInterfaceFallbackRoots(packages []*pkgReachability, roots map[string]bool, resolved map[*ast.SelectorExpr]bool) {
	methods := map[string]bool{}
	for _, pkg := range packages {
		dispatched := map[interfaceMethod]bool{}
		for selector, selection := range pkg.info.Selections {
			if iface := interfaceReceiver(selection); iface != nil {
				name := selection.Obj().Name()
				if resolved[selector] {
					dispatched[interfaceMethod{iface, name}] = true
				} else {
					methods[name] = true
				}
			}
		}
		for _, file := range pkg.files {
			ast.Inspect(file.file, func(node ast.Node) bool {
				iface, ok := node.(*ast.InterfaceType)
				if !ok {
					return true
				}
				if t, ok := pkg.info.TypeOf(iface).(*types.Interface); ok {
					for i := 0; i < t.NumMethods(); i++ {
						name := t.Method(i).Name()
						if !dispatched[interfaceMethod{t, name}] {
							methods[name] = true
						}
					}
				}
				return true
			})
		}
	}
	for _, pkg := range packages {
		for fn, name := range pkg.owners {
			if fn.Recv != nil && methods[fn.Name.Name] && pkg.defs[name] != nil {
				roots[name] = true
			}
		}
	}
}

func projectObjectName(object types.Object, modulePath string, names map[string]bool, importer types.Importer) string {
	if object == nil || object.Pkg() == nil {
		return ""
	}
	dir := projectDirectory(object.Pkg().Path(), modulePath, importer)
	if dir == "" {
		return ""
	}
	name := ""
	if _, receiver := receiverNameFromMethod(object); receiver != "" {
		name = qname(dir, receiver, object.Name())
	} else if object.Parent() == object.Pkg().Scope() {
		name = qname(dir, object.Name())
	}
	if names[name] {
		return name
	}
	return ""
}

func projectDirectory(pkgPath, modulePath string, importer types.Importer) string {
	if project, ok := importer.(*projectSourceImporter); ok {
		return project.objectPackageDirectory(pkgPath)
	}
	if pkgPath == modulePath {
		return "."
	}
	if !strings.HasPrefix(pkgPath, modulePath+"/") {
		return ""
	}
	return strings.TrimPrefix(pkgPath, modulePath+"/")
}

func packageHasAssembly(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if isAssembly(entry.Name()) {
			return true
		}
	}
	return false
}

func isAssembly(name string) bool {
	return strings.HasSuffix(name, ".s") || strings.HasSuffix(name, ".S")
}

// assemblyNames are the identifiers in the assembly files of dir.
func assemblyNames(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if isAssembly(entry.Name()) && entry.Type().IsRegular() {
			if data, err := os.ReadFile(filepath.Join(dir, entry.Name())); err == nil {
				names = append(names, goIdentifier.FindAllString(string(data), -1)...)
			}
		}
	}
	return names
}

func generatedReachabilityFile(file reachabilityFile) bool {
	if strings.HasSuffix(file.path, ".pb.go") {
		return true
	}
	// Match the Python generated-file policy, including noncanonical headers.
	data, err := os.ReadFile(file.path)
	if err != nil {
		return false
	}
	if len(data) > 4096 {
		data = data[:4096]
	}
	prefix := strings.ToLower(string(data))
	return strings.Contains(prefix, "code generated") && strings.Contains(prefix, "do not edit")
}

// mageTargets keeps what the mage tool runs by name: the exported functions of a
// magefile and the exported methods of its namespaces.
func mageTargets(files []reachabilityFile) map[string]bool {
	targets := map[string]bool{}
	for _, file := range files {
		if file.file.Name.Name != "main" || !isMagefile(file) {
			continue
		}
		for _, decl := range file.file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && ast.IsExported(fn.Name.Name) {
				targets[typedCallerName(fn, file.pkgDir)] = true
			}
		}
	}
	return targets
}

func isMagefile(file reachabilityFile) bool {
	if filepath.Base(filepath.Dir(file.path)) == "magefiles" {
		return true
	}
	for _, group := range file.file.Comments {
		if group.Pos() > file.file.Package {
			break
		}
		for _, comment := range group.List {
			if line, err := constraint.Parse(comment.Text); err == nil && line.Eval(func(tag string) bool { return tag == "mage" }) && !line.Eval(func(string) bool { return false }) {
				return true
			}
		}
	}
	return false
}

// calledByTool: cgo calls a function with an //export line, go-fuzz calls
// func Fuzz(data []byte) int by that name and shape, and ruleguard runs every
// function of a rules file that takes a dsl.Matcher.
func calledByTool(fn *ast.FuncDecl) bool {
	if hasExportDirective(fn) || isLintRule(fn) {
		return true
	}
	if fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") || fn.Type.Results.NumFields() != 1 || fn.Type.Params.NumFields() != 1 {
		return false
	}
	data, ok := fn.Type.Params.List[0].Type.(*ast.ArrayType)
	if !ok || data.Len != nil {
		return false
	}
	element, isName := data.Elt.(*ast.Ident)
	result, isInt := fn.Type.Results.List[0].Type.(*ast.Ident)
	return isName && element.Name == "byte" && isInt && result.Name == "int"
}

func isLintRule(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Type.Params.NumFields() != 1 || fn.Type.Results.NumFields() != 0 {
		return false
	}
	matcher, ok := fn.Type.Params.List[0].Type.(*ast.SelectorExpr)
	if !ok || matcher.Sel.Name != "Matcher" {
		return false
	}
	pkg, ok := matcher.X.(*ast.Ident)
	return ok && pkg.Name == "dsl"
}

func hasExportDirective(fn *ast.FuncDecl) bool {
	if fn.Doc != nil {
		for _, comment := range fn.Doc.List {
			if strings.HasPrefix(comment.Text, "//export ") {
				return true
			}
		}
	}
	return false
}
