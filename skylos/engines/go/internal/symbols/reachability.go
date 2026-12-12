package symbols

import (
	"go/ast"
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
	opaque      bool
	isMain      bool
	isTestPkg   bool
	handedOut   map[string]bool
}

// markFunctionReachability adds proof only for packages that fully type-check.
// The graph follows declaration uses, including function values, across module
// packages rather than counting text references from dead functions as roots.
// Local objects with the same spelling as a package function therefore cannot
// keep that function live. It deliberately keeps legacy reference evidence when
// imports, build variants or other type errors prevent a complete package proof.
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
	globalEdges := map[string]map[string]bool{}
	var completed []*pkgReachability
	var fieldDefs []Def

	handedOut := map[string]bool{}
	allComplete := true
	if project, ok := importer.(*projectSourceImporter); ok {
		allComplete = len(project.incompleteDirs) == 0
	}
	anyOpaque := false
	vtaInputs := make([]vta.PackageInput, 0, len(order))
	vtaKeyToNode := map[string]string{}

	for _, key := range order {
		pkgFiles := packages[key]
		packageDefs := map[string]*Def{}
		for _, file := range pkgFiles {
			for _, def := range defsByFile[file.path] {
				packageDefs[def.Name] = def
			}
		}
		pr := analyzePackageReachability(key, packageDefs, pkgFiles, fset, modulePath, importer, allNames)
		fieldDefs = append(fieldDefs, pr.unusedField...)
		result.Quality = append(result.Quality, pr.quality...)
		if pr.complete {
			completed = append(completed, pr)
			if pr.opaque {
				anyOpaque = true
			}
			for _, file := range pkgFiles {
				preciseFiles[file.path] = true
			}
			for root := range pr.roots {
				globalRoots[root] = true
			}
			for from, targets := range pr.edges {
				if globalEdges[from] == nil {
					globalEdges[from] = map[string]bool{}
				}
				for to := range targets {
					globalEdges[from][to] = true
				}
			}
			filePaths := make(map[*ast.File]string, len(pkgFiles))
			asts := make([]*ast.File, 0, len(pkgFiles))
			for _, f := range pkgFiles {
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
			for name := range pr.handedOut {
				handedOut[name] = true
			}
		}
	}

	methodsProven := allComplete && !anyOpaque

	// Run Variable Type Analysis across all complete packages to resolve
	// interface method dispatch, function values, closures, and external escapes.
	if len(vtaInputs) > 0 {
		vtaGraph := vta.Build(fset, vtaInputs)
		var resolved map[*ast.SelectorExpr]bool
		if allComplete && !anyOpaque && !vtaGraph.Incomplete {
			resolved = resolvedInterfaceSelectors(vtaGraph)
		}
		methodsProven = methodsProven && !vtaGraph.Incomplete
		addInterfaceFallbackRoots(completed, globalRoots, resolved)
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
				if globalEdges[fromNode] == nil {
					globalEdges[fromNode] = map[string]bool{}
				}
				globalEdges[fromNode][toNode] = true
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

	for _, name := range privateExportRoots(result, files, root, preciseFiles, methodsProven) {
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
			if allNames[ref.Name] {
				globalRoots[ref.Name] = true
			}
		}
	}

	for name := range handedOut {
		globalRoots[name] = true
	}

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
		if handedOut[def.Name] && def.Type == "method" && !preciseFiles[def.File] {
			def.IsExported = true
		}
	}
	for _, pr := range completed {
		preciseRefs = append(preciseRefs, pr.refs...)
		for _, name := range pr.owners {
			if def := pr.defs[name]; def != nil {
				def.Reachability = "unreachable"
				if live[name] {
					def.Reachability = "reachable"
				}
			}
		}
	}

	result.Refs = append(refs, preciseRefs...)
	result.Defs = append(result.Defs, fieldDefs...)
}

func analyzePackageReachability(pkgKey string, defs map[string]*Def, files []reachabilityFile, fset *token.FileSet, modulePath string, importer types.Importer, allNames map[string]bool) *pkgReachability {
	pr := &pkgReachability{pkgKey: pkgKey, files: files, defs: defs}
	if len(files) == 0 || packageHasAssembly(filepath.Dir(files[0].path)) {
		return pr
	}
	if project, ok := importer.(*projectSourceImporter); ok && project.incompleteDirs[filepath.Dir(files[0].path)] {
		return pr
	}
	info := &types.Info{
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Types:      map[ast.Expr]types.TypeAndValue{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Implicits:  map[ast.Node]types.Object{},
	}
	conf := types.Config{Importer: importer, Error: func(error) {}}
	if project, ok := importer.(*projectSourceImporter); ok {
		conf.GoVersion = project.languageVersionForDirectory(filepath.Dir(files[0].path))
	}
	asts := make([]*ast.File, 0, len(files))
	for _, file := range files {
		asts = append(asts, file.file)
	}
	importPath := packageImportPath(modulePath, files[0].pkgDir, files[0].file.Name.Name)
	if project, ok := importer.(*projectSourceImporter); ok {
		var known bool
		importPath, known = project.packagePath(files[0].pkgDir, files[0].file.Name.Name)
		if !known {
			return pr
		}
	}
	checkedPkg, err := conf.Check(importPath, fset, asts, info)
	pr.quality = emptyErrorChecks(files, fset, info)
	if err != nil {
		markPartialLiveTestHelpers(defs, files, info)
		pr.handedOut = map[string]bool{}
		inTree := func(pkg *types.Package) bool {
			return pkg == checkedPkg || pkg.Path() == importPath || projectDirectory(pkg.Path(), modulePath, importer) != ""
		}
		keepHandedOutMethods(files, info, inTree, func(fn *types.Func) {
			fn = fn.Origin()
			if fn.Pkg() == checkedPkg {
				if _, receiver := receiverNameFromMethod(fn); receiver != "" {
					pr.handedOut[qname(files[0].pkgDir, receiver, fn.Name())] = true
				}
				return
			}
			if name := projectObjectName(fn, modulePath, allNames, importer); name != "" {
				pr.handedOut[name] = true
			}
		})
		pr.unusedField = collectUnusedStructFields(files, fset, info, true)
		return pr
	}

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
			if (isTest && (def == nil || !def.TestHelper)) || generated || fn.Body == nil || fn.Name.Name == "init" || (def != nil && def.IsExported && !def.privateExport) || hasExportDirective(fn) {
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
				ident, ok := node.(*ast.Ident)
				if !ok {
					return true
				}
				object := info.Uses[ident]
				if fn, ok := object.(*types.Func); ok {
					object = fn.Origin()
				}
				target := objects[object]
				if target == "" {
					target = projectObjectName(object, modulePath, allNames, importer)
				}
				if target == "" {
					return true
				}
				preciseRefs = append(preciseRefs, Ref{Name: target, File: file.path})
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
	pr.vtaToGraph = vtaToGraph
	pr.roots = roots
	pr.edges = edges
	pr.refs = preciseRefs
	pr.unusedField = collectUnusedStructFields(files, fset, info, false)
	pr.opaque = vta.HasOpaqueImports(asts)
	pr.isMain = files[0].file.Name.Name == "main"
	pr.isTestPkg = strings.HasSuffix(files[0].file.Name.Name, "_test")
	pr.complete = true
	return pr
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
		if strings.HasSuffix(entry.Name(), ".s") || strings.HasSuffix(entry.Name(), ".S") {
			return true
		}
	}
	return false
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
