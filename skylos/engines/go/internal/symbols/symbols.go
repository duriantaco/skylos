package symbols

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"skylos/engines/go/internal/output"
)

type Def struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	IsExported   bool   `json:"is_exported"`
	Receiver     string `json:"receiver,omitempty"`
	Reachability string `json:"reachability,omitempty"`
	TestHelper   bool   `json:"-"`
	// These helpers still have explicit calls in a separately removable entry.
	DeadHelpers []string `json:"dead_helpers,omitempty"`
	directCalls map[string]bool
	// privateExport marks an exported name that only this tree can import.
	privateExport bool
	resultCount   int
}

type Ref struct {
	Name string `json:"name"`
	File string `json:"file"`
}

type CallPair struct {
	Caller string `json:"caller"`
	Callee string `json:"callee"`
}

type Result struct {
	Defs      []Def            `json:"defs"`
	Refs      []Ref            `json:"refs"`
	CallPairs []CallPair       `json:"call_pairs"`
	Quality   []output.Finding `json:"-"`
	// privatePackages are the folders whose packages only this tree imports.
	privatePackages map[string]bool
	// pluginPackages are the folders of main packages without a main function.
	pluginPackages map[string]bool
	// pluginLookups maps each literal lookup to an unambiguous main package symbol.
	pluginLookups map[string]string
}

var interfaceMethods = map[string]bool{
	"Read": true, "Write": true, "Close": true, "Error": true, "String": true,
	"ServeHTTP": true, "MarshalJSON": true, "UnmarshalJSON": true,
	"MarshalText": true, "UnmarshalText": true, "MarshalBinary": true, "UnmarshalBinary": true,
	"Less": true, "Len": true, "Swap": true,
	"Format": true, "GoString": true, "Scan": true,
	"Value":        true,
	"IsCumulative": true,
}

var builtins = map[string]bool{
	"len": true, "cap": true, "make": true, "new": true, "append": true,
	"copy": true, "delete": true, "close": true, "panic": true, "recover": true,
	"print": true, "println": true, "complex": true, "real": true, "imag": true,
	"true": true, "false": true, "nil": true, "iota": true,
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
	"uintptr": true, "float32": true, "float64": true, "complex64": true, "complex128": true,
	"bool": true, "byte": true, "rune": true, "string": true, "error": true, "any": true,
}

var defaultSkipDirs = map[string]bool{
	".git": true, "vendor": true, "node_modules": true,
	"testdata": true, ".github": true,
}

func Extract(root string) (*Result, error) {
	return ExtractScoped(root, nil)
}

func ExtractScoped(root string, sourceFiles map[string]bool) (*Result, error) {
	ensureHostBuildContext()
	fset := token.NewFileSet()
	result := &Result{}
	var reachabilityFiles []reachabilityFile
	proofComplete := true
	incompleteDirs := map[string]bool{}
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	if rootErr != nil {
		return nil, rootErr
	}
	root = resolvedRoot

	modulePath := readModulePath(root)
	projectInterfaceMethods := collectInterfaceMethodsByType(root, resolvedRoot, sourceFiles)

	pkgDirs := map[string]string{}
	if modulePath != "" {
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() {
				name := info.Name()
				if defaultSkipDirs[name] || (strings.HasPrefix(name, ".") && name != ".") {
					return filepath.SkipDir
				}
				rel, _ := filepath.Rel(root, path)
				if rel == "." {
					pkgDirs[modulePath] = path
				} else {
					pkgDirs[modulePath+"/"+filepath.ToSlash(rel)] = path
				}
			}
			return nil
		})
	}

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			proofComplete = false
			return nil
		}
		if info.IsDir() {
			name := info.Name()
			if defaultSkipDirs[name] || (strings.HasPrefix(name, ".") && name != ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if sourceFiles != nil && !sourceFiles[path] {
			incompleteDirs[filepath.Dir(path)] = true
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			proofComplete = false
			return nil
		}

		isTest := strings.HasSuffix(path, "_test.go")

		resolvedPath, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil || !isPathWithinRoot(resolvedRoot, resolvedPath) {
			proofComplete = false
			return nil
		}

		file, parseErr := parser.ParseFile(fset, resolvedPath, nil, parser.ParseComments)
		if parseErr != nil {
			proofComplete = false
			return nil
		}
		path = resolvedPath

		importMap := map[string]string{}
		for _, imp := range file.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if imp.Name != nil {
				if imp.Name.Name == "_" {
					continue
				}
				importMap[imp.Name.Name] = impPath
			} else {
				parts := strings.Split(impPath, "/")
				importMap[parts[len(parts)-1]] = impPath
			}
		}

		pkgDir := pkgDirKey(root, path)
		reachabilityFiles = append(reachabilityFiles, reachabilityFile{file, path, pkgDir})
		isMainPkg := file.Name.Name == "main"

		{
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					testHelper := isTest && isInternalTestHelper(file, d)
					if (isTest && !testHelper) || d.Name.Name == "_" {
						continue
					}
					name := d.Name.Name
					defType := "function"
					receiver := ""

					if d.Recv != nil && len(d.Recv.List) > 0 {
						defType = "method"
						receiver = receiverTypeName(d.Recv.List[0].Type)
					}

					var qn string
					if receiver != "" {
						qn = qname(pkgDir, receiver, name)
					} else {
						qn = qname(pkgDir, name)
					}

					exported := isExportedName(name, isMainPkg)
					if name == "main" || name == "init" {
						exported = true
					}
					if receiver != "" && interfaceMethods[name] {
						exported = true
					}

					result.Defs = append(result.Defs, Def{
						Name:        qn,
						Type:        defType,
						File:        path,
						Line:        fset.Position(d.Pos()).Line,
						IsExported:  exported,
						Receiver:    receiver,
						TestHelper:  testHelper,
						resultCount: d.Type.Results.NumFields(),
					})

				case *ast.GenDecl:
					if isTest {
						continue
					}
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.ValueSpec:
							defType := "variable"
							if d.Tok == token.CONST {
								defType = "constant"
							}
							for _, ident := range s.Names {
								if ident.Name == "_" {
									continue
								}
								result.Defs = append(result.Defs, Def{
									Name:       qname(pkgDir, ident.Name),
									Type:       defType,
									File:       path,
									Line:       fset.Position(ident.Pos()).Line,
									IsExported: isExportedName(ident.Name, isMainPkg),
								})
							}
						case *ast.TypeSpec:
							result.Defs = append(result.Defs, Def{
								Name:       qname(pkgDir, s.Name.Name),
								Type:       "type",
								File:       path,
								Line:       fset.Position(s.Name.Pos()).Line,
								IsExported: isExportedName(s.Name.Name, isMainPkg),
							})

							// Emit refs for embedded struct fields.
							if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
								for _, field := range st.Fields.List {
									if len(field.Names) == 0 {
										embName := typeExprName(field.Type)
										if embName != "" {
											result.Refs = append(result.Refs, Ref{
												Name: qname(pkgDir, embName),
												File: path,
											})
										}
									}
								}
							}
						}
					}
				}
			}
		}

		for _, decl := range file.Decls {
			genDecl, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range genDecl.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					if s.Type != nil {
						walkExprForRefs(s.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					}
					for _, val := range s.Values {
						walkExprForRefs(val, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					}
				case *ast.TypeSpec:
					walkExprForRefs(s.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					if s.TypeParams != nil {
						for _, field := range s.TypeParams.List {
							walkExprForRefs(field.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
						}
					}
				}
			}
		}

		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if funcDecl.Type != nil {
				if funcDecl.Type.Params != nil {
					for _, field := range funcDecl.Type.Params.List {
						walkExprForRefs(field.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					}
				}
				if funcDecl.Type.Results != nil {
					for _, field := range funcDecl.Type.Results.List {
						walkExprForRefs(field.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					}
				}
				if funcDecl.Type.TypeParams != nil {
					for _, field := range funcDecl.Type.TypeParams.List {
						walkExprForRefs(field.Type, pkgDir, importMap, modulePath, root, pkgDirs, path, result)
					}
				}
			}
		}

		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Body == nil {
				continue
			}

			var callerName string
			if funcDecl.Recv != nil && len(funcDecl.Recv.List) > 0 {
				recv := receiverTypeName(funcDecl.Recv.List[0].Type)
				callerName = qname(pkgDir, recv, funcDecl.Name.Name)
			} else {
				callerName = qname(pkgDir, funcDecl.Name.Name)
			}

			ast.Inspect(funcDecl.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					name := node.Name
					if name == "_" || builtins[name] {
						break
					}
					if _, isImport := importMap[name]; isImport {
						break
					}
					result.Refs = append(result.Refs, Ref{
						Name: qname(pkgDir, name),
						File: path,
					})

				case *ast.SelectorExpr:
					selName := node.Sel.Name
					ident, ok := node.X.(*ast.Ident)
					if !ok {
						result.Refs = append(result.Refs, Ref{
							Name: qname(pkgDir, selName),
							File: path,
						})
						break
					}

					if impPath, isImport := importMap[ident.Name]; isImport {
						targetPkgDir := resolveImportToPkgDir(impPath, modulePath, root, pkgDirs)
						if targetPkgDir != "" {
							result.Refs = append(result.Refs, Ref{
								Name: qname(targetPkgDir, selName),
								File: path,
							})
						}
					} else {
						result.Refs = append(result.Refs, Ref{
							Name: qname(pkgDir, ident.Name, selName),
							File: path,
						})
						if !builtins[ident.Name] {
							result.Refs = append(result.Refs, Ref{
								Name: qname(pkgDir, ident.Name),
								File: path,
							})
						}
					}

				case *ast.CallExpr:
					callee := callExprCallee(node, pkgDir, importMap, modulePath, root, pkgDirs)
					if callee != "" {
						result.CallPairs = append(result.CallPairs, CallPair{
							Caller: callerName,
							Callee: callee,
						})
					}

				case *ast.CompositeLit:
					typeName := typeExprName(node.Type)
					if typeName != "" {
						if strings.Contains(typeName, ".") {
							parts := strings.SplitN(typeName, ".", 2)
							if impPath, isImport := importMap[parts[0]]; isImport {
								targetPkgDir := resolveImportToPkgDir(impPath, modulePath, root, pkgDirs)
								if targetPkgDir != "" {
									result.Refs = append(result.Refs, Ref{
										Name: qname(targetPkgDir, parts[1]),
										File: path,
									})
								}
							}
						} else {
							result.Refs = append(result.Refs, Ref{
								Name: qname(pkgDir, typeName),
								File: path,
							})
						}
					}
				}
				return true
			})
		}

		return nil
	})

	markPluginLookupSymbols(result, reachabilityFiles)
	markPluginPackages(result, reachabilityFiles)
	typeImporter := newProjectSourceImporter(root, modulePath, fset, reachabilityFiles, newHostStdlibImporter(fset))
	if project, ok := typeImporter.(*projectSourceImporter); ok {
		project.incompleteDirs = incompleteDirs
		project.sourceFiles = sourceFiles
		project.useDependencies()
		project.findTreeModules(reachabilityFiles)
		for importPath, dir := range project.dirs {
			if !project.ambiguous[importPath] {
				pkgDirs[importPath] = dir
			}
		}
	}

	if hasMethodDefs(result.Defs) {
		defNames := symbolDefNames(result.Defs)
		typedRefs, typedCalls := collectTypedSelectorRefs(root, resolvedRoot, modulePath, pkgDirs, defNames, typeImporter)
		appendUniqueTypedSymbols(result, typedRefs, typedCalls)
	}
	// The import-path prefix allowed by internal/ can contain other modules.
	// Exported symbols remain roots unless the module's host puts all of those
	// modules inside this tree.
	if proofComplete {
		if project, ok := typeImporter.(*projectSourceImporter); ok {
			markPrivateExports(result, reachabilityFiles, root, modulePath, project)
		}
		markFunctionReachability(result, reachabilityFiles, fset, root, modulePath, typeImporter)
		settlePrivateExports(result, reachabilityFiles, root)
		appendUninstantiatedTestMethods(result, reachabilityFiles, fset, incompleteDirs)
	}
	markReferencedInterfaceMethods(result, projectInterfaceMethods)
	// Test helpers were previously omitted entirely. Only expose their private
	// function definitions when complete type information establishes their use.
	defs := result.Defs[:0]
	for _, def := range result.Defs {
		if !def.TestHelper || def.Reachability != "" {
			defs = append(defs, def)
		}
	}
	result.Defs = defs

	return result, err
}

func isInternalTestHelper(file *ast.File, fn *ast.FuncDecl) bool {
	return !strings.HasSuffix(file.Name.Name, "_test") && fn.Recv == nil &&
		!ast.IsExported(fn.Name.Name) && fn.Name.Name != "init" && fn.Name.Name != "main"
}

func collectInterfaceMethodsByType(root string, resolvedRoot string, sourceFiles map[string]bool) map[string]map[string]bool {
	methodsByType := map[string]map[string]bool{}
	fset := token.NewFileSet()

	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			name := info.Name()
			if defaultSkipDirs[name] || (strings.HasPrefix(name, ".") && name != ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if sourceFiles != nil && !sourceFiles[path] {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}

		resolvedPath, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil || !isPathWithinRoot(resolvedRoot, resolvedPath) {
			return nil
		}

		file, parseErr := parser.ParseFile(fset, resolvedPath, nil, 0)
		if parseErr != nil {
			return nil
		}

		for _, decl := range file.Decls {
			genDecl, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range genDecl.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				iface, ok := typeSpec.Type.(*ast.InterfaceType)
				if !ok || iface.Methods == nil {
					continue
				}
				typeName := qname(pkgDirKey(root, resolvedPath), typeSpec.Name.Name)
				methods := methodsByType[typeName]
				if methods == nil {
					methods = map[string]bool{}
					methodsByType[typeName] = methods
				}
				for _, field := range iface.Methods.List {
					for _, name := range field.Names {
						if name.Name != "_" {
							methods[name.Name] = true
						}
					}
				}
			}
		}
		return nil
	})

	return methodsByType
}

func markReferencedInterfaceMethods(result *Result, methodsByType map[string]map[string]bool) {
	if len(methodsByType) == 0 {
		return
	}

	referencedMethods := map[string]bool{}
	for _, ref := range result.Refs {
		methods := methodsByType[ref.Name]
		if len(methods) == 0 {
			continue
		}
		for methodName := range methods {
			referencedMethods[methodName] = true
		}
	}

	if len(referencedMethods) == 0 {
		return
	}

	for i := range result.Defs {
		if result.Defs[i].Type != "method" || result.Defs[i].Reachability != "" {
			continue
		}
		parts := strings.Split(result.Defs[i].Name, ".")
		if len(parts) == 0 {
			continue
		}
		if referencedMethods[parts[len(parts)-1]] {
			result.Defs[i].IsExported = true
		}
	}
}

func hasMethodDefs(defs []Def) bool {
	for _, def := range defs {
		if def.Type == "method" {
			return true
		}
	}
	return false
}

func symbolDefNames(defs []Def) map[string]bool {
	names := map[string]bool{}
	for _, def := range defs {
		names[def.Name] = true
	}
	return names
}

func appendUniqueTypedSymbols(result *Result, refs []Ref, calls []CallPair) {
	seenRefs := map[string]bool{}
	for _, ref := range result.Refs {
		seenRefs[ref.File+"\x00"+ref.Name] = true
	}
	for _, ref := range refs {
		key := ref.File + "\x00" + ref.Name
		if seenRefs[key] {
			continue
		}
		seenRefs[key] = true
		result.Refs = append(result.Refs, ref)
	}

	seenCalls := map[string]bool{}
	for _, call := range result.CallPairs {
		seenCalls[call.Caller+"\x00"+call.Callee] = true
	}
	for _, call := range calls {
		key := call.Caller + "\x00" + call.Callee
		if seenCalls[key] {
			continue
		}
		seenCalls[key] = true
		result.CallPairs = append(result.CallPairs, call)
	}
}

func isPathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// ReadModulePath is the module path declared by root/go.mod, or "".
func ReadModulePath(root string) string {
	return readModulePath(root)
}

func readModulePath(root string) string {
	name := filepath.Join(root, "go.mod")
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return ""
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			module := fields[1]
			if strings.HasPrefix(module, "\"") {
				module, err = strconv.Unquote(module)
				if err != nil {
					return ""
				}
			}
			return module
		}
	}
	return ""
}

func pkgDirKey(root, filePath string) string {
	dir := filepath.Dir(filePath)
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." {
		return "."
	}
	return filepath.ToSlash(rel)
}

func qname(pkgDir string, parts ...string) string {
	name := strings.Join(parts, ".")
	if pkgDir == "." {
		return name
	}
	return pkgDir + "." + name
}

func isExportedName(name string, isMainPkg bool) bool {
	if isMainPkg {
		return false
	}
	r := []rune(name)
	return len(r) > 0 && unicode.IsUpper(r[0])
}

func receiverTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return receiverTypeName(e.X)
	case *ast.IndexListExpr:
		return receiverTypeName(e.X)
	}
	return ""
}

func typeExprName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return typeExprName(e.X)
	case *ast.SelectorExpr:
		if ident, ok := e.X.(*ast.Ident); ok {
			return ident.Name + "." + e.Sel.Name
		}
	case *ast.IndexExpr:
		return typeExprName(e.X)
	case *ast.IndexListExpr:
		return typeExprName(e.X)
	}
	return ""
}

func callExprCallee(call *ast.CallExpr, pkgDir string, importMap map[string]string, modulePath, root string, pkgDirs map[string]string) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if builtins[fn.Name] {
			return ""
		}
		return qname(pkgDir, fn.Name)
	case *ast.SelectorExpr:
		if ident, ok := fn.X.(*ast.Ident); ok {
			if impPath, isImport := importMap[ident.Name]; isImport {
				targetPkgDir := resolveImportToPkgDir(impPath, modulePath, root, pkgDirs)
				if targetPkgDir != "" {
					return qname(targetPkgDir, fn.Sel.Name)
				}
				return ""
			}
			return qname(pkgDir, ident.Name, fn.Sel.Name)
		}
	}
	return ""
}

func resolveImportToPkgDir(impPath, modulePath, root string, pkgDirs map[string]string) string {
	if dir := pkgDirs[impPath]; dir != "" && isPathWithinRoot(root, dir) {
		if rel, err := filepath.Rel(root, dir); err == nil {
			return filepath.ToSlash(rel)
		}
	}
	if modulePath == "" {
		return ""
	}
	if !strings.HasPrefix(impPath, modulePath) {
		return ""
	}
	rel := strings.TrimPrefix(impPath, modulePath)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return "."
	}
	return rel
}

func walkExprForRefs(expr ast.Expr, pkgDir string, importMap map[string]string, modulePath, root string, pkgDirs map[string]string, filePath string, result *Result) {
	ast.Inspect(expr, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			name := node.Name
			if name == "_" || builtins[name] {
				return true
			}
			if _, isImport := importMap[name]; isImport {
				return true
			}
			result.Refs = append(result.Refs, Ref{
				Name: qname(pkgDir, name),
				File: filePath,
			})

		case *ast.SelectorExpr:
			ident, ok := node.X.(*ast.Ident)
			if !ok {
				return true
			}
			selName := node.Sel.Name

			if impPath, isImport := importMap[ident.Name]; isImport {
				targetPkgDir := resolveImportToPkgDir(impPath, modulePath, root, pkgDirs)
				if targetPkgDir != "" {
					result.Refs = append(result.Refs, Ref{
						Name: qname(targetPkgDir, selName),
						File: filePath,
					})
				}
			} else {
				result.Refs = append(result.Refs, Ref{
					Name: qname(pkgDir, ident.Name, selName),
					File: filePath,
				})
				if !builtins[ident.Name] {
					result.Refs = append(result.Refs, Ref{
						Name: qname(pkgDir, ident.Name),
						File: filePath,
					})
				}
			}
			return false
		}
		return true
	})
}
