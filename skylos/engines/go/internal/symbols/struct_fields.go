package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"
)

type fieldCandidate struct {
	structType *types.Struct
	structObj  types.Object
	structName string
	fieldObj   *types.Var
	fieldName  string
	file       string
	line       int
	pkgDir     string
}

func collectUnusedStructFields(files []reachabilityFile, fset *token.FileSet, info *types.Info, partial bool) []Def {
	if len(files) == 0 || info == nil || packageImportsOpaqueFieldAccess(files) {
		return nil
	}
	candidates, structObjs := findStructFieldCandidates(files, fset, info)
	if len(candidates) == 0 || (partial && hasUnresolvedComparisons(files, info)) {
		return nil
	}
	unsafeStructs := findUnsafeStructTypes(files, info, structObjs)
	usedStructs := findReferencedStructObjs(files, info, structObjs)
	readFields, unresolvedReads := collectFieldReads(files, info, partial)

	var out []Def
	for _, cand := range candidates {
		if unsafeStructs[cand.structType] || !usedStructs[cand.structObj] {
			continue
		}
		if readFields[cand.fieldObj] || unresolvedReads[cand.fieldName] {
			continue
		}
		out = append(out, Def{
			Name:         qname(cand.pkgDir, cand.structName, cand.fieldName),
			Type:         "variable",
			File:         cand.file,
			Line:         cand.line,
			Reachability: "unreachable",
		})
	}
	return out
}

func incompleteType(t types.Type) bool {
	return t == nil || t == types.Typ[types.Invalid]
}

func comparisonTypeUnknown(bin *ast.BinaryExpr, info *types.Info) bool {
	if bin.Op != token.EQL && bin.Op != token.NEQ {
		return false
	}
	// If either operand has a known concrete type, equality cannot read more
	// fields than that operand's value shape. A known interface can hold
	// arbitrary types, so it cannot supply that proof.
	x, y := info.TypeOf(bin.X), info.TypeOf(bin.Y)
	if !incompleteType(x) && !incompleteType(y) {
		return false
	}
	for _, t := range []types.Type{x, y} {
		if !incompleteType(t) && !types.IsInterface(t) {
			return false
		}
	}
	for _, side := range []ast.Expr{bin.X, bin.Y} {
		if id, ok := ast.Unparen(side).(*ast.Ident); ok && info.Uses[id] == types.Universe.Lookup("nil") {
			return false
		}
	}
	return true
}

func hasUnresolvedComparisons(files []reachabilityFile, info *types.Info) bool {
	for _, file := range files {
		unknown := false
		ast.Inspect(file.file, func(node ast.Node) bool {
			if unknown {
				return false
			}
			switch expr := node.(type) {
			case *ast.BinaryExpr:
				unknown = comparisonTypeUnknown(expr, info)
			case *ast.MapType:
				unknown = incompleteType(info.TypeOf(expr.Key))
			case *ast.SwitchStmt:
				unknown = expr.Tag != nil && incompleteType(info.TypeOf(expr.Tag))
			}
			return !unknown
		})
		if unknown {
			return true
		}
	}
	return false
}

func packageImportsOpaqueFieldAccess(files []reachabilityFile) bool {
	for _, file := range files {
		for _, imp := range file.file.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if impPath == "reflect" || impPath == "unsafe" || impPath == "C" {
				return true
			}
		}
	}
	return false
}

func isExemptFieldType(t types.Type) bool {
	if t == nil {
		return true
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil {
		name := named.Obj().Name()
		if strings.EqualFold(name, "noCopy") {
			return true
		}
		if pkg := named.Obj().Pkg(); pkg != nil && pkg.Path() == "sync" {
			switch name {
			case "Mutex", "RWMutex", "Once", "Cond", "WaitGroup", "Pool":
				return true
			}
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		return u.NumFields() == 0
	case *types.Array:
		return u.Len() == 0
	}
	return false
}

func findStructFieldCandidates(files []reachabilityFile, fset *token.FileSet, info *types.Info) ([]fieldCandidate, map[*types.Struct]types.Object) {
	var out []fieldCandidate
	structObjs := map[*types.Struct]types.Object{}
	for _, file := range files {
		if strings.HasSuffix(file.path, "_test.go") || generatedReachabilityFile(file) {
			continue
		}
		isPrivatePkg := file.file.Name.Name == "main"
		for _, decl := range file.file.Decls {
			genDecl, ok := decl.(*ast.GenDecl)
			if !ok || genDecl.Tok != token.TYPE {
				continue
			}
			for _, spec := range genDecl.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Assign.IsValid() {
					continue
				}
				stNode, ok := ts.Type.(*ast.StructType)
				if !ok || stNode.Fields == nil {
					continue
				}
				typeObj := info.Defs[ts.Name]
				if typeObj == nil {
					continue
				}
				stType, ok := typeObj.Type().Underlying().(*types.Struct)
				if !ok {
					continue
				}
				// An exported comparable struct in a library package can be compared
				// with == by external callers, which reads all unexported fields.
				if !isPrivatePkg && ast.IsExported(ts.Name.Name) && types.Comparable(stType) {
					continue
				}
				structObjs[stType] = typeObj
				for _, field := range stNode.Fields.List {
					if len(field.Names) == 0 || field.Tag != nil {
						continue
					}
					for _, ident := range field.Names {
						if ident.Name == "_" || strings.HasPrefix(ident.Name, "_") || ast.IsExported(ident.Name) {
							continue
						}
						fObj, ok := info.Defs[ident].(*types.Var)
						if !ok || isExemptFieldType(fObj.Type()) {
							continue
						}
						out = append(out, fieldCandidate{
							structType: stType,
							structObj:  typeObj,
							structName: ts.Name.Name,
							fieldObj:   fObj.Origin(),
							fieldName:  ident.Name,
							file:       file.path,
							line:       fset.Position(ident.Pos()).Line,
							pkgDir:     file.pkgDir,
						})
					}
				}
			}
		}
	}
	return out, structObjs
}

func originStruct(t types.Type) *types.Struct {
	if named, ok := types.Unalias(t).(*types.Named); ok {
		t = named.Origin()
	}
	st, _ := t.Underlying().(*types.Struct)
	return st
}

// Equality compares all by-value fields and array elements, including members
// of embedded structs. Comparing pointers reads their identity alone.
func markComparedStructs(t types.Type, mark func(types.Type), seen map[types.Type]bool) {
	if t == nil || seen[t] {
		return
	}
	seen[t] = true
	switch underlying := t.Underlying().(type) {
	case *types.Struct:
		mark(t)
		for i := 0; i < underlying.NumFields(); i++ {
			markComparedStructs(underlying.Field(i).Type(), mark, seen)
		}
	case *types.Array:
		markComparedStructs(underlying.Elem(), mark, seen)
	}
}

func findUnsafeStructTypes(files []reachabilityFile, info *types.Info, structObjs map[*types.Struct]types.Object) map[*types.Struct]bool {
	unsafe := map[*types.Struct]bool{}
	markValue := func(t types.Type) {
		if t != nil {
			if st := originStruct(t); st != nil && structObjs[st] != nil {
				unsafe[st] = true
			}
		}
	}
	markAny := func(t types.Type) {
		if t != nil {
			if ptr, ok := t.Underlying().(*types.Pointer); ok {
				t = ptr.Elem()
			}
			markValue(t)
		}
	}
	compared := map[types.Type]bool{}
	markComparison := func(t types.Type) { markComparedStructs(t, markValue, compared) }
	for _, file := range files {
		ast.Inspect(file.file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CompositeLit:
				if len(node.Elts) > 0 {
					if _, keyed := node.Elts[0].(*ast.KeyValueExpr); !keyed {
						markValue(info.TypeOf(node))
					}
				}
			case *ast.BinaryExpr:
				if node.Op == token.EQL || node.Op == token.NEQ {
					markComparison(info.TypeOf(node.X))
					markComparison(info.TypeOf(node.Y))
				}
			case *ast.MapType:
				markComparison(info.TypeOf(node.Key))
			case *ast.SwitchStmt:
				markComparison(info.TypeOf(node.Tag))
			case *ast.CallExpr:
				if tv, ok := info.Types[node.Fun]; ok && tv.IsType() {
					markAny(tv.Type)
					if len(node.Args) == 1 {
						markAny(info.TypeOf(node.Args[0]))
					}
				}
			}
			return true
		})
	}
	return unsafe
}

func findReferencedStructObjs(files []reachabilityFile, info *types.Info, structObjs map[*types.Struct]types.Object) map[types.Object]bool {
	targetObjs := map[types.Object]bool{}
	for _, obj := range structObjs {
		targetObjs[obj] = true
	}
	used := map[types.Object]bool{}
	for _, file := range files {
		ast.Inspect(file.file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if obj := info.Uses[id]; obj != nil && targetObjs[obj] {
				used[obj] = true
			}
			return true
		})
	}
	return used
}

func collectFieldReads(files []reachabilityFile, info *types.Info, partial bool) (map[*types.Var]bool, map[string]bool) {
	reads := map[*types.Var]bool{}
	plainWriteIdents := map[*ast.Ident]bool{}
	plainWriteSels := map[*ast.SelectorExpr]bool{}
	var unknownSelectors []*ast.SelectorExpr

	for _, file := range files {
		ast.Inspect(file.file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if partial && info.Selections[node] == nil {
					unknownSelectors = append(unknownSelectors, node)
				}
			case *ast.CompositeLit:
				for _, elt := range node.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							plainWriteIdents[id] = true
						}
					}
				}
			case *ast.AssignStmt:
				if node.Tok == token.ASSIGN {
					for _, lhs := range node.Lhs {
						if sel, ok := ast.Unparen(lhs).(*ast.SelectorExpr); ok {
							plainWriteIdents[sel.Sel] = true
							plainWriteSels[sel] = true
						}
					}
				}
			}
			return true
		})
	}

	for ident, obj := range info.Uses {
		v, ok := obj.(*types.Var)
		if !ok || !v.IsField() {
			continue
		}
		if !plainWriteIdents[ident] {
			reads[v.Origin()] = true
		}
	}
	for selExpr, sel := range info.Selections {
		if sel != nil && sel.Kind() == types.FieldVal && !plainWriteSels[selExpr] {
			reads[sel.Obj().(*types.Var).Origin()] = true
		}
	}
	unknownReads := map[string]bool{}
	for _, sel := range unknownSelectors {
		if !plainWriteSels[sel] {
			unknownReads[sel.Sel.Name] = true
		}
	}
	return reads, unknownReads
}
