package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"skylos/engines/go/internal/symbols"
)

// Fixed text declared in another package of the module: its constants, the
// results of its functions, and its exported text variables that no file
// of the module reassigns. Other modules' packages are not read.

type moduleText struct {
	root           string
	path           string
	indexes        map[string]*sqlTextIndex
	files          map[string][]*ast.File
	writes         map[string]bool // "import/path.Name" reassigned or address taken
	dotImports     map[string]bool
	scanned        bool
	incomplete     bool
	incompleteDirs map[string]bool
	building       map[string]bool
}

func newModuleText(root string) *moduleText {
	return &moduleText{
		root: root, path: symbols.ReadModulePath(root),
		indexes: map[string]*sqlTextIndex{}, files: map[string][]*ast.File{},
		writes: map[string]bool{}, dotImports: map[string]bool{},
		incompleteDirs: map[string]bool{}, building: map[string]bool{},
	}
}

func (m *moduleText) dirOf(importPath string) (string, bool) {
	if m == nil || m.path == "" {
		return "", false
	}
	if importPath == m.path {
		return m.root, true
	}
	rest, ok := strings.CutPrefix(importPath, m.path+"/")
	if !ok {
		return "", false
	}
	dir := filepath.Join(m.root, filepath.FromSlash(rest))
	for d := dir; d != m.root && strings.HasPrefix(d, m.root); d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, "go.mod")); err == nil {
			return "", false // a nested module's package
		}
	}
	return dir, true
}

func (m *moduleText) markIncomplete(dir string) {
	m.incompleteDirs[dir] = true
}

func (m *moduleText) completeDir(dir string) bool {
	return !m.incomplete && !m.incompleteDirs[dir]
}

// parseDir returns all admitted files, including alternate build variants.
func (a *Analyzer) parseDir(dir string) []*ast.File {
	if files, ok := a.module.files[dir]; ok {
		return files
	}
	var files []*ast.File
	for _, path := range a.dirFiles[dir] {
		file, err := parser.ParseFile(a.fset, path, nil, parser.ParseComments)
		if err != nil {
			a.module.markIncomplete(dir)
			continue
		}
		files = append(files, file)
	}
	return files
}

func (a *Analyzer) cacheParsedDir(dir string) []*ast.File {
	files := a.parseDir(dir)
	a.module.files[dir] = files
	return files
}

func samePackage(files []*ast.File) bool {
	for _, file := range files[1:] {
		if file.Name.Name != files[0].Name.Name {
			return false
		}
	}
	return true
}

// packageText is the fixed-text index of a module package other than the
// one being analysed, or nil.
func (a *Analyzer) packageText(importPath string) *sqlTextIndex {
	dir, ok := a.module.dirOf(importPath)
	if !ok {
		return nil
	}
	if idx, done := a.module.indexes[dir]; done {
		return idx
	}
	if a.module.building[dir] {
		return nil
	}
	a.module.building[dir] = true
	defer delete(a.module.building, dir)
	files := a.cacheParsedDir(dir)
	var idx *sqlTextIndex
	if len(files) > 0 && a.module.completeDir(dir) && samePackage(files) {
		scopes, imports := a.funcScopes, a.imports
		a.funcScopes = nil
		idx = a.buildSQLTextIndex(files, collectPackageFacts(files))
		a.funcScopes, a.imports = scopes, imports
	}
	a.module.indexes[dir] = idx
	return idx
}

func (a *Analyzer) packageVariableMayBeWritten(dir, name string) bool {
	m := a.module
	if m.incomplete || len(m.incompleteDirs) > 0 {
		return true
	}
	rel, err := filepath.Rel(m.root, dir)
	if err != nil {
		return true
	}
	importPath := m.path
	if rel != "." {
		importPath += "/" + filepath.ToSlash(rel)
	}
	if !m.scanned {
		m.scanned = true
		for dir := range a.dirFiles {
			for _, file := range a.cacheParsedDir(dir) {
				m.scanWrites(file)
			}
		}
	}
	return len(m.incompleteDirs) > 0 || m.dotImports[importPath] || m.writes[importPath+"."+name]
}

func (m *moduleText) scanWrites(file *ast.File) {
	imports := fileImports(file)
	for _, imp := range file.Imports {
		if imp.Name != nil && imp.Name.Name == "." {
			if importPath, err := strconv.Unquote(imp.Path.Value); err == nil {
				m.dotImports[importPath] = true
			}
		}
	}
	record := func(expr ast.Expr) {
		root, selectors := accessPath(expr)
		if root == nil || root.Obj != nil || len(selectors) == 0 {
			return
		}
		if importPath, ok := imports[root.Name]; ok {
			m.writes[importPath+"."+selectors[len(selectors)-1].Sel.Name] = true
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				record(lhs)
			}
		case *ast.IncDecStmt:
			record(node.X)
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				record(node.X)
			}
		case *ast.RangeStmt:
			if node.Key != nil {
				record(node.Key)
			}
			if node.Value != nil {
				record(node.Value)
			}
		}
		return true
	})
}

// importedText: pkg.name of a module package is fixed text.
func (e *textEval) importedText(importPath, name string) bool {
	other := e.a.packageText(importPath)
	if other == nil || !ast.IsExported(name) || other.otherDecls[name] {
		return false
	}
	if other.consts[name] && !other.vars[name] {
		return true
	}
	if !other.vars[name] || !exportedText(other, name) {
		return false
	}
	return e.inIndex(other, func() bool { return e.binding(textKey{name: name}) })
}

// exportedText: a package variable holding text, which no other package can
// write into through a copy, unlike a collection.
func exportedText(idx *sqlTextIndex, name string) bool {
	spec := idx.varSpecs[name]
	if spec == nil {
		return false
	}
	for i, n := range spec.Names {
		if n.Name == name {
			return idx.isTextType(valueSpecType(idx, spec, i, 0)) ||
				spec.Type == nil && len(spec.Values) == len(spec.Names) && textValue(spec.Values[i])
		}
	}
	return false
}

// textValue: an initializer that can only be text (a literal or a sum).
func textValue(expr ast.Expr) bool {
	switch v := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return v.Kind == token.STRING
	case *ast.BinaryExpr:
		return v.Op == token.ADD && (textValue(v.X) || textValue(v.Y))
	}
	return false
}

// inIndex evaluates in another package's index, with fresh assumptions.
func (e *textEval) inIndex(other *sqlTextIndex, eval func() bool) bool {
	idx, visiting, fields := e.idx, e.visiting, e.fieldsOn
	e.idx, e.visiting, e.fieldsOn = other, map[textKey]bool{}, map[fieldKey]bool{}
	defer func() { e.idx, e.visiting, e.fieldsOn = idx, visiting, fields }()
	return eval()
}
