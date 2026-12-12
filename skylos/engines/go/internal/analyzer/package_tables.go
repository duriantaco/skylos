package analyzer

import (
	"go/ast"
	"go/token"
)

// packageTable is a package-level constant or variable whose value every file
// of the package leaves alone.
type packageTable struct {
	name  *ast.Ident
	value ast.Expr
}

type packageTables map[string]packageTable

// sharedPackageTables finds them. A variable needs the whole package parsed,
// and a lower-case name so that no other package can write it.
func (a *Analyzer) sharedPackageTables(u *pkgUnit) packageTables {
	tables := packageTables{}
	seen := map[string]bool{}
	whole := a.module.completeDir(u.dir) && len(u.files) == len(a.dirFiles[u.dir])
	for _, file := range u.files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
				continue
			}
			for _, item := range gen.Specs {
				spec, ok := item.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range spec.Names {
					if seen[name.Name] {
						delete(tables, name.Name)
						continue
					}
					seen[name.Name] = true
					settled := gen.Tok == token.CONST || (whole && !name.IsExported())
					if settled && len(spec.Names) == len(spec.Values) {
						tables[name.Name] = packageTable{name, spec.Values[i]}
					}
				}
			}
		}
	}
	if len(tables) > 0 {
		for _, file := range u.files {
			a.dropWrittenTables(tables, file, u.imports[file])
		}
	}
	return tables
}

func (a *Analyzer) dropWrittenTables(tables packageTables, file *ast.File, imports map[string]string) {
	previous := a.imports
	a.imports = imports
	defer func() { a.imports = previous }()
	parents := parentNodes(file)
	ast.Inspect(file, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		table, known := tables[id.Name]
		if !known || id == table.name || (id.Obj != nil && id.Obj != table.name.Obj) {
			return true
		}
		if sel, ok := parents[id].(*ast.SelectorExpr); ok && sel.Sel == id {
			return true
		}
		_, collection := table.value.(*ast.CompositeLit)
		if a.mayChange(id, parents, collection) {
			delete(tables, id.Name)
		}
		return true
	})
}

func parentNodes(file *ast.File) map[ast.Node]ast.Node {
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})
	return parents
}
