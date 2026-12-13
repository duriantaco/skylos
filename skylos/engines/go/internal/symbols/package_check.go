package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"
)

type packageCheck struct {
	files []reachabilityFile
	pkg   *types.Package
	info  *types.Info
	// complete means every name in the files is bound and every type known.
	complete bool
}

func checkPackageFiles(importPath string, files []reachabilityFile, fset *token.FileSet, importer types.Importer) packageCheck {
	result := packageCheck{files: files, info: &types.Info{
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Types:      map[ast.Expr]types.TypeAndValue{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Implicits:  map[ast.Node]types.Object{},
		Instances:  map[*ast.Ident]types.Instance{},
	}}
	conf := types.Config{Importer: importer, FakeImportC: true, Error: func(error) {}}
	project, _ := importer.(*projectSourceImporter)
	if project != nil {
		conf.GoVersion = project.languageVersionForDirectory(filepath.Dir(files[0].path))
	}
	asts := make([]*ast.File, 0, len(files))
	for _, file := range files {
		asts = append(asts, file.file)
	}
	var err error
	result.pkg, err = conf.Check(importPath, fset, asts, result.info)
	result.complete = err == nil && result.pkg != nil && (project == nil || !project.usesPartial(result.pkg))
	return result
}

// hostBuildFiles are the files that one build on this machine would compile. A
// package with a file per platform declares the same names several times, so
// only one build at a time can be checked completely.
func hostBuildFiles(files []reachabilityFile) []reachabilityFile {
	var chosen []reachabilityFile
	for _, file := range files {
		if matchesCurrentBuild(file.path) {
			chosen = append(chosen, file)
		}
	}
	return chosen
}

func withoutFiles(files, taken []reachabilityFile) []reachabilityFile {
	skip := map[string]bool{}
	for _, file := range taken {
		skip[file.path] = true
	}
	var rest []reachabilityFile
	for _, file := range files {
		if !skip[file.path] {
			rest = append(rest, file)
		}
	}
	return rest
}

func definitionsIn(files []reachabilityFile, byFile map[string][]*Def) map[string]*Def {
	defs := map[string]*Def{}
	for _, file := range files {
		for _, def := range byFile[file.path] {
			defs[def.Name] = def
		}
	}
	return defs
}

// assemblyWords are the names in the tree's assembly files, which can call or
// take the address of any Go function without a Go reference to it.
func assemblyWords(files []reachabilityFile) map[string]bool {
	words := map[string]bool{}
	seen := map[string]bool{}
	for _, file := range files {
		dir := filepath.Dir(file.path)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		for _, word := range assemblyNames(dir) {
			words[word] = true
		}
	}
	return words
}

func isExternalTest(files []reachabilityFile) bool {
	return len(files) > 0 && strings.HasSuffix(files[0].file.Name.Name, "_test")
}
