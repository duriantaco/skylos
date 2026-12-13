package symbols

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxDependencyPackages = 4096
	maxDependencyBytes    = 160 << 20
)

// dependencyImporter supplies the declarations of third-party packages that are
// already on disk. It parses and type-checks them without their function bodies.
type dependencyImporter struct {
	host     types.Importer
	fset     *token.FileSet
	context  build.Context
	vendor   string
	folders  map[string]string
	prefixes []string
	packages map[string]*types.Package
	failures map[string]error
	loading  map[string]bool
	// partial holds packages whose declarations did not all resolve.
	partial map[string]bool
	bytes   int64
}

func newDependencyImporter(root string, moduleDirs []string, fset *token.FileSet, host types.Importer) *dependencyImporter {
	imp := &dependencyImporter{
		host: host, fset: fset, context: targetBuildContext,
		packages: map[string]*types.Package{}, failures: map[string]error{},
		loading: map[string]bool{}, partial: map[string]bool{},
	}
	if imp.vendor = vendorFolder(root); imp.vendor == "" {
		imp.folders = dependencyFolders(moduleDirs)
		imp.prefixes = longestFirst(imp.folders)
	}
	return imp
}

func (i *dependencyImporter) Import(importPath string) (*types.Package, error) {
	if !strings.Contains(strings.Split(importPath, "/")[0], ".") {
		if pkg, err := i.host.Import(importPath); err == nil {
			return pkg, nil
		}
	}
	if pkg := i.packages[importPath]; pkg != nil {
		return pkg, nil
	}
	if err := i.failures[importPath]; err != nil {
		return nil, err
	}
	if i.loading[importPath] {
		return nil, fmt.Errorf("import cycle through %q", importPath)
	}
	i.loading[importPath] = true
	defer delete(i.loading, importPath)
	pkg, err := i.load(importPath)
	if err != nil {
		i.failures[importPath] = err
		return nil, err
	}
	i.packages[importPath] = pkg
	return pkg, nil
}

func (i *dependencyImporter) load(importPath string) (*types.Package, error) {
	dir := i.folder(importPath)
	if dir == "" {
		return nil, fmt.Errorf("package %q is not on disk", importPath)
	}
	if len(i.packages) >= maxDependencyPackages {
		return nil, fmt.Errorf("dependency import budget exhausted")
	}
	descriptor, err := i.context.ImportDir(dir, 0)
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, name := range append(descriptor.GoFiles, descriptor.CgoFiles...) {
		file, err := i.declarations(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	config := types.Config{
		Importer: i, IgnoreFuncBodies: true, FakeImportC: true,
		Sizes: types.SizesFor(i.context.Compiler, i.context.GOARCH), Error: func(error) {},
	}
	pkg, err := config.Check(importPath, i.fset, files, nil)
	if pkg == nil {
		return nil, err
	}
	if err != nil || i.usesPartial(pkg) {
		i.partial[importPath] = true
		pkg.MarkComplete()
	}
	return pkg, nil
}

func (i *dependencyImporter) usesPartial(pkg *types.Package) bool {
	for _, imported := range pkg.Imports() {
		if i.partial[imported.Path()] {
			return true
		}
	}
	return false
}

func (i *dependencyImporter) folder(importPath string) string {
	if !canonicalModulePath(importPath) || strings.ContainsAny(importPath, "@\x00") {
		return ""
	}
	if i.vendor != "" {
		return containedFolder(i.vendor, importPath)
	}
	for _, prefix := range i.prefixes {
		if importPath != prefix && !strings.HasPrefix(importPath, prefix+"/") {
			continue
		}
		if dir := containedFolder(i.folders[prefix], strings.TrimPrefix(importPath[len(prefix):], "/")); dir != "" {
			return dir
		}
	}
	return ""
}

// containedFolder is base/rel when that is a real folder with Go files that a
// link does not lead out of base.
func containedFolder(base, rel string) string {
	dir, err := filepath.EvalSymlinks(filepath.Join(base, filepath.FromSlash(rel)))
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(base)
	if err != nil || !isPathWithinRoot(resolved, dir) {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".go") {
			return dir
		}
	}
	return ""
}

func (i *dependencyImporter) declarations(name string) (*ast.File, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("dependency file is not regular")
	}
	if i.bytes += info.Size(); i.bytes > maxDependencyBytes {
		return nil, fmt.Errorf("dependency import budget exhausted")
	}
	file, err := parser.ParseFile(i.fset, name, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Body != nil {
			fn.Body = &ast.BlockStmt{Lbrace: fn.Body.Lbrace, Rbrace: fn.Body.Rbrace}
		}
	}
	return file, nil
}
