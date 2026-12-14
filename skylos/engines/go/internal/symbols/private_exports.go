package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const maxMentionFileBytes = 8 << 20

type mentionCount struct {
	names map[string]int
	// users holds the names in code that can hold this module's values: files
	// of the tree left out of the graph, and others that name the module.
	users map[string]int
	// complete is false when a Go file in the tree could not be read.
	complete bool
}

var goIdentifier = regexp.MustCompile(`[\p{L}_][\p{L}\p{Nd}_]*`)

func hasInternalElement(pkgDir string) bool {
	for _, part := range strings.Split(pkgDir, "/") {
		if part == "internal" {
			return true
		}
	}
	return false
}

// markPrivateExports finds exported functions and methods that only code in this
// tree is expected to use: those of internal packages, and those of the packages
// that make up an application. Go lets only modules below this one's path import
// its internal packages, and those live in the same repository. They still count
// as public until the reachability proof, or the absence of any other mention,
// shows otherwise.
func markPrivateExports(result *Result, files []reachabilityFile, root, modulePath string, importer *projectSourceImporter) {
	candidates := map[string]bool{}
	defer func() {
		for i := range result.Defs {
			def := &result.Defs[i]
			def.privateExport = candidates[def.File+"\x00"+def.Name]
		}
	}()
	for _, file := range files {
		if file.file.Name.Name == "main" && !strings.HasSuffix(file.path, "_test.go") {
			addCandidates(candidates, file, true)
		}
	}
	if modulePath == "" || importedBesideRoot(root, modulePath) {
		return
	}
	program := programPackages(files, root, modulePath, importer)
	result.privatePackages = map[string]bool{}
	for _, file := range files {
		private := hasInternalElement(file.pkgDir)
		if strings.HasSuffix(file.path, "_test.go") || file.file.Name.Name == "main" || !private && !program[file.pkgDir] {
			continue
		}
		dir := filepath.Dir(file.path)
		base, _, known := importer.moduleForDirectory(dir)
		if !known || base != importer.root {
			continue
		}
		result.privatePackages[file.pkgDir] = true
		addCandidates(candidates, file, false)
	}
}

func addCandidates(candidates map[string]bool, file reachabilityFile, methodsOnly bool) {
	if packageHasAssembly(filepath.Dir(file.path)) || generatedReachabilityFile(file) {
		return
	}
	for _, decl := range file.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Body != nil && ast.IsExported(fn.Name.Name) && !calledByTool(fn) && (fn.Recv != nil || !methodsOnly) {
			candidates[file.path+"\x00"+typedCallerName(fn, file.pkgDir)] = true
		}
	}
}

// settlePrivateExports drops the public mark from private exports that nothing
// uses. Where the graph has no answer, a function is unused only if its
// declaration is the one place in the tree where its name appears.
func settlePrivateExports(result *Result, files []reachabilityFile, root string) {
	var all *mentionCount
	for i := range result.Defs {
		def := &result.Defs[i]
		if !def.privateExport {
			continue
		}
		if def.Reachability == "unreachable" {
			def.IsExported = false
			continue
		}
		if def.Reachability != "" || def.Type != "function" {
			continue
		}
		if all == nil {
			all = mentions(root, "", files, nil)
		}
		if all.complete && all.names[simpleName(def.Name)] == 1 {
			def.IsExported = false
		}
	}
}

// privateExportRoots keeps the private exports that code outside the graph may
// use: those it names, and the methods of the values it can get hold of.
func privateExportRoots(result *Result, files []reachabilityFile, root, modulePath string, precise, loose map[string]bool, exposed exposedTypes, held *runtimeTypes) []string {
	var roots []string
	var outside *mentionCount
	for _, def := range result.Defs {
		if !def.privateExport || !precise[def.File] && !loose[def.File] {
			continue
		}
		if outside == nil {
			covered := map[string]bool{}
			for _, files := range []map[string]bool{precise, loose} {
				for path := range files {
					covered[path] = true
				}
			}
			outside = mentions(root, modulePath, files, covered)
			for name := range outside.users {
				roots = append(roots, exposed.held(name, held)...)
			}
		}
		if !outside.complete || outside.names[simpleName(def.Name)] > 0 {
			roots = append(roots, def.Name)
		}
	}
	return roots
}

func simpleName(name string) string {
	return name[strings.LastIndex(name, ".")+1:]
}

// mentions counts the files' identifiers by name. Files outside the parsed set
// (other build contexts, testdata, dot folders) are read as plain text, so a
// name in one of their comments counts as a use too.
func mentions(root, modulePath string, files []reachabilityFile, skip map[string]bool) *mentionCount {
	result := &mentionCount{names: map[string]int{}, users: map[string]int{}, complete: true}
	counts := result.names
	parsed := map[string]bool{}
	for _, file := range files {
		parsed[file.path] = true
		if skip[file.path] {
			continue
		}
		ast.Inspect(file.file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CommentGroup:
				return false
			case *ast.Ident:
				counts[n.Name]++
				result.users[n.Name]++
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					if text, err := strconv.Unquote(n.Value); err == nil && token.IsIdentifier(text) {
						counts[text]++
					}
				}
			}
			return true
		})
		for _, group := range file.file.Comments {
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:linkname ") || strings.HasPrefix(comment.Text, "//export ") {
					countWords(counts, comment.Text)
				}
			}
		}
	}
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			result.complete = false
			return nil
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "vendor" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !goSourceSuffixes[filepath.Ext(path)] || parsed[path] {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxMentionFileBytes {
			result.complete = false
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			result.complete = false
			return nil
		}
		countWords(counts, string(data))
		if modulePath != "" && strings.Contains(string(data), modulePath) {
			countWords(result.users, string(data))
		}
		return nil
	})
	return result
}

// Go itself, and sources that a generator (templ, quicktemplate, goyacc,
// ragel) turns into Go: the generated file is often not checked in.
var goSourceSuffixes = map[string]bool{
	".go": true, ".templ": true, ".qtpl": true, ".y": true, ".rl": true,
}

func countWords(counts map[string]int, text string) {
	for _, word := range goIdentifier.FindAllString(text, -1) {
		counts[word]++
	}
}

// Unused internal APIs can own helpers that are still needed to compile
// the package. Only a resolved call identifies the exact receiver here.
func (d *Def) recordDirectCall(call *ast.CallExpr, info *types.Info, scope typeScope) {
	if d == nil || !d.privateExport {
		return
	}
	fn, ok := info.Uses[calleeIdent(call.Fun)].(*types.Func)
	if !ok {
		return
	}
	target := scope.name(fn)
	if target == "" || target == d.Name {
		return
	}
	if d.directCalls == nil {
		d.directCalls = make(map[string]bool)
	}
	d.directCalls[target] = true
}

// Keep reachability separate from individual removability. A cycle has
// no independent entry, so it must not hide all its own members.
func linkDeadHelpers(defs []Def, edges map[string]map[string]bool) {
	dead := make(map[string]*Def)
	seen := make(map[string]bool)
	for i := range defs {
		d := &defs[i]
		if d.Type != "function" && d.Type != "method" {
			continue
		}
		if seen[d.Name] {
			delete(dead, d.Name)
		} else if d.Reachability == "unreachable" {
			dead[d.Name] = d
		}
		seen[d.Name] = true
	}
	referenced := make(map[string]bool)
	for caller := range dead {
		for target := range edges[caller] {
			if target != caller {
				referenced[target] = true
			}
		}
	}
	for name, d := range dead {
		if referenced[name] {
			continue
		}
		for target := range d.directCalls {
			if dead[target] != nil && edges[name][target] {
				d.DeadHelpers = append(d.DeadHelpers, target)
			}
		}
		sort.Strings(d.DeadHelpers)
	}
}
