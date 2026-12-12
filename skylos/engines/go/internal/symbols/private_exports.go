package symbols

import (
	"go/ast"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Go itself maps these hosts to a repository from the first three path
// elements, so every module that may import <module>/internal lives in a
// subdirectory of the scanned module. Any other host can serve such a module
// from a repository this scan never sees.
var repositoryHosts = map[string]bool{"github.com": true, "bitbucket.org": true}

const maxMentionFileBytes = 8 << 20

type mentionCount struct {
	names map[string]int
	// complete is false when a Go file in the tree could not be read.
	complete bool
}

var goIdentifier = regexp.MustCompile(`[\p{L}_][\p{L}\p{Nd}_]*`)

func importersAreInTree(modulePath string) bool {
	parts := strings.Split(modulePath, "/")
	return len(parts) >= 3 && repositoryHosts[parts[0]] && parts[1] != "" && parts[2] != ""
}

func hasInternalElement(pkgDir string) bool {
	for _, part := range strings.Split(pkgDir, "/") {
		if part == "internal" {
			return true
		}
	}
	return false
}

// markPrivateExports finds exported functions and methods of internal packages
// that only code in this tree can import. They still count as public until the
// reachability proof, or the absence of any other mention, shows otherwise.
func markPrivateExports(result *Result, files []reachabilityFile, modulePath string, importer *projectSourceImporter) {
	if !importersAreInTree(modulePath) {
		return
	}
	candidates := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file.path, "_test.go") || file.file.Name.Name == "main" || !hasInternalElement(file.pkgDir) {
			continue
		}
		dir := filepath.Dir(file.path)
		base, _, known := importer.moduleForDirectory(dir)
		if !known || base != importer.root || packageHasAssembly(dir) || generatedReachabilityFile(file) {
			continue
		}
		for _, decl := range file.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Body != nil && ast.IsExported(fn.Name.Name) && !hasExportDirective(fn) {
				candidates[file.path+"\x00"+typedCallerName(fn, file.pkgDir)] = true
			}
		}
	}
	for i := range result.Defs {
		def := &result.Defs[i]
		def.privateExport = candidates[def.File+"\x00"+def.Name]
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
			all = mentions(root, files, nil)
		}
		if all.complete && all.names[simpleName(def.Name)] == 1 {
			def.IsExported = false
		}
	}
}

// privateExportRoots keeps the private exports that code outside the resolved
// files may use. An interface in unresolved code can ask for any method, so a
// method needs every package resolved; a function needs only its name unseen.
func privateExportRoots(result *Result, files []reachabilityFile, root string, precise map[string]bool, methodsProven bool) []string {
	var roots []string
	var outside *mentionCount
	for _, def := range result.Defs {
		if !def.privateExport || !precise[def.File] {
			continue
		}
		if outside == nil {
			outside = mentions(root, files, precise)
		}
		seen := !outside.complete || outside.names[simpleName(def.Name)] > 0
		if seen || (def.Type == "method" && !methodsProven) {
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
func mentions(root string, files []reachabilityFile, skip map[string]bool) *mentionCount {
	result := &mentionCount{names: map[string]int{}, complete: true}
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
		if !strings.HasSuffix(path, ".go") || parsed[path] {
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
		return nil
	})
	return result
}

func countWords(counts map[string]int, text string) {
	for _, word := range goIdentifier.FindAllString(text, -1) {
		counts[word]++
	}
}
