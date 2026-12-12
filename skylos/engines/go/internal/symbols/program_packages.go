package symbols

import (
	"go/ast"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// One repository holds the whole module on these hosts. A module under a domain
// of its own is set up to be imported by others.
var applicationHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true,
}

const maxDocumentBytes = 2 << 20

var documentSuffixes = map[string]bool{".md": true, ".rst": true, ".txt": true, ".adoc": true}

// programPackages lists the folders of the packages that make up this module's
// own programs. Go lets other modules import them, but nothing suggests that
// any does: the module's root is not a library, neither its documents nor its
// comments offer one of its packages, and it has no internal/ folder, which
// would mean that its authors left the other packages open on purpose. The same
// goes for a package under pkg/. No other repository can import a module whose
// path has no host, so there only the programs count.
func programPackages(files []reachabilityFile, root, modulePath string, importer *projectSourceImporter) map[string]bool {
	if !mayBeApplication(modulePath) {
		return nil
	}
	closed := hostless(modulePath)
	packages := map[string][]reachabilityFile{}
	library := map[string]bool{}
	var queue []string
	for _, file := range files {
		base, _, known := importer.moduleForDirectory(filepath.Dir(file.path))
		if strings.HasSuffix(file.path, "_test.go") || !known || base != importer.root {
			continue
		}
		name := file.file.Name.Name
		if !closed && hasInternalElement(file.pkgDir) {
			return nil
		}
		if name != "main" {
			if !closed && file.pkgDir == "." && matchesCurrentBuild(file.path) {
				return nil
			}
			library[file.pkgDir] = true
			packages[file.pkgDir] = append(packages[file.pkgDir], file)
			continue
		}
		if matchesCurrentBuild(file.path) && !isExampleFolder(file.pkgDir) {
			queue = append(queue, importedFolders(file, importer)...)
		}
	}
	reached := map[string]bool{}
	for len(queue) > 0 {
		dir := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if reached[dir] || !library[dir] {
			continue
		}
		reached[dir] = true
		for _, file := range packages[dir] {
			queue = append(queue, importedFolders(file, importer)...)
		}
	}
	if closed || len(reached) == 0 {
		return reached
	}
	if offersPackages(files, root, modulePath, library) {
		return nil
	}
	for dir := range reached {
		if slices.Contains(strings.Split(dir, "/"), "pkg") {
			delete(reached, dir)
		}
	}
	return reached
}

// hostless reports a module path that the go command cannot fetch.
func hostless(modulePath string) bool {
	return modulePath != "" && !strings.Contains(strings.Split(modulePath, "/")[0], ".")
}

func mayBeApplication(modulePath string) bool {
	if hostless(modulePath) {
		return true
	}
	parts := strings.Split(modulePath, "/")
	if n := len(parts); n == 4 && majorVersion.MatchString(parts[3]) {
		parts = parts[:3]
	}
	return len(parts) == 3 && applicationHosts[parts[0]]
}

var majorVersion = regexp.MustCompile(`^v[0-9]+$`)

func isExampleFolder(pkgDir string) bool {
	for _, part := range strings.Split(pkgDir, "/") {
		if strings.HasPrefix(strings.ToLower(part), "example") {
			return true
		}
	}
	return false
}

func importedFolders(file reachabilityFile, importer *projectSourceImporter) []string {
	var folders []string
	for _, spec := range file.file.Imports {
		if name, err := strconv.Unquote(spec.Path.Value); err == nil {
			if dir := importer.objectPackageDirectory(name); dir != "" {
				folders = append(folders, dir)
			}
		}
	}
	return folders
}

// offersPackages reports whether a document or a Go comment names the import
// path of one of the module's importable packages, a document shows Go code
// that uses one, or a test documents one with an Example.
func offersPackages(files []reachabilityFile, root, modulePath string, library map[string]bool) bool {
	mention := regexp.MustCompile(regexp.QuoteMeta(modulePath) + `/([\p{L}\p{Nd}_./-]+)`)
	offers := func(text string) bool {
		for _, match := range mention.FindAllStringSubmatch(text, -1) {
			dir := strings.Trim(match[1], "./-")
			if library[dir] && !hasInternalElement(dir) {
				return true
			}
		}
		return false
	}
	for _, file := range files {
		for _, group := range file.file.Comments {
			if strings.Contains(group.Text(), modulePath) && offers(group.Text()) {
				return true
			}
		}
		if strings.HasSuffix(file.path, "_test.go") && documentsWithExample(file) {
			return true
		}
	}
	found := false
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			found = true
			return fs.SkipAll
		}
		if entry.IsDir() {
			if name := entry.Name(); path != root && (defaultSkipDirs[name] && name != ".github" || name == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if !documentSuffixes[strings.ToLower(filepath.Ext(path))] || !entry.Type().IsRegular() {
			return nil
		}
		if info, err := entry.Info(); err != nil || info.Size() > maxDocumentBytes {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil && (offers(string(data)) || showsPackageUse(string(data), library)) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func documentsWithExample(file reachabilityFile) bool {
	if hasInternalElement(file.pkgDir) || strings.TrimSuffix(file.file.Name.Name, "_test") == "main" {
		return false
	}
	for _, decl := range file.file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Example") && fn.Type.Params.NumFields() == 0 {
			return true
		}
	}
	return false
}

var (
	goCodeBlock   = regexp.MustCompile("(?s)```go(?:lang)?[ \\t]*\\r?\\n(.*?)```")
	qualifiedName = regexp.MustCompile(`\b([\p{L}_][\p{L}\p{Nd}_]*)\.\p{Lu}`)
)

// showsPackageUse reports whether a Go code block in text uses an importable
// package, as in “client.New()“.
func showsPackageUse(text string, library map[string]bool) bool {
	for _, block := range goCodeBlock.FindAllStringSubmatch(text, -1) {
		for _, name := range qualifiedName.FindAllStringSubmatch(block[1], -1) {
			for dir := range library {
				if filepath.Base(dir) == name[1] && !hasInternalElement(dir) {
					return true
				}
			}
		}
	}
	return false
}
