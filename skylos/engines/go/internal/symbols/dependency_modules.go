package symbols

import (
	"go/build"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var moduleVersion = regexp.MustCompile(`^v[0-9][0-9A-Za-z.+-]*$`)

type moduleChoice struct {
	path    string
	version string
}

// dependencyFolders maps each third-party module that the project's go.mod
// names to its folder in the local module cache. Since Go 1.17 that list holds
// every module the build needs. Nothing is downloaded and no command is run; a
// module that is not on disk stays unknown.
func dependencyFolders(moduleDirs []string) map[string]string {
	cache := moduleCacheFolder()
	if cache == "" {
		return nil
	}
	chosen := map[string]moduleChoice{}
	for _, dir := range moduleDirs {
		for name, choice := range requiredModules(filepath.Join(dir, "go.mod")) {
			previous, seen := chosen[name]
			if seen && previous != choice {
				// Several modules in one workspace: the version that wins
				// depends on the whole module graph.
				choice = moduleChoice{}
			}
			chosen[name] = choice
		}
	}
	folders := map[string]string{}
	for name, choice := range chosen {
		if choice.path == "" {
			continue
		}
		dir := filepath.Join(cache, filepath.FromSlash(escapeModulePath(choice.path))+"@"+escapeModulePath(choice.version))
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			folders[name] = dir
		}
	}
	return folders
}

// requiredModules reads the require and replace lines of one go.mod. A module
// replaced by a folder is left out, because the project importer decides which
// folders belong to the scan.
func requiredModules(name string) map[string]moduleChoice {
	data, ok := regularModuleFile(name)
	if !ok {
		return nil
	}
	required := map[string]moduleChoice{}
	replaced := map[string]moduleChoice{}
	block := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields, valid := moduleLineFields(line)
		if !valid {
			return nil
		}
		if len(fields) == 0 {
			continue
		}
		if fields[0] == ")" {
			block = ""
			continue
		}
		kind := block
		if kind == "" {
			kind, fields = fields[0], fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				block = kind
				continue
			}
		}
		switch kind {
		case "require":
			if len(fields) == 2 && validModuleChoice(fields[0], fields[1]) {
				required[fields[0]] = moduleChoice{fields[0], fields[1]}
			}
		case "replace":
			arrow := 0
			for i, field := range fields {
				if field == "=>" {
					arrow = i
				}
			}
			if arrow == 0 {
				return nil
			}
			key := strings.Join(fields[:arrow], "@")
			replaced[key] = moduleChoice{}
			if target := fields[arrow+1:]; len(target) == 2 && validModuleChoice(target[0], target[1]) {
				replaced[key] = moduleChoice{target[0], target[1]}
			}
		}
	}
	for name, choice := range required {
		if other, ok := replaced[name+"@"+choice.version]; ok {
			required[name] = other
		} else if other, ok := replaced[name]; ok {
			required[name] = other
		}
	}
	return required
}

func validModuleChoice(name, version string) bool {
	return canonicalModulePath(name) && !strings.Contains(name, "..") && !strings.Contains(name, "@") && moduleVersion.MatchString(version)
}

func moduleCacheFolder() string {
	cache := os.Getenv("GOMODCACHE")
	if cache == "" {
		gopath := filepath.SplitList(build.Default.GOPATH)
		if len(gopath) == 0 || gopath[0] == "" {
			return ""
		}
		cache = filepath.Join(gopath[0], "pkg", "mod")
	}
	if !filepath.IsAbs(cache) {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(cache)
	if err != nil {
		return ""
	}
	return resolved
}

// escapeModulePath is the module cache's spelling: "!a" stands for "A".
func escapeModulePath(name string) string {
	var out strings.Builder
	for _, r := range name {
		if unicode.IsUpper(r) {
			out.WriteByte('!')
			r = unicode.ToLower(r)
		}
		out.WriteRune(r)
	}
	return out.String()
}

// vendorFolder is root/vendor when Go itself would build from it.
func vendorFolder(root string) string {
	dir := filepath.Join(root, "vendor")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return ""
	}
	if list, err := os.Lstat(filepath.Join(dir, "modules.txt")); err != nil || !list.Mode().IsRegular() {
		return ""
	}
	return dir
}

func longestFirst(folders map[string]string) []string {
	names := make([]string, 0, len(folders))
	for name := range folders {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names
}
