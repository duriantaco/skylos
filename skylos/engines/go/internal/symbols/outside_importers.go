package symbols

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxRepositoryDepth   = 16
	maxRepositoryFolders = 50_000
)

// importedBesideRoot reports whether the repository around the scanned folder
// has another module that names this one in its go.mod or go.work. A repository
// too large to search counts as having one.
func importedBesideRoot(root, modulePath string) bool {
	scanned, err := filepath.EvalSymlinks(root)
	if err != nil {
		return true
	}
	if scanned, err = filepath.Abs(scanned); err != nil {
		return true
	}
	top := repositoryTop(scanned)
	if top == "" || top == scanned {
		return false
	}
	found, folders := false, 0
	_ = filepath.WalkDir(top, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			folders++
			if folders > maxRepositoryFolders {
				found = true
				return fs.SkipAll
			}
			if path == scanned || path != top && (entry.Name() == ".git" || entry.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if name := entry.Name(); (name != "go.mod" && name != "go.work") || !entry.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || namesModule(string(data), modulePath, filepath.Dir(path), scanned) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func repositoryTop(dir string) string {
	for range maxRepositoryDepth {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
	return ""
}

func namesModule(text, modulePath, dir, scanned string) bool {
	for _, word := range strings.Fields(text) {
		word = strings.Trim(word, `"`+"`()")
		if word == modulePath {
			return true
		}
		if strings.HasPrefix(word, "./") || strings.HasPrefix(word, "../") {
			if filepath.Join(dir, word) == scanned {
				return true
			}
		}
	}
	return false
}
