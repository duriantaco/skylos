package symbols

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func expectStates(t *testing.T, files map[string]string, want map[string]string) {
	t.Helper()
	if files["go.mod"] == "" {
		files["go.mod"] = "module github.com/acme/app\n\ngo 1.22\n"
	}
	defs := scanDefs(t, files)
	for name, state := range want {
		if got := defs[name]; got.Name == "" || got.Reachability != state {
			t.Errorf("%s = %q, want %q (%+v)", name, got.Reachability, state, got)
		}
	}
}

// otherPlatform is a GOOS whose files this machine never builds.
func otherPlatform() string {
	if runtime.GOOS == "windows" {
		return "linux"
	}
	return "windows"
}

func TestUsesThroughPackagesThatAreNotOnDisk(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

type store struct{ path string }

func (s *store) open()  { s.check() }
func (s *store) check() {}
func (s *store) stale() { s.staleToo() }
func (s *store) staleToo() {}

type cache struct{}

func (cache) open() {}

func main() {
	s := missing.Wrap(&store{})
	s.open()
	missing.Each(func() { inClosure() })
	missing.Table["x"] = inTable
	value := missing.Value{Hook: inField}
	value.Run()
}

func inClosure() {}
func inTable()   {}
func inField()   {}
func stale()     { staleToo() }
func staleToo()  { stale() }
`}, map[string]string{
		"main": "reachable", "inClosure": "reachable", "inTable": "reachable", "inField": "reachable",
		"store.open": "reachable", "store.check": "reachable",
		// An unresolved call may mean either method.
		"cache.open": "reachable",
		"stale":      "unreachable", "staleToo": "unreachable",
		"store.stale": "unreachable", "store.staleToo": "unreachable",
	})
}

func TestPrivateMethodRequiredByAnInterface(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

type shape interface{ area() int }
type square struct{ n int }

func (s square) area() int { return missing.Square(s.n) }
func (s square) side() int { return s.n }

func main() { missing.Draw(shape(square{2})) }
`}, map[string]string{"square.area": "reachable", "square.side": "unreachable"})
}

func TestFilesForOtherPlatforms(t *testing.T) {
	other := otherPlatform()
	expectStates(t, map[string]string{
		"main.go":                     "package main\n\nfunc main() { start() }\n\nfunc shared() {}\nfunc onlyOther() {}\nfunc stale() {}\n",
		"run_" + other + ".go":        "package main\n\nimport \"syscall\"\n\ntype job struct{}\n\nfunc (j *job) wait() { j.table() }\nfunc (j *job) table() {}\nfunc (j *job) stale() {}\n\ntype task struct{}\n\nfunc (t *task) wait() {}\nfunc (t *task) stale() {}\n\nfunc start() { shared(); onlyOther(); syscall.OnlyThere(); new(job).wait() }\n\nfunc staleThere() {}\n",
		"run_" + runtime.GOOS + ".go": "package main\n\nfunc start() { shared() }\n",
	}, map[string]string{
		"start": "reachable", "shared": "reachable", "onlyOther": "reachable", "stale": "unreachable",
		"job.wait": "reachable", "job.table": "reachable", "job.stale": "unreachable",
		"task.wait": "unreachable", "task.stale": "unreachable", "staleThere": "unreachable",
	})
}

func TestTypeUsedThroughAnInterfaceOnAnotherPlatform(t *testing.T) {
	expectStates(t, map[string]string{
		"main.go": `package main

import "fmt"

type store interface{ load() string }

type memory struct{}

func (memory) load() string   { return "" }
func (memory) String() string { return "" }
func (memory) stale()         {}

func main() { fmt.Println(open().load()) }
`,
		"open_" + otherPlatform() + ".go": "package main\n\nfunc open() store { return memory{} }\n",
		"open_" + runtime.GOOS + ".go":    "package main\n\ntype disk struct{}\n\nfunc (disk) load() string { return \"\" }\n\nfunc open() store { return disk{} }\n",
	}, map[string]string{
		"memory.load": "reachable", "memory.String": "reachable", "disk.load": "reachable", "memory.stale": "unreachable",
	})
}

func TestFunctionNamedLikeABuiltin(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

func main() { missing.Use(new(1), min(2)) }

func new(n int) int { return n }
func min(n int) int { return n }
func max(n int) int { return n }
func _()            {}
`}, map[string]string{"new": "reachable", "min": "reachable", "max": "unreachable"})
}

// moduleCache writes dependencies the way the go command stores them.
func moduleCache(t *testing.T, files map[string]string) {
	t.Helper()
	cache := t.TempDir()
	for name, source := range files {
		writeTestFile(t, cache, name, source)
	}
	t.Setenv("GOMODCACHE", cache)
}

const usesRouter = `package main

import "github.com/Acme/router"

type api struct{}

func (api) Serve()     {}
func (api) Unused()    {}
func (api) unusedToo() {}

type other struct{}

func (other) Serve() {}

func main() { router.Run(api{}); helper() }

func helper() {}
func stale()  { helper() }
`

func TestDependenciesFromTheModuleCache(t *testing.T) {
	moduleCache(t, map[string]string{
		"github.com/!acme/router@v1.2.0/router.go":  "package router\n\nimport \"github.com/acme/deep/v2/types\"\n\nfunc Run(h types.Handler) {}\n",
		"github.com/acme/deep/v2@v2.0.1/types/t.go": "package types\n\ntype Handler interface{ Serve() }\n",
		"github.com/!acme/router@v1.1.0/router.go":  "package router\n\nthis is not go\n",
	})
	expectStates(t, map[string]string{
		"go.mod":  "module github.com/acme/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/Acme/router v1.2.0\n\tgithub.com/acme/deep/v2 v2.0.1 // indirect\n)\n",
		"main.go": usesRouter,
	}, map[string]string{
		"api.Serve": "reachable", "api.unusedToo": "unreachable",
		// A third-party package may look up exported methods by name.
		"api.Unused":  "reachable",
		"other.Serve": "unreachable", "helper": "reachable", "stale": "unreachable",
	})
}

func TestReplacedDependencyVersion(t *testing.T) {
	moduleCache(t, map[string]string{
		"github.com/fork/router@v0.9.0/router.go":  "package router\n\ntype Handler interface{ Serve() }\n\nfunc Run(h Handler) {}\n",
		"github.com/!acme/router@v1.2.0/router.go": "package router\n\nfunc Other() {}\n",
	})
	for _, left := range []string{"github.com/Acme/router", "github.com/Acme/router v1.2.0"} {
		expectStates(t, map[string]string{
			"go.mod":  "module github.com/acme/app\n\ngo 1.22\n\nrequire github.com/Acme/router v1.2.0\n\nreplace " + left + " => github.com/fork/router v0.9.0\n",
			"main.go": usesRouter,
		}, map[string]string{"api.Serve": "reachable", "other.Serve": "unreachable", "stale": "unreachable"})
	}
}

func TestVendoredDependency(t *testing.T) {
	moduleCache(t, map[string]string{})
	expectStates(t, map[string]string{
		"go.mod":             "module github.com/acme/app\n\ngo 1.22\n\nrequire github.com/Acme/router v1.2.0\n",
		"main.go":            usesRouter,
		"vendor/modules.txt": "# github.com/Acme/router v1.2.0\n",
		"vendor/github.com/Acme/router/router.go": "package router\n\ntype Handler interface{ Serve() }\n\nfunc Run(h Handler) {}\n",
	}, map[string]string{"api.Serve": "reachable", "other.Serve": "unreachable", "stale": "unreachable"})
}

func TestDependencyWithGapsProvesNothingAboutMethods(t *testing.T) {
	moduleCache(t, map[string]string{
		"github.com/!acme/router@v1.2.0/router.go": "package router\n\nimport \"github.com/acme/absent\"\n\nfunc Run(h absent.Handler) {}\n",
	})
	expectStates(t, map[string]string{
		"go.mod":  "module github.com/acme/app\n\ngo 1.22\n\nrequire github.com/Acme/router v1.2.0\n",
		"main.go": usesRouter,
	}, map[string]string{"api.Serve": "reachable", "api.Unused": "reachable", "helper": "reachable", "stale": "unreachable"})
}

func TestModuleFoldersStayInsideTheCache(t *testing.T) {
	base := t.TempDir()
	cache := filepath.Join(base, "cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, base, "secret@v1.0.0/a.go", "package secret\n")
	writeTestFile(t, base, "outside/a.go", "package outside\n")
	writeTestFile(t, base, "cache/example.com/m@v1.0.0/m.go", "package m\n")
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(cache, "example.com/m@v1.0.0/link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	t.Setenv("GOMODCACHE", cache)
	writeTestFile(t, base, "app/go.mod", strings.Join([]string{
		"module example.com/app", "go 1.22", "require (",
		"../secret v1.0.0", "example.com/../../secret v1.0.0", "example.com/m v1.0.0",
		"example.com/x v1.0.0/../../../secret@v1.0.0", ")",
	}, "\n"))
	ensureHostBuildContext()
	imp := newDependencyImporter(filepath.Join(base, "app"), []string{filepath.Join(base, "app")}, nil, nil)
	if len(imp.folders) != 1 || imp.folder("example.com/m") == "" {
		t.Fatalf("folders = %v", imp.folders)
	}
	for _, name := range []string{"example.com/m/link", "example.com/m/../../../outside", "example.com/m@v1.0.0", "../secret"} {
		if dir := imp.folder(name); dir != "" {
			t.Errorf("%s resolved to %s", name, dir)
		}
	}
}

func TestFunctionsCalledByTools(t *testing.T) {
	expectStates(t, map[string]string{"internal/parse/fuzz.go": `//go:build gofuzz

package parse

func Fuzz(data []byte) int       { return check(data) }
func FuzzHeader(data []byte) int { return 0 }
func FuzzName(name string) int   { return 0 }
func check(data []byte) int      { return len(data) }
`}, map[string]string{
		"internal/parse.Fuzz": "reachable", "internal/parse.FuzzHeader": "reachable",
		"internal/parse.check": "reachable", "internal/parse.FuzzName": "unreachable",
	})
}

func TestUnknownSelectorMultipleResults(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

type source struct{ remote missing.Client }
type pair struct{}
type single struct{}
type sink struct{}

func (pair) Fetch() (a, b int) { return }
func (single) Fetch() int { return 1 }
func (*sink) Fetch() {}

func main() {
	var src source
	a, b := src.remote.Fetch()
	_, _ = (src.remote.Fetch)()
	_, _ = a, b
}
`, "internal/store/store.go": `package store

type Record struct{}

func (Record) Fetch() {}
`}, map[string]string{
		"pair.Fetch": "reachable", "single.Fetch": "unreachable", "sink.Fetch": "unreachable",
		"internal/store.Record.Fetch": "unreachable",
	})
}

func TestUnknownSelectorOtherUsesStillCount(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

type sink struct{}

func (sink) Fetch() {}
func (sink) Flush() {}
func (sink) Send() {}

func main() {
	src := missing.New()
	_, _ = src.Fetch()
	src.Fetch()
	_, _ = src.Flush()
	_ = src.Flush
	_, _ = src.Send()
	sink{}.Send()
}
`}, map[string]string{
		"sink.Fetch": "reachable", "sink.Flush": "reachable", "sink.Send": "reachable",
	})
}
