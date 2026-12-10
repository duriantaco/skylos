package symbols

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVTADeadInterfaceMethodAndLiveDispatch(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/vtaapp\n\ngo 1.22\n",
		"main.go": `package main

type Executor interface {
	Execute() int
}

type liveExec struct{}
func (*liveExec) Execute() int { return 1 }

type deadExec struct{}
func (*deadExec) Execute() int { return 2 }

func makeExec() Executor { return &liveExec{} }

func main() {
	// deadExec is allocated, never converted to Executor
	d := &deadExec{}
	_ = d
	ex := makeExec()
	_ = ex.Execute()
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	res, err := Extract(dir)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	byName := map[string]Def{}
	for _, d := range res.Defs {
		byName[d.Name] = d
	}
	if got := byName["liveExec.Execute"]; got.Reachability != "reachable" {
		t.Fatalf("expected liveExec.Execute reachable, got %+v", got)
	}
	if got := byName["deadExec.Execute"]; got.Reachability != "unreachable" || got.IsExported {
		t.Fatalf("expected deadExec.Execute unreachable and non-exported, got %+v", got)
	}
}

func TestVTASCAReachabilityLocalReplace(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module example.com/app

go 1.22

require example.com/vulnpkg v0.1.0

replace example.com/vulnpkg => ./deps/vulnpkg
`,
		"deps/vulnpkg/go.mod": "module example.com/vulnpkg\n\ngo 1.22\n",
		"deps/vulnpkg/vuln.go": `package vulnpkg

func BadFunc(s string) string { return s }
func SafeFunc(s string) string { return s }
`,
		"main.go": `package main

import "example.com/vulnpkg"

type runner interface {
	run(string) string
}

type badRunner struct{}
func (badRunner) run(s string) string { return vulnpkg.BadFunc(s) }

type safeRunner struct{}
func (safeRunner) run(s string) string { return vulnpkg.SafeFunc(s) }

func deadHelper() string {
	return vulnpkg.BadFunc("never")
}

func main() {
	var r runner = safeRunner{}
	_ = r.run("ok")
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := AnalyzeSCAReachability(dir, []SCATarget{
		{Package: "example.com/vulnpkg", Symbols: []string{"BadFunc"}},
		{Package: "example.com/vulnpkg", Symbols: []string{"SafeFunc"}},
	})
	if err != nil {
		t.Fatalf("AnalyzeSCAReachability failed: %v", err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 results, got %+v", rep)
	}
	if rep.Results[0].Tier != "unreachable" {
		t.Fatalf("expected BadFunc unreachable under VTA (dead impl + deadHelper), got %+v", rep.Results[0])
	}
	if rep.Results[1].Tier != "used" {
		t.Fatalf("expected SafeFunc used under VTA, got %+v", rep.Results[1])
	}
}

func TestVTAStoredInterfaceMethodExpression(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "go.mod", "module example.com/app\n\ngo 1.22\n")
	writeTestFile(t, dir, "main.go", `package main
type Reader interface { Read() int }
type Item struct{}
func (Item) Read() int { return 7 }
func main() {
	var r Reader = Item{}
	read := Reader.Read
	println(read(r))
}
`)
	report, err := AnalyzeSCAReachability(dir, []SCATarget{
		{Package: "example.com/app", Symbols: []string{"Item.Read"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Complete || report.Results[0].Tier != "used" {
		t.Fatalf("stored method expression must reach the concrete receiver: %+v", report)
	}
}

func TestSCAMissingDependencyPackageNameIsInconclusive(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	lib := filepath.Join(root, "lib")
	writeTestFile(t, app, "go.mod", "module example.com/app\n\ngo 1.22\nrequire example.com/library v0.1.0\nreplace example.com/library => ../lib\n")
	writeTestFile(t, app, "main.go", `package main
import "example.com/library"
func main() { println(declared.Read()) }
`)
	writeTestFile(t, lib, "go.mod", "module example.com/library\n\ngo 1.22\n")
	writeTestFile(t, lib, "lib.go", "package declared\nfunc Read() int { return 7 }\n")
	report, err := AnalyzeSCAReachability(app, []SCATarget{
		{Package: "example.com/library", Symbols: []string{"Read"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete || report.Results[0].Verdict != "inconclusive" {
		t.Fatalf("unresolved import names cannot prove unreachability: %+v", report)
	}
}

func TestSCADispatchBudgetDoesNotProveUnreachability(t *testing.T) {
	for _, stages := range []int{3, 12} {
		t.Run(fmt.Sprint(stages), func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, dir, "go.mod", "module example.com/app\n\ngo 1.22\nrequire example.com/library v0.1.0\nreplace example.com/library => ./lib\n")
			writeTestFile(t, dir, "lib/go.mod", "module example.com/library\n\ngo 1.22\n")
			writeTestFile(t, dir, "lib/lib.go", "package library\nfunc Dispatch() int { return Read() }\nfunc Read() int { return 7 }\n")
			var source strings.Builder
			fmt.Fprintln(&source, "package main\nimport \"example.com/library\"\ntype step interface { next() step }")
			for i := 0; i < stages; i++ {
				fmt.Fprintf(&source, "type stage%d struct{}\n", i)
				if i+1 < stages {
					fmt.Fprintf(&source, "func (stage%d) next() step { return stage%d{} }\n", i, i+1)
				} else {
					fmt.Fprintf(&source, "func (stage%d) next() step { println(library.Dispatch()); return nil }\n", i)
				}
			}
			fmt.Fprintln(&source, "func main() {\n var s0 step = stage0{}")
			for i := 1; i < stages; i++ {
				fmt.Fprintf(&source, "s%d := s%d.next()\n", i, i-1)
			}
			fmt.Fprintf(&source, "s%d.next()\n}\n", stages-1)
			writeTestFile(t, dir, "main.go", source.String())
			report, err := AnalyzeSCAReachability(dir, []SCATarget{
				{Package: "example.com/library", Symbols: []string{"Read"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			wantComplete, want := stages == 3, "inconclusive"
			if wantComplete {
				want = "reachable"
			}
			if report.Complete != wantComplete || report.Results[0].Verdict != want {
				t.Fatalf("want complete=%t, verdict=%s, got %+v", wantComplete, want, report)
			}
		})
	}
}

func TestVTAInternalExportsRemainAvailableToOtherModules(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "go.mod", "module example.com/app\n\ngo 1.22\n")
	writeTestFile(t, dir, "internal/worker/worker.go", `package worker
type Worker interface { Work() int }
type Item struct {}
func (Item) Work() int { return 1 }
`)
	result, err := Extract(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, def := range result.Defs {
		if def.Name != "internal/worker.Item.Work" {
			continue
		}
		if !def.IsExported || def.Reachability != "reachable" {
			t.Fatalf("qualified external Go modules may call this method: %+v", def)
		}
		return
	}
	t.Fatal("expected exported method in symbol result")
}
