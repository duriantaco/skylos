package symbols

import (
	"os"
	"path/filepath"
	"testing"
)

const libSource = `package lib

type Box struct{ n int }

func Used() *Box { return &Box{} }
func Spare() int { return 1 }
func (b *Box) Size() int { return b.n }
func (b *Box) Spare() int { return b.n }
`

func programFiles(module string) map[string]string {
	return map[string]string{
		"go.mod":     "module " + module + "\n\ngo 1.22\n",
		"main.go":    "package main\n\nimport \"" + module + "/lib\"\n\nfunc main() { println(lib.Used().Size()) }\n",
		"lib/lib.go": libSource,
	}
}

func assertSpare(t *testing.T, defs map[string]Def, reported bool) {
	t.Helper()
	for _, name := range []string{"lib.Spare", "lib.Box.Spare"} {
		if d := defs[name]; unused(d) != reported {
			t.Errorf("%s: want reported=%v, got %+v", name, reported, d)
		}
	}
	for _, name := range []string{"lib.Used", "lib.Box.Size"} {
		if d := defs[name]; unused(d) {
			t.Errorf("%s is used: %+v", name, d)
		}
	}
}

func TestExportsOfAnApplicationsOwnPackages(t *testing.T) {
	for _, module := range []string{"github.com/acme/app", "gitlab.com/acme/app/v3", "app"} {
		t.Run(module, func(t *testing.T) { assertSpare(t, scanDefs(t, programFiles(module)), true) })
	}
}

func TestExportsThatOthersMayImport(t *testing.T) {
	const module = "github.com/acme/app"
	changes := map[string]map[string]string{
		"public beside internal": {"internal/x/x.go": "package x\n"},
		"module on its own domain": {
			"go.mod":  "module go.acme.dev/app\n\ngo 1.22\n",
			"main.go": "package main\n\nimport \"go.acme.dev/app/lib\"\n\nfunc main() { println(lib.Used().Size()) }\n",
		},
		"library at the root": {
			"main.go":         "package app\n\nfunc Run() {}\n",
			"cmd/app/main.go": "package main\n\nimport \"" + module + "/lib\"\n\nfunc main() { println(lib.Used().Size()) }\n",
		},
		"documented in a readme":       {"README.md": "```go\nimport \"" + module + "/lib\"\n```\n"},
		"shown in a readme":            {"README.md": "go get " + module + "\n\n```go\nbox := lib.Used()\n```\n"},
		"documented in a github guide": {".github/guide.md": "go get " + module + "/lib.\n"},
		"documented in a comment":      {"lib/doc.go": "// Package lib is used as\n//\n//\timport \"" + module + "/lib\"\npackage lib\n"},
		"documented by an example":     {"lib/example_test.go": "package lib_test\n\nimport \"" + module + "/lib\"\n\nfunc ExampleUsed() { lib.Used() }\n"},
		"only an example program uses it": {
			"main.go":               "package main\n\nfunc main() {}\n",
			"examples/demo/main.go": "package main\n\nimport \"" + module + "/lib\"\n\nfunc main() { println(lib.Used().Size()) }\n",
		},
		"no program uses it": {
			"main.go":     "package main\n\nfunc main() {}\n",
			"use/use.go":  "package use\n\nimport \"" + module + "/lib\"\n\nfunc Call() int { return lib.Used().Size() }\n",
			"lib/more.go": "package lib\n",
		},
		"used by a nested module": {
			"tools/go.mod":  "module " + module + "/tools\n\ngo 1.22\n",
			"tools/main.go": "package main\n\nimport \"" + module + "/lib\"\n\nfunc main() { println(lib.Spare() + lib.Used().Spare()) }\n",
		},
	}
	for label, changed := range changes {
		t.Run(label, func(t *testing.T) {
			files := programFiles(module)
			for name, source := range changed {
				files[name] = source
			}
			assertSpare(t, scanDefs(t, files), false)
		})
	}
}

func TestPackagesUnderPkgStayPublic(t *testing.T) {
	scan := func(module string) map[string]Def {
		return scanDefs(t, map[string]string{
			"go.mod":         "module " + module + "\n\ngo 1.22\n",
			"main.go":        "package main\n\nimport (\n\t\"" + module + "/lib\"\n\t\"" + module + "/pkg/kit\"\n)\n\nfunc main() { println(lib.Used().Size() + kit.Used()) }\n",
			"lib/lib.go":     libSource,
			"pkg/kit/kit.go": "package kit\n\nfunc Used() int { return 1 }\nfunc Spare() int { return 1 }\n",
		})
	}
	defs := scan("github.com/acme/app")
	assertSpare(t, defs, true)
	if d := defs["pkg/kit.Spare"]; unused(d) {
		t.Errorf("pkg/ holds what others may use: %+v", d)
	}
	if d := scan("app")["pkg/kit.Spare"]; !unused(d) {
		t.Errorf("no other repository can import this module: %+v", d)
	}
}

func TestModuleNamedBySiblingInItsRepository(t *testing.T) {
	sibling := map[string]struct {
		file, text string
		reported   bool
	}{
		"requires it":      {"worker/go.mod", "module worker\n\ngo 1.22\n\nrequire backend v0.0.0\n\nreplace backend => ../backend\n", false},
		"workspace":        {"go.work", "go 1.22\n\nuse (\n\t./backend\n\t./worker\n)\n", false},
		"unrelated module": {"worker/go.mod", "module worker\n\ngo 1.22\n\nrequire backend2 v0.0.0\n", true},
	}
	for label, test := range sibling {
		t.Run(label, func(t *testing.T) {
			top := t.TempDir()
			if err := os.Mkdir(filepath.Join(top, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, top, test.file, test.text)
			for name, source := range programFiles("backend") {
				writeTestFile(t, top, "backend/"+name, source)
			}
			result, err := Extract(filepath.Join(top, "backend"))
			if err != nil {
				t.Fatal(err)
			}
			defs := map[string]Def{}
			for _, def := range result.Defs {
				defs[def.Name] = def
			}
			assertSpare(t, defs, test.reported)
		})
	}
}

func TestDocumentsOfAnApplication(t *testing.T) {
	for _, text := range []string{
		"go get " + "github.com/acme/app\n",
		"The lib.Used call is internal.\n",
		"```go\nfmt.Println(lib.size)\n```\n",
		"```yaml\nname: lib.Used\n```\n",
	} {
		files := programFiles("github.com/acme/app")
		files["README.md"] = text
		assertSpare(t, scanDefs(t, files), true)
	}
}
