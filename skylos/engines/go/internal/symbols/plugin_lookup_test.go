package symbols

import "testing"

func TestPluginLookupKeepsNamedMainPackageSymbols(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/demo\n\ngo 1.22\n")
	writeTestFile(t, root, "host/host.go", `package host

import "plugin"

func Load(path string) (plugin.Symbol, error) {
	loaded, err := plugin.Open(path)
	if err != nil {
		return nil, err
	}
	if _, err := loaded.Lookup("Settings"); err != nil {
		return nil, err
	}
	if _, err := loaded.Lookup("describe"); err != nil {
		return nil, err
	}
	return loaded.Lookup("Describe")
}
`)
	writeTestFile(t, root, "registry/registry.go", `package registry

type Table struct{ entries map[string]string }

func (t Table) Lookup(name string) string { return t.entries[name] }

func Default(t Table) string { return t.Lookup("Orphan") }
`)
	writeTestFile(t, root, "plugins/greeter/main.go", `package main

var Settings = map[string]string{}

var Unlisted = 1

type Greeter struct{}

func (Greeter) Describe() string { return "method" }

func Describe() string { return "greeter" }

func describe() string { return "lowercase is never a plugin symbol" }

func Orphan() string { return "named only by an unrelated Lookup" }

func Unnamed() string { return "no lookup names it" }

func main() {}
`)
	result, err := Extract(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"plugins/greeter.Describe":         true,
		"plugins/greeter.Settings":         true,
		"plugins/greeter.describe":         false,
		"plugins/greeter.Orphan":           false,
		"plugins/greeter.Unnamed":          false,
		"plugins/greeter.Unlisted":         false,
		"plugins/greeter.Greeter.Describe": false,
	}
	for name, exported := range want {
		found := false
		for _, def := range result.Defs {
			if def.Name != name {
				continue
			}
			found = true
			if def.IsExported != exported {
				t.Errorf("%s exported = %v, want %v", name, def.IsExported, exported)
			}
		}
		if !found {
			t.Errorf("missing definition %s", name)
		}
	}
}

func TestMainPackageWithoutMain(t *testing.T) {
	plugin := `package main

import "reflect"

type greeter struct{}

func (greeter) Greet() string { return helper() }
func (greeter) spare()        {}

var Plugin greeter
var kind = reflect.TypeOf(0)

func New() int { return 1 }
func helper() string { return "" }
func stale() {}
`
	expectStates(t, map[string]string{"plugins/greet/greet.go": plugin}, map[string]string{
		"plugins/greet.New": "reachable", "plugins/greet.greeter.Greet": "reachable", "plugins/greet.helper": "reachable",
		"plugins/greet.stale": "unreachable", "plugins/greet.greeter.spare": "unreachable",
	})
	expectStates(t, map[string]string{"plugins/greet/greet.go": plugin, "plugins/greet/main.go": "package main\n\nfunc main() {}\n"}, map[string]string{
		"plugins/greet.New": "unreachable", "plugins/greet.greeter.Greet": "unreachable", "plugins/greet.helper": "unreachable",
	})
}

func TestFunctionsNamedLikeStandardMethods(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "reflect"

type file struct{}

func (file) Close() error { return nil }

type other struct{}

func (other) Close() error { return nil }

func Close() {}
func Open() file { return file{} }

func main() { var v any = Open(); _ = reflect.TypeOf(v) }
`}, map[string]string{"file.Close": "reachable", "other.Close": "unreachable", "Close": "unreachable"})
}
