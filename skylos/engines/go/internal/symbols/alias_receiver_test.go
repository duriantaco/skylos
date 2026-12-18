package symbols

import (
	"fmt"
	"go/token"
	"go/types"
	"testing"
	"time"
)

func TestMethodsDeclaredOnAnAlias(t *testing.T) {
	for label, source := range map[string]string{
		"alias":            "type Profile = Config\n\nfunc (p Profile) Key() string { return p.Name }\nfunc (p Profile) Idle() {}\n",
		"pointer to alias": "type Profile = Config\n\nfunc (p *Profile) Key() string { return p.Name }\nfunc (p *Profile) Idle() {}\n",
		"alias of pointer": "type Profile = *Config\n\nfunc (p Profile) Key() string { return p.Name }\nfunc (p Profile) Idle() {}\n",
		"alias of alias":   "type Other = Config\n\ntype Profile = Other\n\nfunc (p Profile) Key() string { return p.Name }\nfunc (p Profile) Idle() {}\n",
	} {
		for how, use := range map[string]string{
			"direct":          "c := config.New(); fmt.Println(c.Key())",
			"method value":    "c := config.New(); key := c.Key; fmt.Println(key())",
			"through a map":   "m := map[string]*config.Config{\"a\": config.New()}; fmt.Println(m[\"a\"].Key())",
			"interface":       "var k keyed = config.New(); fmt.Println(k.Key())",
			"unresolved call": "c := config.New(); fmt.Println(c.Key(), os.ErrNotExist.Error())",
		} {
			for importing, extra := range map[string]string{"complete": "", "missing module": "\n\t_ \"example.invalid/tool\""} {
				idle := "unreachable"
				if how == "interface" && extra != "" {
					// A value made an interface beside unknown code keeps its methods.
					idle = "reachable"
				}
				t.Run(label+"/"+how+"/"+importing, func(t *testing.T) {
					expectStates(t, map[string]string{
						"go.mod":                    "module github.com/acme/app\n\ngo 1.22\n",
						"internal/config/config.go": "package config\n\ntype Config struct{ Name string }\n\nfunc New() *Config { return &Config{} }\n\n" + source,
						"main.go":                   "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n" + extra + "\n\t\"github.com/acme/app/internal/config\"\n)\n\ntype keyed interface{ Key() string }\n\nvar _ = os.Args\n\nfunc main() { " + use + " }\n",
					}, map[string]string{
						"internal/config.Profile.Key":  "reachable",
						"internal/config.Profile.Idle": idle,
					})
				})
			}
		}
	}
}

// Go before 1.27 may leave the alias out of the receiver's type, depending on
// the version in go.mod, and then only the package scope still knows it.
func TestMethodNameWithAndWithoutAliasTypes(t *testing.T) {
	pkg := types.NewPackage("example.invalid/config", "config")
	config := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "Config", nil), types.NewStruct(nil, nil), nil)
	pkg.Scope().Insert(config.Obj())
	pkg.Scope().Insert(types.NewTypeName(token.NoPos, pkg, "Profile", config))
	listed := types.NewTypeName(token.NoPos, pkg, "Pointer", nil)
	pointer := types.NewAlias(listed, types.NewPointer(config))
	pkg.Scope().Insert(listed)
	names := newDeclaredNames([]Def{{Name: "config.Profile.Key"}, {Name: "config.Pointer.Save"}, {Name: "config.Config.Load"}})
	for name, want := range map[string]string{
		"Key": "config.Profile.Key", "Save": "config.Pointer.Save", "Load": "config.Config.Load", "Gone": "",
	} {
		for label, receiver := range map[string]types.Type{"value": config, "pointer": types.NewPointer(config), "alias": pointer} {
			recv := types.NewVar(token.NoPos, pkg, "c", receiver)
			fn := types.NewFunc(token.NoPos, pkg, name, types.NewSignatureType(recv, nil, nil, nil, nil, false))
			if got := methodName(fn, "config", names); got != want {
				t.Errorf("%s of %s receiver = %q, want %q", name, label, got, want)
			}
		}
	}
}

// A test helper's methods are not among the names, so each call looks for an
// alias. Reading the whole package every time took minutes on large test files.
func TestManyCallsOnAMethodWithoutAName(t *testing.T) {
	pkg := types.NewPackage("example.invalid/lib", "lib")
	suite := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "suite", nil), types.NewStruct(nil, nil), nil)
	pkg.Scope().Insert(suite.Obj())
	for i := range 20_000 {
		pkg.Scope().Insert(types.NewFunc(token.NoPos, pkg, fmt.Sprint("Test", i), types.NewSignatureType(nil, nil, nil, nil, nil, false)))
	}
	equal := types.NewFunc(token.NoPos, pkg, "Equal", types.NewSignatureType(types.NewVar(token.NoPos, pkg, "s", suite), nil, nil, nil, nil, false))
	names := newDeclaredNames(nil)
	started := time.Now()
	for range 20_000 {
		if name := methodName(equal, "lib", names); name != "" {
			t.Fatal(name)
		}
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("20000 calls took %v", took)
	}
}
