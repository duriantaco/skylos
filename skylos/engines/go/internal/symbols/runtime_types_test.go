package symbols

import (
	"strings"
	"testing"
)

// Every program here imports reflect, so only the conversion rule can tell
// which methods are unused.
const methodTypes = `package main

import (
	"fmt"
	"reflect"
)

type named interface{ Name() string }

type user struct{ inner part }

func (user) Name() string { return "" }
func (user) Spare() int   { return 1 }

type part struct{}

func (part) String() string { return "" }
func (*part) Other() other  { return other{} }

type other struct{}

func (other) Deep() {}

type plain struct{}

func (plain) Used() plain { return plain{} }
func (plain) Idle()       {}

var kept = reflect.TypeOf(0)

func show(n named)           { fmt.Println(n.Name()) }
func many(prefix int, n ...named) {}
func list() []named          { return nil }
func pass[T any](value T) T  { return value }
func two() (user, error)     { return user{}, nil }

type holder struct {
	n     named
	table map[named]named
	ch    chan named
	f     func(named)
}
`

func TestMethodsOfConvertedTypes(t *testing.T) {
	converted := map[string]string{
		"argument":             "show(user{})",
		"pointer argument":     "show(&user{})",
		"variadic argument":    "many(1, nil, user{})",
		"call through a field": "holder{}.f(user{})",
		"conversion":           "_ = named(user{}).Name",
		"variable":             "var n named = user{}; n.Name()",
		"assignment":           "var n named; n = user{}; n.Name()",
		"redeclared variable":  "n, a := named(nil), 1; n, b := user{}, 2; n.Name(); _, _ = a, b",
		"results of a call":    "var n named; var err error; n, err = two(); n.Name(); _ = err",
		"result":               "_ = func() named { return user{} }",
		"several results":      "_ = func() (any, error) { return two() }",
		"field by name":        "_ = holder{n: user{}}",
		"field by position":    "_ = holder{user{}, nil, nil, nil}",
		"field assignment":     "var h holder; h.n = user{}",
		"slice element":        "_ = []named{user{}}",
		"indexed element":      "_ = [...]any{3: user{}}",
		"appended element":     "_ = append(list(), user{})",
		"map value":            "_ = map[string]named{\"a\": user{}}",
		"map key":              "_ = map[any]int{user{}: 1}",
		"map lookup":           "_ = holder{}.table[user{}]",
		"deleted key":          "delete(holder{}.table, named(user{}))",
		"sent value":           "holder{}.ch <- user{}",
		"panic":                "panic(user{})",
		"loop variable":        "var n any; for _, n = range []user{{}} { fmt.Println(n) }",
		"type argument":        "_ = pass(user{})",
		"given type argument":  "_ = pass[*user]",
		"inside a container":   "fmt.Println(map[string][]*user{})",
		"result of a function": "fmt.Println(func() user { return user{} })",
		"closure":              "func() { show(user{}) }()",
		"goroutine":            "go show(user{})",
		"deferred":             "defer show(user{})",
		"anonymous struct":     "fmt.Println(struct{ u user }{})",
	}
	for label, body := range converted {
		t.Run(label, func(t *testing.T) {
			states := map[string]string{
				"user.Name": "reachable", "user.Spare": "reachable",
				// Reflection gets from a value to its fields and results.
				"part.String": "reachable", "part.Other": "reachable", "other.Deep": "reachable",
				"plain.Used": "unreachable", "plain.Idle": "unreachable",
			}
			expectStates(t, map[string]string{"main.go": methodTypes + "\nfunc main() { " + body + " }\n"}, states)
		})
	}
	plainUses := map[string]string{
		"called by name":       "user{}.Name()",
		"own variable":         "u := user{}; u.Name()",
		"blank assignment":     "_ = user{}; user{}.Name()",
		"interface assertion":  "user{}.Name() }\n\nvar _ named = user{}\n\nfunc init() {",
		"typed argument":       "func(u user) { u.Name() }(user{})",
		"typed container":      "for _, u := range []user{{}} { u.Name() }",
		"typed map":            "m := map[string]user{}; m[\"a\"].Name()",
		"converted when dead":  "user{}.Name() }\n\nfunc stale() { show(user{})",
		"container of the std": "sort.Slice([]int{1}, nil); slices.Reverse([]user{{}}); user{}.Name()",
	}
	for label, body := range plainUses {
		t.Run(label, func(t *testing.T) {
			source := methodTypes
			if strings.Contains(body, "slices.") {
				source = strings.Replace(source, "\"reflect\"\n", "\"reflect\"\n\t\"slices\"\n\t\"sort\"\n", 1)
			}
			expectStates(t, map[string]string{"main.go": source + "\nfunc main() { " + body + " }\n"}, map[string]string{
				"user.Name": "reachable", "user.Spare": "unreachable", "part.String": "unreachable", "other.Deep": "unreachable",
			})
		})
	}
}

func TestInternalTypeHandedToImporters(t *testing.T) {
	for label, public := range map[string]string{
		"result":          "func Open() *impl.Store { return &impl.Store{} }",
		"alias":           "type Store = impl.Store",
		"variable":        "var Default impl.Store",
		"field":           "type Box struct{ Store *impl.Store }",
		"embedded":        "type Box struct{ impl.Store }",
		"method result":   "type Box struct{}\n\nfunc (Box) Store() impl.Store { return impl.Store{} }",
		"callback":        "func Each(call func(impl.Store)) {}",
		"reflect, result": "var kind = reflect.TypeOf(0)\n\nfunc Open() *impl.Store { return &impl.Store{} }",
	} {
		t.Run(label, func(t *testing.T) {
			imports := "import \"github.com/acme/lib/internal/impl\"\n"
			if strings.Contains(public, "reflect.") {
				imports += "import \"reflect\"\n"
			}
			defs := scanDefs(t, map[string]string{
				"go.mod":                "module github.com/acme/lib\n\ngo 1.22\n",
				"lib.go":                "package lib\n\n" + imports + "\n" + public + "\n",
				"internal/impl/impl.go": "package impl\n\ntype Store struct{}\n\nfunc (*Store) Get() {}\n\ntype Other struct{}\n\nfunc (Other) Get() {}\n",
			})
			if d := defs["internal/impl.Store.Get"]; unused(d) {
				t.Errorf("importers of lib can call it: %+v", d)
			}
			if d := defs["internal/impl.Other.Get"]; !unused(d) {
				t.Errorf("nothing hands out Other: %+v", d)
			}
		})
	}
	for label, private := range map[string]string{
		"private function": "func open() *impl.Store { return &impl.Store{} }",
		"private field":    "type Box struct{ store *impl.Store }",
	} {
		t.Run(label, func(t *testing.T) {
			defs := scanDefs(t, map[string]string{
				"go.mod":                "module github.com/acme/lib\n\ngo 1.22\n",
				"lib.go":                "package lib\n\nimport \"github.com/acme/lib/internal/impl\"\n\n" + private + "\n",
				"internal/impl/impl.go": "package impl\n\ntype Store struct{}\n\nfunc (*Store) Get() {}\n",
			})
			if d := defs["internal/impl.Store.Get"]; !unused(d) {
				t.Errorf("importers cannot get a Store: %+v", d)
			}
		})
	}
}

func TestValuesHeldOutsideTheGraph(t *testing.T) {
	files := map[string]string{
		"go.mod":                  "module github.com/acme/app\n\ngo 1.22\n",
		"internal/store/store.go": "package store\n\ntype Store struct{}\n\nfunc Open() *Store { return &Store{} }\nfunc (*Store) Serve() {}\n\ntype Other struct{}\n\nfunc (Other) Serve() {}\n",
		"main.go":                 "package main\n\nfunc main() {}\n",
		"tools/go.mod":            "module github.com/acme/app/tools\n\ngo 1.22\n",
		"tools/main.go":           "package main\n\nimport (\n\t\"github.com/acme/app/internal/store\"\n\t\"github.com/vendor/run\"\n)\n\nfunc main() { run.It(store.Open()) }\n",
	}
	defs := scanDefs(t, files)
	if d := defs["internal/store.Store.Serve"]; unused(d) {
		t.Errorf("the nested module hands a Store to run: %+v", d)
	}
	if d := defs["internal/store.Other.Serve"]; !unused(d) {
		t.Errorf("no module gets an Other: %+v", d)
	}
}

func TestMissingPackageNamesKeepNothingElse(t *testing.T) {
	expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/missing"

type job struct{}

func (job) Run() {}

type worker struct{}

func (worker) Run()  {}
func (worker) Rest() {}

func New() job { return job{} }

func main() {
	missing.New()
	client := missing.Client()
	client.Run()
	worker{}.Run()
	_ = missing.Get[job](1)
}
`}, map[string]string{
		"New": "unreachable", "job.Run": "reachable", "worker.Run": "reachable", "worker.Rest": "unreachable",
	})
}

func TestLintRules(t *testing.T) {
	expectStates(t, map[string]string{"rules.go": `//go:build ruleguard

package main

import "github.com/quasilyte/go-ruleguard/dsl"

func noPrint(m dsl.Matcher) { m.Match("print($x)") }
func helper(m int)          {}
`}, map[string]string{"noPrint": "reachable", "helper": "unreachable"})
}

func TestValuesWhoseTypeGotLost(t *testing.T) {
	const source = `package main

import (
	"sort"

	"example.invalid/missing"
)

type sorter []missing.Item

func (s sorter) Len() int           { return len(s) }
func (s sorter) Less(i, j int) bool { return false }
func (s sorter) Swap(i, j int)      {}

type worker struct{}

func (worker) Run()  {}
func (worker) Idle() {}

var workers []worker

func pick[T any](key missing.Key, from []T) T { return from[0] }
`
	for label, body := range map[string]string{
		"conversion":      "sort.Sort(sorter(missing.Items()))",
		"through a local": "s := sorter(missing.Items()); sort.Sort(s)",
		"slice":           "s := sorter(nil)[missing.N:]; sort.Sort(s)",
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{"main.go": source + "\nfunc main() { " + body + " }\n"}, map[string]string{
				"sorter.Less": "reachable", "sorter.Swap": "reachable", "worker.Run": "unreachable",
			})
		})
	}
	for label, body := range map[string]string{
		"element":       "missing.Start(workers[missing.N])",
		"element local": "w := workers[missing.N]; var all []any; all = append(all, w)",
		"generic":       "w := pick(missing.K, workers); _ = []any{w}",
		"assertion":     "w := missing.Any().(worker); _ = []any{w}",
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{"main.go": source + "\nfunc main() { " + body + " }\n"}, map[string]string{
				"worker.Run": "reachable", "sorter.Less": "unreachable",
			})
		})
	}
}

func TestMageTargets(t *testing.T) {
	const targets = `package main

import "github.com/magefile/mage/mg"

type Docs mg.Namespace

func (Docs) Serve() { start() }
func (Docs) spare() {}
func Build()        {}
func start()        {}
func stale()        {}
`
	const script = "//go:build docs\n\npackage main\n\nfunc main() {}\n"
	want := map[string]string{"Docs.Serve": "reachable", "Build": "reachable", "start": "reachable", "stale": "unreachable", "Docs.spare": "unreachable"}
	expectStates(t, map[string]string{"magefile.go": "//go:build mage\n\n" + targets, "main.go": script}, want)
	inFolder := map[string]string{}
	for name, state := range want {
		inFolder["magefiles."+name] = state
	}
	expectStates(t, map[string]string{"magefiles/build.go": targets, "magefiles/docs.go": script}, inFolder)
	want["Docs.Serve"], want["Build"], want["start"] = "unreachable", "unreachable", "unreachable"
	expectStates(t, map[string]string{"build.go": "//go:build !mage\n\n" + targets, "main.go": "package main\n\nfunc main() {}\n"}, want)
}

func TestInterfaceChecksRequireOnlyTheSelectedMethods(t *testing.T) {
	for label, imports := range map[string]string{
		"resolved dispatch": "",
		"reflection":        "import _ \"reflect\"",
		"partial":           "import _ \"example.invalid/missing\"",
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{"main.go": "package main\n" + imports + `
type action interface { Run() int }
type checked struct{}
func (*checked) Run() int { return helper() }
func helper() int { return 1 }
func (checked) Spare() {}
type unrelated struct{}
func (unrelated) Run() int { return 2 }
type active struct{}
func (active) Run() int { return 3 }
var _ action = (*checked)(nil)
var _ = unrelated{}
var _ any = unrelated{}
func invoke(a action) { _ = a.Run() }
func main(){ invoke(active{}) }
`}, map[string]string{
				"checked.Run": "reachable", "active.Run": "reachable",
				"unrelated.Run": "unreachable", "checked.Spare": "unreachable",
				"helper": "unreachable",
			})
		})
	}
}

func TestInterfaceCheckPromotedMethods(t *testing.T) {
	expectStates(t, map[string]string{
		"main.go": `package main
import (
	_ "reflect"
	"github.com/acme/app/internal/adapter"
)
type base interface { Next() int }
type reader interface { base; Reset() }
type alias = reader
var _, _ alias = adapter.Wrapper{}, adapter.Second{}
func main() {}
`,
		"internal/adapter/adapter.go": `package adapter
type Source[T any] struct{}
func (Source[T]) Next() T { var v T; return v }
func (Source[T]) Reset() {}
func (Source[T]) Spare() {}
type Wrapper struct{ Source[int] }
type Second struct{}
func (Second) Next() int { return 0 }
func (Second) Reset() {}
`,
	}, map[string]string{
		"internal/adapter.Source.Next": "reachable", "internal/adapter.Source.Reset": "reachable",
		"internal/adapter.Source.Spare": "unreachable",
		"internal/adapter.Second.Next":  "reachable", "internal/adapter.Second.Reset": "reachable",
	})
}

func TestCallbackRegisteredOnlyInDeadCode(t *testing.T) {
	for label, invoke := range map[string]string{"dead": "", "live": "register()"} {
		t.Run(label, func(t *testing.T) {
			state := "unreachable"
			if invoke != "" {
				state = "reachable"
			}
			expectStates(t, map[string]string{"main.go": `package main
type task struct{}
func (task) run() { helper() }
func helper() {}
func (task) spare() {}
func attach(fn func()) { fn() }
func register() { attach(func(){ go task{}.run() }) }
func main(){ ` + invoke + " }\n"}, map[string]string{
				"register": state, "task.run": state, "helper": state, "task.spare": "unreachable",
			})
		})
	}
}
