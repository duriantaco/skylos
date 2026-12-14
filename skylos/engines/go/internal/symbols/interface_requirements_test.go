package symbols

import (
	"strings"
	"testing"
)

// A program where the interface call is fully resolved, one where reflection
// ends that proof, and one that imports a module that is not on disk.
var requirementModes = map[string]string{
	"resolved": "",
	"reflect":  "import _ \"reflect\"\n",
	"partial":  "import _ \"example.invalid/missing\"\n",
}

const actionTypes = `
type action interface {
	Run() int
	Stop() error
}

type active struct{}

func (active) Run() int    { return 1 }
func (active) Stop() error { return nil }

type job struct{}

func (*job) Run() int    { return cleanup() }
func (*job) Stop() error { return nil }
func (*job) Spare() int  { return 1 }

func cleanup() int { return 1 }

type value struct{}

func (value) Run() int    { return 1 }
func (value) Stop() error { return nil }
func (value) Spare() int  { return 1 }

func each(list ...action) {
	for _, a := range list {
		_ = a.Run()
	}
}

type holder struct {
	a     action
	table map[string]action
}

func start(a action) { _ = a }
`

// Where a type becomes an interface value, the build needs each method of that
// interface, whether or not a call ever selects it on this type.
func TestInterfaceValuesNeedTheirMethods(t *testing.T) {
	live := map[string]string{
		"pointer assertion":   "var _ action = (*job)(nil)\nvar _ action = value{}",
		"composite assertion": "var _ action = &job{}\nvar _, _ action = new(job), value{}",
		"conversion":          "var _ = action((*job)(nil))\nvar _ = action(value{})",
		"grouped assertion":   "var (\n_ action = (*job)(nil)\n_ action = value{}\n)",
		"list of checks":      "var _ = []action{(*job)(nil), value{}}",
		"map of checks":       "var _ = map[string]action{\"j\": &job{}, \"v\": value{}}",
		"local assertion":     "func init() { var _ action = (*job)(nil); var _ action = value{} }",
		"argument":            "func init() { start(&job{}); start(value{}) }",
		"variable":            "var first action = &job{}\nvar second action = value{}\nfunc init() { start(first); start(second) }",
		"field":               "func init() { h := holder{a: &job{}}; h.a = value{}; _ = h }",
		"map element":         "func init() { h := holder{}; h.table[\"j\"] = &job{}; h.table[\"v\"] = value{} }",
		"result":              "func pick(n int) action { if n == 0 { return &job{} }; return value{} }\nfunc init() { _ = pick(1) }",
		"comparison":          "func same(a action) bool { return a == (*job)(nil) || a == value{} || a == action(value{}) }\nfunc init() { _ = same(nil) }",
		"switch case":         "func which(a action) int { switch a { case (*job)(nil): return 1; case value{}: return 2 }; return 0 }\nfunc init() { _ = which(nil) }",
		"type switch":         "func kind(a action) int { switch a.(type) { case *job: return 1; case value: return 2 }; return 0 }\nfunc init() { _ = kind(nil) }",
		"type assertion":      "func kind(a action) bool { _, j := a.(*job); _, v := a.(value); return j && v }\nfunc init() { _ = kind(nil) }",
		"generic constraint":  "func size[T action](T) int { return 1 }\nfunc init() { _ = size(&job{}); _ = size(value{}) }",
		"generic type":        "type box[T action] struct{ item T }\nfunc init() { _ = box[*job]{}; var b box[value]; _ = b }",
		"generic pointer":     "func make1[T any, P interface{ *T; action }]() { var p P = new(T); _ = p }\nfunc init() { make1[job](); make1[value]() }",
		"dead caller aside":   "func init() { start(&job{}); start(value{}) }\nfunc old(a action) { _ = a.Stop() }",
	}
	for label, body := range live {
		for mode, imports := range requirementModes {
			t.Run(label+"/"+mode, func(t *testing.T) {
				expectStates(t, map[string]string{"main.go": "package main\n" + imports + actionTypes + body + "\nfunc main() { each(active{}) }\n"}, map[string]string{
					"job.Run": "reachable", "job.Stop": "reachable",
					"value.Run": "reachable", "value.Stop": "reachable",
					// The body stays in the build, and so does what it uses.
					"cleanup":    "reachable",
					"active.Run": "reachable", "active.Stop": "reachable",
				})
			})
		}
	}
	dead := map[string]string{
		"never used":         "",
		"only in dead code":  "func stale() { start(&job{}); start(value{}); var _ action = value{} }",
		"blank assignment":   "var _ = &job{}\nvar _ = value{}",
		"own variables":      "func init() { j := &job{}; v := value{}; _, _ = j, v }",
		"unused constructor": "func build() action { if len(\"\") == 0 { return value{} }; return &job{} }",
	}
	for label, body := range dead {
		for mode, imports := range requirementModes {
			t.Run(label+"/"+mode, func(t *testing.T) {
				want := map[string]string{
					"job.Run": "unreachable", "job.Stop": "unreachable", "job.Spare": "unreachable", "cleanup": "unreachable",
					"value.Run": "unreachable", "value.Stop": "unreachable", "value.Spare": "unreachable",
				}
				if mode == "resolved" {
					// No call selects Stop, so every method of that name is kept.
					delete(want, "job.Stop")
					delete(want, "value.Stop")
				}
				expectStates(t, map[string]string{"main.go": "package main\n" + imports + actionTypes + body + "\nfunc main() { each(active{}) }\n"}, want)
			})
		}
	}
}

// A check that a type implements an interface needs no more than that
// interface: the other methods of the type are still unused.
func TestInterfaceCheckKeepsNothingElse(t *testing.T) {
	for label, body := range map[string]string{
		"pointer assertion":   "var _ action = (*job)(nil)\nvar _ action = value{}",
		"composite assertion": "var _ action = &job{}\nvar _, _ action = new(job), value{}",
		"local assertion":     "func init() { var _ action = (*job)(nil); var _ action = value{} }",
		"empty interface":     "var _ any = (*job)(nil)\nvar _ interface{} = value{}\nvar _ action = &job{}",
	} {
		for mode, imports := range requirementModes {
			t.Run(label+"/"+mode, func(t *testing.T) {
				expectStates(t, map[string]string{"main.go": "package main\n" + imports + actionTypes + body + "\nfunc main() { each(active{}) }\n"}, map[string]string{
					"job.Run": "reachable", "job.Spare": "unreachable", "value.Spare": "unreachable",
				})
			})
		}
	}
}

func TestStandardInterfacesNeedTheirMethods(t *testing.T) {
	const source = `
import (
	"container/heap"
	"context"
	"database/sql/driver"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"log/slog"
)

type byAge []int

func (b byAge) Len() int           { return len(b) }
func (b byAge) Less(i, j int) bool { return b[i] < b[j] }
func (b byAge) Swap(i, j int)      { b[i], b[j] = b[j], b[i] }
func (b byAge) Oldest() int        { return b[0] }

type queue struct{ byAge }

func (q *queue) Push(x any) {}
func (q *queue) Pop() any   { return nil }
func (q *queue) Peek() any  { return nil }

type list []string

func (l *list) String() string     { return "" }
func (l *list) Set(s string) error { return nil }
func (l *list) Reset()             {}

type page struct{}

func (page) ServeHTTP(http.ResponseWriter, *http.Request) {}
func (page) Render()                                      {}

type failure struct{}

func (failure) Error() string { return "" }
func (failure) Detail() string { return "" }

type money struct{}

func (money) MarshalJSON() ([]byte, error)  { return nil, nil }
func (*money) UnmarshalJSON([]byte) error   { return nil }
func (money) Value() (driver.Value, error)  { return nil, nil }
func (money) Cents() int                    { return 0 }

type sink struct{}

func (sink) Write(p []byte) (int, error) { return len(p), nil }
func (sink) Close() error                { return nil }
func (sink) Rotate()                     {}

type handler struct{}

func (handler) Enabled(context.Context, slog.Level) bool   { return true }
func (handler) Handle(context.Context, slog.Record) error  { return nil }
func (h handler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h handler) WithGroup(string) slog.Handler            { return h }
func (handler) Level() int                                 { return 0 }

type conn struct{}

func (conn) Open(name string) (driver.Conn, error) { return nil, nil }
func (conn) Ping() {}

var _ driver.Driver = conn{}
var _ io.WriteCloser = sink{}

func load() error { return failure{} }

type account struct{ Balance money }

func main() {
	sort.Sort(byAge{1})
	heap.Init(&queue{})
	flag.Var(&list{}, "l", "")
	http.Handle("/", page{})
	fmt.Println(load())
	json.NewEncoder(os.Stdout).Encode(account{})
	json.Unmarshal(nil, &account{})
	slog.SetDefault(slog.New(handler{}))
}
`
	for mode, imports := range requirementModes {
		t.Run(mode, func(t *testing.T) {
			defs := scanDefs(t, map[string]string{"go.mod": "module github.com/acme/app\n\ngo 1.22\n", "main.go": "package main\n" + imports + source})
			for _, name := range strings.Fields("byAge.Len byAge.Less byAge.Swap queue.Push queue.Pop list.String list.Set page.ServeHTTP failure.Error money.MarshalJSON money.UnmarshalJSON sink.Write sink.Close handler.Enabled handler.Handle handler.WithAttrs handler.WithGroup conn.Open") {
				if def := defs[name]; def.Name == "" || unused(def) {
					t.Errorf("%s is needed: %+v", name, def)
				}
			}
			for _, name := range strings.Fields("conn.Ping sink.Rotate") {
				if def := defs[name]; !unused(def) {
					t.Errorf("%s is unused: %+v", name, def)
				}
			}
			if mode != "resolved" {
				return
			}
			for _, name := range strings.Fields("byAge.Oldest queue.Peek list.Reset page.Render failure.Detail money.Cents handler.Level") {
				if def := defs[name]; !unused(def) {
					t.Errorf("%s is unused: %+v", name, def)
				}
			}
		})
	}
}

// Nothing says which methods an interface of a missing module asks for, so a
// type checked against it, or handed to it, keeps its exported methods.
func TestInterfacesOfMissingModules(t *testing.T) {
	for label, body := range map[string]string{
		"pointer assertion":    "var _ bridge.Plugin = (*Service)(nil)\nfunc main() {}",
		"composite assertion":  "var _ bridge.Plugin = &Service{}\nfunc main() {}",
		"generic assertion":    "var _ bridge.Plugin[int] = &Service{}\nfunc main() {}",
		"conversion":           "var _ = bridge.Plugin(&Service{})\nfunc main() {}",
		"local assertion":      "func main() { var _ bridge.Plugin = (*Service)(nil) }",
		"embedded requirement": "type plugin interface { bridge.Plugin; Extra() }\nvar _ plugin = (*Service)(nil)\nfunc main() {}",
		"argument":             "func main() { bridge.Run(&Service{}) }",
		"result":               "func New() bridge.Plugin { return &Service{} }\nfunc main() { _ = New() }",
		"variable":             "var current bridge.Plugin = &Service{}\nfunc main() { _ = current }",
		"assignment":           "func main() { bridge.Default = &Service{} }",
		"field":                "func main() { _ = bridge.Options{Plugin: &Service{}} }",
		"own field":            "type options struct{ p bridge.Plugin }\nfunc main() { _ = options{p: &Service{}} }",
		"list":                 "func main() { _ = []bridge.Plugin{&Service{}} }",
		"type argument":        "func main() { bridge.Use[Service]() }",
		"constraint":           "type box[T bridge.Plugin] struct{ t T }\nfunc main() { _ = box[*Service]{} }",
		"embedding":            "type wrapped struct{ bridge.Base; Service }\nfunc main() { bridge.Run(&wrapped{}) }",
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{"main.go": `package main

import "example.invalid/bridge"

type Service struct{}

func (*Service) Start() error { return nil }
func (*Service) Stop() error  { return nil }
func (*Service) local()       {}

type Idle struct{}

func (Idle) Start() error { return nil }

` + body + "\n"}, map[string]string{
				"Service.Start": "reachable", "Service.Stop": "reachable",
				"Service.local": "unreachable", "Idle.Start": "unreachable",
			})
		})
	}
}

func TestPromotedMethodsSatisfyInterfaces(t *testing.T) {
	for mode, imports := range requirementModes {
		t.Run(mode, func(t *testing.T) {
			expectStates(t, map[string]string{
				"go.mod": "module github.com/acme/app\n\ngo 1.22\n",
				"main.go": "package main\n" + imports + `
import "github.com/acme/app/internal/shape"

type base struct{}

func (*base) Name() string { return "" }
func (*base) Area() int    { return 0 }
func (*base) Notes() int   { return 0 }

type square struct{ *base }

func (square) Area() int { return 1 }

type circle struct{ shape.Round }

type named interface{ Name() string }
type figure interface { named; Area() int }
type alias = figure

var _ alias = square{}
var _ shape.Curve[int] = circle{}

func use(n named) { _ = n.Name() }

type label struct{}

func (label) Name() string { return "" }

func main() { use(label{}) }
`,
				"internal/shape/shape.go": `package shape

type Curve[T any] interface {
	Radius() T
	private() int
}

type Round struct{ Core[int] }

func (Round) private() int { return 0 }
func (Round) Spare()       {}

type Core[T any] struct{}

func (Core[T]) Radius() (zero T) { return zero }
func (Core[T]) Spare()           {}
`,
			}, map[string]string{
				"base.Name": "reachable", "square.Area": "reachable", "base.Notes": "unreachable",
				"internal/shape.Core.Radius": "reachable", "internal/shape.Round.private": "reachable",
				"internal/shape.Core.Spare": "unreachable", "internal/shape.Round.Spare": "unreachable",
			})
		})
	}
}

// Code can ask a value for an interface that its variable does not name.
func TestInterfacesAskedForWhileRunning(t *testing.T) {
	const source = `
type action interface{ Run() int }
type coder interface { error; Code() int }

type other struct{}

func (other) Run() int      { return 0 }
func (other) Error() string { return "" }
func (other) Code() int     { return 0 }

type job struct{ n int }

func (*job) Run() int      { return 1 }
func (*job) Error() string { return "" }
func (*job) Code() int     { return 0 }

type idle struct{}

func (idle) Run() int { return 1 }

func use(a action) { _ = a.Run() }
func code(c coder) { _ = c.Code() }
func fail() error  { return &job{} }
`
	for label, c := range map[string][3]string{
		"answer only":       {"", "var x any = &job{}; _, ok := x.(action); _ = ok", "job.Run"},
		"answer in switch":  {"", "var x any = &job{}; switch x.(type) { case action: println(1) }", "job.Run"},
		"assertion":         {"", "var x any = &job{}; if a, ok := x.(action); ok { _ = a.Run() }", "job.Run"},
		"loop variable":     {"", "var a action; for _, a = range []*job{{}} { }; _ = a", "job.Run"},
		"loop over a map":   {"", "var a action; for a = range map[*job]int{} { }; _ = a", "job.Run"},
		"loop over a func":  {"", "var a action; for a = range func(yield func(*job) bool) {} { }; _ = a", "job.Run"},
		"errors.As":         {"import \"errors\"", "var c coder; if errors.As(fail(), &c) { _ = c.Code() }", "job.Code"},
		"several results":   {"", "pair := func() (*job, error) { return nil, nil }; var a action; a, _ = pair(); _ = a", "job.Run"},
		"checked results":   {"", "pair := func() (*job, error) { return nil, nil }; var _, _ any = pair(); var a, _ action = &job{}, &job{}; _ = a", "job.Run"},
		"call on the other": {"import \"sync\"", "var m sync.Map; m.Store(1, &job{}); v, _ := m.Load(1); _ = v.(action).Run()", "job.Run"},
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{
				"go.mod":  "module github.com/acme/app\n\ngo 1.23\n",
				"main.go": "package main\n" + c[0] + source + "\nfunc main() { use(other{}); code(other{}); " + c[1] + " }\n",
			}, map[string]string{c[2]: "reachable", "idle.Run": "unreachable"})
		})
	}
}
