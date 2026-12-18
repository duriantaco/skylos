package symbols

import "testing"

// Each main calls rank.Level only through an interface that another package
// names, after a conversion that is easy to overlook.
func TestValuesConvertedOutOfSight(t *testing.T) {
	for label, body := range map[string]string{
		"panic with a slice": `
type ranks []int

func (ranks) Level() slog.Level { return 0 }
func (ranks) Idle()             {}

func main() {
	defer func() { show(recover()) }()
	panic(ranks{1})
}
`,
		"panic with a map": `
type ranks map[string]int

func (ranks) Level() slog.Level { return 0 }
func (ranks) Idle()             {}

func main() {
	defer func() { show(recover()) }()
	panic(ranks{})
}
`,
		"key of a generic map": `
type ranks int

func (ranks) Level() slog.Level { return 0 }

func count[M ~map[any]int](seen M, r ranks) { seen[r]++ }

func main() {
	seen := map[any]int{}
	count(seen, 4)
	for k := range seen {
		show(k)
	}
}
`,
		"key in a generic literal": `
type ranks int

func (ranks) Level() slog.Level { return 0 }

func fill[M ~map[any]int](r ranks) M { return M{r: 1} }

func main() {
	for k := range fill[map[any]int](4) {
		show(k)
	}
}
`,
		"signature of a function literal": `
type ranks int

func (ranks) Level() slog.Level { return 0 }

type cell[T any] struct{ v T }

func (c cell[T]) Any() any { return c.v }

func main() {
	pack := func() (c cell[ranks]) { return }
	show(pack().Any())
}
`,
		"receiver in parentheses": `
type ranks int

func (r *(ranks)) Level() slog.Level { return 0 }

func main() {
	var r ranks
	show(&r)
	r.Level()
}
`,
	} {
		t.Run(label, func(t *testing.T) {
			expectStates(t, map[string]string{
				"go.mod": "module github.com/acme/app\n\ngo 1.24\n",
				"main.go": "package main\n\nimport (\n\t\"log/slog\"\n\t\"os\"\n)\n\nfunc show(v any) {\n\tif l, ok := v.(slog.Leveler); ok {\n\t\tprintln(l.Level(), os.ErrNotExist.Error())\n\t}\n}\n\nfunc unused() {}\n" + body,
			}, map[string]string{"ranks.Level": "reachable", "unused": "unreachable"})
		})
	}
}
