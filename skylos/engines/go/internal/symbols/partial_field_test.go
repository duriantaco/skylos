package symbols

import (
	"fmt"
	"testing"
)

func TestPartialCheckPrivateFields(t *testing.T) {
	const model = `package ui
import (
	"example.invalid/tool"
	"github.com/acme/app/internal/cache"
)
type Model struct { %s }
func (m Model) Init() {}
func (m Model) Next() (tool.Model, tool.Command) {
	%s
	return m, nil
}
func New() tool.Model { return Model{} }
%s
`
	const store = `package cache
type Store struct{}
func (*Store) Refresh() { update() }
func update() {}
`
	const private = "item *cache.Store"
	for _, tc := range []struct {
		name, field, body, extra, otherFile, state string
	}{
		{"private", private, "", "", "", "unreachable"},
		{"dead caller", private, "", "func obsolete(m Model) { m.item.Refresh() }", "", "reachable"},
		{"other receiver", private, "", "type Other struct{}; func(Other) Refresh() {}; func obsolete(m Other) { m.Refresh() }", "", "unreachable"},
		{"interface", private, "", "type Refresher interface { Refresh() }", "", "reachable"},
		{"public", "Item *cache.Store", "", "", "", "reachable"},
		{"embedded", "*cache.Store", "", "", "", "reachable"},
		{"private embedding", "*hidden", "", "type hidden = cache.Store", "", "reachable"},
		{"direct call", private, "m.item.Refresh()", "", "", "reachable"},
		{"field alias", private, "v := m.item; tool.Register(v)", "", "", "reachable"},
		{"getter", private, "", "func (m Model) Item() *cache.Store { return m.item }", "", "reachable"},
		{"other argument", private, "tool.Register(m)", "", "", "reachable"},
		{"nested result", private, "_ = func() any { return m }()", "", "", "reachable"},
		{"local interface", private, "var x any = m; _ = x", "", "", "reachable"},
		{"reflection", private, "", "", `package main
import "reflect"
func observe(x any) { _ = reflect.TypeOf(x) }
`, "reachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"main.go": `package main
import (
	"example.invalid/tool"
	"github.com/acme/app/internal/ui"
)
func main() { tool.Run(ui.New()) }
`,
				"internal/ui/model.go":    fmt.Sprintf(model, tc.field, tc.body, tc.extra),
				"internal/cache/store.go": store,
			}
			if tc.otherFile != "" {
				files["observation.go"] = tc.otherFile
			}
			expectStates(t, files, map[string]string{
				"internal/cache.Store.Refresh": tc.state,
				"internal/cache.update":        "reachable",
				"internal/ui.Model.Init":       "reachable",
				"internal/ui.Model.Next":       "reachable",
			})
		})
	}
}
