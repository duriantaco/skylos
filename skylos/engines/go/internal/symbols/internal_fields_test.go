package symbols

import "testing"

func TestInternalPackageExportedDeadCode(t *testing.T) {
	t.Run("module scans preserve internal exports and still prove private dead code", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "go.mod", "module example.com/app\n\ngo 1.22\n")
		writeTestFile(t, root, "main.go", `package main
import "example.com/app/internal/priv"
func main() {
	priv.UsedFunc()
	_ = priv.UsedConst
}
`)
		writeTestFile(t, root, "internal/priv/priv.go", `package priv
const UsedConst = 1
const DeadConst = 2
var DeadVar = 3
type DeadType struct{}
type LiveSvc struct{}
func (LiveSvc) ExternalIfaceMethod() {}
func UsedFunc() { helperUsed() }
func helperUsed() {}
func ExternalEntry() { externalHelper() }
func externalHelper() {}
func deadChain() {}
func TestedOnly() {}
`)
		writeTestFile(t, root, "internal/priv/priv_test.go", `package priv_test
import (
	"testing"
	"example.com/app/internal/priv"
)
func TestIt(t *testing.T) { priv.TestedOnly() }
`)
		res, err := Extract(root)
		if err != nil {
			t.Fatal(err)
		}
		defs := map[string]Def{}
		for _, d := range res.Defs {
			defs[d.Name] = d
		}
		if d := defs["internal/priv.ExternalEntry"]; !d.IsExported || d.Reachability != "reachable" {
			t.Errorf("ExternalEntry = %+v, want exported and reachable", d)
		}
		if d := defs["internal/priv.externalHelper"]; d.Reachability != "reachable" {
			t.Errorf("externalHelper = %+v, want reachable through exported API", d)
		}
		if d := defs["internal/priv.deadChain"]; d.Reachability != "unreachable" {
			t.Errorf("deadChain = %+v, want unreachable", d)
		}
		if d := defs["internal/priv.UsedFunc"]; d.Reachability != "reachable" {
			t.Errorf("UsedFunc = %+v, want reachable", d)
		}
		if d := defs["internal/priv.TestedOnly"]; d.Reachability != "reachable" {
			t.Errorf("TestedOnly = %+v, want reachable from external _test pkg", d)
		}
		if d := defs["internal/priv.DeadConst"]; !d.IsExported {
			t.Errorf("DeadConst should stay exported inside internal/")
		}
		if d := defs["internal/priv.DeadVar"]; !d.IsExported {
			t.Errorf("DeadVar should stay exported inside internal/")
		}
		if d := defs["internal/priv.DeadType"]; !d.IsExported {
			t.Errorf("DeadType should stay exported inside internal/")
		}
		if d := defs["internal/priv.LiveSvc.ExternalIfaceMethod"]; !d.IsExported {
			t.Errorf("exported method in internal/ must stay conservative for external interfaces: %+v", d)
		}
	})

	t.Run("public library package outside internal keeps exports alive", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "go.mod", "module example.com/lib\n\ngo 1.22\n")
		writeTestFile(t, root, "pkg/api/api.go", "package api\nfunc PublicAPI() int { return 1 }\n")
		res, err := Extract(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range res.Defs {
			if d.Name == "pkg/api.PublicAPI" && (!d.IsExported || d.Reachability != "reachable") {
				t.Errorf("public pkg export must remain exported & reachable: %+v", d)
			}
		}
	})

	t.Run("an incomplete package does not change another package's export boundary", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "go.mod", "module example.com/app\n\ngo 1.22\n")
		writeTestFile(t, root, "main.go", `package main
import (
	"example.invalid/missing/dep"
	"example.com/app/internal/priv"
)
func main() { dep.Use(priv.UsedByIncomplete()) }
`)
		writeTestFile(t, root, "internal/priv/priv.go", `package priv
func UsedByIncomplete() int { return 1 }
func TrulyDead() int { return 2 }
`)
		res, err := Extract(root)
		if err != nil {
			t.Fatal(err)
		}
		defs := map[string]Def{}
		for _, d := range res.Defs {
			defs[d.Name] = d
		}
		if d := defs["internal/priv.UsedByIncomplete"]; d.Reachability != "reachable" {
			t.Errorf("UsedByIncomplete = %+v, want reachable when called by incomplete pkg", d)
		}
		if d := defs["internal/priv.TrulyDead"]; !d.IsExported || d.Reachability != "reachable" {
			t.Errorf("TrulyDead = %+v, want conservatively reachable", d)
		}
	})
}

func TestUnreadUnexportedStructFields(t *testing.T) {
	t.Run("flags write-only unexported fields and respects all safety boundaries", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "go.mod", "module example.com/fields\n\ngo 1.22\n")
		writeTestFile(t, root, "main.go", `package main
import "sync"

type cfg struct {
	used       int
	deadLit    int
	deadAssign int
	augRead    int
	tagged     int `+"`json:\"tagged\"`"+`
	_ignored   int
	mu         sync.Mutex
	pad        struct{}
}

type compared struct {
	a int
	b int
}

type mapKey struct {
	k int
}

type unkeyed struct {
	x int
	y int
}

type ptrCompared struct {
	used int
	dead int
}

func main() {
	c := cfg{used: 1, deadLit: 2, deadAssign: 3, augRead: 4, tagged: 5, _ignored: 6}
	c.deadAssign = 99
	c.augRead += 1
	_ = c.used

	c1, c2 := compared{a: 1, b: 2}, compared{a: 1, b: 3}
	_ = c1 == c2

	m := map[mapKey]int{{k: 1}: 1}
	_ = m

	u := unkeyed{1, 2}
	_ = u.x

	p := &ptrCompared{used: 1, dead: 2}
	if p != nil {
		_ = p.used
	}
}
`)
		res, err := Extract(root)
		if err != nil {
			t.Fatal(err)
		}
		unread := map[string]bool{}
		for _, d := range res.Defs {
			if d.Type == "variable" && d.Reachability == "unreachable" {
				unread[d.Name] = true
			}
		}
		for _, want := range []string{"cfg.deadLit", "cfg.deadAssign", "ptrCompared.dead"} {
			if !unread[want] {
				t.Errorf("expected unread struct field %q, got %v", want, unread)
			}
		}
		for _, forbidden := range []string{
			"cfg.used", "cfg.augRead", "cfg.tagged", "cfg._ignored", "cfg.mu", "cfg.pad",
			"compared.a", "compared.b", "mapKey.k", "unkeyed.y", "ptrCompared.used",
		} {
			if unread[forbidden] {
				t.Errorf("unexpected FP unread struct field %q in %v", forbidden, unread)
			}
		}
	})

	t.Run("package importing reflect abstains on struct fields", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "go.mod", "module example.com/refl\n\ngo 1.22\n")
		writeTestFile(t, root, "main.go", `package main
import "reflect"
type s struct { a int; b int }
func main() { v := s{a: 1, b: 2}; _ = reflect.ValueOf(v) }
`)
		res, err := Extract(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range res.Defs {
			if d.Type == "variable" && d.Reachability == "unreachable" {
				t.Errorf("package importing reflect must abstain, got %+v", d)
			}
		}
	})
}

func TestGenericAndComparedStructFields(t *testing.T) {
	tests := []struct {
		name    string
		imports string
	}{
		{name: "complete types"},
		{name: "uncached dependency", imports: "import _ \"example.invalid/uncached/package\"\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, root, "go.mod", "module example.com/fields\n\ngo 1.22\n")
			writeTestFile(t, root, "main.go", "package main\n"+tc.imports+`
type box[T any] struct {
	read T
	unread T
}

type state struct { compared int }
type envelope struct { state }
type hashKey struct { indexed int }

func main() {
	pair := box[int]{read: 1, unread: 2}
	println(pair.read)

	a := envelope{state: state{compared: 1}}
	b := envelope{state: state{compared: 2}}
	println(a == b)

	k := [1]hashKey{{indexed: 1}}
	keys := map[[1]hashKey]int{k: 1}
	println(keys[k])
}
`)
			result, err := Extract(root)
			if err != nil {
				t.Fatal(err)
			}
			fields := map[string]bool{}
			for _, def := range result.Defs {
				if def.Type == "variable" && def.Reachability == "unreachable" {
					fields[def.Name] = true
				}
			}
			if len(fields) != 1 || !fields["box.unread"] {
				t.Errorf("want only box.unread, got %v", fields)
			}
		})
	}
}

func TestStructFieldsReachingInterfacesStayLive(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/fields\n\ngo 1.22\n")
	writeTestFile(t, root, "main.go", `package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

type header struct {
	magic   uint32
	version uint16
}

type snapshot struct {
	user  string
	stage int
}

type opError struct {
	op   string
	code int
}

func (e opError) Error() string { return "operation failed" }

var errTimeout error = opError{op: "read", code: 1}

type member struct{ id int }

type wrapped struct{ inner nested }
type nested struct{ depth int }

type handler struct {
	served int
	unread int
}

func (h *handler) Write(p []byte) (int, error) { h.served++; return len(p), nil }

type tracker struct {
	count int
	note  string
}

func newErr(code int) error { return opError{op: "write", code: code} }

func describe[T any](v T) string { return fmt.Sprint(v) }

func main() {
	_ = binary.Write(os.Stdout, binary.BigEndian, header{magic: 1, version: 2})
	fmt.Printf("%+v\n", &snapshot{user: "a", stage: 1})
	println(errors.Is(newErr(2), errTimeout))
	println(slices.Contains([]member{{id: 1}}, member{id: 2}))
	println(describe(wrapped{inner: nested{depth: 1}}))
	var w io.Writer = &handler{unread: 1}
	_, _ = w.Write(nil)
	t := tracker{note: "never read"}
	t.count++
	println(t.count)
}
`)
	result, err := Extract(root)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]bool{}
	for _, def := range result.Defs {
		if def.Type == "variable" && def.Reachability == "unreachable" {
			fields[def.Name] = true
		}
	}
	want := map[string]bool{"handler.unread": true, "tracker.note": true}
	if len(fields) != len(want) {
		t.Errorf("want only %v, got %v", want, fields)
	}
	for name := range want {
		if !fields[name] {
			t.Errorf("%s should stay reported, got %v", name, fields)
		}
	}
}
