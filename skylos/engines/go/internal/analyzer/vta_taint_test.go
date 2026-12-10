package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVTATaintThroughInterfaceAndSafeSiblingPrecision(t *testing.T) {
	t.Run("tainted interface dispatches to unsafe impl", func(t *testing.T) {
		dir := t.TempDir()
		writeGoFiles(t, dir, map[string]string{
			"go.mod": "module example.com/app\n\ngo 1.22\n",
			"main.go": `package main

import (
	"database/sql"
	"net/http"
)

type Store interface {
	Lookup(q string)
}

type sqlStore struct{ db *sql.DB }
func (s *sqlStore) Lookup(q string) {
	_, _ = s.db.Query("SELECT * FROM users WHERE name = '" + q + "'")
}

func makeStore(db *sql.DB) Store { return &sqlStore{db: db} }

func handler(w http.ResponseWriter, r *http.Request) {
	st := makeStore(nil)
	st.Lookup(r.URL.Query().Get("q"))
}
`,
		})
		a := New()
		findings, err := a.AnalyzeDir(dir)
		if err != nil {
			t.Fatalf("AnalyzeDir failed: %v", err)
		}
		found := false
		for _, f := range findings {
			if f.RuleID == "SKY-G211" || f.RuleID == "SKY-D211" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected SQLi finding through interface VTA dispatch, got %+v", findings)
		}
	})

	t.Run("multi-hop TITO return and callback dispatch", func(t *testing.T) {
		dir := t.TempDir()
		writeGoFiles(t, dir, map[string]string{
			"go.mod": "module example.com/app\n\ngo 1.22\n",
			"main.go": `package main

import (
	"database/sql"
	"net/http"
)

func wrap1(s string) string { return wrap2(s) }
func wrap2(s string) string { return "prefix_" + s }

func runQuery(db *sql.DB, q string) {
	_, _ = db.Query("SELECT * FROM items WHERE k = '" + q + "'")
}

func handler(w http.ResponseWriter, r *http.Request) {
	q := wrap1(r.URL.Query().Get("k"))
	fn := runQuery
	fn(nil, q)
}
`,
		})
		a := New()
		findings, err := a.AnalyzeDir(dir)
		if err != nil {
			t.Fatalf("AnalyzeDir failed: %v", err)
		}
		found := false
		for _, f := range findings {
			if f.RuleID == "SKY-G211" || f.RuleID == "SKY-D211" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected SQLi through multi-hop TITO + func value, got %+v", findings)
		}
	})

	t.Run("safe interface impl does not taint dead unsafe sibling", func(t *testing.T) {
		dir := t.TempDir()
		writeGoFiles(t, dir, map[string]string{
			"go.mod": "module example.com/app\n\ngo 1.22\n",
			"main.go": `package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

type Store interface {
	Lookup(q string)
}

type safeStore struct{ db *sql.DB }
func (s *safeStore) Lookup(q string) {
	_, _ = s.db.Query("SELECT * FROM users WHERE name = $1", q)
}

type unusedUnsafeStore struct{ db *sql.DB }
func (s *unusedUnsafeStore) Lookup(q string) {
	_, _ = s.db.Query("SELECT * FROM users WHERE name = '" + q + "'")
	_, _ = exec.Command("sh", "-c", q).Output()
}

func handler(w http.ResponseWriter, r *http.Request) {
	var st Store = &safeStore{}
	st.Lookup(r.URL.Query().Get("q"))
}
`,
		})
		a := New()
		findings, err := a.AnalyzeDir(dir)
		if err != nil {
			t.Fatalf("AnalyzeDir failed: %v", err)
		}
		for _, f := range findings {
			if f.RuleID == "SKY-G202" || f.RuleID == "SKY-D212" {
				t.Fatalf("unexpected false command injection on unused unsafe sibling under VTA: %+v", f)
			}
			if (f.RuleID == "SKY-G211" || f.RuleID == "SKY-D211") && f.Severity == "CRITICAL" {
				t.Fatalf("unexpected CRITICAL request-tainted SQLi on unused unsafe sibling under VTA: %+v", f)
			}
		}
	})
}

func writeGoFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVTAPartialScopeKeepsInterfaceImplementationsOpen(t *testing.T) {
	dir := t.TempDir()
	writeGoFiles(t, dir, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		"main.go": `package main
type Worker interface { Work() int }
type first struct{}
func (first) Work() int { return 1 }
type second struct{}
func (second) Work() int { return 2 }
func main() {
	var w Worker = first{}
	println(w.Work())
}`,
		"extra.go": `package main
func init() {
	var w Worker = second{}
	println(w.Work())
}`,
	})
	a := New()
	a.module = newModuleText(dir)
	a.module.markIncomplete(dir)
	a.dirFiles[dir] = []string{filepath.Join(dir, "main.go")}
	ctx := a.buildVTATaintContext(a.buildPkgUnits([]string{dir}))
	if ctx == nil {
		t.Fatal("expected useful positive evidence on the selected source")
	}
	if len(ctx.deadIfaceImpls) != 0 {
		t.Fatalf("excluded initialization could still use a selected implementation: %+v", ctx.deadIfaceImpls)
	}
}

func TestVTAReturnSummariesDoNotTreatChecksAsGlobalSanitizers(t *testing.T) {
	dir := t.TempDir()
	writeGoFiles(t, dir, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		"main.go": `package main
import "strconv"
func keepEarly(s string, enabled bool) string {
	if enabled { return s }
	if _, err := strconv.Atoi(s); err != nil { return "default" }
	return s
}
func keepBoth(s string) string {
	if _, err := strconv.Atoi(s); err == nil { return s }
	return s
}
func fixed(s string) string { return "default" }
func main() {}`,
	})
	a := New()
	a.module = newModuleText(dir)
	a.dirFiles[dir] = []string{filepath.Join(dir, "main.go")}
	units := a.buildPkgUnits([]string{dir})
	ctx := a.buildVTATaintContext(units)
	if ctx == nil {
		t.Fatal("expected typed return summaries")
	}
	for _, unit := range units {
		for _, fn := range unit.funcs {
			switch fn.Name.Name {
			case "keepEarly", "keepBoth":
				if !ctx.retFromParam[fn][0] || ctx.literalReturns[fn] {
					t.Errorf("%s must retain the original parameter as a possible return", fn.Name.Name)
				}
			case "fixed":
				if !ctx.literalReturns[fn] || ctx.retFromParam[fn][0] {
					t.Error("literal-only return should remain independent of its parameter")
				}
			}
		}
	}
}
