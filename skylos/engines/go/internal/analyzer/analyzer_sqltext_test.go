package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const sqlTextPrelude = `package store

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
)

var db *sql.DB

var _ = fmt.Sprintf
var _ = os.Getenv
var _ = strings.Join

`

// Query text assembled only from fixed text (literals, constants and
// values derived from them) cannot carry input, so it is not reported.
func TestSQLBuiltFromFixedTextIsNotReported(t *testing.T) {
	cases := map[string]string{
		"constant column list": "const cols = \"id, name\"\n\n" +
			"func Get(id string) { db.Query(\"SELECT \"+cols+\" FROM users WHERE id = ?\", id) }\n",
		"placeholder run from a count": "func marks(n int) string { return strings.TrimSuffix(strings.Repeat(\"?,\", n), \",\") }\n\n" +
			"func In(ids []any) { db.Query(\"SELECT * FROM t WHERE id IN (\"+marks(len(ids))+\")\", ids...) }\n",
		"constant format inserting placeholders": "const pick = \"SELECT * FROM t WHERE id IN (%s)\"\n\n" +
			"func In(ids []any) {\n\tmarks := make([]string, len(ids))\n\tfor i := range ids {\n\t\tmarks[i] = fmt.Sprintf(\"$%d\", i+1)\n\t}\n\tdb.Query(fmt.Sprintf(pick, strings.Join(marks, \",\")), ids...)\n}\n",
		"names from a fixed list": "func Clear(id string) {\n\tfor _, table := range []string{\"orders\", \"carts\"} {\n\t\tdb.Exec(\"DELETE FROM \"+table+\" WHERE user_id = ?\", id)\n\t}\n}\n",
		"element of a fixed array": "var sortable = [2]string{\"name\", \"created\"}\n\n" +
			"func List(i int) { db.Query(\"SELECT * FROM t ORDER BY \" + sortable[i]) }\n",
		"branch-selected literal":         "func List(desc bool) {\n\torder := \"created\"\n\tif desc {\n\t\torder = \"created DESC\"\n\t}\n\tdb.Query(\"SELECT * FROM t ORDER BY \" + order)\n}\n",
		"query grown with literals":       "func Find(name string, active bool) {\n\tq := \"SELECT * FROM t WHERE name = ?\"\n\tif active {\n\t\tq += \" AND active\"\n\t}\n\tdb.Query(q, name)\n}\n",
		"conditions joined from literals": "func Find(name, city string) {\n\tvar conds []string\n\tvar args []any\n\tif name != \"\" {\n\t\tconds = append(conds, \"name = ?\")\n\t\targs = append(args, name)\n\t}\n\tif city != \"\" {\n\t\tconds = append(conds, \"city = ?\")\n\t\targs = append(args, city)\n\t}\n\tdb.Query(\"SELECT * FROM t WHERE \"+strings.Join(conds, \" AND \"), args...)\n}\n",
		"closure numbering placeholders":  "func Find(name, city string) {\n\tvar args []any\n\tbind := func(v any) string {\n\t\targs = append(args, v)\n\t\treturn fmt.Sprintf(\"$%d\", len(args))\n\t}\n\tdb.Query(\"SELECT * FROM t WHERE name = \"+bind(name)+\" AND city = \"+bind(city), args...)\n}\n",
		"builder of literal fragments":    "func Rename(ids []any) {\n\tvar cases strings.Builder\n\tfor range ids {\n\t\tcases.WriteString(\" WHEN ? THEN ?\")\n\t}\n\tdb.Exec(\"UPDATE t SET name = CASE id\"+cases.String()+\" END\", ids...)\n}\n",
		"unexported field set from constants": "type repo struct {\n\ttable string\n}\n\nfunc NewRepo() *repo { return &repo{table: \"users\"} }\n\n" +
			"func (r *repo) Get(id string) { db.Query(\"SELECT * FROM \"+r.table+\" WHERE id = ?\", id) }\n",
		"unexported helper called with literals": "func count(table string) { db.QueryRow(\"SELECT count(*) FROM \" + table) }\n\n" +
			"func Counts() {\n\tcount(\"orders\")\n\tcount(\"carts\")\n}\n",
		"helper reading a slice it is given": "func where(conds []string) string { return \" WHERE \" + strings.Join(conds, \" AND \") }\n\n" +
			"func Find(name string) {\n\tconds := []string{\"active\"}\n\tif name != \"\" {\n\t\tconds = append(conds, \"name = ?\")\n\t}\n\tdb.Query(\"SELECT * FROM t\"+where(conds), name)\n}\n",
		"immediately called literal": "var upsert = func() string { return \" ON CONFLICT DO NOTHING\" }()\n\n" +
			"func Put(id string) { db.Exec(\"INSERT INTO t (id) VALUES (?)\"+upsert, id) }\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got := severitiesFor(t, map[string]string{"store.go": sqlTextPrelude + body}, "SKY-G211")
			assertSeverities(t, got, nil)
		})
	}
}

// Text that a caller, a field write or an alias can change is not fixed.
func TestSQLBuiltFromChangeableTextIsReported(t *testing.T) {
	high := []string{"HIGH"}
	cases := map[string]string{
		"parameter of an exported function": "func Get(table string) { db.Query(\"SELECT * FROM \" + table) }\n",
		"unexported helper also given a parameter": "func count(table string) { db.QueryRow(\"SELECT count(*) FROM \" + table) }\n\n" +
			"func Counts(other string) {\n\tcount(\"orders\")\n\tcount(other)\n}\n",
		"helper used as a value": "func count(table string) { db.QueryRow(\"SELECT count(*) FROM \" + table) }\n\n" +
			"var Counter = count\n\nfunc Counts() { count(\"orders\") }\n",
		"field also written from a parameter": "type repo struct {\n\ttable string\n}\n\nfunc NewRepo() *repo { return &repo{table: \"users\"} }\n\n" +
			"func (r *repo) Use(table string) { r.table = table }\n\n" +
			"func (r *repo) Get(id string) { db.Query(\"SELECT * FROM \"+r.table+\" WHERE id = ?\", id) }\n",
		"fixed list written by a helper": "func fill(cols []string) { cols[0] = os.Getenv(\"COL\") }\n\n" +
			"func List() {\n\tcols := []string{\"name\"}\n\tfill(cols)\n\tdb.Query(\"SELECT \" + strings.Join(cols, \", \") + \" FROM t\")\n}\n",
		"fixed list handed to another package": "func List() {\n\tcols := []string{\"name\"}\n\tos.Args = cols\n\tdb.Query(\"SELECT \" + strings.Join(cols, \", \") + \" FROM t\")\n}\n",
		"fixed list overwritten by append":     "func List(col string) {\n\tcols := []string{\"name\", \"city\"}\n\t_ = append(cols[:1], col)\n\tdb.Query(\"SELECT \" + strings.Join(cols, \", \") + \" FROM t\")\n}\n",
		"method of another type with a package method's name": "type repo struct{}\n\nfunc (repo) Fill(cols []string) {}\n\n" +
			"type filler interface{ Fill(cols []string) }\n\n" +
			"func List(f filler) {\n\tcols := []string{\"name\"}\n\tf.Fill(cols)\n\tdb.Query(\"SELECT \" + strings.Join(cols, \", \") + \" FROM t\")\n}\n",
		"exported field a decoder can fill": "type Settings struct {\n\tTable string\n}\n\n" +
			"func Load() *Settings { return &Settings{Table: \"users\"} }\n\n" +
			"func (s *Settings) Get(id string) { db.Query(\"SELECT * FROM \"+s.Table+\" WHERE id = ?\", id) }\n",
		"address taken":             "func read(p *string) { *p = os.Getenv(\"T\") }\n\nfunc List() {\n\ttable := \"t\"\n\tread(&table)\n\tdb.Query(\"SELECT * FROM \" + table)\n}\n",
		"closure given a parameter": "func Get(col string) {\n\tpick := func(c string) string { return \"SELECT \" + c }\n\tdb.Query(pick(col) + \" FROM t\")\n}\n",
		"closure passed on":         "func run(f func(string) string) { f(os.Getenv(\"C\")) }\n\nfunc Get() {\n\tpick := func(c string) string {\n\t\tdb.Query(\"SELECT \" + c + \" FROM t\")\n\t\treturn c\n\t}\n\tpick(\"a\")\n\trun(pick)\n}\n",
		"builder given a parameter": "func Get(col string) {\n\tvar b strings.Builder\n\tb.WriteString(\"SELECT \")\n\tb.WriteString(col)\n\tdb.Query(b.String() + \" FROM t\")\n}\n",
		"environment value":         "func Get() { db.Query(\"SELECT * FROM \" + os.Getenv(\"TABLE\")) }\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got := severitiesFor(t, map[string]string{"store.go": sqlTextPrelude + body}, "SKY-G211")
			assertSeverities(t, got, high)
		})
	}
}

func moduleSQLSeverities(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, source := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := New().AnalyzeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, finding := range findings {
		if finding.RuleID == "SKY-G211" {
			got = append(got, finding.Severity)
		}
	}
	return got
}

const sqlTextSchema = `package schema

type Kind string

const (
	KindA Kind = "a"
	KindB Kind = "b"
)

const Table = "things"

var Columns = "id, name"

func Quote(k Kind) string { return "'" + string(k) + "'" }
`

const sqlTextStore = `package store

import (
	"database/sql"

	"example.com/shop/schema"
)

var db *sql.DB

func List(id string) {
	db.Query("SELECT "+schema.Columns+" FROM "+schema.Table+" WHERE kind = "+schema.Quote(schema.KindA)+" AND id = ?", id)
}

func ListKind(kind string) {
	db.Query("SELECT * FROM " + schema.Table + " WHERE kind = " + schema.Quote(schema.Kind(kind)))
}
`

// Constants, functions and never-reassigned text variables of another
// package of the same module are followed; reassigned ones are not.
func TestSQLTextFromAnotherModulePackage(t *testing.T) {
	files := map[string]string{
		"go.mod":          "module example.com/shop\n\ngo 1.22\n",
		"schema/types.go": sqlTextSchema,
		"store/store.go":  sqlTextStore,
	}
	assertSeverities(t, moduleSQLSeverities(t, files), []string{"HIGH"})

	files["cmd/main.go"] = "package main\n\nimport (\n\t\"os\"\n\n\t\"example.com/shop/schema\"\n)\n\nfunc main() { schema.Columns = os.Getenv(\"COLS\") }\n"
	assertSeverities(t, moduleSQLSeverities(t, files), []string{"HIGH", "HIGH"})
}

func TestImportedSQLVariableRequiresCompleteSourceInventory(t *testing.T) {
	cases := map[string]struct {
		additional string
		scoped     bool
	}{
		"complete":         {},
		"unparsed package": {additional: "package tools\nfunc incomplete("},
		"excluded package": {additional: "package tools\n", scoped: true},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]string{
				"go.mod": "module example.com/shop\n\ngo 1.22\n",
				"schema/types.go": `package schema
					const Table = "orders"
					var Columns = "id, amount"`,
				"store/store.go": `package store
					import (
						"database/sql"
						"example.com/shop/schema"
					)
					func List(db *sql.DB) {
						db.Query("SELECT " + schema.Columns + " FROM orders")
						db.Query("SELECT id FROM " + schema.Table)
					}`,
			}
			if test.additional != "" {
				files["tools/tools.go"] = test.additional
			}
			for rel, source := range files {
				path := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var scopedFiles map[string]bool
			if test.scoped {
				scopedFiles = map[string]bool{
					filepath.Join(root, "store", "store.go"):  true,
					filepath.Join(root, "schema", "types.go"): true,
				}
			}
			findings, err := New().AnalyzeDirScoped(root, scopedFiles)
			if err != nil {
				t.Fatal(err)
			}
			var severities []string
			for _, finding := range findings {
				if finding.RuleID == "SKY-G211" {
					severities = append(severities, finding.Severity)
				}
			}
			var want []string
			if test.additional != "" {
				want = []string{"HIGH"}
			}
			assertSeverities(t, severities, want)
		})
	}
}

func TestSQLTextIndexIsDemandDriven(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "store.go")
	for _, snapshot := range []struct {
		name, source string
		indexed      bool
	}{
		{"no SQL", "package store\nfunc A() string { return \"orders\" }\n", false},
		{"fixed SQL literal", sqlTextPrelude + "func A() { db.Query(\"SELECT * FROM orders\") }", false},
		{"assembled SQL", sqlTextPrelude + "const table = \"orders\"\nfunc A() { db.Query(\"SELECT id FROM \" + table) }", true},
	} {
		t.Run(snapshot.name, func(t *testing.T) {
			if err := os.WriteFile(file, []byte(snapshot.source), 0600); err != nil {
				t.Fatal(err)
			}
			analysis := New()
			if _, err := analysis.AnalyzeDir(root); err != nil {
				t.Fatal(err)
			}
			if (analysis.sqlText != nil) != snapshot.indexed {
				t.Errorf("wanted fixed SQL text index built=%t", snapshot.indexed)
			}
		})
	}
}
