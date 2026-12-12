package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixedValueHeader = `package web

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

var db *sql.DB
var _ = []any{fmt.Sprintf, log.Fatal, os.ReadFile, exec.Command, filepath.Join, strconv.Itoa}
var allowed = map[string]bool{"a": true, "b": true}
var known = map[string]struct{}{"a": {}, "b": {}}
var files = map[string]string{"a": "/srv/a", "b": "/srv/b"}

`

const everySink = `
	_, _ = os.ReadFile(x)
	_, _ = http.Get(x)
	_ = exec.Command("sh", "-c", "ls "+x).Run()
	_, _ = db.Query("SELECT * FROM t ORDER BY " + x)
	http.Redirect(w, r, x, 302)
`

func rulesFor(t *testing.T, files map[string]string) map[string]int {
	t.Helper()
	root := t.TempDir()
	files["go.mod"] = "module example.com/web\n\ngo 1.22\n"
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := New().AnalyzeDir(root)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, finding := range findings {
		rules[finding.RuleID]++
	}
	return rules
}

func handler(body string) string {
	if !strings.Contains(body, "SINKS") {
		body += "SINKS"
	}
	return fixedValueHeader + "func view(w http.ResponseWriter, r *http.Request) {\n\tv := r.URL.Query().Get(\"v\")\n" +
		strings.ReplaceAll(body, "SINKS", everySink) + "}\n"
}

var sinkRules = []string{"SKY-G215", "SKY-G216", "SKY-G212", "SKY-G211", "SKY-G220"}

func TestFixedValuesAreSafeForEverySink(t *testing.T) {
	cases := map[string]string{
		"map check returns":      "\tx := v\n\tif !allowed[x] {\n\t\treturn\n\t}\n",
		"map check panics":       "\tx := v\n\tif !allowed[x] {\n\t\tpanic(\"bad\")\n\t}\n",
		"map check exits":        "\tx := v\n\tif !allowed[x] {\n\t\tlog.Fatal(\"bad\")\n\t}\n",
		"map check inside":       "\tx := v\n\tif allowed[x] {SINKS}\n",
		"key present":            "\tx := v\n\tif _, ok := known[x]; !ok {\n\t\treturn\n\t}\n",
		"key present earlier":    "\tx := v\n\t_, ok := known[x]\n\tif !ok {\n\t\treturn\n\t}\n",
		"copied after check":     "\tif !allowed[v] {\n\t\treturn\n\t}\n\tx := v\n",
		"default then checked":   "\tx := \"a\"\n\tif allowed[v] {\n\t\tx = v\n\t}\n",
		"switch default returns": "\tx := v\n\tswitch x {\n\tcase \"a\", \"b\":\n\tdefault:\n\t\treturn\n\t}\n",
		"switch picks":           "\tx := \"a\"\n\tswitch v {\n\tcase \"z\":\n\t\tx = v\n\t}\n",
		"switch inside":          "\tx := v\n\tswitch x {\n\tcase \"a\", \"b\":SINKS}\n",
		"switch without tag":     "\tx := v\n\tswitch {\n\tcase !allowed[x]:\n\t\treturn\n\t}\n",
		"equals constant":        "\tx := v\n\tif x != \"a\" {\n\t\treturn\n\t}\n",
		"equals either":          "\tx := v\n\tif x != \"a\" && x != \"b\" {\n\t\treturn\n\t}\n",
		"overwritten":            "\tx := v\n\tx = \"a\"\n",
		"table entry":            "\tx := files[v]\n",
		"table entry with ok":    "\tx, ok := files[v]\n\tif !ok {\n\t\treturn\n\t}\n",
		"number":                 "\tn, _ := strconv.Atoi(v)\n\tx := strconv.Itoa(n)\n",
		"formatted":              "\tif !allowed[v] {\n\t\treturn\n\t}\n\tx := fmt.Sprintf(\"%s/b\", v)\n",
		"built from constants":   "\t_ = v\n\tx := \"a\"\n\tx += \"b\"\n",
		"loop skips others":      "\tfor _, x := range r.URL.Query()[\"v\"] {\n\t\tif !allowed[x] {\n\t\t\tcontinue\n\t\t}SINKS}\n\t_ = v\n",
	}
	for label, body := range cases {
		t.Run(label, func(t *testing.T) {
			found := rulesFor(t, map[string]string{"web.go": handler(body)})
			for _, rule := range sinkRules {
				if found[rule] > 0 {
					t.Errorf("%s reported for a value the client cannot choose freely", rule)
				}
			}
		})
	}
}

func TestLookalikeChecksDoNotHideInput(t *testing.T) {
	cases := map[string]string{
		"check only logs":         "\tx := v\n\tif !allowed[x] {\n\t\tlog.Println(\"bad\")\n\t}\n",
		"wrong branch":            "\tx := v\n\tif !allowed[x] {SINKS}\n",
		"check another value":     "\tx := v\n\tif !allowed[r.FormValue(\"o\")] {\n\t\treturn\n\t}\n",
		"changed after check":     "\tx := v\n\tif !allowed[x] {\n\t\treturn\n\t}\n\tx = r.FormValue(\"o\")\n",
		"appended after check":    "\tx := v\n\tif !allowed[x] {\n\t\treturn\n\t}\n\tx += r.FormValue(\"o\")\n",
		"appended constant":       "\tx := v\n\tx += \"/b\"\n",
		"constant then input":     "\tx := \"\"\n\tx += v\n",
		"either allowed or debug": "\tx := v\n\tif !allowed[x] && os.Getenv(\"DEBUG\") == \"\" {\n\t\treturn\n\t}\n",
		"switch falls out":        "\tx := v\n\tswitch x {\n\tcase \"a\":\n\tdefault:\n\t\tlog.Println(\"bad\")\n\t}\n",
		"switch no default":       "\tx := v\n\tswitch x {\n\tcase \"a\":\n\t\treturn\n\t}\n",
		"switch case breaks":      "\tx := v\n\tswitch x {\n\tcase \"a\":\n\tdefault:\n\t\tif v != \"\" {\n\t\t\tbreak\n\t\t}\n\t\treturn\n\t}\n",
		"switch falls through":    "\tx := v\n\tswitch x {\n\tcase \"z\" + r.FormValue(\"o\"):\n\t\tfallthrough\n\tcase \"a\":SINKS}\n",
		"switch on other value":   "\tx := v\n\tswitch r.FormValue(\"o\") {\n\tcase \"a\":\n\tdefault:\n\t\treturn\n\t}\n",
		"not equal":               "\tx := v\n\tif x == \"a\" {\n\t\treturn\n\t}\n",
		"table changed":           "\tallowed[v] = true\n\tx := v\n\tif !allowed[x] {\n\t\treturn\n\t}\n",
		"pointer written":         "\tx := v\n\tif !allowed[x] {\n\t\treturn\n\t}\n\tfmt.Sscan(r.FormValue(\"o\"), &x)\n",
		"closure writes":          "\tx := \"a\"\n\tf := func() { x = v }\n\tf()\n",
		"closure runs later":      "\tx := \"a\"\n\tdefer func() {SINKS}()\n\tx = v\n",
		"shadowed panic":          "\tpanic := func(string) {}\n\tx := v\n\tif !allowed[x] {\n\t\tpanic(\"bad\")\n\t}\n",
	}
	for label, body := range cases {
		t.Run(label, func(t *testing.T) {
			found := rulesFor(t, map[string]string{"web.go": handler(body)})
			for _, rule := range []string{"SKY-G215", "SKY-G212", "SKY-G211"} {
				if found[rule] == 0 {
					t.Errorf("%s missing: the client still chooses the value", rule)
				}
			}
		})
	}
}

func TestTableDeclaredInAnotherFile(t *testing.T) {
	check := "package web\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc view(w http.ResponseWriter, r *http.Request) {\n\tx := r.FormValue(\"v\")\n\tif !modes[x] {\n\t\treturn\n\t}\n\t_, _ = os.ReadFile(x)\n}\n"
	table := "package web\n\nvar modes = map[string]bool{\"a\": true}\n"
	if found := rulesFor(t, map[string]string{"view.go": check, "modes.go": table}); found["SKY-G215"] > 0 {
		t.Error("no file changes modes")
	}
	writers := map[string]string{
		"assigned":       "package web\n\nfunc add(m string) { modes[m] = true }\n",
		"replaced":       "package web\n\nfunc load(m map[string]bool) { modes = m }\n",
		"handed over":    "package web\n\nfunc load() { fill(modes) }\n\nfunc fill(m map[string]bool) { m[\"x\"] = true }\n",
		"address taken":  "package web\n\nvar pointer = &modes\n",
		"other alias":    "package web\n\nvar alias = modes\n",
		"deleted from":   "package web\n\nfunc drop() { delete(modes, \"a\") }\n",
		"declared twice": "package web\n\nvar modes = map[string]bool{}\n",
	}
	for label, writer := range writers {
		t.Run(label, func(t *testing.T) {
			found := rulesFor(t, map[string]string{"view.go": check, "modes.go": table, "writer.go": writer})
			if found["SKY-G215"] == 0 {
				t.Error("another file can change modes")
			}
		})
	}
	exported := strings.ReplaceAll(check, "modes", "Modes")
	if found := rulesFor(t, map[string]string{"view.go": exported, "modes.go": strings.ReplaceAll(table, "modes", "Modes")}); found["SKY-G215"] == 0 {
		t.Error("another package can change Modes")
	}
}
