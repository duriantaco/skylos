package analyzer

import "testing"

const jsonResponseMain = `package main

import (
	"encoding/json"
	"net/http"

	"example.com/app/internal/render"
)

func handle(w http.ResponseWriter, r *http.Request) {
	var rq render.Request
	if err := json.NewDecoder(r.Body).Decode(&rq); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	s, err := render.Page(rq)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Write([]byte(s))
}

func main() { http.HandleFunc("/", handle) }
`

const renderPrelude = `package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"html"
	"strings"
)

type Request struct {
	Name string
	Raw  json.RawMessage
	On   bool
}

var _ = bytes.NewReader
var _ = errors.New
var _ = html.EscapeString
var _ = strings.TrimSpace

func check(r Request) (Request, error) {
	if r.Name == "" {
		return r, errors.New("no name: " + r.Name)
	}
	return r, nil
}

`

// A package whose imports cannot be resolved has no type information, so
// every case runs with and without a dependency that is not downloaded.
const missingDependency = `package render

import "github.com/missing/dependency"

var _ = dependency.Value
`

func eachDependencyState(t *testing.T, files map[string]string, check func(*testing.T, map[string]string)) {
	t.Helper()
	for _, state := range []string{"all imports known", "missing dependency"} {
		t.Run(state, func(t *testing.T) {
			module := map[string]string{"go.mod": "module example.com/app\n\ngo 1.22\n"}
			for name, text := range files {
				module[name] = text
			}
			if state == "missing dependency" {
				module["internal/render/dependency.go"] = missingDependency
			}
			check(t, module)
		})
	}
}

func moduleSeverities(t *testing.T, files map[string]string, rule string) []string {
	t.Helper()
	dir := t.TempDir()
	writeGoFiles(t, dir, files)
	findings, err := New().AnalyzeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, finding := range findings {
		if finding.RuleID == rule {
			got = append(got, finding.Severity)
		}
	}
	return got
}

func TestEscapedTextFromAProjectFunctionIsNotHTML(t *testing.T) {
	cases := map[string]string{
		"indented JSON": `func Page(r Request) (string, error) {
	r, err := check(r)
	if err != nil {
		return "", err
	}
	j, err := json.MarshalIndent(map[string]any{"name": r.Name, "raw": r.Raw}, "", "  ")
	return string(j), err
}
`,
		"JSON bytes": `func Page(r Request) ([]byte, error) {
	r, err := check(r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(r)
}
`,
		"JSON kept in a string": `func Page(r Request) (string, error) {
	if _, err := check(r); err != nil {
		return "", err
	}
	j, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	text := string(j)
	text = strings.TrimSpace(text)
	return text, nil
}
`,
		"default encoder into a buffer": `func Page(r Request) (string, error) {
	if _, err := check(r); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}
`,
		"helper of the same package": `func encode(v any) (string, error) {
	j, err := json.Marshal(v)
	return string(j), err
}

func Page(r Request) (string, error) {
	if _, err := check(r); err != nil {
		return "", err
	}
	return encode(r)
}
`,
		"escaped element text": `func Page(r Request) (string, error) {
	_, err := check(r)
	return html.EscapeString(r.Name), err
}
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"main.go": jsonResponseMain, "internal/render/render.go": renderPrelude + body}
			eachDependencyState(t, files, func(t *testing.T, module map[string]string) {
				assertSeverities(t, moduleSeverities(t, module, "SKY-G228"), nil)
			})
		})
	}
}

func TestUnescapedTextFromAProjectFunctionStaysReported(t *testing.T) {
	cases := map[string]string{
		"raw message without Marshal": `func Page(r Request) (string, error) {
	_, err := check(r)
	return string(r.Raw), err
}
`,
		"own MarshalJSON called directly": `type page struct{ name string }

func (p page) MarshalJSON() ([]byte, error) { return []byte("\"" + p.name + "\""), nil }

func Page(r Request) (string, error) {
	p := page{name: r.Name}
	j, err := p.MarshalJSON()
	return string(j), err
}
`,
		"text added after Marshal": `func Page(r Request) (string, error) {
	j, err := json.Marshal(r)
	return string(j) + r.Name, err
}
`,
		"bytes appended after Marshal": `func Page(r Request) (string, error) {
	j, err := json.Marshal(r)
	j = append(j, r.Name...)
	return string(j), err
}
`,
		"another branch returns the input": `func Page(r Request) (string, error) {
	if r.On {
		return r.Name, nil
	}
	j, err := json.Marshal(r)
	return string(j), err
}
`,
		"variable rebound to the input": `func Page(r Request) (string, error) {
	j, err := json.Marshal(r)
	if r.On {
		j = []byte(r.Name)
	}
	return string(j), err
}
`,
		"bytes overwritten by a helper": `func fill(b []byte, name string) { copy(b, name) }

func Page(r Request) (string, error) {
	j, err := json.Marshal(r)
	fill(j, r.Name)
	return string(j), err
}
`,
		"input added to the text with +=": `func Page(r Request) (string, error) {
	_, err := check(r)
	j, _ := json.Marshal(r)
	s := string(j)
	s += r.Name
	return s, err
}
`,
		"input added to a declared string with +=": `func Page(r Request) (string, error) {
	_, err := check(r)
	var s string
	s += r.Name
	return s, err
}
`,
		"encoder with HTML escaping off": `func Page(r Request) (string, error) {
	_, err := check(r)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(r)
	return buf.String(), err
}
`,
		"input written to the buffer after the encoder": `func Page(r Request) (string, error) {
	_, err := check(r)
	var buf bytes.Buffer
	json.NewEncoder(&buf).Encode(r)
	buf.WriteString(r.Name)
	return buf.String(), err
}
`,
		"value named like the json package": `type plain struct{}

func (plain) Marshal(r Request) ([]byte, error) { return []byte(r.Name), nil }

func Page(r Request) (string, error) {
	_, err := check(r)
	json := plain{}
	j, err := json.Marshal(r)
	return string(j), err
}
`,
		"function value from the caller": `func encode(v any) string { return "" }

func Page(r Request) (string, error) {
	_, err := check(r)
	encode := func(v Request) string { return v.Name }
	return encode(r), err
}
`,
		"indent taken from the request": `func Page(r Request) (string, error) {
	j, err := json.MarshalIndent(r, r.Name, "")
	return string(j), err
}
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"main.go": jsonResponseMain, "internal/render/render.go": renderPrelude + body}
			eachDependencyState(t, files, func(t *testing.T, module map[string]string) {
				assertSeverities(t, moduleSeverities(t, module, "SKY-G228"), []string{"HIGH"})
			})
		})
	}
}
