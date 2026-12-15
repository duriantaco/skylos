package analyzer

import "testing"

const handlerClosuresPrelude = `package web

import (
	"fmt"
	"net/http"
)

`

// Each handler closure has its own response; a Content-Type set on one does
// not describe another that has the same parameter name.
func TestContentTypeBelongsToItsOwnResponse(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"download after a page handler": {`func routes(mux *http.ServeMux) {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<h1>home</h1>")
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-profile")
		fmt.Fprint(w, r.URL.Query().Get("body"))
	})
}
`, nil},
		"text page after a page handler": {`func routes(mux *http.ServeMux) {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<h1>home</h1>")
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you sent %s", r.FormValue("q"))
	})
}
`, nil},
		"html page after a JSON handler": {`func routes(mux *http.ServeMux) {
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{}")
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.FormValue("q"))
	})
}
`, []string{"HIGH"}},
		"html type set in its own handler": {`func routes(mux *http.ServeMux) {
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, r.FormValue("q"))
	})
}
`, []string{"HIGH"}},
		"closure that writes to the outer response": {`func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	write := func() { fmt.Fprint(w, r.FormValue("q")) }
	write()
}
`, []string{"HIGH"}},
		"closure that sets the outer response type": {`func handle(w http.ResponseWriter, r *http.Request) {
	plain := func() { w.Header().Set("Content-Type", "text/plain") }
	plain()
	fmt.Fprint(w, r.FormValue("q"))
}
`, nil},
		"const html content type stays reported": {`const htmlType = "text/html; charset=utf-8"
func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", htmlType)
	fmt.Fprint(w, r.FormValue("q"))
}
`, []string{"HIGH"}},
		"deferred plain content type does not silence earlier write": {`func handle(w http.ResponseWriter, r *http.Request) {
	defer func() { w.Header().Set("Content-Type", "text/plain") }()
	fmt.Fprint(w, r.FormValue("q"))
}
`, []string{"HIGH"}},
		"deleted content type resets non-html proof": {`func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Del("Content-Type")
	fmt.Fprint(w, r.FormValue("q"))
}
`, []string{"HIGH"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"a.go": handlerClosuresPrelude + tc.body}
			assertSeverities(t, severitiesFor(t, files, "SKY-G228"), tc.want)
		})
	}
}
