package symbols

import "testing"

func assertReported(t *testing.T, defs map[string]Def, want map[string]bool) {
	t.Helper()
	for name, reported := range want {
		def, ok := defs[name]
		if !ok {
			t.Errorf("no definition named %s", name)
		} else if unused(def) != reported {
			t.Errorf("%s: want reported=%v, got %+v", name, reported, def)
		}
	}
}

const module = "module example.com/app\n\ngo 1.21\n"

func TestMethodsFoundOnWhatAValueHolds(t *testing.T) {
	defs := scanDefs(t, map[string]string{"go.mod": module, "main.go": `package main

import (
	"encoding/json"
	"fmt"
	"os"
)

type level int

func (level) String() string { return "" }
func (level) spare() string  { return "" }

type color int

func (color) String() string { return "" }

type state int

func (state) String() string { return "" }

type stamp struct{}

func (stamp) MarshalJSON() ([]byte, error) { return nil, nil }

type mode int

func (*mode) UnmarshalJSON([]byte) error { return nil }

type never int

func (never) String() string { return "" }

type event struct{ State state }

type reply struct{ At []stamp }

type request struct{ List []struct{ Inner mode } }

func main() {
	fmt.Println([]level{1}, map[color]int{}, event{})
	json.NewEncoder(os.Stdout).Encode(reply{})
	var r request
	json.Unmarshal(nil, &r)
}
`})
	assertReported(t, defs, map[string]bool{
		"level.String": false, "color.String": false, "state.String": false,
		"stamp.MarshalJSON": false, "mode.UnmarshalJSON": false,
		"level.spare": true, "never.String": true,
	})
}

func TestMethodsOfValuesGivenToOutsideCode(t *testing.T) {
	defs := scanDefs(t, map[string]string{"go.mod": module, "main.go": `package main

import (
	"crypto/rand"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sync"
	"text/template"
)

type zero struct{}

func (zero) Read(p []byte) (int, error) { return len(p), nil }

type trace struct{ http.RoundTripper }

func (trace) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

type slow struct{ net.Conn }

func (*slow) Read([]byte) (int, error) { return 0, nil }
func (*slow) Retry()                   {}

func dial(network, addr string) (net.Conn, error) { return &slow{}, nil }

type lazy struct{ net.Conn }

func (*lazy) Write([]byte) (int, error) { return 0, nil }

type files struct{}

func (files) Open(string) (http.File, error) { return &file{}, nil }

type file struct{}

func (*file) Close() error                         { return nil }
func (*file) Read([]byte) (int, error)             { return 0, nil }
func (*file) Seek(int64, int) (int64, error)       { return 0, nil }
func (*file) Readdir(int) ([]fs.FileInfo, error)   { return nil, nil }
func (*file) Stat() (fs.FileInfo, error)           { return nil, nil }
func (*file) Rename() error                        { return nil }

type user struct{}

func (user) Upper() string { return "" }

func current() user { return user{} }

type quiet struct{}

func (quiet) Write(p []byte) (int, error) { return len(p), nil }
func (quiet) Mute()                       {}

type pooled struct{}

func (*pooled) String() string { return "" }

func main() {
	rand.Reader = zero{}
	http.DefaultTransport = trace{}
	http.Handle("/", http.FileServer(files{}))
	_ = &http.Transport{Dial: dial}
	_ = &http.Transport{Dial: func(n, a string) (net.Conn, error) { return &lazy{}, nil }}
	template.Must(template.New("").Funcs(template.FuncMap{"user": current}).Parse("{{user.Upper}}")).Execute(os.Stdout, nil)
	writers := []io.Writer{quiet{}}
	io.WriteString(io.MultiWriter(writers...), "")
	_ = sync.Pool{New: func() any { return &pooled{} }}
}
`})
	assertReported(t, defs, map[string]bool{
		"zero.Read": false, "trace.RoundTrip": false, "slow.Read": false, "lazy.Write": false,
		"files.Open": false, "file.Close": false, "file.Read": false, "file.Seek": false,
		"file.Readdir": false, "file.Stat": false, "user.Upper": false, "quiet.Write": false,
		"pooled.String": false,
		"slow.Retry":    true, "file.Rename": true, "quiet.Mute": true,
	})
}

func TestAssigningAnOwnVariableIsNoUseOfItsMethods(t *testing.T) {
	defs := scanDefs(t, map[string]string{"go.mod": module, "main.go": `package main

type shape interface{ Area() int }

type square struct{}

func (square) Area() int   { return 1 }
func (square) Corner() int { return 4 }

var chosen shape

func main() {
	chosen = square{}
	println(chosen.Area())
}
`})
	assertReported(t, defs, map[string]bool{"square.Area": false, "square.Corner": true})
}
