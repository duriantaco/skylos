package symbols

import "testing"

const serviceType = `
type Reply struct{ N int }

func (r Reply) Describe() string { return "r" }

type Service struct{ name string; Last *Reply }

func (s *Service) Multiply(a int, out *int) error { return nil }
func (s *Service) helper() {}

type Idle struct{}

func (Idle) Never() {}
`

func TestMethodsFoundByName(t *testing.T) {
	cases := map[string]string{
		"rpc":                 "import \"net/rpc\"\n" + serviceType + "func main() { _ = rpc.Register(new(Service)) }\n",
		"rpc through a field": "import \"net/rpc\"\n" + serviceType + "type app struct{ svc any }\nfunc main() { a := app{svc: &Service{}}; _ = rpc.Register(a.svc) }\n",
		"rpc through a helper": "import \"net/rpc\"\n" + serviceType +
			"func register(v interface{}) { _ = rpc.RegisterName(\"s\", v) }\nfunc main() { register(&Service{}) }\n",
		"template data":     "import (\n\"html/template\"\n\"os\"\n)\n" + serviceType + "func main() { _ = template.Must(template.New(\"x\").Parse(\"{{.S.Multiply}}\")).Execute(os.Stdout, map[string]any{\"S\": &Service{}}) }\n",
		"template list":     "import (\n\"text/template\"\n\"os\"\n)\n" + serviceType + "func main() { _ = template.New(\"x\").Execute(os.Stdout, []*Service{{}}) }\n",
		"missing module":    "import \"github.com/vendor/bridge\"\n" + serviceType + "func main() { bridge.Run(&Service{}) }\n",
		"missing options":   "import \"github.com/vendor/bridge\"\n" + serviceType + "func main() { bridge.Run(&bridge.Options{Bind: []interface{}{&Service{}}}) }\n",
		"missing via local": "import \"github.com/vendor/bridge\"\n" + serviceType + "func main() { s := &Service{}; bind := []any{s}; bridge.Run(bind) }\n",
		"missing append":    "import \"github.com/vendor/bridge\"\n" + serviceType + "func main() { var bind []any; bind = append(bind, &Service{}); bridge.Run(bind) }\n",
		"missing return":    "import \"github.com/vendor/bridge\"\n" + serviceType + "func service() any { return &Service{} }\nfunc main() { bridge.Run(service()) }\n",
		"missing wrapper":   "import \"github.com/vendor/bridge\"\n" + serviceType + "type box struct{ Inner *Service }\nfunc main() { bridge.Run(box{}) }\n",
		"missing embedded":  "import \"github.com/vendor/bridge\"\n" + serviceType + "type box struct{ Service }\nfunc main() { bridge.Run(&box{}) }\n",
	}
	for label, body := range cases {
		t.Run(label, func(t *testing.T) {
			defs := scanDefs(t, map[string]string{"go.mod": "module github.com/acme/app\n\ngo 1.22\n", "main.go": "package main\n\n" + body})
			if d := defs["Service.Multiply"]; unused(d) {
				t.Errorf("outside code can call Multiply by name: %+v", d)
			}
			if d := defs["Reply.Describe"]; unused(d) {
				t.Errorf("Describe is reachable through the Last field: %+v", d)
			}
			for _, name := range []string{"Service.helper", "Idle.Never"} {
				if d := defs[name]; !unused(d) {
					t.Errorf("nothing can call %s: %+v", name, d)
				}
			}
		})
	}
}

func TestMethodsNotFoundByName(t *testing.T) {
	cases := map[string]string{
		"printed":           "import \"fmt\"\n" + serviceType + "func main() { fmt.Println(&Service{}) }\n",
		"encoded":           "import (\n\"encoding/json\"\n\"os\"\n)\n" + serviceType + "func main() { _ = json.NewEncoder(os.Stdout).Encode(&Service{}) }\n",
		"own typed call":    serviceType + "func take(s *Service) {}\nfunc main() { take(&Service{}) }\n",
		"missing, not sent": "import \"github.com/vendor/bridge\"\n" + serviceType + "func take(s *Service) {}\nfunc main() { s := &Service{}; take(s); bridge.Run(1) }\n",
	}
	for label, body := range cases {
		t.Run(label, func(t *testing.T) {
			defs := scanDefs(t, map[string]string{"go.mod": "module github.com/acme/app\n\ngo 1.22\n", "main.go": "package main\n\n" + body})
			if d := defs["Service.Multiply"]; !unused(d) {
				t.Errorf("nothing here calls methods by name: %+v", d)
			}
		})
	}
}

func TestOptionalStandardInterfaces(t *testing.T) {
	defs := scanDefs(t, map[string]string{"go.mod": "module github.com/acme/app\n\ngo 1.22\n", "main.go": `package main

import "net/http"

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }
func (r *recorder) Flush()               {}
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
func (r *recorder) Spare() int           { return r.status }

func main() {
	files := http.FileServer(http.Dir("."))
	_ = http.ListenAndServe(":0", http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		files.ServeHTTP(&recorder{ResponseWriter: w}, q)
	}))
}
`})
	for _, name := range []string{"recorder.Flush", "recorder.Unwrap", "recorder.WriteHeader"} {
		if d := defs[name]; unused(d) {
			t.Errorf("net/http may ask for %s: %+v", name, d)
		}
	}
	if d := defs["recorder.Spare"]; !unused(d) {
		t.Errorf("no standard interface has Spare: %+v", d)
	}
}
