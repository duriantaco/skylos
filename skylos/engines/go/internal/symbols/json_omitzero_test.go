package symbols

import "testing"

func TestJSONOmitZeroUsesCallbackResult(t *testing.T) {
	for _, tc := range []struct {
		name, use string
		unused    bool
	}{
		{"marshal", "var cb = payload.Make; func main(){ json.Marshal(cb()) }", false},
		{"init", "func init(){ cb := payload.Make; json.MarshalIndent(cb(), \"\", \"  \") }; func main(){}", false},
		{"encoder", "func main(){ var buf bytes.Buffer; json.NewEncoder(&buf).Encode(payload.Make()) }", false},
		{"initializer", "var _, _ = json.Marshal(payload.Make()); func main(){}", false},
		{"invoked literal", "func main(){ func(){json.Marshal(payload.Make())}() }", false},
		{"unused handle", "func main(){ cb:=func(){json.Marshal(payload.Make())}; _=cb }", true},
		{"dead caller", "func never(){ json.Marshal(payload.Make()) }; func main(){}", true},
		{"decode", "func main(){ json.Unmarshal(nil, payload.Make()) }", true},
		{"different value", "func main(){ _ = payload.Make(); json.Marshal(1) }", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imports := ""
			if tc.name == "encoder" {
				imports = "import \"bytes\"\n"
			}
			defs := scanDefs(t, map[string]string{
				"go.mod":  module,
				"main.go": "package main\n" + imports + "import (\"encoding/json\"; \"example.com/app/internal/payload\")\n" + tc.use,
				"internal/payload/value.go": `package payload
type Token int
func (Token) IsZero() bool { return check() }
func check() bool { return true }
func (Token) Leftover() {}
type Packet struct { T Token ` + "\x60json:\"t,omitzero\"\x60" + ` }
func Make() any { return Packet{T:42} }
`,
			})
			assertReported(t, defs, map[string]bool{
				"internal/payload.Token.IsZero": tc.unused, "internal/payload.check": tc.unused,
				"internal/payload.Token.Leftover": true,
			})
		})
	}
}

func TestJSONOmitZeroHonorsFieldAndMethod(t *testing.T) {
	for _, tc := range []struct {
		name, field, method, extra string
		unused                     bool
	}{
		{"addressable copy", "V Token `json:\",omitzero\"`", "(*Token) IsZero() bool", "", false},
		{"pointer", "V *Token `json:\"value,omitempty,omitzero\"`", "(*Token) IsZero() bool", "", false},
		{"untagged", "V Token", "(Token) IsZero() bool", "", true},
		{"option name", "V Token `json:\"omitzero\"`", "(Token) IsZero() bool", "", true},
		{"other tag", "V Token `yaml:\",omitzero\"`", "(Token) IsZero() bool", "", true},
		{"hidden", "v Token `json:\",omitzero\"`", "(Token) IsZero() bool", "", true},
		{"wrong arguments", "V Token `json:\",omitzero\"`", "(Token) IsZero(int) bool", "", true},
		{"wrong result", "V Token `json:\",omitzero\"`", "(Token) IsZero() int", "", true},
		{"custom marshaler", "V Token `json:\",omitzero\"`", "(Token) IsZero() bool", "func(Packet) MarshalJSON() ([]byte,error){return nil,nil}", true},
		{"duplicate name", "V Token `json:\"x,omitzero\"`; W int `json:\"x\"`", "(Token) IsZero() bool", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := "Packet{}"
			if tc.name == "pointer" {
				value = "Packet{V:new(Token)}"
			}
			defs := scanDefs(t, map[string]string{
				"go.mod":  module,
				"main.go": "package main\nimport codec \"encoding/json\"\ntype Token int\nfunc " + tc.method + " {panic(0)}\ntype Packet struct{" + tc.field + "}\n" + tc.extra + "\nfunc main(){codec.Marshal(" + value + ")}",
			})
			assertReported(t, defs, map[string]bool{"Token.IsZero": tc.unused})
		})
	}
}
