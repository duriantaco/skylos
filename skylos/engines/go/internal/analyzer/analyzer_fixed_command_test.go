package analyzer

import "testing"

// A shell can only run text someone chose, so a command line whose every part
// is the program's own text or a number is not an injection.
func TestShellCommandBuiltFromFixedText(t *testing.T) {
	cases := map[string]struct {
		body string
		want bool
	}{
		"number through a number verb":  {"n, _ := strconv.Atoi(r.FormValue(\"n\"))\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"head -n %d f\", n)).Run()", false},
		"number through a text verb":    {"n, _ := strconv.ParseInt(r.FormValue(\"n\"), 10, 64)\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"head -n %v f\", n)).Run()", false},
		"number held by a local":        {"n, _ := strconv.Atoi(r.FormValue(\"n\"))\n\tline := fmt.Sprintf(\"head -n %d f\", n)\n\texec.Command(\"bash\", \"-c\", line).Run()", false},
		"joined constant parts":         {"parts := []string{\"make\", \"all\"}\n\texec.Command(\"sh\", \"-c\", strings.Join(parts, \" \")).Run()", false},
		"constant chosen by a helper":   {"exec.Command(\"sh\", \"-c\", task(r.FormValue(\"t\"))).Run()", false},
		"syscall with a number":         {"n, _ := strconv.Atoi(r.FormValue(\"n\"))\n\tsyscall.Exec(\"/bin/sh\", []string{\"sh\", \"-c\", fmt.Sprintf(\"sleep %d\", n)}, nil)", false},
		"text next to the number":       {"n, _ := strconv.Atoi(r.FormValue(\"n\"))\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo %d %s\", n, r.FormValue(\"z\"))).Run()", true},
		"raw text after a parse":        {"raw := r.FormValue(\"n\")\n\t_, _ = strconv.Atoi(raw)\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"head -n %s\", raw)).Run()", true},
		"parse error carries the input": {"_, err := strconv.Atoi(r.FormValue(\"n\"))\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo %v\", err)).Run()", true},
		"quoted text is still shell":    {"exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo %q\", r.FormValue(\"z\"))).Run()", true},
		"appended input":                {"parts := []string{\"make\"}\n\tparts = append(parts, r.FormValue(\"z\"))\n\texec.Command(\"sh\", \"-c\", strings.Join(parts, \" \")).Run()", true},
		"format chosen by the caller":   {"exec.Command(\"sh\", \"-c\", fmt.Sprintf(r.FormValue(\"f\"), 1)).Run()", true},
		"helper that passes text on":    {"exec.Command(\"sh\", \"-c\", same(r.FormValue(\"t\"))).Run()", true},
		"reassigned after the number":   {"line := strconv.Itoa(1)\n\tif r.Method == \"POST\" {\n\t\tline = r.FormValue(\"z\")\n\t}\n\texec.Command(\"sh\", \"-c\", \"echo \"+line).Run()", true},
		"part of the input":             {"raw := r.FormValue(\"z\")\n\texec.Command(\"sh\", \"-c\", raw[1:]).Run()", true},
		"input behind a pointer":        {"raw := r.FormValue(\"z\")\n\tp := &raw\n\texec.Command(\"sh\", \"-c\", *p).Run()", true},
		"input from a channel":          {"lines := make(chan string, 1)\n\tlines <- r.FormValue(\"z\")\n\texec.Command(\"sh\", \"-c\", <-lines).Run()", true},
		"input from a type assertion":   {"var raw any = r.FormValue(\"z\")\n\texec.Command(\"sh\", \"-c\", raw.(string)).Run()", true},
		"part of constant text":         {"line := \"xls -l\"\n\texec.Command(\"sh\", \"-c\", line[1:]).Run()", false},
		"syscall with text":             {"syscall.Exec(\"/bin/sh\", []string{\"sh\", \"-c\", \"echo \" + r.FormValue(\"z\")}, nil)", true},
	}
	header := "package main\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n\t\"os/exec\"\n\t\"strconv\"\n\t\"strings\"\n\t\"syscall\"\n)\n\n" +
		"func task(name string) string {\n\tif name == \"a\" {\n\t\treturn \"make a\"\n\t}\n\treturn \"make all\"\n}\n\n" +
		"func same(name string) string { return name }\n\n" +
		"var _ = fmt.Sprint\nvar _ = strings.Join\nvar _ = strconv.Itoa\nvar _ = syscall.Exec\nvar _ = exec.Command\n\n" +
		"func main() { http.HandleFunc(\"/\", handle) }\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n\t"
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := hasRule(analyzeGoSource(t, header+tc.body+"\n}\n"), "SKY-G212")
			if got != tc.want {
				t.Fatalf("SKY-G212 presence = %v, want %v", got, tc.want)
			}
		})
	}
}
