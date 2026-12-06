package analyzer

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func decompressionLines(t *testing.T, files map[string]string) []int {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := New().AnalyzeDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, finding := range findings {
		if finding.RuleID == "SKY-G290" {
			lines = append(lines, finding.Line)
		}
	}
	sort.Ints(lines)
	return lines
}

const decompressionHeader = "package store\n\nimport (\n" +
	"\t\"archive/zip\"\n\t\"bytes\"\n\t\"compress/bzip2\"\n\t\"compress/flate\"\n" +
	"\t\"compress/gzip\"\n\t\"compress/lzw\"\n\t\"compress/zlib\"\n\t\"crypto/sha256\"\n" +
	"\t\"embed\"\n\t\"io\"\n\t\"net/http\"\n\t\"os\"\n)\n\n" +
	"var _ = bzip2.NewReader\nvar _ = flate.NewReader\nvar _ = lzw.NewReader\n" +
	"var _ = zlib.NewReader\nvar _ = sha256.New\nvar _ = zip.OpenReader\n" +
	"var _ = bytes.NewReader\nvar _ embed.FS\nvar _ = http.MaxBytesReader\nvar _ = os.Create\n\n"

// headerLines is the number of lines before a test body.
const headerLines = 28

func TestDecompressedCopyWithoutLimitIsReported(t *testing.T) {
	cases := map[string]string{
		"gzip of a parameter": "func Stage(out io.Writer, body io.Reader) error {\n" +
			"\tgz, err := gzip.NewReader(body)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\t_, err = io.Copy(out, gz)\n\treturn err\n}\n",
		"zlib from a request": "func Upload(w http.ResponseWriter, r *http.Request) {\n" +
			"\tzr, _ := zlib.NewReader(r.Body)\n\tdefer zr.Close()\n\tf, _ := os.Create(\"/srv/upload\")\n" +
			"\tio.Copy(f, zr)\n}\n",
		"inline flate": "func Inflate(dst io.Writer, src io.Reader) {\n\tio.Copy(dst, flate.NewReader(src))\n}\n",
		"bzip2 through a local": "func Unpack(dst io.Writer, src io.Reader) {\n\tbz := bzip2.NewReader(src)\n" +
			"\tbuf := make([]byte, 32*1024)\n\tio.CopyBuffer(dst, bz, buf)\n}\n",
		"lzw inline": "func Unlzw(dst io.Writer, src io.Reader) {\n\tio.Copy(dst, lzw.NewReader(src, lzw.LSB, 8))\n}\n",
		"zip entry in range": "func Extract(path string, dst io.Writer) error {\n" +
			"\tzr, err := zip.OpenReader(path)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\tfor _, f := range zr.File {\n\t\trc, _ := f.Open()\n\t\tio.Copy(dst, rc)\n\t\trc.Close()\n\t}\n\treturn nil\n}\n",
		"zip entry parameter": "func Entry(f *zip.File, dst io.Writer) {\n\trc, _ := f.Open()\n" +
			"\tdefer rc.Close()\n\tio.Copy(dst, rc)\n}\n",
		"gzip from a limited compressed body": "func Limited(w http.ResponseWriter, r *http.Request, out io.Writer) {\n" +
			"\tgz, _ := gzip.NewReader(http.MaxBytesReader(w, r.Body, 1<<20))\n\tio.Copy(out, gz)\n}\n",
		"in a closure": "func Later(dst io.Writer, src io.Reader) func() {\n\treturn func() {\n" +
			"\t\tgz, _ := gzip.NewReader(src)\n\t\tio.Copy(dst, gz)\n\t}\n}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			lines := decompressionLines(t, map[string]string{"store.go": decompressionHeader + body})
			if len(lines) != 1 {
				t.Fatalf("want one SKY-G290, got lines %v", lines)
			}
		})
	}
}

func TestDecompressionFindingIsOnTheCopy(t *testing.T) {
	body := "func Stage(out io.Writer, body io.Reader) error {\n" +
		"\tgz, err := gzip.NewReader(body)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
		"\t_, err = io.Copy(out, gz)\n\treturn err\n}\n"
	lines := decompressionLines(t, map[string]string{"store.go": decompressionHeader + body})
	if len(lines) != 1 || lines[0] != headerLines+6 {
		t.Fatalf("want SKY-G290 on line %d, got %v", headerLines+6, lines)
	}
}

func TestBoundedFixedOrDiscardedDecompressionIsNotReported(t *testing.T) {
	cases := map[string]string{
		"limit reader": "func A(dst io.Writer, src io.Reader) {\n\tgz, _ := gzip.NewReader(src)\n" +
			"\tio.Copy(dst, io.LimitReader(gz, 1<<20))\n}\n",
		"limit reader local": "func A(dst io.Writer, src io.Reader) {\n\tgz, _ := gzip.NewReader(src)\n" +
			"\tlimited := io.LimitReader(gz, 1<<20)\n\tio.Copy(dst, limited)\n}\n",
		"limited reader struct": "func A(dst io.Writer, src io.Reader) {\n\tgz, _ := gzip.NewReader(src)\n" +
			"\tio.Copy(dst, &io.LimitedReader{R: gz, N: 1 << 20})\n}\n",
		"copy n": "func A(dst io.Writer, src io.Reader) {\n\tgz, _ := gzip.NewReader(src)\n" +
			"\tio.CopyN(dst, gz, 1<<20)\n}\n",
		"max bytes reader on the decompressed side": "func A(w http.ResponseWriter, r *http.Request, dst io.Writer) {\n" +
			"\tgz, _ := gzip.NewReader(r.Body)\n\tio.Copy(dst, http.MaxBytesReader(w, gz, 1<<20))\n}\n",
		"discard": "func A(src io.Reader) {\n\tgz, _ := gzip.NewReader(src)\n\tio.Copy(io.Discard, gz)\n}\n",
		"hash": "func A(src io.Reader) []byte {\n\tgz, _ := gzip.NewReader(src)\n\th := sha256.New()\n" +
			"\tio.Copy(h, gz)\n\treturn h.Sum(nil)\n}\n",
		"byte slice literal": "func A(dst io.Writer) {\n" +
			"\tgz, _ := gzip.NewReader(bytes.NewReader([]byte{0x1f, 0x8b, 0x08}))\n\tio.Copy(dst, gz)\n}\n",
		"string literal": "func A(dst io.Writer) {\n\tzr, _ := zlib.NewReader(bytes.NewReader([]byte(\"x\\x9c\")))\n" +
			"\tio.Copy(dst, zr)\n}\n",
		"package literal": "var compressedTable = []byte(\"\\x1f\\x8b\\x08\")\n\n" +
			"func A(dst io.Writer) {\n\tgz, _ := gzip.NewReader(bytes.NewReader(compressedTable))\n\tio.Copy(dst, gz)\n}\n",
		"embedded bytes": "//go:embed table.gz\nvar table []byte\n\n" +
			"func A(dst io.Writer) {\n\tgz, _ := gzip.NewReader(bytes.NewReader(table))\n\tio.Copy(dst, gz)\n}\n",
		"embedded file system": "//go:embed assets\nvar assets embed.FS\n\n" +
			"func A(dst io.Writer) error {\n\tf, err := assets.Open(\"assets/table.gz\")\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\tgz, _ := gzip.NewReader(f)\n\t_, err = io.Copy(dst, gz)\n\treturn err\n}\n",
		"embedded zip": "//go:embed bundle.zip\nvar bundle []byte\n\n" +
			"func A(dst io.Writer) {\n\tzr, _ := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))\n" +
			"\tfor _, f := range zr.File {\n\t\trc, _ := f.Open()\n\t\tio.Copy(dst, rc)\n\t}\n}\n",
		"round trip": "func A(dst io.Writer, data []byte) {\n\tvar buf bytes.Buffer\n\tzw := gzip.NewWriter(&buf)\n" +
			"\tzw.Write(data)\n\tzw.Close()\n\tgz, _ := gzip.NewReader(&buf)\n\tio.Copy(dst, gz)\n}\n",
		"round trip bytes": "func A(dst io.Writer, data []byte) {\n\tbuf := new(bytes.Buffer)\n\tzw := zlib.NewWriter(buf)\n" +
			"\tzw.Write(data)\n\tzw.Close()\n\tzr, _ := zlib.NewReader(bytes.NewReader(buf.Bytes()))\n\tio.Copy(dst, zr)\n}\n",
		"zip entry size checked": "func A(path string, dst io.Writer) error {\n\tzr, _ := zip.OpenReader(path)\n" +
			"\tfor _, f := range zr.File {\n\t\tif f.UncompressedSize64 > 1<<20 {\n\t\t\treturn io.ErrShortBuffer\n\t\t}\n" +
			"\t\trc, _ := f.Open()\n\t\tio.Copy(dst, rc)\n\t}\n\treturn nil\n}\n",
		"raw zip entry": "func A(f *zip.File, dst io.Writer) {\n\trc, _ := f.OpenRaw()\n\tio.Copy(dst, rc)\n}\n",
		"reader replaced": "func A(dst io.Writer, src io.Reader, plain bool) {\n\tvar r io.Reader\n" +
			"\tr, _ = gzip.NewReader(src)\n\tif plain {\n\t\tr = src\n\t}\n\tio.Copy(dst, r)\n}\n",
		"plain reader": "func A(dst io.Writer, src io.Reader) {\n\tio.Copy(dst, src)\n}\n",
		"shadowed package": "type codec struct{}\n\nfunc (codec) NewReader(r io.Reader) (io.Reader, error) { return r, nil }\n\n" +
			"func A(dst io.Writer, src io.Reader) {\n\tgzip := codec{}\n\tgz, _ := gzip.NewReader(src)\n\tio.Copy(dst, gz)\n}\n",
		"os open is not a zip entry": "func A(dst io.Writer) {\n\tf, _ := os.Open(\"x\")\n\tio.Copy(dst, f)\n}\n",
		"captured from the enclosing function": "func A(dst io.Writer, src io.Reader) func() {\n" +
			"\tgz, _ := gzip.NewReader(src)\n\treturn func() {\n\t\tio.Copy(dst, gz)\n\t}\n}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			lines := decompressionLines(t, map[string]string{"store.go": decompressionHeader + body})
			if len(lines) != 0 {
				t.Fatalf("unexpected SKY-G290 on lines %v", lines)
			}
		})
	}
}

func TestDecompressionTestSupportAndGeneratedHeaders(t *testing.T) {
	copyBody := "func Stage(out io.Writer, body io.Reader) {\n\tgz, _ := gzip.NewReader(body)\n\tio.Copy(out, gz)\n}\n"
	cases := map[string]map[string]string{
		"test file": {
			"store.go":      "package store\n",
			"store_test.go": "package store\n\nimport (\n\t\"compress/gzip\"\n\t\"io\"\n)\n\n" + copyBody,
		},
		"test support": {
			"helpers.go": "package store\n\nimport (\n\t\"compress/gzip\"\n\t\"io\"\n\t\"testing\"\n)\n\n" +
				"func Fixture(t *testing.T, out io.Writer, body io.Reader) {\n\tt.Helper()\n" +
				"\tgz, _ := gzip.NewReader(body)\n\tio.Copy(out, gz)\n}\n",
		},
		"older generated header": {
			"bindata.go": "// Code generated by go-bindata.\n// sources:\n// assets/table.gz\n// DO NOT EDIT!\n\npackage store\n\n" +
				"import (\n\t\"compress/gzip\"\n\t\"io\"\n)\n\n" + copyBody,
		},
		"generated": {
			"bindata.go": "// Code generated by go-bindata. DO NOT EDIT.\n\npackage store\n\n" +
				"import (\n\t\"compress/gzip\"\n\t\"io\"\n)\n\n" + copyBody,
		},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			want := 0
			if files["bindata.go"] != "" {
				want = 1
			}
			if lines := decompressionLines(t, files); len(lines) != want {
				t.Fatalf("want %d SKY-G290 results, got %v", want, lines)
			}
		})
	}
}

func TestGeneratedWordsAfterThePackageClauseDoNotCount(t *testing.T) {
	files := map[string]string{
		"store.go": "package store\n\nimport (\n\t\"compress/gzip\"\n\t\"io\"\n)\n\n" +
			"// Stage writes code generated by the client. Do not edit it here.\n" +
			"func Stage(out io.Writer, body io.Reader) {\n\tgz, _ := gzip.NewReader(body)\n\tio.Copy(out, gz)\n}\n",
	}
	if lines := decompressionLines(t, files); len(lines) != 1 {
		t.Fatalf("want one SKY-G290, got %v", lines)
	}
}

func TestPackageLiteralAssignedByAFunctionIsNotFixed(t *testing.T) {
	body := "var payload = []byte(\"\\x1f\\x8b\")\n\nfunc Load(src []byte) { payload = src }\n\n" +
		"func A(dst io.Writer) {\n\tgz, _ := gzip.NewReader(bytes.NewReader(payload))\n\tio.Copy(dst, gz)\n}\n"
	if lines := decompressionLines(t, map[string]string{"store.go": decompressionHeader + body}); len(lines) != 1 {
		t.Fatalf("want one SKY-G290, got %v", lines)
	}
}

func TestEmbeddedVariableInAnotherFileIsFixed(t *testing.T) {
	files := map[string]string{
		"assets.go": "package store\n\nimport _ \"embed\"\n\n//go:embed table.gz\nvar table []byte\n",
		"store.go": decompressionHeader + "func A(dst io.Writer) {\n" +
			"\tgz, _ := gzip.NewReader(bytes.NewReader(table))\n\tio.Copy(dst, gz)\n}\n",
	}
	if lines := decompressionLines(t, files); len(lines) != 0 {
		t.Fatalf("unexpected SKY-G290 on lines %v", lines)
	}
}

func TestDecompressionNeedsEvidenceOfLimitOrOwnedInput(t *testing.T) {
	cases := map[string]string{
		"ZIP size appears in diagnostics": `func A(f *zip.File, dst io.Writer) error {
			_ = f.UncompressedSize64
			rc, _ := f.Open()
			_, err := io.Copy(dst, rc)
			return err
		}`,
		"ZIP size is checked after copying": `func A(f *zip.File, dst io.Writer) error {
			rc, _ := f.Open()
			_, err := io.Copy(dst, rc)
			if f.UncompressedSize64 > 1 << 20 { return io.ErrShortBuffer }
			return err
		}`,
		"compression buffer comes from caller": `func A(dst io.Writer, buf *bytes.Buffer) {
			w := gzip.NewWriter(buf)
			w.Close()
			r, _ := gzip.NewReader(buf)
			io.Copy(dst, r)
		}`,
		"compression buffer is also used as storage": `func A(dst io.Writer, data []byte) {
			var buf bytes.Buffer
			w := gzip.NewWriter(&buf)
			w.Close()
			buf.Write(data)
			r, _ := gzip.NewReader(&buf)
			io.Copy(dst, r)
		}`,
		"package bytes are passed to a caller": `var table = []byte("table")
			func A(dst io.Writer, edit func([]byte)) {
				edit(table)
				r, _ := gzip.NewReader(bytes.NewReader(table))
				io.Copy(dst, r)
			}`,
		"local bytes are passed to a caller": `func A(dst io.Writer, edit func([]byte)) {
			table := []byte("table")
			edit(table)
			r, _ := gzip.NewReader(bytes.NewReader(table))
			io.Copy(dst, r)
		}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			lines := decompressionLines(t, map[string]string{"store.go": decompressionHeader + body})
			if len(lines) != 1 {
				t.Fatalf("want one SKY-G290 result, got %v", lines)
			}
		})
	}
}
