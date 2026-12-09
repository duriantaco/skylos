package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func writeAnalyzerFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCrossPackageInterproceduralTaint(t *testing.T) {
	root := writeAnalyzerFiles(t, map[string]string{
		"go.mod": "module example.com/xpkg\n\ngo 1.22\n",
		"main.go": `package main
import (
	"database/sql"
	"net/http"
	"example.com/xpkg/internal/svc"
	"example.com/xpkg/internal/repo"
)
type App struct { store *repo.Store }
func handler(w http.ResponseWriter, r *http.Request, db *sql.DB, app *App) {
	q := r.URL.Query().Get("q")
	svc.TwoHopCmd(q)
	svc.TwoHopFetch(q)
	svc.SafeFixedHost(q)
	app.store.FindByName(db, q)
	repo.SafeConstant(db)
}
`,
		"internal/svc/svc.go": `package svc
import "example.com/xpkg/internal/repo"
func TwoHopCmd(v string) { repo.RunShell(v) }
func TwoHopFetch(v string) { repo.FetchURL(v) }
func SafeFixedHost(v string) { repo.FetchURL("https://api.example.com/items/" + v) }
`,
		"internal/repo/repo.go": `package repo
import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)
type Store struct{}
func (s *Store) FindByName(db *sql.DB, x string) {
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM u WHERE name = '%s'", x))
}
func RunShell(x string) {
	_ = exec.Command("sh", "-c", x).Run()
}
func FetchURL(u string) {
	resp, err := http.Get(u)
	if err == nil {
		defer resp.Body.Close()
	}
}
func SafeConstant(db *sql.DB) {
	_, _ = db.Query("SELECT 1")
}
`,
	})
	findings, err := New().AnalyzeDir(root)
	if err != nil {
		t.Fatal(err)
	}
	wantCrit := map[string]bool{"SKY-G211": false, "SKY-G212": false, "SKY-G216": false}
	for _, f := range findings {
		if _, tracked := wantCrit[f.RuleID]; tracked && f.Severity == "CRITICAL" {
			wantCrit[f.RuleID] = true
		}
	}
	for rule, hit := range wantCrit {
		if !hit {
			t.Errorf("expected CRITICAL %s from cross-package taint, findings=%+v", rule, findings)
		}
	}
}

func TestGoSecurityGapsPrecisionAndEdgeCases(t *testing.T) {
	t.Run("template SSTI fires on tainted Parse and stays quiet on Execute data", func(t *testing.T) {
		root := writeAnalyzerFiles(t, map[string]string{
			"go.mod": "module example.com/tmpl\n\ngo 1.22\n",
			"main.go": `package main
import (
	"net/http"
	"text/template"
)
func vuln(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("t")
	t1, _ := template.New("a").Parse(q)
	_ = t1.Execute(w, nil)
}
func safe(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("name")
	t2, _ := template.New("b").Parse("Hello {{.}}")
	_ = t2.Execute(w, q)
}
`,
		})
		findings, err := New().AnalyzeDir(root)
		if err != nil {
			t.Fatal(err)
		}
		ssti := 0
		for _, f := range findings {
			if f.RuleID == "SKY-G349" {
				ssti++
			}
		}
		if ssti != 1 {
			t.Fatalf("want exactly 1 SKY-G349 finding, got %d: %+v", ssti, findings)
		}
	})

	t.Run("weak ciphers, timing compare, server timeouts, bodyclose, lostcancel", func(t *testing.T) {
		root := writeAnalyzerFiles(t, map[string]string{
			"go.mod": "module example.com/gaps\n\ngo 1.22\n",
			"main.go": `package main
import (
	"context"
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
	"crypto/sha256"
	"fmt"
	"crypto/subtle"
	"net/http"
	"time"
)
func badCrypto() {
	_, _ = des.NewCipher(make([]byte, 8))
	_, _ = rc4.NewCipher(make([]byte, 16))
	_, _ = aes.NewCipher(make([]byte, 16))
}
func badTiming(r *http.Request, expectedSig string, isSecret bool) bool {
	got := r.Header.Get("X-Sig")
	if got == "" || isSecret {
		return false
	}
	_ = subtle.ConstantTimeCompare([]byte(got), []byte(expectedSig))
	return got == expectedSig
}
func matchesPublicChecksum(r *http.Request) bool {
	got := r.URL.Query().Get("checksum")
	expectedHash := fmt.Sprintf("%x", sha256.Sum256([]byte("Public document")))
	return got == expectedHash
}
func badResources(c *http.Client) (*http.Response, context.CancelFunc) {
	ctx1, _ := context.WithCancel(context.Background())
	_ = ctx1
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	_ = ctx2
	_ = cancel2
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	_ = ctx3
	ctx4, cancel4 := context.WithCancel(context.Background())
	_ = ctx4

	r1, _ := http.Get("https://example.com/1")
	_ = r1
	r2, _ := http.Get("https://example.com/2")
	defer r2.Body.Close()
	r3, _ := c.Get("https://example.com/3")
	return r3, cancel4
}
func servers() {
	_ = http.ListenAndServe(":8080", nil)
	sBad := &http.Server{Addr: ":8081"}
	_ = sBad
	sGood1 := &http.Server{Addr: ":8082", ReadHeaderTimeout: 5 * time.Second}
	_ = sGood1.ListenAndServe()
	sGood2 := &http.Server{Addr: ":8083"}
	sGood2.ReadTimeout = 10 * time.Second
	_ = sGood2.ListenAndServe()
}
`,
		})
		findings, err := New().AnalyzeDir(root)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, f := range findings {
			counts[f.RuleID]++
		}
		if counts["SKY-G386"] != 2 {
			t.Errorf("want 2 SKY-G386 (DES + RC4, not AES), got %d: %+v", counts["SKY-G386"], findings)
		}
		if counts["SKY-G253"] != 1 {
			t.Errorf("want 1 SKY-G253 timing compare, got %d: %+v", counts["SKY-G253"], findings)
		}
		if counts["SKY-G260"] != 3 {
			t.Errorf("want 3 SKY-G260 (ctx1 _, cancel2 _=, r1 unclosed; not cancel3/cancel4/r2/r3), got %d: %+v", counts["SKY-G260"], findings)
		}
		if counts["SKY-L031"] != 1 {
			t.Errorf("want 1 SKY-L031 from the actual ListenAndServe call, got %d: %+v", counts["SKY-L031"], findings)
		}
	})
}
