package analyzer

import (
	"strings"
	"testing"
)

const weakRandomPrelude = `package app

import (
	"crypto/aes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var _ = aes.NewCipher
var _ = hex.EncodeToString
var _ = fmt.Sprint
var _ = http.SetCookie
var _ = strconv.Itoa
var _ = strings.Builder{}
var _ = time.Now

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

`

func TestWeakRandomOutsideSecurityUseIsNotReported(t *testing.T) {
	cases := map[string]map[string]string{
		"retry jitter": {"a.go": weakRandomPrelude + `func retryWait(backoff time.Duration) time.Duration {
	return backoff + time.Duration(rand.Int63n(int64(250*time.Millisecond)))
}

func fetch() {
	for attempt := 0; attempt < 3; attempt++ {
		time.Sleep(retryWait(time.Second))
	}
}
`},
		"shuffled links": {"a.go": weakRandomPrelude + `func extractLinks(text string) []string {
	out := strings.Fields(text)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func load(text string) int {
	links := extractLinks(text)
	return len(links)
}
`},
		"generator made for a game session": {"a.go": weakRandomPrelude + `type Session struct {
	rng     *rand.Rand
	pool    []string
	current string
}

func NewSession(pool []string) *Session {
	s := &Session{pool: pool, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
	s.pickNext()
	return s
}

func (s *Session) pickNext() {
	s.current = s.pool[s.rng.Intn(len(s.pool))]
}
`},
		"value between two bounds": {"a.go": weakRandomPrelude + `func between(lo, hi int64) int64 {
	if hi <= lo {
		return lo
	}
	return lo + rand.Int63n(hi-lo+1)
}

func send(chunks [][]byte, delMin, delMax int64) {
	for range chunks {
		delay := between(delMin, delMax)
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
}
`},
		"sample from a list": {"a.go": weakRandomPrelude + `func greeting(names []string) string {
	pick := names[rand.Intn(len(names))]
	return "hello " + pick
}
`},
		"seeded at start": {"a.go": weakRandomPrelude + `func init() {
	rand.Seed(time.Now().UnixNano())
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G209"), nil)
		})
	}
}

func TestWeakRandomForSecretsStaysReported(t *testing.T) {
	cases := map[string]map[string]string{
		"function named for a token": {"a.go": weakRandomPrelude + `func GenerateToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
`},
		"random text helper whose caller makes a session id": {"a.go": weakRandomPrelude + `func randString(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func login(w http.ResponseWriter) {
	sessionID := randString(32)
	w.Header().Set("X-Session", sessionID)
}
`},
		"builder helper used for a password": {"a.go": weakRandomPrelude + `func randomText(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteByte(letters[rand.Intn(len(letters))])
	}
	return sb.String()
}

func reset(user map[string]string) {
	user["password"] = randomText(12)
}
`},
		"helper in another package": {
			"go.mod": "module example.com/app\n\ngo 1.22\n",
			"util/rand.go": `package util

import "math/rand"

const alphabet = "abcdef0123456789"

func RandString(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return string(b)
}
`,
			"main.go": `package main

import (
	"fmt"

	"example.com/app/util"
)

func main() {
	apiToken := util.RandString(40)
	fmt.Println(apiToken)
}
`},
		"cookie value": {"a.go": weakRandomPrelude + `func remember(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: strconv.Itoa(rand.Int())})
}
`},
		"map key and struct key": {"a.go": weakRandomPrelude + `type User struct{ ResetCode string }

func issue(m map[string]int64) User {
	m["csrf"] = rand.Int63()
	return User{ResetCode: fmt.Sprint(rand.Intn(1000000))}
}
`},
		"key bytes given to a cipher": {"a.go": weakRandomPrelude + `func encrypter() error {
	key := make([]byte, 32)
	rand.Read(key)
	_, err := aes.NewCipher(key)
	return err
}
`},
		"draw through a generator variable": {"a.go": weakRandomPrelude + `var rng = rand.New(rand.NewSource(1))

func NewNonce() uint64 { return rng.Uint64() }
`},
		"draw through a generator field": {"a.go": weakRandomPrelude + `type Server struct{ rng *rand.Rand }

func (s *Server) newSessionID() string { return fmt.Sprint(s.rng.Int63()) }
`},
		"shuffled password": {"a.go": weakRandomPrelude + `func GeneratePassword(n int) string {
	b := []byte(letters[:n])
	rand.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] })
	return string(b)
}
`},
		"one-time code": {"a.go": weakRandomPrelude + `func send(phone string) string {
	otp := rand.Intn(900000) + 100000
	return phone + strconv.Itoa(otp)
}
`},
		"package variable": {"a.go": weakRandomPrelude + `var apiKey = fmt.Sprint(rand.Int63())
`},
		"plural and acronym names": {"a.go": weakRandomPrelude + `var sessions = map[int64]string{}

func start(user string) {
	sessions[rand.Int63()] = user
}

func confirm() string {
	OTPCode := rand.Intn(10000)
	return strconv.Itoa(OTPCode)
}
`},
		"slice expression to rand.Read": {"a.go": weakRandomPrelude + `func issue() [16]byte {
	var token [16]byte
	rand.Read(token[:])
	return token
}
`},
		"map key only": {"a.go": weakRandomPrelude + `var sessions = map[int64]string{}

func start(user string) {
	sessions[rand.Int63()] = user
}
`},
		"map literal key": {"a.go": weakRandomPrelude + `func start(user string) map[int64]string {
	sessions := map[int64]string{rand.Int63(): user}
	return sessions
}
`},
		"rng passed as crypto reader": {"a.go": `package sample

import (
	"crypto/rsa"
	"math/rand"
)

func gen() (*rsa.PrivateKey, error) {
	rng := rand.New(rand.NewSource(1))
	return rsa.GenerateKey(rng, 2048)
}
`},
		"rng passed to io.ReadFull for secret": {"a.go": `package sample

import (
	"io"
	"math/rand"
)

func fill() ([]byte, error) {
	rng := rand.New(rand.NewSource(42))
	secret := make([]byte, 32)
	_, err := io.ReadFull(rng, secret)
	return secret, err
}
`},
		"security http header": {"a.go": weakRandomPrelude + `func login(w http.ResponseWriter) {
	w.Header().Set("X-CSRF-Token", strconv.Itoa(rand.Int()))
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			got := moduleSeverities(t, files, "SKY-G209")
			if len(got) == 0 {
				t.Fatalf("want SKY-G209 reported, got none")
			}
		})
	}
}

func TestSecurityNames(t *testing.T) {
	for name, want := range map[string]bool{
		"sessionID": true, "OTPCode": true, "resetCode": true, "APIKey": true, "privateKey": true,
		"csrfTokens": true, "statusCode": false, "cacheKey": false, "tokenizer": false, "author": false,
		"between": false, "retryWait": false, "pickNext": false,
	} {
		if securityName(name) != want {
			t.Errorf("securityName(%q) = %v, want %v", name, !want, want)
		}
	}
}

func TestWeakRandomDistinguishesCookieFromUnrelatedValueField(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"cookie assigned after declaration": {`func item(w http.ResponseWriter) {
	c := http.Cookie{Name: "id"}
	c.Value = strconv.Itoa(rand.Int())
	http.SetCookie(w, &c)
}
`, []string{"MEDIUM"}},
		"alias in a cookie literal": {`type Options = http.Cookie

func item() Options {
	return Options{Name: "id", Value: strconv.Itoa(rand.Int())}
}
`, []string{"MEDIUM"}},
		"unrelated field": {`func item() string {
	type Datum struct { Value string }
	var d Datum
	d.Value = strconv.Itoa(rand.Int())
	return d.Value
}
`, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, map[string]string{"a.go": weakRandomPrelude + tc.body}, "SKY-G209"), tc.want)
		})
	}
}

func TestWeakRandomMethodReturnUsesReceiverIdentity(t *testing.T) {
	const body = `type Generator struct{}
func (Generator) Next() int { return rand.Int() }

type Counter struct{}
func (Counter) Next() int { return 1 }

func show(g Generator, c Counter) {
	fmt.Println(g.Next())
	token := c.Next()
	fmt.Println(token)
}
`
	cases := map[string]struct {
		body string
		want []string
	}{
		"different method": {body, nil},
		"same method":      {strings.Replace(body, "token := c.Next()", "token := g.Next()", 1), []string{"MEDIUM"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, map[string]string{"a.go": weakRandomPrelude + tc.body}, "SKY-G209"), tc.want)
		})
	}
}

func TestWeakRandomResponseWriterIsNotSecretCollector(t *testing.T) {
	files := map[string]string{"a.go": weakRandomPrelude + `func handle(w http.ResponseWriter) {
	w.Write([]byte(fmt.Sprintf("item-%d", rand.Intn(10))))
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
}
`}
	assertSeverities(t, severitiesFor(t, files, "SKY-G209"), nil)
}
