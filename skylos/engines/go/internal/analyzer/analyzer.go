package analyzer

import (
	"go/ast"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"skylos/engines/go/internal/output"
)

var cmdSinks = map[string][]string{
	"os/exec": {"Command", "CommandContext"},
	"os":      {"StartProcess"},
	"syscall": {"Exec"},
}

// pathSinks: the path arguments of file-system calls (gosec G304 and CodeQL's
// FileSystemAccess models).
var pathSinks = map[string]map[string][]int{
	"os": {
		"Open": {0}, "OpenFile": {0}, "ReadFile": {0}, "WriteFile": {0}, "Create": {0},
		"Remove": {0}, "RemoveAll": {0}, "Mkdir": {0}, "MkdirAll": {0}, "ReadDir": {0},
		"Rename": {0, 1}, "Chmod": {0}, "Chown": {0}, "Lchown": {0}, "Chtimes": {0},
		"Stat": {0}, "Lstat": {0}, "Truncate": {0}, "Link": {0, 1}, "Symlink": {0, 1},
		"Readlink": {0}, "DirFS": {0},
	},
	"io/ioutil": {"ReadFile": {0}, "WriteFile": {0}, "ReadDir": {0}},
}

// Framework file responses: gin c.File/FileAttachment, echo
// c.File/Attachment/Inline, fiber c.SendFile/Download (CodeQL models).
var frameworkFileSinks = map[string]map[string]bool{
	"gin":   {"File": true, "FileAttachment": true},
	"echo":  {"File": true, "Attachment": true, "Inline": true},
	"fiber": {"SendFile": true, "Download": true},
}

var sshSessionRunMethods = map[string]bool{
	"Run": true, "Start": true, "Output": true, "CombinedOutput": true,
}

var httpSinks = map[string][]string{
	"net/http": {"Get", "Post", "Head", "PostForm"},
}

var cryptoWeakFuncs = map[string][]string{
	"crypto/md5":  {"New", "Sum"},
	"crypto/sha1": {"New", "Sum"},
}

var openFuncs = map[string]map[string]bool{
	"os":           {"Open": true, "OpenFile": true},
	"database/sql": {"Open": true},
}

var defaultSkipDirs = map[string]bool{
	".git": true, "vendor": true, "node_modules": true,
	"testdata": true, ".github": true,
}

type Analyzer struct {
	fset         *token.FileSet
	findings     []output.Finding
	imports      map[string]string
	seen         map[string]bool
	callTaint    map[*ast.CallExpr]*funcTaint
	assignTaint  map[*ast.AssignStmt]*funcTaint
	literalTaint map[*ast.CompositeLit]*funcTaint
	binaryTaint  map[*ast.BinaryExpr]*funcTaint
	// the current file is test-support code (see isTestSupportFile)
	testSupport             bool
	protobufDescriptorCalls map[*ast.CallExpr]bool
	// declarations of the current file's package directory
	facts    *pkgFacts
	dirFiles map[string][]string
	// the function whose types resolve numeric values while taint is checked
	scope *funcTaint
	// the taint scope of each function of the current package
	funcScopes map[*ast.FuncDecl]*funcTaint
	// assignments and declarations that decide fixed SQL text (SKY-G211)
	sqlText  *sqlTextIndex
	sqlFiles []*ast.File
	sqlFacts *pkgFacts
	// the other packages of the module, read for their fixed text
	module *moduleText
	// VTA call graph and return summaries for this scan.
	vtaCtx *vtaTaintContext
}

func New() *Analyzer {
	return &Analyzer{
		fset:     token.NewFileSet(),
		imports:  make(map[string]string),
		seen:     make(map[string]bool),
		dirFiles: make(map[string][]string),
	}
}

func (a *Analyzer) AnalyzeDir(root string) ([]output.Finding, error) {
	return a.AnalyzeDirScoped(root, nil)
}

func (a *Analyzer) AnalyzeDirScoped(root string, sourceFiles map[string]bool) ([]output.Finding, error) {
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	if rootErr != nil {
		return nil, rootErr
	}
	root = resolvedRoot

	a.module = newModuleText(resolvedRoot)
	var files []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			a.module.incomplete = true
			return nil
		}

		if info.IsDir() {
			name := info.Name()
			if defaultSkipDirs[name] || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}

		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 || sourceFiles != nil && !sourceFiles[path] {
			a.module.markIncomplete(filepath.Dir(path))
			return nil
		}

		resolvedPath, err := filepath.EvalSymlinks(path)
		if err != nil || !isPathWithinRoot(resolvedRoot, resolvedPath) {
			a.module.markIncomplete(filepath.Dir(path))
			return nil
		}

		files = append(files, resolvedPath)
		dir := filepath.Dir(resolvedPath)
		a.dirFiles[dir] = append(a.dirFiles[dir], resolvedPath)
		return nil
	})

	var dirs []string
	visited := map[string]bool{}
	for _, path := range files {
		dir := filepath.Dir(path)
		if !visited[dir] {
			visited[dir] = true
			dirs = append(dirs, dir)
		}
	}
	a.analyzeModulePackages(dirs)
	return a.findings, err
}

func isPathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func (a *Analyzer) analyzeParsedFile(file *ast.File, path string) {
	a.imports = fileImports(file)
	a.testSupport = a.isTestSupportFile(file)
	a.protobufDescriptorCalls = a.generatedProtobufDescriptorCalls(file, path)
	a.checkHTTPServerReceivers(file, path)

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			if node.Body != nil {
				a.checkDeferInLoop(node.Body, path)
				a.checkUnclosedResource(node.Body, path)
				a.checkLeakedContextCancel(node.Body, path)
				a.checkArchiveExtraction(node.Body, path)
				a.checkDecompression(node.Body, path)
			}
		case *ast.FuncLit:
			if node.Body != nil {
				a.checkDeferInLoop(node.Body, path)
				a.checkUnclosedResource(node.Body, path)
				a.checkLeakedContextCancel(node.Body, path)
				a.checkArchiveExtraction(node.Body, path)
				a.checkDecompression(node.Body, path)
			}
		case *ast.CallExpr:
			a.checkCallExpr(node, path)
		case *ast.BinaryExpr:
			a.checkTimingCompare(node, path)
		case *ast.CompositeLit:
			a.checkCompositeLit(node, path)
			a.checkSSHHostKeyConfig(node, path)
		case *ast.Field:
			if node.Tag != nil {
				return false
			}
		case *ast.BasicLit:
			a.checkHardcodedSecret(node, path)
		case *ast.AssignStmt:
			a.checkTLSFieldAssignment(node, path)
			a.checkSSHHostKeyAssignment(node, path)
			if len(node.Lhs) == len(node.Rhs) {
				for i, lhs := range node.Lhs {
					a.checkCredentialAssignment(credentialName(lhs), node.Rhs[i], path)
				}
			}
		case *ast.ValueSpec:
			if len(node.Names) == len(node.Values) {
				for i, name := range node.Names {
					a.checkCredentialAssignment(name.Name, node.Values[i], path)
				}
			}
		case *ast.KeyValueExpr:
			a.checkCredentialAssignment(credentialName(node.Key), node.Value, path)
		}
		return true
	})
}

func (a *Analyzer) checkCallExpr(call *ast.CallExpr, path string) {
	ft := a.taintFor(call)
	a.scope = ft
	defer func() { a.scope = nil }()
	fun := a.capturedCallable(call.Fun, ft, 0)
	pkg, funcName := a.getFuncInfo(fun)
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && localDecl(id.Name, ft) {
			pkg = ""
		}
	}

	if queryArg, stringOnly, ok := a.sqlQueryArg(call, ft); ok && len(call.Args) > queryArg {
		if severity, detail := a.sqlQuerySeverity(call.Args[queryArg], ft, stringOnly); severity != "" {
			a.addFinding(call, path, "SKY-G211", severity, "SQL Injection", detail)
		}
	}

	if funcs, ok := cmdSinks[pkg]; ok && contains(funcs, funcName) {
		severity, detail := "", ""
		if pkg == "os/exec" && (funcName == "Command" || funcName == "CommandContext") {
			severity, detail = a.execCommandSeverity(call, funcName, ft)
		} else if pkg == "syscall" && len(call.Args) == 3 {
			severity, detail = a.syscallExecSeverity(call, ft)
		} else if len(call.Args) > 0 && a.isTainted(call.Args[0], ft.tainted) {
			severity = "CRITICAL"
			detail = "The program path comes from request or network input. Run a fixed program and validate its arguments."
		}
		if severity != "" {
			a.addFinding(call, path, "SKY-G212", severity, "Command Injection", detail)
		}
	}

	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sshSessionRunMethods[funcName] && len(call.Args) == 1 {
		if a.resolveType(sel.X, ft, 0).is(sshPath, "Session") && a.isTainted(call.Args[0], ft.tainted) {
			a.addFinding(call, path, "SKY-G212", "CRITICAL", "Command Injection",
				"Remote shell command built from request or network input. Run a fixed command and pass validated values.")
		}
	}

	var pathArgs []int
	if funcs, ok := pathSinks[pkg]; ok {
		pathArgs = funcs[funcName]
	} else if pkg == "net/http" && funcName == "ServeFile" {
		pathArgs = []int{2}
	} else if sel, ok := call.Fun.(*ast.SelectorExpr); ok && frameworkFileSinks[a.frameworkOf(sel.X, ft)][funcName] {
		pathArgs = []int{0}
	}
	for _, pathArg := range pathArgs {
		if len(call.Args) > pathArg && a.isUntrustedPath(call.Args[pathArg], ft) {
			a.addFinding(call, path, "SKY-G215", "HIGH", "Potential Path Traversal",
				"File path comes from request or network input without a containment check. "+
					"Use filepath.Base, or clean it and verify it stays under a fixed base (filepath.Rel or a prefix check).")
			break
		}
	}

	if funcs, ok := httpSinks[pkg]; ok && contains(funcs, funcName) {
		if len(call.Args) > 0 && a.isSSRFURL(call.Args[0], ft) {
			a.addFinding(call, path, "SKY-G216", "CRITICAL", "Potential SSRF", ssrfDetail)
		}
	}

	if pkg == "net/http" {
		urlArg := -1
		switch funcName {
		case "NewRequest":
			urlArg = 1
		case "NewRequestWithContext":
			urlArg = 2
		}
		if urlArg >= 0 && len(call.Args) > urlArg && a.isSSRFURL(call.Args[urlArg], ft) {
			a.addFinding(call, path, "SKY-G216", "CRITICAL", "Potential SSRF", ssrfDetail)
		}
	}

	if pkg == "net/http/httputil" && funcName == "NewSingleHostReverseProxy" && len(call.Args) == 1 && a.isSSRFURL(call.Args[0], ft) {
		a.addFinding(call, path, "SKY-G216", "CRITICAL", "Potential SSRF",
			"Reverse proxy target comes from request or network input and can choose the host. Proxy only to fixed or allowlisted upstreams.")
	}

	if sel, ok := fun.(*ast.SelectorExpr); ok && a.resolveType(sel.X, ft, 0).is("net/http", "Client") {
		switch funcName {
		case "Get", "Head", "Post", "PostForm":
			if len(call.Args) > 0 && a.isSSRFURL(call.Args[0], ft) {
				a.addFinding(call, path, "SKY-G216", "CRITICAL", "Potential SSRF", ssrfDetail)
			}
		case "Do":
			if len(call.Args) == 1 && ft.urlAssigned[rootName(call.Args[0])] {
				a.addFinding(call, path, "SKY-G216", "CRITICAL", "Potential SSRF", ssrfDetail)
			}
		}
	}

	a.checkXSS(call, ft, path)
	a.checkTemplateSSTI(call, ft, path)
	a.checkWeakCipher(call, pkg, funcName, path)
	a.checkHTTPServerTimeoutCall(call, pkg, funcName, path)

	if funcs, ok := cryptoWeakFuncs[pkg]; ok && contains(funcs, funcName) {
		rule := "SKY-G207"
		msg := "Weak hash algorithm MD5"
		if strings.Contains(pkg, "sha1") {
			rule = "SKY-G208"
			msg = "Weak hash algorithm SHA1"
		}
		a.addFinding(call, path, rule, "MEDIUM", msg,
			"MD5/SHA1 are cryptographically broken. Use SHA-256 or better for security purposes.")
	}

	// SKY-G209: Weak random number generator
	if pkg == "math/rand" || pkg == "math/rand/v2" {
		a.addFinding(call, path, "SKY-G209", "MEDIUM", "Weak Random Number Generator",
			"math/rand is not cryptographically secure. Use crypto/rand for security-sensitive operations.")
	}

	// SKY-G206: Unsafe package usage. LOW, like gosec's G103 ("use of unsafe
	// calls should be audited"): a review prompt, not a vulnerability.
	if pkg == "unsafe" {
		a.addFinding(call, path, "SKY-G206", "LOW", "Unsafe Package Usage",
			"The unsafe package bypasses Go's type safety. Avoid unless absolutely necessary.")
	}

	// SKY-G220: Open redirect
	if target := a.redirectTarget(call, pkg, funcName, ft); target != nil && a.isOpenRedirectTarget(target, ft) {
		a.addFinding(call, path, "SKY-G220", "HIGH", "Open Redirect",
			"Redirect target comes from request or network input and can choose where the redirect goes. "+
				"Allow only same-origin paths (one leading \"/\", not \"//\") or an allowlist.")
	}
}

const ssrfDetail = "HTTP request URL comes from request or network input and can choose the host. Validate it against an allowlist."

// redirectTarget: http.Redirect(w, r, url, code); gin and echo
// c.Redirect(code, url); fiber v2 c.Redirect(url, code...) and v3
// c.Redirect().To(url) (CodeQL url-redirection models).
func (a *Analyzer) redirectTarget(call *ast.CallExpr, pkg, funcName string, ft *funcTaint) ast.Expr {
	if pkg == "net/http" && funcName == "Redirect" {
		if len(call.Args) >= 3 {
			return call.Args[2]
		}
		return nil
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	switch funcName {
	case "Redirect":
		switch a.frameworkOf(sel.X, ft) {
		case "gin", "echo":
			if len(call.Args) >= 2 {
				return call.Args[1]
			}
		case "fiber":
			if len(call.Args) >= 1 {
				return call.Args[0]
			}
		}
	case "To":
		inner, ok := sel.X.(*ast.CallExpr)
		if !ok || len(inner.Args) != 0 || len(call.Args) != 1 {
			return nil
		}
		if innerSel, ok := inner.Fun.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Redirect" && a.frameworkOf(innerSel.X, ft) == "fiber" {
			return call.Args[0]
		}
	}
	return nil
}

// syscallExecSeverity: syscall.Exec(argv0, argv, envv) runs argv0; with a
// shell, argv carries the command string.
func (a *Analyzer) syscallExecSeverity(call *ast.CallExpr, ft *funcTaint) (string, string) {
	if a.isTainted(call.Args[0], ft.tainted) {
		return "CRITICAL", "The program path comes from request or network input. Run a fixed program and validate its arguments."
	}
	program, ok := stringLiteralValue(call.Args[0])
	argv, isLit := call.Args[1].(*ast.CompositeLit)
	if !ok || !isLit || !isShellCommandName(program) || len(argv.Elts) < 2 {
		return "", ""
	}
	args := append([]ast.Expr{call.Args[0]}, argv.Elts[1:]...)
	commandIndex, found := shellCommandArgIndex(program, args)
	if !found || !a.isVariable(args[commandIndex]) {
		return "", ""
	}
	if a.isTainted(args[commandIndex], ft.tainted) {
		return "CRITICAL", "Shell command built from request or network input. Pass arguments to a fixed program without a shell."
	}
	return "HIGH", "Shell command built from a non-constant value. If any part comes from outside the program this is command injection; pass arguments to a fixed program without a shell."
}

func (a *Analyzer) checkCompositeLit(lit *ast.CompositeLit, path string) {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}

	importPath := a.imports[id.Name]
	typeName := sel.Sel.Name

	// crypto/tls.Config checks
	if importPath == "crypto/tls" && typeName == "Config" {
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok {
					if key.Name == "InsecureSkipVerify" {
						// Not in test-support code, like Python's D346 (debug
						// mode) in test modules: a deployment-only hazard.
						if val, ok := kv.Value.(*ast.Ident); ok && val.Name == "true" && !a.testSupport {
							a.addFinding(lit, path, "SKY-G210", "HIGH", "TLS Verification Disabled",
								"InsecureSkipVerify disables certificate validation, enabling MITM attacks.")
						}
					}
					// SKY-G280: Weak TLS version
					if key.Name == "MinVersion" {
						if valSel, ok := kv.Value.(*ast.SelectorExpr); ok {
							if valSel.Sel.Name == "VersionTLS10" || valSel.Sel.Name == "VersionTLS11" {
								a.addFinding(lit, path, "SKY-G280", "HIGH", "Weak TLS Version",
									"TLS 1.0/1.1 are deprecated. Use tls.VersionTLS12 or tls.VersionTLS13.")
							}
						}
					}
				}
			}
		}
	}

	// SKY-G221: Insecure Cookie
	if importPath == "net/http" && typeName == "Cookie" {
		hasHttpOnly := false
		hasSecure := false
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok {
					if key.Name == "HttpOnly" {
						hasHttpOnly = !isLiteralFalse(kv.Value)
					}
					if key.Name == "Secure" {
						hasSecure = !isLiteralFalse(kv.Value)
					}
				}
			}
		}
		if !hasHttpOnly || !hasSecure {
			a.addFinding(lit, path, "SKY-G221", "MEDIUM", "Insecure Cookie",
				"http.Cookie missing HttpOnly or Secure flag. Set both to true to prevent XSS and MITM.")
		}
	}
}

func isLiteralFalse(expr ast.Expr) bool {
	budget := 256
	value, known := constantBool(expr, make(map[*ast.Object]bool), 0, &budget)
	return known && !value
}

// Runtime values stay unknown; immutable expressions spelling false remain
// insecure even when they are not the literal identifier false.
func constantBool(expr ast.Expr, visiting map[*ast.Object]bool, depth int, budget *int) (bool, bool) {
	*budget--
	if depth > 32 || *budget < 0 {
		return false, false
	}
	switch node := expr.(type) {
	case *ast.ParenExpr:
		return constantBool(node.X, visiting, depth+1, budget)
	case *ast.Ident:
		if node.Obj == nil {
			return node.Name == "true", node.Name == "true" || node.Name == "false"
		}
		if node.Obj.Kind != ast.Con || visiting[node.Obj] {
			return false, false
		}
		spec, ok := node.Obj.Decl.(*ast.ValueSpec)
		if !ok || len(spec.Names) != len(spec.Values) {
			return false, false
		}
		for i, name := range spec.Names {
			if name.Name == node.Name {
				visiting[node.Obj] = true
				value, known := constantBool(spec.Values[i], visiting, depth+1, budget)
				delete(visiting, node.Obj)
				return value, known
			}
		}
	case *ast.UnaryExpr:
		if node.Op == token.NOT {
			value, known := constantBool(node.X, visiting, depth+1, budget)
			return !value, known
		}
	case *ast.BinaryExpr:
		left, lok := constantBool(node.X, visiting, depth+1, budget)
		right, rok := constantBool(node.Y, visiting, depth+1, budget)
		switch node.Op {
		case token.LAND:
			if lok && !left || rok && !right {
				return false, true
			}
			return left && right, lok && rok
		case token.LOR:
			if lok && left || rok && right {
				return true, true
			}
			return false, lok && rok
		case token.EQL:
			return left == right, lok && rok
		case token.NEQ:
			return left != right, lok && rok
		}
	}
	return false, false
}

func (a *Analyzer) checkHardcodedSecret(lit *ast.BasicLit, path string) {
	if lit.Kind != token.STRING {
		return
	}

	val := strings.Trim(lit.Value, `"'`+"`")
	valLower := strings.ToLower(val)

	if len(val) < 16 {
		return
	}

	if hasProviderSecretPrefix(val, valLower) {
		a.addFinding(lit, path, "SKY-S101", "CRITICAL", "Hardcoded Secret",
			"Potential secret or API key found in source code. Use environment variables instead.")
	}
}

var providerSecretPrefixes = append([]string{
	"sk-",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"xoxb-", "xoxp-", "xoxa-",
	"AKIA",
	"eyJ",
}, stripeStylePrefixes()...)

// stripeStylePrefixes joins "sk_live_" and "sk_test_" at run time. As string
// constants the linker can pack them against other text, and secret scanners
// (GitHub push protection) then read the engine binary as holding a key.
func stripeStylePrefixes() []string {
	modes := []string{"live", "test"}
	prefixes := make([]string, 0, len(modes))
	for _, mode := range modes {
		prefixes = append(prefixes, "sk_"+mode+"_")
	}
	return prefixes
}

func hasProviderSecretPrefix(val, valLower string) bool {
	if len(val) < 16 {
		return false
	}
	for _, p := range providerSecretPrefixes {
		if strings.HasPrefix(val, p) || strings.HasPrefix(valLower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// A keyword in a string ("loading password hasher module", "insecure_secrets_log",
// CLI usage text) is not a secret. A credential is a literal value assigned to a
// credential-named variable, struct field or map key, judged by the same rules as
// the Python secrets scanner (skylos/rules/secrets.py: _is_credential_key,
// _is_placeholder_credential, _looks_like_config_credential).
var credentialKeySuffixes = []string{
	"password", "passwd", "passphrase", "pwd", "secret", "secretkey",
	"clientsecret", "token", "apikey", "accesskey", "privatekey", "authkey",
}

// Names that end with a credential word but name, point to or describe it.
var credentialKeyExcludedPrefixes = []string{
	"existing", "use", "enable", "require", "min", "max", "no", "skip",
	"generate", "auto", "random", "has", "is",
}

var credentialPlaceholderValues = map[string]bool{
	"": true, "password": true, "passwd": true, "pass": true, "pwd": true,
	"secret": true, "token": true, "changeme": true, "change_me": true,
	"change-me": true, "changeit": true, "example": true, "placeholder": true,
	"redacted": true, "hidden": true, "masked": true, "dummy": true, "none": true,
	"null": true, "nil": true, "undefined": true, "true": true, "false": true,
	"yes": true, "no": true, "on": true, "off": true, "todo": true, "tbd": true,
	"fixme": true, "default": true, "user": true, "username": true, "pw": true,
	"xxx": true, "test": true, "testing": true, "foo": true, "bar": true,
	"baz": true, "qux": true, "foobar": true, "hunter2": true, "secret123": true,
	"password123": true, "password1": true,
}

var credentialPlaceholderHints = []string{
	"example", "changeme", "change_me", "change-me", "placeholder", "your_",
	"your-", "yourpass", "yoursecret", "yourtoken", "replace", "dummy", "sample",
	"redacted", "fake", "insert", "not_a_real", "notreal", "do_not_use", "xxxx",
	"****", "....",
}

var credentialReferenceMarkers = []string{
	"${", "{{", "}}", "$(", "%(", "<%", "#{", "enc[", "vault:", "secretref",
	"secretkeyref", "valuefrom", "arn:aws:secretsmanager", "projects/",
}

var (
	envVarNameRE      = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	formatVerbRE      = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z]`)
	numericValueRE    = regexp.MustCompile(`^[+-]?\d+(?:\.\d+)?$`)
	tokenValueShapeRE = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
)

// credentialName is the name a value is bound to: a variable, a selector's
// field (cfg.Password), a struct-literal key (Password:) or a string map key.
func credentialName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.IndexExpr:
		return credentialName(e.Index)
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(e.Value); err == nil {
				return unquoted
			}
		}
	}
	return ""
}

func normalizedCredentialKey(name string) string {
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		name = name[dot+1:]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isCredentialKey(name string) bool {
	key := normalizedCredentialKey(name)
	matched := false
	for _, suffix := range credentialKeySuffixes {
		if strings.HasSuffix(key, suffix) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	for _, prefix := range credentialKeyExcludedPrefixes {
		if strings.HasPrefix(key, prefix) {
			return false
		}
	}
	return true
}

func isPlaceholderCredential(value string) bool {
	stripped := strings.TrimSpace(value)
	lowered := strings.ToLower(stripped)
	if credentialPlaceholderValues[lowered] {
		return true
	}
	if stripped != "" && strings.ContainsAny(stripped[:1], "$%<{!@&-") {
		return true
	}
	for _, prefix := range []string{"/", "./", "../", "~/", "file:"} {
		if strings.HasPrefix(stripped, prefix) {
			return true
		}
	}
	distinct := map[rune]bool{}
	for _, r := range stripped {
		distinct[r] = true
	}
	if len(distinct) <= 2 {
		return true
	}
	for _, marker := range credentialReferenceMarkers {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	for _, hint := range credentialPlaceholderHints {
		if strings.Contains(lowered, hint) {
			return true
		}
	}
	return false
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range value {
		counts[r]++
		total++
	}
	entropy := 0.0
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func looksLikeCredentialValue(value, key string) bool {
	if len(value) < 8 || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if envVarNameRE.MatchString(value) || formatVerbRE.MatchString(value) {
		return false // an environment variable's name, or a format string
	}
	if strings.HasSuffix(normalizedCredentialKey(key), "token") {
		// "token" is also a lexer/parser term: require a long random value.
		return len(value) >= 16 && shannonEntropy(value) >= 3.5 &&
			tokenValueShapeRE.MatchString(value)
	}
	if numericValueRE.MatchString(value) || strings.Contains(value, "://") {
		return false
	}
	hasLower, hasUpper, hasDigit, hasOther := false, false, false, false
	for _, r := range value {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasOther = true
		}
	}
	classes := 0
	for _, has := range []bool{hasLower, hasUpper, hasDigit, hasOther} {
		if has {
			classes++
		}
	}
	hasLetter := hasLower || hasUpper
	if classes >= 3 && hasLetter {
		return true
	}
	return hasLetter && hasDigit && len(value) >= 12 && shannonEntropy(value) >= 3.3
}

func (a *Analyzer) checkCredentialAssignment(name string, value ast.Expr, path string) {
	lit, ok := value.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING || name == "" || !isCredentialKey(name) {
		return
	}
	unquoted, err := strconv.Unquote(lit.Value)
	if err != nil || hasProviderSecretPrefix(unquoted, strings.ToLower(unquoted)) {
		return // reported as CRITICAL by checkHardcodedSecret
	}
	if isPlaceholderCredential(unquoted) ||
		strings.EqualFold(normalizedCredentialKey(unquoted), normalizedCredentialKey(name)) ||
		!looksLikeCredentialValue(unquoted, name) {
		return
	}
	a.addFinding(lit, path, "SKY-S101", "HIGH", "Potential Hardcoded Secret",
		"Literal credential assigned to '"+name+"'. Use environment variables or a secrets manager instead.")
}

func (a *Analyzer) getFuncInfo(expr ast.Expr) (pkg, funcName string) {
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		funcName = e.Sel.Name
		if id, ok := e.X.(*ast.Ident); ok {
			if importPath, ok := a.imports[id.Name]; ok {
				pkg = importPath
			} else {
				pkg = id.Name
			}
		}
	case *ast.Ident:
		funcName = e.Name
	}
	return
}

func (a *Analyzer) isStringConcat(expr ast.Expr) bool {
	binExpr, ok := expr.(*ast.BinaryExpr)
	if !ok || binExpr.Op != token.ADD {
		return false
	}
	for _, operand := range flattenAdd(binExpr) {
		if a.hasStringLit(operand) {
			return true
		}
	}
	return false
}

func (a *Analyzer) isFormatString(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			if id.Name == "fmt" && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Sprint") {
				return true
			}
		}
	}
	return false
}

func (a *Analyzer) hasStringLit(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

func (a *Analyzer) isVariable(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name != "nil" && e.Name != "true" && e.Name != "false"
	case *ast.SelectorExpr:
		return true
	case *ast.IndexExpr:
		return true
	case *ast.CallExpr:
		return true
	case *ast.BinaryExpr:
		return a.isVariable(e.X) || a.isVariable(e.Y)
	}
	return false
}

func stringLiteralValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

func shellBaseName(name string) string {
	normalized := strings.ReplaceAll(name, "\\", "/")
	parts := strings.Split(normalized, "/")
	base := strings.ToLower(parts[len(parts)-1])
	return strings.TrimSuffix(base, ".exe")
}

func isShellCommandName(name string) bool {
	base := shellBaseName(name)
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh", "cmd", "powershell", "pwsh":
		return true
	default:
		return false
	}
}

func posixShellOptionTakesOperand(value string) bool {
	lower := strings.ToLower(value)
	switch lower {
	case "-o", "-O", "--init-file", "--rcfile":
		return true
	default:
		return false
	}
}

func shellCommandArgIndex(shellName string, args []ast.Expr) (int, bool) {
	base := shellBaseName(shellName)
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				return 0, false
			}
			if value == "--" {
				return 0, false
			}
			if posixShellOptionTakesOperand(value) {
				if i+1 >= len(args) {
					return 0, false
				}
				i++
				continue
			}
			if strings.HasPrefix(value, "-") && !strings.HasPrefix(value, "--") && strings.Contains(value[1:], "c") {
				if i+1 < len(args) {
					return i + 1, true
				}
				return 0, false
			}
			if !strings.HasPrefix(value, "-") {
				return 0, false
			}
		}
	case "cmd":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				return 0, false
			}
			if strings.EqualFold(value, "/c") || strings.EqualFold(value, "/k") {
				if i+1 < len(args) {
					return i + 1, true
				}
				return 0, false
			}
			if !strings.HasPrefix(value, "/") {
				return 0, false
			}
		}
	case "powershell", "pwsh":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				continue
			}
			normalized := strings.ToLower(value)
			switch normalized {
			case "-file", "/file", "-f", "/f":
				return 0, false
			case "-command", "-c", "/command", "/c", "-encodedcommand", "-enc", "/encodedcommand", "/enc":
				if i+1 < len(args) {
					return i + 1, true
				}
				return 0, false
			}
		}
	}
	return 0, false
}

func (a *Analyzer) hasVariablePotentialShellCommandArg(shellName string, args []ast.Expr) bool {
	// A non-literal shell option can still be "-c", "/c", or "-Command";
	// treat the following variable argument as a possible command string.
	switch shellBaseName(shellName) {
	case "sh", "bash", "dash", "zsh", "ksh":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				if i+1 < len(args) && a.isVariable(args[i+1]) {
					return true
				}
				continue
			}
			if value == "--" {
				return false
			}
			if posixShellOptionTakesOperand(value) {
				if i+1 >= len(args) {
					return false
				}
				i++
				continue
			}
			if strings.HasPrefix(value, "-") {
				if !strings.HasPrefix(value, "--") && strings.Contains(value[1:], "c") {
					return i+1 < len(args) && a.isVariable(args[i+1])
				}
				continue
			}
			return false
		}
	case "cmd":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				if i+1 < len(args) && a.isVariable(args[i+1]) {
					return true
				}
				continue
			}
			if strings.EqualFold(value, "/c") || strings.EqualFold(value, "/k") {
				return i+1 < len(args) && a.isVariable(args[i+1])
			}
			if strings.HasPrefix(value, "/") {
				continue
			}
			return false
		}
	case "powershell", "pwsh":
		for i := 1; i < len(args); i++ {
			value, ok := stringLiteralValue(args[i])
			if !ok {
				if i+1 < len(args) && a.isVariable(args[i+1]) {
					return true
				}
				continue
			}
			normalized := strings.ToLower(value)
			switch normalized {
			case "-file", "/file", "-f", "/f":
				return false
			case "-command", "-c", "/command", "/c", "-encodedcommand", "-enc", "/encodedcommand", "/enc":
				return i+1 < len(args) && a.isVariable(args[i+1])
			}
			if strings.HasPrefix(value, "-") || strings.HasPrefix(value, "/") {
				continue
			}
			return false
		}
	}
	return false
}

func (a *Analyzer) addFinding(node ast.Node, path, ruleID, severity, message, detail string) {
	pos := a.fset.PositionFor(node.Pos(), false)
	fullMessage := message + " " + detail
	key := ruleID + "\x00" + path + "\x00" + strconv.Itoa(pos.Line) + "\x00" + fullMessage
	finding := output.Finding{
		RuleID:   ruleID,
		Severity: severity,
		Message:  fullMessage,
		File:     path,
		Line:     pos.Line,
		Col:      pos.Column,
	}
	if call, ok := node.(*ast.CallExpr); ruleID == "SKY-G206" && ok && a.protobufDescriptorCalls[call] {
		finding.Metadata = map[string]string{"go_source": "generated_protobuf_descriptor"}
		finding.ReviewItem = &output.ReviewItem{Kind: "generated_protobuf", Blocking: false}
		key += "\x00generated_protobuf_descriptor"
	}
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	a.findings = append(a.findings, finding)
}

// checkDeferInLoop (SKY-G203, MEDIUM like Python's SKY-L008 missing resource
// cleanup): a defer inside a loop delays every iteration's cleanup to the end
// of the function. Not reported when, after the defer, the loop body ends with
// an unconditional return (or break, in a loop no other loop encloses), since
// the defer then runs at most once per call.
func (a *Analyzer) checkDeferInLoop(body *ast.BlockStmt, path string) {
	a.walkDefersInLoops(body.List, nil, path)
}

func loopBody(node ast.Node) *ast.BlockStmt {
	switch loop := node.(type) {
	case *ast.ForStmt:
		return loop.Body
	case *ast.RangeStmt:
		return loop.Body
	}
	return nil
}

func (a *Analyzer) walkDefersInLoops(stmts []ast.Stmt, loops []ast.Node, path string) {
	for _, stmt := range stmts {
		ast.Inspect(stmt, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				return false // a closure has its own defers
			case *ast.ForStmt, *ast.RangeStmt:
				a.walkDefersInLoops(loopBody(node).List, append(loops, node), path)
				return false
			case *ast.DeferStmt:
				if len(loops) > 0 && !deferRunsOnce(node, loops) {
					a.addFinding(node, path, "SKY-G203", "MEDIUM", "Defer in Loop",
						"defer inside a loop delays every iteration's cleanup to the end of the function. Execute cleanup explicitly per iteration.")
				}
			}
			return true
		})
	}
}

func deferRunsOnce(d *ast.DeferStmt, loops []ast.Node) bool {
	body := loopBody(loops[len(loops)-1])
	seen := false
	for _, stmt := range body.List {
		if stmt == d {
			seen = true
			continue
		}
		if !seen {
			continue
		}
		switch exit := stmt.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.BranchStmt:
			if exit.Tok == token.BREAK && exit.Label == nil && len(loops) == 1 {
				return true
			}
		}
	}
	return false
}

// checkUnclosedResource (SKY-G260, MEDIUM like Python's SKY-L008): a file or
// database handle opened in the function with no cleanup and no hand-off. A
// Close() call anywhere (deferred, explicit or in a deferred closure),
// returning the handle (directly or wrapped) or storing it in a field counts.
func (a *Analyzer) checkUnclosedResource(body *ast.BlockStmt, path string) {
	openVars := make(map[string]ast.Node)
	handled := make(map[string]bool)
	bindingKeys := make(map[*ast.Object]string)
	bindingKey := func(id *ast.Ident) string {
		if id.Obj == nil {
			return "global:" + id.Name
		}
		if key, ok := bindingKeys[id.Obj]; ok {
			return key
		}
		key := "local:" + strconv.Itoa(len(bindingKeys))
		bindingKeys[id.Obj] = key
		return key
	}

	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if assign, ok := n.(*ast.AssignStmt); ok {
			for _, rhs := range assign.Rhs {
				if call, ok := rhs.(*ast.CallExpr); ok {
					pkg, fn := a.getFuncInfo(call.Fun)
					isOpen := false
					if funcs, ok := openFuncs[pkg]; ok && funcs[fn] {
						isOpen = true
					} else if a.isHTTPResponseCall(call) {
						isOpen = true
					}
					if isOpen && len(assign.Lhs) > 0 {
						if id, ok := assign.Lhs[0].(*ast.Ident); ok {
							if id.Name == "_" {
								a.addFinding(call, path, "SKY-G260", "MEDIUM", "Unclosed Resource",
									"Resource handle or HTTP response body is discarded without closing. Close it explicitly or with defer.")
							} else {
								openVars[bindingKey(id)] = call
							}
						}
					}
				}
			}
		}
		return true
	})
	if len(openVars) == 0 {
		return
	}

	// A local aggregate is another local owner, not an ownership transfer.
	// Keep the handles it actually contains until that owner escapes or closes.
	owners := make(map[string]map[string]bool)
	aggregates := make(map[string]bool)
	sharedOwners := make(map[string]int)
	referenceOwners := make(map[string]bool)
	nextSharedOwner := 0
	locals := make(map[*ast.Object]bool)
	for name := range openVars {
		owners[name] = map[string]bool{name: true}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
						locals[id.Obj] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range node.Names {
				if name.Obj != nil {
					locals[name.Obj] = true
				}
			}
		}
		return true
	})
	var owned func(ast.Expr) map[string]bool
	owned = func(expr ast.Expr) map[string]bool {
		result := make(map[string]bool)
		merge := func(other map[string]bool) {
			for name := range other {
				result[name] = true
			}
		}
		switch node := expr.(type) {
		case *ast.Ident:
			merge(owners[bindingKey(node)])
		case *ast.ParenExpr:
			merge(owned(node.X))
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				merge(owned(node.X))
			}
		case *ast.StarExpr:
			merge(owned(node.X))
		case *ast.CompositeLit:
			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Value
				}
				merge(owned(elt))
			}
		case *ast.SelectorExpr:
			merge(owners[resourceOwnerPath(expr, bindingKey)])
			if node.Sel.Name == "Body" {
				merge(owned(node.X))
			}
		case *ast.IndexExpr:
			merge(owners[resourceOwnerPath(expr, bindingKey)])
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "append" && id.Obj == nil {
				for _, arg := range node.Args {
					merge(owned(arg))
				}
			}
		}
		return result
	}
	mark := func(expr ast.Expr) {
		for name := range owned(expr) {
			handled[name] = true
		}
	}
	var bindOwner func(string, ast.Expr)
	bindOwner = func(name string, value ast.Expr) {
		next := owned(value)
		source := resourceOwnerPath(value, bindingKey)
		copied := make(map[string]map[string]bool)
		copiedAggregates := make(map[string]bool)
		copiedShared := make(map[string]int)
		copiedReferences := make(map[string]bool)
		if source != "" {
			for key, refs := range owners {
				if strings.HasPrefix(key, source+".") || strings.HasPrefix(key, source+"[") {
					copyKey := name + strings.TrimPrefix(key, source)
					copied[copyKey] = refs
					copiedAggregates[copyKey] = aggregates[key]
					copiedShared[copyKey] = sharedOwners[key]
					copiedReferences[copyKey] = referenceOwners[key]
				}
			}
		}
		wasAggregate := aggregates[source]
		shared := sharedOwners[source]
		reference := referenceOwners[source]
		if !reference {
			shared = 0
		}
		if _, dereference := value.(*ast.StarExpr); dereference {
			shared = 0
			reference = false
		}
		for key := range owners {
			if key == name || strings.HasPrefix(key, name+".") || strings.HasPrefix(key, name+"[") {
				delete(owners, key)
				delete(aggregates, key)
				delete(sharedOwners, key)
				delete(referenceOwners, key)
			}
		}
		owners[name] = next
		aggregates[name] = wasAggregate
		sharedOwners[name] = shared
		referenceOwners[name] = reference
		for key, refs := range copied {
			owners[key] = refs
			aggregates[key] = copiedAggregates[key]
			sharedOwners[key] = copiedShared[key]
			referenceOwners[key] = copiedReferences[key]
		}
		if unary, ok := value.(*ast.UnaryExpr); ok && unary.Op == token.AND {
			group := sharedOwners[source]
			if group == 0 {
				nextSharedOwner++
				group = nextSharedOwner
			}
			sharedOwners[name] = group
			referenceOwners[name] = true
			if source != "" && !referenceOwners[source] {
				sharedOwners[source] = group
			}
			value = unary.X
		}
		if literal, ok := value.(*ast.CompositeLit); ok {
			aggregates[name] = true
			switch structure := literal.Type.(type) {
			case *ast.ArrayType:
				if structure.Len == nil {
					nextSharedOwner++
					sharedOwners[name] = nextSharedOwner
					referenceOwners[name] = true
				}
			case *ast.MapType:
				nextSharedOwner++
				sharedOwners[name] = nextSharedOwner
				referenceOwners[name] = true
			}
			fields := compositeFieldNames(literal)
			for i, elt := range literal.Elts {
				key := "[" + strconv.Itoa(i) + "]"
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if field, ok := kv.Key.(*ast.Ident); ok {
						key = "." + field.Name
					}
					elt = kv.Value
				} else if i < len(fields) {
					key = "." + fields[i]
				}
				bindOwner(name+key, elt)
			}
		}
		for parent := resourceOwnerParent(name); parent != ""; parent = resourceOwnerParent(parent) {
			if !aggregates[parent] {
				continue
			}
			refs := make(map[string]bool)
			for key, values := range owners {
				if strings.HasPrefix(key, parent+".") || strings.HasPrefix(key, parent+"[") {
					for handle := range values {
						refs[handle] = true
					}
				}
			}
			owners[parent] = refs
		}
	}
	writeOwner := func(name string, value ast.Expr) {
		prefix := ""
		for owner, shared := range sharedOwners {
			if shared != 0 && len(owner) > len(prefix) && (strings.HasPrefix(name, owner+".") || strings.HasPrefix(name, owner+"[")) {
				prefix = owner
			}
		}
		if prefix == "" {
			bindOwner(name, value)
			return
		}
		var targets []string
		for owner, shared := range sharedOwners {
			if shared == sharedOwners[prefix] {
				targets = append(targets, owner+strings.TrimPrefix(name, prefix))
			}
		}
		for _, target := range targets {
			bindOwner(target, value)
		}
	}
	assignOwner := func(name string, value ast.Expr) {
		group := sharedOwners[name]
		if group == 0 || referenceOwners[name] {
			bindOwner(name, value)
			return
		}
		// Replacing a value whose address was taken also updates pointers to
		// that storage. Copying the value itself still makes an independent owner.
		targets := make(map[string]bool)
		for owner, shared := range sharedOwners {
			if shared == group {
				targets[owner] = referenceOwners[owner]
			}
		}
		for target, reference := range targets {
			bindOwner(target, value)
			sharedOwners[target] = group
			referenceOwners[target] = reference
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				mark(sel.X)
			}
		case *ast.ReturnStmt:
			for _, result := range node.Results {
				mark(result)
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				if i < len(node.Rhs) {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
						if node.Tok != token.DEFINE && !locals[id.Obj] {
							if id.Obj == nil {
								mark(node.Rhs[i])
							} else if _, parameter := id.Obj.Decl.(*ast.Field); !parameter {
								mark(node.Rhs[i])
							}
						}
						if _, isOpen := openVars[bindingKey(id)]; !isOpen {
							assignOwner(bindingKey(id), node.Rhs[i])
						}
					}
				}
				if _, isField := lhs.(*ast.SelectorExpr); isField && i < len(node.Rhs) {
					if root := resourceOwnerRoot(lhs); root != nil && locals[root.Obj] {
						writeOwner(resourceOwnerPath(lhs, bindingKey), node.Rhs[i])
					} else {
						mark(node.Rhs[i])
					}
				}
				if _, isIndex := lhs.(*ast.IndexExpr); isIndex && i < len(node.Rhs) {
					mark(node.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if name.Name != "_" && i < len(node.Values) {
					bindOwner(bindingKey(name), node.Values[i])
				}
			}
		}
		return true
	})

	for varName, node := range openVars {
		if !handled[varName] {
			a.addFinding(node, path, "SKY-G260", "MEDIUM", "Unclosed Resource",
				"Resource opened but never closed, returned or stored. This may leak file or connection handles.")
		}
	}
}

func resourceOwnerPath(expr ast.Expr, bindingKey func(*ast.Ident) string) string {
	switch node := expr.(type) {
	case *ast.Ident:
		return bindingKey(node)
	case *ast.ParenExpr:
		return resourceOwnerPath(node.X, bindingKey)
	case *ast.StarExpr:
		return resourceOwnerPath(node.X, bindingKey)
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			return resourceOwnerPath(node.X, bindingKey)
		}
	case *ast.SelectorExpr:
		if base := resourceOwnerPath(node.X, bindingKey); base != "" {
			return base + "." + node.Sel.Name
		}
	case *ast.IndexExpr:
		if index, ok := node.Index.(*ast.BasicLit); ok && index.Kind == token.INT {
			if base := resourceOwnerPath(node.X, bindingKey); base != "" {
				return base + "[" + index.Value + "]"
			}
		}
	}
	return ""
}

func resourceOwnerParent(name string) string {
	index := strings.LastIndexAny(name, ".[")
	if index < 0 {
		return ""
	}
	return name[:index]
}

func resourceOwnerRoot(expr ast.Expr) *ast.Ident {
	switch node := expr.(type) {
	case *ast.Ident:
		return node
	case *ast.SelectorExpr:
		return resourceOwnerRoot(node.X)
	case *ast.IndexExpr:
		return resourceOwnerRoot(node.X)
	}
	return nil
}

func compositeFieldNames(literal *ast.CompositeLit) []string {
	typeNode := literal.Type
	if id, ok := typeNode.(*ast.Ident); ok && id.Obj != nil {
		if spec, ok := id.Obj.Decl.(*ast.TypeSpec); ok {
			typeNode = spec.Type
		}
	}
	var names []string
	if structure, ok := typeNode.(*ast.StructType); ok {
		for _, field := range structure.Fields.List {
			for _, name := range field.Names {
				names = append(names, name.Name)
			}
		}
	}
	return names
}

func (a *Analyzer) checkArchiveExtraction(body *ast.BlockStmt, path string) {
	if !a.hasImportPath("archive/zip") && !a.hasImportPath("archive/tar") {
		return
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch loop := n.(type) {
		case *ast.RangeStmt:
			entryVars := a.archiveEntryVarsFromRange(loop)
			if len(entryVars) > 0 {
				a.checkArchiveLoopBody(loop.Body, entryVars, path)
				return false
			}
		case *ast.ForStmt:
			entryVars := a.archiveEntryVarsFromFor(loop)
			if len(entryVars) > 0 {
				a.checkArchiveLoopBody(loop.Body, entryVars, path)
				return false
			}
		}
		return true
	})
}

func (a *Analyzer) archiveEntryVarsFromRange(loop *ast.RangeStmt) map[string]bool {
	sel, ok := loop.X.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "File" || !a.hasImportPath("archive/zip") {
		return nil
	}

	ident, ok := loop.Value.(*ast.Ident)
	if !ok || ident.Name == "" || ident.Name == "_" {
		return nil
	}

	return map[string]bool{ident.Name: true}
}

func (a *Analyzer) archiveEntryVarsFromFor(loop *ast.ForStmt) map[string]bool {
	if !a.hasImportPath("archive/tar") {
		return nil
	}

	entryVars := make(map[string]bool)
	ast.Inspect(loop, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for idx, rhs := range assign.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok {
				continue
			}
			pkg, fn := a.getFuncInfo(call.Fun)
			if pkg != "archive/tar" && fn != "Next" {
				continue
			}
			if idx >= len(assign.Lhs) {
				continue
			}
			if ident, ok := assign.Lhs[idx].(*ast.Ident); ok && ident.Name != "_" {
				entryVars[ident.Name] = true
			}
		}
		return true
	})
	if len(entryVars) == 0 {
		return nil
	}
	return entryVars
}

// archiveScan holds what is known about the paths of one archive loop body.
type archiveScan struct {
	path            string
	entryVars       map[string]bool
	taintedPaths    map[string]bool
	cleanedPaths    map[string]bool
	resolvedPaths   map[string]bool
	relativeSources map[string]string
	guardVars       map[string]archiveGuardMode
	guardedPaths    map[string]bool
	// joinedPaths maps a filepath.Join result to the Join's base argument.
	// Join cleans its result, so a prefix check on it is a containment check.
	joinedPaths map[string]ast.Expr
	// rootGuarded paths passed a prefix or filepath.Rel check on that same
	// variable. The check is lexical: it proves where a file is written, not
	// where a symlink resolves.
	rootGuarded map[string]bool
	relChecks   map[string]*archiveRelCheck
}

// archiveRelCheck tracks rel, err := filepath.Rel(base, source).
type archiveRelCheck struct {
	source     string
	errName    string
	errChecked bool
	rejects    int
}

func (a *Analyzer) checkArchiveLoopBody(body *ast.BlockStmt, entryVars map[string]bool, path string) {
	if body == nil {
		return
	}

	st := &archiveScan{
		path:            path,
		entryVars:       entryVars,
		taintedPaths:    make(map[string]bool),
		cleanedPaths:    make(map[string]bool),
		resolvedPaths:   make(map[string]bool),
		relativeSources: make(map[string]string),
		guardVars:       make(map[string]archiveGuardMode),
		guardedPaths:    make(map[string]bool),
		joinedPaths:     make(map[string]ast.Expr),
		rootGuarded:     make(map[string]bool),
		relChecks:       make(map[string]*archiveRelCheck),
	}
	a.scanArchiveStatements(body.List, st, false)
}

type archiveGuardMode int

const (
	archiveGuardNone archiveGuardMode = iota
	archiveGuardRejectBad
	archiveGuardAllowGood
)

func (a *Analyzer) reportArchiveSink(sink *ast.CallExpr, st *archiveScan) {
	a.addFinding(sink, st.path, "SKY-G305", "HIGH", "Archive Extraction Path Traversal",
		"Archive entry path is written to disk without validating traversal segments. Reject '..' paths or ensure the cleaned output path stays under the extraction root.")
}

func (a *Analyzer) recordArchiveAssignment(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan, guarded bool) {
	a.forgetArchiveRootFacts(lhs, st)
	a.recordArchiveTaintedPaths(lhs, rhs, st)
	a.recordArchiveCleanedPaths(lhs, rhs, st)
	a.recordArchiveJoinedPaths(lhs, rhs, st)
	a.recordArchiveResolvedPaths(lhs, rhs, st)
	a.recordArchiveRelativeSources(lhs, rhs, st)
	a.recordArchiveRelCheck(lhs, rhs, st)
	a.recordArchiveGuardVars(lhs, rhs, st)
	a.recordArchiveGuardedPaths(lhs, rhs, st, guarded)
}

func (a *Analyzer) scanArchiveStatements(stmts []ast.Stmt, st *archiveScan, guarded bool) bool {
	currentGuarded := guarded

	for _, stmt := range stmts {
		switch node := stmt.(type) {
		case *ast.AssignStmt:
			a.recordArchiveAssignment(node.Lhs, node.Rhs, st, currentGuarded)
			if sink := a.archiveSinkInExprs(node.Rhs, st, currentGuarded); sink != nil {
				a.reportArchiveSink(sink, st)
				return true
			}
		case *ast.DeclStmt:
			gen, ok := node.Decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gen.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				lhs := make([]ast.Expr, 0, len(valueSpec.Names))
				for _, name := range valueSpec.Names {
					lhs = append(lhs, name)
				}
				a.recordArchiveAssignment(lhs, valueSpec.Values, st, currentGuarded)
				if sink := a.archiveSinkInExprs(valueSpec.Values, st, currentGuarded); sink != nil {
					a.reportArchiveSink(sink, st)
					return true
				}
			}
		case *ast.ExprStmt:
			call, ok := node.X.(*ast.CallExpr)
			if ok && a.isArchiveSink(call, st, currentGuarded) {
				a.reportArchiveSink(call, st)
				return true
			}
		case *ast.IfStmt:
			found, nowGuarded := a.scanArchiveIf(node, st, currentGuarded)
			if found {
				return true
			}
			currentGuarded = nowGuarded
			if a.archiveBlockTerminates(node.Body) {
				a.recordArchiveRootGuards(node.Cond, st)
			}
		case *ast.BlockStmt:
			if a.scanArchiveStatements(node.List, st, currentGuarded) {
				return true
			}
		case *ast.ForStmt:
			if node.Init != nil && a.scanArchiveStatements([]ast.Stmt{node.Init}, st, currentGuarded) {
				return true
			}
			if a.scanArchiveStatements(node.Body.List, st, currentGuarded) {
				return true
			}
			if node.Post != nil && a.scanArchiveStatements([]ast.Stmt{node.Post}, st, currentGuarded) {
				return true
			}
		case *ast.RangeStmt:
			if a.scanArchiveStatements(node.Body.List, st, currentGuarded) {
				return true
			}
		case *ast.SwitchStmt:
			if node.Init != nil && a.scanArchiveStatements([]ast.Stmt{node.Init}, st, currentGuarded) {
				return true
			}
			if a.scanArchiveStatements(node.Body.List, st, currentGuarded) {
				return true
			}
		case *ast.TypeSwitchStmt:
			if node.Init != nil && a.scanArchiveStatements([]ast.Stmt{node.Init}, st, currentGuarded) {
				return true
			}
			if a.scanArchiveStatements(node.Body.List, st, currentGuarded) {
				return true
			}
		case *ast.SelectStmt:
			if a.scanArchiveStatements(node.Body.List, st, currentGuarded) {
				return true
			}
		case *ast.CaseClause:
			if a.scanArchiveStatements(node.Body, st, currentGuarded) {
				return true
			}
		case *ast.CommClause:
			if a.scanArchiveStatements(node.Body, st, currentGuarded) {
				return true
			}
		}
	}

	return false
}

// scanArchiveIf reports whether a sink was found and whether the statements
// after the if are guarded by an entry-name check.
func (a *Analyzer) scanArchiveIf(node *ast.IfStmt, st *archiveScan, guarded bool) (bool, bool) {
	if node.Init != nil && a.scanArchiveStatements([]ast.Stmt{node.Init}, st, guarded) {
		return true, guarded
	}

	mode := a.archiveGuardModeForExpr(node.Cond, st)
	if mode == archiveGuardRejectBad && a.archiveBlockTerminates(node.Body) {
		a.markArchiveGuardedPathsFromExpr(node.Cond, st)
		if node.Else != nil && a.scanArchiveElse(node.Else, st, true) {
			return true, guarded
		}
		return false, true
	}

	bodyGuarded := guarded
	if mode == archiveGuardAllowGood {
		bodyGuarded = true
	}
	if a.scanArchiveStatements(node.Body.List, st, bodyGuarded) {
		return true, guarded
	}
	if node.Else != nil && a.scanArchiveElse(node.Else, st, guarded) {
		return true, guarded
	}
	return false, guarded
}

func (a *Analyzer) scanArchiveElse(stmt ast.Stmt, st *archiveScan, guarded bool) bool {
	switch node := stmt.(type) {
	case *ast.BlockStmt:
		return a.scanArchiveStatements(node.List, st, guarded)
	case *ast.IfStmt:
		return a.scanArchiveStatements([]ast.Stmt{node}, st, guarded)
	default:
		return false
	}
}

func (a *Analyzer) recordArchiveTaintedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(rhs) == 1 {
		if call, ok := rhs[0].(*ast.CallExpr); ok {
			if resultIdxs, handled := a.archiveTaintedResultIndices(call, st); handled {
				for idx, expr := range lhs {
					ident, ok := expr.(*ast.Ident)
					if !ok || ident.Name == "_" {
						continue
					}
					if resultIdxs[idx] {
						st.taintedPaths[ident.Name] = true
						continue
					}
					delete(st.taintedPaths, ident.Name)
				}
				return
			}
		}
	}

	for idx := 0; idx < len(lhs); idx++ {
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		if idx < len(rhs) && a.exprUsesArchiveEntry(rhs[idx], st) {
			st.taintedPaths[ident.Name] = true
			continue
		}
		delete(st.taintedPaths, ident.Name)
	}
}

func (a *Analyzer) recordArchiveCleanedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	for idx, expr := range rhs {
		if idx >= len(lhs) {
			continue
		}
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			delete(st.cleanedPaths, ident.Name)
			continue
		}
		pkg, fn := a.getFuncInfo(call.Fun)
		if (pkg == "path/filepath" || pkg == "path") && fn == "Clean" && len(call.Args) >= 1 && a.exprUsesArchiveEntry(call.Args[0], st) {
			st.cleanedPaths[ident.Name] = true
			continue
		}
		delete(st.cleanedPaths, ident.Name)
	}
}

func (a *Analyzer) recordArchiveJoinedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(lhs) != len(rhs) {
		return
	}
	for idx, expr := range rhs {
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 || !a.exprUsesArchiveEntry(call, st) {
			continue
		}
		if pkg, fn := a.getFuncInfo(call.Fun); (pkg == "path/filepath" || pkg == "path") && fn == "Join" {
			st.joinedPaths[ident.Name] = call.Args[0]
		}
	}
}

func (a *Analyzer) recordArchiveResolvedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(rhs) == 1 {
		if call, ok := rhs[0].(*ast.CallExpr); ok {
			pkg, fn := a.getFuncInfo(call.Fun)
			if pkg == "path/filepath" && fn == "EvalSymlinks" && len(call.Args) >= 1 && a.exprUsesArchiveEntry(call.Args[0], st) {
				for idx, expr := range lhs {
					ident, ok := expr.(*ast.Ident)
					if !ok || ident.Name == "_" {
						continue
					}
					if idx == 0 {
						st.resolvedPaths[ident.Name] = true
						continue
					}
					delete(st.resolvedPaths, ident.Name)
				}
				return
			}
		}
	}

	for _, expr := range lhs {
		ident, ok := expr.(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		delete(st.resolvedPaths, ident.Name)
	}
}

func (a *Analyzer) recordArchiveRelativeSources(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(rhs) == 1 {
		if call, ok := rhs[0].(*ast.CallExpr); ok {
			pkg, fn := a.getFuncInfo(call.Fun)
			if pkg == "path/filepath" && fn == "Rel" && len(call.Args) >= 2 {
				if ident, ok := call.Args[1].(*ast.Ident); ok && st.resolvedPaths[ident.Name] {
					for idx, expr := range lhs {
						name, ok := expr.(*ast.Ident)
						if !ok || name.Name == "_" {
							continue
						}
						if idx == 0 {
							st.relativeSources[name.Name] = ident.Name
							continue
						}
						delete(st.relativeSources, name.Name)
					}
					return
				}
			}
		}
	}

	for _, expr := range lhs {
		ident, ok := expr.(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		delete(st.relativeSources, ident.Name)
	}
}

// forgetArchiveRootFacts drops root-check facts that depend on a reassigned
// name: the checked path itself, a Rel result, or a not-yet-checked error.
func (a *Analyzer) forgetArchiveRootFacts(lhs []ast.Expr, st *archiveScan) {
	for _, expr := range lhs {
		ident, ok := expr.(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		delete(st.joinedPaths, ident.Name)
		delete(st.rootGuarded, ident.Name)
		delete(st.relChecks, ident.Name)
		for rel, check := range st.relChecks {
			if check.source == ident.Name {
				delete(st.relChecks, rel)
			} else if check.errName == ident.Name && !check.errChecked {
				check.errName = ""
			}
		}
	}
}

// recordArchiveRelCheck records rel, err := filepath.Rel(base, p) for an
// archive path p and a base that does not come from the archive entry.
func (a *Analyzer) recordArchiveRelCheck(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	if len(lhs) != 2 || len(rhs) != 1 {
		return
	}
	call, ok := rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "path/filepath" || fn != "Rel" {
		return
	}
	source, ok := call.Args[1].(*ast.Ident)
	if !ok || !st.taintedPaths[source.Name] || a.exprUsesArchiveEntry(call.Args[0], st) || archiveTrivialBase(call.Args[0]) {
		return
	}
	rel, ok := lhs[0].(*ast.Ident)
	errIdent, errOK := lhs[1].(*ast.Ident)
	if !ok || !errOK || rel.Name == "_" || errIdent.Name == "_" {
		return
	}
	st.relChecks[rel.Name] = &archiveRelCheck{source: source.Name, errName: errIdent.Name}
}

func archiveTrivialBase(expr ast.Expr) bool {
	value, ok := stringLiteralValue(expr)
	return ok && (value == "" || value == "." || value == "/")
}

func archiveDisjuncts(expr ast.Expr) []ast.Expr {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return archiveDisjuncts(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.LOR {
			return append(archiveDisjuncts(e.X), archiveDisjuncts(e.Y)...)
		}
	}
	return []ast.Expr{expr}
}

// recordArchiveRootGuards applies a rejecting if-statement (its body ends in
// return, continue or break). Past it, every disjunct of the condition is
// false, so each one that rejects an escaping path proves its variable.
func (a *Analyzer) recordArchiveRootGuards(cond ast.Expr, st *archiveScan) {
	errChecked := map[string]bool{}
	relRejects := map[string]int{}
	for _, part := range archiveDisjuncts(cond) {
		if name := archiveNilCheckedName(part); name != "" {
			errChecked[name] = true
		}
		if name := a.archivePrefixRootGuard(part, st); name != "" {
			st.rootGuarded[name] = true
		}
		if name, kind := a.archiveRelParentCheck(part); name != "" {
			relRejects[name] |= kind
		}
	}
	for rel, check := range st.relChecks {
		if check.errName != "" && errChecked[check.errName] {
			check.errChecked = true
		}
		check.rejects |= relRejects[rel]
		rejected := check.rejects&archiveRelRejectDotDotPrefix != 0 || check.rejects&archiveRelRejectAll == archiveRelRejectAll
		if check.errChecked && rejected {
			st.rootGuarded[check.source] = true
		}
	}
}

func archiveNilCheckedName(expr ast.Expr) string {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return ""
	}
	for _, pair := range [][2]ast.Expr{{bin.X, bin.Y}, {bin.Y, bin.X}} {
		if value, ok := pair[1].(*ast.Ident); ok && value.Name == "nil" {
			if ident, ok := pair[0].(*ast.Ident); ok {
				return ident.Name
			}
		}
	}
	return ""
}

// archivePrefixRootGuard matches !strings.HasPrefix(p, root+separator) for a
// joined archive path p.
func (a *Analyzer) archivePrefixRootGuard(expr ast.Expr, st *archiveScan) string {
	not, ok := expr.(*ast.UnaryExpr)
	if !ok || not.Op != token.NOT {
		return ""
	}
	inner := not.X
	for {
		paren, ok := inner.(*ast.ParenExpr)
		if !ok {
			break
		}
		inner = paren.X
	}
	call, ok := inner.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return ""
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "strings" || fn != "HasPrefix" {
		return ""
	}
	subject, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return ""
	}
	base, joined := st.joinedPaths[subject.Name]
	if !joined || !a.archiveRootPrefix(call.Args[1], base, st) {
		return ""
	}
	return subject.Name
}

// archiveRootPrefix rejects prefixes that do not end at a directory boundary:
// the Join base itself or a cleaned path (Clean drops a trailing separator),
// either of which also accepts sibling directories such as root-evil/.
func (a *Analyzer) archiveRootPrefix(prefix ast.Expr, base ast.Expr, st *archiveScan) bool {
	if a.exprUsesArchiveEntry(prefix, st) {
		return false
	}
	switch p := prefix.(type) {
	case *ast.ParenExpr:
		return a.archiveRootPrefix(p.X, base, st)
	case *ast.BasicLit:
		value, ok := stringLiteralValue(p)
		return ok && len(value) > 1 && (strings.HasSuffix(value, "/") || strings.HasSuffix(value, "\\"))
	case *ast.BinaryExpr:
		return p.Op == token.ADD && a.isPathSeparatorText(p.Y)
	case *ast.Ident, *ast.SelectorExpr:
		return !archiveExprMentions(base, archiveExprKey(prefix))
	}
	return false
}

func archiveExprMentions(expr ast.Expr, key string) bool {
	found := false
	if expr == nil || key == "" {
		return false
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && archiveExprKey(e) == key {
			found = true
		}
		return !found
	})
	return found
}

// isPathSeparatorText matches string(os.PathSeparator),
// string(filepath.Separator), "/" and "\\".
func (a *Analyzer) isPathSeparatorText(expr ast.Expr) bool {
	if value, ok := stringLiteralValue(expr); ok {
		return value == "/" || value == "\\"
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "string" || fn.Obj != nil {
		return false
	}
	sel, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok || pkgIdent.Obj != nil {
		return false
	}
	switch a.imports[pkgIdent.Name] {
	case "os":
		return sel.Sel.Name == "PathSeparator"
	case "path/filepath":
		return sel.Sel.Name == "Separator"
	}
	return false
}

func archiveExprKey(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return archiveExprKey(e.X) + "." + e.Sel.Name
	case *ast.ParenExpr:
		return archiveExprKey(e.X)
	}
	return ""
}

const (
	archiveRelRejectDotDotPrefix = 1 << iota
	archiveRelRejectParent
	archiveRelRejectParentChild
	archiveRelRejectAll = archiveRelRejectParent | archiveRelRejectParentChild
)

// archiveRelParentCheck matches the ways a Rel result is tested for leaving
// its base: strings.HasPrefix(rel, ".."), or rel == ".." together with
// strings.HasPrefix(rel, ".."+separator).
func (a *Analyzer) archiveRelParentCheck(expr ast.Expr) (string, int) {
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.EQL {
		for _, pair := range [][2]ast.Expr{{bin.X, bin.Y}, {bin.Y, bin.X}} {
			if value, ok := stringLiteralValue(pair[1]); ok && value == ".." {
				if ident, ok := pair[0].(*ast.Ident); ok {
					return ident.Name, archiveRelRejectParent
				}
			}
		}
		return "", 0
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return "", 0
	}
	if pkg, fn := a.getFuncInfo(call.Fun); pkg != "strings" || fn != "HasPrefix" {
		return "", 0
	}
	ident, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return "", 0
	}
	if value, ok := stringLiteralValue(call.Args[1]); ok {
		switch value {
		case "..":
			return ident.Name, archiveRelRejectDotDotPrefix
		case "../", "..\\":
			return ident.Name, archiveRelRejectParentChild
		}
		return "", 0
	}
	if bin, ok := call.Args[1].(*ast.BinaryExpr); ok && bin.Op == token.ADD && a.isPathSeparatorText(bin.Y) {
		if value, ok := stringLiteralValue(bin.X); ok && value == ".." {
			return ident.Name, archiveRelRejectParentChild
		}
	}
	return "", 0
}

func (a *Analyzer) recordArchiveGuardVars(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan) {
	for idx, expr := range rhs {
		if idx >= len(lhs) {
			continue
		}
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		mode := a.archiveGuardModeForExpr(expr, st)
		if mode == archiveGuardNone {
			delete(st.guardVars, ident.Name)
			continue
		}
		st.guardVars[ident.Name] = mode
	}
}

func (a *Analyzer) recordArchiveGuardedPaths(lhs []ast.Expr, rhs []ast.Expr, st *archiveScan, guarded bool) {
	if len(rhs) == 1 {
		if call, ok := rhs[0].(*ast.CallExpr); ok {
			if resultIdxs, handled := a.archiveGuardedResultIndices(call, st, guarded); handled {
				for idx, expr := range lhs {
					ident, ok := expr.(*ast.Ident)
					if !ok || ident.Name == "_" {
						continue
					}
					if resultIdxs[idx] {
						st.guardedPaths[ident.Name] = true
						continue
					}
					delete(st.guardedPaths, ident.Name)
				}
				return
			}
		}
	}

	for idx := 0; idx < len(lhs); idx++ {
		ident, ok := lhs[idx].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		if idx >= len(rhs) || !a.exprUsesArchiveEntry(rhs[idx], st) {
			delete(st.guardedPaths, ident.Name)
			continue
		}
		if a.archiveExprPreservesGuard(rhs[idx], st, guarded, false) {
			st.guardedPaths[ident.Name] = true
			continue
		}
		delete(st.guardedPaths, ident.Name)
	}
}

func (a *Analyzer) archiveTaintedResultIndices(call *ast.CallExpr, st *archiveScan) (map[int]bool, bool) {
	pkg, fn := a.getFuncInfo(call.Fun)
	switch {
	case pkg == "strings" && fn == "Cut":
		if len(call.Args) >= 1 && a.exprUsesArchiveEntry(call.Args[0], st) {
			return map[int]bool{0: true, 1: true}, true
		}
	case pkg == "path/filepath" && fn == "EvalSymlinks":
		if len(call.Args) >= 1 && a.exprUsesArchiveEntry(call.Args[0], st) {
			return map[int]bool{0: true}, true
		}
	case pkg == "path/filepath" && fn == "Rel":
		if len(call.Args) >= 2 && a.exprUsesArchiveEntry(call.Args[1], st) {
			return map[int]bool{0: true}, true
		}
	}
	return nil, false
}

func (a *Analyzer) archiveGuardedResultIndices(call *ast.CallExpr, st *archiveScan, guarded bool) (map[int]bool, bool) {
	pkg, fn := a.getFuncInfo(call.Fun)
	switch {
	case pkg == "strings" && fn == "Cut":
		if len(call.Args) >= 1 && a.archiveExprPreservesGuard(call.Args[0], st, guarded, false) {
			return map[int]bool{0: true, 1: true}, true
		}
	}
	return nil, false
}

func (a *Analyzer) exprUsesArchiveEntry(expr ast.Expr, st *archiveScan) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return st.entryVars[e.Name] || st.taintedPaths[e.Name]
	case *ast.SelectorExpr:
		if e.Sel != nil && (e.Sel.Name == "Name" || e.Sel.Name == "Linkname") {
			if id, ok := e.X.(*ast.Ident); ok && st.entryVars[id.Name] {
				return true
			}
			if inner, ok := e.X.(*ast.SelectorExpr); ok {
				if id, ok := inner.X.(*ast.Ident); ok && st.entryVars[id.Name] {
					return true
				}
			}
		}
		return a.exprUsesArchiveEntry(e.X, st)
	case *ast.BinaryExpr:
		return a.exprUsesArchiveEntry(e.X, st) || a.exprUsesArchiveEntry(e.Y, st)
	case *ast.CallExpr:
		for _, arg := range e.Args {
			if a.exprUsesArchiveEntry(arg, st) {
				return true
			}
		}
	case *ast.IndexExpr:
		return a.exprUsesArchiveEntry(e.X, st) || a.exprUsesArchiveEntry(e.Index, st)
	case *ast.ParenExpr:
		return a.exprUsesArchiveEntry(e.X, st)
	}
	return false
}

func (a *Analyzer) archiveGuardModeForExpr(expr ast.Expr, st *archiveScan) archiveGuardMode {
	switch e := expr.(type) {
	case *ast.Ident:
		return st.guardVars[e.Name]
	case *ast.ParenExpr:
		return a.archiveGuardModeForExpr(e.X, st)
	case *ast.UnaryExpr:
		if e.Op != token.NOT {
			return archiveGuardNone
		}
		switch a.archiveGuardModeForExpr(e.X, st) {
		case archiveGuardRejectBad:
			return archiveGuardAllowGood
		case archiveGuardAllowGood:
			return archiveGuardRejectBad
		default:
			return archiveGuardNone
		}
	case *ast.BinaryExpr:
		left := a.archiveGuardModeForExpr(e.X, st)
		right := a.archiveGuardModeForExpr(e.Y, st)
		switch e.Op {
		case token.LOR:
			if left == archiveGuardRejectBad && right == archiveGuardRejectBad {
				return archiveGuardRejectBad
			}
		case token.LAND:
			if left == archiveGuardAllowGood && right == archiveGuardAllowGood {
				return archiveGuardAllowGood
			}
		}
		return archiveGuardNone
	case *ast.CallExpr:
		return a.archiveGuardModeForCall(e, st)
	}

	return archiveGuardNone
}

func (a *Analyzer) archiveGuardModeForCall(e *ast.CallExpr, st *archiveScan) archiveGuardMode {
	pkg, fn := a.getFuncInfo(e.Fun)
	switch {
	case pkg == "strings" && fn == "Contains":
		if len(e.Args) >= 2 && a.exprUsesArchiveEntry(e.Args[0], st) {
			if lit, ok := e.Args[1].(*ast.BasicLit); ok && strings.Contains(lit.Value, "..") {
				return archiveGuardRejectBad
			}
		}
	case pkg == "strings" && fn == "HasPrefix":
		if len(e.Args) >= 2 {
			if lit, ok := e.Args[1].(*ast.BasicLit); ok && strings.Contains(lit.Value, "..") {
				if ident, ok := e.Args[0].(*ast.Ident); ok && (st.cleanedPaths[ident.Name] || st.taintedPaths[ident.Name]) {
					return archiveGuardRejectBad
				}
			}
			if ident, ok := e.Args[0].(*ast.Ident); ok && st.cleanedPaths[ident.Name] {
				return archiveGuardAllowGood
			}
		}
	case pkg == "path/filepath" && fn == "IsLocal":
		if len(e.Args) >= 1 && a.exprUsesArchiveEntry(e.Args[0], st) {
			return archiveGuardAllowGood
		}
	}
	return archiveGuardNone
}

// archiveExprPreservesGuard reports whether expr is a path proven safe.
// rootChecked admits paths proven only by a lexical root check.
func (a *Analyzer) archiveExprPreservesGuard(expr ast.Expr, st *archiveScan, guarded bool, rootChecked bool) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		if st.entryVars[e.Name] {
			return guarded
		}
		if guarded && st.cleanedPaths[e.Name] {
			return true
		}
		return st.guardedPaths[e.Name] || (rootChecked && st.rootGuarded[e.Name])
	case *ast.SelectorExpr:
		if e.Sel != nil && e.Sel.Name == "Name" {
			if id, ok := e.X.(*ast.Ident); ok && st.entryVars[id.Name] {
				return guarded
			}
			if inner, ok := e.X.(*ast.SelectorExpr); ok {
				if id, ok := inner.X.(*ast.Ident); ok && st.entryVars[id.Name] {
					return guarded
				}
			}
		}
		return false
	case *ast.ParenExpr:
		return a.archiveExprPreservesGuard(e.X, st, guarded, rootChecked)
	case *ast.CallExpr:
		pkg, fn := a.getFuncInfo(e.Fun)
		if (pkg != "path/filepath" && pkg != "path") || (fn != "Join" && fn != "Clean") {
			return false
		}
		usesArchive := false
		for _, arg := range e.Args {
			if !a.exprUsesArchiveEntry(arg, st) {
				continue
			}
			usesArchive = true
			if !a.archiveExprPreservesGuard(arg, st, guarded, rootChecked) {
				return false
			}
		}
		return usesArchive
	default:
		return false
	}
}

func (a *Analyzer) markArchiveGuardedPathsFromExpr(expr ast.Expr, st *archiveScan) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		a.markArchiveGuardedPathsFromExpr(e.X, st)
	case *ast.BinaryExpr:
		a.markArchiveGuardedPathsFromExpr(e.X, st)
		a.markArchiveGuardedPathsFromExpr(e.Y, st)
	case *ast.CallExpr:
		pkg, fn := a.getFuncInfo(e.Fun)
		if pkg != "strings" || fn != "HasPrefix" || len(e.Args) < 2 {
			return
		}
		lit, ok := e.Args[1].(*ast.BasicLit)
		if !ok || !strings.Contains(lit.Value, "..") {
			return
		}
		ident, ok := e.Args[0].(*ast.Ident)
		if !ok {
			return
		}
		if !st.cleanedPaths[ident.Name] && st.relativeSources[ident.Name] == "" {
			return
		}
		if source := st.relativeSources[ident.Name]; source != "" {
			st.guardedPaths[source] = true
		}
	}
}

func (a *Analyzer) archiveBlockTerminates(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}

	last := body.List[len(body.List)-1]
	switch stmt := last.(type) {
	case *ast.BranchStmt:
		return stmt.Tok == token.CONTINUE || stmt.Tok == token.BREAK
	case *ast.ReturnStmt:
		return true
	}

	return false
}

func (a *Analyzer) archiveSinkInExprs(exprs []ast.Expr, st *archiveScan, guarded bool) *ast.CallExpr {
	for _, expr := range exprs {
		var sink *ast.CallExpr
		ast.Inspect(expr, func(n ast.Node) bool {
			if sink != nil {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if a.isArchiveSink(call, st, guarded) {
				sink = call
				return false
			}
			return true
		})
		if sink != nil {
			return sink
		}
	}
	return nil
}

func (a *Analyzer) archiveArgUnsafe(arg ast.Expr, st *archiveScan, guarded bool, rootChecked bool) bool {
	return a.exprUsesArchiveEntry(arg, st) && !a.archiveExprPreservesGuard(arg, st, guarded, rootChecked)
}

func (a *Analyzer) isArchiveSink(call *ast.CallExpr, st *archiveScan, guarded bool) bool {
	pkg, fn := a.getFuncInfo(call.Fun)
	if pkg == "os" && fn == "Symlink" && len(call.Args) >= 2 {
		return a.archiveArgUnsafe(call.Args[0], st, guarded, false) || a.archiveArgUnsafe(call.Args[1], st, guarded, true)
	}

	if !contains([]string{"os", "io/ioutil"}, pkg) {
		return false
	}

	sinkFns := map[string]bool{
		"Create":    true,
		"OpenFile":  true,
		"WriteFile": true,
		"MkdirAll":  true,
	}
	if !sinkFns[fn] || len(call.Args) == 0 {
		return false
	}

	return a.archiveArgUnsafe(call.Args[0], st, guarded, true)
}

func (a *Analyzer) hasImportPath(path string) bool {
	for _, importPath := range a.imports {
		if importPath == path {
			return true
		}
	}
	return false
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
