package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

var weakCipherFuncs = map[string]map[string]string{
	"crypto/des": {
		"NewCipher":          "DES",
		"NewTripleDESCipher": "3DES",
	},
	"crypto/rc4": {
		"NewCipher": "RC4",
	},
	"golang.org/x/crypto/md4": {
		"New": "MD4",
	},
}

var contextCancelFuncs = map[string]bool{
	"WithCancel":        true,
	"WithTimeout":       true,
	"WithDeadline":      true,
	"WithCancelCause":   true,
	"WithTimeoutCause":  true,
	"WithDeadlineCause": true,
}

var httpResponseFuncs = map[string]bool{
	"Get":      true,
	"Post":     true,
	"Head":     true,
	"PostForm": true,
}

var httpClientResponseMethods = map[string]bool{
	"Get":      true,
	"Post":     true,
	"Head":     true,
	"PostForm": true,
	"Do":       true,
}

var timingSecretSuffixes = []string{
	"secret", "secretkey", "clientsecret", "webhooksecret", "signingsecret",
	"sharedsecret", "apikey", "authkey", "privatekey", "masterkey",
	"expectedsig", "expectedsignature", "expectedmac", "expectedhmac",
	"expectedtoken",
	"hmacsig", "authtoken", "csrftoken", "bearertoken", "accesstoken",
	"passwordhash", "passwdhash", "passphrase", "password",
}

var timingSecretExcludedPrefixes = []string{
	"is", "has", "use", "enable", "require", "allow", "skip", "no", "min", "max",
}

var timingSecretExcludedSuffixes = []string{
	"name", "path", "file", "dir", "len", "length", "size", "count",
	"type", "kind", "mode", "header", "prefix", "suffix", "url", "uri", "id",
}

func (a *Analyzer) checkWeakCipher(call *ast.CallExpr, pkg, funcName, path string) {
	if algos, ok := weakCipherFuncs[pkg]; ok {
		if algo, hit := algos[funcName]; hit {
			a.addFinding(call, path, "SKY-G386", "HIGH", "Weak Legacy Cipher",
				algo+" is cryptographically broken or deprecated. Use AES-GCM or ChaCha20-Poly1305 instead.")
		}
	}
}

func (a *Analyzer) isTemplateReceiver(expr ast.Expr, ft *funcTaint, depth int) bool {
	if depth > 6 || expr == nil {
		return false
	}
	ref := a.resolveType(expr, ft, 0)
	if ref.is("text/template", "Template") || ref.is("html/template", "Template") {
		return true
	}
	if call, ok := ast.Unparen(expr).(*ast.CallExpr); ok {
		pkg, fn := a.getFuncInfo(call.Fun)
		if (pkg == "text/template" || pkg == "html/template") && (fn == "New" || fn == "Must") {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Funcs", "Delims", "Option", "New", "Clone":
				return a.isTemplateReceiver(sel.X, ft, depth+1)
			}
		}
	}
	return false
}

func (a *Analyzer) checkTemplateSSTI(call *ast.CallExpr, ft *funcTaint, path string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Parse" || len(call.Args) != 1 {
		return
	}
	if !a.isTemplateReceiver(sel.X, ft, 0) {
		return
	}
	if a.isTainted(call.Args[0], ft.tainted) {
		a.addFinding(call, path, "SKY-G349", "CRITICAL", "Server-Side Template Injection",
			"Untrusted request or network input is parsed as Go template source. Parse a fixed template and pass user data to Execute instead.")
	}
}

func (a *Analyzer) checkHTTPServerTimeoutCall(call *ast.CallExpr, pkg, funcName, path string) {
	if a.testSupport || pkg != "net/http" {
		return
	}
	if funcName == "ListenAndServe" || funcName == "ListenAndServeTLS" {
		a.addFinding(call, path, "SKY-L031", "MEDIUM", "HTTP Server Without Timeouts",
			"http."+funcName+" uses a default server with no ReadHeaderTimeout or ReadTimeout (Slowloris risk). Use an explicit http.Server with timeouts.")
	}
}

func isTimingSecretName(name string) bool {
	if name == "" {
		return false
	}
	norm := normalizedCredentialKey(name)
	if norm == "" {
		return false
	}
	for _, ex := range timingSecretExcludedPrefixes {
		if strings.HasPrefix(norm, ex) && len(norm) > len(ex) {
			return false
		}
	}
	for _, ex := range timingSecretExcludedSuffixes {
		if strings.HasSuffix(norm, ex) && norm != ex {
			return false
		}
	}
	for _, suf := range timingSecretSuffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

func secretExprName(expr ast.Expr) string {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if e.Name == "nil" || e.Name == "true" || e.Name == "false" {
			return ""
		}
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.CallExpr:
		// string(expectedSecret)
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "string" && len(e.Args) == 1 {
			return secretExprName(e.Args[0])
		}
	}
	return ""
}

func isNilOrLiteral(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return e.Name == "nil" || e.Name == "true" || e.Name == "false"
	}
	return false
}

func (a *Analyzer) checkTimingCompare(bin *ast.BinaryExpr, path string) {
	if bin.Op != token.EQL && bin.Op != token.NEQ {
		return
	}
	ft := a.binaryTaint[bin]
	if ft == nil {
		return
	}
	if isNilOrLiteral(bin.X) || isNilOrLiteral(bin.Y) {
		return
	}
	a.scope = ft
	defer func() { a.scope = nil }()

	xTainted := a.isTainted(bin.X, ft.tainted)
	yTainted := a.isTainted(bin.Y, ft.tainted)
	if xTainted == yTainted {
		return
	}
	secretSide := bin.Y
	if yTainted {
		secretSide = bin.X
	}
	if a.isScalarTyped(secretSide, ft) {
		return
	}
	name := secretExprName(secretSide)
	if !isTimingSecretName(name) {
		return
	}
	a.addFinding(bin, path, "SKY-G253", "MEDIUM", "Timing-Unsafe Secret Comparison",
		"Comparing secret '"+name+"' against request input with == or != leaks timing information. Use crypto/subtle.ConstantTimeCompare or crypto/hmac.Equal.")
}

func (a *Analyzer) isHTTPResponseCall(call *ast.CallExpr) bool {
	pkg, fn := a.getFuncInfo(call.Fun)
	if pkg == "net/http" && httpResponseFuncs[fn] {
		return true
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !httpClientResponseMethods[sel.Sel.Name] {
		return false
	}
	if innerSel, ok := sel.X.(*ast.SelectorExpr); ok {
		if id, ok := innerSel.X.(*ast.Ident); ok && a.imports[id.Name] == "net/http" && innerSel.Sel.Name == "DefaultClient" {
			return true
		}
	}
	ft := a.taintFor(call)
	return a.resolveType(sel.X, ft, 0).is("net/http", "Client")
}

func (a *Analyzer) checkLeakedContextCancel(body *ast.BlockStmt, path string) {
	type cancelBinding struct {
		node ast.Node
		obj  *ast.Object
		name string
		pos  token.Pos
	}
	var tracked []cancelBinding
	var discarded []ast.Node

	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) < 2 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		pkg, fn := a.getFuncInfo(call.Fun)
		if pkg != "context" || !contextCancelFuncs[fn] {
			return true
		}
		cancelLHS, ok := assign.Lhs[1].(*ast.Ident)
		if !ok {
			return true
		}
		if cancelLHS.Name == "_" {
			discarded = append(discarded, call)
			return true
		}
		tracked = append(tracked, cancelBinding{
			node: call,
			obj:  cancelLHS.Obj,
			name: cancelLHS.Name,
			pos:  cancelLHS.Pos(),
		})
		return true
	})

	for _, call := range discarded {
		a.addFinding(call, path, "SKY-G260", "MEDIUM", "Discarded Context CancelFunc",
			"The cancel function returned by context.WithCancel/WithTimeout/WithDeadline is discarded with '_'. Call defer cancel() to release resources.")
	}
	if len(tracked) == 0 {
		return
	}

	blankAssigned := map[*ast.Ident]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, lhs := range assign.Lhs {
			if lhsID, ok := lhs.(*ast.Ident); ok && lhsID.Name == "_" {
				if rhsID, ok := ast.Unparen(assign.Rhs[i]).(*ast.Ident); ok {
					blankAssigned[rhsID] = true
				}
			}
		}
		return true
	})

	used := make([]bool, len(tracked))
	ast.Inspect(body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || blankAssigned[id] {
			return true
		}
		for i, tb := range tracked {
			if used[i] || id.Pos() == tb.pos {
				continue
			}
			if tb.obj != nil {
				if id.Obj == tb.obj {
					used[i] = true
				}
			} else if id.Name == tb.name {
				used[i] = true
			}
		}
		return true
	})

	for i, tb := range tracked {
		if !used[i] {
			a.addFinding(tb.node, path, "SKY-G260", "MEDIUM", "Leaked Context CancelFunc",
				"The cancel function '"+tb.name+"' returned by context.With* is never called, returned, or stored. Call defer "+tb.name+"() to prevent timer/goroutine leaks.")
		}
	}
}
