package analyzer

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

// Weak random values (SKY-G209, reported as SKY-D250: insecure randomness for
// security-sensitive values). math/rand output can be predicted, which matters
// only for a value that must not be guessed. As in the Python and TS/JS rules,
// a draw is reported when the function that draws it has a security name
// (token, password, session, nonce, ...) or when its value reaches one: a
// variable, field, map or struct key, or a called function with such a name,
// the Value of an http.Cookie, an argument of a crypto package function other
// than the hashes (the sinks of CodeQL's go/insecure-randomness), or the
// callers of the function that returns it, up to four steps.
//
// Making or seeding a generator draws nothing; draws through a *rand.Rand are
// judged like the package functions. A walk that runs out of budget reports.

var weakRandomPackages = map[string]bool{"math/rand": true, "math/rand/v2": true}

var randomGeneratorSetup = map[string]bool{
	"New": true, "NewSource": true, "Seed": true, "NewZipf": true, "NewPCG": true, "NewChaCha8": true,
}

const (
	weakRandomHops   = 4
	weakRandomBudget = 4000
)

var securityWords = map[string]bool{
	"apikey": true, "auth": true, "captcha": true, "cookie": true, "credential": true, "csrf": true,
	"iv": true, "jwt": true, "nonce": true, "otp": true, "passcode": true, "password": true,
	"passwd": true, "pin": true, "pwd": true, "salt": true, "secret": true, "session": true,
	"signature": true, "signing": true, "token": true,
}

// "key" and "code" name a secret only next to a word that says which kind.
var securityPairs = map[string]map[string]bool{
	"key": {
		"api": true, "access": true, "private": true, "encryption": true, "encrypt": true,
		"aes": true, "hmac": true, "crypto": true, "sign": true,
	},
	"code": {
		"reset": true, "verify": true, "verification": true, "confirm": true, "confirmation": true,
		"invite": true, "invitation": true, "login": true, "activation": true, "recovery": true,
		"sms": true, "email": true, "auth": true,
	},
}

var (
	lowerThenUpper  = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	acronymThenWord = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)
	nonWordRun      = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

func nameTokens(name string) map[string]bool {
	split := lowerThenUpper.ReplaceAllString(name, "${1}_${2}")
	split = acronymThenWord.ReplaceAllString(split, "${1}_${2}")
	tokens := map[string]bool{}
	for _, part := range nonWordRun.Split(strings.ReplaceAll(split, "_", " "), -1) {
		part = strings.ToLower(part)
		if part == "" {
			continue
		}
		tokens[part] = true
		if len(part) > 3 && strings.HasSuffix(part, "s") {
			tokens[strings.TrimSuffix(part, "s")] = true
		}
	}
	return tokens
}

// securityName: an identifier or text that names a value that must not be
// guessed.
func securityName(name string) bool {
	tokens := nameTokens(name)
	for token := range tokens {
		if securityWords[token] {
			return true
		}
		for qualifier := range securityPairs[token] {
			if tokens[qualifier] {
				return true
			}
		}
	}
	return false
}

var weakRandomTypes = map[string]bool{
	"Rand": true, "Source": true, "Source64": true, "PCG": true, "ChaCha8": true, "Zipf": true,
}

// isWeakRandomDraw: a math/rand package function other than generator setup,
// or a method of a *rand.Rand / source / generator other than Seed.
func (a *Analyzer) isWeakRandomDraw(call *ast.CallExpr, pkg, funcName string, ft *funcTaint) bool {
	if weakRandomPackages[pkg] {
		return !randomGeneratorSetup[funcName]
	}
	fun := call.Fun
	if idx, ok := fun.(*ast.IndexExpr); ok {
		fun = idx.X
		if p, fn := importedFunction(fun, a.imports); weakRandomPackages[p] {
			return !randomGeneratorSetup[fn]
		}
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok || funcName == "Seed" {
		return false
	}
	recv := a.resolveType(sel.X, ft, 0)
	return weakRandomTypes[recv.name] && weakRandomPackages[recv.pkg]
}

// usesWeakRandomReader: a *rand.Rand (from math/rand) passed as an io.Reader
// into a crypto key/cert generator or io.ReadFull/ReadAtLeast for a secret.
func (a *Analyzer) usesWeakRandomReader(call *ast.CallExpr, pkg, funcName string, ft *funcTaint) bool {
	if isCryptoKeySink(pkg, funcName) {
		for _, arg := range call.Args {
			if a.isWeakRandomGenerator(arg, ft) {
				return true
			}
		}
		return false
	}
	if pkg == "io" && (funcName == "ReadFull" || funcName == "ReadAtLeast") && len(call.Args) >= 2 {
		if !a.isWeakRandomGenerator(call.Args[0], ft) {
			return false
		}
		if fd := enclosingFuncDecl(call, a.parentsOf(a.file)); fd != nil && securityName(fd.Name.Name) {
			return true
		}
		w := &randomWalk{a: a, seen: map[any]bool{}, budget: weakRandomBudget}
		return w.target(call.Args[1], a.file, call.End(), weakRandomHops) || w.budget < 0
	}
	return false
}

func (a *Analyzer) isWeakRandomGenerator(expr ast.Expr, ft *funcTaint) bool {
	ref := a.resolveType(expr, ft, 0)
	return weakRandomTypes[ref.name] && weakRandomPackages[ref.pkg]
}

type randomWalk struct {
	a      *Analyzer
	seen   map[any]bool
	budget int
}

func (w *randomWalk) spend() bool {
	w.budget--
	return w.budget >= 0
}

// weakRandomIsSensitive: whether the value the draw makes is one that must
// not be guessed.
func (a *Analyzer) weakRandomIsSensitive(call *ast.CallExpr, funcName string) bool {
	file := a.file
	if fd := enclosingFuncDecl(call, a.parentsOf(file)); fd != nil && securityName(fd.Name.Name) {
		return true
	}
	w := &randomWalk{a: a, seen: map[any]bool{}, budget: weakRandomBudget}
	sensitive := false
	switch {
	case funcName == "Read" && len(call.Args) == 1:
		sensitive = w.target(call.Args[0], file, call.End(), weakRandomHops)
	case funcName == "Shuffle" && len(call.Args) == 2:
		sensitive = w.shuffled(call.Args[1], file, call.End())
	default:
		sensitive = w.value(call, file, weakRandomHops)
	}
	return sensitive || w.budget < 0
}

// shuffled follows the slices the swap function of Shuffle writes to.
func (w *randomWalk) shuffled(swap ast.Expr, file *ast.File, after token.Pos) bool {
	lit, ok := swap.(*ast.FuncLit)
	if !ok {
		return false
	}
	found := false
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && !found {
			for _, lhs := range assign.Lhs {
				if index, ok := lhs.(*ast.IndexExpr); ok && w.target(index.X, file, after, weakRandomHops) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// value walks up from an expression that carries the random value.
func (w *randomWalk) value(expr ast.Node, file *ast.File, hops int) bool {
	parents := w.a.parentsOf(file)
	current := expr
	for w.spend() {
		switch parent := parents[current].(type) {
		case *ast.ParenExpr, *ast.StarExpr, *ast.SliceExpr, *ast.TypeAssertExpr, *ast.IndexExpr,
			*ast.SelectorExpr, *ast.CompositeLit:
			current = parent
		case *ast.UnaryExpr:
			if parent.Op == token.NOT {
				return false
			}
			current = parent
		case *ast.BinaryExpr:
			switch parent.Op {
			case token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ, token.LAND, token.LOR:
				return false
			}
			current = parent
		case *ast.KeyValueExpr:
			if current == parent.Key {
				lit, ok := parents[parent].(*ast.CompositeLit)
				if !ok {
					return false
				}
				if _, isMap := lit.Type.(*ast.MapType); !isMap {
					return false
				}
				current = parent
				continue
			}
			if w.keyNamesSecret(parent, file) {
				return true
			}
			current = parent
		case *ast.CallExpr:
			if current != parent.Fun && w.callTakesSecret(parent, file, hops) {
				return true
			}
			current = parent
		case *ast.AssignStmt:
			return w.assigned(parent, current, file, hops)
		case *ast.ValueSpec:
			for i, value := range parent.Values {
				if value == current && i < len(parent.Names) && len(parent.Names) == len(parent.Values) {
					return w.target(parent.Names[i], file, parent.End(), hops)
				}
			}
			for _, name := range parent.Names {
				if w.target(name, file, parent.End(), hops) {
					return true
				}
			}
			return false
		case *ast.ReturnStmt:
			return w.returned(parent, file, hops)
		default:
			return false
		}
	}
	return true
}

// keyNamesSecret: Token: v in a struct literal, "token": v in a map literal,
// or Value: v in an http.Cookie.
func (w *randomWalk) keyNamesSecret(pair *ast.KeyValueExpr, file *ast.File) bool {
	if name := keyText(pair.Key); name != "" && securityName(name) {
		return true
	}
	lit, ok := w.a.parentsOf(file)[pair].(*ast.CompositeLit)
	if !ok || keyText(pair.Key) != "Value" {
		return false
	}
	return w.a.randomValueType(lit, file).is("net/http", "Cookie")
}

func keyText(key ast.Expr) string {
	switch k := ast.Unparen(key).(type) {
	case *ast.Ident:
		return k.Name
	case *ast.SelectorExpr:
		return k.Sel.Name
	case *ast.BasicLit:
		if text, ok := stringLiteralValue(k); ok {
			return text
		}
	}
	return ""
}

var collectorMethods = map[string]bool{
	"Write": true, "WriteString": true, "WriteByte": true, "WriteRune": true,
	"Append": true, "Add": true, "Push": true,
}

var securityHeaderNames = map[string]bool{
	"set-cookie": true, "authorization": true, "x-csrf-token": true,
	"x-xsrf-token": true, "x-api-key": true,
}

// callTakesSecret: the value is an argument of a function with a security
// name, of a crypto package function that is not a hash, of an HTTP security
// header setter, of AEAD.Seal, or of a buffer/builder collector method.
func (w *randomWalk) callTakesSecret(call *ast.CallExpr, file *ast.File, hops int) bool {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return securityName(fun.Name)
	case *ast.SelectorExpr:
		if securityName(fun.Sel.Name) || fun.Sel.Name == "Seal" {
			return true
		}
		if (fun.Sel.Name == "Set" || fun.Sel.Name == "Add") && len(call.Args) == 2 {
			if header := strings.ToLower(keyText(call.Args[0])); securityHeaderNames[header] {
				return true
			}
		}
		if importPath, name := importedFunction(fun, w.a.importsOf(file)); importPath != "" {
			return isCryptoKeySink(importPath, name)
		}
		if !collectorMethods[fun.Sel.Name] {
			return false
		}
		if receiver, ok := fun.X.(*ast.Ident); ok && receiver.Obj != nil && receiver.Obj.Kind == ast.Var {
			if w.a.randomValueType(receiver, file).is("net/http", "ResponseWriter") {
				return false
			}
			return w.target(receiver, file, call.End(), hops)
		}
	}
	return false
}

var hashPackages = map[string]bool{
	"crypto/md5": true, "crypto/sha1": true, "crypto/sha256": true, "crypto/sha512": true, "crypto/sha3": true,
	"golang.org/x/crypto/blake2b": true, "golang.org/x/crypto/blake2s": true,
	"golang.org/x/crypto/md4": true, "golang.org/x/crypto/ripemd160": true, "golang.org/x/crypto/sha3": true,
}

func isCryptoKeySink(importPath, name string) bool {
	isStdCrypto := strings.HasPrefix(importPath, "crypto/")
	isXCrypto := strings.HasPrefix(importPath, "golang.org/x/crypto/")
	if (!isStdCrypto && !isXCrypto) || hashPackages[importPath] || importPath == "crypto/rand" {
		return false
	}
	if importPath == "crypto/tls" && (name == "Client" || name == "Dial" || name == "DialWithDialer") {
		return false
	}
	return true
}

func (w *randomWalk) assigned(assign *ast.AssignStmt, value ast.Node, file *ast.File, hops int) bool {
	for _, lhs := range assign.Lhs {
		if lhs == value {
			return w.target(lhs, file, assign.End(), hops)
		}
	}
	targets := assign.Lhs
	if len(assign.Lhs) == len(assign.Rhs) {
		targets = nil
		for i, rhs := range assign.Rhs {
			if rhs == value {
				targets = append(targets, assign.Lhs[i])
			}
		}
	}
	for _, target := range targets {
		if w.target(target, file, assign.End(), hops) {
			return true
		}
	}
	return false
}

// target: a place the value is stored. Its name decides, then the later reads
// of a local variable that holds it.
func (w *randomWalk) target(expr ast.Expr, file *ast.File, after token.Pos, hops int) bool {
	switch place := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if place.Name == "_" {
			return false
		}
		return securityName(place.Name) || w.reads(place, file, after, hops)
	case *ast.SelectorExpr:
		return securityName(place.Sel.Name) ||
			(place.Sel.Name == "Value" && w.a.randomValueType(place.X, file).is("net/http", "Cookie"))
	case *ast.IndexExpr:
		if name := keyText(place.Index); name != "" && securityName(name) {
			return true
		}
		return w.target(place.X, file, after, hops)
	case *ast.SliceExpr:
		return w.target(place.X, file, after, hops)
	case *ast.StarExpr:
		return w.target(place.X, file, after, hops)
	}
	return false
}

// reads follows the reads of a local variable after it is given the value.
func (w *randomWalk) reads(variable *ast.Ident, file *ast.File, after token.Pos, hops int) bool {
	object := variable.Obj
	if object == nil || object.Kind != ast.Var || hops <= 0 {
		return false
	}
	type visit struct {
		object *ast.Object
		after  token.Pos
	}
	if w.seen[visit{object, after}] {
		return false
	}
	w.seen[visit{object, after}] = true
	parents := w.a.parentsOf(file)
	for _, use := range w.a.usesOf(file)[object] {
		if !w.spend() {
			return true
		}
		if use.Pos() < after || isWrittenPlace(use, parents) {
			continue
		}
		if w.value(use, file, hops-1) {
			return true
		}
	}
	return false
}

// returned: the function with a security name, or a caller that takes the
// result into a security-sensitive place.
func (w *randomWalk) returned(ret *ast.ReturnStmt, file *ast.File, hops int) bool {
	fd, ok := enclosingFunction(ret, w.a.parentsOf(file)).(*ast.FuncDecl)
	if !ok {
		return false
	}
	if securityName(fd.Name.Name) {
		return true
	}
	if hops <= 0 || w.seen[fd] {
		return false
	}
	w.seen[fd] = true
	for _, site := range w.a.callSitesOf(fd, file) {
		if !w.spend() {
			return true
		}
		if w.value(site.call, site.file, hops-1) {
			return true
		}
	}
	return false
}

// isWrittenPlace: the identifier is the variable an assignment or increment
// writes, also through an index or a field.
func isWrittenPlace(id *ast.Ident, parents map[ast.Node]ast.Node) bool {
	var current ast.Node = id
	for {
		switch parent := parents[current].(type) {
		case *ast.IndexExpr:
			if parent.X != current {
				return false
			}
			current = parent
		case *ast.SelectorExpr, *ast.ParenExpr, *ast.StarExpr:
			current = parent
		case *ast.AssignStmt:
			for _, lhs := range parent.Lhs {
				if lhs == current {
					return true
				}
			}
			return false
		case *ast.IncDecStmt:
			return true
		default:
			return false
		}
	}
}

func enclosingFunction(node ast.Node, parents map[ast.Node]ast.Node) ast.Node {
	for current := parents[node]; current != nil; current = parents[current] {
		switch current.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return current
		}
	}
	return nil
}

func enclosingFuncDecl(node ast.Node, parents map[ast.Node]ast.Node) *ast.FuncDecl {
	for current := parents[node]; current != nil; current = parents[current] {
		if fd, ok := current.(*ast.FuncDecl); ok {
			return fd
		}
	}
	return nil
}

// usesOf indexes, per variable of the file, the identifiers that name it.
func (a *Analyzer) usesOf(file *ast.File) map[*ast.Object][]*ast.Ident {
	if uses, ok := a.fileUses[file]; ok {
		return uses
	}
	uses := map[*ast.Object][]*ast.Ident{}
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Obj != nil && id.Obj.Kind == ast.Var {
			uses[id.Obj] = append(uses[id.Obj], id)
		}
		return true
	})
	a.fileUses[file] = uses
	return uses
}

type callSite struct {
	call *ast.CallExpr
	file *ast.File
}

// callSitesOf: calls of a function of the package, from its own files and,
// for an exported name, from the other packages of the module. Method
// calls must match the receiver as well as the name.
func (a *Analyzer) callSitesOf(fd *ast.FuncDecl, file *ast.File) []callSite {
	if sites, ok := a.callSites[fd]; ok {
		return sites
	}
	owner := a.unitOf(file)
	var sites []callSite
	if owner != nil {
		name := fd.Name.Name
		method := fd.Recv != nil && len(fd.Recv.List) > 0
		for _, unit := range a.allUnits {
			if unit != owner && !ast.IsExported(name) {
				continue
			}
			for _, other := range unit.files {
				imports := unit.imports[other]
				ast.Inspect(other, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch fun := call.Fun.(type) {
					case *ast.Ident:
						if unit == owner && !method && fun.Name == name && (fun.Obj == nil || fun.Obj.Decl == fd) {
							sites = append(sites, callSite{call, other})
						}
					case *ast.SelectorExpr:
						if fun.Sel.Name != name {
							return true
						}
						importPath, _ := importedFunction(fun, imports)
						if (method && importPath == "" && a.callsRandomMethod(call, fun, other, unit, fd, owner)) ||
							(!method && importPath != "" && importPath == owner.importPath) {
							sites = append(sites, callSite{call, other})
						}
					}
					return true
				})
			}
		}
	}
	a.callSites[fd] = sites
	return sites
}

func (a *Analyzer) callsRandomMethod(call *ast.CallExpr, sel *ast.SelectorExpr, file *ast.File, caller *pkgUnit, fd *ast.FuncDecl, owner *pkgUnit) bool {
	if a.vtaCtx != nil {
		for _, target := range a.vtaCtx.targets[call] {
			if target.decl == fd {
				return true
			}
		}
		if a.vtaCtx.preciseCalls[call] {
			return false
		}
	}
	receiver := a.randomValueType(sel.X, file)
	pkg := owner.importPath
	if caller == owner {
		pkg = ""
	}
	return receiver.is(pkg, receiverBaseTypeName(fd.Recv.List[0].Type))
}

func (a *Analyzer) randomValueType(expr ast.Expr, file *ast.File) typeRef {
	unit := a.unitOf(file)
	if unit == nil {
		return typeRef{}
	}
	view := Analyzer{imports: unit.imports[file], facts: unit.facts[file]}
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		if declared := declaredType(id, 0); declared != nil {
			return view.sourceTypeRef(declared)
		}
	}
	fd := enclosingFuncDecl(expr, a.parentsOf(file))
	ft := unit.scopes[fd]
	if ft == nil {
		ft = emptyFuncTaint()
	}
	return view.resolveType(expr, ft, 0)
}

func (a *Analyzer) unitOf(file *ast.File) *pkgUnit {
	if a.unit != nil {
		if _, ok := a.unit.imports[file]; ok {
			return a.unit
		}
	}
	for _, unit := range a.allUnits {
		if _, ok := unit.imports[file]; ok {
			return unit
		}
	}
	return nil
}

func (a *Analyzer) importsOf(file *ast.File) map[string]string {
	if unit := a.unitOf(file); unit != nil {
		return unit.imports[file]
	}
	return a.imports
}
