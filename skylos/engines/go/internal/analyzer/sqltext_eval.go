package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

// Pure functions whose text result is fixed when every argument is.
var textPureFuncs = map[string]map[string]bool{
	"fmt": {"Sprint": true, "Sprintln": true},
	"strings": {
		"Join": true, "Replace": true, "ReplaceAll": true, "ToLower": true, "ToUpper": true,
		"TrimSpace": true, "Trim": true, "TrimLeft": true, "TrimRight": true, "TrimPrefix": true,
		"TrimSuffix": true, "Title": true, "Repeat": true, "ToTitle": true, "Clone": true,
		"Split": true, "SplitN": true, "SplitAfter": true, "SplitAfterN": true, "Fields": true,
		"Cut": true, "CutPrefix": true, "CutSuffix": true, "EqualFold": true, "Contains": true,
		"HasPrefix": true, "HasSuffix": true, "Index": true, "Count": true,
	},
	"strconv": {"Quote": true, "QuoteToASCII": true, "Unquote": true},
	"slices":  {"Clone": true, "Compact": true, "Concat": true, "Sorted": true, "Collect": true, "Values": true},
	"maps":    {"Keys": true, "Values": true, "Clone": true},
}

type summaryKey struct {
	fd     *ast.FuncDecl
	result int
	fixed  uint64
}

// textEval decides whether one expression is fixed text. Bindings under
// evaluation are assumed fixed (all of their other values must be), so
// a result that relied on such an assumption is not memoised.
type textEval struct {
	a        *Analyzer
	idx      *sqlTextIndex
	env      map[*ast.Object]bool
	visiting map[textKey]bool
	fieldsOn map[fieldKey]bool
	params   map[paramSlot]bool
	stack    map[ast.Node]bool
	assumed  int
	budget   int
}

const sqlTextBudget = 20000

func (a *Analyzer) isFixedSQLText(expr ast.Expr, ft *funcTaint) bool {
	if len(a.sqlFiles) == 0 {
		return false
	}
	if a.sqlText == nil {
		a.sqlText = a.buildSQLTextIndex(a.sqlFiles, a.sqlFacts)
	}
	e := &textEval{
		a: a, idx: a.sqlText, env: map[*ast.Object]bool{}, visiting: map[textKey]bool{},
		fieldsOn: map[fieldKey]bool{}, params: map[paramSlot]bool{}, stack: map[ast.Node]bool{},
		budget: sqlTextBudget,
	}
	imports, facts, scope := a.imports, a.facts, a.scope
	defer func() { a.imports, a.facts, a.scope = imports, facts, scope }()
	return e.fixed(expr, &textCtx{imports: a.imports, ft: ft})
}

func (e *textEval) fixed(expr ast.Expr, ctx *textCtx) bool {
	e.budget--
	if e.budget < 0 || expr == nil {
		return false
	}
	if inner := containerOf(expr); inner != nil {
		return e.fixed(inner, ctx)
	}
	switch x := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.BinaryExpr, *ast.UnaryExpr:
		return e.operation(x, ctx)
	case *ast.CompositeLit:
		return e.literal(x, ctx)
	case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr:
		return e.reference(x, ctx) || e.scalar(x, ctx)
	}
	return false
}

// containerOf: the value an expression reads part of or wraps.
func containerOf(expr ast.Expr) ast.Expr {
	switch x := expr.(type) {
	case *ast.ParenExpr:
		return x.X
	case *ast.IndexExpr:
		return x.X
	case *ast.SliceExpr:
		return x.X
	case *ast.TypeAssertExpr:
		return x.X
	case *ast.KeyValueExpr:
		return x.Value
	}
	return nil
}

// operation: only + applies to strings; the other operators give numbers or
// booleans. &x and <-ch give values this does not follow.
func (e *textEval) operation(expr ast.Expr, ctx *textCtx) bool {
	switch x := expr.(type) {
	case *ast.BinaryExpr:
		return x.Op != token.ADD || e.fixed(x.X, ctx) && e.fixed(x.Y, ctx)
	case *ast.UnaryExpr:
		return x.Op != token.AND && x.Op != token.ARROW
	}
	return false
}

func (e *textEval) reference(expr ast.Expr, ctx *textCtx) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return e.ident(x)
	case *ast.SelectorExpr:
		return e.selector(x, ctx)
	case *ast.CallExpr:
		return e.call(x, 0, ctx)
	}
	return false
}

func (e *textEval) literal(lit *ast.CompositeLit, ctx *textCtx) bool {
	_, isMap := e.idx.underlying(lit.Type, 0).(*ast.MapType)
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if _, isName := kv.Key.(*ast.Ident); (isMap || !isName) && !e.fixed(kv.Key, ctx) {
				return false
			}
			elt = kv.Value
		}
		if !e.fixed(elt, ctx) {
			return false
		}
	}
	return true
}

// scalar: a number, boolean, UUID or time, by its resolved type.
func (e *textEval) scalar(expr ast.Expr, ctx *textCtx) bool {
	e.a.imports, e.a.scope = ctx.imports, ctx.ft
	return e.a.isNumericText(expr)
}

func (e *textEval) packageImport(id *ast.Ident, ctx *textCtx) (string, bool) {
	if id.Obj != nil || e.idx.vars[id.Name] || e.idx.consts[id.Name] || e.idx.otherDecls[id.Name] {
		return "", false
	}
	importPath, ok := ctx.imports[id.Name]
	return importPath, ok
}

// visible: a package variable or field no other package can write.
func (e *textEval) visible(name string) bool {
	return e.idx.main || !ast.IsExported(name)
}

func (e *textEval) ident(id *ast.Ident) bool {
	if id.Obj == nil {
		return e.packageName(id)
	}
	switch id.Obj.Kind {
	case ast.Con:
		return true
	case ast.Var:
		return e.variable(id)
	}
	return false
}

// packageName: a package-level name the parser left unresolved (declared
// in another file of the package) or a predeclared one.
func (e *textEval) packageName(id *ast.Ident) bool {
	switch {
	case e.idx.vars[id.Name]:
		return e.visible(id.Name) && e.binding(textKey{name: id.Name})
	case e.idx.consts[id.Name] || predeclaredValues[id.Name]:
		return !e.idx.otherDecls[id.Name]
	}
	return false
}

var predeclaredValues = map[string]bool{"true": true, "false": true, "nil": true, "iota": true}

func (e *textEval) variable(id *ast.Ident) bool {
	key, _ := e.idx.keyOf(id)
	if key.obj == nil {
		return e.visible(id.Name) && e.binding(key)
	}
	if slot, isParam := e.idx.params[id.Obj]; isParam && !e.env[id.Obj] && !e.paramFixed(slot) {
		return false
	}
	return e.binding(key)
}

// paramFixed: a parameter not bound by the call under evaluation is fixed
// when every call of its function passes fixed text.
func (e *textEval) paramFixed(slot paramSlot) bool {
	return !e.stack[slot.fd] && !e.stack[slot.lit] && e.calledWithFixed(slot)
}

// binding: every assignment of a local, parameter or package variable is
// fixed and nothing else can change it.
func (e *textEval) binding(key textKey) bool {
	if e.idx.escaped[key] {
		return false
	}
	if !e.idx.main && ast.IsExported(key.name) && e.a.packageVariableMayBeWritten(e.idx.dir, key.name) {
		return false
	}
	defs := e.idx.defs[key]
	if len(defs) == 0 && !e.isParam(key) {
		return false
	}
	if e.visiting[key] {
		e.assumed++
		return true
	}
	e.visiting[key] = true
	defer delete(e.visiting, key)
	if e.mayBeWritten(e.idx.risky[key], e.idx.argUses[key], defs) {
		return false
	}
	return e.allDefs(defs)
}

func (e *textEval) isParam(key textKey) bool {
	_, isParam := e.idx.params[key.obj]
	return key.obj != nil && isParam
}

// mayBeWritten: a collection handed to code that might write into it.
func (e *textEval) mayBeWritten(risky bool, uses []argUse, defs []textDef) bool {
	return (risky || e.writesInto(uses, 0)) && e.anyCollection(defs)
}

func (e *textEval) allDefs(defs []textDef) bool {
	for _, def := range defs {
		if !e.def(def) {
			return false
		}
	}
	return true
}

// writesInto: a package function receiving one of these arguments might
// write into it.
func (e *textEval) writesInto(uses []argUse, depth int) bool {
	if depth > 4 {
		return len(uses) > 0
	}
	for _, use := range uses {
		if e.useWrites(use, depth) {
			return true
		}
	}
	return false
}

// useWrites: in some declaration of the callee, the parameter the argument
// binds to is reassigned, written through, escapes or is handed on to a
// function that writes into it.
func (e *textEval) useWrites(use argUse, depth int) bool {
	decls := e.idx.funcs[use.ref]
	if name, isMethod := strings.CutPrefix(use.ref, "."); isMethod {
		decls = e.idx.methodNames[name]
	}
	if len(decls) == 0 {
		return true
	}
	for _, fd := range decls {
		param := paramAt(fd.Type, use.index)
		if param == nil {
			continue
		}
		key := textKey{obj: param}
		if e.idx.escaped[key] || e.idx.risky[key] || len(e.idx.defs[key]) > 0 || e.writesInto(e.idx.argUses[key], depth+1) {
			return true
		}
	}
	return false
}

// paramAt: the parameter the argument at index binds to (the variadic one
// for any past it), or nil.
func paramAt(ft *ast.FuncType, index int) *ast.Object {
	params := paramObjects(ft.Params)
	if index >= len(params) && isVariadic(ft) {
		index = len(params) - 1
	}
	if index < 0 || index >= len(params) {
		return nil
	}
	return params[index]
}

func (e *textEval) def(d textDef) bool {
	switch {
	case d.unknown:
		return false
	case d.zero:
		return true
	case d.call != nil:
		return e.call(d.call, d.index, d.ctx)
	case d.rangeOf != nil:
		if d.key && e.indexedByInt(d.rangeOf, d.ctx) {
			return true
		}
		return e.fixed(d.rangeOf, d.ctx)
	}
	return e.fixed(d.value, d.ctx)
}

// indexedByInt: ranging over it yields int keys (a slice, array, string or
// integer).
func (e *textEval) indexedByInt(expr ast.Expr, ctx *textCtx) bool {
	switch t := e.idx.underlying(e.idx.typeExprOf(expr, 0), 0).(type) {
	case *ast.ArrayType:
		return true
	case *ast.Ident:
		if t.Name == "string" || scalarTypes[t.Name] {
			return true
		}
	}
	e.a.imports, e.a.scope = ctx.imports, ctx.ft
	ref := e.a.resolveType(expr, ctx.ft, 0)
	return ref.pkg == "builtin" && (ref.name == "slice" || ref.name == "string" || ref.name == "[]byte" || scalarTypes[ref.name])
}

func (e *textEval) anyCollection(defs []textDef) bool {
	for _, def := range defs {
		if e.collection(def, 0) {
			return true
		}
	}
	return false
}

// collection: a value another reference could write into (a slice, map,
// struct or pointer), as opposed to text or a number, which are immutable.
func (e *textEval) collection(d textDef, depth int) bool {
	switch {
	case depth > 4 || d.unknown:
		return true
	case d.zero:
		return false // a zero-valued collection holds nothing until assigned
	case d.rangeOf != nil:
		return !e.idx.isTextType(e.idx.elemType(e.idx.typeExprOf(d.rangeOf, 0), d.key))
	case d.call != nil:
		return !e.textCall(d.call, d.index, d.ctx)
	}
	return !e.idx.isTextType(e.idx.typeExprOf(d.value, 0)) && e.collectionValue(d, depth)
}

func (e *textEval) collectionValue(d textDef, depth int) bool {
	switch v := ast.Unparen(d.value).(type) {
	case *ast.BasicLit, *ast.BinaryExpr:
		return false
	case *ast.CallExpr:
		return !e.textCall(v, 0, d.ctx)
	case *ast.Ident:
		return e.collectionName(v, depth)
	}
	return true
}

func (e *textEval) collectionName(id *ast.Ident, depth int) bool {
	if id.Obj != nil && id.Obj.Kind == ast.Con || id.Obj == nil && e.idx.consts[id.Name] {
		return false
	}
	key, ok := e.idx.keyOf(id)
	if !ok {
		return true
	}
	for _, inner := range e.idx.defs[key] {
		if e.collection(inner, depth+1) {
			return true
		}
	}
	return false
}

// textCall: the call returns text or a number.
func (e *textEval) textCall(call *ast.CallExpr, result int, ctx *textCtx) bool {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.FuncLit:
		return e.idx.isTextType(resultTypeAt(fun.Type, result))
	case *ast.Ident:
		return e.textFunc(fun, result)
	case *ast.SelectorExpr:
		if id, ok := fun.X.(*ast.Ident); ok {
			importPath, isImport := e.packageImport(id, ctx)
			return isImport && textLibraryResults[importPath][fun.Sel.Name]
		}
	}
	return false
}

func (e *textEval) textFunc(fun *ast.Ident, result int) bool {
	if fun.Obj != nil && fun.Obj.Kind != ast.Fun {
		return false
	}
	if fun.Obj == nil && !e.idx.otherDecls[fun.Name] {
		if text, builtin := builtinText(fun.Name); builtin {
			return text
		}
	}
	decls := e.idx.funcs[fun.Name]
	for _, fd := range decls {
		if !e.idx.isTextType(resultTypeAt(fd.Type, result)) {
			return false
		}
	}
	return len(decls) > 0
}

// builtinText: whether a builtin call or conversion gives text or a number,
// and whether name is one.
func builtinText(name string) (text, builtin bool) {
	if name == "len" || name == "cap" || name == "string" || scalarTypes[name] {
		return true, true
	}
	return false, predeclaredTypes[name]
}

// Library functions whose result is text or a number.
var textLibraryResults = map[string]map[string]bool{
	"fmt": {"Sprintf": true, "Sprint": true, "Sprintln": true},
	"strconv": {
		"Itoa": true, "FormatInt": true, "FormatUint": true, "FormatFloat": true, "FormatBool": true,
		"Quote": true, "QuoteToASCII": true,
	},
	"strings": {
		"Join": true, "Repeat": true, "Replace": true, "ReplaceAll": true, "TrimSpace": true,
		"TrimPrefix": true, "TrimSuffix": true, "Trim": true, "ToLower": true, "ToUpper": true,
	},
}

func (e *textEval) selector(sel *ast.SelectorExpr, ctx *textCtx) bool {
	if id, ok := sel.X.(*ast.Ident); ok {
		if importPath, isImport := e.packageImport(id, ctx); isImport {
			return e.importedText(importPath, sel.Sel.Name)
		}
	}
	if fixed, decided := e.fieldOf(sel.X, sel.Sel.Name, ctx, 0); decided {
		if fixed {
			return true
		}
	} else if e.fixed(sel.X, ctx) {
		return true
	}
	return e.field(sel)
}

// fieldOf reads one field of a value built from struct literals, so a
// literal's other fields do not matter. decided is false when the value is
// not built that way.
func (e *textEval) fieldOf(x ast.Expr, name string, ctx *textCtx, depth int) (bool, bool) {
	if depth > 4 {
		return false, false
	}
	switch v := ast.Unparen(x).(type) {
	case *ast.CompositeLit:
		return e.literalField(v, name, ctx)
	case *ast.UnaryExpr:
		if lit, ok := v.X.(*ast.CompositeLit); ok && v.Op == token.AND {
			return e.literalField(lit, name, ctx)
		}
	case *ast.Ident:
		return e.localField(v, name, depth)
	}
	return false, false
}

// localField reads one field of a local whose every value is built from
// struct literals.
func (e *textEval) localField(id *ast.Ident, name string, depth int) (bool, bool) {
	key, ok := e.idx.keyOf(id)
	if !ok || !e.ownLocal(key) {
		return false, false
	}
	for _, def := range e.idx.defs[key] {
		fixed, decided := e.defField(def, name, depth)
		if !decided || !fixed {
			return fixed, decided
		}
	}
	return true, true
}

// ownLocal: a local, not a parameter, that only its assignments change.
func (e *textEval) ownLocal(key textKey) bool {
	if key.obj == nil || e.isParam(key) || len(e.idx.defs[key]) == 0 {
		return false
	}
	return !e.idx.escaped[key] && !e.idx.risky[key] && !e.writesInto(e.idx.argUses[key], 0)
}

func (e *textEval) defField(d textDef, name string, depth int) (bool, bool) {
	switch {
	case d.field != "" && d.field != name:
		return true, true // an assignment to another field
	case d.field == name:
		return e.fixed(d.value, d.ctx), true
	case d.rangeOf != nil && !d.key:
		return e.elementsField(d.rangeOf, name, d.ctx, depth+1)
	case d.value != nil:
		return e.fieldOf(d.value, name, d.ctx, depth+1)
	}
	return false, false
}

// elementsField: the field of every element of a slice literal.
func (e *textEval) elementsField(x ast.Expr, name string, ctx *textCtx, depth int) (bool, bool) {
	lit, ok := ast.Unparen(x).(*ast.CompositeLit)
	if !ok {
		return false, false
	}
	if _, isArray := e.idx.underlying(lit.Type, 0).(*ast.ArrayType); !isArray {
		return false, false
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			elt = kv.Value
		}
		fixed, decided := e.fieldOf(elt, name, ctx, depth+1)
		if !decided || !fixed {
			return fixed, decided
		}
	}
	return true, true
}

func (e *textEval) literalField(lit *ast.CompositeLit, name string, ctx *textCtx) (bool, bool) {
	var names []string
	for i, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == name {
				return e.fixed(kv.Value, ctx), true
			}
			continue
		}
		if names == nil {
			owner := e.idx.structOfType(lit.Type, 0)
			if owner == nil {
				return false, false
			}
			names = structFieldNames(owner)
		}
		if i < len(names) && names[i] == name {
			return e.fixed(elt, ctx), true
		}
	}
	return true, true // not set: the zero value
}

// field: an unexported field, which neither another package nor a
// reflection-based decoder can write, that every write in the package sets
// to fixed text.
func (e *textEval) field(sel *ast.SelectorExpr) bool {
	if ast.IsExported(sel.Sel.Name) || e.idx.positionalUnknown {
		return false
	}
	for _, key := range e.idx.fieldKeysOf(sel) {
		if !e.fieldKey(key) {
			return false
		}
	}
	return true
}

func (e *textEval) fieldKey(key fieldKey) bool {
	if e.idx.fieldEscaped[key] {
		return false
	}
	if e.fieldsOn[key] {
		e.assumed++
		return true
	}
	e.fieldsOn[key] = true
	defer delete(e.fieldsOn, key)
	defs := e.idx.fields[key]
	if e.mayBeWritten(e.idx.fieldRisky[key], e.idx.fieldArgUses[key], defs) {
		return false
	}
	return e.allDefs(defs)
}
