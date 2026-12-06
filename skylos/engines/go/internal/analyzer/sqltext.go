package analyzer

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"
)

// Fixed SQL text (SKY-G211). Query text built only from fixed text cannot
// carry SQL that a caller or a user chose, so concatenating or formatting it
// is not an injection. Fixed text is:
//
//   - a literal or a named constant;
//   - a number, boolean, UUID or time;
//   - text that concatenation, fmt.Sprint*, strconv or the strings package
//     builds only from fixed text, so a placeholder run such as
//     strings.Repeat("?,", len(ids)) is fixed;
//   - an element or field of a fixed value;
//   - a local, or an unexported package variable, whose every assignment is
//     fixed and that nothing else can change (its address is not taken, no
//     method is called on it, and a collection is not handed to code that
//     could write into it); a strings.Builder or bytes.Buffer whose every
//     write is fixed;
//   - an unexported struct field that every write in the package sets to
//     fixed text (no other package, and no reflection-based decoder, can
//     write it);
//   - the result of a function of the package, or of another package of the
//     same module, whose every return is fixed, given which arguments of the
//     call are fixed;
//   - a constant of another package of the module, or an exported text
//     variable of one whose every assignment is fixed and that no file of
//     the module reassigns;
//   - a parameter of an unexported function (any function of a main
//     package) or unexported method, or of a function literal held by a
//     local, that is only ever called, never passed as a value, when every
//     call passes fixed text.
//
// Exported fields, exported collections, parameters of functions other
// packages can call, and anything from outside the module are not fixed.

// textKey names a binding: a local or parameter by its object, a package
// variable by its name.
type textKey struct {
	obj  *ast.Object
	name string
}

// fieldKey names a struct field by its declaring struct type; owner is nil
// for a write whose struct type was not resolved.
type fieldKey struct {
	owner *ast.StructType
	name  string
}

// paramSlot locates a parameter: its function or function literal and its
// position (-1 for the receiver).
type paramSlot struct {
	fd    *ast.FuncDecl
	lit   *ast.FuncLit
	index int
}

// argUse: a value passed as argument index of a call of a package function
// (by name) or method (by "." + name).
type argUse struct {
	ref   string
	index int
}

type textCtx struct {
	imports map[string]string
	ft      *funcTaint
}

type textDef struct {
	value   ast.Expr      // the value assigned: whole, an element or a field
	field   string        // the field of the binding the assignment writes
	call    *ast.CallExpr // `a, b := f()`: result index of f
	index   int
	rangeOf ast.Expr // `for k, v := range x`
	key     bool
	zero    bool // declared without a value
	unknown bool
	ctx     *textCtx
}

type textCall struct {
	call *ast.CallExpr
	ctx  *textCtx
}

type sqlTextIndex struct {
	dir     string
	main    bool
	defs    map[textKey][]textDef
	escaped map[textKey]bool
	// handed to code that could write into a collection
	risky        map[textKey]bool
	params       map[*ast.Object]paramSlot
	topLevel     map[*ast.ValueSpec]bool
	varSpecs     map[string]*ast.ValueSpec
	consts       map[string]bool
	vars         map[string]bool
	otherDecls   map[string]bool
	funcs        map[string][]*ast.FuncDecl
	methods      map[string]map[string][]*ast.FuncDecl
	structs      map[string]*ast.StructType
	typeSpecs    map[string]ast.Expr
	fields       map[fieldKey][]textDef
	fieldEscaped map[fieldKey]bool
	fieldRisky   map[fieldKey]bool
	fieldOwners  map[string]map[*ast.StructType]bool
	// a positional struct literal of a type that could not be resolved
	positionalUnknown bool
	// call sites by callee: a function by name, a method by "." + name
	calls map[string][]textCall
	// functions and methods used as values, or callable from outside
	funcRefs map[string]bool
	// values passed to package functions, which may write into them
	argUses      map[textKey][]argUse
	fieldArgUses map[fieldKey][]argUse
	methodNames  map[string][]*ast.FuncDecl
	// a local holding a function literal: the literal, its calls, and
	// whether it is used other than as a callee
	closures     map[*ast.FuncLit]*ast.Object
	closureCalls map[*ast.Object][]textCall
	closureRefs  map[*ast.Object]bool
	ctx          map[*ast.FuncDecl]*textCtx
	memo         map[summaryKey]bool
	callers      map[paramSlot]bool
	a            *Analyzer
}

// Packages whose functions read their arguments, or only reorder or clear
// their elements, without writing other values into them.
var textReadOnlyPackages = map[string]bool{
	"fmt": true, "log": true, "log/slog": true, "strings": true, "strconv": true,
	"errors": true, "sort": true, "slices": true, "unicode/utf8": true,
}

// slices functions that write their other arguments into the slice given.
var slicesWriters = map[string]bool{"Insert": true, "Replace": true}

func (a *Analyzer) buildSQLTextIndex(files []*ast.File, facts *pkgFacts) *sqlTextIndex {
	idx := &sqlTextIndex{
		dir:  filepath.Dir(a.fset.PositionFor(files[0].Package, false).Filename),
		defs: map[textKey][]textDef{}, escaped: map[textKey]bool{}, risky: map[textKey]bool{},
		params: map[*ast.Object]paramSlot{}, topLevel: map[*ast.ValueSpec]bool{}, varSpecs: map[string]*ast.ValueSpec{},
		consts: map[string]bool{}, vars: map[string]bool{}, otherDecls: map[string]bool{},
		funcs: map[string][]*ast.FuncDecl{}, methods: map[string]map[string][]*ast.FuncDecl{},
		structs: map[string]*ast.StructType{}, typeSpecs: map[string]ast.Expr{},
		fields: map[fieldKey][]textDef{}, fieldEscaped: map[fieldKey]bool{}, fieldRisky: map[fieldKey]bool{},
		fieldOwners: map[string]map[*ast.StructType]bool{}, calls: map[string][]textCall{},
		funcRefs: map[string]bool{}, ctx: map[*ast.FuncDecl]*textCtx{}, memo: map[summaryKey]bool{},
		callers: map[paramSlot]bool{}, a: a,
		argUses: map[textKey][]argUse{}, fieldArgUses: map[fieldKey][]argUse{}, methodNames: map[string][]*ast.FuncDecl{},
		closures: map[*ast.FuncLit]*ast.Object{}, closureCalls: map[*ast.Object][]textCall{}, closureRefs: map[*ast.Object]bool{},
	}
	savedFacts, savedImports, savedScope := a.facts, a.imports, a.scope
	a.facts, a.scope = facts, nil
	defer func() { a.facts, a.imports, a.scope = savedFacts, savedImports, savedScope }()
	fileCtx := map[*ast.File]*textCtx{}
	for _, file := range files {
		idx.main = idx.main || file.Name.Name == "main"
		imports := fileImports(file)
		fileCtx[file] = &textCtx{imports: imports, ft: emptyFuncTaint()}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				idx.addPackageDecl(d, fileCtx[file])
			case *ast.FuncDecl:
				idx.addFuncDecl(d, imports)
			}
		}
	}
	for _, file := range files {
		w := textWalker{idx: idx, types: map[*ast.CompositeLit]ast.Expr{}}
		for _, decl := range file.Decls {
			w.ctx = fileCtx[file]
			if fd, ok := decl.(*ast.FuncDecl); ok {
				w.ctx = idx.ctx[fd]
			}
			w.walk(decl)
		}
	}
	return idx
}

func (idx *sqlTextIndex) addFuncDecl(d *ast.FuncDecl, imports map[string]string) {
	ft := idx.a.funcScopes[d]
	if ft == nil {
		ft = emptyFuncTaint()
	}
	idx.ctx[d] = &textCtx{imports: imports, ft: ft}
	ref := d.Name.Name
	if d.Recv != nil && len(d.Recv.List) > 0 {
		ref = "." + ref
		idx.methodNames[d.Name.Name] = append(idx.methodNames[d.Name.Name], d)
		recv := typeOfExpr(d.Recv.List[0].Type, imports)
		if recv.pkg == "" && recv.known() {
			if idx.methods[recv.name] == nil {
				idx.methods[recv.name] = map[string][]*ast.FuncDecl{}
			}
			idx.methods[recv.name][d.Name.Name] = append(idx.methods[recv.name][d.Name.Name], d)
		}
	} else {
		idx.funcs[d.Name.Name] = append(idx.funcs[d.Name.Name], d)
		idx.otherDecls[d.Name.Name] = true
	}
	if d.Doc != nil && (strings.Contains(d.Doc.Text(), "export ") || strings.Contains(d.Doc.Text(), "go:linkname")) {
		idx.funcRefs[ref] = true // callable from C or another package
	}
}

func (idx *sqlTextIndex) addPackageDecl(d *ast.GenDecl, ctx *textCtx) {
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			idx.otherDecls[s.Name.Name] = true
			idx.typeSpecs[s.Name.Name] = s.Type
			if st, ok := s.Type.(*ast.StructType); ok {
				idx.structs[s.Name.Name] = st
			}
		case *ast.ValueSpec:
			if d.Tok == token.CONST {
				for _, name := range s.Names {
					idx.consts[name.Name] = true
				}
				continue
			}
			idx.topLevel[s] = true
			for i, name := range s.Names {
				idx.vars[name.Name] = true
				idx.varSpecs[name.Name] = s
				key := textKey{name: name.Name}
				idx.defs[key] = append(idx.defs[key], specDef(s, i, ctx))
			}
		}
	}
}

func specDef(s *ast.ValueSpec, i int, ctx *textCtx) textDef {
	switch {
	case len(s.Values) == len(s.Names):
		return textDef{value: s.Values[i], ctx: ctx}
	case len(s.Values) == 0:
		return textDef{zero: true, ctx: ctx}
	case len(s.Values) == 1:
		if call, ok := ast.Unparen(s.Values[0]).(*ast.CallExpr); ok {
			return textDef{call: call, index: i, ctx: ctx}
		}
	}
	return textDef{unknown: true}
}

func structFieldNames(st *ast.StructType) []string {
	var names []string
	for _, field := range st.Fields.List {
		if len(field.Names) == 0 {
			names = append(names, typeOfExpr(field.Type, nil).name)
			continue
		}
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}

func structFieldType(st *ast.StructType, name string) ast.Expr {
	for _, field := range st.Fields.List {
		if len(field.Names) == 0 && typeOfExpr(field.Type, nil).name == name {
			return field.Type
		}
		for _, fieldName := range field.Names {
			if fieldName.Name == name {
				return field.Type
			}
		}
	}
	return nil
}

// keyOf names the binding an identifier refers to.
func (idx *sqlTextIndex) keyOf(id *ast.Ident) (textKey, bool) {
	if id == nil || id.Name == "_" {
		return textKey{}, false
	}
	if id.Obj == nil {
		if idx.vars[id.Name] {
			return textKey{name: id.Name}, true
		}
		return textKey{}, false
	}
	if id.Obj.Kind != ast.Var {
		return textKey{}, false
	}
	if spec, ok := id.Obj.Decl.(*ast.ValueSpec); ok && idx.topLevel[spec] {
		return textKey{name: id.Name}, true
	}
	return textKey{obj: id.Obj}, true
}

// accessPath splits x.a[i].b into its root identifier and its field
// selectors, outermost first.
func accessPath(expr ast.Expr) (*ast.Ident, []*ast.SelectorExpr) {
	var selectors []*ast.SelectorExpr
	for {
		switch e := expr.(type) {
		case *ast.Ident:
			return e, selectors
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.SliceExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.SelectorExpr:
			selectors = append(selectors, e)
			expr = e.X
		default:
			return nil, selectors
		}
	}
}

// indexKeys: the keys an assignment writes under (m[k] = v makes k one of
// the keys that ranging over m reads).
func indexKeys(lhs ast.Expr, ctx *textCtx) []textDef {
	var keys []textDef
	for {
		switch e := lhs.(type) {
		case *ast.IndexExpr:
			keys = append(keys, textDef{value: e.Index, ctx: ctx})
			lhs = e.X
		case *ast.ParenExpr:
			lhs = e.X
		case *ast.SelectorExpr:
			lhs = e.X
		case *ast.StarExpr:
			lhs = e.X
		case *ast.SliceExpr:
			lhs = e.X
		default:
			return keys
		}
	}
}

// typeExprOf finds the declared type of an expression from declarations
// in the package: variables, parameters, fields, literals and the results
// of package functions. nil when unknown.
func (idx *sqlTextIndex) typeExprOf(expr ast.Expr, depth int) ast.Expr {
	if depth > 6 {
		return nil
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return idx.typeExprOf(e.X, depth+1)
	case *ast.StarExpr, *ast.UnaryExpr:
		return idx.throughPointer(e, depth)
	case *ast.CompositeLit:
		return e.Type
	case *ast.Ident:
		return idx.identType(e, depth)
	case *ast.SelectorExpr:
		return idx.fieldTypeOf(e, depth)
	case *ast.IndexExpr:
		return idx.elemType(idx.typeExprOf(e.X, depth+1), false)
	case *ast.CallExpr:
		return idx.callResultType(e)
	}
	return nil
}

func (idx *sqlTextIndex) fieldTypeOf(sel *ast.SelectorExpr, depth int) ast.Expr {
	if owner := idx.structOfType(idx.typeExprOf(sel.X, depth+1), 0); owner != nil {
		return structFieldType(owner, sel.Sel.Name)
	}
	return nil
}

// throughPointer: the type *p or &x reads its fields from.
func (idx *sqlTextIndex) throughPointer(expr ast.Expr, depth int) ast.Expr {
	switch e := expr.(type) {
	case *ast.StarExpr:
		if t, ok := idx.typeExprOf(e.X, depth+1).(*ast.StarExpr); ok {
			return t.X
		}
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return idx.typeExprOf(e.X, depth+1)
		}
	}
	return nil
}

func (idx *sqlTextIndex) callResultType(call *ast.CallExpr) ast.Expr {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if len(idx.funcs[fun.Name]) == 1 {
			return resultTypeAt(idx.funcs[fun.Name][0].Type, 0)
		}
		if predeclaredTypes[fun.Name] && fun.Obj == nil {
			return fun
		}
	case *ast.FuncLit:
		return resultTypeAt(fun.Type, 0)
	}
	return nil
}

func (idx *sqlTextIndex) identType(id *ast.Ident, depth int) ast.Expr {
	if id.Obj == nil {
		return idx.specType(idx.varSpecs[id.Name], func(name *ast.Ident) bool { return name.Name == id.Name }, depth)
	}
	switch decl := id.Obj.Decl.(type) {
	case *ast.Field:
		return decl.Type
	case *ast.ValueSpec:
		return idx.specType(decl, func(name *ast.Ident) bool { return name.Obj == id.Obj }, depth)
	case *ast.AssignStmt:
		return idx.assignedType(decl, id.Obj, depth)
	}
	return nil
}

// specType: the type spec gives the name that is accepts.
func (idx *sqlTextIndex) specType(spec *ast.ValueSpec, is func(*ast.Ident) bool, depth int) ast.Expr {
	if spec == nil {
		return nil
	}
	for i, name := range spec.Names {
		if is(name) {
			return valueSpecType(idx, spec, i, depth)
		}
	}
	return nil
}

// assignedType: the type a short variable declaration gives obj.
func (idx *sqlTextIndex) assignedType(assign *ast.AssignStmt, obj *ast.Object, depth int) ast.Expr {
	i := -1
	for n, lhs := range assign.Lhs {
		if name, ok := lhs.(*ast.Ident); ok && name.Obj == obj {
			i = n
		}
	}
	if i < 0 {
		return nil
	}
	if over, ok := rangeOperand(assign); ok {
		return idx.elemType(idx.typeExprOf(over, depth+1), i == 0)
	}
	if len(assign.Lhs) == len(assign.Rhs) {
		return idx.typeExprOf(assign.Rhs[i], depth+1)
	}
	return nil
}

// rangeOperand: the x of `for k, v := range x`, which go/parser records as
// the declaration of k and v.
func rangeOperand(assign *ast.AssignStmt) (ast.Expr, bool) {
	if len(assign.Rhs) != 1 {
		return nil, false
	}
	r, ok := assign.Rhs[0].(*ast.UnaryExpr)
	if !ok || r.Op != token.RANGE {
		return nil, false
	}
	return r.X, true
}

func valueSpecType(idx *sqlTextIndex, spec *ast.ValueSpec, i, depth int) ast.Expr {
	if spec.Type != nil {
		return spec.Type
	}
	if len(spec.Values) == len(spec.Names) {
		return idx.typeExprOf(spec.Values[i], depth+1)
	}
	return nil
}

// elemType: the element (or, for key, the key) type of a slice, array or map.
func (idx *sqlTextIndex) elemType(t ast.Expr, key bool) ast.Expr {
	switch u := idx.underlying(t, 0).(type) {
	case *ast.ArrayType:
		if key {
			return &ast.Ident{Name: "int"}
		}
		return u.Elt
	case *ast.MapType:
		if key {
			return u.Key
		}
		return u.Value
	}
	return nil
}

// underlying resolves a named type of the package to its definition.
func (idx *sqlTextIndex) underlying(t ast.Expr, depth int) ast.Expr {
	if depth > 4 {
		return t
	}
	if inner := wrappedType(t); inner != nil {
		return idx.underlying(inner, depth+1)
	}
	if id, ok := t.(*ast.Ident); ok {
		if def := idx.typeDefinition(id); def != nil {
			return idx.underlying(def, depth+1)
		}
	}
	return t
}

// wrappedType: the type inside a parenthesized, pointer or instantiated
// type expression.
func wrappedType(t ast.Expr) ast.Expr {
	switch e := t.(type) {
	case *ast.ParenExpr:
		return e.X
	case *ast.StarExpr:
		return e.X
	case *ast.IndexExpr:
		return e.X
	case *ast.IndexListExpr:
		return e.X
	}
	return nil
}

func (idx *sqlTextIndex) typeDefinition(id *ast.Ident) ast.Expr {
	if id.Obj != nil {
		if spec, ok := id.Obj.Decl.(*ast.TypeSpec); ok {
			return spec.Type
		}
	}
	return idx.typeSpecs[id.Name]
}

// isTextType: a string, number or boolean type, whose values are immutable.
func (idx *sqlTextIndex) isTextType(t ast.Expr) bool {
	id, ok := idx.underlying(t, 0).(*ast.Ident)
	return ok && (id.Name == "string" || scalarTypes[id.Name])
}

// structOfType: the struct a type expression declares, if any.
func (idx *sqlTextIndex) structOfType(t ast.Expr, depth int) *ast.StructType {
	if t == nil {
		return nil
	}
	st, _ := idx.underlying(t, depth).(*ast.StructType)
	return st
}

// fieldOwner: the struct type a selector reads its field from.
func (idx *sqlTextIndex) fieldOwner(sel *ast.SelectorExpr) *ast.StructType {
	return idx.structOfType(idx.typeExprOf(sel.X, 0), 0)
}

func (idx *sqlTextIndex) addField(key fieldKey, def textDef) {
	idx.fields[key] = append(idx.fields[key], def)
	if idx.fieldOwners[key.name] == nil {
		idx.fieldOwners[key.name] = map[*ast.StructType]bool{}
	}
	idx.fieldOwners[key.name][key.owner] = true
}

// fieldKeysOf: the fields a read of sel may observe.
func (idx *sqlTextIndex) fieldKeysOf(sel *ast.SelectorExpr) []fieldKey {
	name := sel.Sel.Name
	if owner := idx.fieldOwner(sel); owner != nil {
		return []fieldKey{{owner, name}, {nil, name}}
	}
	keys := []fieldKey{{nil, name}}
	for owner := range idx.fieldOwners[name] {
		if owner != nil {
			keys = append(keys, fieldKey{owner, name})
		}
	}
	return keys
}

func resultTypeAt(ft *ast.FuncType, result int) ast.Expr {
	if ft.Results == nil {
		return nil
	}
	index := 0
	for _, field := range ft.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		if result < index+count {
			return field.Type
		}
		index += count
	}
	return nil
}
