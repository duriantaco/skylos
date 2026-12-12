package vta

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

const maxVTARounds = 8

type tpgNode int

type valueSet struct {
	types map[string]bool       // canonical concrete TypeKey
	funcs map[string]bool       // canonical FuncKey
	lits  map[*ast.FuncLit]bool // concrete closures
	top   bool
}

func (v *valueSet) mergeFrom(other *valueSet) bool {
	if other == nil {
		return false
	}
	changed := false
	if other.top && !v.top {
		v.top = true
		changed = true
	}
	for t := range other.types {
		if v.types == nil {
			v.types = map[string]bool{}
		}
		if !v.types[t] {
			v.types[t] = true
			changed = true
		}
	}
	for fn := range other.funcs {
		if v.funcs == nil {
			v.funcs = map[string]bool{}
		}
		if !v.funcs[fn] {
			v.funcs[fn] = true
			changed = true
		}
	}
	for lit := range other.lits {
		if v.lits == nil {
			v.lits = map[*ast.FuncLit]bool{}
		}
		if !v.lits[lit] {
			v.lits[lit] = true
			changed = true
		}
	}
	return changed
}

type ifaceCallSite struct {
	call       *ast.CallExpr
	caller     string
	callerLit  *ast.FuncLit
	pkgPath    string
	recvNode   tpgNode
	iface      *types.Interface
	ifaceName  string
	methodName string
	filePath   string
	line       int
	opaquePkg  bool
	argOffset  int
}

type funcCallSite struct {
	call      *ast.CallExpr
	caller    string
	callerLit *ast.FuncLit
	pkgPath   string
	fnNode    tpgNode
	filePath  string
	line      int
	opaquePkg bool
}

type methodValSite struct {
	targetNode tpgNode
	recvNode   tpgNode
	iface      *types.Interface
	methodName string
}

type methodExpr struct {
	iface      *types.Interface
	ifaceName  string
	methodName string
	funcKey    string
}

type ifaceEscape struct {
	node  tpgNode
	iface *types.Interface
	// byName: the receiver can call any exported method it finds by reflection.
	byName bool
}

type funcEscape struct {
	node    tpgNode
	caller  string
	pkgPath string
}

type callSlotKey struct {
	call *ast.CallExpr
	slot int
}

type litSlotKey struct {
	lit  *ast.FuncLit
	slot int
}

type wiredCallKey struct {
	call   *ast.CallExpr
	callee string
	offset int
}

type wiredLitKey struct {
	call *ast.CallExpr
	lit  *ast.FuncLit
}

type wiredMValKey struct {
	target tpgNode
	callee string
}

type invokedLitEdge struct {
	caller  string
	pkgPath string
	lit     *ast.FuncLit
}

type builder struct {
	fset   *token.FileSet
	graph  *Graph
	inputs []PackageInput

	nextID   tpgNode
	edges    map[tpgNode][]tpgNode
	edgeSeen map[uint64]bool
	seeds    map[tpgNode]*valueSet

	varNodes  map[*types.Var]tpgNode
	keyNodes  map[string]tpgNode
	exprNodes map[ast.Expr]tpgNode
	callSlot  map[callSlotKey]tpgNode
	litParam  map[litSlotKey]tpgNode
	litRet    map[litSlotKey]tpgNode

	concreteTypes map[string]types.Type
	implemented   map[typedInterface]bool
	everyTargets  map[interfaceCall][]string
	inModuleFuncs map[string]*types.Func
	funcSigs      map[string]*types.Signature
	funcInfos     map[string]*types.Info
	litSigs       map[*ast.FuncLit]*types.Signature
	litOwner      map[*ast.FuncLit]string
	litDirect     map[*ast.FuncLit]map[string]bool
	litExtCalls   map[*ast.FuncLit]map[string][]CallSite

	ifaceCalls  []ifaceCallSite
	funcCalls   []funcCallSite
	methodVals  []methodValSite
	methodExprs map[string]methodExpr
	escapes     []ifaceEscape
	funcEscapes []funcEscape
	invokedLits []invokedLitEdge
	wiredCalls  map[wiredCallKey]bool
	wiredLits   map[wiredLitKey]bool
	wiredMVal   map[wiredMValKey]bool
}

// Build executes Variable Type Analysis over the provided type-checked packages.
func Build(fset *token.FileSet, inputs []PackageInput) *Graph {
	g := newGraph()
	if len(inputs) == 0 {
		return g
	}
	b := &builder{
		fset:          fset,
		graph:         g,
		inputs:        inputs,
		nextID:        1,
		edges:         map[tpgNode][]tpgNode{},
		edgeSeen:      map[uint64]bool{},
		seeds:         map[tpgNode]*valueSet{},
		varNodes:      map[*types.Var]tpgNode{},
		keyNodes:      map[string]tpgNode{},
		exprNodes:     map[ast.Expr]tpgNode{},
		callSlot:      map[callSlotKey]tpgNode{},
		litParam:      map[litSlotKey]tpgNode{},
		litRet:        map[litSlotKey]tpgNode{},
		concreteTypes: map[string]types.Type{},
		implemented:   map[typedInterface]bool{},
		inModuleFuncs: map[string]*types.Func{},
		funcSigs:      map[string]*types.Signature{},
		funcInfos:     map[string]*types.Info{},
		litSigs:       map[*ast.FuncLit]*types.Signature{},
		litOwner:      map[*ast.FuncLit]string{},
		litDirect:     map[*ast.FuncLit]map[string]bool{},
		litExtCalls:   map[*ast.FuncLit]map[string][]CallSite{},
		wiredCalls:    map[wiredCallKey]bool{},
		wiredLits:     map[wiredLitKey]bool{},
		wiredMVal:     map[wiredMValKey]bool{},
		methodExprs:   map[string]methodExpr{},
	}

	b.indexDeclarations()
	b.buildTPG()
	b.solveFixedPoint()
	return g
}

func (b *builder) newNode() tpgNode {
	id := b.nextID
	b.nextID++
	return id
}

func (b *builder) nodeForKey(key string) tpgNode {
	if id, ok := b.keyNodes[key]; ok {
		return id
	}
	id := b.newNode()
	b.keyNodes[key] = id
	return id
}

func (b *builder) nodeForVar(v *types.Var) tpgNode {
	if v == nil {
		return 0
	}
	if v.IsField() {
		return b.nodeForKey(fieldKey(v))
	}
	if v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
		return b.nodeForKey(globalKey(v))
	}
	if id, ok := b.varNodes[v]; ok {
		return id
	}
	id := b.newNode()
	b.varNodes[v] = id
	return id
}

func (b *builder) nodeForExpr(e ast.Expr) tpgNode {
	if e == nil {
		return 0
	}
	if id, ok := b.exprNodes[e]; ok {
		return id
	}
	id := b.newNode()
	b.exprNodes[e] = id
	return id
}

func (b *builder) nodeForParam(fnKey string, idx int) tpgNode {
	return b.nodeForKey(fmt.Sprintf("param:%s#%d", fnKey, idx))
}

func (b *builder) nodeForRet(fnKey string, idx int) tpgNode {
	return b.nodeForKey(fmt.Sprintf("ret:%s#%d", fnKey, idx))
}

func (b *builder) nodeForCallSlot(call *ast.CallExpr, slot int) tpgNode {
	if slot == 0 {
		return b.nodeForExpr(call)
	}
	k := callSlotKey{call: call, slot: slot}
	if id, ok := b.callSlot[k]; ok {
		return id
	}
	id := b.newNode()
	b.callSlot[k] = id
	return id
}

func (b *builder) nodeForLitParam(lit *ast.FuncLit, idx int) tpgNode {
	k := litSlotKey{lit: lit, slot: idx}
	if id, ok := b.litParam[k]; ok {
		return id
	}
	id := b.newNode()
	b.litParam[k] = id
	return id
}

func (b *builder) nodeForLitRet(lit *ast.FuncLit, idx int) tpgNode {
	k := litSlotKey{lit: lit, slot: idx}
	if id, ok := b.litRet[k]; ok {
		return id
	}
	id := b.newNode()
	b.litRet[k] = id
	return id
}

func (b *builder) addEdge(from, to tpgNode) {
	if from == 0 || to == 0 || from == to {
		return
	}
	key := (uint64(from) << 32) | uint64(to)
	if b.edgeSeen[key] {
		return
	}
	b.edgeSeen[key] = true
	b.edges[from] = append(b.edges[from], to)
}

func (b *builder) ensureSeed(n tpgNode) *valueSet {
	if n == 0 {
		return nil
	}
	vs := b.seeds[n]
	if vs == nil {
		vs = &valueSet{}
		b.seeds[n] = vs
	}
	return vs
}

func (b *builder) seedType(n tpgNode, t types.Type) {
	if n == 0 || !isConcreteAllocType(t) {
		return
	}
	tk := TypeKey(t)
	if tk == "" {
		return
	}
	b.concreteTypes[tk] = t
	vs := b.ensureSeed(n)
	if vs.types == nil {
		vs.types = map[string]bool{}
	}
	vs.types[tk] = true
}

func (b *builder) seedFunc(n tpgNode, fnKey string) {
	if n == 0 || fnKey == "" {
		return
	}
	vs := b.ensureSeed(n)
	if vs.funcs == nil {
		vs.funcs = map[string]bool{}
	}
	vs.funcs[fnKey] = true
}

func (b *builder) seedLit(n tpgNode, lit *ast.FuncLit) {
	if n == 0 || lit == nil {
		return
	}
	vs := b.ensureSeed(n)
	if vs.lits == nil {
		vs.lits = map[*ast.FuncLit]bool{}
	}
	vs.lits[lit] = true
}

func (b *builder) seedTop(n tpgNode) bool {
	if n == 0 {
		return false
	}
	seed := b.ensureSeed(n)
	changed := !seed.top
	seed.top = true
	return changed
}

func (b *builder) registerConcreteType(t types.Type) {
	if t == nil {
		return
	}
	t = types.Unalias(t)
	if isConcreteAllocType(t) {
		if tk := TypeKey(t); tk != "" {
			if _, ok := b.concreteTypes[tk]; !ok {
				b.concreteTypes[tk] = t
			}
		}
		if _, isPtr := t.(*types.Pointer); !isPtr {
			pt := types.NewPointer(t)
			if ptk := TypeKey(pt); ptk != "" {
				if _, ok := b.concreteTypes[ptk]; !ok {
					b.concreteTypes[ptk] = pt
				}
			}
		}
	}
}

func (b *builder) indexDeclarations() {
	for _, inp := range b.inputs {
		if inp.Pkg == nil || inp.Info == nil {
			continue
		}
		isPublicLib := !inp.IsMain && !inp.IsTestPkg
		for _, obj := range inp.Info.Defs {
			if obj == nil {
				continue
			}
			switch o := obj.(type) {
			case *types.TypeName:
				if !o.IsAlias() {
					b.registerConcreteType(o.Type())
				}
			case *types.Var:
				if o.Parent() == inp.Pkg.Scope() {
					if isPublicLib && o.Exported() {
						if iface, ok := o.Type().Underlying().(*types.Interface); ok {
							b.escapes = append(b.escapes, ifaceEscape{
								node:  b.nodeForVar(o),
								iface: iface,
							})
							b.seedTop(b.nodeForVar(o))
						} else if isFuncType(o.Type()) {
							b.seedTop(b.nodeForVar(o))
						}
					}
				}
			}
		}
		for _, tv := range inp.Info.Types {
			if tv.Type != nil {
				b.registerConcreteType(tv.Type)
			}
		}
		for _, file := range inp.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				obj, ok := inp.Info.Defs[fn.Name].(*types.Func)
				if !ok || obj == nil {
					continue
				}
				fk := FuncKey(obj)
				if fk == "" {
					continue
				}
				b.inModuleFuncs[fk] = obj
				b.graph.FuncDecls[fk] = fn
				b.graph.FuncPkgDirs[fk] = inp.PkgDir
				b.graph.FuncObjects[fk] = obj
				sig, _ := obj.Type().(*types.Signature)
				if sig != nil {
					b.funcSigs[fk] = sig
					b.funcInfos[fk] = inp.Info
					b.wireFuncSignature(fk, sig, isPublicLib && obj.Exported())
				}
			}
		}
	}
}

func (b *builder) wireFuncSignature(fnKey string, sig *types.Signature, publicExported bool) {
	if recv := sig.Recv(); recv != nil && isFuncType(recv.Type()) {
		if tk := TypeKey(recv.Type()); tk != "" {
			b.addEdge(b.nodeForKey("functype:"+tk), b.nodeForVar(recv))
		}
	}
	params := sig.Params()
	for i := 0; i < params.Len(); i++ {
		p := params.At(i)
		pn := b.nodeForParam(fnKey, i)
		vn := b.nodeForVar(p)
		b.addEdge(pn, vn)
		if isConcreteAllocType(p.Type()) {
			b.seedType(vn, p.Type())
		}
		if publicExported {
			if isInterfaceType(p.Type()) || isFuncType(p.Type()) {
				b.seedTop(vn)
			}
		}
	}
	results := sig.Results()
	for i := 0; i < results.Len(); i++ {
		r := results.At(i)
		rn := b.nodeForRet(fnKey, i)
		if r.Name() != "" {
			b.addEdge(b.nodeForVar(r), rn)
		}
		if publicExported {
			if iface, ok := r.Type().Underlying().(*types.Interface); ok {
				b.escapes = append(b.escapes, ifaceEscape{node: rn, iface: iface})
			} else if isFuncType(r.Type()) {
				b.funcEscapes = append(b.funcEscapes, funcEscape{node: rn, caller: fnKey})
			}
		}
	}
}

func (b *builder) buildTPG() {
	for _, inp := range b.inputs {
		if inp.Pkg == nil || inp.Info == nil {
			continue
		}
		opaque := HasOpaqueImports(inp.Files)
		pkgPath := inp.Pkg.Path()
		for _, file := range inp.Files {
			filePath := inp.FilePaths[file]
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Body == nil {
						continue
					}
					obj, _ := inp.Info.Defs[d.Name].(*types.Func)
					fk := FuncKey(obj)
					b.walkBlock(inp, filePath, pkgPath, fk, nil, d.Body, opaque)
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						b.walkValueSpec(inp, filePath, pkgPath, "", nil, vs, opaque)
					}
				}
			}
		}
	}
}

func (b *builder) walkBlock(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, block *ast.BlockStmt, opaque bool) {
	if block == nil {
		return
	}
	for _, stmt := range block.List {
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, stmt, opaque)
	}
}

func (b *builder) walkValueSpec(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, vs *ast.ValueSpec, opaque bool) {
	if len(vs.Values) == 1 && len(vs.Names) > 1 {
		if call, ok := vs.Values[0].(*ast.CallExpr); ok {
			b.walkExpr(inp, filePath, pkgPath, curFn, curLit, call, opaque)
			for i, name := range vs.Names {
				if name.Name == "_" {
					continue
				}
				if v, ok := inp.Info.Defs[name].(*types.Var); ok {
					b.addEdge(b.nodeForCallSlot(call, i), b.nodeForVar(v))
				}
			}
			return
		}
	}
	for i, name := range vs.Names {
		if i < len(vs.Values) {
			rhsNode := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, vs.Values[i], opaque)
			if name.Name != "_" {
				if v, ok := inp.Info.Defs[name].(*types.Var); ok {
					b.addEdge(rhsNode, b.nodeForVar(v))
				}
			}
		}
	}
}

func (b *builder) walkStmt(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, stmt ast.Stmt, opaque bool) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		b.walkBlock(inp, filePath, pkgPath, curFn, curLit, s, opaque)
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					b.walkValueSpec(inp, filePath, pkgPath, curFn, curLit, vs, opaque)
				}
			}
		}
	case *ast.AssignStmt:
		b.walkAssign(inp, filePath, pkgPath, curFn, curLit, s, opaque)
	case *ast.ReturnStmt:
		if len(s.Results) == 1 {
			if call, ok := s.Results[0].(*ast.CallExpr); ok {
				b.walkExpr(inp, filePath, pkgPath, curFn, curLit, call, opaque)
				n := b.resultCount(curFn, curLit)
				for i := 0; i < n; i++ {
					b.addEdge(b.nodeForCallSlot(call, i), b.currentRetNode(curFn, curLit, i))
				}
				return
			}
		}
		for i, res := range s.Results {
			rn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, res, opaque)
			b.addEdge(rn, b.currentRetNode(curFn, curLit, i))
		}
	case *ast.ExprStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.X, opaque)
	case *ast.GoStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Call, opaque)
	case *ast.DeferStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Call, opaque)
	case *ast.SendStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Chan, opaque)
		vn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Value, opaque)
		if ek := elemKey(inp.Info.TypeOf(s.Chan)); ek != "" {
			b.addEdge(vn, b.nodeForKey(ek))
		}
	case *ast.IfStmt:
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Init, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Cond, opaque)
		b.walkBlock(inp, filePath, pkgPath, curFn, curLit, s.Body, opaque)
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Else, opaque)
	case *ast.ForStmt:
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Init, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Cond, opaque)
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Post, opaque)
		b.walkBlock(inp, filePath, pkgPath, curFn, curLit, s.Body, opaque)
	case *ast.RangeStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.X, opaque)
		if s.Value != nil {
			if ek := elemKey(inp.Info.TypeOf(s.X)); ek != "" {
				b.bindLHS(inp, filePath, pkgPath, curFn, curLit, s.Value, b.nodeForKey(ek), opaque)
			}
		}
		b.walkBlock(inp, filePath, pkgPath, curFn, curLit, s.Body, opaque)
	case *ast.SwitchStmt:
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Init, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Tag, opaque)
		for _, cc := range s.Body.List {
			if c, ok := cc.(*ast.CaseClause); ok {
				for _, e := range c.List {
					b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e, opaque)
				}
				for _, st := range c.Body {
					b.walkStmt(inp, filePath, pkgPath, curFn, curLit, st, opaque)
				}
			}
		}
	case *ast.TypeSwitchStmt:
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Init, opaque)
		var srcNode tpgNode
		var assignIdent *ast.Ident
		switch a := s.Assign.(type) {
		case *ast.AssignStmt:
			if len(a.Lhs) == 1 {
				assignIdent, _ = a.Lhs[0].(*ast.Ident)
			}
			if len(a.Rhs) == 1 {
				if ta, ok := a.Rhs[0].(*ast.TypeAssertExpr); ok {
					srcNode = b.walkExpr(inp, filePath, pkgPath, curFn, curLit, ta.X, opaque)
				}
			}
		case *ast.ExprStmt:
			if ta, ok := a.X.(*ast.TypeAssertExpr); ok {
				srcNode = b.walkExpr(inp, filePath, pkgPath, curFn, curLit, ta.X, opaque)
			}
		}
		for _, cc := range s.Body.List {
			c, ok := cc.(*ast.CaseClause)
			if !ok {
				continue
			}
			if assignIdent != nil && srcNode != 0 {
				if v, ok := inp.Info.Implicits[c].(*types.Var); ok {
					vn := b.nodeForVar(v)
					b.addEdge(srcNode, vn)
					if isConcreteAllocType(v.Type()) {
						b.seedType(vn, v.Type())
					}
				}
			}
			for _, st := range c.Body {
				b.walkStmt(inp, filePath, pkgPath, curFn, curLit, st, opaque)
			}
		}
	case *ast.SelectStmt:
		for _, cc := range s.Body.List {
			if c, ok := cc.(*ast.CommClause); ok {
				b.walkStmt(inp, filePath, pkgPath, curFn, curLit, c.Comm, opaque)
				for _, st := range c.Body {
					b.walkStmt(inp, filePath, pkgPath, curFn, curLit, st, opaque)
				}
			}
		}
	case *ast.LabeledStmt:
		b.walkStmt(inp, filePath, pkgPath, curFn, curLit, s.Stmt, opaque)
	case *ast.IncDecStmt:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.X, opaque)
	}
}

func (b *builder) walkAssign(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, s *ast.AssignStmt, opaque bool) {
	if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
		switch rhs := s.Rhs[0].(type) {
		case *ast.CallExpr:
			b.walkExpr(inp, filePath, pkgPath, curFn, curLit, rhs, opaque)
			for i, lhs := range s.Lhs {
				b.bindLHS(inp, filePath, pkgPath, curFn, curLit, lhs, b.nodeForCallSlot(rhs, i), opaque)
			}
			return
		case *ast.TypeAssertExpr:
			rn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, rhs, opaque)
			b.bindLHS(inp, filePath, pkgPath, curFn, curLit, s.Lhs[0], rn, opaque)
			return
		case *ast.IndexExpr:
			rn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, rhs, opaque)
			b.bindLHS(inp, filePath, pkgPath, curFn, curLit, s.Lhs[0], rn, opaque)
			return
		case *ast.UnaryExpr:
			rn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, rhs, opaque)
			b.bindLHS(inp, filePath, pkgPath, curFn, curLit, s.Lhs[0], rn, opaque)
			return
		}
	}
	for i := 0; i < len(s.Rhs); i++ {
		rn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, s.Rhs[i], opaque)
		if i < len(s.Lhs) {
			b.bindLHS(inp, filePath, pkgPath, curFn, curLit, s.Lhs[i], rn, opaque)
		}
	}
}

func (b *builder) bindLHS(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, lhs ast.Expr, rhsNode tpgNode, opaque bool) {
	if lhs == nil || rhsNode == 0 {
		return
	}
	switch l := lhs.(type) {
	case *ast.Ident:
		if l.Name == "_" {
			return
		}
		if v := b.identVar(inp.Info, l); v != nil {
			b.addEdge(rhsNode, b.nodeForVar(v))
		}
	case *ast.SelectorExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, l.X, opaque)
		if sel := inp.Info.Selections[l]; sel != nil && sel.Kind() == types.FieldVal {
			if v, ok := sel.Obj().(*types.Var); ok {
				b.addEdge(rhsNode, b.nodeForKey(fieldKeyOnType(sel.Recv(), v)))
				b.addEdge(rhsNode, b.nodeForKey(fieldKey(v)))
				b.checkExternalFieldEscape(sel.Recv(), v, rhsNode)
			}
		} else if v := b.identVar(inp.Info, l.Sel); v != nil {
			b.addEdge(rhsNode, b.nodeForVar(v))
		}
	case *ast.IndexExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, l.X, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, l.Index, opaque)
		if ek := elemKey(inp.Info.TypeOf(l.X)); ek != "" {
			b.addEdge(rhsNode, b.nodeForKey(ek))
		}
	case *ast.StarExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, l.X, opaque)
		if ek := elemKey(inp.Info.TypeOf(l.X)); ek != "" {
			b.addEdge(rhsNode, b.nodeForKey(ek))
		}
	}
}

func (b *builder) identVar(info *types.Info, id *ast.Ident) *types.Var {
	if obj := info.Defs[id]; obj != nil {
		if v, ok := obj.(*types.Var); ok {
			return v
		}
	}
	if obj := info.Uses[id]; obj != nil {
		if v, ok := obj.(*types.Var); ok {
			return v
		}
	}
	return nil
}

func (b *builder) resultCount(curFn string, curLit *ast.FuncLit) int {
	if curLit != nil {
		if sig := b.litSigs[curLit]; sig != nil {
			return sig.Results().Len()
		}
		return 0
	}
	if sig := b.funcSigs[curFn]; sig != nil {
		return sig.Results().Len()
	}
	return 0
}

func (b *builder) currentRetNode(curFn string, curLit *ast.FuncLit, idx int) tpgNode {
	if curLit != nil {
		return b.nodeForLitRet(curLit, idx)
	}
	if curFn != "" {
		return b.nodeForRet(curFn, idx)
	}
	return 0
}

func (b *builder) walkExpr(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, expr ast.Expr, opaque bool) tpgNode {
	if expr == nil {
		return 0
	}
	en := b.nodeForExpr(expr)
	t := inp.Info.TypeOf(expr)
	if isConcreteAllocType(t) {
		b.seedType(en, t)
	} else if isUnnamedContainer(t) {
		b.seedContainer(en, t)
	}

	switch e := expr.(type) {
	case *ast.ParenExpr:
		inner := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		b.addEdge(inner, en)
	case *ast.Ident:
		if obj := inp.Info.Uses[e]; obj != nil {
			switch o := obj.(type) {
			case *types.Var:
				b.addEdge(b.nodeForVar(o), en)
			case *types.Func:
				b.seedFunc(en, FuncKey(o))
			}
		}
	case *ast.FuncLit:
		b.seedLit(en, e)
		b.litOwner[e] = curFn
		if sig, ok := inp.Info.TypeOf(e).(*types.Signature); ok {
			b.litSigs[e] = sig
			params := sig.Params()
			for i := 0; i < params.Len(); i++ {
				p := params.At(i)
				b.addEdge(b.nodeForLitParam(e, i), b.nodeForVar(p))
			}
			results := sig.Results()
			for i := 0; i < results.Len(); i++ {
				r := results.At(i)
				if r.Name() != "" {
					b.addEdge(b.nodeForVar(r), b.nodeForLitRet(e, i))
				}
			}
		}
		b.walkBlock(inp, filePath, pkgPath, curFn, e, e.Body, opaque)
	case *ast.CompositeLit:
		b.walkCompositeLit(inp, filePath, pkgPath, curFn, curLit, e, en, opaque)
	case *ast.UnaryExpr:
		xn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		switch e.Op {
		case token.AND:
			if ek := elemKey(t); ek != "" {
				b.addEdge(xn, b.nodeForKey(ek))
			}
		case token.ARROW:
			if ek := elemKey(inp.Info.TypeOf(e.X)); ek != "" {
				b.addEdge(b.nodeForKey(ek), en)
			}
		}
	case *ast.StarExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		if ek := elemKey(inp.Info.TypeOf(e.X)); ek != "" {
			b.addEdge(b.nodeForKey(ek), en)
		}
	case *ast.SelectorExpr:
		b.walkSelector(inp, filePath, pkgPath, curFn, curLit, e, en, opaque)
	case *ast.IndexExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.Index, opaque)
		if ek := elemKey(inp.Info.TypeOf(e.X)); ek != "" {
			b.addEdge(b.nodeForKey(ek), en)
		}
	case *ast.IndexListExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		for _, idx := range e.Indices {
			b.walkExpr(inp, filePath, pkgPath, curFn, curLit, idx, opaque)
		}
	case *ast.SliceExpr:
		xn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.Low, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.High, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.Max, opaque)
		b.addEdge(xn, en)
	case *ast.TypeAssertExpr:
		xn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		if isInterfaceType(t) || isFuncType(t) {
			b.addEdge(xn, en)
		}
	case *ast.BinaryExpr:
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.X, opaque)
		b.walkExpr(inp, filePath, pkgPath, curFn, curLit, e.Y, opaque)
	case *ast.CallExpr:
		b.walkCall(inp, filePath, pkgPath, curFn, curLit, e, en, opaque)
	}
	return en
}

func (b *builder) walkCompositeLit(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, lit *ast.CompositeLit, en tpgNode, opaque bool) {
	litType := inp.Info.TypeOf(lit)
	if litType == nil {
		for _, elt := range lit.Elts {
			b.walkExpr(inp, filePath, pkgPath, curFn, curLit, elt, opaque)
		}
		return
	}
	under := derefType(litType).Underlying()
	switch u := under.(type) {
	case *types.Struct:
		for i, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				vn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, kv.Value, opaque)
				if id, ok := kv.Key.(*ast.Ident); ok {
					if fv, ok := inp.Info.Uses[id].(*types.Var); ok {
						b.addEdge(vn, b.nodeForKey(fieldKeyOnType(litType, fv)))
						b.addEdge(vn, b.nodeForKey(fieldKey(fv)))
						b.checkExternalFieldEscape(litType, fv, vn)
					}
				}
			} else {
				vn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, elt, opaque)
				if i < u.NumFields() {
					fv := u.Field(i)
					b.addEdge(vn, b.nodeForKey(fieldKeyOnType(litType, fv)))
					b.addEdge(vn, b.nodeForKey(fieldKey(fv)))
					b.checkExternalFieldEscape(litType, fv, vn)
				}
			}
		}
	case *types.Slice, *types.Array:
		ek := elemKey(litType)
		for _, elt := range lit.Elts {
			valExpr := elt
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				valExpr = kv.Value
			}
			vn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, valExpr, opaque)
			if ek != "" {
				b.addEdge(vn, b.nodeForKey(ek))
			}
		}
	case *types.Map:
		ek := elemKey(litType)
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				b.walkExpr(inp, filePath, pkgPath, curFn, curLit, kv.Key, opaque)
				vn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, kv.Value, opaque)
				if ek != "" {
					b.addEdge(vn, b.nodeForKey(ek))
				}
			}
		}
	default:
		for _, elt := range lit.Elts {
			b.walkExpr(inp, filePath, pkgPath, curFn, curLit, elt, opaque)
		}
	}
}

func (b *builder) checkExternalFieldEscape(structType types.Type, field *types.Var, valNode tpgNode) {
	if field == nil || valNode == 0 {
		return
	}
	base := derefType(structType)
	named, ok := base.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return
	}
	if b.isInModulePkg(named.Obj().Pkg().Path()) {
		return
	}
	if iface, ok := field.Type().Underlying().(*types.Interface); ok {
		b.escapes = append(b.escapes, ifaceEscape{node: valNode, iface: iface})
	} else if isFuncType(field.Type()) {
		b.funcEscapes = append(b.funcEscapes, funcEscape{node: valNode})
	}
}

func (b *builder) isInModulePkg(pkgPath string) bool {
	for _, inp := range b.inputs {
		if inp.Pkg != nil && inp.Pkg.Path() == pkgPath {
			return true
		}
	}
	return false
}

func (b *builder) walkSelector(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, sel *ast.SelectorExpr, en tpgNode, opaque bool) {
	selection := inp.Info.Selections[sel]
	if selection == nil {
		if obj := inp.Info.Uses[sel.Sel]; obj != nil {
			switch o := obj.(type) {
			case *types.Var:
				b.addEdge(b.nodeForVar(o), en)
			case *types.Func:
				b.seedFunc(en, FuncKey(o))
			}
		}
		return
	}
	xn := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, sel.X, opaque)
	switch selection.Kind() {
	case types.FieldVal:
		if fv, ok := selection.Obj().(*types.Var); ok {
			b.addEdge(b.nodeForKey(fieldKeyOnType(selection.Recv(), fv)), en)
			b.addEdge(b.nodeForKey(fieldKey(fv)), en)
		}
	case types.MethodVal:
		recvType := selection.Recv()
		if iface, ok := recvType.Underlying().(*types.Interface); ok {
			b.methodVals = append(b.methodVals, methodValSite{
				targetNode: en,
				recvNode:   xn,
				iface:      iface,
				methodName: sel.Sel.Name,
			})
		} else if fn, ok := selection.Obj().(*types.Func); ok {
			b.seedFunc(en, FuncKey(fn))
		}
	case types.MethodExpr:
		if fn, ok := selection.Obj().(*types.Func); ok {
			key := fmt.Sprintf("method-expr:%d", sel.Pos())
			iface, _ := selection.Recv().Underlying().(*types.Interface)
			b.methodExprs[key] = methodExpr{
				iface:      iface,
				ifaceName:  b.externalIfaceKey(selection.Recv()),
				methodName: sel.Sel.Name,
				funcKey:    FuncKey(fn),
			}
			b.seedFunc(en, key)
		}
	}
}

func (b *builder) walkCall(inp PackageInput, filePath, pkgPath, curFn string, curLit *ast.FuncLit, call *ast.CallExpr, en tpgNode, opaque bool) {
	if tv, ok := inp.Info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) == 1 {
			an := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, call.Args[0], opaque)
			b.addEdge(an, en)
			if isConcreteAllocType(tv.Type) {
				b.seedType(en, tv.Type)
			} else if isFuncType(tv.Type) {
				if named, ok := types.Unalias(tv.Type).(*types.Named); ok && named.Obj() != nil {
					b.seedType(en, tv.Type)
					b.addEdge(an, b.nodeForKey("functype:"+TypeKey(tv.Type)))
				}
			}
		}
		return
	}

	if id, ok := call.Fun.(*ast.Ident); ok {
		if builtin, ok := inp.Info.Uses[id].(*types.Builtin); ok {
			argNodes := make([]tpgNode, len(call.Args))
			for i, a := range call.Args {
				argNodes[i] = b.walkExpr(inp, filePath, pkgPath, curFn, curLit, a, opaque)
			}
			if builtin.Name() == "append" && len(argNodes) >= 2 {
				b.addEdge(argNodes[0], en)
				if ek := elemKey(inp.Info.TypeOf(call)); ek != "" {
					if call.Ellipsis.IsValid() {
						if srcEk := elemKey(inp.Info.TypeOf(call.Args[1])); srcEk != "" {
							b.addEdge(b.nodeForKey(srcEk), b.nodeForKey(ek))
						}
					} else {
						for _, an := range argNodes[1:] {
							b.addEdge(an, b.nodeForKey(ek))
						}
					}
				}
			}
			return
		}
	}

	argNodes := make([]tpgNode, len(call.Args))
	for i, a := range call.Args {
		argNodes[i] = b.walkExpr(inp, filePath, pkgPath, curFn, curLit, a, opaque)
	}
	line := lineOf(b.fset, call.Pos())

	if sel, ok := unwrapIndexExpr(call.Fun).(*ast.SelectorExpr); ok {
		if selection := inp.Info.Selections[sel]; selection != nil {
			if selection.Kind() == types.MethodVal {
				recvNode := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, sel.X, opaque)
				if iface, ok := selection.Recv().Underlying().(*types.Interface); ok {
					if sig, ok := selection.Type().(*types.Signature); ok && b.externalIfaceKey(selection.Recv()) != "" {
						b.escapeArguments(sig, argNodes, curFn, pkgPath, false)
					}
					b.ifaceCalls = append(b.ifaceCalls, ifaceCallSite{
						call:       call,
						caller:     curFn,
						callerLit:  curLit,
						pkgPath:    pkgPath,
						recvNode:   recvNode,
						iface:      iface,
						ifaceName:  b.externalIfaceKey(selection.Recv()),
						methodName: sel.Sel.Name,
						filePath:   filePath,
						line:       line,
						opaquePkg:  opaque,
					})
					return
				}
				if fn, ok := selection.Obj().(*types.Func); ok {
					if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
						if embIface, ok := sig.Recv().Type().Underlying().(*types.Interface); ok {
							b.ifaceCalls = append(b.ifaceCalls, ifaceCallSite{
								call:       call,
								caller:     curFn,
								callerLit:  curLit,
								pkgPath:    pkgPath,
								recvNode:   recvNode,
								iface:      embIface,
								ifaceName:  b.externalIfaceKey(sig.Recv().Type()),
								methodName: sel.Sel.Name,
								filePath:   filePath,
								line:       line,
								opaquePkg:  opaque,
							})
							return
						}
					}
					b.handleDirectCall(call, curFn, curLit, pkgPath, fn, argNodes, filePath, line)
					return
				}
			}
			if selection.Kind() == types.MethodExpr {
				if iface, ok := selection.Recv().Underlying().(*types.Interface); ok && len(argNodes) >= 1 {
					b.ifaceCalls = append(b.ifaceCalls, ifaceCallSite{
						call:       call,
						caller:     curFn,
						callerLit:  curLit,
						pkgPath:    pkgPath,
						recvNode:   argNodes[0],
						iface:      iface,
						ifaceName:  b.externalIfaceKey(selection.Recv()),
						methodName: sel.Sel.Name,
						filePath:   filePath,
						line:       line,
						opaquePkg:  opaque,
						argOffset:  1,
					})
					return
				}
				if fn, ok := selection.Obj().(*types.Func); ok {
					callArgs := argNodes
					if len(callArgs) >= 1 {
						callArgs = callArgs[1:]
					}
					b.recordMethodExprTarget(call, FuncKey(fn))
					b.handleDirectCall(call, curFn, curLit, pkgPath, fn, callArgs, filePath, line)
					return
				}
			}
		} else if fn, ok := inp.Info.Uses[sel.Sel].(*types.Func); ok {
			b.handleDirectCall(call, curFn, curLit, pkgPath, fn, argNodes, filePath, line)
			return
		}
	}

	if id, ok := unwrapIndexExpr(call.Fun).(*ast.Ident); ok {
		if fn, ok := inp.Info.Uses[id].(*types.Func); ok {
			b.handleDirectCall(call, curFn, curLit, pkgPath, fn, argNodes, filePath, line)
			return
		}
	}

	fnNode := b.walkExpr(inp, filePath, pkgPath, curFn, curLit, call.Fun, opaque)
	b.funcCalls = append(b.funcCalls, funcCallSite{
		call:      call,
		caller:    curFn,
		callerLit: curLit,
		pkgPath:   pkgPath,
		fnNode:    fnNode,
		filePath:  filePath,
		line:      line,
		opaquePkg: opaque,
	})
}

func unwrapIndexExpr(expr ast.Expr) ast.Expr {
	switch e := expr.(type) {
	case *ast.IndexExpr:
		return e.X
	case *ast.IndexListExpr:
		return e.X
	}
	return expr
}

func (b *builder) handleDirectCall(call *ast.CallExpr, curFn string, curLit *ast.FuncLit, pkgPath string, fn *types.Func, argNodes []tpgNode, filePath string, line int) {
	fk := FuncKey(fn)
	if fk == "" {
		return
	}
	if _, inMod := b.inModuleFuncs[fk]; inMod {
		b.recordCallTarget(call, curFn, curLit, pkgPath, fk)
		b.wireCallToFunc(call, fk, argNodes)
		return
	}

	b.recordExternal(curFn, curLit, pkgPath, fk, CallSite{File: filePath, Line: line})
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil {
		return
	}
	b.escapeArguments(sig, argNodes, curFn, pkgPath, callsMethodsByName(fn))
	results := sig.Results()
	for i := 0; i < results.Len(); i++ {
		rt := results.At(i).Type()
		if isInterfaceType(rt) || isFuncType(rt) {
			b.seedTop(b.nodeForCallSlot(call, i))
		}
	}
}

// escapeArguments records values handed to a function the scan cannot see.
func (b *builder) escapeArguments(sig *types.Signature, argNodes []tpgNode, curFn, pkgPath string, byName bool) {
	params := sig.Params()
	for i, an := range argNodes {
		if params.Len() == 0 {
			break
		}
		var pType types.Type
		if sig.Variadic() && i >= params.Len()-1 {
			last := params.At(params.Len() - 1).Type()
			if sl, ok := last.(*types.Slice); ok {
				pType = sl.Elem()
			}
		} else if i < params.Len() {
			pType = params.At(i).Type()
		}
		if pType != nil {
			if iface, ok := pType.Underlying().(*types.Interface); ok {
				b.escapes = append(b.escapes, ifaceEscape{node: an, iface: iface, byName: byName})
			} else if isFuncType(pType) {
				b.funcEscapes = append(b.funcEscapes, funcEscape{
					node:    an,
					caller:  curFn,
					pkgPath: pkgPath,
				})
			}
		}
	}
}

func (b *builder) recordCallTarget(call *ast.CallExpr, curFn string, curLit *ast.FuncLit, pkgPath, fk string) {
	k := wiredCallKey{call: call, callee: fk}
	if !b.wiredCalls[k] {
		b.wiredCalls[k] = true
		b.graph.CallTargets[call] = append(b.graph.CallTargets[call], fk)
	}
	if curLit != nil {
		if b.litDirect[curLit] == nil {
			b.litDirect[curLit] = map[string]bool{}
		}
		b.litDirect[curLit][fk] = true
		return
	}
	if curFn != "" {
		b.graph.addEdge(curFn, fk)
	} else if pkgPath != "" {
		b.graph.addInitEdge(pkgPath, fk)
	}
}

func (b *builder) recordMethodExprTarget(call *ast.CallExpr, callee string) {
	targets := b.graph.MethodExprTargets[call]
	if targets == nil {
		targets = map[string]bool{}
		b.graph.MethodExprTargets[call] = targets
	}
	targets[callee] = true
}

func (b *builder) recordExternal(curFn string, curLit *ast.FuncLit, pkgPath, symKey string, site CallSite) {
	if curLit != nil {
		if b.litExtCalls[curLit] == nil {
			b.litExtCalls[curLit] = map[string][]CallSite{}
		}
		if len(b.litExtCalls[curLit][symKey]) < 5 {
			b.litExtCalls[curLit][symKey] = append(b.litExtCalls[curLit][symKey], site)
		}
		return
	}
	b.graph.addExternalCall(curFn, pkgPath, symKey, site)
}

func (b *builder) wireCallToFunc(call *ast.CallExpr, fk string, argNodes []tpgNode) {
	sig := b.funcSigs[fk]
	if sig == nil {
		return
	}
	params := sig.Params()
	for i, an := range argNodes {
		if params.Len() == 0 {
			break
		}
		if sig.Variadic() && i >= params.Len()-1 {
			lastParam := params.At(params.Len() - 1)
			if call.Ellipsis.IsValid() {
				b.addEdge(an, b.nodeForParam(fk, params.Len()-1))
			} else if ek := elemKey(lastParam.Type()); ek != "" {
				b.addEdge(an, b.nodeForKey(ek))
			}
			continue
		}
		if i < params.Len() {
			b.addEdge(an, b.nodeForParam(fk, i))
		}
	}
	results := sig.Results()
	for i := 0; i < results.Len(); i++ {
		b.addEdge(b.nodeForRet(fk, i), b.nodeForCallSlot(call, i))
	}
}

func (b *builder) wireCallToLit(call *ast.CallExpr, lit *ast.FuncLit, argNodes []tpgNode) {
	sig := b.litSigs[lit]
	if sig == nil {
		return
	}
	params := sig.Params()
	for i, an := range argNodes {
		if i < params.Len() {
			b.addEdge(an, b.nodeForLitParam(lit, i))
		}
	}
	results := sig.Results()
	for i := 0; i < results.Len(); i++ {
		b.addEdge(b.nodeForLitRet(lit, i), b.nodeForCallSlot(call, i))
	}
}

func (b *builder) argNodesForCall(call *ast.CallExpr) []tpgNode {
	out := make([]tpgNode, len(call.Args))
	for i, a := range call.Args {
		out[i] = b.nodeForExpr(a)
	}
	return out
}

// propagateTarjan computes Strongly Connected Components over the TPG and
// propagates valueSets in reverse-topological order.
func (b *builder) propagateTarjan() map[tpgNode]*valueSet {
	n := int(b.nextID)
	index := make([]int, n)
	lowlink := make([]int, n)
	onStack := make([]bool, n)
	compOf := make([]int, n)
	for i := range compOf {
		compOf[i] = -1
	}
	var stack []tpgNode
	var comps [][]tpgNode
	curIdx := 1

	var strongConnect func(v tpgNode)
	strongConnect = func(v tpgNode) {
		index[v] = curIdx
		lowlink[v] = curIdx
		curIdx++
		stack = append(stack, v)
		onStack[v] = true
		for _, w := range b.edges[v] {
			if index[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if index[w] < lowlink[v] {
					lowlink[v] = index[w]
				}
			}
		}
		if lowlink[v] == index[v] {
			cid := len(comps)
			var comp []tpgNode
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				compOf[w] = cid
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			comps = append(comps, comp)
		}
	}

	for v := tpgNode(1); v < b.nextID; v++ {
		if index[v] == 0 {
			strongConnect(v)
		}
	}

	compVal := make([]*valueSet, len(comps))
	for cid := len(comps) - 1; cid >= 0; cid-- {
		vs := &valueSet{}
		for _, node := range comps[cid] {
			if s := b.seeds[node]; s != nil {
				vs.mergeFrom(s)
			}
		}
		compVal[cid] = vs
	}
	for cid := len(comps) - 1; cid >= 0; cid-- {
		src := compVal[cid]
		if src == nil || (!src.top && len(src.types) == 0 && len(src.funcs) == 0 && len(src.lits) == 0) {
			continue
		}
		for _, node := range comps[cid] {
			for _, dst := range b.edges[node] {
				dstCid := compOf[dst]
				if dstCid >= 0 && dstCid != cid {
					compVal[dstCid].mergeFrom(src)
				}
			}
		}
	}

	out := make(map[tpgNode]*valueSet, n)
	for v := tpgNode(1); v < b.nextID; v++ {
		if cid := compOf[v]; cid >= 0 {
			out[v] = compVal[cid]
		}
	}
	return out
}

func (b *builder) externalIfaceKey(recvType types.Type) string {
	named, ok := types.Unalias(recvType).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return ""
	}
	pkgPath := named.Obj().Pkg().Path()
	if pkgPath == "" || b.isInModulePkg(pkgPath) {
		return ""
	}
	return pkgPath + "." + named.Obj().Name()
}

type typedInterface struct {
	typeKey string
	iface   *types.Interface
}

func (b *builder) implements(key typedInterface) bool {
	ct := b.concreteTypes[key.typeKey]
	if ct == nil || key.iface == nil {
		return false
	}
	known, seen := b.implemented[key]
	if !seen {
		known = types.Implements(ct, key.iface)
		b.implemented[key] = known
	}
	return known
}

// resolveInterfaceMethods finds the methods that a call of methodName on iface
// can run when the value has the given type. A type that embeds an interface
// passes the call on to whatever that field holds, and so may the next one.
func (b *builder) resolveInterfaceMethods(typeKey string, iface *types.Interface, methodName string, state map[tpgNode]*valueSet) []string {
	var out []string
	found := map[string]bool{}
	seen := map[typedInterface]bool{}
	queue := []typedInterface{{typeKey, iface}}
	for len(queue) > 0 {
		key := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if seen[key] || !b.implements(key) {
			continue
		}
		seen[key] = true
		ct := b.concreteTypes[key.typeKey]
		fn := concreteMethod(ct, key.iface, methodName)
		if fn == nil {
			continue
		}
		if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil && isInterfaceType(sig.Recv().Type()) {
			queue = append(queue, b.embeddedValues(ct, state)...)
			continue
		}
		if fk := FuncKey(fn); fk != "" && !found[fk] {
			found[fk] = true
			out = append(out, fk)
		}
	}
	return out
}

func concreteMethod(ct types.Type, iface *types.Interface, methodName string) *types.Func {
	var methodPkg *types.Package
	for i := 0; i < iface.NumMethods(); i++ {
		if m := iface.Method(i); m.Name() == methodName {
			methodPkg = m.Pkg()
			break
		}
	}
	if methodPkg == nil {
		if named, ok := derefType(ct).(*types.Named); ok && named.Obj() != nil {
			methodPkg = named.Obj().Pkg()
		}
	}
	obj, _, _ := types.LookupFieldOrMethod(ct, true, methodPkg, methodName)
	fn, _ := obj.(*types.Func)
	return fn
}

// embeddedValues lists the concrete types that flow into the interface fields
// embedded in ct.
func (b *builder) embeddedValues(ct types.Type, state map[tpgNode]*valueSet) []typedInterface {
	st, ok := derefType(ct).Underlying().(*types.Struct)
	if !ok || state == nil {
		return nil
	}
	var held []typedInterface
	for i := 0; i < st.NumFields(); i++ {
		field := st.Field(i)
		iface, ok := field.Type().Underlying().(*types.Interface)
		if !ok || !field.Embedded() {
			continue
		}
		for _, key := range []string{fieldKeyOnType(ct, field), fieldKey(field)} {
			node, exists := b.keyNodes[key]
			if !exists || state[node] == nil {
				continue
			}
			for typeKey := range state[node].types {
				held = append(held, typedInterface{typeKey, iface})
			}
		}
	}
	return held
}

func (b *builder) resolveInterfaceMethod(typeKey string, iface *types.Interface, methodName string) string {
	fks := b.resolveInterfaceMethods(typeKey, iface, methodName, nil)
	if len(fks) == 0 {
		return ""
	}
	return fks[0]
}

func (b *builder) solveFixedPoint() {
	var state map[tpgNode]*valueSet
	converged := false
	for round := 0; round < maxVTARounds; round++ {
		state = b.propagateTarjan()
		b.everyTargets = map[interfaceCall][]string{}
		addedEdge := false

		for _, mv := range b.methodVals {
			vs := state[mv.recvNode]
			if vs == nil {
				continue
			}
			if vs.top {
				addedEdge = b.seedTop(mv.targetNode) || addedEdge
				continue
			}
			for tk := range vs.types {
				for _, fk := range b.resolveInterfaceMethods(tk, mv.iface, mv.methodName, state) {
					wk := wiredMValKey{target: mv.targetNode, callee: fk}
					if !b.wiredMVal[wk] {
						b.wiredMVal[wk] = true
						b.seedFunc(mv.targetNode, fk)
						addedEdge = true
					}
				}
			}
		}

		for _, ic := range b.ifaceCalls {
			known, added := b.wireInterfaceCall(ic, state)
			b.graph.ResolvedCalls[ic.call] = known
			addedEdge = added || addedEdge
		}

		for _, fc := range b.funcCalls {
			vs := state[fc.fnNode]
			if fc.opaquePkg || (vs != nil && vs.top) {
				b.graph.TopCalls[fc.call] = true
				b.graph.ResolvedCalls[fc.call] = false
				continue
			}
			if vs == nil {
				b.graph.ResolvedCalls[fc.call] = false
				continue
			}
			known := len(vs.funcs) > 0 || len(vs.lits) > 0
			for fk := range vs.funcs {
				if method, isMethodExpr := b.methodExprs[fk]; isMethodExpr {
					resolved, added := b.wireMethodExpression(fc, method, state)
					known = resolved && known
					addedEdge = added || addedEdge
				} else {
					addedEdge = b.wireDynamicFuncCall(fc.call, fc.caller, fc.callerLit, fc.pkgPath, fk, fc.filePath, fc.line, 0) || addedEdge
				}
			}
			b.graph.ResolvedCalls[fc.call] = known
			for lit := range vs.lits {
				wl := wiredLitKey{call: fc.call, lit: lit}
				if !b.wiredLits[wl] {
					b.wiredLits[wl] = true
					b.graph.CallLitTargets[fc.call] = append(b.graph.CallLitTargets[fc.call], lit)
					b.wireCallToLit(fc.call, lit, b.argNodesForCall(fc.call))
					b.invokedLits = append(b.invokedLits, invokedLitEdge{
						caller:  fc.caller,
						pkgPath: fc.pkgPath,
						lit:     lit,
					})
					addedEdge = true
				}
			}
		}

		if !addedEdge {
			converged = true
			break
		}
	}
	b.graph.Incomplete = !converged || b.hasUnresolvedCalls()
	if !converged {
		for call := range b.graph.ResolvedCalls {
			b.graph.ResolvedCalls[call] = false
		}
	}

	// Propagate calls discovered inside invoked closures back to their callers.
	for _, inv := range b.invokedLits {
		for callee := range b.litDirect[inv.lit] {
			if inv.caller != "" {
				b.graph.addEdge(inv.caller, callee)
			} else if inv.pkgPath != "" {
				b.graph.addInitEdge(inv.pkgPath, callee)
			}
		}
		for extSym, sites := range b.litExtCalls[inv.lit] {
			for _, st := range sites {
				b.graph.addExternalCall(inv.caller, inv.pkgPath, extSym, st)
			}
		}
	}

	byName := map[string]bool{}
	optional := map[string]bool{}
	escaped := map[typedInterface]bool{}
	for _, esc := range b.escapes {
		vs := state[esc.node]
		if vs == nil || esc.iface == nil {
			continue
		}
		if esc.byName {
			b.escapeAllMethods(vs, state, byName)
		}
		// The receiver may ask the value for an optional interface:
		// net/http looks for Flush on a ResponseWriter, io.Copy for WriteTo.
		for tk := range vs.types {
			if !optional[tk] {
				optional[tk] = true
				b.escapeMethods(b.concreteTypes[tk], isCommonStdlibInterfaceMethod)
			}
		}
		if esc.iface.NumMethods() == 0 {
			continue
		}
		for tk := range vs.types {
			key := typedInterface{tk, esc.iface}
			if escaped[key] || !b.implements(key) {
				continue
			}
			escaped[key] = true
			for i := 0; i < esc.iface.NumMethods(); i++ {
				mName := esc.iface.Method(i).Name()
				for _, fk := range b.resolveInterfaceMethods(tk, esc.iface, mName, state) {
					b.graph.EscapedMethods[fk] = true
				}
			}
		}
		// Function values wrapped into an interface adapter (e.g. http.HandlerFunc(fn))
		// escape alongside the adapter type.
		for fk := range vs.funcs {
			b.graph.EscapedMethods[fk] = true
		}
		for lit := range vs.lits {
			for callee := range b.litDirect[lit] {
				b.graph.EscapedMethods[callee] = true
			}
			for extSym, sites := range b.litExtCalls[lit] {
				owner := b.litOwner[lit]
				for _, st := range sites {
					b.graph.addExternalCall(owner, "", extSym, st)
				}
			}
		}
	}

	for _, fe := range b.funcEscapes {
		vs := state[fe.node]
		if vs == nil {
			continue
		}
		for fk := range vs.funcs {
			if fe.caller != "" {
				b.graph.addEdge(fe.caller, fk)
			} else if fe.pkgPath != "" {
				b.graph.addInitEdge(fe.pkgPath, fk)
			}
			b.graph.EscapedMethods[fk] = true
		}
		for lit := range vs.lits {
			for callee := range b.litDirect[lit] {
				if fe.caller != "" {
					b.graph.addEdge(fe.caller, callee)
				} else if fe.pkgPath != "" {
					b.graph.addInitEdge(fe.pkgPath, callee)
				}
			}
			for extSym, sites := range b.litExtCalls[lit] {
				for _, st := range sites {
					b.graph.addExternalCall(fe.caller, fe.pkgPath, extSym, st)
				}
			}
		}
	}
}

func (b *builder) hasUnresolvedCalls() bool {
	for _, site := range b.ifaceCalls {
		if !b.graph.ResolvedCalls[site.call] {
			return true
		}
	}
	for _, site := range b.funcCalls {
		if !b.graph.ResolvedCalls[site.call] {
			return true
		}
	}
	return false
}

func (b *builder) wireMethodExpression(site funcCallSite, method methodExpr, state map[tpgNode]*valueSet) (bool, bool) {
	if len(site.call.Args) == 0 {
		return false, false
	}
	if method.iface == nil {
		added := b.wireDynamicFuncCall(site.call, site.caller, site.callerLit, site.pkgPath, method.funcKey, site.filePath, site.line, 1)
		return method.funcKey != "", added
	}
	return b.wireInterfaceCall(ifaceCallSite{
		call:       site.call,
		caller:     site.caller,
		callerLit:  site.callerLit,
		pkgPath:    site.pkgPath,
		recvNode:   b.nodeForExpr(site.call.Args[0]),
		iface:      method.iface,
		ifaceName:  method.ifaceName,
		methodName: method.methodName,
		filePath:   site.filePath,
		line:       site.line,
		opaquePkg:  site.opaquePkg,
		argOffset:  1,
	}, state)
}

func (b *builder) wireInterfaceCall(site ifaceCallSite, state map[tpgNode]*valueSet) (bool, bool) {
	if site.ifaceName != "" {
		b.recordExternal(site.caller, site.callerLit, site.pkgPath, site.ifaceName+"."+site.methodName, CallSite{File: site.filePath, Line: site.line})
	}
	value := state[site.recvNode]
	if value == nil {
		return false, false
	}
	var targets []string
	unknown := site.opaquePkg || value.top
	if unknown {
		b.graph.TopCalls[site.call] = true
		targets = b.everyTarget(site.iface, site.methodName, state)
	} else {
		for key := range value.types {
			targets = append(targets, b.resolveInterfaceMethods(key, site.iface, site.methodName, state)...)
		}
	}
	added := false
	for _, fk := range targets {
		added = b.wireDynamicFuncCall(site.call, site.caller, site.callerLit, site.pkgPath, fk, site.filePath, site.line, site.argOffset) || added
	}
	return len(targets) > 0 && !unknown, added
}

type interfaceCall struct {
	iface  *types.Interface
	method string
}

// everyTarget lists the methods a call can run when any type may hold the
// value. Many calls ask the same question, so one round answers it once.
func (b *builder) everyTarget(iface *types.Interface, method string, state map[tpgNode]*valueSet) []string {
	call := interfaceCall{iface, method}
	targets, known := b.everyTargets[call]
	if known {
		return targets
	}
	seen := map[string]bool{}
	for key := range b.concreteTypes {
		for _, fk := range b.resolveInterfaceMethods(key, iface, method, state) {
			if !seen[fk] {
				seen[fk] = true
				targets = append(targets, fk)
			}
		}
	}
	b.everyTargets[call] = targets
	return targets
}

func (b *builder) wireDynamicFuncCall(call *ast.CallExpr, caller string, callerLit *ast.FuncLit, pkgPath, fk, filePath string, line, argOffset int) bool {
	if fk == "" {
		return false
	}
	wk := wiredCallKey{call: call, callee: fk, offset: argOffset}
	if b.wiredCalls[wk] {
		return false
	}
	if argOffset != 0 {
		b.recordMethodExprTarget(call, fk)
	}
	if _, inMod := b.inModuleFuncs[fk]; inMod {
		b.recordCallTarget(call, caller, callerLit, pkgPath, fk)
		b.wiredCalls[wk] = true
		args := b.argNodesForCall(call)
		b.wireCallToFunc(call, fk, args[argOffset:])
		return true
	}
	b.wiredCalls[wk] = true
	b.graph.CallTargets[call] = append(b.graph.CallTargets[call], fk)
	b.recordExternal(caller, callerLit, pkgPath, fk, CallSite{File: filePath, Line: line})
	return true
}

func isCommonStdlibInterfaceMethod(name string) bool {
	switch name {
	case "String", "GoString", "Error", "Unwrap", "Is", "As", "Format",
		"MarshalJSON", "UnmarshalJSON", "MarshalText", "UnmarshalText",
		"MarshalBinary", "UnmarshalBinary", "Read", "Write", "Close",
		"ServeHTTP", "Scan", "Value", "Len", "Less", "Swap",
		"Flush", "FlushError", "Hijack", "Push", "CloseNotify", "CloseWrite",
		"SetDeadline", "SetReadDeadline", "SetWriteDeadline", "EnableFullDuplex",
		"ReadFrom", "WriteTo", "WriteString", "ReadByte", "WriteByte", "UnreadByte",
		"ReadRune", "UnreadRune", "ReadAt", "WriteAt", "Seek",
		"ReadDir", "ReadFile", "Stat", "Glob", "Sub", "Open", "Lstat", "ReadLink",
		"Timeout", "Temporary", "LogValue", "GobEncode", "GobDecode", "IsBoolFlag",
		"AppendText", "AppendBinary", "AppendFormat":
		return true
	}
	return strings.HasPrefix(name, "Marshal") || strings.HasPrefix(name, "Unmarshal")
}
