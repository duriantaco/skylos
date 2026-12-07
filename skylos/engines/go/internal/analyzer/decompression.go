package analyzer

import (
	"go/ast"
	"go/constant"
	"go/token"
	"math"
	"path/filepath"
	"strings"
)

// Decompression without a size limit (SKY-G290, MEDIUM like gosec G110,
// CWE-409): io.Copy or io.CopyBuffer reads a decompressing reader to the end.
// A few kilobytes of gzip, zlib, flate, bzip2 or LZW data, or one zip entry,
// can expand to gigabytes and fill memory or disk.
//
// The source is the reader itself, inline (flate, bzip2 and lzw return one
// value) or through the local it is assigned to once. Not reported when the
// decompressed side is wrapped (io.LimitReader, io.LimitedReader,
// http.MaxBytesReader, so the copy reads another value) or copied with
// io.CopyN; when the compressed input is embedded or literal data (a
// //go:embed variable, a string or byte-slice literal, bytes.NewReader of one,
// or a locally owned compression buffer); when the destination keeps nothing
// (io.Discard or a hash); after a rejecting ZIP size check; and in test support.

var decompressorConstructors = map[string]map[string]bool{
	"compress/gzip":  {"NewReader": true},
	"compress/zlib":  {"NewReader": true, "NewReaderDict": true},
	"compress/flate": {"NewReader": true, "NewReaderDict": true},
	"compress/bzip2": {"NewReader": true},
	"compress/lzw":   {"NewReader": true},
}

var compressorWriters = map[string]map[string]bool{
	"compress/gzip":  {"NewWriter": true, "NewWriterLevel": true},
	"compress/zlib":  {"NewWriter": true, "NewWriterLevel": true, "NewWriterLevelDict": true},
	"compress/flate": {"NewWriter": true, "NewWriterDict": true},
	"compress/lzw":   {"NewWriter": true},
}

var discardingWriters = map[string]map[string]bool{
	"crypto/md5":    {"New": true},
	"crypto/sha1":   {"New": true},
	"crypto/sha256": {"New": true, "New224": true},
	"crypto/sha512": {"New": true, "New384": true, "New512_224": true, "New512_256": true},
	"hash/adler32":  {"New": true},
	"hash/crc32":    {"New": true, "NewIEEE": true},
	"hash/crc64":    {"New": true},
	"hash/fnv": {
		"New32": true, "New32a": true, "New64": true, "New64a": true,
		"New128": true, "New128a": true,
	},
}

var byteReaders = map[string]map[string]bool{
	"bytes":   {"NewReader": true, "NewBuffer": true, "NewBufferString": true},
	"strings": {"NewReader": true},
}

const decompressionMessage = "Decompressed data is copied with no size limit. A small compressed " +
	"input can expand to fill memory or disk (decompression bomb); wrap the reader in " +
	"io.LimitReader or copy at most a maximum size with io.CopyN."

// assignment is one write to a local: value is the right-hand side and index
// the result it takes from a multi-value call; rangeOver is the ranged
// expression of a range value. A nil value with no rangeOver is unknown.
type assignment struct {
	value     ast.Expr
	index     int
	rangeOver ast.Expr
}

type compressionBuffer struct {
	ref  *ast.Ident
	call *ast.CallExpr
}

type decompressionScope struct {
	a          *Analyzer
	body       *ast.BlockStmt
	writes     map[*ast.Object][]assignment
	compressed map[*ast.Object][]compressionBuffer
	uses       map[*ast.Object][]*ast.Ident
	zipGuards  map[*ast.CallExpr]*ast.IfStmt
}

func (a *Analyzer) checkDecompression(body *ast.BlockStmt, path string) {
	if a.testSupport || !a.importsDecompressor() {
		return
	}
	s := &decompressionScope{
		a:          a,
		body:       body,
		writes:     map[*ast.Object][]assignment{},
		compressed: map[*ast.Object][]compressionBuffer{},
		uses:       map[*ast.Object][]*ast.Ident{},
		zipGuards:  map[*ast.CallExpr]*ast.IfStmt{},
	}
	s.collect(body)
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && s.unboundedCopy(call) {
			a.addFinding(call, path, "SKY-G290", "MEDIUM", "Decompression Without Size Limit", decompressionMessage)
		}
		return true
	})
}

func (a *Analyzer) importsDecompressor() bool {
	for _, importPath := range a.imports {
		if decompressorConstructors[importPath] != nil || importPath == "archive/zip" {
			return true
		}
	}
	return false
}

func (s *decompressionScope) record(id *ast.Ident, write assignment) {
	if id == nil || id.Obj == nil || id.Name == "_" {
		return
	}
	s.writes[id.Obj] = append(s.writes[id.Obj], write)
}

// collect records every write to a local in the body, nested closures
// included, since a closure can replace a captured value.
func (s *decompressionScope) collect(body *ast.BlockStmt) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			s.collectAssign(node)
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE || node.Tok == token.ASSIGN {
				key, _ := node.Key.(*ast.Ident)
				value, _ := node.Value.(*ast.Ident)
				s.record(key, assignment{})
				s.record(value, assignment{rangeOver: node.X})
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if len(node.Values) == len(node.Names) {
					s.record(name, assignment{value: node.Values[i]})
				} else if len(node.Values) == 1 {
					s.record(name, assignment{value: node.Values[0], index: i})
				}
			}
		case *ast.IncDecStmt:
			id, _ := node.X.(*ast.Ident)
			s.record(id, assignment{})
		case *ast.UnaryExpr:
			if id, ok := node.X.(*ast.Ident); ok && node.Op == token.AND {
				s.record(id, assignment{})
			}
		case *ast.CallExpr:
			s.collectCall(node)
		case *ast.BlockStmt:
			s.collectZipGuards(node)
		case *ast.Ident:
			if node.Obj != nil {
				s.uses[node.Obj] = append(s.uses[node.Obj], node)
			}
		}
		return true
	})
}

func (s *decompressionScope) collectAssign(node *ast.AssignStmt) {
	for i, lhs := range node.Lhs {
		id, _ := lhs.(*ast.Ident)
		switch {
		case node.Tok != token.DEFINE && node.Tok != token.ASSIGN:
			s.record(id, assignment{})
		case len(node.Lhs) == len(node.Rhs):
			s.record(id, assignment{value: node.Rhs[i]})
		case len(node.Rhs) == 1:
			s.record(id, assignment{value: node.Rhs[0], index: i})
		default:
			s.record(id, assignment{})
		}
	}
}

// collectCall notes the buffers a compressor writes into.
func (s *decompressionScope) collectCall(call *ast.CallExpr) {
	if !s.importCall(call, compressorWriters) || len(call.Args) == 0 {
		return
	}
	target := unparen(call.Args[0])
	if unary, ok := target.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		target = unary.X
	}
	if id, ok := target.(*ast.Ident); ok && id.Obj != nil {
		s.compressed[id.Obj] = append(s.compressed[id.Obj], compressionBuffer{ref: id, call: call})
	}
}

func unparen(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}

// only is the single write to a local declared in this function, or nil.
func (s *decompressionScope) only(id *ast.Ident) *assignment {
	if id.Obj == nil {
		return nil
	}
	writes := s.writes[id.Obj]
	if len(writes) != 1 {
		return nil
	}
	return &writes[0]
}

// importFunc is the import path and function of pkg.Func when pkg is an
// import of this file.
func (s *decompressionScope) importFunc(fun ast.Expr) (string, string) {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Obj != nil {
		return "", ""
	}
	return s.a.imports[pkg.Name], sel.Sel.Name
}

func (s *decompressionScope) importCall(call *ast.CallExpr, table map[string]map[string]bool) bool {
	pkg, name := s.importFunc(call.Fun)
	return table[pkg][name]
}

func (s *decompressionScope) importValue(expr ast.Expr, pkg, name string) bool {
	got, gotName := s.importFunc(unparen(expr))
	return got == pkg && gotName == name
}

func (s *decompressionScope) unboundedCopy(call *ast.CallExpr) bool {
	pkg, name := s.importFunc(call.Fun)
	if pkg != "io" || (name != "Copy" && name != "CopyBuffer") || len(call.Args) < 2 {
		return false
	}
	if s.discards(call.Args[0]) {
		return false
	}
	return s.decompressesUntrusted(call.Args[1])
}

// discards: io.Discard, or a hash that keeps only a digest.
func (s *decompressionScope) discards(dst ast.Expr) bool {
	dst = unparen(dst)
	if s.importValue(dst, "io", "Discard") || s.importValue(dst, "io/ioutil", "Discard") {
		return true
	}
	if call, ok := dst.(*ast.CallExpr); ok {
		return s.importCall(call, discardingWriters)
	}
	id, ok := dst.(*ast.Ident)
	if !ok {
		return false
	}
	write := s.only(id)
	if write == nil || write.index != 0 || write.value == nil {
		return false
	}
	call, ok := unparen(write.value).(*ast.CallExpr)
	return ok && s.importCall(call, discardingWriters)
}

// decompressesUntrusted: the copy source is a decompressing reader whose
// compressed input is not embedded or literal data.
func (s *decompressionScope) decompressesUntrusted(src ast.Expr) bool {
	src = unparen(src)
	if call, ok := src.(*ast.CallExpr); ok {
		pkg, name := s.importFunc(call.Fun)
		single := pkg == "compress/flate" || pkg == "compress/bzip2" || pkg == "compress/lzw"
		return single && decompressorConstructors[pkg][name] && len(call.Args) > 0 &&
			!s.fixedInput(call.Args[0], pkg, 0)
	}
	id, ok := src.(*ast.Ident)
	if !ok {
		return false
	}
	write := s.only(id)
	if write == nil || write.index != 0 || write.value == nil {
		return false
	}
	call, ok := unparen(write.value).(*ast.CallExpr)
	if !ok {
		return false
	}
	if s.importCall(call, decompressorConstructors) {
		pkg, _ := s.importFunc(call.Fun)
		return len(call.Args) > 0 && !s.fixedInput(call.Args[0], pkg, 0)
	}
	return s.untrustedZipEntry(call)
}

// untrustedZipEntry checks entry.Open() on an archive/zip File.
func (s *decompressionScope) untrustedZipEntry(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Open" || len(call.Args) != 0 {
		return false
	}
	archive, ok := s.zipEntry(sel.X)
	if !ok || s.zipSizeRejected(call, sel.X) {
		return false
	}
	return archive == nil || !s.fixedZip(archive)
}

// zipEntry reports whether expr is a *zip.File, with the zip reader it came
// from when that is known.
func (s *decompressionScope) zipEntry(expr ast.Expr) (ast.Expr, bool) {
	expr = unparen(expr)
	if index, ok := expr.(*ast.IndexExpr); ok {
		return s.zipFileList(index.X)
	}
	id, ok := expr.(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil, false
	}
	if field, ok := id.Obj.Decl.(*ast.Field); ok {
		return nil, s.zipType(field.Type, "File")
	}
	write := s.only(id)
	if write == nil {
		return nil, false
	}
	if write.rangeOver != nil {
		return s.zipFileList(write.rangeOver)
	}
	if index, ok := unparen(write.value).(*ast.IndexExpr); ok && write.index == 0 {
		return s.zipFileList(index.X)
	}
	return nil, false
}

// zipFileList: reader.File of a zip reader.
func (s *decompressionScope) zipFileList(expr ast.Expr) (ast.Expr, bool) {
	sel, ok := unparen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "File" {
		return nil, false
	}
	return sel.X, s.zipReader(sel.X)
}

func (s *decompressionScope) zipReader(expr ast.Expr) bool {
	id, ok := unparen(expr).(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	if field, ok := id.Obj.Decl.(*ast.Field); ok {
		return s.zipType(field.Type, "Reader") || s.zipType(field.Type, "ReadCloser")
	}
	write := s.only(id)
	if write == nil || write.index != 0 || write.value == nil {
		return false
	}
	call, ok := unparen(write.value).(*ast.CallExpr)
	if !ok {
		return false
	}
	pkg, name := s.importFunc(call.Fun)
	return pkg == "archive/zip" && (name == "OpenReader" || name == "NewReader")
}

func (s *decompressionScope) zipType(expr ast.Expr, name string) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	return s.importValue(expr, "archive/zip", name)
}

// collectZipGuards matches a rejecting check immediately before Open, followed
// by the copy. File.Open's checksum reader enforces UncompressedSize64.
func (s *decompressionScope) collectZipGuards(block *ast.BlockStmt) {
	for i := 0; i+2 < len(block.List); i++ {
		guard, ok := block.List[i].(*ast.IfStmt)
		if !ok {
			continue
		}
		open, ok := block.List[i+1].(*ast.AssignStmt)
		if !ok || len(open.Rhs) != 1 || len(open.Lhs) == 0 {
			continue
		}
		call, ok := unparen(open.Rhs[0]).(*ast.CallExpr)
		if !ok {
			continue
		}
		copyCall := statementCall(block.List[i+2])
		if copyCall == nil || len(copyCall.Args) < 2 {
			continue
		}
		pkg, name := s.importFunc(copyCall.Fun)
		if pkg != "io" || (name != "Copy" && name != "CopyBuffer") {
			continue
		}
		out, outOK := open.Lhs[0].(*ast.Ident)
		in, inOK := unparen(copyCall.Args[1]).(*ast.Ident)
		if outOK && inOK && out.Obj != nil && out.Obj == in.Obj && stableCopyOperands(copyCall) {
			s.zipGuards[call] = guard
		}
	}
}

func statementCall(stmt ast.Stmt) *ast.CallExpr {
	var expr ast.Expr
	switch node := stmt.(type) {
	case *ast.ExprStmt:
		expr = node.X
	case *ast.AssignStmt:
		if len(node.Rhs) == 1 {
			expr = node.Rhs[0]
		}
	case *ast.ReturnStmt:
		if len(node.Results) == 1 {
			expr = node.Results[0]
		}
	}
	call, _ := unparen(expr).(*ast.CallExpr)
	return call
}

func stableCopyOperands(call *ast.CallExpr) bool {
	for _, arg := range call.Args {
		switch unparen(arg).(type) {
		case *ast.Ident, *ast.BasicLit:
		default:
			return false
		}
	}
	return true
}

func (s *decompressionScope) zipSizeRejected(open *ast.CallExpr, entry ast.Expr) bool {
	guard := s.zipGuards[open]
	id, ok := unparen(entry).(*ast.Ident)
	if guard == nil || !ok || id.Obj == nil || guard.Init != nil || guard.Else != nil ||
		len(guard.Body.List) != 1 {
		return false
	}
	if _, exits := guard.Body.List[0].(*ast.ReturnStmt); !exits {
		return false
	}
	cond, ok := unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.GTR && cond.Op != token.GEQ {
		return false
	}
	size, ok := unparen(cond.X).(*ast.SelectorExpr)
	if !ok || size.Sel.Name != "UncompressedSize64" {
		return false
	}
	receiver, ok := unparen(size.X).(*ast.Ident)
	limit, known := zipLimit(cond.Y, 0)
	return ok && receiver.Obj == id.Obj && known && limit > 0
}

func zipLimit(expr ast.Expr, depth int) (uint64, bool) {
	if depth > 8 {
		return 0, false
	}
	switch node := unparen(expr).(type) {
	case *ast.BasicLit:
		if node.Kind == token.INT {
			n, ok := constant.Uint64Val(constant.MakeFromLiteral(node.Value, token.INT, 0))
			return n, ok && n < math.MaxInt64
		}
	case *ast.BinaryExpr:
		if node.Op == token.SHL {
			base, baseOK := zipLimit(node.X, depth+1)
			shift, shiftOK := zipLimit(node.Y, depth+1)
			if baseOK && shiftOK && shift < 63 && base <= (math.MaxInt64-1)>>shift {
				return base << shift, true
			}
		}
	case *ast.Ident:
		if node.Obj != nil && node.Obj.Kind == ast.Con {
			if spec, ok := node.Obj.Decl.(*ast.ValueSpec); ok && len(spec.Values) == 1 && len(spec.Names) == 1 {
				return zipLimit(spec.Values[0], depth+1)
			}
		}
	}
	return 0, false
}

// fixedZip: zip.NewReader over embedded or literal data.
func (s *decompressionScope) fixedZip(archive ast.Expr) bool {
	id, ok := unparen(archive).(*ast.Ident)
	if !ok {
		return false
	}
	write := s.only(id)
	if write == nil || write.value == nil {
		return false
	}
	call, ok := unparen(write.value).(*ast.CallExpr)
	if !ok || !s.importValue(call.Fun, "archive/zip", "NewReader") || len(call.Args) == 0 {
		return false
	}
	return s.fixedInput(call.Args[0], "", 0)
}

// fixedInput: a reader over embedded or literal data, or over a buffer this
// function compressed into.
func (s *decompressionScope) fixedInput(expr ast.Expr, codec string, depth int) bool {
	if depth > 8 {
		return false
	}
	switch node := unparen(expr).(type) {
	case *ast.CallExpr:
		if s.importCall(node, byteReaders) && len(node.Args) == 1 {
			return s.fixedData(node.Args[0], codec, depth+1)
		}
		return s.embeddedRead(node)
	case *ast.UnaryExpr:
		id, ok := node.X.(*ast.Ident)
		return ok && node.Op == token.AND && s.ownedCompressionBuffer(id, codec)
	case *ast.Ident:
		if s.ownedCompressionBuffer(node, codec) {
			return true
		}
		write := s.only(node)
		if write == nil || write.index != 0 || write.value == nil || len(s.uses[node.Obj]) != 2 {
			return false
		}
		return s.fixedInput(write.value, codec, depth+1)
	}
	return false
}

// embeddedRead: Open or ReadFile on a //go:embed file system.
func (s *decompressionScope) embeddedRead(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Open" && sel.Sel.Name != "ReadFile") {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && s.packageDataKnown(id) && s.a.facts.literalData().embedded(id)
}

// fixedData: literal or embedded bytes or text.
func (s *decompressionScope) fixedData(expr ast.Expr, codec string, depth int) bool {
	if depth > 8 {
		return false
	}
	expr = unparen(expr)
	if literalBytes(expr) {
		return true
	}
	switch node := expr.(type) {
	case *ast.CallExpr:
		if isByteSliceType(node.Fun) && len(node.Args) == 1 {
			return s.fixedData(node.Args[0], codec, depth+1)
		}
		return s.embeddedRead(node) || s.compressedBytes(node, codec)
	case *ast.Ident:
		if s.a.facts.literalData().fixed(node) && s.packageDataKnown(node) {
			return true
		}
		write := s.only(node)
		if write == nil || write.index != 0 || write.value == nil || len(s.uses[node.Obj]) != 2 {
			return false
		}
		return s.fixedData(write.value, codec, depth+1)
	}
	return false
}

// compressedBytes: buf.Bytes() or buf.String() of a buffer this function
// compressed into.
func (s *decompressionScope) compressedBytes(call *ast.CallExpr, codec string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 0 || (sel.Sel.Name != "Bytes" && sel.Sel.Name != "String") {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && s.ownedCompressionBuffer(id, codec)
}

// ownedCompressionBuffer accepts a fresh local bytes.Buffer used only as
// the matching compressor's destination and by the reader being checked.
func (s *decompressionScope) ownedCompressionBuffer(id *ast.Ident, codec string) bool {
	writers, refs := s.compressed[id.Obj], s.uses[id.Obj]
	if id.Obj == nil || codec == "" || len(writers) != 1 || len(refs) != 3 {
		return false
	}
	writer := writers[0]
	writerCodec, _ := s.importFunc(writer.call.Fun)
	if writerCodec != codec || writer.ref.Pos() >= id.Pos() {
		return false
	}
	decl := s.freshBufferDeclaration(id)
	if decl == nil || decl.Pos() >= writer.call.Pos() {
		return false
	}
	for _, ref := range refs {
		if ref != decl && ref != writer.ref && ref != id {
			return false
		}
	}
	return true
}

func (s *decompressionScope) freshBufferDeclaration(id *ast.Ident) *ast.Ident {
	switch decl := id.Obj.Decl.(type) {
	case *ast.ValueSpec:
		if id.Obj.Pos() > s.body.Pos() && len(decl.Names) == 1 && len(decl.Values) == 0 &&
			s.importValue(decl.Type, "bytes", "Buffer") {
			return decl.Names[0]
		}
	case *ast.AssignStmt:
		if id.Obj.Pos() <= s.body.Pos() || decl.Tok != token.DEFINE || len(decl.Lhs) != 1 || len(decl.Rhs) != 1 {
			return nil
		}
		name, _ := decl.Lhs[0].(*ast.Ident)
		call, _ := unparen(decl.Rhs[0]).(*ast.CallExpr)
		if name != nil && s.newByteBuffer(call) {
			return name
		}
	}
	return nil
}

func (s *decompressionScope) newByteBuffer(call *ast.CallExpr) bool {
	if call == nil || len(call.Args) != 1 || !s.importValue(call.Args[0], "bytes", "Buffer") {
		return false
	}
	newName, ok := unparen(call.Fun).(*ast.Ident)
	return ok && newName.Name == "new" && newName.Obj == nil && !s.a.facts.valueNames["new"]
}

func isByteSliceType(expr ast.Expr) bool {
	array, ok := expr.(*ast.ArrayType)
	if !ok || array.Len != nil {
		return false
	}
	elt, ok := array.Elt.(*ast.Ident)
	return ok && (elt.Name == "byte" || elt.Name == "uint8") && elt.Obj == nil
}

// literalBytes: a string literal, a concatenation of them, a byte-slice
// literal of basic literals, or []byte of a string literal.
func literalBytes(expr ast.Expr) bool {
	switch node := unparen(expr).(type) {
	case *ast.BasicLit:
		return node.Kind == token.STRING
	case *ast.BinaryExpr:
		return node.Op == token.ADD && literalBytes(node.X) && literalBytes(node.Y)
	case *ast.CompositeLit:
		if !isByteSliceType(node.Type) {
			return false
		}
		for _, elt := range node.Elts {
			if _, ok := elt.(*ast.BasicLit); !ok {
				return false
			}
		}
		return true
	case *ast.CallExpr:
		return isByteSliceType(node.Fun) && len(node.Args) == 1 && literalBytes(node.Args[0])
	}
	return false
}

func (s *decompressionScope) packageDataKnown(id *ast.Ident) bool {
	if len(s.a.facts.files) == 0 {
		return false
	}
	dir := filepath.Dir(s.a.fset.PositionFor(s.a.facts.files[0].Package, false).Filename)
	if !s.a.module.completeDir(dir) || len(s.a.facts.files) != len(s.a.dirFiles[dir]) {
		return false
	}
	return !ast.IsExported(id.Name) || !s.a.packageVariableMayBeWritten(dir, id.Name)
}

// packageLiteralData: package variables whose bytes are fixed when the
// program is built: //go:embed variables, and variables initialised with
// literal data that no function of the package assigns.
type packageLiteralData struct {
	embeds   map[string]bool
	embedFS  map[string]bool
	literals map[string]bool
	mutable  map[string]bool
	specs    map[*ast.ValueSpec]bool
}

func (d *packageLiteralData) packageName(id *ast.Ident) (string, bool) {
	if id.Obj == nil {
		return id.Name, true
	}
	spec, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok || !d.specs[spec] {
		return "", false
	}
	return id.Name, true
}

func (d *packageLiteralData) embedded(id *ast.Ident) bool {
	name, ok := d.packageName(id)
	return ok && d.embeds[name] && d.embedFS[name]
}

func (d *packageLiteralData) fixed(id *ast.Ident) bool {
	name, ok := d.packageName(id)
	return ok && (d.embeds[name] || d.literals[name])
}

func (f *pkgFacts) literalData() *packageLiteralData {
	if f.literal != nil {
		return f.literal
	}
	data := &packageLiteralData{
		embeds:   map[string]bool{},
		embedFS:  map[string]bool{},
		literals: map[string]bool{},
		mutable:  map[string]bool{},
		specs:    map[*ast.ValueSpec]bool{},
	}
	for _, file := range f.files {
		imports := fileImports(file)
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok {
				data.addDecl(gen, imports)
			}
		}
	}
	for _, file := range f.files {
		data.dropUnprovenUses(file, f.valueNames["len"])
	}
	f.literal = data
	return data
}

func hasEmbedDirective(groups ...*ast.CommentGroup) bool {
	for _, group := range groups {
		if group == nil {
			continue
		}
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//go:embed ") {
				return true
			}
		}
	}
	return false
}

func (d *packageLiteralData) addDecl(gen *ast.GenDecl, imports map[string]string) {
	if gen.Tok != token.VAR && gen.Tok != token.CONST {
		return
	}
	mayEmbed := false
	for _, importPath := range imports {
		mayEmbed = mayEmbed || importPath == "embed"
	}
	for _, spec := range gen.Specs {
		value, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		d.specs[value] = true
		embed := mayEmbed && gen.Tok == token.VAR && len(value.Names) == 1 && len(value.Values) == 0 &&
			(hasEmbedDirective(value.Doc) || len(gen.Specs) == 1 && hasEmbedDirective(gen.Doc))
		for i, name := range value.Names {
			if embed {
				d.embeds[name.Name], d.mutable[name.Name] = true, true
				d.embedFS[name.Name] = typeOfExpr(value.Type, imports).is("embed", "FS")
			} else if len(value.Values) == len(value.Names) && literalBytes(value.Values[i]) {
				d.literals[name.Name], d.mutable[name.Name] = true, gen.Tok == token.VAR
			}
		}
	}
}

// Passing the underlying slice or filesystem to an unknown caller loses
// provenance, even if the package variable itself is never reassigned.
func (d *packageLiteralData) dropUnprovenUses(file *ast.File, lenShadowed bool) {
	imports := fileImports(file)
	permitted := map[*ast.Ident]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for _, name := range node.Names {
				permitted[name] = true
			}
		case *ast.SelectorExpr:
			permitted[node.Sel] = true
		case *ast.CallExpr:
			if id := d.readOnlyUse(node, imports, lenShadowed); id != nil {
				permitted[id] = true
			}
		case *ast.Ident:
			if name, ok := d.packageName(node); ok && d.mutable[name] && !permitted[node] && imports[name] == "" {
				delete(d.literals, name)
				delete(d.embeds, name)
			}
		}
		return true
	})
}

func (d *packageLiteralData) readOnlyUse(call *ast.CallExpr, imports map[string]string, lenShadowed bool) *ast.Ident {
	if len(call.Args) != 1 {
		return nil
	}
	arg, _ := unparen(call.Args[0]).(*ast.Ident)
	switch fun := unparen(call.Fun).(type) {
	case *ast.Ident:
		if fun.Name == "len" && fun.Obj == nil && !lenShadowed {
			return arg
		}
	case *ast.SelectorExpr:
		id, ok := unparen(fun.X).(*ast.Ident)
		if !ok {
			return nil
		}
		if d.embedded(id) && (fun.Sel.Name == "Open" || fun.Sel.Name == "ReadFile") {
			return id
		}
		pkg := imports[id.Name]
		if id.Obj == nil && fun.Sel.Name == "NewReader" && (pkg == "bytes" || pkg == "strings") {
			return arg
		}
	}
	return nil
}
