package symbols

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"

	"skylos/engines/go/internal/output"
)

func errorComparedWithNil(expr ast.Expr, info *types.Info) *ast.Ident {
	bin, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return nil
	}
	left, leftOK := ast.Unparen(bin.X).(*ast.Ident)
	right, rightOK := ast.Unparen(bin.Y).(*ast.Ident)
	if !leftOK || !rightOK {
		return nil
	}
	builtinNil := types.Universe.Lookup("nil")
	if info.Uses[left] == builtinNil {
		return right
	}
	if info.Uses[right] == builtinNil {
		return left
	}
	return nil
}

func emptyErrorChecks(files []reachabilityFile, fset *token.FileSet, info *types.Info) []output.Finding {
	errorType := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	var findings []output.Finding
	for _, file := range files {
		if generatedReachabilityFile(file) {
			continue
		}
		ast.Inspect(file.file, func(n ast.Node) bool {
			stmt, ok := n.(*ast.IfStmt)
			if !ok || stmt.Else != nil || len(stmt.Body.List) != 0 {
				return true
			}
			id := errorComparedWithNil(stmt.Cond, info)
			if id == nil || info.TypeOf(id) == nil || !types.Implements(info.TypeOf(id), errorType) {
				return true
			}
			if hasBlockComment(stmt.Body, file.file.Comments) {
				return true
			}
			pos := fset.PositionFor(stmt.Pos(), false)
			findings = append(findings, output.Finding{
				RuleID:   "SKY-L007",
				Severity: "MEDIUM",
				Message:  "Empty error-check block swallows '" + id.Name + "' without handling or logging it.",
				File:     file.path,
				Line:     pos.Line,
				Col:      pos.Column,
				Symbol:   id.Name,
			})
			return true
		})
	}
	return findings
}

func hasBlockComment(block *ast.BlockStmt, comments []*ast.CommentGroup) bool {
	first := sort.Search(len(comments), func(i int) bool {
		return comments[i].Pos() > block.Lbrace
	})
	return first < len(comments) && comments[first].Pos() < block.Rbrace
}
