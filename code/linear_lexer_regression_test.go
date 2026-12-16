// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Look for the historical extra pass directly. This invariant does not need
// an input whose cost exceeds the scan budget, or a wall-clock threshold.
func TestLexerDoesNotPrescanRestOfPhysicalLine(t *testing.T) {
	source, err := parser.ParseFile(token.NewFileSet(), "source_lexing.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{"regexpEnd": false, "javaTextBlock": false}
	for _, declaration := range source.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, found := checked[function.Name.Name]; !found {
			continue
		}
		checked[function.Name.Name] = true
		t.Run(function.Name.Name, func(t *testing.T) {
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if ok {
					if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "sourceLineEnd" {
						t.Error("lexer scans to the line end before inspecting the next token")
					}
				}
				return true
			})
		})
	}
	for name, found := range checked {
		if !found {
			t.Errorf("review the single-pass invariant after renaming %s", name)
		}
	}
}
