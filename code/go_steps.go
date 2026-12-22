// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// goTypes are the types whose name gives the method, as in key *rsa.PrivateKey.
var goTypes = func() map[string]sourceRule {
	types := map[string]sourceRule{}
	for _, name := range []string{"PrivateKey", "PublicKey"} {
		types["crypto/rsa."+name] = atRisk("RSA", "", engine.KeyLoading, classicalRSA)
		types["crypto/ecdsa."+name] = atRisk("ECC", "", engine.KeyLoading, classicalSignature)
		types["crypto/ed25519."+name] = atRisk("Ed25519", "", engine.KeyLoading, classicalSignature)
		types["crypto/dsa."+name] = atRisk("DSA", "", engine.KeyLoading, classicalSignature)
		types["crypto/mldsa."+name] = newMethod("ML-DSA", "", engine.KeyLoading)
	}
	for _, size := range []string{"768", "1024"} {
		types["crypto/mlkem.DecapsulationKey"+size] = newMethod("ML-KEM", size, engine.KeyLoading)
		types["crypto/mlkem.EncapsulationKey"+size] = newMethod("ML-KEM", size, engine.KeyLoading)
	}
	return types
}()

// goValue is what a name or a field of a struct holds.
type goValue struct {
	rule  sourceRule
	known bool
	typed bool // The type gives the method, and not a call.
}

type goBlock struct {
	node  ast.Node
	names map[string]goValue
}

// goSteps finds the calls on keys and objects that a known call made, or whose
// type gives the method: key.Sign, mac.Write, aead.Seal. made gives the rule
// of each known call.
type goSteps struct {
	imports map[string]string
	hidden  map[string]bool
	made    map[ast.Expr]sourceRule
	blocks  []goBlock

	fields map[string][]goValue // The values that a field of this name gets.
	types  map[string][]goValue // The types of the fields with this name.
	uses   []goFieldUse

	add func(rule sourceRule, call *ast.CallExpr, verb *ast.Ident)
}

type goFieldUse struct {
	field string
	call  *ast.CallExpr
	verb  *ast.Ident
}

func (g *goSteps) read(file *ast.File) {
	g.fields, g.types = map[string][]goValue{}, map[string][]goValue{}
	g.blocks = []goBlock{{file, map[string]goValue{}}}
	ast.Inspect(file, g.see)
	for _, use := range g.uses {
		if value := g.field(use.field); value.known {
			g.show(value, use.call, use.verb)
		}
	}
}

func (g *goSteps) bind(name ast.Expr, value goValue, here bool) {
	ident, plain := name.(*ast.Ident)
	if !plain || ident.Name == "_" {
		return
	}
	for i := len(g.blocks) - 1; i >= 0 && !here; i-- {
		if before, known := g.blocks[i].names[ident.Name]; known {
			if before.known && (!value.known || value.rule.algorithm != before.rule.algorithm) && !before.typed {
				value = goValue{} // Which of the two it holds is not clear.
			} else if before.typed && !value.known {
				value = before // The type stays.
			}
			g.blocks[i].names[ident.Name] = value
			return
		}
	}
	g.blocks[len(g.blocks)-1].names[ident.Name] = value
}

func (g *goSteps) name(name string) goValue {
	for i := len(g.blocks) - 1; i >= 0; i-- {
		if value, known := g.blocks[i].names[name]; known {
			return value
		}
	}
	return goValue{}
}

// field is what every field of this name in the file holds.
func (g *goSteps) field(name string) goValue {
	types, values := g.types[name], g.fields[name]
	switch {
	case len(types) > 1:
		return goValue{} // Two structs have one.
	case len(values) == 1 && values[0].known:
		return values[0]
	case len(types) == 1:
		return types[0]
	}
	return goValue{}
}

// value is what an expression gives.
func (g *goSteps) value(of ast.Expr) goValue {
	switch of := of.(type) {
	case *ast.ParenExpr:
		return g.value(of.X)
	case *ast.UnaryExpr:
		if of.Op == token.AND {
			return g.value(of.X)
		}
	case *ast.StarExpr:
		return g.value(of.X)
	case *ast.Ident:
		return g.name(of.Name)
	case *ast.TypeAssertExpr:
		return g.typed(of.Type)
	case *ast.SelectorExpr:
		if of.Sel.Name == "PublicKey" { // &key.PublicKey
			return g.value(of.X)
		}
	case *ast.CallExpr:
		if rule, known := g.made[of]; known {
			return goValue{rule: rule, known: true}
		}
		if method, is := of.Fun.(*ast.SelectorExpr); is && strings.Contains(objectVerbs["go"][method.Sel.Name], derived) {
			return g.value(method.X) // key.Public(), and ecdh.P256().GenerateKey(rand.Reader).
		}
	}
	return goValue{}
}

func (g *goSteps) typed(of ast.Expr) goValue {
	if pointer, is := of.(*ast.StarExpr); is {
		of = pointer.X
	}
	if name, is := of.(*ast.SelectorExpr); is {
		if pkg, plain := name.X.(*ast.Ident); plain && !g.hidden[pkg.Name] {
			rule, known := goTypes[g.imports[pkg.Name]+"."+name.Sel.Name]
			return goValue{rule: rule, known: known, typed: known}
		}
	}
	return goValue{}
}

func (g *goSteps) see(node ast.Node) bool {
	if node == nil {
		return false
	}
	for len(g.blocks) > 1 && node.Pos() >= g.blocks[len(g.blocks)-1].node.End() {
		g.blocks = g.blocks[:len(g.blocks)-1]
	}
	switch node.(type) {
	case *ast.FuncDecl, *ast.FuncLit, *ast.BlockStmt, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.CaseClause, *ast.CommClause:
		g.blocks = append(g.blocks, goBlock{node, map[string]goValue{}})
	}
	switch n := node.(type) {
	case *ast.FuncDecl:
		if n.Recv != nil {
			g.parameters(n.Recv)
		}
	case *ast.FuncType:
		g.parameters(n.Params)
		if n.Results != nil {
			g.parameters(n.Results)
		}
		return false
	case *ast.StructType:
		for _, field := range n.Fields.List {
			for _, name := range field.Names {
				g.types[name.Name] = append(g.types[name.Name], g.typed(field.Type))
			}
		}
	case *ast.ValueSpec:
		for i, name := range n.Names {
			value := g.typed(n.Type)
			if len(n.Values) == len(n.Names) || i == 0 && len(n.Values) == 1 {
				value = g.value(n.Values[i])
			}
			g.bind(name, value, true)
		}
	case *ast.AssignStmt:
		g.assign(n)
	case *ast.RangeStmt:
		g.bind(n.Key, goValue{}, n.Tok == token.DEFINE)
		g.bind(n.Value, goValue{}, n.Tok == token.DEFINE)
	case *ast.CompositeLit:
		for _, one := range n.Elts {
			if pair, is := one.(*ast.KeyValueExpr); is {
				if name, plain := pair.Key.(*ast.Ident); plain {
					g.fields[name.Name] = append(g.fields[name.Name], g.value(pair.Value))
				}
			}
		}
	case *ast.CallExpr:
		g.call(n)
	}
	return true
}

func (g *goSteps) parameters(fields *ast.FieldList) {
	for _, field := range fields.List {
		for _, name := range field.Names {
			g.bind(name, g.typed(field.Type), true)
		}
	}
}

func (g *goSteps) assign(n *ast.AssignStmt) {
	values := make([]goValue, len(n.Lhs))
	for i := range n.Lhs {
		// key, err := rsa.GenerateKey(...) gives the key first.
		if len(n.Rhs) == len(n.Lhs) || i == 0 && len(n.Rhs) == 1 {
			values[i] = g.value(n.Rhs[i])
		}
	}
	for i, left := range n.Lhs {
		switch left := left.(type) {
		case *ast.Ident:
			g.bind(left, values[i], n.Tok == token.DEFINE)
		case *ast.SelectorExpr:
			g.fields[left.Sel.Name] = append(g.fields[left.Sel.Name], values[i])
		}
	}
}

func (g *goSteps) call(call *ast.CallExpr) {
	method, is := call.Fun.(*ast.SelectorExpr)
	if !is {
		return
	}
	verb := method.Sel
	if _, known := furtherVerbs["go"][verb.Name]; !known && objectVerbs["go"][verb.Name] == "" {
		return
	}
	switch on := method.X.(type) {
	case *ast.Ident:
		if value := g.name(on.Name); value.known {
			g.show(value, call, verb)
		}
	case *ast.SelectorExpr:
		if on.Sel.Name == "PublicKey" { // key.PublicKey.Verify
			g.shown(g.value(on.X), call, verb)
			return
		}
		g.uses = append(g.uses, goFieldUse{on.Sel.Name, call, verb})
	case *ast.CallExpr: // ecdh.P256().GenerateKey(rand.Reader) has a finding, and key.Public().Verify( has none.
		if _, made := g.made[on]; !made {
			g.shown(g.value(on), call, verb)
		}
	}
}

func (g *goSteps) shown(value goValue, call *ast.CallExpr, verb *ast.Ident) {
	if value.known {
		g.show(value, call, verb)
	}
}

func (g *goSteps) show(value goValue, call *ast.CallExpr, verb *ast.Ident) {
	if strings.Contains(objectVerbs["go"][verb.Name], derived) {
		return
	}
	purpose, known := furtherVerbs["go"][verb.Name]
	shown := false
	var rule sourceRule
	if known && !value.rule.listed() {
		rule, shown = furtherRule(value.rule, purpose)
	}
	if !shown {
		if rule, shown = objectUse("go", value.rule, verb.Name); !shown {
			return
		}
	}
	if value.typed && rule.reason == furtherCall {
		rule.reason = declaredCall
	}
	g.add(rule, call, verb)
}
