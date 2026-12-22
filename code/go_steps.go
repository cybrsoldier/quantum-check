// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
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
	rule   sourceRule
	known  bool
	typed  bool   // The type gives the method, and not a call.
	of     string // It is a struct of this file.
	unsure bool   // It held something else, which is not known.
}

type goBlock struct {
	node  ast.Node
	names []string // Of the values that end with it.
}

// A goHeld is what a name holds in one block.
type goHeld struct {
	value goValue
	block int
}

// A goField is a field of a struct.
type goField struct {
	typed  goValue // What its type says.
	value  goValue
	values int // How many places give it a value.
}

// goSteps finds the calls on keys and objects that a known call made, or whose
// type gives the method: key.Sign, mac.Write, aead.Seal. made gives the rule
// of each known call.
type goSteps struct {
	ctx     context.Context
	nodes   int
	imports map[string]string
	hidden  map[string]bool
	made    map[ast.Expr]sourceRule
	blocks  []goBlock
	body    *ast.BlockStmt      // Of the function that was read last.
	names   map[string][]goHeld // The last one is the one that counts.

	structs map[string][]string // The fields of each struct in the file, in their order.
	fields  map[string]*goField // By the name of the struct, a dot and the name of the field.
	others  map[string]bool     // The fields with this name that get a value on an object whose type is not known.
	uses    []goFieldUse

	add func(rule sourceRule, call *ast.CallExpr, verb *ast.Ident)
}

type goFieldUse struct {
	field, name string // The whole name of the field, and its own.
	call        *ast.CallExpr
	verb        *ast.Ident
}

func (g *goSteps) read(file *ast.File) {
	g.names, g.structs, g.fields, g.others = map[string][]goHeld{}, map[string][]string{}, map[string]*goField{}, map[string]bool{}
	g.declared(file)
	g.blocks = []goBlock{{node: file}}
	ast.Inspect(file, g.see)
	for _, use := range g.uses {
		if value := g.field(use.field, use.name); value.known {
			g.show(value, use.call, use.verb)
		}
	}
}

// declared reads the structs of the file.
func (g *goSteps) declared(file *ast.File) {
	each := func(see func(name string, of *ast.StructType)) {
		for _, one := range file.Decls {
			if group, is := one.(*ast.GenDecl); is {
				for _, spec := range group.Specs {
					if named, is := spec.(*ast.TypeSpec); is {
						if of, is := named.Type.(*ast.StructType); is {
							see(named.Name.Name, of)
						}
					}
				}
			}
		}
	}
	each(func(name string, _ *ast.StructType) { g.structs[name] = nil })
	each(func(name string, of *ast.StructType) {
		for _, field := range of.Fields.List {
			for _, one := range field.Names {
				g.structs[name] = append(g.structs[name], one.Name)
				g.fields[name+"."+one.Name] = &goField{typed: g.typed(field.Type)}
			}
			if len(field.Names) == 0 {
				g.structs[name] = append(g.structs[name], "") // It is reached by its type.
			}
		}
	})
}

// bind gives a name a value. here says that the name is new.
func (g *goSteps) bind(name ast.Expr, value goValue, here bool) {
	ident, plain := name.(*ast.Ident)
	if !plain || ident.Name == "_" {
		return
	}
	list := g.names[ident.Name]
	last := len(g.blocks) - 1
	if len(list) == 0 || here && list[len(list)-1].block != last {
		g.names[ident.Name] = append(list, goHeld{value, last})
		g.blocks[last].names = append(g.blocks[last].names, ident.Name)
		return
	}
	held := &list[len(list)-1]
	before := held.value
	switch {
	case here:
	case before.typed && !value.known:
		return // The type stays.
	case held.block != last && !before.typed && (before.unsure || before.known && (!value.known || value.rule.algorithm != before.rule.algorithm)):
		value = goValue{unsure: true} // It gets this value only when something is true, so which of the two it holds is not clear.
	}
	held.value = value
}

func (g *goSteps) name(name string) goValue {
	if list := g.names[name]; len(list) != 0 {
		return list[len(list)-1].value
	}
	return goValue{}
}

// field is what this field of the struct holds.
func (g *goSteps) field(whole, name string) goValue {
	field := g.fields[whole]
	switch {
	case field == nil:
	case field.values == 1 && field.value.known && !g.others[name]:
		return field.value
	default:
		return field.typed
	}
	return goValue{}
}

// set gives a field of a struct a value.
func (g *goSteps) set(of, name string, value goValue) {
	if field := g.fields[of+"."+name]; of != "" && field != nil {
		field.values++
		field.value = value
		return
	}
	g.others[name] = true
}

// value is what an expression gives.
func (g *goSteps) value(of ast.Expr) goValue {
	unsure := goValue{unsure: true}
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
		if of.Name == "nil" {
			return goValue{}
		}
		value := g.name(of.Name)
		value.unsure = !value.known
		return value
	case *ast.CompositeLit:
		return g.typed(of.Type)
	case *ast.TypeAssertExpr:
		return g.typed(of.Type)
	case *ast.SelectorExpr:
		value := g.value(of.X)
		if of.Sel.Name == "PublicKey" && value.known { // &key.PublicKey
			return value
		}
		if field := g.fields[value.of+"."+of.Sel.Name]; value.of != "" && field != nil {
			return field.typed
		}
	case *ast.CallExpr:
		if rule, known := g.made[of]; known {
			return goValue{rule: rule, known: true}
		}
		switch called := of.Fun.(type) {
		case *ast.SelectorExpr:
			if strings.Contains(objectVerbs["go"][called.Sel.Name], derived) {
				return g.value(called.X) // key.Public(), and ecdh.P256().GenerateKey(rand.Reader).
			}
		case *ast.Ident:
			if called.Name == "new" && len(of.Args) == 1 {
				return g.typed(of.Args[0])
			}
		}
	}
	return unsure
}

// typed is what a type says about its values.
func (g *goSteps) typed(of ast.Expr) goValue {
	if pointer, is := of.(*ast.StarExpr); is {
		of = pointer.X
	}
	switch of := of.(type) {
	case *ast.Ident:
		if _, own := g.structs[of.Name]; own {
			return goValue{of: of.Name, unsure: true}
		}
	case *ast.SelectorExpr:
		if pkg, plain := of.X.(*ast.Ident); plain && !g.hidden[pkg.Name] {
			rule, known := goTypes[g.imports[pkg.Name]+"."+of.Sel.Name]
			return goValue{rule: rule, known: known, typed: known, unsure: !known}
		}
	}
	return goValue{unsure: true}
}

func (g *goSteps) see(node ast.Node) bool {
	if g.nodes++; node == nil || g.nodes%256 == 0 && g.ctx.Err() != nil {
		return false
	}
	for len(g.blocks) > 1 && node.Pos() >= g.blocks[len(g.blocks)-1].node.End() {
		for _, name := range g.blocks[len(g.blocks)-1].names {
			g.names[name] = g.names[name][:len(g.names[name])-1]
		}
		g.blocks = g.blocks[:len(g.blocks)-1]
	}
	switch n := node.(type) {
	case *ast.BlockStmt:
		if n == g.body { // It belongs to the parameters.
			break
		}
		g.blocks = append(g.blocks, goBlock{node: node})
	case *ast.FuncDecl, *ast.FuncLit, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.CaseClause, *ast.CommClause:
		g.blocks = append(g.blocks, goBlock{node: node})
	}
	switch n := node.(type) {
	case *ast.FuncDecl:
		g.body = n.Body
		g.parameters(n.Recv, n.Type.Params, n.Type.Results)
	case *ast.FuncLit:
		g.body = n.Body
		g.parameters(n.Type.Params, n.Type.Results)
	case *ast.FuncType, *ast.InterfaceType, *ast.StructType:
		return false // The names in a type are none of the function.
	case *ast.ValueSpec:
		for i, name := range n.Names {
			value := goValue{}
			if n.Type != nil {
				if value = g.typed(n.Type); !value.known {
					value.unsure = false // It holds nothing yet.
				}
			}
			if len(n.Values) == len(n.Names) || i == 0 && len(n.Values) == 1 {
				if made := g.value(n.Values[i]); made.known || !value.known {
					value = made
				}
			}
			g.bind(name, value, true)
		}
	case *ast.AssignStmt:
		g.assign(n)
	case *ast.RangeStmt:
		g.bind(n.Key, goValue{unsure: true}, n.Tok == token.DEFINE)
		g.bind(n.Value, goValue{unsure: true}, n.Tok == token.DEFINE)
	case *ast.CompositeLit:
		g.literal(n)
	case *ast.CallExpr:
		g.call(n)
	}
	return true
}

// literal reads the fields in &box{mac: hmac.New(...)}.
func (g *goSteps) literal(n *ast.CompositeLit) {
	of := g.typed(n.Type).of
	for i, one := range n.Elts {
		if pair, is := one.(*ast.KeyValueExpr); is {
			if name, plain := pair.Key.(*ast.Ident); plain && (of != "" || n.Type == nil) {
				g.set(of, name.Name, g.value(pair.Value))
			}
		} else if of != "" && i < len(g.structs[of]) {
			g.set(of, g.structs[of][i], g.value(one))
		}
	}
}

func (g *goSteps) parameters(lists ...*ast.FieldList) {
	for _, fields := range lists {
		if fields == nil {
			continue
		}
		for _, field := range fields.List {
			for _, name := range field.Names {
				g.bind(name, g.typed(field.Type), true)
			}
		}
	}
}

func (g *goSteps) assign(n *ast.AssignStmt) {
	values := make([]goValue, len(n.Lhs))
	for i := range n.Lhs {
		values[i].unsure = true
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
			g.set(g.value(left.X).of, left.Sel.Name, values[i])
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
		g.shown(g.name(on.Name), call, verb)
	case *ast.SelectorExpr:
		if on.Sel.Name == "PublicKey" { // key.PublicKey.Verify
			g.shown(g.value(on.X), call, verb)
		} else if of := g.value(on.X).of; of != "" {
			g.uses = append(g.uses, goFieldUse{of + "." + on.Sel.Name, on.Sel.Name, call, verb})
		}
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
