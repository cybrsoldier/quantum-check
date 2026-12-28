// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"go/ast"
	"go/token"
	"maps"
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
	goCurveTypes(types)
	for name := range goConnections {
		types[name] = sourceRule{source: name} // What it opens is found by its methods.
	}
	for name := range goObjects {
		types[name] = sourceRule{source: name}
	}
	return types
}()

// goOpens is every method that opens a connection with TLS, or is in goObjects.
var goOpens = func() map[string]bool {
	names := map[string]bool{}
	for _, methods := range goConnections {
		maps.Copy(names, methods)
	}
	for _, methods := range goObjects {
		for name := range methods {
			names[name] = true
		}
	}
	return names
}()

// A goField is a field of a struct.
type goField struct {
	typed  heldValue // What its type says.
	value  heldValue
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
	names   *heldNames
	opens   map[ast.Node]heldBlock // The blocks that the nodes read so far have in them.

	aliases map[string]ast.Expr // type Signature = blst.P2Affine
	structs map[string][]string // The fields of each struct in the file, in their order.
	fields  map[string]*goField // By the name of the struct, a dot and the name of the field.
	others  map[string]bool     // The fields with this name that get a value on an object whose type is not known.
	uses    []goFieldUse
	deep    int
	inside  int

	add func(rule sourceRule, call *ast.CallExpr, verb *ast.Ident)
}

// longestChain is how far a.b.c().d() is followed.
const longestChain = 32

type goFieldUse struct {
	field, name string // The whole name of the field, and its own.
	call        *ast.CallExpr
	verb        *ast.Ident
}

func (g *goSteps) read(file *ast.File) {
	g.names, g.opens, g.structs, g.fields, g.others = newHeldNames(false), map[ast.Node]heldBlock{}, map[string][]string{}, map[string]*goField{}, map[string]bool{}
	g.aliases = map[string]ast.Expr{}
	g.declared(file)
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
						} else if of, is := named.Type.(*ast.SelectorExpr); is && named.Assign.IsValid() {
							g.aliases[named.Name.Name] = of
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
func (g *goSteps) bind(name ast.Expr, value heldValue, here bool) {
	ident, plain := name.(*ast.Ident)
	if !plain || ident.Name == "_" {
		return
	}
	held := g.names.find(ident.Name)
	if here && (held == nil || held.width != g.names.top().width) {
		g.names.declare(ident.Name, heldName{value: value})
		return
	}
	g.names.give(ident.Name, held, value)
}

// declare is bind for a name with a type.
func (g *goSteps) declare(name *ast.Ident, of, value heldValue) {
	if name.Name != "_" {
		held := heldName{ofType: of, value: value}
		if of.known {
			held.typed = 1
		}
		g.names.declare(name.Name, held)
	}
}

func (g *goSteps) name(name string) heldValue {
	if held := g.names.find(name); held != nil {
		return held.now()
	}
	return heldValue{}
}

// field is what this field of the struct holds.
func (g *goSteps) field(whole, name string) heldValue {
	field := g.fields[whole]
	switch {
	case field == nil:
	case field.values == 1 && field.value.known && !g.others[name]:
		return field.value
	default:
		return field.typed
	}
	return heldValue{}
}

// set gives a field of a struct a value.
func (g *goSteps) set(of, name string, value heldValue) {
	if field := g.fields[of+"."+name]; of != "" && field != nil {
		field.values++
		field.value = value
		return
	}
	g.others[name] = true
}

// value is what an expression gives.
func (g *goSteps) value(of ast.Expr) heldValue {
	if g.deep == longestChain {
		return heldValue{}
	}
	g.deep++
	defer func() { g.deep-- }()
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
			return heldValue{empty: true}
		}
		return g.name(of.Name)
	case *ast.CompositeLit:
		return g.typed(of.Type)
	case *ast.TypeAssertExpr:
		return g.typed(of.Type)
	case *ast.SelectorExpr:
		value := g.value(of.X)
		if of.Sel.Name == "PublicKey" && value.known && value.rule.source == "" { // &key.PublicKey
			return value
		}
		if field := g.fields[value.of+"."+of.Sel.Name]; value.of != "" && field != nil {
			return field.typed
		}
	case *ast.CallExpr:
		if name, is := goCalled(of).(*ast.SelectorExpr); is {
			if pkg, plain := name.X.(*ast.Ident); plain && !g.hidden[pkg.Name] {
				if of := goGives[g.imports[pkg.Name]+"."+name.Sel.Name]; of != "" {
					return heldValue{rule: goTypes[of], known: true, fromType: true}
				}
			}
		}
		if rule, known := g.made[of]; known {
			return heldValue{rule: rule, known: true}
		}
		switch called := of.Fun.(type) {
		case *ast.SelectorExpr:
			if pkg, plain := called.X.(*ast.Ident); plain && !g.hidden[pkg.Name] {
				if of := goConnected[g.imports[pkg.Name]+"."+called.Sel.Name]; of != "" {
					return heldValue{rule: goTypes[of], known: true, fromType: true}
				}
			}
			if strings.Contains(objectVerbs["go"][called.Sel.Name], derived) {
				return g.value(called.X) // key.Public(), and ecdh.P256().GenerateKey(rand.Reader).
			}
		case *ast.Ident:
			if called.Name == "new" && len(of.Args) == 1 {
				return g.typed(of.Args[0])
			}
		}
	}
	return heldValue{}
}

// typed is what a type says about its values.
func (g *goSteps) typed(of ast.Expr) heldValue {
	if pointer, is := of.(*ast.StarExpr); is {
		of = pointer.X
	}
	switch of := of.(type) {
	case *ast.Ident:
		if _, own := g.structs[of.Name]; own {
			return heldValue{of: of.Name}
		}
		if alias := g.aliases[of.Name]; alias != nil {
			return g.typed(alias)
		}
	case *ast.SelectorExpr:
		if pkg, plain := of.X.(*ast.Ident); plain && !g.hidden[pkg.Name] {
			rule, known := goTypes[g.imports[pkg.Name]+"."+of.Sel.Name]
			return heldValue{rule: rule, known: known, fromType: known}
		}
	}
	return heldValue{}
}

// see reads a node on its way in, and ends the blocks that are over on the way
// out, which ast.Inspect tells with nil. The place of a node is not asked for,
// because in a long chain of calls each answer takes a walk to its start.
func (g *goSteps) see(node ast.Node) bool {
	if node != nil {
		goes := g.look(node)
		if goes {
			g.inside++
		}
		return goes
	}
	g.inside--
	g.names.leave(g.inside, false)
	return false
}

// branches notes the blocks of an if or a switch. Only one of them runs.
func (g *goSteps) branches(complete bool, blocks ...ast.Node) {
	for i, one := range blocks {
		block := heldBlock{more: i+1 < len(blocks)}
		if i == 0 {
			block.choice = &heldChoice{complete: complete}
		}
		g.opens[one] = block
	}
}

// cases does this for the cases of a switch or a select.
func (g *goSteps) cases(body *ast.BlockStmt, complete bool) {
	var blocks []ast.Node
	for _, one := range body.List {
		blocks = append(blocks, one)
		if clause, is := one.(*ast.CaseClause); is {
			complete = complete || clause.List == nil
			if len(clause.Body) != 0 {
				if last, is := clause.Body[len(clause.Body)-1].(*ast.BranchStmt); is && last.Tok == token.FALLTHROUGH {
					return // What the next case starts with is not clear.
				}
			}
		}
	}
	g.branches(complete, blocks...)
}

func (g *goSteps) look(node ast.Node) bool {
	if g.nodes++; g.nodes%256 == 0 && g.ctx.Err() != nil {
		return false
	}
	block, opens := g.opens[node]
	if delete(g.opens, node); block.waits {
		opens = false // It belongs to the parameters.
	}
	switch n := node.(type) {
	case *ast.BlockStmt:
		opens, block.straight = !block.waits, block.choice == nil && !block.more && !opens
	case *ast.FuncDecl:
		opens, g.opens[n.Body] = true, heldBlock{waits: true}
	case *ast.FuncLit:
		opens, g.opens[n.Body] = true, heldBlock{waits: true}
	case *ast.IfStmt:
		if block.straight, opens = !opens, true; n.Else != nil {
			g.branches(true, n.Body, n.Else)
		} else {
			g.branches(false, n.Body)
		}
	case *ast.ForStmt:
		opens, block.straight, g.opens[n.Body] = true, true, heldBlock{}
	case *ast.RangeStmt:
		opens, block.straight, g.opens[n.Body] = true, true, heldBlock{}
	case *ast.SwitchStmt:
		opens, block.straight = true, true
		g.cases(n.Body, false)
	case *ast.TypeSwitchStmt:
		opens, block.straight = true, true
		g.cases(n.Body, false)
	case *ast.SelectStmt:
		opens, block.straight = true, true
		g.cases(n.Body, true)
	case *ast.CaseClause, *ast.CommClause:
		opens = true
	}
	if opens {
		block.width = g.inside + 1
		g.names.enter(block, 0)
	}
	switch n := node.(type) {
	case *ast.FuncDecl:
		g.parameters(n.Recv, n.Type.Params, n.Type.Results)
	case *ast.FuncLit:
		g.parameters(n.Type.Params, n.Type.Results)
	case *ast.FuncType, *ast.InterfaceType, *ast.StructType:
		return false // The names in a type are none of the function.
	case *ast.ValueSpec:
		for i, name := range n.Names {
			value := heldValue{empty: n.Values == nil}
			if len(n.Values) == len(n.Names) || i == 0 && len(n.Values) == 1 {
				value = g.value(n.Values[i])
			}
			if n.Type == nil {
				g.bind(name, value, true)
				continue
			}
			of := g.typed(n.Type)
			if !value.known && !value.empty {
				value = of
			}
			g.declare(name, of, value)
		}
	case *ast.AssignStmt:
		g.assign(n)
	case *ast.RangeStmt:
		g.bind(n.Key, heldValue{}, n.Tok == token.DEFINE)
		g.bind(n.Value, heldValue{}, n.Tok == token.DEFINE)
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
				of := g.typed(field.Type)
				g.declare(name, of, of)
			}
		}
	}
}

func (g *goSteps) assign(n *ast.AssignStmt) {
	values := make([]heldValue, len(n.Lhs))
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
	if _, known := furtherVerbs["go"][verb.Name]; !known && objectVerbs["go"][verb.Name] == "" && !goOpens[verb.Name] {
		return
	}
	switch on := method.X.(type) {
	case *ast.Ident:
		g.shown(g.name(on.Name), call, verb)
	case *ast.SelectorExpr:
		if on.Sel.Name == "PublicKey" { // key.PublicKey.Verify
			g.shown(g.value(on), call, verb)
		} else if of := g.value(on.X).of; of != "" {
			g.uses = append(g.uses, goFieldUse{of + "." + on.Sel.Name, on.Sel.Name, call, verb})
		}
	case *ast.CallExpr: // ecdh.P256().GenerateKey(rand.Reader) has a finding, and key.Public().Verify( has none.
		if _, made := g.made[on]; !made {
			g.shown(g.value(on), call, verb)
		}
	}
}

func (g *goSteps) shown(value heldValue, call *ast.CallExpr, verb *ast.Ident) {
	if value.known {
		g.show(value, call, verb)
	}
}

func (g *goSteps) show(value heldValue, call *ast.CallExpr, verb *ast.Ident) {
	if opens := goConnections[value.rule.source]; opens != nil {
		if opens[verb.Name] {
			g.add(goTLS, call, verb)
		}
		return
	}
	if uses := goObjects[value.rule.source]; uses != nil {
		if rule, known := uses[verb.Name]; known {
			g.add(rule, call, verb)
		}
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
	if value.fromType && rule.reason == furtherCall {
		rule.reason = declaredCall
	}
	g.add(rule, call, verb)
}
