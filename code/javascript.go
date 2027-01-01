// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

const namespace = "*"

const (
	jsEncodingGap      = "source encoding is unsupported"
	jsSyntaxGap        = "JavaScript syntax could not be fully parsed"
	jsDeadlineGap      = "scan deadline reached during JavaScript parsing"
	jsArgumentMissing  = "algorithm argument is unavailable"
	jsArgumentComputed = "algorithm is computed or outside literal rule coverage"
	jsKeyGeneration    = "classical key generation in supported source syntax"
	jsECDH             = "classical ECDH in supported source syntax"
	jsRSASignature     = "classical RSA signature in supported source syntax"
	jsHashUncertain    = "static hashing call does not establish security or checksum purpose"
	jsLegacyHash       = "legacy hash in a security-related operation"
)

type jsRules struct {
	ctx        context.Context
	tokens     []*byte
	tree       *js.AST
	directAt   map[*js.CallExpr]int // Where the calls of an imported name itself are.
	source     []byte
	imports    map[string]string
	requires   map[*js.Var]string
	changed    map[*js.Var]bool         // Names given another value, so a require in var or let may not hold.
	unsure     bool                     // with or eval can change any name.
	constant   map[*js.Var]bool         // Names a const require gives.
	declared   map[*js.Var]int          // How often var or let gives each name a value.
	pending    map[*js.CallExpr]*js.Var // const name = call(), for further calls on the name.
	held       map[*js.Var]sourceRule
	fieldNames map[string]fieldName
	fields     map[*byte]*fileValue        // Where such a name is set or used, when it gets one value in its class.
	fieldCalls map[*js.CallExpr]*fileValue // this.name = call()
	fieldHeld  map[*fileValue]sourceRule
	fieldUses  []jsFieldUse
	findings   []engine.Observation
	limit      int
	overflow   bool
	collect    bool
}

// A jsFieldUse is this.name.verb(...).
// A fieldName says if this.name = call() is in the file, and a call such as
// this.name.sign(...). Only a file with both for one name is read for it.
type fieldName struct{ made, used bool }

func (r *jsRules) noteField(value js.IExpr, made, used bool) {
	if ownField(value) == nil {
		return
	}
	if r.fieldNames == nil {
		r.fieldNames = map[string]fieldName{}
	}
	name := methodName(value.(*js.DotExpr).Y)
	known := r.fieldNames[name]
	r.fieldNames[name] = fieldName{known.made || made, known.used || used}
}

func (r *jsRules) usesFields() bool {
	for _, name := range r.fieldNames {
		if name.made && name.used {
			return true
		}
	}
	return false
}

type jsFieldUse struct {
	field *fileValue
	verb  js.IExpr
}

// ownField is where the name in this.name stands.
func ownField(value js.IExpr) *byte {
	dot, ok := value.(*js.DotExpr)
	if !ok {
		return nil
	}
	if this, ok := dot.X.(*js.LiteralExpr); !ok || this.TokenType != js.ThisToken {
		return nil
	}
	if site := tokenOf(dot.Y); len(site) != 0 {
		return &site[0]
	}
	return nil
}

func tokenOf(name js.IExpr) []byte {
	switch name := name.(type) {
	case js.LiteralExpr:
		return name.Data
	case *js.LiteralExpr:
		return name.Data
	}
	return nil
}

// readFields finds the fields that get one value in their class, from a call.
func (r *jsRules) readFields() {
	masked, starts := sourceMask(r.ctx, r.source, "javascript")
	if masked == nil || r.ctx.Err() != nil {
		return
	}
	cursor := sourceCursor{text: masked, code: starts, language: "typescript", optional: true, work: &parseWork{ctx: r.ctx}, long: map[int]int{}}
	fields := newValueReader(cursor, r.source)
	fields.makes = fields.wholeCall
	fields.collect()
	fields.sourceCursor = cursor
	fields.follow()
	r.fields, r.fieldCalls, r.fieldHeld = map[*byte]*fileValue{}, map[*js.CallExpr]*fileValue{}, map[*fileValue]sourceRule{}
	for _, of := range fields.names {
		for _, value := range of.members {
			if !value.shared {
				r.fields[&r.source[value.start]] = value
			}
		}
	}
	for at, value := range fields.reads {
		if !value.shared {
			r.fields[&r.source[at]] = value
		}
	}
}

func scanJavaScript(source []byte, limit int) ([]engine.Observation, bool, string) {
	return scanJavaScriptContext(context.Background(), source, limit)
}

// The CLI runs this work in a supervised process. The underlying AST parser
// accepts no context. These checks also let in-process callers interrupt our
// own source walking and location recovery.
func scanJavaScriptContext(ctx context.Context, source []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, jsDeadlineGap
	}
	if !utf8.Valid(source) {
		return nil, false, jsEncodingGap
	}
	input := parse.NewInputBytes(source)
	defer input.Restore()
	tree, err := js.Parse(input, js.Options{})
	if ctx.Err() != nil {
		return nil, false, jsDeadlineGap
	}
	if err != nil {
		items, overflow, _ := lexicalSource(ctx, "javascript")(source, limit)
		if ctx.Err() != nil {
			return nil, false, jsDeadlineGap
		}
		return items, overflow, jsSyntaxGap
	}
	rules := jsRules{
		ctx:    ctx,
		source: input.Bytes(), imports: make(map[string]string), requires: make(map[*js.Var]string),
		limit: limit, collect: true, tree: tree,
	}
	js.Walk(&rules, tree)
	for variable := range rules.requires {
		if !rules.constant[variable] && (rules.changed[variable] || rules.declared[variable] > 1 || rules.unsure) {
			delete(rules.requires, variable)
		}
	}
	if rules.collect = false; rules.usesFields() {
		rules.readFields()
	}
	js.Walk(&rules, tree)
	for _, use := range rules.fieldUses {
		if held, known := rules.fieldHeld[use.field]; known {
			rules.furtherOn(held, use.verb)
		}
	}
	rules.setLocations()
	if ctx.Err() != nil {
		return nil, false, jsDeadlineGap
	}
	if usesNewAgreement(rules.findings) {
		besideNewMethod(rules.findings)
	}
	return rules.findings, rules.overflow, ""
}

func (r *jsRules) Enter(node js.INode) js.IVisitor {
	if r.overflow || r.ctx.Err() != nil {
		return nil
	}
	if r.collect {
		switch n := node.(type) {
		case *js.ImportStmt:
			r.addImports(n)
		case *js.VarDecl:
			r.addRequires(n)
		case *js.BinaryExpr:
			if isAssignment(n.Op) {
				r.change(n.X)
				if _, called := n.Y.(*js.CallExpr); called {
					r.noteField(n.X, true, false)
				}
			}
		case *js.UnaryExpr:
			if n.Op == js.PreIncrToken || n.Op == js.PreDecrToken || n.Op == js.PostIncrToken || n.Op == js.PostDecrToken {
				r.change(n.X)
			}
		case *js.ForInStmt:
			r.change(n.Init)
		case *js.ForOfStmt:
			r.change(n.Init)
		case *js.WithStmt:
			r.unsure = true
		case *js.CallExpr:
			if name, ok := n.X.(*js.Var); ok && string(name.Name()) == "eval" && rootVar(name).Decl == js.NoDecl {
				r.unsure = true
			}
			if dot, ok := n.X.(*js.DotExpr); ok {
				if _, verb := furtherVerbs["typescript"][methodName(dot.Y)]; verb {
					r.noteField(dot.X, false, true)
				}
			}
		}
		return r
	}
	if decl, ok := node.(*js.VarDecl); ok {
		for _, entry := range decl.List {
			variable, named := entry.Binding.(*js.Var)
			if call, called := entry.Default.(*js.CallExpr); named && called {
				if r.pending == nil {
					r.pending, r.held = map[*js.CallExpr]*js.Var{}, map[*js.Var]sourceRule{}
				}
				r.pending[call] = rootVar(variable)
			}
		}
	}
	if assign, ok := node.(*js.BinaryExpr); ok && assign.Op == js.EqToken {
		if variable, named := assign.X.(*js.Var); named && r.held != nil {
			delete(r.held, rootVar(variable)) // It gets another value.
		}
		if call, called := assign.Y.(*js.CallExpr); called {
			if field := r.fields[ownField(assign.X)]; field != nil {
				r.fieldCalls[call] = field
			}
		}
	}
	if call, ok := node.(*js.CallExpr); ok {
		before := len(r.findings)
		r.inspect(call)
		variable, field := r.pending[call], r.fieldCalls[call]
		if (variable != nil || field != nil) && len(r.findings) > before {
			item := r.findings[len(r.findings)-1]
			if item.Algorithm != "" {
				rule := sourceRule{algorithm: item.Algorithm, parameter: item.Parameter, bits: item.Bits,
					purpose: item.Purpose, result: item.Result, reason: item.Reason}
				if variable != nil {
					r.held[variable] = rule
				} else {
					r.fieldHeld[field] = rule
				}
			}
		} else if len(r.findings) == before {
			r.further(call)
		}
	}
	return r
}

// further finds a call on a name that holds what a known call made, as in
// signer.sign(key) after const signer = crypto.createSign('RSA-SHA256').
func (r *jsRules) further(call *js.CallExpr) {
	dot, ok := call.X.(*js.DotExpr)
	if !ok {
		return
	}
	if at := ownField(dot.X); at != nil {
		if _, verb := furtherVerbs["typescript"][methodName(dot.Y)]; verb && r.fields[at] != nil {
			r.fieldUses = append(r.fieldUses, jsFieldUse{r.fields[at], dot.Y})
		}
		return
	}
	if variable, ok := dot.X.(*js.Var); ok {
		if held, known := r.held[rootVar(variable)]; known {
			r.furtherOn(held, dot.Y)
		}
	}
}

func (r *jsRules) furtherOn(held sourceRule, method js.IExpr) {
	purpose, verb := furtherVerbs["typescript"][methodName(method)]
	if !verb {
		return
	}
	if rule, shown := furtherRule(held, purpose); shown {
		r.add(rule.algorithm, rule.parameter, rule.purpose, rule.result, rule.reason, tokenOf(method), rule.bits)
	}
}

func (*jsRules) Exit(js.INode) {}

func rootVar(variable *js.Var) *js.Var {
	for variable.Link != nil {
		variable = variable.Link
	}
	return variable
}

func quoted(data []byte) string {
	if len(data) < 2 || (data[0] != '\'' && data[0] != '"') || data[len(data)-1] != data[0] {
		return ""
	}
	if bytes.ContainsRune(data, '\\') {
		return ""
	}
	return string(data[1 : len(data)-1])
}

func isNodeCrypto(module string) bool {
	return module == "node:crypto" || module == "crypto" || likeNodeCrypto[module]
}

// likeNodeCrypto are packages that have the calls of crypto in Node.js under
// the same names, for the browser and for React Native.
var likeNodeCrypto = wordSet("crypto-browserify react-native-quick-crypto browserify-sign browserify-cipher browserify-aes diffie-hellman public-encrypt")

func (r *jsRules) addImports(stmt *js.ImportStmt) {
	module := quoted(stmt.Module)
	node := isNodeCrypto(module)
	if len(stmt.Default) > 0 && node {
		r.imports[string(stmt.Default)] = namespace
	}
	for _, alias := range stmt.List {
		if len(alias.Binding) == 0 {
			continue
		}
		name := string(alias.Name)
		if name == "" {
			name = string(alias.Binding)
		} else if alias.Name[0] == '\'' || alias.Name[0] == '"' {
			name = quoted(alias.Name)
		}
		if !node {
			name = nobleBinding(module, name)
		}
		if name != "" {
			r.imports[string(alias.Binding)] = name
		}
	}
}

// change notes every name in the target of an assignment or a loop, as in
// [crypto] = list or for (crypto of list), as given another value.
func (r *jsRules) change(target js.INode) {
	if target == nil {
		return
	}
	if r.changed == nil {
		r.changed = map[*js.Var]bool{}
	}
	js.Walk(varMarker(func(variable *js.Var) { r.changed[rootVar(variable)] = true }), target)
}

// varMarker calls its function on each name in a part of the tree.
type varMarker func(*js.Var)

func (mark varMarker) Enter(node js.INode) js.IVisitor {
	if variable, ok := node.(*js.Var); ok {
		mark(variable)
	}
	return mark
}

func (varMarker) Exit(js.INode) {}

// isAssignment says if the operator gives a name another value, as in = or +=.
func isAssignment(op js.TokenType) bool {
	switch op {
	case js.EqToken, js.AddEqToken, js.SubEqToken, js.MulEqToken, js.DivEqToken, js.ModEqToken, js.ExpEqToken,
		js.LtLtEqToken, js.GtGtEqToken, js.GtGtGtEqToken, js.BitAndEqToken, js.BitOrEqToken, js.BitXorEqToken,
		js.AndEqToken, js.OrEqToken, js.NullishEqToken:
		return true
	}
	return false
}

// addRequires reads require('crypto') and like calls. In var or let the
// name could get another value later, so that is checked after the walk.
func (r *jsRules) addRequires(decl *js.VarDecl) {
	constant := decl.TokenType == js.ConstToken
	for _, entry := range decl.List {
		if !constant && entry.Default != nil {
			if r.declared == nil {
				r.declared = map[*js.Var]int{}
			}
			js.Walk(varMarker(func(variable *js.Var) { r.declared[rootVar(variable)]++ }), entry.Binding)
		}
		module := directRequire(entry.Default)
		if module == "" {
			module = awaitedImport(entry.Default)
		}
		if module == "" && r.binding(entry.Default) == namespace {
			module = "crypto" // const { createHash } = crypto
		}
		if module == "" {
			if variable, ok := entry.Binding.(*js.Var); ok && constant {
				if method := r.promised(entry.Default); method != "" {
					r.requires[rootVar(variable)] = method
				}
			}
			continue
		}
		if constant {
			if r.constant == nil {
				r.constant = map[*js.Var]bool{}
			}
			js.Walk(varMarker(func(variable *js.Var) { r.constant[rootVar(variable)] = true }), entry.Binding)
		}
		switch b := entry.Binding.(type) {
		case *js.Var:
			if isNodeCrypto(module) {
				r.requires[rootVar(b)] = namespace
			} else if noble := nobleBinding(module, namespace); noble != "" {
				r.requires[rootVar(b)] = noble
			}
		case *js.BindingObject:
			for _, property := range b.List {
				if variable, ok := property.Value.Binding.(*js.Var); ok && property.Value.Default == nil {
					name := string(variable.Name())
					if property.Key != nil {
						name = literalName(&property.Key.Literal)
					}
					if !isNodeCrypto(module) {
						name = nobleBinding(module, name)
					}
					if name != "" {
						r.requires[rootVar(variable)] = name
					}
				}
			}
		}
	}
}

// directRequire gives the module of require('module'), and nothing otherwise.
func directRequire(expr js.IExpr) string {
	call, ok := expr.(*js.CallExpr)
	if !ok || len(call.Args.List) != 1 || call.Args.List[0].Rest {
		return ""
	}
	name, ok := call.X.(*js.Var)
	if !ok || rootVar(name).Decl != js.NoDecl || string(name.Name()) != "require" {
		return ""
	}
	literal, ok := call.Args.List[0].Value.(*js.LiteralExpr)
	if !ok || literal.TokenType != js.StringToken {
		return ""
	}
	return quoted(literal.Data)
}

// awaitedImport gives the module of await import('module').
func awaitedImport(expr js.IExpr) string {
	waits, ok := expr.(*js.UnaryExpr)
	if !ok || waits.Op != js.AwaitToken {
		return ""
	}
	call, ok := waits.X.(*js.CallExpr)
	if !ok || len(call.Args.List) != 1 || call.Args.List[0].Rest {
		return ""
	}
	name, ok := call.X.(*js.LiteralExpr)
	if !ok || name.TokenType != js.ImportToken {
		return ""
	}
	literal, ok := call.Args.List[0].Value.(*js.LiteralExpr)
	if !ok || literal.TokenType != js.StringToken {
		return ""
	}
	return quoted(literal.Data)
}

// promised gives the call of crypto in promisify(crypto.generateKeyPair) or
// util.promisify(generateKeyPair).
func (r *jsRules) promised(expr js.IExpr) string {
	call, ok := expr.(*js.CallExpr)
	if !ok || len(call.Args.List) != 1 || call.Args.List[0].Rest {
		return ""
	}
	name := methodName(call.X)
	if dot, ok := call.X.(*js.DotExpr); ok && methodName(dot.X) == "util" {
		name = methodName(dot.Y)
	}
	if name != "promisify" {
		return ""
	}
	method := r.binding(call.Args.List[0].Value)
	if dot, ok := call.Args.List[0].Value.(*js.DotExpr); ok && r.binding(dot.X) == namespace {
		method = methodName(dot.Y)
	}
	if !nodeCalls[method] {
		return "" // The other calls have a reader of their own.
	}
	return method
}

func literalName(lit *js.LiteralExpr) string {
	if lit.TokenType == js.StringToken {
		return quoted(lit.Data)
	}
	return string(lit.Data)
}

func (r *jsRules) binding(expr js.IExpr) string {
	variable, ok := expr.(*js.Var)
	if !ok {
		return ""
	}
	root := rootVar(variable)
	if method := r.requires[root]; method != "" {
		return method
	}
	if root.Decl == js.NoDecl {
		return r.imports[string(root.Name())]
	}
	return ""
}

func methodName(expr js.IExpr) string {
	switch value := expr.(type) {
	case *js.Var:
		return string(value.Name())
	case *js.LiteralExpr:
		return literalName(value)
	case js.LiteralExpr:
		return literalName(&value)
	}
	return ""
}

func (r *jsRules) inspect(call *js.CallExpr) {
	method := r.binding(call.X)
	var site []byte
	if inner, ok := call.X.(*js.CallExpr); ok { // promisify(crypto.generateKeyPair)('rsa', options)
		if method = r.promised(inner); method != "" {
			site = methodSite(inner.Args.List[0].Value)
		}
	}
	if dot, ok := call.X.(*js.DotExpr); ok {
		owner := r.binding(dot.X)
		if isNodeCrypto(directRequire(dot.X)) {
			owner = namespace // require('crypto').createHash('sha256')
		}
		if inner, ok := dot.X.(*js.DotExpr); ok {
			// kem.ml_kem768.keygen()
			if module, found := strings.CutPrefix(r.binding(inner.X), nobleModule); found {
				owner = nobleBinding(module, methodName(inner.Y))
			}
		}
		if owner != namespace && !strings.HasPrefix(owner, nobleName) {
			return
		}
		method = methodName(dot.Y)
		switch name := dot.Y.(type) {
		case js.LiteralExpr:
			site = name.Data
		case *js.LiteralExpr:
			site = name.Data
		}
		if owner != namespace {
			if rule, known := nobleRule(owner[len(nobleName):]); known && nobleCalls[method] {
				if method == "keygen" {
					rule = rule.making()
				}
				r.add(rule.algorithm, rule.parameter, rule.purpose, rule.result, rule.reason, site, 0)
			}
			return
		}
	}
	switch method {
	case "createHash", "createHmac", "createSign", "createVerify", "generateKeyPair", "generateKeyPairSync", "createECDH":
	case "createDiffieHellman", "createDiffieHellmanGroup", "getDiffieHellman":
		rule := diffieHellman(0)
		if len(call.Args.List) != 0 && !call.Args.List[0].Rest {
			if literal, ok := call.Args.List[0].Value.(*js.LiteralExpr); ok {
				rule = nodeGroup(method, string(literal.Data))
				if site = r.callLocation(call, site); len(site) == 0 {
					site = literal.Data
				}
			}
		}
		r.add(rule.algorithm, "", rule.purpose, rule.result, rule.reason, r.callLocation(call, site), rule.bits)
		return
	default:
		return
	}

	if len(call.Args.List) == 0 || call.Args.List[0].Rest {
		r.add("", "", "unknown", engine.Unknown, jsArgumentMissing, r.callLocation(call, site), 0)
		return
	}
	literal, ok := call.Args.List[0].Value.(*js.LiteralExpr)
	site = r.callLocation(call, site)
	if len(site) == 0 && ok {
		site = literal.Data
	}
	if !ok || literal.TokenType != js.StringToken || quoted(literal.Data) == "" {
		if rule, known := nodeStartRule(method, firstString(call.Args.List[0].Value)); known {
			r.add(rule.algorithm, "", rule.purpose, rule.result, rule.reason, r.callLocation(call, site), 0)
			return
		}
		r.add("", "", "unknown", engine.Unknown, jsArgumentComputed, r.callLocation(call, site), 0)
		return
	}
	name := strings.ToLower(quoted(literal.Data))
	switch method {
	case "createHash", "createHmac", "createSign", "createVerify":
		r.hashRule(method, name, site)
	case "generateKeyPair", "generateKeyPairSync":
		if rule, known := nodeKeyRule(name); known {
			parameter, bits := "", 0
			if name == "rsa" || name == "rsa-pss" || name == "dsa" || name == "ec" {
				parameter, bits = keyOptions(call, rule.algorithm, name)
			}
			if parameter == "" {
				parameter = rule.parameter
			}
			r.add(rule.algorithm, parameter, rule.purpose, rule.result, rule.reason, site, bits)
		}
	case "createECDH":
		parameter, bits := namedCurve(name)
		r.add("ECC", parameter, "key_establishment", engine.AtRisk, jsECDH, site, bits)
	}
}

func (r *jsRules) hashRule(method, name string, token []byte) {
	for _, rule := range nodeHashRules(method, name) {
		r.add(rule.algorithm, "", rule.purpose, rule.result, rule.reason, token, 0)
	}
}

// nodeGroup is the size of a Diffie-Hellman group: its number of bits, or its
// name in getDiffieHellman('modp14').
func nodeGroup(method, argument string) sourceRule {
	if method == "createDiffieHellman" {
		return diffieHellman(keySize(argument))
	}
	return diffieHellman(modpGroups[strings.Trim(argument, "'\"")])
}

// nodeKeyRule is what a kind of key pair in Node.js shows.
func nodeKeyRule(name string) (sourceRule, bool) {
	switch name {
	case "rsa":
		return atRisk("RSA", "", "key_generation", jsKeyGeneration), true
	case "ec":
		return atRisk("ECC", "", "key_generation", jsKeyGeneration), true
	case "rsa-pss":
		return atRisk("RSA", name, "key_generation", jsKeyGeneration), true
	case "ed25519", "ed448", "x25519", "x448":
		return atRisk("ECC", name, "key_generation", jsKeyGeneration), true
	case "dsa":
		return atRisk("DSA", "", "key_generation", jsKeyGeneration), true
	case "dh":
		return diffieHellman(0), true
	}
	method, known := postQuantumMethod(name)
	return method.making(), known
}

// nodeStartRule reads the start of a name that is put together, as in
// createSign('RSA-' + hash). It says RSA, and leaves the hash open.
func nodeStartRule(method, start string) (sourceRule, bool) {
	signs := method == "createSign" || method == "createVerify"
	return sourceRule{algorithm: "RSA", purpose: "signature", result: engine.Unknown, reason: jsArgumentComputed}, signs && strings.HasPrefix(strings.ToLower(start), "rsa-")
}

// firstString is the plain string that a sum of strings starts with.
func firstString(value js.IExpr) string {
	for range nameBrackets {
		switch part := value.(type) {
		case *js.BinaryExpr:
			if part.Op != js.AddToken {
				return ""
			}
			value = part.X
		case *js.LiteralExpr:
			if part.TokenType == js.StringToken {
				return quoted(part.Data)
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}

// nodeHashRules is what a hash name in a hashing, MAC or signing call shows.
func nodeHashRules(method, name string) []sourceRule {
	purpose := "unknown"
	var rules []sourceRule
	if method == "createHmac" {
		purpose = "mac"
	} else if method == "createSign" || method == "createVerify" {
		purpose = "signature"
		if strings.HasPrefix(name, "rsa-") {
			rules = append(rules, atRisk("RSA", "", purpose, jsRSASignature))
		}
	}
	algorithm := ""
	switch strings.TrimPrefix(name, "rsa-") {
	case "sha1", "sha-1":
		algorithm = "SHA-1"
	case "md5":
		algorithm = "MD5"
	default:
		return rules
	}
	if purpose == "unknown" {
		return append(rules, sourceRule{algorithm: algorithm, purpose: purpose, result: engine.Unknown, reason: jsHashUncertain})
	}
	return append(rules, atRisk(algorithm, "", purpose, jsLegacyHash))
}

func keyOptions(call *js.CallExpr, algorithm, variant string) (parameter string, bits int) {
	if len(call.Args.List) < 2 || call.Args.List[1].Rest {
		return "", 0
	}
	object, ok := call.Args.List[1].Value.(*js.ObjectExpr)
	if !ok {
		return "", 0
	}
	option := "modulusLength"
	if algorithm == "ECC" {
		if variant != "ec" {
			return "", 0
		}
		option = "namedCurve"
	}
	found := false
	for _, property := range object.List {
		if property.Spread || property.Name == nil || property.Name.Computed != nil || bytes.IndexByte(property.Name.Literal.Data, 92) >= 0 {
			return "", 0
		}
		if literalName(&property.Name.Literal) != option {
			continue
		}
		if found {
			return "", 0
		}
		found = true
		value, ok := property.Value.(*js.LiteralExpr)
		if !ok {
			return "", 0
		}
		if algorithm != "ECC" {
			if size, err := strconv.Atoi(string(value.Data)); value.TokenType == js.IntegerToken && err == nil && size > 0 {
				bits = size
			}
		} else {
			parameter, bits = namedCurve(strings.ToLower(quoted(value.Data)))
		}
	}
	return parameter, bits
}

func namedCurve(name string) (string, int) {
	switch name {
	case "p-256", "prime256v1", "secp256r1":
		return "P-256", 256
	case "p-384", "secp384r1":
		return "P-384", 384
	case "p-521", "secp521r1":
		return "P-521", 521
	case "secp256k1":
		return "secp256k1", 256
	case "p-224", "secp224r1":
		return "P-224", 224
	case "p-192", "prime192v1", "secp192r1":
		return "P-192", 192
	case "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1":
		return "brainpoolP" + name[len("brainpoolp"):], keySize(name[len("brainpoolp"):][:3])
	}
	return engine.RareCurve(name)
}

func (r *jsRules) add(algorithm, parameter, purpose, result, reason string, token []byte, bits int) {
	if len(r.findings) == r.limit {
		r.overflow = true
		return
	}
	var anchor *byte
	if len(token) != 0 {
		anchor = &token[0]
	}
	r.tokens = append(r.tokens, anchor)
	r.findings = append(r.findings, engine.Observation{
		Source: "javascript", Kind: "INFERRED", Confidence: "INFERRED", Purpose: purpose,
		Algorithm: algorithm, Parameter: parameter, Bits: bits, Result: result, Reason: reason,
	})
}

// directCalls are the calls of a name itself, as they follow each other in the
// file. They are kept for the names that it has at the start.
type directCalls map[string][]*js.CallExpr

// Enter goes through some parts by itself, because the parser gives their body
// before what stands in front of it.
func (d directCalls) Enter(node js.INode) js.IVisitor {
	walk := func(parts ...js.INode) js.IVisitor {
		for _, part := range parts {
			js.Walk(d, part)
		}
		return nil
	}
	switch node := node.(type) {
	case *js.TemplateExpr:
		return nil // The places are those outside of texts.
	case *js.CallExpr:
		if name, ok := node.X.(*js.Var); ok {
			if list, tracked := d[string(name.Name())]; tracked {
				d[string(name.Name())] = append(list, node)
			}
		}
		return walk(node.X, &node.Args)
	case *js.NewExpr:
		if walk(node.X); node.Args != nil {
			walk(node.Args)
		}
		return nil
	case *js.ArrowFunc:
		return walk(&node.Params, &node.Body)
	case *js.FuncDecl:
		return walk(&node.Params, &node.Body)
	case *js.MethodDecl:
		return walk(&node.Name, &node.Params, &node.Body)
	case *js.IfStmt:
		return walk(node.Cond, node.Body, node.Else)
	case *js.WhileStmt:
		return walk(node.Cond, node.Body)
	case *js.WithStmt:
		return walk(node.Cond, node.Body)
	case *js.ForStmt:
		if walk(node.Init, node.Cond, node.Post); node.Body != nil {
			walk(node.Body)
		}
		return nil
	case *js.ForInStmt:
		if walk(node.Init, node.Value); node.Body != nil {
			walk(node.Body)
		}
		return nil
	case *js.ForOfStmt:
		if walk(node.Init, node.Value); node.Body != nil {
			walk(node.Body)
		}
		return nil
	case *js.SwitchStmt:
		walk(node.Init)
		for i := range node.List {
			walk(&node.List[i])
		}
		return nil
	case *js.CaseClause:
		walk(node.Cond)
		for _, one := range node.List {
			walk(one)
		}
		return nil
	case *js.TryStmt:
		if node.Body != nil {
			walk(node.Body)
		}
		if walk(node.Binding); node.Catch != nil {
			walk(node.Catch)
		}
		if node.Finally != nil {
			walk(node.Finally)
		}
		return nil
	}
	return d
}

func (directCalls) Exit(js.INode) {}

// firstWord is what a value starts with in the file, if that is clear.
func firstWord(value js.IExpr) []byte {
	for range nameBrackets {
		switch part := value.(type) {
		case *js.Var:
			return part.Name()
		case *js.LiteralExpr:
			return part.Data
		case *js.DotExpr:
			value = part.X
		case *js.IndexExpr:
			value = part.X
		case *js.CallExpr:
			value = part.X
		case *js.BinaryExpr:
			value = part.X
		case *js.CondExpr:
			value = part.Cond
		default:
			return nil
		}
	}
	return nil
}

// A directPlace is where the text has a call of a name, and its bracket.
type directPlace struct{ start, open int }

// Direct alias calls with computed arguments have no positional argument
// token. Recover a location only when the text has as many call-shaped
// occurrences of the alias as the parser found calls, and each starts with the
// same argument. With more than one of them it is the location of the argument,
// where a literal one has it, too. Property anchors take priority.
// methodSite gives the text of the last name of a call.
func methodSite(expr js.IExpr) []byte {
	switch value := expr.(type) {
	case *js.DotExpr:
		return methodSite(value.Y)
	case js.LiteralExpr:
		return value.Data
	case *js.LiteralExpr:
		return value.Data
	case *js.Var:
		return value.Data
	}
	return nil
}

func (r *jsRules) callLocation(call *js.CallExpr, site []byte) []byte {
	if len(site) != 0 {
		return site
	}
	if _, ok := call.X.(*js.Var); !ok {
		return nil
	}
	if r.directAt == nil {
		r.directAt = map[*js.CallExpr]int{}
		r.findDirectCalls()
	}
	if start, known := r.directAt[call]; known {
		return r.source[start : start+1]
	}
	return nil
}

func (r *jsRules) findDirectCalls() {
	places, calls := map[string][]directPlace{}, directCalls{}
	for name := range r.imports {
		calls[name] = nil
	}
	for binding := range r.requires {
		calls[string(binding.Name())] = nil
	}
	js.Walk(calls, r.tree)
	mask, code := sourceMask(r.ctx, r.source, "javascript")
	work := parseWork{ctx: r.ctx}
	last, before := byte(0), byte(0)
	for i := 0; i < len(mask) && work.more(); {
		start := i
		if !sourceWord(mask[i]) {
			if code[i] && !strings.ContainsRune(" \t\r\n", rune(mask[i])) {
				before, last = last, mask[i]
			}
			i++
			continue
		}
		for i < len(mask) && sourceWord(mask[i]) && work.more() {
			i++
		}
		if work.stopped {
			return
		}
		if !code[start] {
			continue
		}
		name := string(mask[start:i])
		if _, tracked := calls[name]; tracked && (last != '.' || before == '.') { // ...createHash(a) is a call, too.
			remaining := bytes.TrimLeftFunc(mask[i:], unicode.IsSpace)
			if bytes.HasPrefix(remaining, []byte("?.")) {
				remaining = bytes.TrimLeftFunc(remaining[2:], unicode.IsSpace)
			}
			if len(remaining) != 0 && remaining[0] == '(' {
				places[name] = append(places[name], directPlace{start, len(mask) - len(remaining)})
			}
		}
		before, last = 0, mask[i-1]
	}
	for name, list := range places {
		if len(list) != len(calls[name]) { // createHash(name) { ... } is a method with this name.
			list = slices.DeleteFunc(list, func(one directPlace) bool { return r.startsBody(mask, code, one.open, &work) })
		}
		found := calls[name]
		clear := len(list) == len(found)
		for i := 0; i < len(found) && clear && len(found) != 1; i++ {
			if arguments := found[i].Args.List; len(arguments) != 0 && !arguments[0].Rest {
				rest := bytes.TrimLeftFunc(mask[list[i].open+1:], unicode.IsSpace)
				clear = bytes.HasPrefix(rest, firstWord(arguments[0].Value))
				list[i].start = min(len(mask)-1, len(mask)-len(rest))
			}
		}
		if !clear {
			continue
		}
		for i, one := range found {
			r.directAt[one] = list[i].start
		}
	}
}

// startsBody says if a { follows the bracket that starts here.
func (r *jsRules) startsBody(mask []byte, code []bool, at int, work *parseWork) bool {
	depth := 0
	for end := min(len(mask), at+4*longestName); at < end && work.more(); at++ { // Parameters are short.
		if !code[at] {
			continue
		}
		switch mask[at] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				rest := bytes.TrimLeftFunc(mask[at+1:], unicode.IsSpace)
				return len(rest) != 0 && rest[0] == '{'
			}
		}
	}
	return false
}

// Parser tokens are slices of parse.Input.Bytes. Match token addresses
// within that same buffer so identical text in comments or other calls
// cannot change a location. Record nothing for synthesized parser nodes.
func (r *jsRules) setLocations() {
	lines := make(map[*byte]int, len(r.tokens))
	for _, token := range r.tokens {
		if token != nil {
			lines[token] = 0
		}
	}
	line := 1
	for i, c := range r.source {
		if i%4096 == 0 && r.ctx.Err() != nil {
			return
		}
		if _, tracked := lines[&r.source[i]]; tracked {
			lines[&r.source[i]] = line
		}
		if c == '\n' || c == '\r' && (i+1 >= len(r.source) || r.source[i+1] != '\n') {
			line++
		}
	}
	for i, token := range r.tokens {
		r.findings[i].Line = lines[token]
	}
	// Two further calls on one line, as in (signer.update(d), signer.sign(k)), are one finding.
	kept := r.findings[:0]
	for _, item := range r.findings {
		if item.Reason != furtherCall || !sameFinding(kept, item) {
			kept = append(kept, item)
		}
	}
	r.findings = kept
}
