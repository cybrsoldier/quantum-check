// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Code often keeps a size or the name of a method in a constant, as in
//
//	const bits = 1024
//	key, err := rsa.GenerateKey(rand.Reader, bits)
//
// This part puts the value where the name is used, on the same line, before
// the file is read for its calls: rsa.GenerateKey(rand.Reader, 1024). So each
// reader knows constants without a rule of its own. The file itself is never
// changed.
//
// A name counts only when the file gives it one value and no other meaning: no
// second value, no parameter and no variable of the same name. When this is
// not sure, the name stays as it is.

// valueHints are parts of the names of libraries for cryptography, for TLS and
// for keys in the cloud, by language. A file with none of them has no call that a constant matters to.
var valueHints = func() map[string][][]byte {
	hints := map[string][][]byte{}
	for language, parts := range map[string]string{
		"go":         "crypto hpke circl xmss lms-go /kms azkeys",
		"javascript": "crypto jose jwt webtoken nacl elliptic -rsa jsrsasign jsencrypt openpgp argon2 bcrypt forge @noble/ ethers viem web3 secp256k1 tls TLS https' https\" http2 ssh kms KMS keyvault otp speakeasy",
		"python":     "rypt ssl SSL tls TLS hashlib hmac jwt jose rsa. ecdsa oqs nacl ssh paramiko passlib argon2 kms keyvault pgpy gnupg coincurve pyotp webauthn signxml eth_",
		"java":       "ecurity rypt ssl SSL Tls jwt jose .kms. keyvault",
		"csharp":     "rypt Ssl Tls Jwt IdentityModel KeyManagement .Kms. KeyVault",
		"rust":       "rypt ring ssl tls rsa:: sha1 md5 md-5 webtoken dalek _kms keyvault",
		"c":          "rypt ssl SSL tls TLS EVP_ RSA_ keyhi sshkey /kms/ otan nettle sodium psa/ CKM_ libssh Security/ secp256k1 Poco",
		"php":        "rypt ssl SSL hash md5 sha1 sodium JWT jwt Kms",
	} {
		for _, part := range strings.Fields(parts) {
			hints[language] = append(hints[language], []byte(part))
		}
	}
	hints["typescript"] = hints["javascript"]
	return hints
}()

// valueOfInterest matches a text or a name that can say something about a
// method, a curve or a version. Others, such as an address, stay names. The
// short names in the second part must stand alone: description is not DES.
var valueOfInterest = regexp.MustCompile(`(?i)sha-?_?[0-9]|sha-?(?:$|[^a-z0-9])|shake|keccak|md[245]|blake[23]|ripemd|whirlpool|hmac|kdf|scrypt|bcrypt|argon2|hash_|` +
	`nistp|rsa(?:$|[^a-z]|es|ssa|sha|with)|dsa(?:$|[^a-z]|with)|ecdh|ecies|eddsa|25519|[dx]448|curve|secp|sect[0-9]|prime[0-9]|brainpool|[^a-z0-9]p-?(?:224|256|384|521)|^p-?(?:224|256|384|521)|` +
	`aes(?:$|[^a-z]|gcm|ccm|cbc|wrap)|desede|3des|arc4|arcfour|chacha|salsa|poly1305|blowfish|camellia|(?:^|[^a-z])(?:cbc|gcm|ccm|ctr|ecb|cfb|ofb)(?:$|[^a-z])|` +
	`tls|ssl|kem(?:$|[^a-z])|kyber|dilithium|falcon|sphincs|xmss|pkcs|oaep|[rpeh]s(?:256|384|512)|[ae]null|` +
	`(?:^|[^a-z])(?:ec|dhe?|adh|edh|des|rc[24]|cast5?|idea|seed|lms|pss|high|null|xdh|gost|sm[234])(?:$|[^a-z])`)

const (
	longestValue = 1 << 11 // Of a text or a list, in bytes.
	valueGrowth  = 1 << 16 // What all values together may add to a file.
)

// withValues gives the file with the values of its constants in the places
// that use them, or the file as it is.
func withValues(ctx context.Context, content []byte, language string) []byte {
	if !hasValueHint(content, language) {
		return content // Most files, and quicker than reading them again.
	}
	return valuesIn(ctx, content, language)
}

func hasValueHint(content []byte, language string) bool {
	return slices.ContainsFunc(valueHints[language], func(hint []byte) bool { return bytes.Contains(content, hint) })
}

// valuesIn does this for a file that may name no library, too.
func valuesIn(ctx context.Context, content []byte, language string) []byte {
	return withUses(content, constantUses(ctx, content, language))
}

// constantUses gives the places that get such a value.
func constantUses(ctx context.Context, content []byte, language string) []valueUse {
	if language == "go" {
		return goValues(ctx, content)
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return nil
	}
	syntax := language
	if syntax == "javascript" {
		syntax = "typescript"
	}
	v := newValueReader(sourceCursor{text: masked, code: starts, language: syntax, optional: syntax == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}}, content)
	if !v.likely() {
		return nil // Most files, and quicker than reading them again.
	}
	first, measured := v.sourceCursor, sourceWork(ctx)
	v.collect()
	if measured != nil {
		measured.searches += uint(len(masked))
	}
	if ctx.Err() != nil || !v.usedAgain() {
		return nil
	}
	v.sourceCursor = first
	v.follow()
	if measured != nil {
		measured.searches += uint(len(masked))
	}
	if ctx.Err() != nil {
		return nil
	}
	return v.uses
}

// A valueUse is a place that uses such a name.
type valueUse struct {
	start, end int
	value      *fileValue
	key        string // In JavaScript, the name in { bits }, which stands for { bits: bits }.
	placed     int    // Where the value stands in the new text, or -1.
}

// withUses writes the values in their places.
func withUses(content []byte, uses []valueUse) []byte {
	uses = slices.DeleteFunc(uses, func(use valueUse) bool { return use.value.shared })
	if len(uses) == 0 {
		return content
	}
	var out bytes.Buffer
	out.Grow(len(content) + 64*len(uses))
	at := 0
	for i, use := range uses {
		if use.start < at || out.Len()-at > valueGrowth {
			uses[i].placed = -1
			continue
		}
		out.Write(content[at:use.start])
		uses[i].placed = out.Len()
		out.WriteString(use.key)
		out.WriteString(use.value.text)
		at = use.end
	}
	out.Write(content[at:])
	return out.Bytes()
}

// seenWords tells whether a word is in the file more than once. It can say yes
// for a word that is not, and its size does not grow with the file.
type seenWords struct{ once, twice [1 << 10]uint64 }

func (s *seenWords) place(word string) (int, uint64) {
	hash := uint32(2166136261)
	for i := range len(word) {
		hash = (hash ^ uint32(word[i])) * 16777619
	}
	hash ^= hash >> 16
	return int(hash>>6) % len(s.once), 1 << (hash & 63)
}

func (s *seenWords) see(word string) {
	at, bit := s.place(word)
	s.twice[at] |= s.once[at] & bit
	s.once[at] |= bit
}

// likely looks only at what follows each = sign, and says if one of them gives
// a value of interest.
func (v *valueReader) likely() bool {
	if (v.language == "c" || v.language == "php") && bytes.Contains(v.content, []byte("define")) {
		return true
	}
	for at := 0; v.work.more(); at++ {
		next := bytes.IndexByte(v.text[at:], '=')
		if next < 0 {
			return false
		}
		if at += next; !v.code[at] {
			continue
		}
		look := v.sourceCursor
		look.pos = at + 1
		if _, known := v.value(&look); known && v.ends(&look) {
			return true
		}
	}
	return false
}

// usedAgain says if one of the names is in the file at another place too.
// Without one, the file need not be read a second time.
func (v *valueReader) usedAgain() bool {
	for name, of := range v.names {
		if at, bit := v.words.place(name); v.words.twice[at]&bit == 0 {
			continue
		}
		if of.plain != nil && !of.plain.shared {
			return true
		}
		for _, value := range of.members {
			if value.start >= 0 && !value.shared {
				return true
			}
		}
	}
	return false
}

// valueNumber gives a size as a plain number. Others say nothing on their own.
func valueNumber(text string) (string, bool) {
	size, err := strconv.ParseUint(strings.ReplaceAll(strings.TrimRight(text, "uUlLn"), "_", ""), 0, 32)
	known := size == 521 || size >= 512 && size <= 1<<14 && size%128 == 0 || slices.Contains([]uint64{128, 160, 192, 224, 256, 384}, size)
	if err != nil || !known {
		return "", false
	}
	return strconv.FormatUint(size, 10), true
}

// interests says if a text or a name can say something about a method. The
// same few come again and again, so it keeps the answers.
func (v *valueReader) interests(text string) bool {
	if len(text) < 2 {
		return false
	}
	answer, known := v.interest[text]
	if !known {
		if answer = valueOfInterest.MatchString(text); len(v.interest) < 1<<12 {
			v.interest[text] = answer
		}
	}
	return answer
}

// simple reads one value: a number, a text, or a name such as
// ec.SECP384R1(). It moves past it.
func (v *valueReader) simple(c *sourceCursor) (string, bool) {
	if c.language == "rust" {
		c.accept('&')
	}
	dot := c.language == "php" && c.accept('.') // \OPENSSL_ALGO_SHA1
	token := c.next()
	switch {
	case token.kind == stringToken && !dot:
		text, plain := c.literal(token)
		if c.language == "php" && c.text[token.start] == '"' && strings.Contains(text, "$") {
			return "", false // It has the value of another name in it.
		}
		return c.word(token), plain && len(text) <= longestValue && v.interests(text)
	case token.kind != wordToken:
		return "", false
	case c.text[token.start] >= '0' && c.text[token.start] <= '9':
		return valueNumber(c.word(token))
	}
	name, last, _ := c.dotted(token)
	if look := *c; look.accept('(') && look.accept(')') { // f(x) can give anything, and is no value here.
		*c = look
		if name == last && c.language != "c" {
			return "", false
		}
	} else if name == last && !(c.language == "c" || c.language == "php" || c.language == "rust") {
		return "", false // Another name of the file.
	}
	if name == last && (strings.HasPrefix(name, "$") || !fixedName(name)) {
		return "", false
	}
	if c.language == "rust" || c.language == "php" {
		name = strings.ReplaceAll(name, ".", "::")
	}
	// Without its brackets, so that it is no call of its own here.
	return name, len(name) <= longestName && v.interests(last)
}

// longestList is more than the suites that one server has.
const longestList = 128

// value reads what a name gets, and says if it is one value or a list of them.
func (v *valueReader) value(c *sourceCursor) (string, bool) {
	kind := c.peek().kind
	look := *c
	made := look.acceptWord("new")
	if c.language == "java" && made { // new String[] {"TLSv1.2"}
		if look.peek().kind != wordToken {
			return "", false
		}
		look.dotted(look.next())
	}
	if (c.language == "java" || c.language == "csharp") && made {
		if !look.accept('[') || !look.accept(']') || look.peek().kind != '{' {
			return "", false
		}
		*c, kind = look, '{'
	}
	list := kind == '[' && c.language != "java" && c.language != "csharp" && c.language != "c" || kind == '{' && (c.language == "java" || made) || kind == '(' && c.language == "python"
	if c.language == "rust" && kind == '&' {
		if look.next(); look.peek().kind == '[' {
			*c, list = look, true
		}
	}
	if !list {
		return v.simple(c)
	}
	c.next()
	closes := map[byte]byte{'[': ']', '{': '}', '(': ')'}[kind]
	if c.language == "rust" {
		closes = ']'
	}
	var parts []string
	size := 0
	for !c.accept(closes) {
		part, known := v.simple(c)
		if !known || !c.accept(',') && c.peek().kind != closes || len(parts) == longestList {
			return "", false
		}
		if size += len(part); size > longestValue {
			return "", false
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", false
	}
	text := strings.Join(parts, ", ")
	switch {
	case c.language == "java":
		return "new String[] {" + text + "}", true
	case c.language == "csharp":
		return "new[] {" + text + "}", true
	case c.language == "rust":
		return "&[" + text + "]", true
	}
	return "[" + text + "]", true
}

// ends says if nothing else belongs to the value that was read.
func (v *valueReader) ends(c *sourceCursor) bool {
	from := c.pos
	if c.peeked {
		from = c.ahead.start
	}
	switch next := c.peek(); next.kind {
	case 0, ';', lineToken:
		return true
	case ',':
		return c.language != "python" && c.language != "rust"
	case '}':
		return c.language == "typescript"
	case wordToken:
		// JavaScript needs no sign at the end of a line.
		for from > 0 && v.blank(from-1, true) {
			from--
		}
		return c.language == "typescript" && bytes.IndexByte(c.text[from:next.start], '\n') >= 0
	}
	return false
}

// goValues does the same for Go, where the syntax is read as a whole.
func goValues(ctx context.Context, content []byte) []valueUse {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "input.go", content, parser.SkipObjectResolution)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	g := goValueReader{content: content, base: fset.File(file.FileStart).Base(), names: map[string]*fileValue{}}
	inside := 0 // How many nodes are around this one. To ask for its place would take a walk in a long chain of calls.
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			inside--
			for len(g.blocks) != 0 && g.blocks[len(g.blocks)-1].inside > inside {
				g.blocks = g.blocks[:len(g.blocks)-1]
			}
			return false
		}
		inside++
		g.declared(node, inside)
		if ctx.Err() != nil {
			inside--
			return false
		}
		return true
	})
	found := false
	for _, value := range g.names {
		found = found || !value.shared
	}
	if !found {
		return nil
	}
	ast.Inspect(file, func(node ast.Node) bool { g.used(node); return ctx.Err() == nil })
	if ctx.Err() != nil {
		return nil
	}
	slices.SortFunc(g.uses, func(a, b valueUse) int { return a.start - b.start })
	return g.uses
}

type goValueReader struct {
	content []byte
	base    int
	names   map[string]*fileValue
	blocks  []goValueBlock // That hold the node that is read now.
	uses    []valueUse
}

type goValueBlock struct {
	node   ast.Node
	inside int
}

func (g *goValueReader) at(pos token.Pos) int { return int(pos) - g.base }

// simple reads one value, or a list of them.
func (g *goValueReader) simple(value ast.Expr, inList bool) (string, bool) {
	switch value := value.(type) {
	case *ast.BasicLit:
		switch value.Kind {
		case token.INT:
			return valueNumber(value.Value)
		case token.STRING:
			return value.Value, value.Value[0] == '"' && len(value.Value) <= longestValue && valueOfInterest.MatchString(value.Value)
		}
	case *ast.SelectorExpr:
		if _, group := goGroups[value.Sel.Name]; group {
			return "", false // It is a finding where it is named, and needs no second one.
		}
		if pkg, plain := value.X.(*ast.Ident); plain && valueOfInterest.MatchString(pkg.Name+"."+value.Sel.Name) {
			return pkg.Name + "." + value.Sel.Name, true
		}
	case *ast.CallExpr:
		if len(value.Args) == 0 && !inList {
			if name, dotted := value.Fun.(*ast.SelectorExpr); dotted && strings.HasPrefix(name.Sel.Name, "P") {
				text, known := g.simple(name, true)
				return text, known // elliptic.P384()
			}
		}
	case *ast.CompositeLit:
		kind, list := value.Type.(*ast.ArrayType)
		if inList || !list || kind.Len != nil || len(value.Elts) == 0 || len(value.Elts) > longestList {
			return "", false
		}
		parts, size := []string{}, 0
		for _, one := range value.Elts {
			part, known := g.simple(one, true)
			if size += len(part); !known || size > longestValue {
				return "", false
			}
			parts = append(parts, part)
		}
		of := string(g.content[g.at(kind.Pos()):g.at(kind.End())])
		return of + "{" + strings.Join(parts, ", ") + "}", len(of) < 64 && !strings.ContainsAny(of, "\r\n")
	}
	return "", false
}

// name notes that something in the file has this name.
func (g *goValueReader) name(name *ast.Ident, value ast.Expr) {
	if name == nil || name.Name == "_" {
		return
	}
	if known := g.names[name.Name]; known != nil {
		known.shared = true
		return
	}
	one := &fileValue{start: g.at(name.Pos()), to: len(g.content), shared: true}
	if value != nil {
		if text, known := g.simple(value, false); known {
			one.text, one.shared = text, false
		}
	}
	if len(g.blocks) != 0 {
		one.from, one.to = one.start, g.at(g.blocks[len(g.blocks)-1].node.End())
	}
	g.names[name.Name] = one
}

func (g *goValueReader) changed(target ast.Expr) {
	if part, indexed := target.(*ast.IndexExpr); indexed {
		target = part.X // suites[0] = another
	}
	if name, plain := target.(*ast.Ident); plain {
		if known := g.names[name.Name]; known != nil {
			known.shared = true
		} else {
			g.names[name.Name] = &fileValue{shared: true}
		}
	}
}

func (g *goValueReader) declared(node ast.Node, inside int) {
	switch node.(type) {
	case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt:
		g.blocks = append(g.blocks, goValueBlock{node, inside})
	}
	switch n := node.(type) {
	case *ast.ValueSpec:
		for i, name := range n.Names {
			var value ast.Expr
			if len(n.Values) == len(n.Names) {
				value = n.Values[i]
			}
			g.name(name, value)
		}
	case *ast.AssignStmt:
		for i, target := range n.Lhs {
			name, plain := target.(*ast.Ident)
			switch {
			case !plain:
				g.changed(target)
			case n.Tok != token.DEFINE:
				g.changed(target)
			case len(n.Rhs) == len(n.Lhs):
				g.name(name, n.Rhs[i])
			default:
				g.name(name, nil)
			}
		}
	case *ast.IncDecStmt:
		g.changed(n.X)
	case *ast.UnaryExpr:
		if n.Op == token.AND {
			g.changed(n.X) // Its address is given away.
		}
	case *ast.RangeStmt:
		for _, target := range []ast.Expr{n.Key, n.Value} {
			if name, plain := target.(*ast.Ident); plain {
				g.name(name, nil)
			}
		}
	case *ast.FuncType:
		for _, fields := range []*ast.FieldList{n.TypeParams, n.Params, n.Results} {
			if fields != nil {
				for _, field := range fields.List {
					for _, name := range field.Names {
						g.name(name, nil)
					}
				}
			}
		}
	case *ast.FuncDecl:
		if n.Recv == nil {
			g.name(n.Name, nil)
		} else {
			for _, field := range n.Recv.List {
				for _, name := range field.Names {
					g.name(name, nil)
				}
			}
		}
	case *ast.TypeSpec:
		g.name(n.Name, nil)
	}
}

// used finds the names in the places where a value stands alone.
func (g *goValueReader) used(node ast.Node) {
	use := func(values ...ast.Expr) {
		for _, one := range values {
			if name, plain := one.(*ast.Ident); plain {
				start := g.at(name.Pos())
				if value := g.names[name.Name]; value != nil && !value.shared && start != value.start && start >= value.from && start < value.to {
					g.uses = append(g.uses, valueUse{start: start, end: start + len(name.Name), value: value})
				}
			}
		}
	}
	switch n := node.(type) {
	case *ast.CallExpr:
		use(n.Args...)
	case *ast.CompositeLit:
		use(n.Elts...)
	case *ast.KeyValueExpr:
		use(n.Value)
	case *ast.AssignStmt:
		use(n.Rhs...)
	case *ast.ReturnStmt:
		use(n.Results...)
	}
}
