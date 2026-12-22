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

// valueHints are parts of the names of libraries for cryptography and TLS, by
// language. A file with none of them has no call that a constant matters to.
var valueHints = func() map[string][][]byte {
	hints := map[string][][]byte{}
	for language, parts := range map[string]string{
		"go":         "crypto hpke circl xmss lms-go",
		"javascript": "crypto jose jwt webtoken nacl elliptic -rsa bcrypt forge @noble/ ethers viem web3 secp256k1 tls TLS https' https\" ssh",
		"python":     "rypt ssl SSL tls TLS hashlib hmac jwt jose rsa. ecdsa oqs nacl ssh",
		"java":       "ecurity rypt ssl SSL Tls jwt jose",
		"csharp":     "rypt Ssl Tls Jwt IdentityModel",
		"rust":       "rypt ring ssl tls rsa:: sha1 md5 md-5 webtoken dalek",
		"c":          "rypt ssl SSL tls TLS EVP_ RSA_ keyhi sshkey",
		"php":        "rypt ssl SSL hash md5 sha1 sodium JWT jwt",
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
	`rsa(?:$|[^a-z]|es|ssa|sha|with)|dsa(?:$|[^a-z]|with)|ecdh|ecies|eddsa|25519|[dx]448|curve|secp|sect[0-9]|prime[0-9]|brainpool|[^a-z0-9]p-?(?:224|256|384|521)|^p-?(?:224|256|384|521)|` +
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
	if !slices.ContainsFunc(valueHints[language], func(hint []byte) bool { return bytes.Contains(content, hint) }) {
		return content // Most files, and quicker than reading them again.
	}
	if language == "go" {
		return goValues(ctx, content)
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return content
	}
	syntax := language
	if syntax == "javascript" {
		syntax = "typescript"
	}
	v := valueReader{
		sourceCursor: sourceCursor{text: masked, code: starts, language: syntax, optional: syntax == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}},
		content:      content, names: map[string]*fileValue{}, classes: map[string]bool{},
	}
	if !v.likely() {
		return content // Most files, and quicker than reading them again.
	}
	first, measured := v.sourceCursor, sourceWork(ctx)
	v.collect()
	if measured != nil {
		measured.searches += uint(len(masked))
	}
	if ctx.Err() != nil || !v.usedAgain() {
		return content
	}
	v.sourceCursor = first
	v.follow()
	if measured != nil {
		measured.searches += uint(len(masked))
	}
	if ctx.Err() != nil {
		return content
	}
	return withUses(content, v.uses)
}

// A fileValue is a name that gets a value.
type fileValue struct {
	text     string
	start    int  // Where the name is.
	from, to int  // The part of the file that can see it.
	member   bool // It belongs to a class, and is reached through the class or the object.
	bare     bool // It is also reached by its name alone.
	shared   bool // It has another meaning too, so it does not count.
}

// A valueUse is a place that uses such a name.
type valueUse struct {
	start, end int
	value      *fileValue
	key        string // In JavaScript, the name in { bits }, which stands for { bits: bits }.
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
	for _, use := range uses {
		if use.start < at || out.Len()-at > valueGrowth {
			continue
		}
		out.Write(content[at:use.start])
		out.WriteString(use.key)
		out.WriteString(use.value.text)
		at = use.end
	}
	out.Write(content[at:])
	return out.Bytes()
}

// valueReader finds the constants of a file in all languages but Go.
type valueReader struct {
	sourceCursor
	content []byte
	names   map[string]*fileValue
	classes map[string]bool // That the file declares.
	uses    []valueUse
	words   seenWords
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
	for name, value := range v.names {
		if at, bit := v.words.place(name); !value.shared && v.words.twice[at]&bit != 0 {
			return true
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
		return c.word(token), plain && len(text) <= longestValue && valueOfInterest.MatchString(text)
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
	if name == last && (strings.HasPrefix(name, "$") || strings.ToUpper(name) != name && !strings.HasPrefix(name, "EVP_")) {
		return "", false
	}
	if c.language == "rust" || c.language == "php" {
		name = strings.ReplaceAll(name, ".", "::")
	}
	// Without its brackets, so that it is no call of its own here.
	return name, len(name) <= longestName && valueOfInterest.MatchString(last)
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

// These words come before the name that they declare.
var (
	scriptDeclares = wordSet("const let var static readonly private")
	fixedWords     = wordSet("const final readonly constexpr static")
	openWords      = wordSet("public protected internal extern volatile")
	// After these words a name is used and not declared.
	usedAfter = wordSet("return in and or not if elif else is yield await assert raise while case when throw print echo instanceof typeof of new as? sizeof")
	classWord = wordSet("class struct interface enum trait impl record object union")
	ownWords  = wordSet("self cls this Self static")
)

// A valueBlock is a bracket that is open.
type valueBlock struct {
	kind    byte
	names   []string // Of the constants that are declared in it.
	class   bool
	indent  int
	params  bool     // These are the parameters of a function.
	control bool     // It belongs to an if, a while and so on.
	object  bool     // In JavaScript, the entries of an object.
	seen    []string // Names that can turn out to be parameters.
	value   bool     // After an = sign, up to the next comma.
}

// declare keeps a name with its value. A second one of the same name takes
// the meaning away.
func (v *valueReader) declare(block *valueBlock, name string, value fileValue) {
	if known := v.names[name]; known != nil {
		known.shared = true
		return
	}
	v.names[name] = &value
	block.names = append(block.names, name)
}

// close ends what the names of a block can be seen in.
func (v *valueReader) close(block valueBlock, end int) {
	for _, name := range block.names {
		if value := v.names[name]; value.to == 0 {
			value.to = end
		}
	}
}

// collect finds the names that get a value of interest.
func (v *valueReader) collect() {
	python := v.language == "python"
	open := []valueBlock{{class: false}}
	var words []string // Of this statement, so far.
	var starts []int
	var before, previous sourceToken
	class, typed := false, -1 // The word before a colon, as in BITS: int = 1024.
	statement := true
	indents := []valueBlock{{}} // In Python, the blocks by their width.
	reset := func() { words, starts, typed, statement = words[:0], starts[:0], -1, true }
	for {
		token := v.next()
		here := &open[len(open)-1]
		if python && statement && len(open) == 1 && token.kind != lineToken && token.kind != 0 {
			width := v.width(token.start)
			for len(indents) > 1 && indents[len(indents)-1].indent > width {
				v.close(indents[len(indents)-1], token.start)
				indents = indents[:len(indents)-1]
			}
			if last := indents[len(indents)-1]; width > last.indent {
				indents = append(indents, valueBlock{indent: width, class: class})
			}
			class = false
		}
		if python && len(open) == 1 {
			here = &indents[len(indents)-1]
		}
		switch token.kind {
		case 0:
			for _, block := range append(open, indents...) {
				v.close(block, len(v.text))
			}
			return
		case '#':
			if v.language == "c" && lineStart(v.text, token.start) {
				v.define(token.start)
			}
		case wordToken:
			word := v.word(token)
			v.words.see(word)
			statement = false
			if classWord[word] && v.peek().kind == wordToken {
				class = true
				if look := v.sourceCursor; len(v.classes) < 1<<10 {
					v.classes[look.word(look.next())] = true
				}
			}
			if v.language == "php" && len(words) == 0 && strings.EqualFold(word, "define") {
				v.phpDefine(token.start, &open[0])
			}
			if len(words) < 16 {
				words, starts = append(words, word), append(starts, token.start)
			}
		case ':':
			if typed < 0 && previous.kind == wordToken && len(words) != 0 {
				typed = len(words) - 1
			}
		case '=':
			if v.assigns(token) && len(words) != 0 && len(words) < 16 && (here.kind == 0 || here.kind == '{') {
				at := len(words) - 1
				if typed >= 0 {
					at = typed
				} else if previous.kind != wordToken {
					at = -1
				}
				if at >= 0 {
					v.assigned(here, words, starts, at, before)
				}
			}
			reset()
			statement = false
		case '(', '[', '{':
			block := valueBlock{kind: token.kind}
			if token.kind == '{' {
				block.class, class = class, false
				reset()
			}
			if len(open) < scriptBrackets {
				open = append(open, block)
			}
		case ')', ']', '}':
			if len(open) > 1 {
				v.close(open[len(open)-1], token.start)
				open = open[:len(open)-1]
			}
			if token.kind == '}' {
				reset()
			}
		case ';', lineToken:
			reset()
		}
		before, previous = previous, token
	}
}

// width is how far a line of Python is moved in.
func (v *valueReader) width(at int) int {
	width := 0
	for at--; at >= 0 && (v.text[at] == ' ' || v.text[at] == '\t'); at-- {
		width++
	}
	return width
}

// assigned looks at a name that gets a value: words are those of the
// statement up to the = sign, and at is the place of the name in them.
func (v *valueReader) assigned(here *valueBlock, words []string, starts []int, at int, before sourceToken) {
	name, start := words[at], starts[at]
	fixed, open := false, false
	for _, word := range words[:at] {
		fixed, open = fixed || fixedWords[word], open || openWords[word]
	}
	value := fileValue{start: start, from: start, bare: true, member: here.class}
	switch v.language {
	case "python":
		switch {
		case at == 0:
			value.bare = !here.class
		case at == 1 && words[0] == "self" && before.kind == '.':
			value.bare, value.member = false, true
		default:
			return
		}
		fixed = here.indent == 0
	case "typescript":
		if at == 0 || !scriptDeclares[words[at-1]] {
			return
		}
		fixed = slices.Contains(words[:at], "const") || here.class
		value.bare = !here.class
	case "rust":
		if at == 0 || words[at-1] != "const" && words[at-1] != "static" && words[at-1] != "let" {
			return
		}
	case "php":
		dollar := strings.HasPrefix(name, "$")
		if dollar && at != 0 || !dollar && !slices.Contains(words[:at], "const") {
			return
		}
		value.bare = !here.class
	default: // A type comes before the name.
		if at == 0 || usedAfter[words[at-1]] || before.kind == '.' || open && !slices.Contains(words[:at], "final") && !slices.Contains(words[:at], "const") && !slices.Contains(words[:at], "readonly") && !slices.Contains(words[:at], "constexpr") {
			return
		}
	}
	look := v.sourceCursor
	text, known := v.value(&look)
	if !known || !v.ends(&look) {
		return
	}
	if value.text = text; fixed || here.class {
		value.from = 0
	}
	v.declare(here, name, value)
}

// define reads #define BITS 1024. The mask leaves the value out, so it comes
// from the file itself.
func (v *valueReader) define(at int) {
	parts := cDefine.FindSubmatchIndex(v.content[at:min(len(v.content), at+longestValue)])
	if parts == nil {
		return
	}
	name, text := string(v.content[at+parts[2]:at+parts[3]]), string(v.content[at+parts[4]:at+parts[5]])
	if text[0] >= '0' && text[0] <= '9' {
		var known bool
		if text, known = valueNumber(text); !known {
			return
		}
	} else if !valueOfInterest.MatchString(text) || text[0] != '"' && strings.ToUpper(text) != text && !strings.HasPrefix(text, "EVP_") {
		return
	}
	v.declare(&valueBlock{}, name, fileValue{text: strings.TrimSuffix(text, "()"), start: at + parts[2], to: len(v.text), bare: true})
}

var cDefine = regexp.MustCompile(`^#[ \t]*define[ \t]+(\w+)[ \t]+(?:\([ \t]*)?("[^"\\\r\n]*"|[0-9]\w*|[A-Za-z_]\w*(?:\(\))?)(?:[ \t]*\))?[ \t]*(?:/[/*][^\r\n]*)?\r?(?:\n|$)`)

// phpDefine reads define('BITS', 1024).
func (v *valueReader) phpDefine(start int, file *valueBlock) {
	look := v.sourceCursor
	if !look.accept('(') {
		return
	}
	name, plain := look.literal(look.next())
	if !plain || name == "" || !look.accept(',') {
		return
	}
	if text, known := v.value(&look); known && look.accept(')') {
		v.words.see(name) // Here it is a text.
		v.declare(file, name, fileValue{text: text, start: start, to: len(v.text), bare: true})
	}
}

// follow finds the places that use the names, and the names that have another
// meaning too.
func (v *valueReader) follow() {
	python, script := v.language == "python", v.language == "typescript"
	open := []valueBlock{{}}
	var before, previous sourceToken
	last := ""                    // The word right before this token.
	owner, ownerAt := "", -1      // The word before a dot, and where it starts.
	function, control := false, 0 // The next bracket has parameters. The one after an if has none.
	lambda, loop := -1, false
	var statement []string // In Python, the names in this statement, which can turn out to get a value.
	share := func(names []string) {
		for _, name := range names {
			v.names[name].shared = true
		}
	}
	for {
		token := v.next()
		here := &open[len(open)-1]
		next := v.peek()
		arrow := (next.kind == '=' || next.kind == '-') && v.follows(next, '>')
		word := ""
		switch token.kind {
		case 0:
			return
		case wordToken:
			word = v.word(token)
			member := previous.kind == '.' || previous.kind == '>' && previous.start > 0 && v.text[previous.start-1] == '-'
			switch {
			case member:
			case word == "def" || word == "function" || word == "fn":
				function = true
			case word == "lambda":
				lambda = len(open)
			case word == "for" && python:
				loop = true
			case word == "in":
				loop = false
			case word == "if" || word == "while" || word == "switch" || word == "for" || word == "with" || word == "elseif":
				control = 2
			}
			if value := v.names[word]; value != nil && token.start != value.start {
				v.occurrence(value, valueOccurrence{word: word, token: token, next: next, before: before, previous: previous, last: last, owner: owner, ownerAt: ownerAt,
					member: member, arrow: arrow, block: here, inLambda: lambda >= 0 && len(open) >= lambda, loop: loop})
				if !member {
					if !here.value {
						here.seen = append(here.seen, word)
					}
					if python && len(open) == 1 {
						statement = append(statement, word)
					}
				}
			}
			if member && previous.kind == '.' && before.kind != wordToken {
				owner, ownerAt = "", -1
			} else if member {
				owner, ownerAt = "."+word, -1 // Part of a longer name.
			} else {
				owner, ownerAt = word, token.start
			}
		case '(', '[', '{':
			block := valueBlock{kind: token.kind, params: token.kind == '(' && function, control: control > 0}
			block.object = token.kind == '{' && script && (strings.IndexByte("(,=:[?", previous.kind) >= 0 || last == "return")
			if token.kind == '(' {
				function = false
			}
			if len(open) < scriptBrackets {
				open = append(open, block)
			}
		case ')', ']', '}':
			if len(open) > 1 {
				block := open[len(open)-1]
				open = open[:len(open)-1]
				body := token.kind == ')' && !block.control && script && (next.kind == '{' || next.kind == ':' && !open[len(open)-1].value)
				if block.params || arrow || body || next.kind == '=' && v.assigns(next) && !(python && len(open) == 1) {
					share(block.seen)
				} else if outside := &open[len(open)-1]; script && !outside.value {
					outside.seen = append(outside.seen, block.seen...)
				}
				if python && len(open) == 1 && !block.params {
					statement = append(statement, block.seen...)
				}
			}
		case ',':
			here.value = false
		case ':':
			if lambda == len(open) {
				lambda = -1
			}
		case '=':
			if v.assigns(token) {
				here.value = true
				if python && len(open) == 1 {
					share(statement)
					statement = nil
				}
			}
		case ';', lineToken:
			here.value, loop, function = false, false, false
			if here.kind != '(' {
				here.seen = nil
			}
			if statement = nil; python {
				lambda = -1
			}
		}
		if token.kind != wordToken && token.kind != '.' && token.kind != '?' {
			owner, ownerAt = "", -1
		}
		if control > 0 {
			control--
		}
		before, previous, last = previous, token, word
	}
}

// A valueOccurrence is one of the names somewhere in the file.
type valueOccurrence struct {
	word, last, owner             string
	token, next, before, previous sourceToken
	ownerAt                       int
	member, arrow                 bool
	block                         *valueBlock
	inLambda, loop                bool
}

// changes says if a sign after a name gives it another value.
func (v *valueReader) changes(next sourceToken) bool {
	c := v.sourceCursor
	c.next()
	after := c.peek()
	close := after.start == next.end
	switch next.kind {
	case '=':
		return !close || after.kind != '=' && after.kind != '>'
	case '+', '-':
		return close && (after.kind == next.kind || after.kind == '=')
	case '*', '/', '%', '&', '|', '^', '~', ':', '?':
		return close && after.kind == '=' && !v.follows(after, '=')
	case '<', '>':
		return close && after.kind == next.kind && v.follows(after, '=')
	}
	return false
}

// occurrence decides if a place uses the value or gives the name another
// meaning.
func (v *valueReader) occurrence(value *fileValue, at valueOccurrence) {
	next, previous := at.next.kind, at.previous.kind
	script := v.language == "typescript"
	if v.changes(at.next) {
		// A named argument in Python, as in f(bits=bits), is no value of the name.
		if !(v.language == "python" && next == '=' && at.block.kind == '(' && !at.block.params && !at.inLambda && !at.member) {
			value.shared = true
		}
		return
	}
	start, key := at.token.start, ""
	if at.member {
		if !value.member || at.ownerAt < 0 || !ownWords[at.owner] && !v.classes[at.owner] {
			return // A part of something else.
		}
		start = at.ownerAt
	} else {
		upper := strings.ToUpper(at.word) == at.word
		switch {
		case at.last != "" && !usedAfter[at.last],
			at.loop, at.arrow && v.language != "php",
			at.inLambda && (previous == ',' || previous == '*'),
			(previous == '>' && v.text[max(0, at.previous.start-1)] != '=' || previous == ']' || previous == '*' || previous == '&' || previous == '?') && !upper && (v.language == "java" || v.language == "csharp" || v.language == "c"),
			previous == '&' && v.language == "php",
			next == ':' && v.language == "python" && at.block.kind == 0 && (previous == lineToken || previous == ';' || previous == 0),
			v.language == "rust" && !upper && (previous == '|' && (next == '|' || next == ',') || previous == ',' && next == '|'):
			value.shared = true
			return
		case !value.bare:
			return
		}
		if at.token.start < value.from || value.to != 0 && at.token.start > value.to {
			return
		}
		if script && at.block.kind == '{' && (previous == '{' || previous == ',') && (next == ',' || next == '}') {
			if !at.block.object {
				return
			}
			key = at.word + ": " // { bits } stands for { bits: bits }.
		}
	}
	first := previous
	if at.member {
		first = v.signBefore(start)
	}
	if first == wordToken && at.last != "return" || strings.IndexByte("(,=:[{>|&w", first) < 0 || strings.IndexByte(",)]};nw\x00", next) < 0 {
		return // The value is only a part of something here.
	}
	if next == wordToken && !v.ends(&v.sourceCursor) || first == '>' && v.text[max(0, at.previous.start-1)] != '=' && !at.member {
		return
	}
	v.uses = append(v.uses, valueUse{start, at.token.end, value, key})
}

// signBefore is the sign before a name that starts here.
func (v *valueReader) signBefore(at int) byte {
	for at > 0 && v.blank(at-1, true) {
		at--
	}
	if at == 0 {
		return 0
	}
	if sourceWord(v.text[at-1]) {
		return 'n' // A word, as in return.
	}
	return v.text[at-1]
}

// goValues does the same for Go, where the syntax is read as a whole.
func goValues(ctx context.Context, content []byte) []byte {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "input.go", content, parser.SkipObjectResolution)
	if err != nil || ctx.Err() != nil {
		return content
	}
	g := goValueReader{content: content, base: fset.File(file.FileStart).Base(), names: map[string]*fileValue{}}
	ast.Inspect(file, func(node ast.Node) bool { g.declared(node); return ctx.Err() == nil })
	found := false
	for _, value := range g.names {
		found = found || !value.shared
	}
	if !found {
		return content
	}
	ast.Inspect(file, func(node ast.Node) bool { g.used(node); return ctx.Err() == nil })
	if ctx.Err() != nil {
		return content
	}
	slices.SortFunc(g.uses, func(a, b valueUse) int { return a.start - b.start })
	return withUses(content, g.uses)
}

type goValueReader struct {
	content []byte
	base    int
	names   map[string]*fileValue
	blocks  []ast.Node // That hold the node that is read now.
	uses    []valueUse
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
	for i := len(g.blocks) - 1; i >= 0; i-- {
		if block := g.blocks[i]; one.start >= g.at(block.Pos()) && one.start < g.at(block.End()) {
			one.from, one.to = one.start, g.at(block.End())
			break
		}
	}
	g.names[name.Name] = one
}

func (g *goValueReader) changed(target ast.Expr) {
	if name, plain := target.(*ast.Ident); plain {
		if known := g.names[name.Name]; known != nil {
			known.shared = true
		} else {
			g.names[name.Name] = &fileValue{shared: true}
		}
	}
}

func (g *goValueReader) declared(node ast.Node) {
	for len(g.blocks) != 0 && node != nil && node.Pos() >= g.blocks[len(g.blocks)-1].End() {
		g.blocks = g.blocks[:len(g.blocks)-1]
	}
	switch n := node.(type) {
	case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
		g.blocks = append(g.blocks, n)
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
