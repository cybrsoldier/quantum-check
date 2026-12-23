// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Apps for Android keep their keys in the Android Keystore. It is the same in
// Java and in Kotlin, which is written as Java first. The Keystore takes the
// size and the curve of a key from a builder:
//
//	generator.initialize(new KeyGenParameterSpec.Builder(name, purposes)
//	        .setKeySize(2048).build());
//
// The builder, or what it built, can also be in a variable, and the builder can
// change on the way. A size counts only when no other one is possible.

// androidNames are the constants of KeyProperties.
var androidNames = map[string]string{
	"KEY_ALGORITHM_RSA": "RSA", "KEY_ALGORITHM_EC": "EC", "KEY_ALGORITHM_XDH": "XDH", "KEY_ALGORITHM_AES": "AES", "KEY_ALGORITHM_3DES": "DESede",
	"KEY_ALGORITHM_ML_DSA": "ML-DSA", "KEY_ALGORITHM_ML_DSA_65": "ML-DSA-65", "KEY_ALGORITHM_ML_DSA_87": "ML-DSA-87",
	"KEY_ALGORITHM_HMAC_SHA1": "HmacSHA1", "KEY_ALGORITHM_HMAC_SHA224": "HmacSHA224", "KEY_ALGORITHM_HMAC_SHA256": "HmacSHA256",
	"KEY_ALGORITHM_HMAC_SHA384": "HmacSHA384", "KEY_ALGORITHM_HMAC_SHA512": "HmacSHA512",
	"DIGEST_MD5": "MD5", "DIGEST_SHA1": "SHA-1", "DIGEST_SHA224": "SHA-224", "DIGEST_SHA256": "SHA-256", "DIGEST_SHA384": "SHA-384", "DIGEST_SHA512": "SHA-512",
	"BLOCK_MODE_ECB": "ECB", "BLOCK_MODE_CBC": "CBC", "BLOCK_MODE_CTR": "CTR", "BLOCK_MODE_GCM": "GCM",
	"ENCRYPTION_PADDING_NONE": "NoPadding", "ENCRYPTION_PADDING_PKCS7": "PKCS7Padding", "ENCRYPTION_PADDING_RSA_PKCS1": "PKCS1Padding", "ENCRYPTION_PADDING_RSA_OAEP": "OAEPPadding",
}

var androidName = regexp.MustCompile(`(?:\bandroid\.security\.keystore\.)?\bKeyProperties\.([A-Z][A-Z0-9_]+)`)

// androidText writes "RSA" for KeyProperties.KEY_ALGORITHM_RSA in a file of
// Java. The texts that are added to it are put together, as in
// KeyProperties.KEY_ALGORITHM_AES + "/CBC/" + KeyProperties.ENCRYPTION_PADDING_PKCS7.
func androidText(ctx context.Context, content []byte) []byte {
	if !bytes.Contains(content, []byte("KeyProperties.")) || !bytes.Contains(content, []byte("android.security.keystore")) {
		return content
	}
	masked, starts := sourceMask(ctx, content, "java")
	if ctx.Err() != nil || len(masked) != len(content) {
		return content
	}
	type piece struct {
		from, to int
		text     string
	}
	names := map[int]piece{}
	var order []int
	for _, place := range androidName.FindAllSubmatchIndex(masked, -1) {
		if value := androidNames[string(masked[place[2]:place[3]])]; value != "" && starts[place[0]] {
			names[place[0]] = piece{place[0], place[1], value}
			order = append(order, place[0])
		}
	}
	blank := func(i, step int) int { // Past blanks and ends of lines.
		for i >= 0 && i < len(masked) && strings.IndexByte(" \t\r\n", masked[i]) >= 0 {
			i += step
		}
		return i
	}
	// after reads + and the text that comes next, when it is a plain one.
	after := func(i int) (piece, bool) {
		if i = blank(i, 1); i >= len(masked) || masked[i] != '+' || !starts[i] {
			return piece{}, false
		}
		i = blank(i+1, 1)
		next, known := names[i]
		if !known && i < len(masked) && masked[i] == '"' && !starts[i] {
			if end := bytes.IndexAny(masked[i+1:min(len(masked), i+1+longestName)], "\"\\\r\n"); end >= 0 && masked[i+1+end] == '"' {
				next, known = piece{i, i + end + 2, string(masked[i+1 : i+1+end])}, true
			}
		}
		if dot := blank(next.to, 1); known && dot < len(masked) && masked[dot] == '.' {
			return piece{}, false
		}
		return next, known
	}
	var out bytes.Buffer
	at := 0
	for _, start := range order {
		if start < at {
			continue // It is in the text before.
		}
		one := names[start]
		if i := blank(start-1, -1); i > at && masked[i] == '+' && starts[i] { // "AES/" + KeyProperties.BLOCK_MODE_GCM
			if end := blank(i-1, -1); end > at && masked[end] == '"' && !starts[end] {
				if first := bytes.LastIndexByte(masked[max(at, end-longestName):end], '"'); first >= 0 {
					first += max(at, end-longestName)
					if text := masked[first+1 : end]; first > 0 && starts[first-1] && bytes.IndexAny(text, "\\\r\n") < 0 {
						one = piece{first, one.to, string(text) + one.text}
					}
				}
			}
		}
		for len(one.text) < longestName {
			next, known := after(one.to)
			if !known {
				break
			}
			one.to, one.text = next.to, one.text+next.text
		}
		out.Write(content[at:one.from])
		out.WriteString(`"` + one.text + `"`)
		for _, c := range content[one.from:one.to] { // Every line stays in its place.
			if c == '\r' || c == '\n' {
				out.WriteByte(c)
			}
		}
		at = one.to
	}
	out.Write(content[at:])
	return out.Bytes()
}

// An androidScope is a block, or a statement that perhaps does not run.
type androidScope struct {
	start, end int
	above      int  // The place of the one around it, or -1.
	runs       bool // It always runs when the one around it does.
	class      bool // The body of a class.
	extends    bool // A class that takes over the fields of another one.
	loop       bool
	later      bool // A lambda, which can run at any time from here on.
}

// An androidBuilder is what one new KeyGenParameterSpec.Builder(...) makes.
type androidBuilder struct {
	at      int
	bits    int // What the calls right after it say.
	curve   string
	changes []androidChange
	shared  bool // A field has it, so other methods can change it at any time.
}

type androidChange struct {
	at, scope int
	method    string // setKeySize, setAlgorithmParameterSpec, or nothing for one that can do both.
	bits      int
	curve     string
}

// An androidValue is a builder, or what it had built at a place.
type androidValue struct {
	of    *androidBuilder // Nothing when the value is not known.
	built int
}

type androidGiven struct {
	at, scope int
	value     androidValue
}

// An androidVariable is a name with the values that it gets, or name() with
// those that a method returns.
type androidVariable struct {
	from, scope int
	until       int // Where it ends, when that is not the end of its scope.
	given       []androidGiven
}

type androidReader struct {
	sourceCursor
	scopes    []androidScope
	opened    int // Scopes so far, in this reading.
	here      int
	variables map[string][]*androidVariable
	brackets  map[int]int              // Where each ( closes.
	fields    map[int]*androidVariable // By place. A method can come before them.
	builders  map[int]*androidBuilder  // By place.
	values    map[int]androidValue     // Calls that give a builder, or what it built, by where they start.
	outer     string                   // The first class. Kotlin calls its own functions as AKt.name().
}

// androidOther are the methods of a builder that say nothing about the size.
var androidOther = wordSet("setAlias setSubject setSerialNumber setStartDate setEndDate setEncryptionRequired setBlockModes setDigests setMgf1Digests setEncryptionPaddings setSignaturePaddings " +
	"setCertificateNotAfter setCertificateNotBefore setCertificateSerialNumber setCertificateSubject setKeyValidityStart setKeyValidityEnd setKeyValidityForConsumptionEnd setKeyValidityForOriginationEnd " +
	"setRandomizedEncryptionRequired setUserAuthenticationRequired setUserAuthenticationParameters setUserAuthenticationValidityDurationSeconds setUserAuthenticationValidWhileOnBody setUserPresenceRequired " +
	"setUserConfirmationRequired setUnlockedDeviceRequired setInvalidatedByBiometricEnrollment setAttestationChallenge setAttestKeyAlias setDevicePropertiesAttestationIncluded setUniqueIdIncluded " +
	"setIsStrongBoxBacked setMaxUsageCount setBoundToSpecificSecureUserId setCriticalToDeviceEncryption setUid setNamespace addRequiredFeature")

// With more than this many values or changes, nothing is said.
const androidMost = 64

func androidMakes(name string) bool {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "android.security.keystore."), "android.security.")
	return name == "KeyGenParameterSpec.Builder" || name == "KeyPairGeneratorSpec.Builder"
}

// androidKeys finds the builders of a file once.
func (s *boundSource) androidKeys() {
	s.keysRead = true
	if !bytes.Contains(s.text, []byte("KeyGenParameterSpec")) && !bytes.Contains(s.text, []byte("KeyPairGeneratorSpec")) {
		return
	}
	s.read += 3 * uint(len(s.text))
	r := &androidReader{sourceCursor: s.sourceCursor, brackets: map[int]int{}, fields: map[int]*androidVariable{}, builders: map[int]*androidBuilder{}}
	start := func() {
		r.pos, r.depth, r.peeked, r.limited = 0, 0, false, false
	}
	start()
	var open []int
	for token := r.next(); token.kind != 0; token = r.next() {
		switch last := len(open) - 1; token.kind {
		case '(':
			open = append(open, token.start)
		case ')':
			if last >= 0 {
				r.brackets[open[last]] = token.end
				open = open[:last]
			}
		}
	}
	for range 2 { // The first time for the fields, since a method can come before them.
		start()
		r.here, r.opened, r.values = -1, 0, map[int]androidValue{}
		for name, list := range r.variables {
			r.variables[name] = slices.DeleteFunc(list, func(one *androidVariable) bool { return r.fields[one.from] != one })
		}
		if r.variables == nil {
			r.variables = map[string][]*androidVariable{}
		}
		for _, builder := range r.builders {
			builder.changes = nil
		}
		r.collect()
	}
	s.android = r
}

// An androidFrame is an open bracket with the statement in it.
type androidFrame struct {
	open      byte
	scope     int // That a { opened.
	perhaps   int // The scope of a statement after if, else and the like, or -1.
	branch    int // The same for all after case, up to the next one.
	some      bool
	class     bool
	names     []string // In ( ), the names alone, as in (a, b) -> ...
	parameter []*androidVariable
	extends   bool
	enum      bool             // The statement is an enum.
	constants bool             // The names of an enum, which can have a body.
	creates   bool             // The ( of new Type(...).
	arm       bool             // After case, up to its ->.
	starts    *androidVariable // The method whose { comes next.
	method    *androidVariable // The one that a return here belongs to.
	try       bool             // A { comes next that belongs to try.
	tries     bool             // This is it.
	catches   bool
	tried     int  // The scope of the try before, while its handlers come.
	stays     bool // One of them goes on after it.
	left      bool // The last statement leaves the block.
}

var (
	androidPerhaps = wordSet("if else for while do switch catch case default")
	androidRuns    = wordSet("try finally static synchronized")
	androidClass   = wordSet("class interface enum record")
	androidNoType  = wordSet("return else do throw case yield assert new instanceof in")
)

func (r *androidReader) collect() {
	frames := []androidFrame{{open: '{', scope: -1, perhaps: -1, branch: -1, tried: -1}}
	top := func() *androidFrame { return &frames[len(frames)-1] }
	opens := func(at int, runs, class bool) int {
		if r.opened == len(r.scopes) {
			r.scopes = append(r.scopes, androidScope{start: at, end: len(r.text), above: r.here, runs: runs, class: class})
		}
		r.here = r.opened
		r.opened++
		return r.here
	}
	closes := func(scope *int, at int) {
		if *scope >= 0 {
			r.scopes[*scope].end, r.here = at, r.scopes[*scope].above
			*scope = -1
		}
	}
	perhaps := func(at int) {
		if frame := top(); frame.perhaps < 0 {
			frame.perhaps = opens(at, false, false)
		}
	}
	ends := func(at int) { // The end of a statement.
		frame := top()
		closes(&frame.perhaps, at)
		for _, one := range frame.parameter {
			one.until = at
		}
		frame.some, frame.class, frame.extends, frame.enum, frame.arm, frame.try, frame.parameter, frame.starts = false, false, false, false, false, false, nil, nil
	}
	pop := func(at int) (frame androidFrame) {
		ends(at)
		frame = *top()
		closes(&frame.branch, at)
		if frame.open == '{' {
			closes(&frame.scope, at)
		}
		frames = frames[:len(frames)-1]
		return frame
	}
	var target *androidVariable // It gets the value that comes next.
	var gets androidGiven
	give := func(value androidValue) {
		if target != nil {
			gets.value = value
			r.give(target, gets)
		}
		target = nil
	}
	creates, created := false, false // new Type before its ( and after its ).
	var group []string               // The names in the ( ) before.
	for last := (sourceToken{}); ; {
		token := r.next()
		before := last
		last = token
		if token.kind != wordToken && target != nil {
			give(androidValue{})
		}
		body := created && token.kind == '{' // new Type() { ... }
		created = false
		switch token.kind {
		case 0:
			for len(frames) > 1 {
				pop(len(r.text))
			}
			return
		case '(', '[':
			frames = append(frames, androidFrame{open: '(', scope: -1, perhaps: -1, branch: -1, tried: -1, creates: creates && token.kind == '(', method: top().method})
			creates = false
			continue
		case ')', ']':
			if group = nil; top().open == '(' && len(frames) > 1 {
				frame := pop(token.start)
				group = frame.names
				if created = frame.creates; token.kind == ')' {
					for _, one := range frame.parameter {
						one.until = 0
					}
				}
			}
			continue
		case '{':
			frame := top()
			class := frame.class || frame.constants || body
			scope := opens(token.start, !frame.some && frame.perhaps < 0, class)
			r.scopes[scope].extends = frame.extends || body || frame.constants
			for _, one := range frame.parameter {
				one.scope = scope
			}
			inner := androidFrame{open: '{', scope: scope, perhaps: -1, branch: -1, tried: -1, constants: frame.enum, tries: frame.try, catches: frame.tried >= 0, method: frame.method}
			if class || frame.starts != nil || frame.perhaps >= 0 && r.scopes[frame.perhaps].later {
				inner.method = frame.starts
			}
			frame.parameter, frame.starts, frame.enum, frame.try, frame.left = nil, nil, false, false, false
			frames = append(frames, inner)
			continue
		case '}':
			for len(frames) > 1 && top().open != '{' {
				pop(token.start)
			}
			if len(frames) > 1 {
				scope := top().scope
				closed := pop(token.start)
				ends(token.start)
				look := r.sourceCursor
				switch frame, more := top(), look.acceptWord("catch"); {
				case closed.tries && more:
					frame.tried, frame.stays = scope, false
					r.scopes[scope].runs = false
				case closed.catches && frame.tried >= 0:
					if frame.stays = frame.stays || !closed.left; !more {
						r.scopes[frame.tried].runs = !frame.stays
						frame.tried = -1
					}
				}
			}
			continue
		case ';':
			ends(token.start)
			top().constants, creates = false, false
			continue
		case '?', '&', '|':
			perhaps(token.start)
			continue
		case '-':
			if r.follows(token, '>') {
				perhaps(token.start)
				if frame := top(); !frame.arm {
					r.scopes[frame.perhaps].later = true
				}
				top().arm = false
				for _, name := range group {
					r.declare(name, token.start).given = []androidGiven{{at: token.start, scope: r.here}}
				}
				group = nil
			}
			continue
		case wordToken:
		default:
			continue
		}
		word := r.word(token)
		frame := top()
		if !frame.some && frame.perhaps < 0 {
			frame.left = leaves[word]
		}
		switch {
		case word == "case" || word == "default":
			closes(&frame.perhaps, token.start)
			closes(&frame.branch, token.start)
			frame.branch = opens(token.start, false, false)
			frame.arm = true
			continue
		case androidPerhaps[word]:
			perhaps(token.start)
			frame.some = true
			if word == "for" || word == "while" || word == "do" {
				r.scopes[frame.perhaps].loop = true
			}
			continue
		case androidClass[word]:
			frame.class = true
			if frame.enum = word == "enum"; r.outer == "" && r.peek().kind == wordToken {
				r.outer = r.word(r.peek())
			}
		case word == "extends":
			frame.extends = true
		case androidRuns[word]:
			frame.try = word == "try"
			continue
		case word == "new" || word == "final":
			creates = word == "new"
			last = before
			continue
		case word == "return" && frame.method != nil:
			target, gets = frame.method, androidGiven{at: token.start, scope: r.here}
			continue
		}
		frame.some = true
		if before.kind == '@' {
			r.dotted(token)
			continue
		}
		name, short, _ := r.dotted(token)
		ofThis := strings.HasPrefix(name, "this.")
		name = strings.TrimPrefix(name, "this.")
		after := r.peek()
		// Type name, List<Type> name, Type[] name and Type... name
		declares := name == short && !ofThis && (before.kind == '>' || before.kind == ']' || before.kind == wordToken && !androidNoType[r.word(before)] ||
			before.kind == '.' && before.start >= 2 && string(r.text[before.start-2:before.start]) == "..")
		if target != nil {
			value := androidValue{}
			known := r.variable(name, token.start, ofThis)
			switch {
			case name != short:
				if after.kind == '(' {
					value = r.chain(name, token.start, ofThis)
				}
			case after.kind == '(':
				if value = r.chain(name, token.start, ofThis); value.of == nil {
					value = r.returned(name, token.start)
				}
			case known != nil:
				if after.kind == ';' || after.kind == ',' || after.kind == ')' || after.kind == '}' {
					value = r.only(known, token.start)
				}
				if value.of == nil && !r.compares(before, "") {
					r.lost(known, token.start)
				}
			}
			if name != "null" || after.kind != ';' {
				give(value)
			}
			target = nil
			continue
		}
		look := r.sourceCursor
		assigned := look.assigns(look.next())
		if name != short {
			r.elsewhere(name, token.start, assigned, after.kind == '(')
		}
		switch {
		case name == short && assigned:
			if gets = (androidGiven{at: token.start, scope: r.here}); declares {
				target = r.declare(name, token.start)
			} else {
				target = r.variable(name, token.start, ofThis)
			}
			r.sourceCursor = look
			last = after
		case after.kind == '-' && r.follows(after, '>') && name == short: // name -> ...
			group = []string{name}
		case declares && after.kind == '(' && (r.here < 0 || r.scopes[r.here].class):
			method := r.declare(name+"()", token.start)
			for _, one := range r.variables[name+"()"] {
				if one != method && one.scope == method.scope { // The call can mean both.
					r.give(one, androidGiven{at: token.start, scope: r.here})
					r.give(method, androidGiven{at: token.start, scope: r.here})
					break
				}
			}
			frame.starts = method
		case declares && (after.kind == ';' || after.kind == ',' && frame.open == '{'):
			r.declare(name, token.start)
		case declares && (after.kind == ',' || after.kind == ')' || after.kind == ':'):
			one := r.declare(name, token.start)
			one.given = []androidGiven{{at: token.start, scope: r.here}}
			if len(frames) > 1 { // It ends with the block that comes next.
				outer := &frames[len(frames)-2]
				outer.parameter = append(outer.parameter, one)
			}
		case after.kind == '(':
			r.chain(name, token.start, ofThis)
		case name == short:
			if frame.open == '(' && (before.kind == '(' || before.kind == ',') && (after.kind == ')' || after.kind == ',') {
				frame.names = append(frame.names, name)
			}
			known := r.variable(name, token.start, ofThis)
			if known == nil || r.compares(before, "") || (before.kind == ';' || before.kind == '}') && (after.kind == ';' || after.kind == '}') ||
				before.kind == wordToken && r.word(before) == "return" && !r.class(known) {
				continue
			}
			r.lost(known, token.start) // Whoever gets it can change it.
		}
	}
}

func (r *androidReader) give(variable *androidVariable, gets androidGiven) {
	if len(variable.given) > androidMost {
		return
	}
	if at := slices.IndexFunc(variable.given, func(one androidGiven) bool { return one.at == gets.at }); at >= 0 {
		variable.given[at] = gets
	} else {
		variable.given = append(variable.given, gets)
	}
	if gets.value.of != nil && gets.value.built == 0 && r.class(variable) {
		gets.value.of.shared = true
	}
}

// lost says that something can change the builder of a variable from here on.
func (r *androidReader) lost(variable *androidVariable, at int) {
	for _, given := range variable.given {
		if given.value.of != nil && given.value.built == 0 {
			r.change(given.value.of, androidChange{at: at, scope: r.here})
		}
	}
}

// elsewhere sees that a field is changed by its longer name, as in
// other.spec = null or Keys.this.builder.setKeySize(1024).
func (r *androidReader) elsewhere(name string, at int, assigned, called bool) {
	if len(r.fields) == 0 {
		return
	}
	for _, rest, more := strings.Cut(name, "."); more; {
		var one string
		one, rest, more = strings.Cut(rest, ".")
		if called && (!more || !strings.Contains(rest, ".") && (rest == "build" || androidOther[rest])) {
			return
		}
		for i, field := range r.variables[one] {
			if i > androidMost {
				break
			}
			if !r.class(field) {
				continue
			}
			if r.lost(field, at); assigned && !more {
				r.give(field, androidGiven{at: at, scope: r.here})
			}
		}
	}
}

// returned gives what a method of this file returns, when it is always the same.
func (r *androidReader) returned(name string, at int) (value androidValue) {
	look := r.sourceCursor
	r.arguments(&look)
	if method := r.variable(strings.TrimPrefix(name, r.outer+".")+"()", at, false); method != nil && look.ends() {
		value = r.only(method, at)
	}
	if value.built == 0 {
		return androidValue{}
	}
	return value
}

// ends says if the value before is complete.
func (c *sourceCursor) ends() bool {
	switch c.peek().kind {
	case ';', ',', ')', '}', 0:
		return true
	}
	return false
}

// class says if a variable is a field.
func (r *androidReader) class(variable *androidVariable) bool {
	return variable.scope < 0 || r.scopes[variable.scope].class
}

func (r *androidReader) declare(name string, at int) *androidVariable {
	if field := r.fields[at]; field != nil {
		return field
	}
	variable := &androidVariable{from: at, scope: r.here}
	r.variables[name] = append(r.variables[name], variable)
	if r.class(variable) {
		r.fields[at] = variable
	}
	return variable
}

// variable gives what a name stands for at a place.
func (r *androidReader) variable(name string, at int, field bool) *androidVariable {
	list := r.variables[name]
	var found *androidVariable
	others := false // Fields of this name in other classes.
	for i := len(list) - 1; i >= max(0, len(list)-androidMost); i-- {
		one := list[i]
		start, end := one.from, len(r.text)
		if one.scope >= 0 {
			end = r.scopes[one.scope].end
		}
		class := r.class(one)
		if class && one.scope >= 0 {
			start = r.scopes[one.scope].start
		}
		if one.until != 0 {
			end = one.until
		}
		if start <= at && at <= end && (class || !field) && (found == nil || found.scope < one.scope || r.class(found) && !class) {
			found = one // The one that is further in.
		} else if class && (at < start || end < at) {
			others = true
		}
	}
	if found != nil && others && r.class(found) {
		for scope, steps := r.around(at), 0; scope >= 0 && scope != found.scope && steps < androidMost; scope, steps = r.scopes[scope].above, steps+1 {
			if r.scopes[scope].extends { // It can have one of the others.
				return nil
			}
		}
	}
	return found
}

// around gives the innermost scope at a place.
func (r *androidReader) around(at int) int {
	scope := sort.Search(len(r.scopes), func(i int) bool { return r.scopes[i].start > at }) - 1
	for scope >= 0 && r.scopes[scope].end < at {
		scope = r.scopes[scope].above
	}
	return scope
}

// again says if something further down can happen before what stands at a
// place: in the next round of a loop, or because a lambda runs later. That
// needs to be about something that was made before the loop or the lambda.
func (r *androidReader) again(made, at, further int) bool {
	scope := r.around(at)
	for range androidMost {
		if scope < 0 {
			return false
		}
		one := r.scopes[scope]
		if one.start <= made && made <= one.end {
			return false
		}
		if one.later || one.class || one.loop && further <= one.end {
			return true
		}
		scope = one.above
	}
	return true
}

// apart says if a scope belongs to another method than a place.
func (r *androidReader) apart(scope, at int) bool {
	method := -1
	for range androidMost {
		if scope < 0 || r.scopes[scope].class {
			return method >= 0 && (at < r.scopes[method].start || r.scopes[method].end < at)
		}
		method, scope = scope, r.scopes[scope].above
	}
	return true
}

func (r *androidReader) change(builder *androidBuilder, change androidChange) {
	if len(builder.changes) <= androidMost {
		builder.changes = append(builder.changes, change)
	}
}

// chain reads new KeyGenParameterSpec.Builder(...).setKeySize(2048).build(),
// or the calls on a variable that has a builder. It only looks ahead.
func (r *androidReader) chain(name string, at int, field bool) (value androidValue) {
	var builders []*androidBuilder
	fresh := androidMakes(name)
	method := ""
	look := r.sourceCursor
	if fresh {
		if value.of = r.builders[at]; value.of == nil {
			value.of = &androidBuilder{at: at}
			r.builders[at] = value.of
		}
		value.of.bits, value.of.curve = 0, ""
		r.arguments(&look)
	} else {
		first, rest, _ := strings.Cut(name, ".")
		known := r.variable(first, at, field)
		if known == nil || rest == "" || strings.Contains(rest, ".") {
			return value
		}
		value = r.only(known, at)
		for _, given := range known.given {
			if given.value.of != nil && given.value.built == 0 {
				builders = append(builders, given.value.of)
			}
		}
		if value.built != 0 || len(builders) == 0 {
			return androidValue{}
		}
		method = rest
	}
	for value.built == 0 && r.work.more() {
		if method == "" {
			next := look
			if !next.accept('.') || next.peek().kind != wordToken {
				break
			}
			if method = next.word(next.next()); next.peek().kind != '(' {
				break
			}
			look = next
		}
		change := androidChange{at: look.pos, scope: r.here}
		says := true // Something about the key itself.
		switch {
		case method == "build":
			value.built, says = look.pos, false
		case method == "setKeySize":
			change.method, change.bits = method, androidNumber(look)
		case method == "setAlgorithmParameterSpec":
			change.method = method
			change.bits, change.curve = androidParameters(look)
		case androidOther[method]:
			says = false
		}
		r.arguments(&look)
		method = ""
		switch {
		case !says:
		case fresh && change.bits != 0:
			value.of.bits = change.bits
		case fresh && change.curve != "":
			value.of.curve = change.curve
		case fresh:
			r.change(value.of, change)
		default:
			for _, builder := range builders {
				r.change(builder, change)
			}
		}
	}
	if !look.ends() { // There is more, as in a ? b.build() : c.
		return androidValue{}
	}
	if value.of != nil {
		r.values[at] = value
	}
	return value
}

// androidNumber reads the number in the brackets that come next.
func androidNumber(look sourceCursor) int {
	look.accept('(')
	if value := look.next(); value.kind == wordToken && look.peek().kind == ')' {
		return keySize(look.word(value))
	}
	return 0
}

// androidParameters reads (new ECGenParameterSpec("secp256r1")).
func androidParameters(look sourceCursor) (bits int, curve string) {
	look.accept('(')
	look.acceptWord("new")
	kind := look.next()
	if kind.kind != wordToken {
		return 0, ""
	}
	_, class, _ := look.dotted(kind)
	if !look.accept('(') {
		return 0, ""
	}
	switch value := look.next(); class {
	case "ECGenParameterSpec", "NamedParameterSpec":
		curve, _ = look.literal(value)
	case "RSAKeyGenParameterSpec":
		if value.kind == wordToken {
			bits = keySize(look.word(value))
		}
	}
	if !look.ends() {
		return 0, ""
	}
	return bits, curve
}

// arguments goes past the brackets that come next.
func (r *androidReader) arguments(c *sourceCursor) {
	after := *c
	if token := after.next(); token.kind == '(' {
		c.pos, c.peeked = max(token.end, r.brackets[token.start]), false
	}
}

// always says if what is in a scope has run at a place further down.
func (r *androidReader) always(scope, at int) bool {
	for range androidMost {
		if scope < 0 || r.scopes[scope].start <= at && at <= r.scopes[scope].end {
			return true
		}
		if !r.scopes[scope].runs {
			return false
		}
		scope = r.scopes[scope].above
	}
	return false
}

// possible gives the values that a variable can have at a place.
func (r *androidReader) possible(variable *androidVariable, at int) (list []androidValue) {
	class := r.class(variable)
	var others []androidValue // From other methods, which can run at any time.
	for _, given := range variable.given {
		if class && r.apart(given.scope, at) {
			others = append(others, given.value)
		} else if given.at >= at && (class || r.again(variable.from, at, given.at)) {
			list = append(list, given.value)
		}
	}
	for _, given := range variable.given {
		if given.at >= at || class && r.apart(given.scope, at) {
			continue
		}
		if r.always(given.scope, at) && !(class && given.scope == variable.scope) {
			list = nil
		}
		list = append(list, given.value)
	}
	return append(list, others...)
}

// only gives the value of a variable when there is no other one.
func (r *androidReader) only(variable *androidVariable, at int) androidValue {
	list := r.possible(variable, at)
	for _, value := range list {
		if value != list[0] {
			return androidValue{}
		}
	}
	if len(list) == 0 || len(variable.given) > androidMost {
		return androidValue{}
	}
	return list[0]
}

// androidSize is what is known about a key.
type androidSize struct {
	bits    int
	curve   string
	unclear bool // More than one size or curve is possible.
}

// size gives what the keys have that are made with this value at a place.
func (r *androidReader) sizeOf(value androidValue, at int) androidSize {
	if value.of == nil || len(value.of.changes) > androidMost {
		return androidSize{unclear: true}
	}
	if value.built != 0 {
		at = value.built
	}
	bits, curves := []int{value.of.bits}, []string{value.of.curve}
	change := func(change androidChange, always bool) {
		if change.method != "setAlgorithmParameterSpec" || change.bits != 0 {
			if always && change.method != "" {
				bits = nil
			}
			if bits = append(bits, change.bits); change.bits == 0 {
				bits = append(bits, -1) // Not written out.
			}
		}
		if change.method != "setKeySize" && change.bits == 0 {
			if always && change.method != "" {
				curves = nil
			}
			if curves = append(curves, change.curve); change.curve == "" {
				curves = append(curves, "?")
			}
		}
	}
	apart := func(one androidChange) bool { return value.of.shared && r.apart(one.scope, at) }
	for _, one := range value.of.changes {
		if one.at >= at && !apart(one) && (value.of.shared || r.again(value.of.at, at, one.at)) {
			change(one, false)
		}
	}
	for _, one := range value.of.changes {
		if one.at < at && !apart(one) {
			change(one, r.always(one.scope, at))
		}
	}
	for _, one := range value.of.changes {
		if apart(one) {
			change(one, false)
		}
	}
	size := androidSize{bits: bits[0], curve: curves[0]}
	for _, one := range bits {
		size.unclear = size.unclear || one != bits[0]
	}
	for _, one := range curves {
		size.unclear = size.unclear || one != curves[0]
	}
	return size
}

// lastValue goes to the last statement of an argument that has some, also when
// it is in a block. It gives its first token.
func (c *sourceCursor) lastValue() (first sourceToken) {
	brackets, blocks := 0, 0
	for brackets >= 0 && blocks >= 0 {
		switch c.next().kind {
		case 0:
			return sourceToken{}
		case '(', '[':
			brackets++
			continue
		case ')', ']':
			brackets--
			continue
		case '{':
			blocks++
		case '}':
			blocks--
		case ';':
		default:
			continue
		}
		if next := c.peek(); brackets == 0 && blocks <= 1 && next.kind == wordToken {
			first = next
		}
	}
	c.pos, c.peeked, c.limited = first.end, false, false
	return first
}

// setKey gives the rule of a generator after initialize(spec), when the spec
// is one for the Android Keystore.
func (s *boundSource) setKey(rule sourceRule, use furtherUse) (sourceRule, bool) {
	if s.language != "java" {
		return rule, false
	}
	if !s.keysRead {
		s.androidKeys()
	}
	if s.android == nil {
		return rule, false
	}
	c := s.lookahead(use.arguments)
	c.acceptWord("new")
	token := c.next()
	if token.kind == wordToken && c.word(token) == "var" { // From Kotlin: var it = new Builder(); { it.setKeySize(1024); } it.build()
		token = c.lastValue()
	}
	for steps := 0; token.kind == '(' && steps < 8; steps++ { // (AlgorithmParameterSpec) spec
		if kind := c.next(); kind.kind == wordToken {
			c.dotted(kind)
		}
		if !c.accept(')') {
			return rule, false
		}
		token = c.next()
	}
	if token.kind != wordToken {
		return rule, false
	}
	var size androidSize
	if value, made := s.android.values[token.start]; made {
		size = s.android.sizeOf(value, token.end)
	} else {
		name, short, _ := c.dotted(token)
		ofThis := name == "this."+short
		look := s.android.sourceCursor
		look.pos, look.peeked, look.limited = c.peek().start, false, false
		if look.peek().kind == '(' { // initialize(spec())
			s.android.arguments(&look)
			name = strings.TrimPrefix(name, s.android.outer+".")
			short += "()"
			name += "()"
		}
		variable := s.android.variable(short, token.start, ofThis)
		if name != short && !ofThis || variable == nil {
			return rule, false
		}
		list := s.android.possible(variable, token.start)
		if len(list) == 0 || len(variable.given) > androidMost {
			return rule, false
		}
		for i, value := range list {
			if one := s.android.sizeOf(value, token.start); i == 0 {
				size = one
			} else if one != size {
				size.unclear = true
			}
		}
		size.unclear = size.unclear || !look.ends() || strings.HasSuffix(short, ")") && list[0].built == 0
	}
	if !size.unclear && size.curve == "" && size.bits == 0 {
		return rule, true // It says nothing about the size.
	}
	rule.bits, rule.parameter = 0, ""
	switch {
	case size.unclear:
	case size.curve != "":
		rule, _ = rule.set(size.curve)
	case asymmetric[rule.algorithm] || rule.listed():
		if rule.bits = size.bits; rule.algorithm == "ECC" && size.bits != 0 { // It takes the NIST curve of this size.
			rule, _ = rule.set("secp" + strconv.Itoa(size.bits) + "r1")
		}
	}
	return rule, true
}
