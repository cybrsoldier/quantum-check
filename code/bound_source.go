// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A call is at risk only when this file imports the library it belongs to,
// gives the name no other meaning, and the call itself says which classical
// method it uses. Everything less certain is unknown, and a person looks.

const (
	classicalSignature  = "classical signature in supported source syntax"
	classicalAgreement  = "classical key agreement in supported source syntax"
	classicalEncryption = engine.EncryptionReason
	classicalRSA        = "classical RSA signature or encryption in supported source syntax"
	classicalWithNew    = engine.HybridReason
	classicalKeyLoaded  = "classical key loaded in supported source syntax"
	twoMeanings         = "the file gives this name more than one meaning; confirm which one is used here"
)

// sourceRule is what a call shows.
type sourceRule struct {
	algorithm, parameter, purpose, result, reason string
	bits                                          int
	variant, mode, padding                        string    // When the code says so.
	source                                        string    // The rule file, when it is none of ours.
	unsure                                        bool      // The name can stand for something else in this file.
	wraps                                         bool      // The method is in a call inside of this one, if anywhere.
	holds                                         keyHolder // It holds a key for another call near it, which can name the method.
}

// The names of CycloneDX for the padding of RSA. It has none for PSS.
const (
	paddingPKCS1 = "pkcs1v15"
	paddingOAEP  = "oaep"
	paddingPSS   = "other"
)

func (r sourceRule) padded(padding string) sourceRule {
	r.padding = padding
	return r
}

func atRisk(algorithm, parameter, purpose, reason string) sourceRule {
	return sourceRule{algorithm: algorithm, parameter: parameter, purpose: purpose, result: engine.AtRisk, reason: reason}
}

// listed is the rule for a method of today that is there for a full inventory
// and never counts, such as AES.
func listed(algorithm, purpose string) sourceRule {
	return sourceRule{algorithm: algorithm, purpose: purpose, result: engine.Unknown, reason: engine.InventoryReason}
}

func (r sourceRule) listed() bool { return r.reason == engine.InventoryReason || r.open() }

// open says if a call uses a method that the code does not name.
func (r sourceRule) open() bool {
	return r.reason == engine.KeyReason || r.reason == engine.ChosenReason || r.reason == engine.OtherNameReason
}

// doubted is what a rule still shows when its name can also stand for
// something else, such as a function that the file has itself.
func (r sourceRule) doubted() sourceRule {
	if r.listed() {
		r.unsure = true
	} else {
		r.result, r.reason = engine.Unknown, twoMeanings
	}
	return r
}

// otherName is the same for a name that this version does not know.
func otherName(purpose string) sourceRule {
	return sourceRule{purpose: purpose, result: engine.Unknown, reason: engine.OtherNameReason}
}

// orOtherName gives such an entry when a name was not known.
func orOtherName(rules []sourceRule, purpose string) []sourceRule {
	if len(rules) == 0 {
		return []sourceRule{otherName(purpose)}
	}
	return rules
}

// byKey is the rule for a call whose key says which method it is, as in
// load_pem_private_key(data). It is listed and never counts.
func byKey(purpose string) sourceRule {
	return sourceRule{purpose: purpose, result: engine.Unknown, reason: engine.KeyReason}
}

// readsRevoked is the rule for a call that reads a list of revoked certificates.
// Someone signed it, and there is no key in it.
var readsRevoked = byKey("unknown")

// chosen is the same for a method whose name is not in the call, as in
// Cipher.getInstance(name).
func chosen(purpose string) sourceRule {
	return sourceRule{purpose: purpose, result: engine.Unknown, reason: engine.ChosenReason}
}

// curveNamed is the rule for a curve that is only named, as in
// curve = ec.SECP256R1().
func curveNamed(parameter string, bits int) sourceRule {
	return sourceRule{algorithm: "ECC", parameter: parameter, bits: bits, purpose: "unknown", result: engine.Unknown, reason: engine.NamedReason}
}

func (r sourceRule) observation(language string, line int) engine.Observation {
	kind := "INFERRED"
	if r.listed() {
		kind = engine.Inventory
	}
	confidence := "INFERRED"
	if r.reason == engine.NamedReason {
		kind, confidence = engine.Named, "POSSIBLE"
	}
	if r.unsure {
		r.reason = twoMeanings
	}
	return engine.Observation{
		Source: language + "_source", Kind: kind, Confidence: confidence, Purpose: r.purpose,
		Algorithm: r.algorithm, Parameter: r.parameter, Bits: r.bits, Line: line, Result: r.result, Reason: r.reason,
		Variant: r.variant, Mode: r.mode, Padding: r.padding, RuleSource: r.source,
	}
}

type sourceCall struct {
	start, arguments int
	begin            int // Where the whole name starts.
	name             string
	after            byte   // A { or a : after the brackets of a script, as in a declaration.
	generic          string // The first type argument in Rust, as in Hmac::<Sha1>::new.
	bare             bool   // new RSACng { ... } in C#, without brackets for arguments.
	inText           bool   // It is in f"{...}" or `${...}`, where the names of methods are not read apart.
}

// notBound starts the name of a call on a value, such as keys().rsa.generate().
const notBound = "?."

type boundSource struct {
	sourceCursor
	names      map[string][]string // What an imported name stands for, in a library we know.
	wildcards  []string            // Libraries we know that are imported as a whole.
	hidden     map[string]bool     // Names above that the file also uses for something else.
	parts      map[string]bool     // Names above from a line such as const { md } = forge.
	constants  map[string]javaConstant
	function   struct{ start, at int } // Where the function of the last call starts, in C.
	callAt     int                     // Where the call that is judged starts.
	blockEnds  []int                   // By brace: where the block that holds the text after it ends.
	wanted     map[string]bool         // Last words of the calls to look at.
	more       *languageRules          // From rule files.
	calls      []sourceCall
	started    bool // There was something before this import.
	again      bool // So what came before has to be read once more.
	read       uint
	headers    map[string]bool // In C, the libraries that the file includes.
	cpp        []cppUse        // The objects of libraries for C++ that the file makes.
	device     int             // In C, 2 when the file has the names of PKCS #11, and 1 when not.
	ownHeaders []string        // In C, what else it includes.
	brought    map[string]bool // The libraries that these bring. It is nil until it is asked for.
	php        phpState
	sol        solidityState
	web3       bool            // The file imports the package web3.
	opened     bool            // The mask has places in a text open, see callsInText.
	inTexts    int             // How many texts are around the code that is read there.
	mails      bool            // In Python, a library is imported that has starttls.
	secures    bool            // In Python, ssl or pyOpenSSL is imported.
	cookies    bool            // In Python, Tornado or Django is imported. Both sign cookies.
	contexts   map[string]bool // In Python, the names that get a context for TLS here, see tlsContexts.
	tokens     bool            // In a script, NestJS or Fastify gives an object for tokens.
	signal     bool            // In Java, something of libsignal is imported.
	declared   map[string]bool // Names of csharpNamedAlone, javaOwnNames or javaFunction that the file has a method for.
	modules    map[string]bool // In Rust, the modules that the file declares.

	onlyMore     bool            // In JavaScript, only the calls that its own reader leaves out.
	certificates bool            // In C#, the file uses the certificates of .NET.
	collections  map[string]bool // In C#, the names that hold several certificates. Nil until they are looked for.
	protects     bool            // In C#, the file sets the method of data protection.

	assigned []assignment // Names that get a value, and calls on names, for further.
	typed    []typedName
	bare     []bareWord
	uses     []furtherUse
	braces   []int

	fieldUses []furtherUse // self.key.sign(data) and this.key.sign(data)
	withValue int          // In Python, where the value after with starts, or the next one after a comma.
	withDepth int
	cuts      []casePlace
	straight  map[int]bool            // The { of the blocks that always run, as after try.
	elseIfs   map[int]bool            // Where the branches of else if (...) start.
	lists     map[int][]parameterList // By how many brackets are around it.
	lines     []int                   // In Python, where a line starts that goes on with no bracket of the one before.

	keysRead bool            // The next one was looked for.
	android  *androidReader  // What the file says about keys in the Android Keystore.
	randoms  map[string]bool // In Java and C#, the names for random numbers. Nil until they are looked for.

	open   []openBracket // In C, PHP and Solidity, the brackets that are open at this place.
	closes map[int]int   // Where the brackets in the arguments of a call end.
}

// More libraries than this under one name are too many to tell.
const sameName = 4

// longestName is longer than every library and every call in the rules, so of
// a longer name the start is enough: it is none of them. This keeps a file
// with one very long name, used many times, as quick as any other.
const longestName = 200

func shortened(name string) string {
	if len(name) > longestName {
		return name[:longestName]
	}
	return name
}

// within gives the whole name of something in a module.
func within(module, name string) string {
	if len(module) >= longestName {
		return shortened(module)
	}
	return module + "." + name
}

// bind keeps an imported name when it belongs to a library we know. Any other
// import gives the name another meaning.
func (s *boundSource) bind(name, path string) {
	if module := strings.TrimPrefix(path, "module:"); module == "web3" || strings.HasPrefix(module, "web3.") {
		s.web3 = true
	} else if strings.HasPrefix(module, "@nestjs/jwt") || strings.HasPrefix(module, "@fastify/jwt") || module == "fastify-jwt" {
		s.tokens = true
	}
	s.cookies = s.cookies || s.language == "python" && (path == "tornado" || strings.HasPrefix(path, "tornado.") || strings.HasPrefix(path, "django."))
	if !s.library(path) {
		s.hide(name)
		s.started = true
		return
	}
	path = shortened(path)
	for _, known := range s.names[name] {
		if known == path {
			return
		}
	}
	if len(s.names[name]) == sameName {
		s.hide(name)
		return
	}
	s.names[name] = append(s.names[name], path)
	s.again = s.again || s.started
	s.mails = s.mails || s.language == "python" && (strings.HasPrefix(path, "smtplib") || strings.HasPrefix(path, "imaplib"))
	s.secures = s.secures || s.language == "python" && (path == "ssl" || strings.HasPrefix(path, "ssl.") || path == "OpenSSL" || strings.HasPrefix(path, "OpenSSL."))
	s.signal = s.signal || signalLibrary(path)
}

// bindAll keeps a module that is imported as a whole. In Rust only one that
// holds a call in the rules matters, so the list stays short.
func (s *boundSource) bindAll(module string) {
	if !s.library(module) || s.language == "rust" && !rustModules[module] && !s.more.modules[module] {
		return
	}
	for _, known := range s.wildcards {
		if known == module {
			return
		}
	}
	s.wildcards = append(s.wildcards, module)
	s.again = s.again || s.started
	s.signal = s.signal || signalLibrary(module+".")
}

func (s *boundSource) library(path string) bool {
	if s.more.modules[path] || s.more.calls[path].source != "" {
		return true
	}
	switch s.language {
	case "python":
		return pythonModules[path] || strings.HasPrefix(path, ownModule)
	case "java":
		return javaLibrary(path)
	case "csharp":
		return csharpLibrary(path)
	case "rust":
		return rustLibrary(path)
	default:
		method, named := strings.CutPrefix(path, "crypto.")
		return path == "crypto" || named && nodeCalls[method] || scriptLibrary(path) || scriptKnown(path) || strings.HasPrefix(path, nobleName) || strings.HasPrefix(path, nobleModule)
	}
}

func (s *boundSource) hide(name string) {
	if s.imported(name) || s.language == "typescript" && cryptoGlobals[name] {
		s.hidden[name] = true
	}
}

// imported says if a name can come from a library we know.
func (s *boundSource) imported(name string) bool {
	return len(s.names[name]) != 0 || len(s.wildcards) != 0 && (s.wanted[name] || s.more.wanted[name])
}

// meanings follows the names that a file declares.
type meanings interface {
	see(s *boundSource, token sourceToken, at place)
}

// A casePlace is where a case of a switch starts.
type casePlace struct {
	start int
	arrow int  // Where the arrow of case 1 -> ends, or 0. Such a case never goes on into the next one.
	other bool // default
}

type place struct {
	word, last string // This word and the word right before it.
	previous   byte
	alone      bool // Nothing is called on the word, and it is no part of a longer name.
	bare       bool // It is alone and an imported name.
	arrow      bool // It comes after -> or =>.
	depth      int
}

// collect reads the source once. It keeps the imports, the names that get
// another meaning and the calls to judge.
func (s *boundSource) collect() {
	switch s.language {
	case "c":
		s.collectC()
		return
	case "php":
		s.collectPHP()
		return
	case "solidity":
		s.collectSolidity()
		return
	}
	s.calls, s.hidden, s.started = nil, map[string]bool{}, false
	s.assigned, s.typed, s.bare, s.uses, s.braces, s.blockEnds = nil, nil, nil, nil, nil, nil
	s.fieldUses, s.withValue, s.lines, s.cuts, s.straight = nil, 0, nil, nil, nil
	s.contexts = nil
	s.lists = map[int][]parameterList{}
	s.elseIfs = map[int]bool{}
	always := -1   // How many brackets are open around using (...) and the like.
	label := false // In case 1: or case 1 ->
	elseIf := -1   // How many brackets are open in the condition of else if (...), 0 right after it, and -2 before it.
	var file meanings = &javaNames{}
	switch s.language {
	case "python":
		file = &pythonNames{first: true}
	case "typescript":
		file = &scriptNames{}
	case "csharp":
		file = &csharpNames{}
	case "rust":
		file = &rustNames{}
	}
	before, previous := sourceToken{}, sourceToken{kind: lineToken}
	last := ""
	for {
		token := s.next()
		at := place{previous: previous.kind, last: last, depth: s.depth}
		if elseIf == 0 {
			s.elseIfs[token.start], elseIf = true, -1
		}
		if token.kind != wordToken {
			switch token.kind {
			case '(':
				if always < 0 && alwaysRuns[last] {
					always = s.depth
				}
				if elseIf == -2 {
					elseIf = s.depth
				}
			case ')':
				if s.depth == elseIf-1 {
					elseIf = 0
				}
			case '{':
				if strings.IndexByte(";{}:", previous.kind) >= 0 || label || alwaysRuns[last] || previous.kind == ')' && always == s.depth {
					if s.straight == nil {
						s.straight = map[int]bool{}
					}
					s.straight[token.start] = true
				}
				always, label = -1, false
				s.braces = append(s.braces, token.start)
			case '}':
				s.braces = append(s.braces, token.start)
			case ':':
				label = false
			case '>':
				if one := len(s.cuts) - 1; label && previous.kind == '-' && previous.end == token.start && s.cuts[one].arrow == 0 {
					s.cuts[one].arrow = token.end // case 1 -> ...
				}
			case ';':
				label = false
				if s.depth < always {
					always = -1 // It had no block.
				}
			}
			if token.kind == lineToken {
				s.lines = append(s.lines, token.end)
			}
			if token.kind == stringToken {
				s.callsInText(token, previous)
			}
			if s.withValue != 0 && (token.kind == '(' && last == "with" || token.kind == ',' && s.depth == s.withDepth) {
				s.withValue, s.withDepth = token.end, s.depth // with make() as a, make() as b:
			}
			file.see(s, token, at)
			if token.kind == 0 {
				return
			}
			before, previous, last = previous, token, ""
			continue
		}
		at.word = s.word(token)
		// In Rust, a word after :: is part of a path, and one after a dot is not.
		attribute := previous.kind == '.' && before.kind != '.' && (s.language != "rust" || previous.end-previous.start == 1)
		if !attribute && s.statement(at.word, last, previous) {
			before, previous, last = sourceToken{}, sourceToken{kind: ';'}, ""
			continue
		}
		s.started = true
		if (at.word == "case" || at.word == "default") && strings.IndexByte(";:{}", previous.kind) >= 0 && s.language != "python" && s.language != "rust" {
			if next := s.peek().kind; at.word == "case" || next == ':' || next == '-' {
				s.cuts = append(s.cuts, casePlace{start: token.start, other: at.word == "default"})
				label = true
			}
		}
		if s.language == "python" && (previous.kind == lineToken || last == "async") {
			if s.withValue = 0; at.word == "with" {
				s.withValue, s.withDepth = token.end, s.depth
			}
		}
		if at.word == "require" && !attribute && s.language == "typescript" {
			if method, name, found := s.requiredCall(); found {
				s.calls = append(s.calls, sourceCall{start: method.start, arguments: s.peek().end, name: name})
				before, previous, last = sourceToken{}, method, s.word(method)
				continue
			}
		}
		if (at.word == "promisify" || at.word == "util") && !attribute && s.language == "typescript" {
			if method, name, found := s.promisedAt(at.word); found {
				s.calls = append(s.calls, sourceCall{start: method.start, arguments: s.peek().end, name: name})
				before, previous, last = sourceToken{}, method, s.word(method)
				continue
			}
		}
		var name, end, generic string
		var owner int
		if s.language == "rust" {
			name, end, owner, generic = s.rustNamed(token, previous)
		} else {
			name, end, owner = s.dotted(token)
		}
		arguments, called := s.peek().end, s.peek().kind == '('
		if s.language == "csharp" && !called && (s.wanted[end] || name == end && csharpNamedAlone[end].reason != "") && s.peek().kind == '<' {
			if start, found := s.afterTypes(); found {
				arguments, called = start, true // JWT.Decode<Claims>(token)
			}
		}
		bare := s.language == "csharp" && last == "new" && !attribute && s.peek().kind == '{'
		called = called || bare // new RSACng { KeySize = 2048 }
		at.alone = !attribute && !called && name == at.word
		at.bare = at.alone && s.imported(name)
		at.arrow = previous.kind == '>' && previous.start > 0 && strings.IndexByte("-=", s.text[previous.start-1]) >= 0
		if !attribute && !called && name == at.word && (s.language == "csharp" || s.language == "java") {
			s.noteTyped(name)
		}
		switch first, verb, dotted := strings.Cut(name, "."); {
		case !attribute && name == at.word && s.peek().kind != '.':
			s.noteAssignment(name, token.start, previous)
			if last == "as" && s.withValue != 0 {
				s.assigned = append(s.assigned, assignment{name, token.start, s.withValue, true, false}) // with make() as key:
			}
		case !attribute && dotted:
			s.noteMember(first, verb, token.start, called)
		case called && attribute && !dotted:
			if receiver, start := s.receiver(previous.start); receiver != "" {
				s.noteUse(receiver, name, start)
			}
		}
		if attribute {
			at.word = ""
		}
		if called && s.judged(name, at.word, end, attribute, last) {
			if attribute {
				name = notBound + name
			}
			s.calls = append(s.calls, sourceCall{start: owner, arguments: arguments, name: name, generic: generic, begin: token.start, bare: bare})
		}
		file.see(s, token, at)
		if at.word == "if" && last == "else" && s.language != "python" && s.language != "rust" {
			elseIf = -2
		}
		before, previous, last = previous, token, end
		if at.word == "const" && at.last == "as" {
			last = "" // A type: {} as const.
		}
	}
}

// judged says if a call can be one to look at.
func (s *boundSource) judged(name, first, end string, attribute bool, last string) bool {
	if _, known := csharpCertificateKeys[end]; known && s.certificates && (attribute || name != end) {
		return true
	}
	if _, known := s.accountCall(name, end); known || s.namedAlone(name, end, attribute, last) || !attribute && s.isGlobal(name, end) {
		return true
	}
	if name == end {
		if s.language == "java" && !attribute && last != "new" && startsCall(last) && s.javaFunction(name) {
			return true
		}
		// In C# a bare name is a class, as in new RSACng().
		return !attribute && last != "def" && last != "function" && last != "class" && last != "fn" && s.imported(name) &&
			(s.language != "csharp" && !(s.language == "java" && s.wanted[name]) || last == "new")
	}
	if bound := s.names[first]; nobleCalls[end] && len(bound) != 0 && strings.HasPrefix(bound[0], "noble") {
		return true
	}
	if !s.wanted[end] {
		return !attribute && s.more.wanted[end] && slices.ContainsFunc(s.resolve(name), func(path string) bool { return s.more.calls[path].source != "" })
	}
	whole := first == "java" || first == "javax" || s.language == "csharp" && csharpRoots[first] || s.language == "java" && javaRoots[first] ||
		s.language == "rust" && rustLibrary(name) || s.more.roots[first]
	return !attribute && (len(s.names[first]) != 0 || len(s.wildcards) != 0 || whole) ||
		cueOwners[s.language][plainOwner(name)]
}

// alwaysRuns are the words before a block that runs in every case.
var alwaysRuns = wordSet("try finally do using lock synchronized fixed unsafe checked unchecked")

// statement reads an import or a constant, and says if it did.
func (s *boundSource) statement(word, last string, previous sourceToken) bool {
	starts := strings.IndexByte(";:{}", previous.kind) >= 0 || previous.kind == lineToken
	switch s.language {
	case "python":
		return starts && s.pythonImport(word)
	case "java":
		if starts && word == "import" {
			return s.javaImport()
		}
		s.javaConstant(word, last)
		return false
	case "csharp":
		if starts && word == "global" && s.acceptWord("using") || starts && word == "using" {
			return s.csharpUsing()
		}
		return false
	case "rust":
		// After pub, pub(crate) or an attribute such as #[cfg(test)].
		starts = starts || last == "pub" || previous.kind == ')' || previous.kind == ']'
		switch {
		case starts && word == "use":
			return s.rustUse()
		case starts && word == "extern":
			return s.rustExtern()
		case starts && word == "type":
			s.rustAlias()
		}
		return false
	default:
		return word == "import" && s.scriptImport() || (word == "const" && last != "as" || word == "var" || word == "let") && s.scriptConstant()
	}
}

// resolve gives every library name that a call can stand for.
func (s *boundSource) resolve(name string) []string {
	first, rest, long := strings.Cut(name, ".")
	if strings.HasPrefix(name, notBound) {
		return nil
	}
	var list []string
	if bound := s.names[first]; len(bound) != 0 {
		for _, path := range bound {
			if long {
				path += "." + rest
			}
			if s.language == "python" && strings.HasPrefix(path, ownModule) {
				list = append(list, s.inOwnModule(path)...)
				continue
			}
			list = append(list, path)
		}
		return list
	}
	for _, module := range s.wildcards {
		list = append(list, module+"."+name)
	}
	if (s.language == "java" || s.language == "csharp" || s.language == "rust" && rustCrates[first] || s.more.roots[first]) && long {
		list = append(list, name)
	}
	return list
}

func (s *boundSource) known(path string) bool {
	if s.more.calls[path].source != "" {
		return true
	}
	switch s.language {
	case "python":
		_, known := pythonCalls[path]
		return known
	case "java":
		return javaKnown(path)
	case "csharp":
		_, found := csharpCalls[path]
		return found
	case "rust":
		_, found := rustCalls[path]
		return found
	default:
		method, found := strings.CutPrefix(path, "crypto.")
		return found && nodeCalls[method] || scriptKnown(path) || strings.HasPrefix(path, nobleName) || strings.HasPrefix(path, nobleModule)
	}
}

// judge gives what the call shows. It is unknown when the name can also stand
// for something else.
func (s *boundSource) judge(call sourceCall) []sourceRule {
	switch s.language {
	case "c":
		return s.cRules(call)
	case "php":
		return s.phpRules(call)
	case "solidity":
		return s.solidityRules(call)
	}
	s.callAt = call.begin
	if s.language == "rust" && !startsSmall(call.name[1+strings.LastIndexByte(call.name, '.'):]) && s.isPattern(call) {
		return nil
	}
	if s.wrapsAgain(call) {
		return nil
	}
	if rule, known := s.certificateKey(call); known {
		return []sourceRule{rule}
	}
	if rule, known := s.accountCall(call.name, call.name[1+strings.LastIndexByte(call.name, '.'):]); known {
		return []sourceRule{rule}
	}
	if rules, known := s.aloneRules(call); known {
		return rules
	}
	if rules, known := s.globalRules(call); known {
		return rules
	}
	first, _, _ := strings.Cut(call.name, ".")
	doubt := s.hidden[first]
	if doubt && s.parts[first] {
		// A name such as box, from const { box } = nacl in one function, is
		// often a parameter or a variable of its own in another one.
		return nil
	}
	var arguments []sourceArgument
	var result []sourceRule
	for _, path := range s.resolve(call.name) {
		if !s.known(path) {
			doubt = doubt || len(s.names[first]) != 0
			continue
		}
		if arguments == nil && strings.HasSuffix(call.name, "."+typeMention) {
			arguments = []sourceArgument{} // A type alias has no arguments.
		}
		if arguments == nil && call.bare {
			arguments = []sourceArgument{}
		}
		if arguments == nil {
			arguments = s.callArguments(call.arguments, s.language == "python" || s.language == "rust")
			if declaration(call, arguments) {
				return nil
			}
		}
		var rules []sourceRule
		more := s.more.calls[path]
		switch {
		case more.source != "" && s.onlyMore:
			return nil // The rules of files have a pass of their own.
		case more.source != "":
			rules = []sourceRule{more}
		case s.language == "python":
			if plainOwner(call.name) == "hashlib" && (foundByName[path] || path == "hashlib.new" && len(arguments) != 0 && algorithmName(arguments[0].text) != "") {
				continue
			}
			named := false
			if rules, named = s.pythonNamed(path, call, arguments); !named {
				rules = pythonRules(path, arguments)
			}
			if len(rules) == 1 && rules[0].algorithm == "AES" && strings.HasPrefix(path, pythonPrimitives+"ciphers.algorithms.") {
				rules[0].mode = s.modeAfter(call)
			}
		case s.language == "java":
			rules = s.javaCall(path, call, arguments)
		case s.language == "csharp":
			rules = s.csharpRules(path, call, arguments)
			if len(arguments) == 0 && len(rules) == 1 && rules[0].purpose == "key_generation" && s.filled(call) {
				rules[0] = rules[0].loaded()
			}
		case s.language == "rust":
			if crate, _, _ := strings.Cut(path, "."); s.hidden[first] && crate == first && rustOnlyListed[crate] {
				continue // The module des of the project, and not the crate.
			}
			if shown, more := s.rustKeyRead(path, call); more {
				if len(shown) == 0 {
					return nil
				}
				rules = shown
				break
			}
			rules = s.rustRules(path, call, arguments)
		default:
			if !strings.HasPrefix(path, "module:") && !(strings.HasPrefix(path, "crypto.") && !nodeCalls[path[len("crypto."):]]) {
				rules = s.scriptRules(path, call, arguments)
			}
			if s.onlyMore && len(rules) != 0 {
				return nil
			}
			if len(rules) == 0 {
				rules = s.scriptMore(path, call, arguments)
			}
		}
		switch {
		case len(result) == 0:
			result = rules
		case len(rules) != 0 && result[0].algorithm != rules[0].algorithm:
			result, doubt = append(result, rules...), true
		}
	}
	if doubt {
		// A curve that is only named says nothing when the name can be another.
		result = slices.DeleteFunc(slices.Clone(result), func(rule sourceRule) bool { return rule.reason == engine.NamedReason })
		for i := range result {
			result[i] = result[i].doubted()
		}
	}
	return result
}

// declaration says if the file defines a function of this name here, instead
// of calling it: hash(data: string): string or hash(data) { ... }.
func declaration(call sourceCall, arguments []sourceArgument) bool {
	return call.after != 0 && (len(arguments) == 0 || !arguments[0].quoted) || len(arguments) != 0 && arguments[0].typed
}

// notForSecurity is the reason for a hash that Python is told is not used
// for security, such as a checksum: hashlib.md5(data, usedforsecurity=False).
// The finding is listed but does not count, as if it were marked in a comment.
const notForSecurity = "marked usedforsecurity=False in the code, so it is not used for security"

// notForSecurity says if a hashlib call says that it is not for security.
func (s *boundSource) notForSecurity(call sourceCall) bool {
	if plainOwner(call.name) != "hashlib" && !slices.ContainsFunc(s.resolve(call.name), func(path string) bool { return strings.HasPrefix(path, "hashlib.") }) {
		return false
	}
	text, plain := argument(s.callArguments(call.arguments, true), "usedforsecurity", -1)
	return plain && text == "False"
}

// cueOwners are the names that a match by text alone looks for.
var cueOwners = map[string]map[string]bool{
	"python":     wordSet("hashlib rsa ec"),
	"java":       wordSet("MessageDigest KeyPairGenerator Signature Cipher Mac SSLContext"),
	"typescript": wordSet("crypto nodeCrypto"),
	"csharp":     wordSet("RSA ECDsa ECDiffieHellman DSA MD5 SHA1"),
	"rust":       wordSet("Rsa RsaPrivateKey Md5 Sha1"),
}

// csharpCues are the methods of a class found by its name alone.
var csharpCues = map[string]string{"RSA": "RSA", "ECDsa": "ECC", "ECDiffieHellman": "ECC", "DSA": "DSA", "MD5": "MD5", "SHA1": "SHA-1"}

// plainOwner is the word before the last one. It starts after a sign or a
// letter outside a to z, as in $crypto.
func plainOwner(name string) string {
	end := strings.LastIndexByte(name, '.')
	if end < 0 {
		return ""
	}
	start := end
	for start > 0 && name[start-1] != '.' && name[start-1] != '$' && name[start-1] < 0x80 {
		start--
	}
	return name[start:end]
}

// cue keeps the matches by text, without knowing what a name stands for. It
// also gives the text, which can say more, as in AES/GCM/NoPadding.
func (s *boundSource) cue(call sourceCall) (algorithm, text string) {
	switch s.language {
	case "c":
		return s.cCue(call), ""
	case "solidity":
		return s.solidityCue(call), ""
	}
	owner := plainOwner(call.name)
	if !cueOwners[s.language][owner] {
		return "", ""
	}
	method := call.name[1+strings.LastIndexByte(call.name, '.'):]
	switch {
	case s.language == "csharp":
		if (method == "Create" || method == "HashData") && !s.hidden[owner] { // Not class RSA { } in this file.
			return csharpCues[owner], ""
		}
		return "", ""
	case s.language == "rust":
		if s.hidden[owner] {
			return "", "" // struct Rsa; in this file.
		}
		return rustCues[owner+"."+method], ""
	case owner == "hashlib" && method != "new":
		return algorithmName(method), ""
	case owner == "rsa" || owner == "ec":
		if method == "generate_private_key" {
			return "asymmetric key", ""
		}
		return "", ""
	case s.language == "typescript" && method != "createHash" && method != "generateKeyPair" && method != "generateKeyPairSync":
		return "", ""
	}
	c := s.lookahead(call.arguments)
	text, _ = c.literal(c.next())
	s.read += uint(argumentBytes - c.left)
	return algorithmName(text), text
}

var wantedCalls = map[string]map[string]bool{
	"python":     wordSet("md5 sha1 sha256 sha512 new generate_private_key"),
	"java":       wordSet("getInstance newInstance"),
	"typescript": maps.Clone(nodeCalls),
}

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(words) {
		set[word] = true
	}
	return set
}

// lexicalSource finds cues only. boundedSource also judges calls to imported
// libraries.
func lexicalSource(ctx context.Context, language string) func([]byte, int) ([]engine.Observation, bool, string) {
	return tokenSource(ctx, language, false)
}

func boundedSource(ctx context.Context, language string) func([]byte, int) ([]engine.Observation, bool, string) {
	return tokenSource(ctx, language, true)
}

func tokenSource(ctx context.Context, language string, bound bool) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		measured := sourceWork(ctx)
		masked, starts := sourceMask(ctx, content, language)
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		syntax := language
		if syntax == "javascript" {
			syntax = "typescript"
		}
		first := 0
		if bytes.HasPrefix(masked, []byte("\xef\xbb\xbf")) {
			first = 3 // A mark that some editors put before the first word.
		}
		source := boundSource{
			sourceCursor: sourceCursor{text: masked, code: starts, language: syntax, optional: bound && syntax == "typescript",
				pos: first, work: &parseWork{ctx: ctx}, long: map[int]int{}},
			names: map[string][]string{}, constants: map[string]javaConstant{}, headers: map[string]bool{}, wanted: wantedCalls[syntax],
			more: rulesFor(ctx, syntax),
		}
		source.onlyMore = ctx.Value(onlyMoreKey{}) != nil
		source.collect()
		source.read += uint(len(masked))
		if source.again {
			source.pos, source.depth, source.peeked = first, 0, false
			source.collect()
			source.read += uint(len(masked))
		}
		breaks := sourceLineBreaks(ctx, content)
		var found, inventory []engine.Observation
		var loose looseCalls
		add := func(item engine.Observation) bool {
			if item.Kind == engine.Inventory || item.Kind == engine.Named {
				if len(inventory) <= limit { // One more than there is room for shows that some are left out.
					inventory = append(inventory, item) // It takes no room from the findings.
				}
				return true
			}
			if len(found) == limit {
				return false
			}
			found = append(found, item)
			return true
		}
		finish := func(overflow bool, gap string) ([]engine.Observation, bool, string) {
			if bound && usesNewAgreement(found) {
				if syntax == "rust" {
					besideInRust(ctx, content, found)
				} else {
					besideNewMethod(found)
				}
			}
			return append(found, inventory...), overflow, gap
		}
		made := map[int]sourceRule{}
		places := map[int]int{} // In found, by where the call starts.
		for _, call := range source.calls {
			if ctx.Err() != nil {
				break
			}
			line := 1 + sort.SearchInts(breaks, call.start)
			var rules []sourceRule
			if bound {
				rules = source.judge(call)
			}
			if i := slices.IndexFunc(rules, func(rule sourceRule) bool {
				return !rule.listed() && rule.reason != engine.NamedReason && (rule.algorithm != "" || rule.purpose != "unknown" && rule.purpose != "") && rule.result != ""
			}); i >= 0 {
				made[call.begin] = rules[i]
			} else if i := slices.IndexFunc(rules, sourceRule.follows); i >= 0 && rules[i].reason != engine.NamedReason {
				made[call.begin] = rules[i]
			}
			for _, rule := range rules {
				if rule.open() || rule.wraps || rule.reason == engine.NamedReason {
					loose.add(&source, call, rule, line, limit)
					continue // What stands around it can say more.
				}
				for _, around := range loose.inside(call, rule) {
					if _, known := made[around]; !known && rule.follows() {
						made[around] = rule // Cipher(algorithms.AES(key), mode) works with AES.
					}
				}
				item := rule.observation(language, line)
				if language == "python" && !rule.listed() && rule.purpose == "unknown" && source.notForSecurity(call) {
					item.Ignored, item.IgnoredBy, item.IgnoreReason = true, "code", notForSecurity
				}
				if item.Kind != engine.Inventory && item.Algorithm == made[call.begin].algorithm {
					places[call.begin] = len(found)
				}
				if !add(item) {
					return finish(true, "")
				}
			}
			if len(rules) != 0 || source.onlyMore {
				continue
			}
			if algorithm, text := source.cue(call); algorithm != "" {
				item := sourceName(language, algorithm, text, line)
				item.Mode, item.Padding = javaCipher(text)
				if item.Kind == engine.Inventory {
					rule := listed(item.Algorithm, item.Purpose)
					rule.parameter, rule.bits, rule.variant, rule.mode, rule.padding = item.Parameter, item.Bits, item.Variant, item.Mode, item.Padding
					made[call.begin] = rule
				}
				named := sourceRule{algorithm: item.Algorithm, purpose: item.Purpose}
				if strings.Contains(strings.ToUpper(text), "WITH") { // SHA256withRSA
					named.purpose = "signature"
				}
				loose.inside(call, named) // new CipherInputStream(in, Cipher.getInstance("AES/GCM/NoPadding"))
				if language == "python" && item.Kind != engine.Inventory && source.notForSecurity(call) {
					item.Ignored, item.IgnoredBy, item.IgnoreReason = true, "code", notForSecurity
				}
				if !add(item) {
					return finish(true, "")
				}
			}
		}
		var held []looseCall
		for _, one := range loose.items {
			if one.rule.holds != 0 && !one.inside {
				held = append(held, one)
				continue
			}
			if !one.inside && !add(one.rule.observation(language, one.line)) {
				return finish(true, "")
			}
		}
		if loose.full {
			return finish(true, "")
		}
		refine := func(start int, rule sourceRule) bool {
			at, known := places[start]
			if !known || found[at].Algorithm != rule.algorithm || found[at].Bits != 0 || found[at].Parameter != "" {
				return false
			}
			found[at].Bits, found[at].Parameter = rule.bits, rule.parameter
			return true
		}
		entries := map[lineEntry]bool{}
		for _, item := range inventory {
			entries[sameEntry(item)] = true
		}
		later := source.further(made, breaks, refine)
		counted := map[lineEntry]bool{}
		for _, item := range found {
			counted[countingEntry(item)] = true
		}
		for _, use := range later {
			if ctx.Err() != nil {
				break
			}
			item := use.rule.observation(language, 1+sort.SearchInts(breaks, use.start))
			if item.Kind == engine.Inventory {
				if same := sameEntry(item); !entries[same] {
					entries[same] = true
					add(item)
				}
				continue
			}
			if entry := countingEntry(item); !counted[entry] {
				if counted[entry] = true; !add(item) {
					return finish(true, "")
				}
			}
		}
		if len(held) != 0 {
			for _, one := range source.aloneOnly(held, slices.Concat(found, inventory), breaks) {
				if !add(one.rule.observation(language, one.line)) {
					return finish(true, "")
				}
			}
		}
		if measured != nil {
			measured.searches += source.read
		}
		if ctx.Err() != nil {
			return finish(false, sourceDeadlineGap)
		}
		return finish(false, "")
	}
}
