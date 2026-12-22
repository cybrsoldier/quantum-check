// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Rule files describe calls of libraries that Quantum Check does not know.
// They are data: names of calls and what each one shows. They have no patterns
// and no program code, they cannot change a built-in rule, and they cannot
// call anything safe.

// RuleFormat is the version of the format that this program reads.
const RuleFormat = 1

// A RuleFile is one file as it is written, see docs/rules.md.
type RuleFile struct {
	Format int    `json:"format"`
	Name   string `json:"name"`
	Rules  []Rule `json:"rules"`
}

type Rule struct {
	Language string   `json:"language"`
	Library  string   `json:"library"`
	Calls    []string `json:"calls"`
	Method   string   `json:"method"`
	Purpose  string   `json:"purpose"`
	Result   string   `json:"result"`
	Bits     int      `json:"bits,omitempty"`
	Finds    []string `json:"finds"`
	Ignores  []string `json:"ignores"`
}

// Rules are the rules of all files of one check. Nothing changes them after
// they are made, so several checks can share them.
type Rules struct{ languages map[string]*languageRules }

type languageRules struct {
	calls   map[string]sourceRule
	modules map[string]bool // Every library and class on the way to a call.
	roots   map[string]bool // First words that stand for a library without an import.
	wanted  map[string]bool // Last words of the calls.
}

var noRules = &languageRules{}

// A ruleLanguage says how a file of one language is read for its rules. A
// language needs an entry here and a reader that asks rulesFor.
type ruleLanguage struct {
	syntax string // The reader that it shares.
	// builtIn says if a call has a rule in this program that a file cannot
	// change. A file can say more about a call of the inventory lists, such as
	// AES or a hash, because those rules say little.
	builtIn func(call string) bool
	// key is how the reader writes a name of the library.
	key func(library, call string) string
	// first says if a library can be used by its first word, without an import.
	first bool
	// whole says that an import can name any part of the library, as in
	// import acme for acme.keys.new.
	whole bool
}

func asWritten(_, call string) string { return call }

var ruleLanguages = func() map[string]ruleLanguage {
	script := ruleLanguage{syntax: "typescript",
		builtIn: func(call string) bool {
			method, node := strings.CutPrefix(call, "crypto.")
			return node && nodeCalls[method] || scriptMade[scriptPath(call)].result == engine.AtRisk || strings.HasPrefix(call, "module:@noble/post-quantum")
		},
		key: func(library, call string) string {
			if isNodeCrypto(library) {
				return "crypto" + call[len(library):]
			}
			return "module:" + call
		}}
	// A finding that counts as a risk stays one, whatever a file says.
	counts := func(rule sourceRule) bool {
		return rule.result == engine.AtRisk || rule.reason == newMethodNamed || rule.reason == statefulNamed
	}
	return map[string]ruleLanguage{
		"python": {syntax: "python", key: asWritten, whole: true, builtIn: func(call string) bool { return pythonJudged[call] || counts(pythonCalls[call]) }},
		"java": {syntax: "java", key: asWritten, first: true, builtIn: func(call string) bool {
			owner, found := strings.CutSuffix(call, ".getInstance")
			return found && javaClasses[owner] || counts(javaMade[call])
		}},
		"csharp": {syntax: "csharp", key: asWritten, first: true, builtIn: func(call string) bool { return csharpJudged[call] || counts(csharpCalls[call]) }},
		"rust": {syntax: "rust", first: true, whole: true, builtIn: func(call string) bool { _, known := rustCalls[call]; return known },
			key: func(_, call string) string { return strings.ReplaceAll(call, "::", ".") }},
		"go": {syntax: "go", key: asWritten, builtIn: func(call string) bool {
			_, known := goCalls[call]
			end := strings.LastIndexByte(call, '.')
			if end > 0 && goCrypto[call[:end]] != "" && ofToday[goCrypto[call[:end]]] == "" {
				return true
			}
			return known || counts(goInventory[call])
		}},
		"javascript": script,
		"typescript": script,
	}
}()

// ruleName is what a file may call itself. It is shown in every report.
var ruleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@/-]{0,79}$`)

// ReadRules reads one file and says in words what is wrong with it.
func ReadRules(data []byte) (*RuleFile, error) {
	var file RuleFile
	decoder := json.NewDecoder(bytes.NewReader(engine.UTF8(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("it is not in the format of a rule file: %s", printable(err.Error(), 200))
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("there is something after the end of the rules")
	}
	switch {
	case file.Format != RuleFormat:
		return nil, fmt.Errorf("its format is %d, and this version reads format %d", file.Format, RuleFormat)
	case !ruleName.MatchString(file.Name):
		return nil, errors.New("it needs a name of up to 80 letters, digits, spaces and . _ @ / -")
	case len(file.Rules) == 0:
		return nil, errors.New("it has no rules")
	}
	for i, rule := range file.Rules {
		if _, err := rule.compile(file.Name); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return &file, nil
}

// compile checks one rule and gives what its calls show.
func (r Rule) compile(source string) (sourceRule, error) {
	language, known := ruleLanguages[r.Language]
	switch {
	case !known:
		return sourceRule{}, fmt.Errorf("the language %q is not supported", printable(r.Language, 40))
	case r.Library == "" || len(r.Calls) == 0:
		return sourceRule{}, errors.New("it needs a library and at least one call")
	case len(r.Finds) == 0 || len(r.Ignores) == 0:
		return sourceRule{}, errors.New("it needs an example in finds and one in ignores")
	case r.Bits < 0 || r.Bits > 1<<20:
		return sourceRule{}, errors.New("bits is the size of the key, or left out")
	}
	for _, call := range r.Calls {
		rest, inside := strings.CutPrefix(call, r.Library)
		switch {
		case !inside || rest != "" && rest[0] != '.' && !strings.HasPrefix(rest, "::"):
			return sourceRule{}, fmt.Errorf("the call %q does not begin with the library %q", printable(call, 120), printable(r.Library, 120))
		case len(language.key(r.Library, call)) >= longestName || strings.ContainsAny(call, " \t\r\n()"):
			return sourceRule{}, fmt.Errorf("the call %q is no plain name of less than %d characters", printable(call, 120), longestName)
		case rest == "" && r.Language == "go":
			return sourceRule{}, errors.New("a call in Go needs the name of a function after the package")
		}
	}
	rule, err := ruleMethod(r.Method, r.Purpose)
	if err != nil {
		return sourceRule{}, err
	}
	switch {
	case r.Result == engine.AtRisk && rule.result != engine.AtRisk:
		return sourceRule{}, fmt.Errorf("%s with this purpose cannot be at_risk; use unknown", r.Method)
	case r.Result == engine.Unknown && rule.result == engine.AtRisk:
		rule.reason = "named by a rule file; confirm the method, its purpose and runtime use"
	case r.Result != engine.AtRisk && r.Result != engine.Unknown:
		return sourceRule{}, errors.New("the result is at_risk or unknown; a rule cannot call anything safe")
	}
	rule.result, rule.source = r.Result, source
	if r.Bits != 0 {
		rule.bits = r.Bits
	}
	return rule, nil
}

// ruleMethods are the methods that a file can name beside the post quantum
// ones, with a curve or a kind after a space.
var ruleMethods = map[string]sourceRule{
	"RSA": {algorithm: "RSA"}, "RSA-PSS": {algorithm: "RSA", parameter: "rsa-pss"}, "DSA": {algorithm: "DSA"}, "DH": {algorithm: "DH"},
	"ECC": {algorithm: "ECC"}, "ECC P-256": {algorithm: "ECC", parameter: "P-256", bits: 256}, "ECC P-384": {algorithm: "ECC", parameter: "P-384", bits: 384},
	"ECC P-521": {algorithm: "ECC", parameter: "P-521", bits: 521}, "ECC secp256k1": {algorithm: "ECC", parameter: "secp256k1", bits: 256},
	"Ed25519": {algorithm: "Ed25519"}, "Ed448": {algorithm: "ECC", parameter: "ed448"}, "X25519": {algorithm: "X25519"}, "X448": {algorithm: "ECC", parameter: "x448"},
	"MD5": {algorithm: "MD5"}, "SHA-1": {algorithm: "SHA-1"}, "SHA-256": {algorithm: "SHA-256"}, "SHA-512": {algorithm: "SHA-512"},
	"DES": {algorithm: "DES"}, "3DES": {algorithm: "3DES"}, "RC4": {algorithm: "RC4"}, "AES": {algorithm: "AES"},
}

// ruleMethod gives what a method with a purpose shows, as a rule of this
// program would.
func ruleMethod(name, purpose string) (sourceRule, error) {
	if rule, known := postQuantumMethod(name); known {
		if purpose != rule.purpose && purpose != "key_generation" && purpose != engine.KeyLoading {
			return sourceRule{}, fmt.Errorf("the purpose of %s is %s, key_generation or %s", name, rule.purpose, engine.KeyLoading)
		}
		rule.purpose = purpose
		return rule, nil
	}
	rule, known := ruleMethods[name]
	if !known {
		return sourceRule{}, fmt.Errorf("the method %q is not known; docs/rules.md lists the names", printable(name, 60))
	}
	agrees := rule.algorithm == "X25519" || rule.algorithm == "DH" || rule.parameter == "x448"
	signs := rule.algorithm == "DSA" || rule.algorithm == "Ed25519" || rule.parameter == "ed448" || rule.parameter == "rsa-pss"
	fits := false
	rule.purpose = purpose
	switch rule.algorithm {
	case "MD5", "SHA-1", "SHA-256", "SHA-512":
		rule.result = engine.Unknown
		switch fits = purpose == "hash" || purpose == "mac" || purpose == "signature"; {
		case purpose == "hash":
			rule.purpose, rule.reason = "unknown", jsHashUncertain
		case rule.algorithm == "MD5" || rule.algorithm == "SHA-1":
			rule.result, rule.reason = engine.AtRisk, jsLegacyHash
		default:
			rule.reason = "modern hash in a security-related operation"
		}
	case "DES", "3DES", "RC4", "AES":
		fits = purpose == "encryption"
		rule.purpose, rule.result, rule.reason = "unknown", engine.Unknown, weakCipher("").reason
	default:
		rule.result = engine.AtRisk
		switch purpose {
		case "key_generation":
			fits, rule.reason = true, jsKeyGeneration
		case engine.KeyLoading:
			fits, rule.reason = true, classicalKeyLoaded
			if signs {
				rule.reason = engine.SigningKeyReason
			}
		case "signature":
			fits, rule.reason = !agrees, classicalSignature
			if rule.algorithm == "RSA" {
				rule.reason = jsRSASignature
			}
		case "key_establishment":
			fits, rule.reason = !signs, classicalAgreement
		case "encryption":
			fits, rule.purpose, rule.reason = !signs && !agrees, "unknown", classicalEncryption
		}
	}
	if !fits {
		return sourceRule{}, fmt.Errorf("the purpose %q does not fit %s; docs/rules.md lists the purposes", printable(purpose, 60), name)
	}
	return rule, nil
}

// NewRules puts the rules of several files together. The notes name the calls
// that were left out, because a rule of this program or of an earlier file has
// them already.
func NewRules(files ...*RuleFile) (*Rules, []string) {
	out := &Rules{map[string]*languageRules{}}
	var notes []string
	for _, file := range files {
		builtIn, twice := 0, 0
		for _, written := range file.Rules {
			rule, err := written.compile(file.Name)
			if err != nil {
				continue // ReadRules has said it.
			}
			language := ruleLanguages[written.Language]
			into := out.languages[language.syntax]
			if into == nil {
				into = &languageRules{map[string]sourceRule{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
				out.languages[language.syntax] = into
			}
			for _, call := range written.Calls {
				call = language.key(written.Library, call)
				library := language.key(written.Library, written.Library)
				switch {
				case language.builtIn(call):
					builtIn++
				case into.calls[call].source != "":
					if into.calls[call] != rule {
						twice++
					}
				default:
					into.add(call, library, rule, language)
				}
			}
		}
		if builtIn != 0 {
			notes = append(notes, fmt.Sprintf("The rule file %s names %d calls that Quantum Check knows already. Its own rules are used for them.", file.Name, builtIn))
		}
		if twice != 0 {
			notes = append(notes, fmt.Sprintf("The rule file %s names %d calls that an earlier rule has in another way. The first one is used.", file.Name, twice))
		}
	}
	return out, notes
}

func (l *languageRules) add(call, library string, rule sourceRule, language ruleLanguage) {
	l.calls[call] = rule
	l.wanted[call[strings.LastIndexByte(call, '.')+1:]] = true
	l.modules[library] = true
	stop := len(library)
	if language.whole {
		stop = 1
	}
	for end := strings.LastIndexByte(call, '.'); end >= stop; end = strings.LastIndexByte(call[:end], '.') {
		l.modules[call[:end]] = true
	}
	if language.first {
		first, _, _ := strings.Cut(call, ".")
		l.roots[first] = true
	}
}

type rulesKey struct{}

// with lets the readers find the rules of this check.
func (r *Rules) with(ctx context.Context) context.Context {
	if r == nil || len(r.languages) == 0 {
		return ctx
	}
	return context.WithValue(ctx, rulesKey{}, r)
}

func rulesFor(ctx context.Context, syntax string) *languageRules {
	if rules, _ := ctx.Value(rulesKey{}).(*Rules); rules != nil && rules.languages[syntax] != nil {
		return rules.languages[syntax]
	}
	return noRules
}

// scan gives only what the rules of files find.
func (r *Rules) scan(ctx context.Context, language string, content []byte, limit int) []engine.Observation {
	if r == nil || r.languages[ruleLanguages[language].syntax] == nil || limit <= 0 {
		return nil
	}
	ctx = r.with(ctx)
	read := boundedSource(ctx, language)
	if language == "go" {
		read = func(content []byte, limit int) ([]engine.Observation, bool, string) {
			return scanGoSource(ctx, content, limit)
		}
	}
	items, _, _ := read(content, len(content)+1) // A call takes more than one byte.
	items = slices.DeleteFunc(items, func(item engine.Observation) bool { return item.RuleSource == "" })
	return items[:min(limit, len(items))]
}

// Test runs the examples of a file and says which ones failed.
func (f *RuleFile) Test(ctx context.Context) []string {
	var failed []string
	rules, _ := NewRules(f)
	for i, rule := range f.Rules {
		want, err := rule.compile(f.Name)
		if err != nil {
			failed = append(failed, fmt.Sprintf("rule %d: %s", i+1, err))
			continue
		}
		for j, example := range rule.Finds {
			found := rules.scan(ctx, rule.Language, []byte(example), len(example)+1)
			if !slices.ContainsFunc(found, func(item engine.Observation) bool {
				return item.Algorithm == want.algorithm && item.Parameter == want.parameter && item.Purpose == want.purpose &&
					item.Result == want.result && item.Reason == want.reason
			}) {
				failed = append(failed, fmt.Sprintf("rule %d: example %d in finds was not found", i+1, j+1))
			}
		}
		for j, example := range rule.Ignores {
			if found := rules.scan(ctx, rule.Language, []byte(example), len(example)+1); len(found) != 0 {
				failed = append(failed, fmt.Sprintf("rule %d: example %d in ignores was found as %s in line %d", i+1, j+1, found[0].Algorithm, found[0].Line))
			}
		}
	}
	return failed
}
