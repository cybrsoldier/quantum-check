// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// Most places with several values have nothing to do with a method, as in
// memcpy(out, in, wide ? 32 : 16) or log.Errorf("%s", test.name). Reading the
// file again for each of them takes most of the time and shows nothing. Such a
// place is idle: its values are plain numbers or texts, and no call around it
// takes a method, a size or a setting.

// takesMethod matches names of calls that can say something about a method, also
// when no table has them, as with a function of the project.
var takesMethod = regexp.MustCompile(`(?i)key|pair|ciph|crypt|seal|sign|verif|sig|cert|x509|hash|digest|mac|kdf|deriv|expand|extract|passw|pbe|pkcs|salt|rsa|dsa|dss|ecc|ec_|_ec|^ec|curve|ecdh|group|prime|dh|tls|ssl|ssh|proto|version|alg|method|random|nonce|init|new|creat|generat|make|build|with|set|param|spec|option|config|instance|mode|aes|des|rc[245]|md[245]|sha|blake|token|jw[tsek]|jose|kem|encaps|exchange|agree|secret|connect|listen|serve|client|context|engine|provider|factory|template|register|suite|scheme|policy|security`)

// methodCalls has the names of the calls in the tables of all languages.
var methodCalls = sync.OnceValue(func() map[string]bool {
	names := map[string]bool{}
	for _, words := range wantedCalls {
		callNames(names, words)
	}
	for _, words := range tlsCalls {
		callNames(names, words)
	}
	for _, words := range furtherVerbs {
		callNames(names, words)
	}
	for _, words := range objectVerbs {
		callNames(names, words)
	}
	for _, words := range setLater {
		callNames(names, words)
	}
	for _, words := range cloudCalls {
		callNames(names, words)
	}
	for _, words := range accountCalls {
		callNames(names, words)
	}
	callNames(names, cCalls)
	callNames(names, sodiumCalls)
	callNames(names, cppMethods)
	callNames(names, qtTLS)
	callNames(names, phpCalls)
	callNames(names, solidityCalls)
	callNames(names, goCalls)
	callNames(names, goInventory)
	callNames(names, goAlso)
	callNames(names, goTypes)
	callNames(names, goGives)
	callNames(names, pythonCalls)
	callNames(names, csharpCalls)
	callNames(names, csharpNamedAlone)
	callNames(names, csharpExtensions)
	callNames(names, csharpExtended)
	callNames(names, nsecMethods)
	callNames(names, javaMade)
	callNames(names, javaStatic)
	callNames(names, minaMethods)
	callNames(names, providerMethods)
	callNames(names, kotlinExtensions)
	callNames(names, kotlinCalls)
	callNames(names, rustCalls)
	callNames(names, nodeCalls)
	callNames(names, webCalls)
	callNames(names, scriptFactories)
	return names
})

// callNames adds the last word of each name in a table.
func callNames[V any](names map[string]bool, table map[string]V) {
	for name := range table {
		names[strings.ToLower(name[1+strings.LastIndexAny(name, ". :"):])] = true
	}
}

// truths are values that no method, size or version has as its name.
var truths = wordSet("true false True False TRUE FALSE")

// plainField matches a field of a structure in C, as in conn->ssl_min_protocol.
// No library for C has a method there.
var plainField = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:->|\.)[a-z_]\w*[a-z]\w*)+$`)

// showsText are common calls that show, compare or count what they get. A name
// of a method in them is only a word.
var showsText = wordSet(`Errorf Fatalf Logf Skipf Error Fatal Log Skip Printf Print Println Fprintf Fprint Fprintln printf fprintf vprintf puts putchar
	Infof Info Warnf Warn Debugf Debug Tracef Panicf print println log warn info debug error
	len cap strlen strnlen sizeof wcslen count size isinstance callable
	memcmp strcmp strncmp
	Equal NotEqual DeepEqual Contains HasPrefix HasSuffix Index equals contains startsWith endsWith indexOf
	assert assertEqual assertEquals assertNotEqual assertIn assertNotIn assertTrue assertFalse assertIsNone assertThat subTest assert_eq assert_ne debug_assert
	EXPECT_EQ EXPECT_NE EXPECT_TRUE EXPECT_FALSE EXPECT_LT EXPECT_LE EXPECT_GT EXPECT_GE EXPECT_STREQ ASSERT_EQ ASSERT_NE ASSERT_TRUE ASSERT_FALSE ASSERT_LT ASSERT_LE ASSERT_GT ASSERT_GE ASSERT_STREQ SCOPED_TRACE
	BIO_printf ERR_add_error_data ERR_add_error_dataf sleep usleep Sleep malloc calloc realloc free alloc exit`)

// givesText are common calls that give a text or a number made of what they
// get. The call around them can take it.
var givesText = wordSet(`Sprintf Sprint Sprintln sprintf snprintf vsnprintf vsprintf format chr ord repr int float bool byte string char
	min max abs range xrange memcpy memmove memset memchr strcpy strncpy strcat strncat strchr strstr append Repeat substring slice`)

// idle says if a place can show nothing about a method. open is where the
// brackets around it start, or -1.
// made says that what is called has values as well.
// A weak one has only numbers, for a script that no method takes them from as far
// as it is known. They can say the size of a method, but show no new one.
func (r *choiceReader) idle(open int, site choiceSite, made bool) (idle, weak bool) {
	own := rulesFor(r.work.ctx, r.language) // The rules that a user has added.
	if name := r.word(open - 1); open >= 0 && r.kind(open) == '(' && showsText[name] && !own.wanted[name] {
		return true, false // Also for the name of a method, as in log.Println(jose.RS256).
	}
	nothing, named, plain := true, false, true // One of the values can be the name of a method, or none has a text.
	for _, value := range site.values {
		text := value.text
		if text == "" {
			continue
		}
		switch first := text[0]; {
		case nothingYet[text], text == "NULL", text == "nullptr", r.language == "c" && plainField.MatchString(text):
		case first >= '0' && first <= '9', truths[text]:
			nothing = false
		case first == '"' || first == '\'' || first == '`':
			word := strings.Trim(text, "\"'`")
			_, method := plainName(word)
			_, cloud := cloudTexts[strings.ToUpper(word)]
			nothing, named, plain = false, named || method || cloud, plain && !r.values.interests(word)
		case r.isPlain(text, value.at):
			nothing = false
		default:
			return false, false
		}
	}
	if open < 0 { // The value of a setting.
		if nothing || !plain {
			return nothing, false
		}
		key := r.settingAt(site.start)
		return key != "" && !takesMethod.MatchString(key) && !takesSize.MatchString(key), false
	}
	numbers := plain && !named && r.language == "typescript"
	for i := open; i >= 0; i = r.bracketAround(i) {
		name := r.word(i - 1)
		switch {
		case r.bodies[i]:
			return !weak, weak
		case r.kind(i) == '[' && (name != "" && !usedAfter[name] || r.kind(i-1) == ')' || r.kind(i-1) == ']'):
			continue // An index.
		case r.kind(i) != '(':
			return nothing && !weak, weak || numbers // A list or an object can be a setting.
		case name == "" && r.kind(i-1) != 0 && strings.IndexByte("(,=;{}&|?:+-*/%^~", r.kind(i-1)) < 0 && !(r.kind(i-1) == '>' && r.kind(i-2) == '='):
			return false, false // make()(size) and make<Type>(size)
		case name == "":
			continue // Brackets of an expression.
		case showsText[name] && !own.wanted[name]:
			return !weak, weak
		case givesText[name] && !own.wanted[name]:
			named = false
			continue
		}
		alone := r.kind(i-2) != '.'
		if methodCalls()[strings.ToLower(name)] || own.wanted[name] || alone && r.imported[name] || r.declares(i) {
			return false, false
		}
		if !nothing && (named || takesMethod.MatchString(name)) {
			return false, false
		}
		if !nothing && alone && len(r.gives[name]) != 0 && (made && i == open || r.standsForMethod(name, i-1)) {
			if weak = numbers; !weak {
				return false, false
			}
		}
	}
	return !weak, weak
}

// standsForMethod says if the name of a call can be another one for a function
// that takes a method or a size, as after make = rsa.generate_private_key.
func (r *choiceReader) standsForMethod(name string, at int) bool {
	gives, _ := r.reach(name, at, false)
	return slices.ContainsFunc(gives, func(give codeGive) bool {
		switch {
		case give.how == givesParameter || give.how == givesNothing:
			return false
		case slices.ContainsFunc(r.functions[name], func(function int) bool { return r.blocks[function].params[0]-1 == give.at }):
			return false // It is one of the file, and what it does with the value is seen there.
		case give.how != givesValue || give.from >= give.to:
			return true
		case r.word(give.from) == "function" || r.word(give.from) == "async" || r.arrow(give.from+1) || r.kind(give.from) == '(' && r.arrow(r.other(give.from)+1):
			return false // So is this one: const make = (size) => { ... }
		}
		return r.startsWithMethod(give)
	})
}

// takesSize matches names of settings that hold a size or a number for a method.
var takesSize = regexp.MustCompile(`(?i)size|len|bit|strength|modul|expo|iter|round|count|cost|level|min|max|kty|crv|enc|dec`)

// settingAt gives the name of the setting that a value stands behind, as in
// {lane: 8}, or nothing when that is not a plain name.
func (r *choiceReader) settingAt(start int) string {
	at, found := slices.BinarySearchFunc(r.tokens, start, func(one sourceToken, at int) int { return one.start - at })
	if !found || r.kind(at-1) != ':' && r.kind(at-1) != '=' {
		return ""
	}
	key := r.word(at - 2)
	if len(key) < 3 || key[0] >= '0' && key[0] <= '9' {
		return "" // n, e and 1 are keys of a method too.
	}
	return key
}

// givesMethod matches what a name can stand for that takes a method or a size.
// Words that any program has, such as set and new, are not in it.
var givesMethod = regexp.MustCompile(`(?i)key|pair|ciph|crypt|sign|verif|cert|x509|hash|digest|hmac|deriv|passw|prime|version|generat|secret|suite|subtle|require|import`)

// startsWithMethod says if the first words of a value can name a method.
func (r *choiceReader) startsWithMethod(give codeGive) bool {
	start := r.tokens[give.from].start
	text := string(r.text[start:min(start+80, r.tokens[give.to-1].end)])
	return givesMethod.MatchString(text) || valueOfInterest.MatchString(text) || saysMethod(text)
}

// threeDigits are in most names of methods that have a number: ES256, P384.
var threeDigits = regexp.MustCompile(`[0-9]{3}`)

// isPlain says if a value that stands at a place of the text is a name that no
// method has, as in event.target.
func (r *choiceReader) isPlain(text string, at int) bool {
	if !plainNameOnly.MatchString(text) || threeDigits.MatchString(text) || takesMethod.MatchString(strings.ReplaceAll(strings.ReplaceAll(text, "versa", ""), "Versa", "")) || r.values.interests(text) {
		return false
	}
	for i, word := range strings.Split(text, ".") {
		_, method := plainName(word)
		if method || methodCalls()[strings.ToLower(word)] || saysMethod(word) || r.imported[word] || r.brought(word) {
			return false
		}
		if i != 0 || len(r.gives[word]) == 0 {
			continue
		}
		token, found := slices.BinarySearchFunc(r.tokens, at, func(one sourceToken, at int) int { return one.start - at })
		if !found || r.word(token) != word {
			return false
		}
		gives, _ := r.reach(word, token, false)
		if slices.ContainsFunc(gives, func(give codeGive) bool {
			return give.how == givesImport || give.how == givesValue && give.from < give.to && r.startsWithMethod(give)
		}) {
			return false
		}
	}
	return true
}

var plainNameOnly = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$`)

// declares says if brackets belong to a new variable, as in Cipher one(16).
func (r *choiceReader) declares(open int) bool {
	before := r.word(open - 2)
	return before != "" && !usedAfter[before]
}

// bracketAround is the bracket around another one, or -1. All of them are found
// the first time.
func (r *choiceReader) bracketAround(open int) int {
	if r.outer == nil {
		r.outer = make([]int32, len(r.tokens))
		var inside []int32
		for i := range r.tokens {
			if r.outer[i] = -1; len(inside) != 0 {
				r.outer[i] = inside[len(inside)-1]
			}
			switch kind := r.kind(i); {
			case opensBracket(kind):
				inside = append(inside, int32(i))
			case kind == ')' || kind == ']' || kind == '}':
				if at := slices.Index(inside, int32(r.other(i))); at >= 0 {
					inside = inside[:at]
				}
			}
		}
	}
	return int(r.outer[open])
}

// withoutIdle leaves out the places that can show nothing. asks has the lines
// with a call that does not say its method: there, a name can say it. methods
// says if the file shows any without the values.
func (f *fileChoices) withoutIdle(asks map[int]bool, methods bool) {
	line, at := 1, 0
	f.sites = slices.DeleteFunc(f.sites, func(site choiceSite) bool {
		line += bytes.Count(f.content[at:site.start], []byte("\n"))
		at = site.start
		if !site.idle && (methods || !site.weak) {
			return false
		}
		for one := line; one <= line+bytes.Count(f.content[site.start:site.end], []byte("\n")); one++ {
			if asks[one] {
				return false
			}
		}
		return true
	})
}

// isDull says if a value that names no method is one of those that a call reads
// all in the same way: a text of words, as in a table of messages, or the name
// of a function that no reader knows.
func (r *choiceReader) isDull(text string, callee bool) bool {
	if callee {
		name := text[strings.LastIndexAny(text, ".:")+1:]
		return !methodCalls()[strings.ToLower(name)] && !rulesFor(r.work.ctx, r.language).wanted[name]
	}
	word := strings.Trim(text, "\"'`")
	_, cloud := cloudTexts[strings.ToUpper(word)]
	return len(text) == len(word)+2 && !cloud && strings.ContainsFunc(word, unicode.IsLetter) && !strings.ContainsAny(word, "0123456789\\${}")
}
