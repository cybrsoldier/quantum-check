// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"sync"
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
func (r *choiceReader) idle(open int, site choiceSite) bool {
	own := rulesFor(r.work.ctx, r.language) // The rules that a user has added.
	if name := r.word(open - 1); open >= 0 && r.kind(open) == '(' && showsText[name] && !own.wanted[name] {
		return true // Also for the name of a method, as in log.Println(jose.RS256).
	}
	nothing, named := true, false // One of the values can be the name of a method.
	for _, text := range site.known() {
		switch first := text[0]; {
		case nothingYet[text], text == "NULL", text == "nullptr", r.language == "c" && plainField.MatchString(text):
		case first >= '0' && first <= '9', truths[text]:
			nothing = false
		case first == '"' || first == '\'' || first == '`':
			word := strings.Trim(text, "\"'`")
			_, method := plainName(word)
			_, cloud := cloudTexts[strings.ToUpper(word)]
			nothing, named = false, named || method || cloud
		default:
			return false
		}
	}
	if open < 0 {
		return nothing // The value of a setting.
	}
	for i := open; i >= 0; i = r.bracketAround(i) {
		name := r.word(i - 1)
		switch {
		case r.bodies[i]:
			return true
		case r.kind(i) == '[' && (name != "" && !usedAfter[name] || r.kind(i-1) == ')' || r.kind(i-1) == ']'):
			continue // An index.
		case r.kind(i) != '(':
			return nothing // A list or an object can be a setting.
		case name == "" && r.kind(i-1) != 0 && strings.IndexByte("(,=;{}", r.kind(i-1)) < 0:
			return false // make()(size) and make<Type>(size)
		case name == "":
			continue // Brackets of an expression.
		case showsText[name] && !own.wanted[name]:
			return true
		case givesText[name] && !own.wanted[name]:
			named = false
			continue
		}
		alone := r.kind(i-2) != '.'
		if methodCalls()[strings.ToLower(name)] || own.wanted[name] || alone && r.imported[name] || r.declares(i) {
			return false
		}
		if !nothing && (named || takesMethod.MatchString(name) || alone && len(r.gives[name]) != 0) {
			return false
		}
	}
	return true
}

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
			switch kind := r.kind(i); {
			case opensBracket(kind):
				r.outer[i] = -1
				if len(inside) != 0 {
					r.outer[i] = inside[len(inside)-1]
				}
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
// with a call that does not say its method: there, a name can say it.
func (f *fileChoices) withoutIdle(asks map[int]bool) {
	line, at := 1, 0
	f.sites = slices.DeleteFunc(f.sites, func(site choiceSite) bool {
		line += bytes.Count(f.content[at:site.start], []byte("\n"))
		at = site.start
		if !site.idle {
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
