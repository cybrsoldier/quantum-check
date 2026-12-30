// SPDX-License-Identifier: Apache-2.0

package patch

import (
	"regexp"
	"slices"
	"strings"
)

// newer gives a line without old versions. With a list, the old ones go. With
// one old version alone, it becomes TLS 1.2, in the way that the line writes
// it, and raises is true. It finds nothing when the line is not that clear.
func newer(line string, newerToo bool) (changed string, raises, found bool) {
	text := withoutEnd(line)
	end := line[len(text):]
	part := text[:commentStart(text)]
	rest := text[len(part):] + end
	if apacheAll.MatchString(part) {
		if strings.HasSuffix(strings.TrimRight(part, " \t"), `\`) {
			return "", false, false // It goes on in the next line.
		}
		return apacheWithout(part) + rest, false, true
	}
	if found := cloudFront.FindStringSubmatchIndex(part); found != nil {
		return part[:found[2]] + cloudFrontName + part[found[3]:] + rest, true, true
	}
	words := versionWords(part)
	old := 0
	for _, word := range words {
		if word.old {
			old++
		}
	}
	if len(words) > 1 && asks(part) || forced.MatchString(part) {
		return "", false, false
	}
	limits := slices.ContainsFunc(words, func(word versionWord) bool { // CURL_SSLVERSION_MAX_TLSv1_2 is no entry of a list.
		return newestVersion.MatchString(part[word.start:word.end])
	})
	if old != 0 && !limits && isList(part, words) {
		if changed, found := withoutOld(part, words); found && (newerToo || strings.ContainsAny(part, "[{")) {
			return changed + rest, false, true
		}
		return "", false, false
	}
	if old == 1 {
		for i, word := range words {
			start := 0
			if i != 0 {
				start = words[i-1].end
			}
			if !word.old || newestVersion.MatchString(part[start:word.end]) || isKey.MatchString(part[word.end:]) { // maxVersion: 'TLSv1.1' needs a person.
				continue
			}
			if name := raised(part[word.start:word.end], before(part, word.start)); name != "" {
				return part[:word.start] + name + part[word.end:] + rest, true, true
			}
		}
	}
	if found := bareNumber.FindAllStringSubmatchIndex(part, -1); old == 0 && len(found) == 1 && !newestVersion.MatchString(part) {
		return part[:found[0][2]] + "1.2" + part[found[0][3]:] + rest, true, true
	}
	return "", false, false
}

func withoutEnd(line string) string { return strings.TrimRight(line, "\r\n") }

func before(text string, at int) byte {
	if at == 0 {
		return 0
	}
	return text[at-1]
}

// commentStart gives where a comment starts, or the length of the line.
func commentStart(line string) int {
	var quote byte
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '#', c == '/' && i+1 < len(line) && (line[i+1] == '/' || line[i+1] == '*'):
			return i
		}
	}
	return len(line)
}

// SSLProtocol all -SSLv3 of Apache lets TLS 1.0 and 1.1 in without their names.
var (
	apacheAll   = regexp.MustCompile(`(?i)^\s*SSL(?:Proxy)?Protocol\s+(?:[-+]\S+\s+)*\+?all(?:\s|$)`)
	apacheAdded = regexp.MustCompile(`(?i)\s+\+(?:SSLv[23]|TLSv1(?:\.1)?)(\s|$)`)
)

func apacheWithout(part string) string {
	kept := strings.TrimRight(part, " \t")
	for apacheAdded.MatchString(kept) {
		kept = apacheAdded.ReplaceAllString(kept, "$1")
	}
	words := strings.Fields(strings.ToLower(kept))
	for _, name := range []string{"-SSLv3", "-TLSv1", "-TLSv1.1"} {
		if !slices.Contains(words, strings.ToLower(name)) {
			kept += " " + name
		}
	}
	return kept + part[len(strings.TrimRight(part, " \t")):]
}

// CloudFront has names of its own.
// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
var cloudFront = regexp.MustCompile(`(?i)^\s*["']?minimum_?protocol_?version["']?\s*[:=]\s*["']?(SSLv3|TLSv1(?:_2016|\.1_2016)?)["']?\s*,?\s*$`)

const cloudFrontName = "TLSv1.2_2021"

// vipOnly is a distribution with addresses of its own, for which CloudFront
// takes only its oldest names, unless Amazon opens the others for an account.
var vipOnly = regexp.MustCompile(`(?i)ssl_?support_?method["']?\s*[:=]\s*["']?vip`)

// bareNumber is a version without letters, as in minimum_tls_version = "1.0".
var bareNumber = regexp.MustCompile(`(?i)^\s*["']?[a-z_.-]*tls[a-z_.-]*["']?\s*[:=]\s*["']?(1\.[01])["']?\s*,?\s*$`)

// A versionWord is a name such as SslProtocols.Tls11, TLSv1.1 or
// STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT.
type versionWord struct {
	start, end int
	old        bool
	twelve     bool // TLS 1.2.
}

var (
	anyWord     = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*`)
	versionName = regexp.MustCompile(`^(?i)((?:.*[._])?(?:Version|PROTOCOL_)?)(SSL_?v?[23](?:[._]0)?|TLS_?v?1(?:[._]?[0-3])?)(_VERSION|_CLIENT|_SERVER|_METHOD)?$`)
	dotNetFirst = regexp.MustCompile(`^(?:.*\.)?(?:SslProtocols|SecurityProtocolType)\.Tls$`)
)

func versionWords(part string) []versionWord {
	var words []versionWord
	for _, at := range anyWord.FindAllStringIndex(part, -1) {
		text := part[at[0]:at[1]]
		if sign := before(part, at[0]); sign == '!' || sign == '-' || sign == '$' {
			continue // A ban, a part of a longer name, or a variable.
		}
		if dotNetFirst.MatchString(text) {
			words = append(words, versionWord{at[0], at[1], true, false}) // SslProtocols.Tls is TLS 1.0.
			continue
		}
		found := versionName.FindStringSubmatch(text)
		if found == nil {
			continue
		}
		version := strings.NewReplacer("_", "", ".", "", "v", "", "V", "").Replace(found[2])
		words = append(words, versionWord{at[0], at[1], !strings.HasSuffix(version, "12") && !strings.HasSuffix(version, "13"), strings.HasSuffix(version, "12")})
	}
	return words
}

// between is what can stand between two versions of a list.
var between = regexp.MustCompile(`^(?:["']?\s*[,|]\s*|["']?\s+|:)["':+]?$`)

// isList says if all versions of the line are in one list.
func isList(part string, words []versionWord) bool {
	for i := 1; i < len(words); i++ {
		gap := part[words[i-1].end:words[i].start]
		if !between.MatchString(gap) || strings.HasPrefix(gap, ":") && !plainName.MatchString(part[words[i-1].start:words[i-1].end]) {
			return false
		}
	}
	return len(words) > 1
}

var (
	plainName = regexp.MustCompile(`^(?:SSL|TLS)v\d(?:\.\d)?$`)
	dotted    = regexp.MustCompile(`^TLSv1\.\d$`) // No name of a program has this form.

	// What takes as many versions as somebody gives it.
	anyNumber = regexp.MustCompile(`(?i)(?:^|\W)(?:of|as_?list|list_?of|set_?of|array_?of|array|tls_?versions|protocols)\s*$`)
	// A list that has to keep its length, or of which one is taken.
	countsThem = regexp.MustCompile(`\d\s*\]`)
	splitUp    = regexp.MustCompile(`(?i)^.*split\w*\s*\([^)]*\)\s*(?:\[|\.\s*(?:get|at|first|last|pop|shift|nth|element)\w*\b)`)
	takesOne   = regexp.MustCompile(`^\s*[\])}]+\s*(?:\[|,\s*\d|\.\s*(?:get|at|first|last|pop|shift|nth|element)\w*\b)`)
)

// canShrink says if the list between two places of the line can have fewer
// entries. The two arguments of a function for the lowest and the newest version
// look like a list too, and so does a choice between two versions.
func canShrink(part string, words []versionWord, start, end int) bool {
	first, commas := words[0], false
	for i := 1; i < len(words); i++ {
		commas = commas || strings.Contains(part[words[i-1].end:words[i].start], ",")
	}
	ahead := strings.TrimRight(part[:start], " \t")
	if countsThem.MatchString(ahead) || takesOne.MatchString(part[end:]) || splitUp.MatchString(part[end:]) || strings.Contains(part, "~") {
		return false
	}
	if !commas {
		return true
	}
	sign := before(part, first.start)
	oneText := (sign == '"' || sign == '\'') && part[first.end] != sign // "TLSv1,TLSv1.2"
	inText := strings.Count(part[:first.start], `"`)%2 == 1 && sign != '"'
	switch {
	case oneText, inText, strings.HasSuffix(ahead, "["), strings.HasSuffix(ahead, "{"):
		return true
	case strings.HasSuffix(ahead, "("):
		return anyNumber.MatchString(ahead[:len(ahead)-1])
	}
	for _, word := range words { // tls_version = TLSv1,TLSv1.2
		if sign := before(part, word.start); dotted.MatchString(part[word.start:word.end]) && sign != '"' && sign != '\'' {
			return true
		}
	}
	return false
}

// isKey is what follows the name of an entry: {'TLSv1': ...
var isKey = regexp.MustCompile(`^["']\s*(?::|=>)`)

// forced is one version for a line of HAProxy, whatever its lowest one is.
var forced = regexp.MustCompile(`(?i)\sforce-(?:ssl|tls)v\d`)

// taken says if a program takes one entry of the list on a line by its number.
func taken(line string, lines []string) bool {
	found := listName.FindStringSubmatch(line)
	if found == nil {
		return false
	}
	name := regexp.QuoteMeta(found[1])
	entry := regexp.MustCompile(`(?:^|[^\w$.])` + name + `\s*(?:\[\s*[\w$(-]|\.\s*(?:get|at|first|last|pop|shift|nth|element)\w*\b)`)
	return slices.ContainsFunc(lines, entry.MatchString)
}

// listName is the name that a program gives a list: const old = ['TLSv1', ...
var listName = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:\[\s*\]\s*)?(?::[^=]*)?:?=[^=>]`)

// asks says if the line chooses between two values.
func asks(part string) bool {
	var quote rune
	for _, sign := range part {
		switch {
		case quote != 0:
			if sign == quote {
				quote = 0
			}
		case sign == '"' || sign == '\'':
			quote = sign
		case sign == '?':
			return true
		}
	}
	return false
}

// withoutOld takes the old versions out of a list. TLS 1.2 must stay. In a list
// with only TLS 1.1 and TLS 1.3, those who know TLS 1.2 come in with TLS 1.1.
func withoutOld(part string, words []versionWord) (string, bool) {
	kept := 0
	for _, word := range words {
		if word.twelve {
			kept++
		}
	}
	if kept == 0 {
		return "", false
	}
	// "TLSv1.1" and :TLSv1_1 and +TLSv1.1 go with their signs.
	whole := slices.Clone(words)
	for i := range whole {
		start, end := whole[i].start, whole[i].end
		if sign := before(part, start); sign == '"' || sign == '\'' {
			if end < len(part) && part[end] == sign {
				whole[i].start, whole[i].end = start-1, end+1
			}
		} else if sign == '+' || sign == ':' && start > 1 && strings.ContainsRune(" [,", rune(part[start-2])) {
			whole[i].start--
		}
	}
	if !canShrink(part, words, whole[0].start, whole[len(whole)-1].end) {
		return "", false
	}
	var text strings.Builder
	at, last := 0, -1 // last is the newest one that stays.
	for i, word := range whole {
		if word.old {
			continue
		}
		if last < 0 { // What comes before the first one that stays.
			text.WriteString(part[at:whole[0].start])
		} else {
			text.WriteString(part[whole[i-1].end:word.start])
		}
		text.WriteString(part[word.start:word.end])
		last = i
	}
	text.WriteString(part[whole[len(whole)-1].end:])
	return text.String(), true
}

// raised gives the name of TLS 1.2 in the form of an old one, or nothing when
// that form is not known. A name that nobody has would stop a program or a
// server, and the check would not see it. So only the last digit changes, or it
// is one of the few names without one.
func raised(word string, sign byte) string {
	found := versionName.FindStringSubmatch(word)
	if found == nil {
		return ""
	}
	first, old, last := found[1], found[2], found[3]
	if withDigit.MatchString(old) { // TLSv1.1, TLSV1_0, TLS1_1, Tls11, TLS_1_0
		return first + old[:len(old)-1] + "2" + last
	}
	version, rust := "", sign == ':' // SslVersion::TLS1, and :TLSv1 in Ruby.
	switch {
	case old == "TLSv1" && first == "" && last == "" && sign != ':' && sign != '.':
		version = "TLSv1.2"
	case old == "TLSv1" && sign != '.': // ssl.TLSVersion.TLSv1
		version = "TLSv1_2"
	case old == "TLSV1" && first == "WOLFSSL_":
		version = "TLSV1_2"
	case (old == "TLS1" || old == "SSL3") && (first == "" && last == "_VERSION" || first == "" && last == "" && rust):
		version = "TLS1_2"
	case old == "SSL30" && strings.HasSuffix(first, "Version"): // tls.VersionSSL30
		version = "TLS12"
	default:
		return ""
	}
	return first + version + last
}

var withDigit = regexp.MustCompile(`^(?i:tls)_?[vV]?1[._]?[01]$`)
