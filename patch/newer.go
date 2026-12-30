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
		return apacheWithout(part) + rest, false, true
	}
	if found := cloudFront.FindStringSubmatchIndex(part); found != nil {
		return part[:found[2]] + "TLSv1.2_2021" + part[found[3]:] + rest, true, true
	}
	words := versionWords(part)
	old := 0
	for _, word := range words {
		if word.old {
			old++
		}
	}
	if newerToo && old != 0 {
		if changed, found := withoutOld(part, words); found {
			return changed + rest, false, true
		}
	}
	if old == 1 {
		for i, word := range words {
			start := 0
			if i != 0 {
				start = words[i-1].end
			}
			if word.old && !newestVersion.MatchString(part[start:word.start]) { // maxVersion: 'TLSv1.1' needs a person.
				return part[:word.start] + raised(part[word.start:word.end], before(part, word.start)) + part[word.end:] + rest, true, true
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

// bareNumber is a version without letters, as in minimum_tls_version = "1.0".
var bareNumber = regexp.MustCompile(`(?i)^\s*["']?[a-z_.-]*tls[a-z_.-]*["']?\s*[:=]\s*["']?(1\.[01])["']?\s*,?\s*$`)

// A versionWord is a name such as SslProtocols.Tls11, TLSv1.1 or
// STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT.
type versionWord struct {
	start, end int
	old        bool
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
			words = append(words, versionWord{at[0], at[1], true}) // SslProtocols.Tls is TLS 1.0.
			continue
		}
		found := versionName.FindStringSubmatch(text)
		if found == nil {
			continue
		}
		version := strings.NewReplacer("_", "", ".", "", "v", "", "V", "").Replace(found[2])
		words = append(words, versionWord{at[0], at[1], !strings.HasSuffix(version, "12") && !strings.HasSuffix(version, "13")})
	}
	return words
}

// between is what can stand between two versions of a list.
var between = regexp.MustCompile(`^["']?(?:\s*[,|:]\s*|\s+)["':+]?$`)

// withoutOld takes the old versions out of a list. All versions of the line must
// be in it, and a newer one must stay.
func withoutOld(part string, words []versionWord) (string, bool) {
	kept := 0
	for i, word := range words {
		if !word.old {
			kept++
		}
		if i != 0 && !between.MatchString(part[words[i-1].end:word.start]) {
			return "", false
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

// raised gives the name of TLS 1.2 in the form of an old one.
func raised(word string, sign byte) string {
	found := versionName.FindStringSubmatch(word)
	if found == nil {
		return word // SslProtocols.Tls, which the check then refuses.
	}
	first, old, last := found[1], found[2], found[3]
	name := "TLS"
	if strings.HasPrefix(old, "Tls") || strings.HasPrefix(old, "Ssl") {
		name = "Tls"
	} else if strings.HasPrefix(old, "tls") || strings.HasPrefix(old, "ssl") {
		name = "tls"
	}
	own := first != "" || last != "" || sign == ':' // A name in a program, where a dot cannot be.
	lower := strings.ToLower(old)
	version := "v1.2"
	switch {
	case strings.HasSuffix(strings.ToLower(first), "version") && strings.HasSuffix(first, "Version"): // tls.VersionTLS10
		version = "12"
	case strings.HasPrefix(lower, "tls_1") || strings.HasPrefix(lower, "ssl_3"): // TlsVersion.TLS_1_0
		version = "_1_2"
	case strings.HasPrefix(lower, "tlsv1"):
		switch rest := lower[len("tlsv1"):]; {
		case strings.HasPrefix(rest, "_"), rest == "" && own: // TLSv1_1
			version = "v1_2"
		case len(rest) == 1: // .TLSv11
			version = "v12"
		}
	case strings.HasPrefix(lower, "tls1."): // tls1.0
		version = "1.2"
	case strings.HasPrefix(lower, "tls1"): // TLS1_VERSION, TLS1_1
		version = "1_2"
	case own: // SSL3_VERSION
		version = "1_2"
	}
	return first + name + version + last
}
