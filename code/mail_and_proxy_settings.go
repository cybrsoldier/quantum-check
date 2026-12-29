// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"path"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Settings of servers whose files have a form of their own: Postfix and Caddy.
// lighttpd is read with the other server settings, line by line, and Traefik
// and Envoy in proxy_settings.go. The names are from the documents of each
// project, read on 28 December 2026:
//
//	the manual page postconf(5) of Postfix
//	https://redmine.lighttpd.net/projects/lighttpd/wiki/Docs_SSL
//	https://caddyserver.com/docs/caddyfile/directives/tls
//	https://caddyserver.com/docs/caddyfile/options

// settingsReader reads one kind of settings. It gives what it found, if there
// was more than the limit, and if a setting for TLS was there at all.
type settingsReader func(ctx context.Context, raw []byte, limit int, p256 bool) ([]engine.Observation, bool, bool)

func settingsReaderFor(name string) settingsReader {
	switch base := strings.ToLower(path.Base(name)); {
	case base == "main.cf" || base == "master.cf":
		return scanPostfix
	case caddyFile(base):
		return scanCaddy
	}
	return scanServerSettingsContext
}

// caddyFile says if a file is a Caddyfile. caddyfile.go is a source file of
// Caddy, and Caddyfile.md is about one.
func caddyFile(base string) bool {
	if base == "caddyfile" || strings.HasSuffix(base, ".caddyfile") {
		return true
	}
	ending, named := strings.CutPrefix(base, "caddyfile.")
	return named && sourceLanguage(base) == "" && !otherThanSettings[ending[strings.LastIndexByte(ending, '.')+1:]]
}

var otherThanSettings = wordSet("md markdown rst adoc txt html htm json toml lock rb sh")

// settingsFound collects findings up to a limit.
type settingsFound struct {
	work     parseWork
	limit    int
	items    []engine.Observation
	overflow bool
	known    bool
}

func (f *settingsFound) add(found []configuredFinding, line int) {
	for _, one := range found {
		if len(f.items) >= f.limit {
			f.overflow = true
			return
		}
		f.items = append(f.items, one.observation("server_settings", line))
	}
}

// scanPostfix reads main.cf and master.cf. A line that starts with a blank goes
// on with the entry above it. In master.cf a setting follows -o.
func scanPostfix(ctx context.Context, raw []byte, limit int, p256 bool) ([]engine.Observation, bool, bool) {
	f := settingsFound{work: parseWork{ctx: ctx, p256: p256}, limit: limit}
	var entry postfixEntry
	line := 0
	for text := range strings.SplitSeq(string(raw), "\n") {
		if line++; ctx.Err() != nil || f.overflow {
			break
		}
		if line == 1 {
			text = strings.TrimPrefix(text, settingsBOM)
		}
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if text[0] != ' ' && text[0] != '\t' {
			f.postfixEntry(&entry)
			entry = postfixEntry{}
		}
		entry.lines = append(entry.lines, [2]int{entry.text.Len(), line})
		entry.text.WriteString(trimmed)
		entry.text.WriteByte(' ')
	}
	f.postfixEntry(&entry)
	return f.items, f.overflow, f.known
}

// A postfixEntry is a setting of main.cf or a service of master.cf, with all
// its lines put together.
type postfixEntry struct {
	text  strings.Builder
	lines [][2]int // Where each line starts in the text, and its number.
}

func (f *settingsFound) postfixEntry(entry *postfixEntry) {
	text := entry.text.String()
	if name, value, set := strings.Cut(text, "="); set {
		if name = strings.TrimSpace(name); !strings.ContainsAny(name, " \t") {
			f.postfix(name, value, entry.lines[0][1])
			return
		}
	}
	// -o name=value and -o { name = value } of a service.
	lines := entry.lines
	for at := 0; at < len(text) && f.work.more(); {
		next := strings.Index(text[at:], "-o")
		if next < 0 {
			return
		}
		option := at + next
		at = option + 2
		if option != 0 && text[option-1] != ' ' && text[option-1] != '\t' {
			continue
		}
		for at < len(text) && (text[at] == ' ' || text[at] == '\t') {
			at++
		}
		from, closing := at, " \t"
		if strings.HasPrefix(text[at:], "{") {
			from, closing = at+1, "}"
		}
		end := strings.IndexAny(text[from:], closing)
		if end < 0 {
			return // A bracket that nothing closes.
		}
		at = from + end
		if name, value, set := strings.Cut(text[from:at], "="); set {
			for len(lines) > 1 && lines[1][0] <= from {
				lines = lines[1:]
			}
			f.postfix(strings.TrimSpace(name), value, lines[0][1])
		}
	}
}

func (f *settingsFound) postfix(name, value string, line int) {
	var found []serverFinding
	program, setting, tls := strings.Cut(name, "_tls_")
	switch {
	case tls && (program == "smtp" || program == "smtpd" || program == "lmtp" || program == "tlsproxy"):
		switch strings.TrimPrefix(setting, "mandatory_") {
		case "protocols":
			found = postfixProtocols(&f.work, value)
		case "ciphers":
			found = postfixGrade(value)
		case "cipherlist": // Of old versions.
			found = cipherFindings(openSSLRisks(&f.work, value))
		default:
			return
		}
	case name == "tls_high_cipherlist" || name == "tls_medium_cipherlist":
		found = cipherFindings(openSSLRisks(&f.work, value))
	case name == "tls_eecdh_auto_curves" || name == "tls_eecdh_strong_curve" || name == "tls_eecdh_ultra_curve":
		found = groupFindings(&f.work, value)
	default:
		return
	}
	f.known = true
	if strings.Contains(value, "$") {
		return // The value of another setting, which is read where it stands.
	}
	f.add(asConfigured(found), line)
}

// postfixProtocols reads ">=TLSv1.2", "TLSv1.2, TLSv1.3" and "!SSLv2, !SSLv3".
// A list that only leaves versions out, or only names the newest one, allows
// all others. No version of SSL 2.0 is told from such a list, since the
// libraries of today have none.
func postfixProtocols(work *parseWork, value string) []serverFinding {
	var named, out, lowest, highest protocols
	sign := ""
	for word := range settingValues(work, value) {
		if word = sign + word; word == ">=" || word == "<=" || word == "!" {
			sign = word
			continue
		}
		sign = ""
		version := postfixVersion(strings.TrimLeft(word, "!<>="))
		switch word[0] {
		case '!':
			out |= version
		case '>', '<':
			if version == 0 {
				return nil // A version that this reader does not know.
			}
			if word[0] == '>' {
				lowest = version
			} else {
				highest = version
			}
		default:
			named |= version
		}
	}
	reason := " selected by the configured directive"
	if lowest != 0 || named == 0 && (highest != 0 || out != 0) {
		if lowest == 0 {
			lowest, reason = ssl3, " not left out by the configured directive"
		}
		if highest == 0 {
			highest = tls13
		}
		for version := lowest; version <= highest; version <<= 1 {
			named |= version
		}
	}
	var found []serverFinding
	for _, version := range protocolVersions {
		if named&version.bit&^out != 0 {
			found = append(found, version.finding(version.name+reason))
		}
	}
	return withNewTLS(found, named&^out&tls13 != 0)
}

// postfixVersion reads TLSv1.2 and its number, 0303.
func postfixVersion(text string) protocols {
	switch strings.TrimPrefix(strings.ToLower(text), "0x") {
	case "0300", "300":
		return ssl3
	case "0301", "301":
		return tls10
	case "0302", "302":
		return tls11
	case "0303", "303":
		return tls12
	case "0304", "304":
		return tls13
	}
	return protocolOption(text, false)
}

func postfixGrade(value string) []serverFinding {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "export":
		return cipherFindings(riskExport)
	case "null":
		return cipherFindings(riskNullEncryption)
	case "low":
		return []serverFinding{{algorithm: "legacy TLS", result: engine.AtRisk, reason: "low grade cipher option configured"}}
	}
	return nil
}

// scanCaddy reads a Caddyfile. The settings for TLS stand in a block of tls,
// key_type also at the top, and tls_curves where Caddy is the client.
func scanCaddy(ctx context.Context, raw []byte, limit int, p256 bool) ([]engine.Observation, bool, bool) {
	f := settingsFound{work: parseWork{ctx: ctx, p256: p256}, limit: limit}
	reader := caddyReader{work: &f.work, text: strings.TrimPrefix(string(raw), settingsBOM), line: 1}
	var blocks []string // The first word of each block that is open.
	for !f.overflow {
		words, line := reader.words()
		if len(words) == 0 {
			break
		}
		if words[0] == "}" {
			if len(blocks) != 0 {
				blocks = blocks[:len(blocks)-1]
			}
			continue
		}
		block := ""
		if len(blocks) != 0 {
			block = blocks[len(blocks)-1]
		}
		if values := words[1:]; len(values) != 0 {
			f.caddy(block, words[0], values, line)
		}
		if words[len(words)-1] == "{" {
			blocks = append(blocks, words[0])
		}
	}
	return f.items, f.overflow, f.known
}

// A caddyReader gives the words of a Caddyfile, line by line.
type caddyReader struct {
	work *parseWork
	text string
	line int
}

// words gives those of the next line that has any, and its number. A line can
// go on after a backslash, and a text in quotes or after <<END can have lines
// of its own.
func (r *caddyReader) words() ([]string, int) {
	var words []string
	line := r.line
	for r.text != "" && r.work.more() {
		switch c := r.text[0]; {
		case c == '\n':
			r.skip(1)
			if len(words) != 0 {
				return words, line
			}
			line = r.line
		case c == ' ' || c == '\t' || c == '\r':
			r.skip(1)
		case strings.HasPrefix(r.text, "\\\n"):
			r.skip(2)
		case strings.HasPrefix(r.text, "\\\r\n"):
			r.skip(3)
		case c == '#':
			r.skip(r.until("\n"))
		case c == '"' || c == '`':
			end := 1
			for end < len(r.text) && r.text[end] != c && r.work.more() {
				if r.text[end] == '\\' && c == '"' {
					end++
				}
				end++
			}
			end = min(end, len(r.text))
			words = append(words, r.text[1:end])
			r.skip(min(end+1, len(r.text)))
		case strings.HasPrefix(r.text, "<<") && r.heredoc():
			words = append(words, "<<")
		default:
			end := strings.IndexAny(r.text, " \t\r\n")
			if end < 0 {
				end = len(r.text)
			}
			words = append(words, r.text[:end])
			r.skip(end)
		}
	}
	return words, line
}

func (r *caddyReader) skip(size int) {
	r.line += strings.Count(r.text[:size], "\n")
	r.text = r.text[size:]
}

// until is where this sign stands next, or the end.
func (r *caddyReader) until(sign string) int {
	if at := strings.Index(r.text, sign); at >= 0 {
		return at
	}
	return len(r.text)
}

// heredoc moves past a text that starts with <<END and ends with a line that
// starts with END.
func (r *caddyReader) heredoc() bool {
	at := strings.IndexAny(r.text, " \t\r\n")
	if at < 3 || !strings.HasPrefix(strings.TrimPrefix(r.text[at:], "\r"), "\n") {
		return false
	}
	mark := r.text[2:at]
	at += strings.IndexByte(r.text[at:], '\n')
	for at < len(r.text) && r.work.more() {
		at++ // Past the line break.
		end := len(r.text)
		if next := strings.IndexByte(r.text[at:], '\n'); next >= 0 {
			end = at + next
		}
		if rest, ends := strings.CutPrefix(strings.TrimLeft(r.text[at:end], " \t"), mark); ends {
			r.skip(end - len(rest))
			return true
		}
		at = end
	}
	r.skip(len(r.text)) // Caddy does not start with such a file.
	return true
}

func (f *settingsFound) caddy(block, name string, values []string, line int) {
	var found []configuredFinding
	first := values[0]
	elsewhere := strings.HasPrefix(first, "{") && len(first) > 1 // {$TLS_VERSION}
	list := strings.Join(values, " ")
	snippet := strings.HasPrefix(block, "(") // It can be for a tls block: (modern) { curves x25519mlkem768 }.
	tls := block == "tls" || snippet
	switch {
	case name == "key_type" && (tls || block == "{"):
		switch size, rsa := strings.CutPrefix(first, "rsa"); {
		case elsewhere:
			found = unknownKey("", configuredElsewhere)
		case rsa:
			found = configuredClassical("RSA", "", keySize(size), "")
		case first == "ed25519":
			found = configuredClassical("Ed25519", "", 0, "signature")
		default:
			found = keyOfCurve(first, "")
		}
	case name == "protocols" && (block == "tls" || snippet && strings.HasPrefix(first, "tls")): // In servers they are h1 and h2.
		if found = unknownTLS(configuredElsewhere); !elsewhere {
			found = minimumTLS(first)
			if len(values) > 1 { // The newest one.
				switch newest := newestTLS(values[1]); {
				case len(newest) == 0 || newest[0].version == found[0].version && !found[0].listed:
				case found[0].algorithm == "TLS":
					found = newest
				default:
					found = append(found, newest...)
				}
			}
		}
	case name == "ciphers" && tls:
		found = fromDirective(&f.work, "ssl_ciphers", list)
	case name == "curves" && tls || name == "tls_curves":
		found = fromDirective(&f.work, "ssl_ecdh_curve", list)
	default:
		return
	}
	f.known = true
	f.add(found, line)
}

// A lighttpdCommand reads ssl.openssl.ssl-conf-cmd = ("MinProtocol" =>
// "TLSv1.2", "CipherString" => "HIGH"), whose pairs can stand on lines of their
// own. Pairs of other settings and of other programs are not read.
type lighttpdCommand struct{ open bool }

// read says if this part of a line belongs to such a setting.
func (c *lighttpdCommand) read(work *parseWork, directive string) ([]serverFinding, bool) {
	text := strings.TrimSpace(directive)
	if !c.open {
		const name = "ssl.openssl.ssl-conf-cmd"
		if len(text) < len(name) || !strings.EqualFold(text[:len(name)], name) {
			return nil, false
		}
		_, list, opened := strings.Cut(text[len(name):], "(")
		if !opened {
			return nil, true
		}
		text, c.open = list, true
	}
	if end := tomlDelimiter(work, text, ')'); end >= 0 {
		text, c.open = text[:end], false
	}
	var found []serverFinding
	for text != "" && work.more() {
		pair := text
		if end := tomlDelimiter(work, pair, ','); end >= 0 {
			pair, text = pair[:end], pair[end+1:]
		} else {
			text = ""
		}
		if name, value, paired := strings.Cut(pair, "=>"); paired {
			found = append(found, lighttpdPair(work, lighttpdText(name), lighttpdText(value))...)
		}
	}
	return found, true
}

func lighttpdPair(work *parseWork, name, value string) []serverFinding {
	switch strings.ToLower(name) {
	case "protocol":
		var found []serverFinding
		for _, one := range protocolFindings(work, value, true, false) {
			if one.reason == apacheImplicitSSLv2Reason {
				continue // OpenSSL has none any more.
			}
			one.reason = strings.Replace(one.reason, "Apache all", "ALL", 1)
			found = append(found, one)
		}
		return found
	case "minprotocol", "maxprotocol":
		return protocolFindings(work, value, false, strings.EqualFold(name, "minprotocol"))
	case "cipherstring", "ciphersuites":
		return cipherFindings(openSSLRisks(work, value))
	case "groups", "curves":
		return groupFindings(work, value)
	}
	return nil
}

// lighttpdText gives "HIGH:" + "!RC4" as one text. It is empty when a part of
// it comes from a variable.
func lighttpdText(text string) string {
	var whole strings.Builder
	for {
		text = strings.TrimLeft(text, " \t\r")
		if text == "" || text[0] != '"' {
			return ""
		}
		part, rest, closed := strings.Cut(text[1:], `"`)
		if !closed {
			return ""
		}
		whole.WriteString(part)
		if text = strings.TrimLeft(rest, " \t\r"); text == "" {
			return whole.String()
		}
		if text[0] != '+' {
			return ""
		}
		text = text[1:]
	}
}
