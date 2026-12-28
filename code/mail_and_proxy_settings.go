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

func caddyFile(base string) bool {
	return base == "caddyfile" || strings.HasPrefix(base, "caddyfile.") || strings.HasSuffix(base, ".caddyfile")
}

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
// on with the setting above it. In master.cf a setting follows -o.
func scanPostfix(ctx context.Context, raw []byte, limit int, p256 bool) ([]engine.Observation, bool, bool) {
	f := settingsFound{work: parseWork{ctx: ctx, p256: p256}, limit: limit}
	name, value, from := "", []string(nil), 0
	end := func() {
		if name != "" {
			f.postfix(name, strings.Join(value, " "), from)
		}
		name, value = "", nil
	}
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
			end()
			if key, rest, set := strings.Cut(trimmed, "="); set {
				if key = strings.TrimSpace(key); !strings.ContainsAny(key, " \t") {
					name, value, from = key, []string{rest}, line
					continue
				}
			}
		} else if name != "" {
			value = append(value, trimmed)
			continue
		}
		f.postfixOptions(trimmed, line)
	}
	end()
	return f.items, f.overflow, f.known
}

// postfixOptions reads -o name=value and -o { name = value }.
func (f *settingsFound) postfixOptions(text string, line int) {
	for f.work.more() {
		at := strings.Index(text, "-o")
		if at < 0 {
			return
		}
		option := at == 0 || text[at-1] == ' ' || text[at-1] == '\t'
		if text = text[at+2:]; !option {
			continue
		}
		text = strings.TrimLeft(text, " \t")
		setting := ""
		if inside, open := strings.CutPrefix(text, "{"); open {
			setting, text, _ = strings.Cut(inside, "}")
		} else if stop := strings.IndexAny(text, " \t"); stop >= 0 {
			setting, text = text[:stop], text[stop:]
		} else {
			setting, text = text, ""
		}
		if key, value, set := strings.Cut(setting, "="); set {
			f.postfix(strings.TrimSpace(key), value, line)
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
// A list that only leaves versions out allows all others. No version of SSL 2.0
// is told from such a list, since the libraries of today have none.
func postfixProtocols(work *parseWork, value string) []serverFinding {
	var named, out, lowest, highest protocols
	sign := ""
	for word := range settingValues(work, value) {
		if word = sign + word; word == ">=" || word == "<=" || word == "!" {
			sign = word
			continue
		}
		sign = ""
		version := protocolOption(strings.TrimLeft(word, "!<>="), false)
		switch word[0] {
		case '!':
			out |= version
		case '>':
			lowest = version
		case '<':
			highest = version
		default:
			named |= version
		}
	}
	reason := " selected by the configured directive"
	switch {
	case lowest != 0:
		if highest == 0 {
			highest = tls13
		}
		for version := lowest; version <= highest; version <<= 1 {
			named |= version
		}
	case highest != 0:
		named |= highest
	case named == 0 && out != 0:
		named, reason = ssl3|tls10|tls11|tls12|tls13, " not left out by the configured directive"
	}
	var found []serverFinding
	for _, version := range protocolVersions {
		if named&version.bit&^out != 0 {
			found = append(found, version.finding(version.name+reason))
		}
	}
	return found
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
	var blocks []string // The first word of each block that is open.
	line := 0
	for text := range strings.SplitSeq(string(raw), "\n") {
		if line++; ctx.Err() != nil || f.overflow {
			break
		}
		if line == 1 {
			text = strings.TrimPrefix(text, settingsBOM)
		}
		words := caddyWords(&f.work, text)
		if len(words) == 0 {
			continue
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

// caddyWords gives the words of a line up to a comment. Quotes keep words
// together.
func caddyWords(work *parseWork, line string) []string {
	var words []string
	for work.more() {
		line = strings.TrimLeft(line, " \t\r")
		if line == "" || line[0] == '#' {
			break
		}
		if quote := line[0]; quote == '"' || quote == '`' {
			text, rest, _ := strings.Cut(line[1:], string(quote))
			words, line = append(words, text), rest
			continue
		}
		end := strings.IndexAny(line, " \t\r")
		if end < 0 {
			end = len(line)
		}
		words, line = append(words, line[:end]), line[end:]
	}
	return words
}

func (f *settingsFound) caddy(block, name string, values []string, line int) {
	var found []configuredFinding
	first := values[0]
	elsewhere := strings.HasPrefix(first, "{") && len(first) > 1 // {$TLS_VERSION}
	list := strings.Join(values, " ")
	switch {
	case name == "key_type" && (block == "tls" || block == "{"):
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
	case name == "protocols" && block == "tls":
		if found = unknownTLS(configuredElsewhere); !elsewhere {
			found = minimumTLS(first)
		}
	case name == "ciphers" && block == "tls":
		found = fromDirective(&f.work, "ssl_ciphers", list)
	case name == "curves" && block == "tls" || name == "tls_curves":
		found = fromDirective(&f.work, "ssl_ecdh_curve", list)
	default:
		return
	}
	f.known = true
	f.add(found, line)
}

// lighttpdFindings reads the pairs of ssl.openssl.ssl-conf-cmd, as in
// ("MinProtocol" => "TLSv1.2", "CipherString" => "HIGH"). They can stand on
// lines of their own.
func lighttpdFindings(work *parseWork, directive string) (found []serverFinding, known bool) {
	parts := strings.Split(directive, "=>")
	for i, part := range parts[1:] {
		if !work.more() {
			break
		}
		name, value := lastQuoted(parts[i]), firstQuoted(part)
		switch strings.ToLower(name) {
		case "protocol":
			for _, one := range protocolFindings(work, value, true) {
				if one.reason == apacheImplicitSSLv2Reason {
					continue // OpenSSL has none any more.
				}
				one.reason = strings.Replace(one.reason, "Apache all", "ALL", 1)
				found = append(found, one)
			}
		case "minprotocol", "maxprotocol":
			found = append(found, protocolFindings(work, value, false)...)
		case "cipherstring", "ciphersuites":
			found = append(found, cipherFindings(openSSLRisks(work, value))...)
		case "groups", "curves":
			found = append(found, groupFindings(work, value)...)
		default:
			continue
		}
		known = true
	}
	return found, known
}

func firstQuoted(text string) string {
	if text = strings.TrimLeft(text, " \t"); text == "" || text[0] != '"' {
		return ""
	}
	text, _, _ = strings.Cut(text[1:], `"`)
	return text
}

func lastQuoted(text string) string {
	text, quoted := strings.CutSuffix(strings.TrimRight(text, " \t"), `"`)
	if !quoted {
		return ""
	}
	return text[strings.LastIndexByte(text, '"')+1:]
}
