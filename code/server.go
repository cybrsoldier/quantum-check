// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

func namedServerSettings(name string) bool {
	switch strings.ToLower(path.Base(name)) {
	case "nginx.conf", "apache2.conf", "httpd.conf", "ssl.conf", "ssh_config", "sshd_config", "openssl.cnf", "haproxy.cfg", "lighttpd.conf", "main.cf", "master.cf", "postgresql.conf", "dovecot.conf", "redis.conf", "my.cnf":
		return true
	}
	if caddyFile(strings.ToLower(path.Base(name))) {
		return true
	}
	if !strings.EqualFold(path.Ext(name), ".conf") {
		return false
	}
	for directory := range strings.SplitSeq(path.Dir(name), "/") {
		switch directory {
		case "conf.d", "sites-enabled", "sites-available", "mods-enabled", "ssh_config.d", "sshd_config.d":
			return true
		}
	}
	return false
}

const apacheImplicitSSLv2Reason = "depends on the Apache version (2.4 removed SSLv2)"

func scanServerSettings(raw []byte, limit int) ([]engine.Observation, bool, bool) {
	return scanServerSettingsContext(context.Background(), raw, limit, false)
}

func scanServerSettingsContext(ctx context.Context, raw []byte, limit int, p256 bool) ([]engine.Observation, bool, bool) {
	work := parseWork{ctx: ctx, p256: p256}
	var items []engine.Observation
	var recognized bool
	var command lighttpdCommand
	read := func(directive string, line int) (full bool) {
		finding, known := command.read(&work, directive)
		if !known {
			finding, known = serverDirective(&work, directive)
		}
		recognized = recognized || known
		var guide string
		if len(finding) != 0 {
			guide = settingsOf(directive) // Once, because a long line can have many findings.
		}
		for _, f := range finding {
			if len(items) >= limit {
				return true
			}
			purpose := f.purpose
			if purpose == "" {
				purpose = "protocol_configuration"
			}
			reason := f.reason
			if reason != apacheImplicitSSLv2Reason && reason != engine.HybridSettingReason {
				reason += "; build support, effective policy and runtime use remain unobserved"
			}
			items = append(items, engine.Observation{Source: "server_settings", Kind: configuredKind(f.listed), Confidence: "CONFIRMED",
				Purpose: purpose, Algorithm: f.algorithm, ProtocolVersion: f.version, Result: f.result, Line: line,
				Reason: reason, Fix: guide, Parameter: f.parameter, Bits: f.bits})
		}
		return false
	}
	var open strings.Builder // A setting for NGINX that goes on in the next line.
	openLine, oneValue := 0, false
	for line, lineNumber := range settingsLines(string(raw)) {
		if ctx.Err() != nil {
			break
		}
		for directive, ended := range settingsDirectives(&work, line) {
			at := lineNumber
			if openLine != 0 {
				first := wordAtStart(directive)
				if first == "" || oneValue || protocolOption(strings.Trim(first, "\"'"), false) != 0 {
					open.WriteByte(' ')
					open.WriteString(directive)
					if !ended && (first == "" || !oneValue) {
						continue
					}
					directive, at, ended = open.String(), openLine, true
				} else if read(open.String(), openLine) {
					return items, true, recognized
				}
				openLine = 0
			}
			if more, one := goesOn(directive); more && !ended {
				open.Reset()
				open.WriteString(directive)
				openLine, oneValue = lineNumber, one
				continue
			}
			if read(directive, at) {
				return items, true, recognized
			}
		}
	}
	if openLine != 0 && read(open.String(), openLine) {
		return items, true, recognized
	}
	return items, false, recognized
}

// goesOn says if NGINX looks for the rest of a setting in the next line, because
// it ends one with a semicolon and not with the line. A list of versions can
// have any length, and the others have one value.
func goesOn(directive string) (more, oneValue bool) {
	name := strings.ToLower(strings.TrimSpace(directive))
	oneValue = name == "ssl_ciphers" || name == "ssl_ecdh_curve"
	return oneValue || wordAtStart(name) == "ssl_protocols", oneValue
}

// longSettings are the settings of Apache and OpenSSL that go on in the next
// line after a backslash. In other programs, a line can end with the name of a
// folder on Windows, such as C:\data\.
var longSettings = map[string]bool{"sslprotocol": true, "sslciphersuite": true, "sslopensslconfcmd": true,
	"cipherstring": true, "ciphersuites": true, "minprotocol": true, "maxprotocol": true, "groups": true, "curves": true}

// settingsLines gives each line with its number. A setting that goes on in the
// next line is one line with the first number.
func settingsLines(text string) func(func(string, int) bool) {
	return func(yield func(string, int) bool) {
		text = strings.TrimPrefix(text, settingsBOM)
		var open strings.Builder
		first, number := 0, 0
		for line := range strings.SplitSeq(text, "\n") {
			number++
			part, more := strings.CutSuffix(strings.TrimSuffix(line, "\r"), "\\")
			if more && first == 0 {
				name, _, _ := strings.Cut(wordAtStart(part), "=")
				more = longSettings[strings.ToLower(name)]
			}
			more = more && !strings.HasSuffix(part, "\\")
			if more {
				if first == 0 {
					first = number
				}
				open.WriteString(part)
				continue
			}
			if first == 0 {
				if !yield(line, number) {
					return
				}
				continue
			}
			open.WriteString(line)
			if !yield(open.String(), first) {
				return
			}
			open.Reset()
			first = 0
		}
		if first != 0 {
			yield(open.String(), first)
		}
	}
}

func wordAtStart(text string) string {
	text = strings.TrimSpace(text)
	if end := strings.IndexAny(text, " \t\r"); end >= 0 {
		return text[:end]
	}
	return text
}

func configuredKind(listed bool) string {
	if listed {
		return engine.Inventory
	}
	return "CONFIGURED"
}

// NGINX can put more than one directive on a line. Split only at unquoted
// delimiters; quoted values and comments cannot introduce a directive. The
// second value says if such a delimiter ended it.
func settingsDirectives(work *parseWork, line string) func(func(string, bool) bool) {
	return func(yield func(string, bool) bool) {
		if strings.HasPrefix(strings.TrimSpace(line), ";") {
			return
		}
		var quote rune
		var escaped bool
		start := 0
		for i, r := range line {
			if !work.more() {
				return
			}
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case quote != 0:
				if r == quote {
					quote = 0
				}
			case r == '"' || r == '\'':
				quote = r
			case r == '#':
				yield(line[start:i], false)
				return
			case r == ';' || r == '{' || r == '}':
				if !yield(line[start:i], true) {
					return
				}
				start = i + 1
			}
		}
		if quote == 0 {
			yield(line[start:], false)
		}
	}
}

// settingsOf says which guide is about the program that reads a directive.
func settingsOf(directive string) string {
	key := strings.ToLower(strings.TrimSpace(directive))
	switch {
	case strings.HasPrefix(key, "ssl_"):
		// PostgreSQL, which has no guide yet, can have an equals sign after the
		// name. NGINX has none.
		name := key[:max(strings.IndexAny(key, " \t\r="), 0)]
		if name == "ssl_min_protocol_version" || name == "ssl_max_protocol_version" || name == "ssl_min_protocol" || strings.HasPrefix(strings.TrimLeft(key[len(name):], " \t\r"), "=") {
			return ""
		}
		return "nginx"
	case strings.HasPrefix(key, "ssl-"), strings.HasPrefix(key, "ssl."): // HAProxy and lighttpd, which have no guide yet.
		return ""
	case strings.HasPrefix(key, "ssl"):
		return "apache"
	}
	for _, name := range []string{"kexalgorithms", "hostkeyalgorithms", "pubkeyaccepted", "hostbasedaccepted", "casignature", "ciphers ", "ciphers\t", "macs"} {
		if strings.HasPrefix(key, name) {
			return "openssh"
		}
	}
	return ""
}

type serverFinding struct {
	algorithm string
	result    string
	reason    string
	purpose   string
	version   string
	parameter string
	bits      int
	listed    bool // It is only for the inventory.
}

// p256Setting is a list that names P-256. Only quantum-check p256 asks for it.
func p256Setting(purpose string) serverFinding {
	return serverFinding{algorithm: "ECC", parameter: "P-256", bits: 256, purpose: purpose, result: engine.AtRisk, reason: "P-256 named by the configured directive"}
}

func serverDirective(work *parseWork, directive string) ([]serverFinding, bool) {
	directive = strings.TrimSpace(directive)
	end := strings.IndexAny(directive, " \t\r=")
	if end < 0 {
		return nil, false
	}
	key := strings.ToLower(directive[:end])
	value := strings.TrimLeft(directive[end:], " \t\r=")
	switch key {
	case "sslprotocol":
		return protocolFindings(work, lastChoice(work, value), true, false), true
	case "ssl_protocols", "maxprotocol", "ssl_max_protocol_version", "tls-protocols", "tls_version", "tls-version": // MySQL takes both.
		return protocolFindings(work, value, false, false), true
	case "minprotocol", "ssl_min_protocol_version", "ssl_min_protocol":
		return protocolFindings(work, value, false, true), true
	case "ssl_ciphers", "sslciphersuite", "cipherstring", "ciphersuites", "ssl-default-bind-ciphers", "ssl-default-server-ciphers":
		return cipherFindings(openSSLRisks(work, value)), true
	case "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "hostbasedacceptedalgorithms", "casignaturealgorithms":
		return sshFindings(work, value, "keys"), true
	case "ciphers", "macs":
		return sshFindings(work, value, key), true
	case "ssl-default-bind-options", "ssl-default-server-options", "bind", "server", "default-server", "server-template":
		// NGINX has a server too, so only a line with a TLS setting is known.
		found := haproxyFindings(work, value)
		return found, len(found) != 0
	case "ssl.cipher-list": // This one and the next two are of lighttpd.
		return cipherFindings(openSSLRisks(work, value)), true
	case "ssl.use-sslv2", "ssl.use-sslv3":
		if !strings.EqualFold(lighttpdText(value), "enable") {
			return nil, true
		}
		return protocolFindings(work, strings.TrimPrefix(key, "ssl.use-"), false, false), true
	case "ssl.ec-curve":
		return groupFindings(work, value), true
	case "ssl_ecdh_curve", "groups", "curves", "sslopensslconfcmd", "ssl-default-bind-curves", "ssl-default-server-curves":
		// Only a post quantum group is a finding. Other groups say nothing new.
		found := groupFindings(work, value)
		return found, len(found) != 0
	default:
		return nil, false
	}
}

var haproxyVersions = map[string]string{"sslv3": "SSLv3", "tlsv10": "TLSv1.0", "tlsv11": "TLSv1.1", "tlsv12": "TLSv1.2"}

// haproxyFindings reads the TLS settings of an HAProxy line. They can stand
// anywhere in it, each with its value in the next word.
func haproxyFindings(work *parseWork, value string) []serverFinding {
	var found, newest []serverFinding
	setting := ""
	without, limits := map[string]bool{}, false
	for word := range strings.FieldsSeq(value) {
		if !work.more() {
			break
		}
		switch word {
		case "no-tlsv13", "no-tlsv12", "no-tlsv11":
			without[word[len("no-"):]] = true
		case "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12", "force-tlsv13": // The oldest and the newest in one word.
			newest, limits = protocolFindings(work, haproxyVersions[word[len("force-"):]], false, false), true
		case "ssl-min-ver", "ssl-max-ver":
			limits = true
		}
		switch setting {
		case "ssl-min-ver":
			found = append(found, protocolFindings(work, word, false, true)...)
		case "ssl-max-ver":
			newest = protocolFindings(work, word, false, false)
		case "ciphers":
			found = append(found, cipherFindings(openSSLRisks(work, word))...)
		case "curves":
			found = append(found, groupFindings(work, word)...)
		}
		setting = word
	}
	if without["tlsv13"] && !limits { // HAProxy passes over this word beside one that names a version.
		left := "tlsv12"
		for _, name := range []string{"tlsv12", "tlsv11"} {
			if left == name && without[name] {
				left = map[string]string{"tlsv12": "tlsv11", "tlsv11": "tlsv10"}[name]
			}
		}
		newest = protocolFindings(work, haproxyVersions[left], false, false)
	}
	if len(newest) == 0 || newest[0].version == "1.3" {
		return found
	}
	// The oldest version says less now, because TLS 1.3 is out.
	found = slices.DeleteFunc(found, func(f serverFinding) bool { return f.algorithm == "TLS" || f.version == newest[0].version })
	return append(found, newest...)
}

func settingValues(work *parseWork, value string) func(func(string) bool) {
	return func(yield func(string) bool) {
		start := 0
		for i := range len(value) {
			if !work.more() {
				return
			}
			switch value[i] {
			case ' ', '\t', '\r', ',', ':', ';', '"', '\'':
				if i > start && !yield(value[start:i]) {
					return
				}
				start = i + 1
			}
		}
		if len(value) > start {
			yield(value[start:])
		}
	}
}

type protocols uint8

const (
	ssl2 protocols = 1 << iota
	ssl3
	tls10
	tls11
	tls12
	tls13
	allApacheProtocols = ssl2 | ssl3 | tls10 | tls11 | tls12 | tls13
)

func protocolOption(option string, apache bool) protocols {
	switch strings.ToLower(option) {
	case "sslv2", "sslv2.0":
		return ssl2
	case "sslv3", "sslv3.0":
		return ssl3
	case "tlsv1", "tlsv1.0":
		return tls10
	case "tlsv1.1":
		return tls11
	case "tlsv1.2":
		return tls12
	case "tlsv1.3":
		return tls13
	case "all":
		if apache {
			// Older Apache builds include SSLv2. The directive alone does not
			// establish which server and library versions are actually in use.
			return allApacheProtocols
		}
	}
	return 0
}

// lastChoice leaves out what Apache does not use: a version without a sign takes
// the place of all that stand before it.
func lastChoice(work *parseWork, value string) string {
	var words []string
	for item := range settingValues(work, value) {
		if protocolOption(item, true) != 0 {
			words = words[:0]
		}
		words = append(words, item)
	}
	return strings.Join(words, " ")
}

// protocolFindings gives the versions that a setting names. When it names the
// oldest one, every newer one is allowed too.
func protocolFindings(work *parseWork, value string, apache, oldest bool) []serverFinding {
	var wanted, byAll protocols
	for item := range settingValues(work, value) {
		name, remove := strings.CutPrefix(item, "-")
		if !remove {
			name, _ = strings.CutPrefix(item, "+")
		}
		option := protocolOption(name, apache)
		switch {
		case remove:
			wanted &^= option
			byAll &^= option
		case option == allApacheProtocols:
			byAll |= option &^ wanted
			wanted |= option
		default:
			wanted |= option
			byAll &^= option
		}
	}
	var found []serverFinding
	for _, option := range protocolVersions {
		if wanted&option.bit == 0 {
			continue
		}
		one := option.finding(option.name + " selected by the configured directive")
		if byAll&option.bit != 0 {
			one.reason = "Apache all can select " + option.name
			if option.bit == ssl2 {
				one.result, one.reason = engine.Unknown, apacheImplicitSSLv2Reason
			}
		}
		found = append(found, one)
	}
	return withNewTLS(found, oldest || wanted&tls13 != 0)
}

// withNewTLS judges TLS 1.2 and TLS 1.3. When TLS 1.3 is allowed, they are only
// there for the inventory: nobody has to answer a question about a good
// setting. TLS 1.2 alone keeps the post quantum key exchange out.
func withNewTLS(found []serverFinding, newest bool) []serverFinding {
	for i := range found {
		if found[i].algorithm != "TLS" {
			continue
		}
		if newest {
			found[i].listed = true
		} else {
			found[i].reason = engine.NoTLS13
		}
	}
	return found
}

type protocolVersion struct {
	bit           protocols
	name, version string
}

var protocolVersions = [...]protocolVersion{
	{ssl2, "SSLv2", "SSL 2.0"}, {ssl3, "SSLv3", "SSL 3.0"}, {tls10, "TLS 1.0", "1.0"},
	{tls11, "TLS 1.1", "1.1"}, {tls12, "TLS 1.2", "1.2"}, {tls13, "TLS 1.3", "1.3"},
}

func (v protocolVersion) finding(reason string) serverFinding {
	algorithm, result := "TLS", engine.Unknown
	if v.bit < tls12 {
		algorithm, result = "legacy TLS", engine.AtRisk
	}
	return serverFinding{algorithm: algorithm, version: v.version, result: result, reason: reason}
}

type cipherRisks uint8

const (
	riskRC4 cipherRisks = 1 << iota
	riskDES
	risk3DES
	riskMD5
	riskNullEncryption
	riskNullAuth
	riskExport
)

var cipherKinds = [...]struct {
	bit       cipherRisks
	algorithm string
	reason    string
}{
	{riskRC4, "RC4", "RC4 cipher option configured"},
	{riskDES, "DES", "single DES cipher option configured"},
	{risk3DES, "3DES", "triple DES cipher option configured"},
	{riskMD5, "MD5", "MD5 option configured"},
	{riskNullEncryption, "legacy TLS", "null encryption cipher option configured"},
	{riskNullAuth, "legacy TLS", "unauthenticated cipher option configured"},
	{riskExport, "legacy TLS", "export-grade cipher option configured"},
}

func cipherFindings(risks cipherRisks) []serverFinding {
	var found []serverFinding
	for _, kind := range cipherKinds {
		if risks&kind.bit != 0 {
			found = append(found, serverFinding{algorithm: kind.algorithm, result: engine.AtRisk, reason: kind.reason})
		}
	}
	return found
}

func cipherComponent(component string) cipherRisks {
	switch component {
	case "RC4", "ARCFOUR", "ARCFOUR128", "ARCFOUR256":
		return riskRC4
	case "DES":
		return riskDES
	case "3DES", "CBC3", "DES3":
		return risk3DES
	case "MD5":
		return riskMD5
	case "NULL", "ENULL":
		return riskNullEncryption
	case "ANULL", "ANON", "ADH", "AECDH":
		return riskNullAuth
	case "EXPORT", "EXPORT40", "EXPORT56", "EXP":
		return riskExport
	default:
		return 0
	}
}

func cipherNameRisks(name string) cipherRisks {
	var risks cipherRisks
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == '+' }) {
		risks |= cipherComponent(part)
	}
	if risks&risk3DES != 0 {
		risks &^= riskDES
	}
	return risks
}

func cipherSelectorGroup(name string) cipherRisks {
	switch name {
	case "RC4", "DES", "3DES", "MD5", "NULL", "ENULL", "ANULL", "EXPORT", "EXP":
		return cipherComponent(name)
	}
	return 0
}

type cipherSelection struct {
	risks cipherRisks
	index int
	half  string // The first word of its name, such as ADH.
}

// Track explicit weak additions, their removals and known single-selector
// groups. OpenSSL defaults, availability and intersection expansion are
// outside this textual check.
func openSSLRisks(work *parseWork, value string) cipherRisks {
	selected := make(map[string]cipherSelection)
	permanent := make(map[string]bool)
	var permanentlyRemoved cipherRisks
	var groupRemoved [len(cipherKinds)]int
	anonymous := map[string]int{} // When ADH and AECDH were taken out, which are two halves of a group.
	index := 0
	for token := range settingValues(work, value) {
		index++
		token = strings.ToUpper(token)
		name := strings.TrimPrefix(strings.TrimPrefix(token, "!"), "-")
		switch token[0] {
		case '+', '@':
			// OpenSSL's leading plus only reorders already selected ciphers.
		case '!', '-':
			delete(selected, name)
			group := cipherSelectorGroup(name)
			for j, kind := range cipherKinds {
				if group == kind.bit {
					groupRemoved[j] = index
				}
			}
			if name == "ADH" || name == "AECDH" {
				anonymous[name] = index
			}
			if token[0] == '!' {
				permanent[name] = true
				permanentlyRemoved |= group
			}
		default:
			risks := cipherNameRisks(name)
			half, _, _ := strings.Cut(name, "-")
			if risks != 0 && !permanent[name] && risks&permanentlyRemoved == 0 && !(risks&riskNullAuth != 0 && permanent[half]) {
				selected[name] = cipherSelection{risks: risks, index: index, half: half}
			}
		}
	}
	var risks cipherRisks
	for _, item := range selected {
		if !work.more() {
			break
		}
		removed := anonymous[item.half] > item.index
		for j, kind := range cipherKinds {
			removed = removed || item.risks&kind.bit != 0 && groupRemoved[j] > item.index
		}
		if !removed {
			risks |= item.risks
		}
	}
	return risks
}

// groupFindings reads the key exchange groups of NGINX, Apache and OpenSSL.
func groupFindings(work *parseWork, value string) []serverFinding {
	var names []string
	p256 := false
	for name := range settingValues(work, value) {
		for part := range strings.SplitSeq(name, "/") { // OpenSSL 3.5 separates groups of one kind with a slash.
			switch strings.ToLower(strings.Trim(part, "*?")) {
			case "prime256v1", "secp256r1", "p-256", "curvep256":
				p256 = work.p256
			}
			for _, known := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
				if strings.EqualFold(strings.Trim(part, "*?"), known) {
					names = append(names, known)
				}
			}
		}
	}
	found := hybrids(names)
	if p256 {
		found = append(found, p256Setting("key_establishment"))
	}
	return found
}

// hybrids gives one finding for each new method, however often it is named.
func hybrids(names []string) []serverFinding {
	var found []serverFinding
	for i, name := range names {
		if !slices.Contains(names[:i], name) {
			found = append(found, serverFinding{algorithm: name, result: engine.Unknown, reason: engine.HybridSettingReason, purpose: "key_establishment"})
		}
	}
	return found
}

func sshFindings(work *parseWork, value, kind string) []serverFinding {
	// OpenSSH applies the leading operator to the entire comma-separated
	// list. A removal list does not configure any of its named entries.
	value = strings.TrimLeft(value, " \t\r\"'")
	if strings.HasPrefix(value, "-") {
		return nil
	}
	if strings.HasPrefix(value, "+") || strings.HasPrefix(value, "^") {
		value = value[1:]
	}
	var risks cipherRisks
	var sha1, hmacSHA1 bool
	var newMethods []string
	var p256Exchange, p256Signs bool
	for name := range settingValues(work, value) {
		if strings.HasPrefix(name, "+") || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "^") {
			continue
		}
		switch kind {
		case "ciphers":
			risks |= cipherNameRisks(strings.ToUpper(name))
		case "macs":
			switch strings.ToLower(name) {
			case "hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com":
				hmacSHA1 = true
			default:
				risks |= cipherNameRisks(strings.ToUpper(name)) & riskMD5
			}
		default:
			switch strings.ToLower(name) {
			case "ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "diffie-hellman-group1-sha1",
				"diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1":
				sha1 = true
			case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384":
				newMethods = append(newMethods, "ML-KEM")
			case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
				newMethods = append(newMethods, "NTRU Prime")
			case "ecdh-sha2-nistp256":
				p256Exchange = work.p256
			case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
				"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
				p256Signs = work.p256
			}
		}
	}
	if kind == "keys" {
		found := hybrids(newMethods)
		if sha1 {
			found = append(found, serverFinding{algorithm: "SHA-1", result: engine.AtRisk, reason: "SHA-1 based SSH option configured"})
		}
		if p256Exchange {
			found = append(found, p256Setting("key_establishment"))
		}
		if p256Signs {
			found = append(found, p256Setting("signature"))
		}
		return found
	}
	found := cipherFindings(risks)
	if kind == "macs" {
		for i := range found {
			found[i].purpose = "mac"
		}
	}
	if hmacSHA1 {
		found = append(found, serverFinding{algorithm: "HMAC-SHA-1", result: engine.AtRisk,
			reason: "legacy HMAC-SHA-1 option configured", purpose: "mac"})
	}
	return found
}
