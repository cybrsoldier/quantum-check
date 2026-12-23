// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const protectedSettingsGap = "settings coverage stopped at a protected material marker"
const nonTextSiteSettingsScope = "site settings input is not text"
const unrecognizedSiteSettingsScope = "no supported site settings directive was found in the bounded prefix"
const settingsBOM = "\ufeff"
const settingsReadBlockSize = 4096
const defaultSiteProbeBytes = 64 << 10

var settingsKeyNames = [...]string{"privatekey", "presharedkey", "private_key", "preshared_key", "private-key", "preshared-key"}
var settingsSecretAssignments = [...]string{
	"secret", "psk", "password", "private_key_passwd", "sae_password", "wep_key0", "wep_key1", "wep_key2", "wep_key3",
	"wpa_passphrase", "wpa_psk", "auth_server_shared_secret", "pin",
}

var settingsKeyMarkers = [...]string{
	"<key>", "<tls-auth>", "<tls-crypt>", "<tls-crypt-v2>", "<secret>", "<auth-gen-token-secret>", "<pkcs12>",
	"<auth-user-pass>", "<http-proxy-user-pass>", "[vpn-secrets]",
	"-----begin private key-----", "-----begin encrypted private key-----", "-----begin rsa private key-----", //gitleaks:allow
	"-----begin ec private key-----", "-----begin dsa private key-----", "-----begin openssh private key-----", //gitleaks:allow
	"-----begin openvpn static key v1-----", "-----begin openvpn tls-crypt-v2 client key-----", "-----begin openvpn tls-crypt-v2 server key-----",
}

// settingsKeyPrefix matches a line's leading protected marker before its
// value. Secret assignments require an equals sign after optional spaces.
func settingsKeyPrefix(prefix []byte) (protected, pending, waitingForEquals bool) {
	for _, name := range settingsKeyNames {
		if len(prefix) <= len(name) {
			pending = pending || bytes.EqualFold(prefix, []byte(name[:len(prefix)]))
		} else if len(prefix) == len(name)+1 && strings.ContainsRune(" \t\r\n=", rune(prefix[len(name)])) &&
			bytes.EqualFold(prefix[:len(name)], []byte(name)) {
			return true, false, false
		}
	}
	for _, name := range settingsSecretAssignments {
		if len(prefix) <= len(name) {
			pending = pending || bytes.EqualFold(prefix, []byte(name[:len(prefix)]))
		} else if len(prefix) == len(name)+1 && bytes.EqualFold(prefix[:len(name)], []byte(name)) {
			last := prefix[len(name)]
			return last == '=', false, settingsSpace(last)
		}
	}
	for _, marker := range settingsKeyMarkers {
		if len(prefix) <= len(marker) && bytes.EqualFold(prefix, []byte(marker[:len(prefix)])) {
			if len(prefix) == len(marker) {
				return true, false, false
			}
			pending = true
		}
	}
	return false, pending, false
}

func settingsSpace(char byte) bool {
	return char == ' ' || char == '\t'
}

// Legacy IPsec permits optional selectors before a whitespace-delimited
// ": PSK" token. Ignore colons in quotes, comments and address literals.
type ipsecPSKPrefix struct {
	quote   byte
	escaped bool
	comment bool
	match   int
}

func (p *ipsecPSKPrefix) next(char byte, afterSpace bool) bool {
	if p.match != 0 {
		const marker = "psk"
		switch {
		case p.match == 1 && settingsSpace(char):
			p.match++
			return false
		case p.match == 2 && settingsSpace(char):
			return false
		case p.match >= 2 && p.match < len(marker)+2 &&
			(char|0x20) == marker[p.match-2]:
			p.match++
			return false
		case p.match == len(marker)+2 && (settingsSpace(char) || char == '\r' || char == '\n'):
			return true
		}
		p.match = 0
	}
	switch {
	case p.comment:
	case p.escaped:
		p.escaped = false
	case char == '\\':
		p.escaped = true
	case p.quote != 0:
		if char == p.quote {
			p.quote = 0
		}
	case char == '\'' || char == '"':
		p.quote = char
	case char == '#' && afterSpace:
		p.comment = true
	case char == ':' && afterSpace:
		p.match = 1
	}
	return false
}

// readSettingsPrefix requires a bounded input. A single scratch block can
// read ahead, but only bytes through the first marker are examined or copied.
// Discard its entire line and wipe the scratch block before returning.
func readSettingsPrefix(ctx context.Context, input io.Reader) ([]byte, bool, error) {
	var data []byte
	var scratch [settingsReadBlockSize]byte
	defer clear(scratch[:])
	lineStart, prefixStart := 0, 0
	probing, waitingForEquals := true, false
	var ipsec ipsecPSKPrefix
	for {
		if err := ctx.Err(); err != nil {
			clear(data)
			return nil, false, err
		}
		n, readErr := input.Read(scratch[:])
		if err := ctx.Err(); err != nil {
			clear(data)
			return nil, false, err
		}
		for _, char := range scratch[:n] {
			afterSpace := len(data) == prefixStart || settingsSpace(data[len(data)-1])
			data = append(data, char)
			if lineStart == 0 && len(data) <= len(settingsBOM) && bytes.Equal(data, []byte(settingsBOM[:len(data)])) {
				prefixStart = len(data)
				continue
			}
			var protected bool
			switch {
			case waitingForEquals:
				protected = char == '='
				waitingForEquals = settingsSpace(char)
			case probing && prefixStart == len(data)-1 && strings.ContainsRune(" \t#;", rune(char)):
				prefixStart++
			case probing:
				protected, probing, waitingForEquals = settingsKeyPrefix(data[prefixStart:])
			}
			sectionStart := char == '{' && ipsec.quote == 0 && !ipsec.escaped && !ipsec.comment
			if protected || ipsec.next(char, afterSpace) {
				clear(data[lineStart:])
				return data[:lineStart:lineStart], true, nil
			}
			if sectionStart {
				prefixStart = len(data)
				probing, waitingForEquals = true, false
			}
			if char == '\n' {
				lineStart, prefixStart = len(data), len(data)
				probing, waitingForEquals = true, false
				ipsec = ipsecPSKPrefix{}
			}
		}
		switch readErr {
		case nil:
		case io.EOF:
			return data, false, nil
		default:
			clear(data)
			return nil, false, readErr
		}
	}
}

// Use the same input descriptor and account for probe bytes once. Replaying
// the safe prefix through the marker reader also checks lines crossing the
// probe boundary.
func readSiteSettings(ctx context.Context, input *io.LimitedReader, size, probeBytes int64) ([]byte, bool, string, error) {
	fileBudget := input.N
	probeLimit := min(size, probeBytes, fileBudget)
	probe := &io.LimitedReader{R: input, N: probeLimit}
	prefix, protected, err := readSettingsPrefix(ctx, probe)
	prefix, scope, err := inspectSiteSettingsText(ctx, prefix, probeLimit, protected, err)
	if err != nil || scope != "" || protected || size == probeLimit {
		return prefix, protected, scope, err
	}
	// The final line may be partial. Give only complete lines to the detector.
	sample := prefix[:bytes.LastIndexByte(prefix, '\n')+1]
	if _, _, recognized := scanServerSettingsContext(ctx, sample, 0, false); !recognized {
		clear(prefix)
		if probeLimit < probeBytes {
			return nil, false, fileByteBudgetGap, ctx.Err()
		}
		return nil, false, unrecognizedSiteSettingsScope, ctx.Err()
	}
	if size > fileBudget {
		clear(prefix)
		return nil, false, fileByteBudgetGap, nil
	}
	content, protected, err := readSettingsPrefix(ctx, io.MultiReader(bytes.NewReader(prefix), input))
	clear(prefix)
	content, scope, err = inspectSiteSettingsText(ctx, content, size, protected, err)
	return content, protected, scope, err
}

func inspectSiteSettingsText(ctx context.Context, content []byte, want int64, protected bool, err error) ([]byte, string, error) {
	if err != nil {
		return nil, "", err
	}
	if !protected && int64(len(content)) != want {
		clear(content)
		return nil, "", io.ErrUnexpectedEOF
	}
	if siteSettingsText(ctx, content) {
		return content, "", nil
	}
	clear(content)
	if protected {
		return nil, "", ctx.Err()
	}
	return nil, nonTextSiteSettingsScope, ctx.Err()
}

func siteSettingsText(ctx context.Context, data []byte) bool {
	work := parseWork{ctx: ctx}
	length, nonText := len(data), 0
	for len(data) > 0 {
		if !work.more() || data[0] == 0 {
			return false
		}
		r, width := utf8.DecodeRune(data)
		if r == utf8.RuneError && width == 1 || !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			nonText += width
		}
		data = data[width:]
	}
	return nonText <= length/2
}

func isSiteSettingsDirectory(name string) bool {
	return name == "sites-enabled" || name == "sites-available"
}

func inSiteSettingsDirectory(name string) bool {
	for directory := range strings.SplitSeq(path.Dir(name), "/") {
		if isSiteSettingsDirectory(directory) {
			return true
		}
	}
	return false
}

func excludedSiteSettingsInput(name string) bool {
	base := strings.ToLower(path.Base(name))
	if strings.HasSuffix(base, "~") || strings.HasSuffix(base, ".dpkg-dist") || strings.HasSuffix(base, ".dpkg-old") {
		return true
	}
	switch path.Ext(base) {
	case ".apng", ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jpeg", ".jpg", ".jxl", ".png", ".svg", ".tif", ".tiff", ".webp",
		".map", ".wasm", ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".tmp",
		".asc", ".gpg", ".jceks", ".jks", ".kdb", ".keytab", ".pgp", ".ppk":
		return true
	}
	return false
}

func domainSiteSettingsName(base string) bool {
	suffix := strings.ToLower(path.Ext(base))
	switch suffix {
	case "", ".", ".txt", ".md", ".html", ".css", ".json", ".xml", ".yml", ".yaml", ".toml",
		".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".go", ".java", ".kt", ".kts",
		".svelte", ".vue", ".zip", ".tar", ".tgz", ".gz", ".7z", ".rar", ".lock":
		return false
	}
	// DNS names have bounded ASCII labels. Reject IP literals and preserve
	// ordinary source, document, and archive handling in site directories.
	if len(base) > 253 || !asciiLetter(suffix[1]) {
		return false
	}
	for label := range strings.SplitSeq(base, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			char := label[i]
			if !asciiLetter(char) && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func asciiLetter(char byte) bool {
	return char|0x20 >= 'a' && char|0x20 <= 'z'
}
