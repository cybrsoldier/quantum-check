// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Traefik keeps its settings in YAML or TOML and Envoy in YAML, in files with
// any name. The names of the settings tell such a file. They are from the
// documents of each project, read on 28 December 2026:
//
//	https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/
//	https://doc.traefik.io/traefik/https/acme/
//	https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto

// notProxy is for a YAML or TOML file of another kind. It is no gap.
const notProxy = "file has no settings of Traefik or Envoy"

var (
	proxyKeys  = wordSet("minVersion maxVersion cipherSuites curvePreferences keyType")
	proxyHints = [][]byte{[]byte("minVersion"), []byte("maxVersion"), []byte("cipherSuites"), []byte("curvePreferences"), []byte("keyType"), []byte("tls_params"), []byte("tlsParams")}
	proxyMarks = [][]byte{[]byte("tls_params"), []byte("tlsParams"), []byte("certificatesResolvers"), []byte("serversTransports"), []byte("curvePreferences")}
)

// proxyName says if a file has the name of one of the two programs.
func proxyName(name string) bool {
	base := strings.ToLower(path.Base(name))
	return strings.Contains(base, "traefik") || strings.Contains(base, "envoy")
}

// fileHead gives the start of a file, or nothing when it cannot be read.
func (s *scanner) fileHead(name string, entry os.DirEntry) []byte {
	if !entry.Type().IsRegular() {
		return nil
	}
	file, err := s.open(name)
	if err != nil {
		return nil
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	head, err := io.ReadAll(io.LimitReader(contextReader{s.ctx, file}, s.options.MaxSiteProbeBytes))
	if err != nil {
		return nil
	}
	return head
}

type settingsParser = func(context.Context, []byte, int) ([]engine.Observation, bool, string)

// proxyInput says if a file is one of Traefik or Envoy. A file with one of
// these names is read as a whole when its start does not tell it.
func (s *scanner) proxyInput(name string, head []byte, read settingsParser) bool {
	if proxyName(name) {
		return head != nil
	}
	if !slices.ContainsFunc(proxyHints, func(hint []byte) bool { return bytes.Contains(head, hint) }) {
		return false
	}
	_, _, reason := read(s.ctx, head, 0)
	return reason != notProxy
}

// proxyFindings is what one setting shows, and if it is one of Traefik or
// Envoy at all. Its place decides that, because other programs have the same
// names.
func proxyFindings(work *parseWork, setting yamlSetting) (found []configuredFinding, known bool) {
	envoy := setting.parent == "tls_params" || setting.parent == "tlsParams" // Envoy takes both ways to write a name.
	options := within3(setting.above, "tls", "options") || slices.ContainsFunc(setting.above, func(key string) bool { return strings.EqualFold(key, "serversTransports") })
	resolver := setting.parent == "acme" && len(setting.above) > 2 && strings.EqualFold(setting.above[len(setting.above)-3], "certificatesResolvers")
	text := setting.text
	switch key := setting.key; {
	case envoy && (key == "tls_minimum_protocol_version" || key == "tlsMinimumProtocolVersion"), options && key == "minVersion":
		switch {
		case setting.computed:
			return unknownTLS(configuredElsewhere), true
		case options && !strings.HasPrefix(text, "VersionTLS"):
			return nil, false // Traefik takes no other names, so it is another program.
		case text == "" || text == "TLS_AUTO":
			return nil, true // The program decides.
		}
		return minimumTLS(text), true
	case envoy && (key == "tls_maximum_protocol_version" || key == "tlsMaximumProtocolVersion"), options && key == "maxVersion" && strings.HasPrefix(text, "VersionTLS"):
		return newestTLS(text), true
	case envoy && (key == "cipher_suites" || key == "cipherSuites"), options && key == "cipherSuites":
		// Envoy takes one of a group such as [A|B].
		return fromDirective(work, "ssl_ciphers", strings.NewReplacer("[", " ", "]", " ", "|", " ").Replace(text)), true
	case envoy && (key == "ecdh_curves" || key == "ecdhCurves"), options && key == "curvePreferences":
		return fromDirective(work, "ssl_ecdh_curve", text), true
	case resolver && key == "keyType":
		if setting.computed {
			return unknownKey("", configuredElsewhere), true
		}
		if size, rsa := strings.CutPrefix(text, "RSA"); rsa {
			return configuredClassical("RSA", "", keySize(size), ""), true
		}
		if size, curve := strings.CutPrefix(text, "EC"); curve {
			return keyOfCurve("p-"+size, ""), true
		}
		return unknownKey("", configuredNewName), true
	}
	return nil, false
}

// within3 says if the last three names are these two and one more, as in
// tls.options.default.
func within3(above []string, first, second string) bool {
	return len(above) > 2 && above[len(above)-3] == first && above[len(above)-2] == second
}

// proxyResult judges the settings of a file.
func proxyResult(work *parseWork, settings func(func(yamlSetting) bool), limit int) ([]engine.Observation, bool, bool) {
	f := settingsFound{limit: limit}
	for setting := range settings {
		if !work.more() || f.overflow {
			break
		}
		found, known := proxyFindings(work, setting)
		f.known = f.known || known
		f.add(found, setting.line)
	}
	return f.items, f.overflow, f.known
}

// proxyGap says that a file could not be read to its end. It is one only when
// something in the file is surely of Traefik or Envoy: a YAML file of another
// program is no gap.
func proxyGap(name string, content []byte, known bool, reason string) string {
	if known || proxyName(name) || slices.ContainsFunc(proxyMarks, func(mark []byte) bool { return bytes.Contains(content, mark) }) {
		return reason
	}
	return notProxy
}

func scanProxyYAML(name string, p256 bool) settingsParser {
	return func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
		reader := newYAMLReader(ctx, content)
		reader.read()
		reader.work.p256 = p256
		items, overflow, known := proxyResult(reader.work, func(yield func(yamlSetting) bool) {
			for _, object := range reader.objects {
				for _, setting := range object.settings {
					if !yield(setting) {
						return
					}
				}
			}
		}, limit)
		switch {
		case ctx.Err() != nil:
			return items, overflow, sourceDeadlineGap
		case reader.broken && !overflow:
			return items, false, proxyGap(name, content, known, "YAML syntax could not be fully parsed")
		case !known:
			return nil, false, notProxy
		}
		return items, overflow, ""
	}
}

func scanProxyTOML(name string, p256 bool) settingsParser {
	return func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
		reader := tomlReader{work: &parseWork{ctx: ctx, p256: p256}, text: bytes.TrimPrefix(content, []byte(settingsBOM)), line: 1}
		reader.read()
		items, overflow, known := proxyResult(reader.work, slices.Values(reader.settings), limit)
		switch {
		case ctx.Err() != nil:
			return items, overflow, sourceDeadlineGap
		case reader.broken && !overflow:
			return items, false, proxyGap(name, content, known, "TOML syntax could not be fully parsed")
		case !known:
			return nil, false, notProxy
		}
		return items, overflow, ""
	}
}

// A tomlReader finds the settings in proxyKeys, with the names above each, in
// tables, inline tables and lists.
type tomlReader struct {
	work     *parseWork
	text     []byte
	pos      int
	line     int
	levels   int // How many lists and inline tables are around this place.
	broken   bool
	settings []yamlSetting
}

// tomlLevels is far more than any file has. It keeps the reader from going too
// deep, and the file is then a gap.
const tomlLevels = 1000

func (r *tomlReader) at(ahead int) byte {
	if r.pos+ahead < len(r.text) {
		return r.text[r.pos+ahead]
	}
	return 0
}

// skip moves past blanks and comments, and past line breaks when lines is set.
func (r *tomlReader) skip(lines bool) {
	for r.pos < len(r.text) && r.work.more() {
		switch c := r.text[r.pos]; {
		case c == '\n' && lines:
			r.line++
			r.pos++
		case c == ' ' || c == '\t' || c == '\r':
			r.pos++
		case c == '#':
			for r.pos < len(r.text) && r.text[r.pos] != '\n' && r.work.more() {
				r.pos++
			}
		default:
			return
		}
	}
}

func (r *tomlReader) read() {
	var table []string
	for !r.broken && r.work.more() {
		if r.skip(true); r.pos >= len(r.text) {
			return
		}
		if r.at(0) == '[' {
			for r.at(0) == '[' && r.work.more() {
				r.pos++
			}
			table, _ = r.names(nil)
		} else {
			r.pair(table)
		}
		for !r.broken && r.pos < len(r.text) && r.text[r.pos] != '\n' && r.work.more() {
			r.pos++
		}
	}
}

// names reads a.b."c d" and adds it to the names above, of which the last ones
// are kept.
func (r *tomlReader) names(above []string) ([]string, bool) {
	names := slices.Clone(above)
	for r.work.more() {
		r.skip(false)
		name := ""
		if c := r.at(0); c == '"' || c == '\'' {
			name = r.quoted()
		} else {
			start := r.pos
			for r.pos < len(r.text) && strings.IndexByte(" \t\r\n.=]}[{,#\"'", r.text[r.pos]) < 0 && r.work.more() {
				r.pos++
			}
			if r.pos == start {
				return names, false
			}
			name = string(r.text[start:r.pos])
		}
		if names = append(names, shortened(name)); len(names) > keysAbove+1 {
			names = append(names[:0], names[1:]...)
		}
		if r.skip(false); r.at(0) != '.' {
			return names, true
		}
		r.pos++
	}
	return names, false
}

func (r *tomlReader) pair(above []string) {
	names, named := r.names(above)
	if named && r.at(0) == '=' {
		r.pos++
		r.value(names, false)
	}
}

func (r *tomlReader) value(names []string, listed bool) {
	r.skip(listed)
	line := r.line
	switch c := r.at(0); {
	case c == '"' || c == '\'':
		text := r.quoted()
		r.save(names, text, strings.Contains(text, "{{"), listed, line)
	case c == '{' && r.at(1) == '{': // A template.
		for r.pos < len(r.text) && r.text[r.pos] != '\n' && r.work.more() {
			if r.pos++; r.text[r.pos-1] == '}' && r.at(0) == '}' {
				r.pos++
				break
			}
		}
		r.save(names, "", true, listed, line)
	case c == '[' || c == '{':
		if r.levels++; r.levels > tomlLevels {
			r.broken = true
			return
		}
		r.pos++
		for !r.broken && r.work.more() {
			r.skip(true)
			switch before := r.pos; {
			case r.pos >= len(r.text):
				r.broken = true
			case r.at(0) == ',':
				r.pos++
			case r.at(0) == c+2: // ] comes two after [, and } two after {.
				r.pos++
				r.levels--
				return
			default:
				if c == '[' {
					r.value(names, true)
				} else {
					r.pair(names)
				}
				if r.pos == before {
					r.pos++ // A sign that stands alone.
				}
			}
		}
	default:
		for r.pos < len(r.text) && strings.IndexByte(",]}#\n", r.text[r.pos]) < 0 && r.work.more() {
			r.pos++
		}
	}
}

// quoted reads "text", 'text' and both with three quotes, which can have lines.
func (r *tomlReader) quoted() string {
	sign := r.text[r.pos]
	three := bytes.HasPrefix(r.text[r.pos:], []byte{sign, sign, sign})
	width := 1
	if three {
		width = 3
	}
	start := r.pos + width
	for r.pos = start; r.pos < len(r.text) && r.work.more(); r.pos++ {
		switch c := r.text[r.pos]; {
		case c == '\n' && !three:
			r.broken = true
			return ""
		case c == '\n':
			r.line++
		case c == '\\' && sign == '"' && r.at(1) != '\n':
			r.pos++
		case c == sign && (!three || r.at(1) == sign && r.at(2) == sign):
			text := string(r.text[start:r.pos])
			r.pos += width
			return text
		}
	}
	r.broken = true
	return ""
}

func (r *tomlReader) save(names []string, text string, computed, listed bool, line int) {
	last := len(names) - 1
	if last < 0 || !proxyKeys[names[last]] {
		return
	}
	setting := yamlSetting{key: names[last], line: line, text: text, computed: computed, listed: listed, above: slices.Clone(names[:last])}
	if last > 0 {
		setting.parent = names[last-1]
	}
	r.settings = append(r.settings, setting)
}
