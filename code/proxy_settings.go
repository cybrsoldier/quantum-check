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
	proxyKeys  = wordSet("minVersion cipherSuites curvePreferences keyType tls_minimum_protocol_version cipher_suites ecdh_curves")
	proxyHints = [][]byte{[]byte("minVersion"), []byte("cipherSuites"), []byte("curvePreferences"), []byte("keyType"), []byte("tls_params")}
)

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
	base := strings.ToLower(path.Base(name))
	if strings.Contains(base, "traefik") || strings.Contains(base, "envoy") {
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
	envoy := setting.parent == "tls_params"
	options := within3(setting.above, "tls", "options") || slices.ContainsFunc(setting.above, func(key string) bool { return strings.EqualFold(key, "serversTransports") })
	resolver := setting.parent == "acme" && len(setting.above) > 2 && strings.EqualFold(setting.above[len(setting.above)-3], "certificatesResolvers")
	text := setting.text
	switch key := setting.key; {
	case envoy && key == "tls_minimum_protocol_version", options && key == "minVersion":
		switch {
		case setting.computed:
			return unknownTLS(configuredElsewhere), true
		case text == "" || text == "TLS_AUTO":
			return nil, true // The program decides.
		}
		return minimumTLS(text), true
	case envoy && key == "cipher_suites", options && key == "cipherSuites":
		// Envoy takes one of a group such as [A|B].
		return fromDirective(work, "ssl_ciphers", strings.NewReplacer("[", " ", "]", " ", "|", " ").Replace(text)), true
	case envoy && key == "ecdh_curves", options && key == "curvePreferences":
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

func scanProxyYAML(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
	reader := newYAMLReader(ctx, content)
	reader.read()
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
	case !known:
		return nil, false, notProxy
	case reader.broken && !overflow:
		return items, false, "YAML syntax could not be fully parsed"
	}
	return items, overflow, ""
}

// scanProxyTOML reads the tables and lists of a TOML file.
func scanProxyTOML(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
	work := parseWork{ctx: ctx}
	var settings []yamlSetting
	var table []string
	var list *yamlSetting // The list that goes on in the next line.
	texts := func(value string, line int) {
		for value != "" && work.more() {
			end := tomlDelimiter(&work, value, ',')
			part := value
			if value = ""; end >= 0 {
				part, value = part[:end], part[end+1:]
			}
			if text, quoted := tomlString(strings.TrimSpace(part)); quoted {
				one := *list
				one.text, one.line, one.listed = text, line, true
				settings = append(settings, one)
			}
		}
	}
	line := 0
	for text := range strings.SplitSeq(string(content), "\n") {
		if line++; !work.more() {
			break
		}
		if text = tomlLine(&work, text); text == "" {
			continue
		}
		if list != nil {
			inside, ends := strings.CutSuffix(text, "]")
			if texts(inside, line); ends {
				list = nil
			}
			continue
		}
		if text[0] == '[' {
			table = tomlKeys(&work, strings.Trim(text, "[] \t"))
			continue
		}
		at := tomlDelimiter(&work, text, '=')
		if at < 0 {
			continue
		}
		keys := append(slices.Clip(table), tomlKeys(&work, text[:at])...)
		last := len(keys) - 1
		if !proxyKeys[keys[last]] {
			continue
		}
		setting := yamlSetting{key: keys[last], line: line, above: keys[max(0, last-keysAbove):last]}
		if last > 0 {
			setting.parent = keys[last-1]
		}
		value := strings.TrimSpace(text[at+1:])
		if inside, open := strings.CutPrefix(value, "["); open {
			list = &setting
			inside, ends := strings.CutSuffix(inside, "]")
			if texts(inside, line); ends {
				list = nil
			}
			continue
		}
		if quoted, plain := tomlString(value); plain {
			setting.text, setting.computed = quoted, strings.Contains(quoted, "{{")
			settings = append(settings, setting)
		}
	}
	items, overflow, known := proxyResult(&work, slices.Values(settings), limit)
	switch {
	case ctx.Err() != nil:
		return items, overflow, sourceDeadlineGap
	case !known:
		return nil, false, notProxy
	}
	return items, overflow, ""
}
