// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

var pythonCrypto = map[string]bool{
	"cryptography": true, "pycryptodome": true, "pycryptodomex": true, "pyopenssl": true,
	"pynacl": true, "bcrypt": true, "pyjwt": true, "passlib": true,
	"liboqs-python": true, "pqcrypto": true, "hsslms": true, "pyhsslms": true,
	"coincurve": true, "ecdsa": true, "eth-account": true, "eth-keys": true, "web3": true,
	"py-ecc": true, "blspy": true, "chia-rs": true, "milagro-bls-binding": true, "spake2": true,
	"pysodium": true, "oprf": true, "pyoprf": true, "oblivious": true, "voprf": true, "opaque": true,
}

var pythonDependency = regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:\[[a-zA-Z0-9_.,-]+\])?\s*((?:[=<>!~][0-9A-Za-z.*,=<>!~ -]+)?)$`)
var pythonTOMLLiteral = regexp.MustCompile(`["']([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_.,-]+\])?\s*(?:[=<>!~][0-9A-Za-z.*,=<>!~ -]+)?)["']`)
var tomlPair = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)\s*=\s*["']([a-zA-Z0-9_.<>=!~*, -]+)["']\s*$`)
var poetryVersionText = regexp.MustCompile(`^[a-zA-Z0-9_.<>=!~^*,| -]+$`)
var poetryGroupSection = regexp.MustCompile(`^\[tool\.poetry\.group\.[a-zA-Z0-9_-]+\.dependencies\]$`)
var pipComment = regexp.MustCompile(`(^|[ \t])#`)
var pipHashOption = regexp.MustCompile(`(^|[ \t]+)--hash([ \t=]|$)`)
var gradleDependency = regexp.MustCompile(`^(?:api|implementation|runtimeOnly|compileOnly|testImplementation)\s*\(?\s*["']([a-zA-Z0-9_.-]+\:[a-zA-Z0-9_.-]+\:[0-9a-zA-Z_.-]+)["']`)

func declaredDependency(source, name, version, relation string) engine.Observation {
	return packageObservation(source, name, strings.TrimSpace(version), relation, "static dependency evidence; installation and runtime use are unobserved")
}

func capped(items []engine.Observation, limit int) ([]engine.Observation, bool, string) {
	if len(items) > limit {
		return items[:limit], true, ""
	}
	return items, false, ""
}

func pythonName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
}

func pythonItem(raw, source string) (engine.Observation, bool) {
	name, rest, _ := strings.Cut(raw, ";")
	if strings.Contains(rest, "@") {
		return engine.Observation{}, false
	}
	match := pythonDependency.FindStringSubmatch(strings.TrimSpace(name))
	if len(match) == 0 || !pythonCrypto[pythonName(match[1])] {
		return engine.Observation{}, false
	}
	return declaredDependency(source, pythonName(match[1]), strings.TrimLeft(strings.TrimSpace(match[2]), "="), "declared"), true
}

func scanPythonRequirements(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanPythonRequirementsContext(context.Background(), raw, limit)
}

func scanPythonRequirementsContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	var items []engine.Observation
	var continued strings.Builder
	addLine := func(line string) {
		if match := pipComment.FindStringIndex(line); match != nil {
			line = line[:match[0]]
		}
		if match := pipHashOption.FindStringIndex(line); match != nil {
			line = line[:match[0]]
		}
		if item, ok := pythonItem(line, "python_requirements"); ok {
			items = append(items, item)
		}
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			// A comment cannot continue a requirement. Ensure its marker is
			// still separated by whitespace after removing a prior newline.
			line = " " + line
		} else if trailing := len(line) - len(strings.TrimRight(line, `\`)); trailing%2 == 1 {
			continued.WriteString(line[:len(line)-1])
			continue
		}
		if continued.Len() == 0 {
			addLine(line)
		} else {
			continued.WriteString(line)
			addLine(continued.String())
			continued.Reset()
		}
		if len(items) > limit {
			return capped(items, limit)
		}
	}
	if continued.Len() != 0 {
		addLine(continued.String())
	}
	return capped(items, limit)
}

// tomlDelimiter skips quoted text. Separators only split the current table,
// while comments start at any nesting depth.
func tomlDelimiter(work *parseWork, text string, delimiter byte) int {
	var quote byte
	depth := 0
	for i := 0; i < len(text) && work.more(); i++ {
		value := text[i]
		if quote != 0 {
			if value == '\\' && quote == '"' {
				i++
			} else if value == quote {
				quote = 0
			}
			continue
		}
		if value == delimiter && (depth == 0 || delimiter == '#') {
			return i
		}
		switch value {
		case '\'', '"':
			quote = value
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
	}
	return -1
}

func tomlLine(work *parseWork, line string) string {
	if end := tomlDelimiter(work, line, '#'); end >= 0 {
		line = line[:end]
	}
	return strings.TrimSpace(line)
}

func poetryQuoted(value string) (string, bool) {
	if len(value) < 2 || (value[0] != '"' && value[0] != '\'') || value[0] != value[len(value)-1] {
		return "", false
	}
	text := value[1 : len(value)-1]
	return text, poetryVersionText.MatchString(text)
}

func poetryVersion(work *parseWork, value string) (string, bool) {
	if !strings.HasPrefix(value, "{") {
		return poetryQuoted(value)
	}
	if !strings.HasSuffix(value, "}") {
		return "", false
	}
	fields := strings.TrimSpace(value[1 : len(value)-1])
	var version string
	for fields != "" && work.more() {
		field := fields
		fields = ""
		if end := tomlDelimiter(work, field, ','); end >= 0 {
			fields, field = strings.TrimSpace(field[end+1:]), field[:end]
		}
		key, raw, ok := strings.Cut(field, "=")
		if !ok {
			return "", false
		}
		key = strings.TrimSpace(key)
		if quoted, ok := poetryQuoted(key); ok {
			key = quoted
		}
		switch key {
		case "url", "path", "git":
			return "", false
		case "version":
			if version != "" {
				return "", false
			}
			version, ok = poetryQuoted(strings.TrimSpace(raw))
			if !ok {
				return "", false
			}
		}
	}
	return version, version != ""
}

func scanPyproject(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanPyprojectContext(context.Background(), raw, limit)
}

func scanPyprojectContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	work := &parseWork{ctx: ctx}
	var items []engine.Observation
	section := ""
	inDeps := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		line = tomlLine(work, line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			inDeps = false
			continue
		}
		switch section {
		case "[project]", "[project.optional-dependencies]":
			startArray := strings.HasPrefix(line, "dependencies") || section == "[project.optional-dependencies]" && strings.Contains(line, "=")
			if startArray && strings.Contains(line, "[") {
				inDeps = true
			}
			if inDeps {
				for _, m := range pythonTOMLLiteral.FindAllStringSubmatch(line, -1) {
					if ctx.Err() != nil {
						return items, false, sourceDeadlineGap
					}
					if item, ok := pythonItem(m[1], "python_pyproject"); ok {
						items = append(items, item)
					}
				}
				if strings.HasSuffix(line, "]") {
					inDeps = false
				}
			}
		default:
			if section == "[tool.poetry.dependencies]" || section == "[tool.poetry.dev-dependencies]" || poetryGroupSection.MatchString(section) {
				key, raw, assigned := strings.Cut(line, "=")
				key = strings.TrimSpace(key)
				if quoted, ok := poetryQuoted(key); ok {
					key = quoted
				}
				name := pythonName(key)
				if assigned && pythonCrypto[name] {
					if version, ok := poetryVersion(work, strings.TrimSpace(raw)); ok {
						items = append(items, declaredDependency("python_pyproject", name, version, "declared"))
					}
				}
			}
		}
		if len(items) > limit {
			break
		}
	}
	return capped(items, limit)
}

func scanPythonLock(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanPythonLockContext(context.Background(), raw, limit)
}

func scanPythonLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	work := &parseWork{ctx: ctx}
	var items []engine.Observation
	var name string
	inPackage := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		line = tomlLine(work, line)
		if strings.HasPrefix(line, "[") {
			inPackage = line == "[[package]]"
			name = ""
			continue
		}
		if !inPackage {
			continue
		}
		m := tomlPair.FindStringSubmatch(line)
		if len(m) == 0 {
			continue
		}
		switch m[1] {
		case "name":
			name = pythonName(m[2])
		case "version":
			if pythonCrypto[name] {
				items = append(items, declaredDependency("python_lockfile", name, m[2], "lockfile_recorded"))
			}
		}
		if len(items) > limit {
			break
		}
	}
	return capped(items, limit)
}

func scanPipfileLock(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanPipfileLockContext(context.Background(), raw, limit)
}

func scanPipfileLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Default == nil && doc.Develop == nil {
		return nil, false, "invalid Pipfile lock"
	}
	var items []engine.Observation
	// Fixed iteration order avoids unstable reports.
	for _, name := range []string{"bcrypt", "coincurve", "cryptography", "ecdsa", "eth-account", "eth-keys", "hsslms", "passlib",
		"pycryptodome", "pycryptodomex", "pyhsslms", "pyjwt", "pynacl", "pyopenssl", "web3"} {
		if item, ok := doc.Default[name]; ok {
			items = append(items, declaredDependency("python_pipfile_lock", name, strings.TrimLeft(item.Version, "="), "lockfile_recorded"))
		}
		if item, ok := doc.Develop[name]; ok {
			items = append(items, declaredDependency("python_pipfile_lock", name, strings.TrimLeft(item.Version, "="), "lockfile_development"))
		}
	}
	return capped(items, limit)
}

var javaPackages = map[string]bool{
	"org.bouncycastle:bcprov-jdk18on": true, "org.bouncycastle:bcpkix-jdk18on": true,
	"org.bouncycastle:bcprov-jdk15on": true, "com.google.crypto.tink:tink": true,
	"com.nimbusds:nimbus-jose-jwt": true, "org.conscrypt:conscrypt-openjdk-uber": true,
	"com.google.crypto.tink:tink-android": true, "org.conscrypt:conscrypt-android": true,
	"androidx.security:security-crypto": true, "androidx.security:security-crypto-ktx": true,
	"org.signal:libsignal-client": true, "org.signal:libsignal-android": true, "org.signal:libsignal-server": true,
	"org.whispersystems:signal-protocol-java": true, "org.whispersystems:signal-protocol-android": true,
	"com.jcraft:jsch": true, "com.github.mwiede:jsch": true, "tech.pegasys:jblst": true,
	"org.apache.tuweni:crypto": true, "org.apache.tuweni:tuweni-crypto": true, "io.tmio:tuweni-crypto": true,
	"dev.whyoleg.cryptography:cryptography-core": true, "com.ionspin.kotlin:multiplatform-crypto-libsodium-bindings": true,
	"org.kotlincrypto.hash:md": true, "org.kotlincrypto.hash:sha1": true, "org.kotlincrypto.hash:sha2": true, "org.kotlincrypto.hash:sha3": true, "org.kotlincrypto.hash:blake2": true,
	"org.kotlincrypto.macs:hmac-md": true, "org.kotlincrypto.macs:hmac-sha1": true, "org.kotlincrypto.macs:hmac-sha2": true, "org.kotlincrypto.macs:hmac-sha3": true, "org.kotlincrypto.macs:blake2": true,
	"com.soywiz.korlibs.krypto:krypto": true, "com.soywiz.korge:korlibs-crypto": true, "org.korge:korlibs-crypto": true,
}

func scanMaven(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanMavenContext(context.Background(), raw, limit)
}

func scanMavenContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	type dependency struct {
		Group   string `xml:"groupId"`
		Name    string `xml:"artifactId"`
		Version string `xml:"version"`
	}
	var doc struct {
		XMLName      xml.Name     `xml:"project"`
		Dependencies []dependency `xml:"dependencies>dependency"`
		Managed      []dependency `xml:"dependencyManagement>dependencies>dependency"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&doc) != nil {
		return nil, false, "invalid Maven XML"
	}
	var items []engine.Observation
	for _, list := range [][]dependency{doc.Dependencies, doc.Managed} {
		for _, dep := range list {
			if ctx.Err() != nil {
				return items, false, sourceDeadlineGap
			}
			name := strings.TrimSpace(dep.Group) + ":" + strings.TrimSpace(dep.Name)
			if javaPackages[name] {
				items = append(items, declaredDependency("java_maven", name, dep.Version, "declared"))
			}
			if len(items) > limit {
				return capped(items, limit)
			}
		}
	}
	return capped(items, limit)
}

func scanGradle(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanGradleContext(context.Background(), raw, limit)
}

func scanGradleContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	masked, starts := sourceMask(ctx, raw, "java")
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	var items []engine.Observation
	offset := 0
	for line := range strings.SplitSeq(string(masked), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		trimmed := strings.TrimSpace(line)
		if len(trimmed) > 0 {
			i := offset + strings.Index(line, trimmed)
			m := gradleDependency.FindStringSubmatch(trimmed)
			if len(m) > 0 && starts[i] {
				parts := strings.Split(m[1], ":")
				name := parts[0] + ":" + parts[1]
				if javaPackages[name] {
					items = append(items, declaredDependency("java_gradle", name, parts[2], "declared"))
				}
			}
		}
		if len(items) > limit {
			break
		}
		offset += len(line) + 1
	}
	return capped(items, limit)
}

var goPackages = map[string]bool{
	"golang.org/x/crypto": true, "github.com/cloudflare/circl": true, "github.com/google/tink/go": true,
	"github.com/tink-crypto/tink-go/v2": true, "filippo.io/age": true, "github.com/golang-jwt/jwt/v5": true,
	"github.com/open-quantum-safe/liboqs-go": true, "filippo.io/mlkem768": true,
	"github.com/trailofbits/lms-go": true, "github.com/bwesterb/go-xmssmt": true,
	"github.com/consensys/gnark-crypto": true, "github.com/herumi/bls-eth-go-binary": true, "github.com/supranational/blst": true, "github.com/kilic/bls12-381": true,
	"github.com/bytemare/frost": true, "github.com/taurusgroup/frost-ed25519": true, "github.com/bytemare/opaque": true, "salsa.debian.org/vasudev/gospake2": true,
	"github.com/gtank/ristretto255": true, "github.com/bwesterb/go-ristretto": true, "filippo.io/edwards25519": true,
	"github.com/miscreant/miscreant.go": true,
}

func scanGoManifest(source string) func([]byte, int) ([]engine.Observation, bool, string) {
	return scanGoManifestContext(context.Background(), source)
}

func scanGoManifestContext(ctx context.Context, source string) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(raw []byte, limit int) ([]engine.Observation, bool, string) {
		var items []engine.Observation
		inBlock := false
		for line := range strings.SplitSeq(string(raw), "\n") {
			if ctx.Err() != nil {
				return items, false, sourceDeadlineGap
			}
			line, _, _ = strings.Cut(line, "//")
			line = strings.TrimSpace(line)
			fields := strings.Fields(line)
			relation := "declared"
			if source == "go_sum" {
				relation = "checksum_recorded"
				// A version that has only a line with /go.mod was compared when
				// Go chose the versions, and its code is not part of the program.
				if len(fields) != 3 || !strings.HasPrefix(fields[2], "h1:") || strings.HasSuffix(fields[1], "/go.mod") {
					continue
				}
			} else {
				if header, ok := strings.CutSuffix(line, "("); ok && strings.TrimSpace(header) == "require" {
					inBlock = true
					continue
				}
				if line == ")" {
					inBlock = false
					continue
				}
				if len(fields) == 3 && fields[0] == "require" {
					fields = fields[1:]
				} else if !inBlock || len(fields) != 2 {
					continue
				}
			}
			if goPackages[fields[0]] {
				items = append(items, declaredDependency(source, fields[0], fields[1], relation))
			}
			if len(items) > limit {
				break
			}
		}
		return capped(items, limit)
	}
}

func scanGradleLock(raw []byte, limit int) ([]engine.Observation, bool, string) {
	return scanGradleLockContext(context.Background(), raw, limit)
}

func scanGradleLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	var items []engine.Observation
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		id, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		fields := strings.Split(id, ":")
		if len(fields) != 3 || !ok {
			continue
		}
		name := fields[0] + ":" + fields[1]
		if javaPackages[name] {
			items = append(items, declaredDependency("java_gradle_lock", name, fields[2], "lockfile_recorded"))
		}
		if len(items) > limit {
			break
		}
	}
	return capped(items, limit)
}
