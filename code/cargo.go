// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// cargoPackages are the cryptography crates of Rust. Crates.io treats - and _
// in a name as the same, so a name is looked up with dashes.
var cargoPackages = func() map[string]string {
	names := map[string]string{}
	for _, name := range strings.Fields("rsa p256 p384 p521 k256 ecdsa ed25519-dalek x25519-dalek ring aws-lc-rs openssl " +
		"md5 md-5 sha1 sha1_smol hmac ml-kem ml-dsa slh-dsa pqcrypto pqcrypto-mlkem pqcrypto-kyber pqcrypto-mldsa " +
		"pqcrypto-dilithium pqcrypto-sphincsplus oqs lms-signature hbs-lms xmss jsonwebtoken dsa rustls rcgen " +
		"sodiumoxide sha256 blst blstrs bls12_381 bls12_381_plus bls-signatures threshold_crypto ark-bls12-381 ark-bn254 curve25519-dalek schnorrkel " +
		"frost-ed25519 frost-ed448 frost-ristretto255 frost-p256 frost-secp256k1 frost-secp256k1-tr voprf spake2 opaque-ke blind-rsa-signatures") {
		names[strings.ReplaceAll(name, "_", "-")] = name
	}
	return names
}()

func cargoPackage(name string) (string, bool) {
	known, found := cargoPackages[strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "_", "-")]
	return known, found
}

// tomlKeys splits a dotted key such as target.'cfg(unix)'.dependencies.
func tomlKeys(work *parseWork, text string) []string {
	var keys []string
	for {
		end := tomlDelimiter(work, text, '.')
		part := text
		if end >= 0 {
			part = text[:end]
		}
		part = strings.TrimSpace(part)
		if quoted, ok := tomlString(part); ok {
			part = quoted
		}
		keys = append(keys, part)
		if end < 0 {
			return keys
		}
		text = text[end+1:]
	}
}

// tomlString gives the text of "text" or 'text'.
func tomlString(value string) (string, bool) {
	if len(value) < 2 || value[0] != '"' && value[0] != '\'' || value[len(value)-1] != value[0] {
		return "", false
	}
	return value[1 : len(value)-1], true
}

// cargoTable reads the name of a table. It gives the relation of the crates in
// it, and the crate when the table is about one, as in [dependencies.rsa].
func cargoTable(keys []string) (relation, crate string) {
	switch {
	case len(keys) >= 3 && keys[0] == "target":
		keys = keys[2:]
	case len(keys) >= 2 && keys[0] == "workspace" && keys[1] == "dependencies":
		keys = keys[1:]
	}
	if len(keys) > 2 {
		return "", ""
	}
	switch keys[0] {
	case "dependencies", "build-dependencies", "build_dependencies":
		relation = "declared"
	case "dev-dependencies", "dev_dependencies":
		relation = "declared_development"
	default:
		return "", ""
	}
	if len(keys) == 2 {
		crate = keys[1]
	}
	return relation, crate
}

type cargoDependency struct {
	key, relation, name, version string
}

// set keeps a field of a dependency: its version, or its real name when the
// project calls it something else, as in sha = { package = "sha1" }. An empty
// field is the whole value, as in rsa = "0.9" or rsa = { version = "0.9" }.
func (d *cargoDependency) set(work *parseWork, field, value string) {
	text, quoted := tomlString(value)
	switch {
	case quoted && (field == "" || field == "version"):
		d.version = text
		return
	case quoted && field == "package":
		d.name = text
		return
	case field != "" || !strings.HasPrefix(value, "{"):
		return // workspace = true, git = "...", path = "..."
	}
	// An inline table, which may go on over lines: { version = "0.9", features = [
	fields := strings.TrimSuffix(strings.TrimPrefix(value, "{"), "}")
	for fields != "" && work.more() {
		part := fields
		fields = ""
		if end := tomlDelimiter(work, part, ','); end >= 0 {
			part, fields = part[:end], part[end+1:]
		}
		if key, text, ok := strings.Cut(part, "="); ok {
			keys := tomlKeys(work, key)
			if len(keys) == 1 && keys[0] != "" {
				d.set(work, keys[0], strings.TrimSpace(text))
			}
		}
	}
}

// scanCargoManifestContext reads the crates of Cargo.toml in [dependencies],
// [dev-dependencies], [build-dependencies], [target.'cfg(unix)'.dependencies],
// [workspace.dependencies] and [dependencies.rsa].
func scanCargoManifestContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	work := &parseWork{ctx: ctx}
	var found []*cargoDependency
	known := map[string]*cargoDependency{}
	dependency := func(relation, key string) *cargoDependency {
		if item := known[relation+"\x00"+key]; item != nil {
			return item
		}
		item := &cargoDependency{key: key, relation: relation}
		known[relation+"\x00"+key] = item
		found = append(found, item)
		return item
	}
	relation, crate, open := "", "", ""
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		if open != "" {
			// A string over lines, as a description can be.
			if strings.Contains(line, open) {
				open = ""
			}
			continue
		}
		line = tomlLine(work, line)
		for _, quotes := range []string{`"""`, `'''`} {
			if strings.Count(line, quotes)%2 == 1 {
				open, line = quotes, line[:strings.Index(line, quotes)]
			}
		}
		if strings.HasPrefix(line, "[") {
			relation, crate = "", ""
			if !strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]") {
				relation, crate = cargoTable(tomlKeys(work, line[1:len(line)-1]))
			}
			if relation != "" && crate != "" {
				dependency(relation, crate)
			}
			continue
		}
		key, value, assigned := strings.Cut(line, "=")
		if relation == "" || !assigned {
			continue
		}
		keys, value := tomlKeys(work, key), strings.TrimSpace(value)
		switch {
		case crate != "" && len(keys) == 1:
			dependency(relation, crate).set(work, keys[0], value) // version = "0.9"
		case crate == "" && len(keys) == 1:
			dependency(relation, keys[0]).set(work, "", value) // rsa = "0.9"
		case crate == "" && len(keys) == 2:
			dependency(relation, keys[0]).set(work, keys[1], value) // rsa.version = "0.9"
		}
	}
	var items []engine.Observation
	for _, item := range found {
		name := item.key
		if item.name != "" {
			name = item.name
		}
		if known, ok := cargoPackage(name); ok {
			items = append(items, declaredDependency("cargo_manifest", known, item.version, item.relation))
		}
	}
	return capped(items, limit)
}

// scanCargoLockContext reads the crates that Cargo.lock records.
func scanCargoLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	work := &parseWork{ctx: ctx}
	var items []engine.Observation
	seen := map[string]bool{}
	name, version, inPackage := "", "", false
	keep := func() {
		if known, ok := cargoPackage(name); ok && inPackage && !seen[known+"@"+version] {
			seen[known+"@"+version] = true
			items = append(items, declaredDependency("cargo_lockfile", known, version, "lockfile_recorded"))
		}
		name, version = "", ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		line = tomlLine(work, line)
		if strings.HasPrefix(line, "[") {
			keep()
			inPackage = line == "[[package]]"
			continue
		}
		if m := tomlPair.FindStringSubmatch(line); inPackage && m != nil {
			switch m[1] {
			case "name":
				name = m[2]
			case "version":
				version = m[2]
			}
		}
		if len(items) > limit {
			break
		}
	}
	keep()
	return capped(items, limit)
}
