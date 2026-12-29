// SPDX-License-Identifier: Apache-2.0

package code

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

type declarations struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type packageEntry struct {
	declarations
	Version string `json:"version"`
	Link    bool   `json:"link"`
	Name    string `json:"name"`
}

type npmLock struct {
	Version  int                     `json:"lockfileVersion"`
	Packages map[string]packageEntry `json:"packages"`
}

var cryptoPackages = []string{
	"@chainsafe/bls", "@chainsafe/blst", "@cloudflare/blindrsa-ts", "@cloudflare/voprf-ts",
	"@noble/bls12-381", "@noble/ciphers", "@noble/curves", "@noble/ed25519", "@noble/hashes", "@noble/post-quantum", "@noble/secp256k1",
	"@peculiar/webcrypto", "bcrypt", "bcryptjs", "blueimp-md5", "crypto-js", "crystals-kyber-js", "elliptic", "ethers", "hash-wasm", "hash.js",
	"jose", "js-md5", "js-sha1", "js-sha256", "js-sha3", "js-sha512", "jsrsasign", "jsonwebtoken", "md5", "md5-file", "mlkem", "node-forge",
	"secp256k1", "sha.js", "sha1", "spark-md5", "ts-md5", "tweetnacl", "viem", "web3",
}

// newMethodPackages offer ML-KEM, ML-DSA, SLH-DSA, LMS or XMSS. Having one in a project
// does not show that the project uses them.
var newMethodPackages = map[string]bool{
	"@noble/post-quantum": true, "mlkem": true, "crystals-kyber-js": true,
	"cryptography": true, "liboqs-python": true, "pqcrypto": true,
	"org.bouncycastle:bcprov-jdk18on": true, "bouncycastle.cryptography": true, "microsoft.bcl.cryptography": true,
	"aws-lc-rs": true, "rustls": true, "ml-kem": true, "ml-dsa": true, "slh-dsa": true, "oqs": true,
	"pqcrypto-mlkem": true, "pqcrypto-kyber": true, "pqcrypto-mldsa": true, "pqcrypto-dilithium": true, "pqcrypto-sphincsplus": true,
	"github.com/cloudflare/circl": true, "github.com/open-quantum-safe/liboqs-go": true, "filippo.io/mlkem768": true,
	"liboqs": true, "wolfssl": true, "org.signal:libsignal-client": true, "swift-crypto": true, "swift-nio-ssl": true, "SwiftKyber": true, "SwiftDilithium": true,
	"hsslms": true, "pyhsslms": true, "lms-signature": true, "hbs-lms": true, "xmss": true,
	"github.com/trailofbits/lms-go": true, "github.com/bwesterb/go-xmssmt": true,
}

var semver = regexp.MustCompile(`^[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(?:-(?:alpha|beta|rc|next|canary|dev|preview)(?:[.-][0-9]{1,8}){0,3})?$`)

func (d declarations) includes(name string) bool {
	for _, collection := range []map[string]string{d.Dependencies, d.DevDependencies, d.OptionalDependencies, d.PeerDependencies} {
		if _, found := collection[name]; found {
			return true
		}
	}
	return false
}

func scanManifest(content []byte, limit int) ([]engine.Observation, bool, string) {
	var manifest *declarations
	if err := json.Unmarshal(content, &manifest); err != nil || manifest == nil {
		return nil, false, "npm manifest JSON is invalid"
	}
	groups := []struct {
		name     string
		versions map[string]string
	}{
		{"production", manifest.Dependencies},
		{"development", manifest.DevDependencies},
		{"optional", manifest.OptionalDependencies},
		{"peer", manifest.PeerDependencies},
	}
	var result []engine.Observation
	for _, name := range cryptoPackages {
		for _, group := range groups {
			spec, found := group.versions[name]
			if !found {
				continue
			}
			if len(result) == limit {
				return result, true, ""
			}
			result = append(result, packageObservation("npm_manifest", name, spec, "declared_"+group.name, "runtime use and installed version are outside declaration evidence"))
		}
	}
	return result, false, ""
}

func scanLock(content []byte, limit int) ([]engine.Observation, bool, string) {
	var lock npmLock
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, false, "npm lockfile JSON is invalid"
	}
	if lock.Version != 2 && lock.Version != 3 {
		return nil, false, "only npm lockfile versions 2 and 3 are covered"
	}
	project, found := lock.Packages[""]
	if !found {
		return nil, false, "npm lockfile has no root package entry"
	}

	var result []engine.Observation
	keys := make([]string, 0, len(lock.Packages))
	for key := range lock.Packages {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		name := strings.TrimPrefix(key, "node_modules/")
		if before, after, found := strings.Cut(name, "/node_modules/"); found && before != "" {
			name = after
			if at := strings.LastIndex(name, "/node_modules/"); at >= 0 {
				name = name[at+len("/node_modules/"):]
			}
		} else if name == key {
			continue
		}
		if !slices.Contains(cryptoPackages, name) {
			continue
		}
		if len(result) == limit {
			return result, true, ""
		}
		relation := "lockfile_nonroot"
		if key == "node_modules/"+name && project.includes(name) {
			relation = "lockfile_direct"
		}
		entry := lock.Packages[key]
		version := entry.Version
		if entry.Name != "" && entry.Name != name {
			relation = "lockfile_alias"
			version = ""
		}
		if entry.Link || !semver.MatchString(version) {
			version = ""
		}
		result = append(result, packageObservation("npm_lockfile", name, version, relation, "lockfile resolution only; runtime loading and usage are unobserved"))
	}
	return result, false, ""
}

func packageObservation(source, name, version, relation, reason string) engine.Observation {
	if !engine.ValidDeclaredVersion(version) {
		version = ""
	}
	if newMethodPackages[name] {
		reason = "newer versions of this library offer post quantum methods; " + reason
	}
	return engine.Observation{
		Source: source, Kind: "CONFIGURED", Confidence: "CONFIRMED", Purpose: "dependency_inventory",
		Package: name, Version: version, Relation: relation, Result: engine.Unknown, Reason: reason,
	}
}
