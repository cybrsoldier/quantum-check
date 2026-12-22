// SPDX-License-Identifier: Apache-2.0

package login

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// kind is what a key or the name of a method stands for.
type kind struct {
	algorithm, parameter string
	bits                 int
}

func (k kind) isNew() bool { return k.algorithm == mlDSA }

// same leaves out the size, because the name of a method does not have it.
func (k kind) same(other kind) bool {
	return k.algorithm == other.algorithm && k.parameter == other.parameter
}

const mlDSA = "ML-DSA"

// methods are the names of signatures in login tokens: RFC 7518, 8037, 8812,
// 9864 and 9964. The size of an RSA key is not in its name.
var methods = map[string][]kind{
	"RS256": {{algorithm: "RSA"}}, "RS384": {{algorithm: "RSA"}}, "RS512": {{algorithm: "RSA"}},
	"PS256": {{algorithm: "RSA"}}, "PS384": {{algorithm: "RSA"}}, "PS512": {{algorithm: "RSA"}},
	"ES256": {curves["P-256"]}, "ES384": {curves["P-384"]}, "ES512": {curves["P-521"]}, "ES256K": {curves["secp256k1"]},
	"Ed25519": {curves["Ed25519"]}, "Ed448": {curves["Ed448"]}, "EdDSA": {curves["Ed25519"], curves["Ed448"]},
	"ML-DSA-44": {{mlDSA, "44", 0}}, "ML-DSA-65": {{mlDSA, "65", 0}}, "ML-DSA-87": {{mlDSA, "87", 0}},
}

// curves are the names of the curves for signatures in a key.
var curves = map[string]kind{
	"P-192": {"ECC", "P-192", 192}, "P-256": {"ECC", "P-256", 256}, "P-384": {"ECC", "P-384", 384}, "P-521": {"ECC", "P-521", 521}, "secp256k1": {"ECC", "secp256k1", 256},
	"Ed25519": {"Ed25519", "", 0}, "Ed448": {"ECC", "ed448", 0},
}

// agreement are the curves that only agree on a key, so they never sign.
var agreement = map[string]kind{"X25519": {"X25519", "", 0}, "X448": {"ECC", "x448", 0}}

// newKeyBytes are the sizes of a public key of ML-DSA (FIPS 204, table 2).
var newKeyBytes = map[string]int{"44": 1312, "65": 1952, "87": 2592}

func sharedSecret(name string) bool { return name == "HS256" || name == "HS384" || name == "HS512" }

// forEncryption says if the name of a method is one for encryption (RFC 7518,
// section 4), which a key can have instead of a stated use.
func forEncryption(name string) bool {
	return strings.HasPrefix(name, "RSA-OAEP") || strings.HasPrefix(name, "RSA1_5") || strings.HasPrefix(name, "ECDH-ES")
}

type key struct {
	engine.LoginKey
	kind
	problem string // Why nobody can say what it is.
	curve   string // The name that the key gives, when this check does not know it.
}

func (k key) signs() bool { return k.Use == signature }

const (
	signature  = "signature"
	encryption = "encryption"

	unknownKey = "kind of signing key that this check does not know"
	brokenKey  = "signing key that could not be read"
	sharedKey  = "key that an app and the login system share, which this check does not judge"
)

// secretParts are the parts of a key that nobody else may see, for each kind
// of key: RFC 7518, section 6, RFC 8037 and RFC 9964. A key of one kind can
// have a member with a name from another kind, which says nothing.
var secretParts = map[string][]string{
	"RSA": {"d", "p", "q", "dp", "dq", "qi"}, "EC": {"d"}, "OKP": {"d"}, "oct": {"k"}, "AKP": {"priv"},
}

type fields map[string]json.RawMessage

func (f fields) text(name string) string {
	var out string
	if json.Unmarshal(f[name], &out) != nil {
		return ""
	}
	return out
}

// ordinary turns the letters of ordinary base64 into those of base64url. The
// standard asks for the second, and some login systems send the first.
var ordinary = strings.NewReplacer("+", "-", "/", "_")

// value reads a number or a key in base64url (RFC 7515, section 2).
func (f fields) value(name string) []byte {
	data, err := base64.RawURLEncoding.DecodeString(ordinary.Replace(strings.TrimRight(f.text(name), "=")))
	if err != nil {
		return nil
	}
	return data
}

// readKeys reads a set of keys (RFC 7517, section 5). Entries that look the
// same become one, so a page full of them does not fill the memory.
func readKeys(page []byte) ([]key, bool) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	var whole fields
	if json.Unmarshal(page, &whole) != nil || json.Unmarshal(whole["keys"], &set.Keys) != nil || set.Keys == nil {
		return nil, false
	}
	var out []key
	at := map[key]int{}
	for _, raw := range set.Keys {
		one := key{LoginKey: engine.LoginKey{Use: signature}, problem: brokenKey}
		var parts fields
		if json.Unmarshal(raw, &parts) == nil && parts != nil {
			one = readKey(parts)
		}
		if index, known := at[one]; !known {
			at[one] = len(out)
			out = append(out, one)
		} else if one.Thumbprint == "" { // With one, it is the same key again.
			out[index].Count = max(out[index].Count, 1) + 1
		}
	}
	return out, true
}

func readKey(f fields) key {
	method := f.text("alg")
	out := key{LoginKey: engine.LoginKey{Use: signature, Method: Clean(method)}}
	for _, name := range secretParts[f.text("kty")] {
		out.SecretShown = out.SecretShown || len(f.value(name)) != 0
	}
	var parts []string // Those of the thumbprint: RFC 7638, section 3.2, and RFC 9964.
	switch f.text("kty") {
	case "RSA":
		parts = []string{"e", "kty", "n"}
		out.kind = kind{algorithm: "RSA", bits: new(big.Int).SetBytes(f.value("n")).BitLen()} // 0 when it does not say.
	case "EC":
		parts = []string{"crv", "kty", "x", "y"}
		if known, found := curves[f.text("crv")]; found && known.algorithm == "ECC" && known.bits != 0 {
			out.kind = known
		} else {
			out.algorithm, out.curve = "ECC", Clean(f.text("crv")) // Whatever the curve is, it is an elliptic curve.
		}
	case "OKP":
		parts = []string{"crv", "kty", "x"}
		curve := f.text("crv")
		if known, found := agreement[curve]; found {
			out.kind, out.Use = known, encryption
		} else if known, found := curves[curve]; found && known.bits == 0 {
			out.kind = known
		} else {
			out.problem = unknownKey
		}
	case "AKP":
		parts = []string{"alg", "kty", "pub"}
		if known := methods[method]; len(known) == 1 && known[0].isNew() {
			out.kind = known[0]
			if len(f.value("pub")) != newKeyBytes[out.parameter] {
				out.problem = brokenKey
			}
		} else {
			out.problem = unknownKey
		}
	case "oct":
		out.problem = sharedKey
	default:
		out.problem = unknownKey
	}
	if out.Use == signature && encrypts(f, method) {
		out.Use = encryption
	}
	if out.problem != "" {
		out.kind = kind{}
	} else {
		out.Thumbprint = thumbprint(f, parts)
	}
	out.Algorithm, out.Parameter, out.Bits = out.algorithm, out.parameter, out.bits
	return out
}

// encrypts says if a key is only for encryption. One that does not say what
// it is for is taken for a signing key.
func encrypts(f fields, method string) bool {
	switch f.text("use") {
	case "enc":
		return true
	case "sig":
		return false
	}
	var operations []string
	if json.Unmarshal(f["key_ops"], &operations) == nil && len(operations) != 0 {
		return !slices.Contains(operations, "verify") && !slices.Contains(operations, "sign")
	}
	return forEncryption(method)
}

func thumbprint(f fields, parts []string) string {
	values := map[string]string{}
	for _, name := range parts {
		values[name] = f.text(name)
		if name != "kty" && name != "crv" && name != "alg" { // In the form that the standard asks for.
			values[name] = base64.RawURLEncoding.EncodeToString(f.value(name))
		}
		if values[name] == "" {
			return ""
		}
	}
	data, err := json.Marshal(values) // It sorts the names, as the standard asks.
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}
