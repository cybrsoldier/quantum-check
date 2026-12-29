// SPDX-License-Identifier: Apache-2.0

package engine

import "strings"

// Suggested replacements. ML-KEM-768 and ML-DSA-65 are the middle parameter
// sets of FIPS 203 and FIPS 204 (security category 3), and FIPS 203 names
// ML-KEM-768 as its default. The largest curves (P-521, X448 and Ed448) are
// stronger than category 3, so they get the category 5 sets. X25519MLKEM768
// is the hybrid key exchange that TLS 1.3 clients and servers offer today.
// ML-KEM is not an encryption method by itself: it agrees a key, which a
// method such as AES-GCM then uses, as in HPKE. SP 800-131A does not allow an
// RSA key below 2048 bits, so it needs a larger one first. That is a stopgap,
// because IR 8547 sets an end date for RSA keys of every size. MD5 and SHA-1
// are also used for passwords, which need a password hash and not a faster
// one. These are suggestions: the right choice depends on the system and on
// any rules that apply to it, such as CNSA 2.0, which asks for the category 5
// sets.
const (
	kem768      = "ML-KEM-768 (FIPS 203)"
	hybrid      = ", or a hybrid such as X25519MLKEM768 in TLS 1.3"
	kem1024     = "ML-KEM-1024 (FIPS 203)"
	dsa65       = "ML-DSA-65 (FIPS 204)"
	dsa87       = "ML-DSA-87 (FIPS 204)"
	newerHash   = "SHA-256 or stronger"
	strongHash  = newerHash + ", or for passwords a password hash such as Argon2id, scrypt or PBKDF2"
	aead        = "AES-256-GCM"
	newerTLS    = "TLS 1.3, which post quantum key exchange needs, or TLS 1.2 at least"
	sshSHA2     = "remove it, and use SSH methods with SHA-256 or stronger"
	hybridTLS   = "TLS 1.3 with a hybrid key exchange such as X25519MLKEM768"
	modernSuite = "remove it, and use cipher suites with AES-GCM or ChaCha20-Poly1305"
	onChain     = "the method that your blockchain moves to; until then, keep this check in a part that can be replaced"
	largerRSA   = "an RSA key of 3072 bits or more as a stopgap, then "
)

// Replacement suggests what can take the place of what a finding uses. It is
// empty for a finding that needs no change, or that is not about one method.
func Replacement(item Observation) string {
	if item.Result != AtRisk && item.Result != Unknown || NamesNewMethod(item) ||
		item.Reason == DraftReason || item.Reason == HybridReason || item.Reason == PairingReason || NewMethod(item.Algorithm) || item.Purpose == "dependency_inventory" ||
		item.IgnoredBy == "code" || item.Kind == Named || item.Kind == Inventory {
		return ""
	}
	largest := item.Algorithm == "ECC" && item.Bits >= 512
	switch strings.ToLower(item.Parameter) {
	case "x448", "ed448", "p-521", "p521", "secp521r1":
		largest = true
	}
	agreement, signature, exchange := kem768, dsa65, kem768+hybrid
	if largest {
		agreement, signature, exchange = kem1024, dsa87, kem1024
	}
	if item.Source == "server_settings" || item.Source == "ssh_server" {
		// These options are changed in the list of the directive.
		switch {
		case item.Purpose == "mac":
			return "HMAC-SHA-256"
		case item.Algorithm == "SHA-1":
			return sshSHA2
		case strings.Contains(item.Reason, "option configured"):
			return modernSuite
		}
	}
	if item.Purpose == "protocol_configuration" && strings.HasSuffix(item.Source, "_source") && strings.Contains(item.Reason, "option configured") {
		return modernSuite // A cipher suite that code allows.
	}
	switch item.Algorithm {
	case "MD5", "SHA-1":
		if item.Source == "certificate_signature" {
			return "a new certificate signed with SHA-256 or stronger"
		}
		switch item.Purpose { // These are no passwords.
		case "signature":
			return newerHash
		case "mac":
			return "HMAC-SHA-256"
		}
		return strongHash
	case "HMAC-SHA-1":
		return "HMAC-SHA-256"
	case "DES", "DESEDE", "3DES", "RC4":
		return aead
	case "legacy TLS":
		return newerTLS
	case "TLS":
		if item.Result == AtRisk || strings.HasPrefix(item.Reason, NoTLS13) {
			return hybridTLS
		}
		return ""
	case "X25519", "DH":
		return exchange
	case "DSA", "Ed25519":
		return signature
	case "RSA", "ECC":
	default:
		return ""
	}
	first := ""
	if SmallKey(item) {
		first = largerRSA
	}
	switch parameter := strings.ToLower(item.Parameter); {
	case item.Purpose == "key_establishment" || parameter == "x25519" || parameter == "x448":
		return first + exchange
	case Signs(item) && item.Source == "solidity_source":
		return onChain
	case Signs(item) && parameter == "secp256k1":
		return first + signature + ", or on a blockchain the method that it moves to"
	case Signs(item) || parameter == "ed25519" || parameter == "ed448":
		return first + signature
	case Encrypts(item):
		return first + agreement + " with AES-256-GCM, as in HPKE"
	}
	return first + agreement + " if it encrypts or exchanges keys, or " + signature + " if it signs"
}

// languageFixes are the guides for the source of a finding.
var languageFixes = map[string]string{"go_source": "go", "java_source": "java", "kotlin_source": "kotlin", "go_program": "go", "java_program": "java", "javascript": "node", "javascript_source": "node", "typescript_source": "node", "python_source": "python", "csharp_source": "csharp", "dotnet_program": "csharp", "rust_source": "rust", "php_source": "php", "ruby_source": "ruby", "swift_source": "swift", "c_source": "c", "native_program": "c"}

// FixFor gives the name of the guide that says how to make the suggested
// change, or nothing when there is no change or no guide for it.
func FixFor(item Observation) string {
	if item.ReplaceWith == "" {
		return ""
	}
	switch {
	case item.Source == "server_settings":
		return item.Fix // The directive says which server it is.
	case item.Source == "certificate_signature", item.Source == "pem_certificate", item.Source == "der_certificate", item.Purpose == "peer_authentication":
		return "signatures"
	case WeakKey(item):
		return "small-keys"
	}
	switch item.Algorithm {
	case "MD5", "SHA-1", "HMAC-SHA-1":
		return "old-hashes"
	case "DES", "DESEDE", "3DES", "RC4":
		return "old-ciphers"
	case "DSA", "Ed25519":
		return "signatures"
	}
	if item.Purpose == "signature" || item.Reason == SigningKeyReason {
		return "signatures"
	}
	return languageFixes[item.Source]
}
