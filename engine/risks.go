// SPDX-License-Identifier: Apache-2.0

package engine

// What a finding that is at risk is at risk from. One can have both, such as
// an RSA key of 1024 bits.
const (
	WeakToday = "weak_today" // It can be attacked with the computers of today.
	Quantum   = "quantum"    // A large quantum computer could break it.
)

// NoEncryption is the name of a finding where nothing is encrypted.
const NoEncryption = "no encryption"

// NoMessageCheck is the same for a message that nothing protects from a change.
const NoMessageCheck = "no message check"

// SecretShown is the same for a page of public keys that shows the secret part
// of one.
const SecretShown = "published secret key"

// WeakKey says if the finding is a key that is too small today: below 2048
// bits for RSA, DSA and Diffie-Hellman and below 224 bits for an elliptic
// curve, as in NIST SP 800-131A Rev. 2, tables 2 and 4.
func WeakKey(item Observation) bool {
	switch item.Algorithm {
	case "RSA", "DSA", "DH":
		return item.Bits > 0 && item.Bits < SmallRSABits
	case "ECC":
		return item.Bits > 0 && item.Bits < 224
	}
	return false
}

// Risks gives what a finding is at risk from. Only one that is at risk has an
// answer: of the others nobody knows yet.
func Risks(item Observation) []string {
	if item.Result != AtRisk {
		return nil
	}
	switch item.Algorithm {
	case "MD5", "SHA-1", "HMAC-SHA-1", "DES", "DESEDE", "3DES", "RC4", "legacy TLS", NoEncryption, NoMessageCheck, SecretShown:
		return []string{WeakToday}
	}
	if WeakKey(item) {
		return []string{WeakToday, Quantum}
	}
	return []string{Quantum}
}
