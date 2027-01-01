// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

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
// curve, as in the transition tables of NIST.
func WeakKey(item Observation) bool {
	switch item.Algorithm {
	case "RSA", "DSA", "DH":
		return item.Bits > 0 && item.Bits < SmallRSABits
	case "ECC":
		return item.Bits > 0 && item.Bits < 224
	}
	return false
}

// curveNumber is the size in the name of a curve, as in P-256, secp256k1,
// brainpoolP384r1, CurveP256 and BLS12-381.
var curveNumber = regexp.MustCompile(`[0-9]{3}`)

// unnumberedCurves are the sizes of curves that have no number in their names.
var unnumberedCurves = map[string]int{"stark curve": 252, "fourq": 246, "grumpkin": 254, "bandersnatch": 253}

// CurveBits says if a finding is about an elliptic curve, and the size of it.
// The size is 0 when nothing says which curve it is.
func CurveBits(item Observation) (bits int, curve bool) {
	name := strings.ToLower(item.Algorithm)
	if name == "ecc" {
		if item.Bits > 0 {
			return item.Bits, true
		}
		name = strings.ToLower(item.Parameter)
	} else if !strings.HasPrefix(name, "curvep") && !slices.Contains([]string{"x25519", "ed25519", "x448", "ed448"}, name) {
		return 0, false // CurveP256 is how a connection names it.
	}
	switch {
	case strings.Contains(name, "25519"):
		return 255, true
	case strings.HasSuffix(name, "sm2"): // A connection calls it curveSM2.
		return 256, true
	case unnumberedCurves[name] != 0:
		return unnumberedCurves[name], true
	}
	bits, _ = strconv.Atoi(curveNumber.FindString(name))
	return bits, true
}

// SmallCurveBits is the size below which NIST ends elliptic curves first.
const SmallCurveBits = 384

// SmallCurve says if a finding is about a curve that NIST ends first, such as
// P-256 and Ed25519. It is false when nothing says which curve it is.
func SmallCurve(item Observation) bool {
	bits, curve := CurveBits(item)
	return curve && bits > 0 && bits < SmallCurveBits
}

// rareCurves are the curves that code seldom names. Versions before 0.22.0 did
// not give their names, so a match key goes without them.
var rareCurves = regexp.MustCompile(`^(?:sect(?:113|131|163|193|233|239|283|409|571)[kr][12]|secp(?:112r[12]|128r[12]|160[kr][12]|192k1|224k1)|[kb]-(?:163|233|283|409|571)|brainpoolp(?:160|192|224|320)r1|brainpoolp(?:160|192|224|256|320|384|512)t1)$`)

// RareCurve gives the name and the size of such a curve, or nothing.
func RareCurve(name string) (string, int) {
	name = strings.ToLower(name)
	if !rareCurves.MatchString(name) {
		return "", 0
	}
	bits, _ := strconv.Atoi(curveNumber.FindString(name))
	if size, found := strings.CutPrefix(name, "brainpoolp"); found {
		return "brainpoolP" + size, bits
	}
	if name[1] == '-' {
		return strings.ToUpper(name), bits // K-409
	}
	return name, bits
}

func isRareCurve(item Observation) bool {
	name, _ := RareCurve(item.Parameter)
	return item.Algorithm == "ECC" && name != ""
}

// BinaryCurve says if a finding is about a curve over a binary field, such as
// sect571r1, which is also B-571. NIST advises against all of them.
func BinaryCurve(item Observation) bool {
	name := strings.ToLower(item.Parameter)
	return item.Algorithm == "ECC" && (strings.HasPrefix(name, "sect") || strings.HasPrefix(name, "k-") || strings.HasPrefix(name, "b-"))
}

// PairingCurve says if a finding is about a curve that is made for pairings,
// such as BN254 and BLS12-381.
func PairingCurve(item Observation) bool {
	name := strings.ToLower(item.Parameter)
	return item.Reason == PairingReason || item.Algorithm == "ECC" && (strings.HasPrefix(name, "bls") || strings.HasPrefix(name, "bn2") || strings.HasPrefix(name, "bw6"))
}

// OnChain says if a finding is a signature on secp256k1 or on the curve of
// Starknet, as wallets make it. The blockchain decides which signatures it can
// check.
func OnChain(item Observation) bool {
	return item.Algorithm == "ECC" && Signs(item) && (strings.EqualFold(item.Parameter, "secp256k1") || strings.EqualFold(item.Parameter, "STARK curve"))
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
