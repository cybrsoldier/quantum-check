// SPDX-License-Identifier: Apache-2.0

package code

// Newer methods on elliptic curves. A large quantum computer breaks all of them,
// like the older ones, so the report names the curve that they stand on:
//
//	BLS signatures       ECC BLS12-381
//	FROST                the method whose signatures it makes, such as Ed25519
//	OPRF and VOPRF       ECC with the curve of the group
//	SPAKE2               ECC with the curve of the group, for a key agreement
//	ristretto255         ECC ristretto255, whatever it is used for
//	blind RSA signatures RSA with PSS (RFC 9474)

const (
	curveBLS       = "BLS12-381"
	curveRistretto = "ristretto255"
	curveDecaf     = "decaf448"
	curveEdwards   = "edwards25519" // The curve of Ed25519, when it is used for something else.
)

// signsOn is a signature on a curve, and makesOn a new key for it.
func signsOn(curve string) sourceRule { return onCurve(curve, "signature", classicalSignature) }

func makesOn(curve string) sourceRule { return onCurve(curve, "key_generation", jsKeyGeneration) }

// loadsOn is a key that is read.
func loadsOn(curve string) sourceRule { return signsOn(curve).loading() }

// agreesOn is a key agreement on a curve, also one with a password.
func agreesOn(curve string) sourceRule {
	return onCurve(curve, "key_establishment", classicalAgreement)
}

// usedOn is work with a curve that can be for a signature, an agreement or
// something else, such as an OPRF.
func usedOn(curve string) sourceRule { return onCurve(curve, "unknown", classicalCurve) }

func onCurve(curve, purpose, reason string) sourceRule {
	rule := atRisk("ECC", "", purpose, reason).curved(curve)
	if rule.parameter == "" {
		rule.parameter = curve
	}
	return rule
}

// blindRSA is a blind signature with RSA.
func blindRSA() sourceRule {
	return atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS)
}
