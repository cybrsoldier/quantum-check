// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	goCircl = "github.com/cloudflare/circl/"
	goGnark = "github.com/consensys/gnark-crypto/"
	goBlst  = "github.com/supranational/blst/bindings/go"
	goBLS   = "github.com/herumi/bls-eth-go-binary/bls"
	goFrost = "github.com/bytemare/frost"
	goOpaq  = "github.com/bytemare/opaque"
)

// gnarkCurves are the folders of gnark-crypto with a curve.
var gnarkCurves = map[string]string{
	"bls12-377": "BLS12-377", "bls12-381": curveBLS, "bls24-315": "BLS24-315", "bls24-317": "BLS24-317", "bn254": "BN254",
	"bw6-633": "BW6-633", "bw6-761": "BW6-761", "grumpkin": "Grumpkin", "secp256k1": "secp256k1", "secp256r1": "P-256", "stark-curve": "STARK curve",
}

// goCurves has the calls for the newer methods on elliptic curves, and of a few
// more modules. The names are those of their own source, 24 December 2026.
func goCurves(add func(path, names string, rule sourceRule)) {
	ed25519 := func(purpose, reason string) sourceRule { return atRisk("Ed25519", "", purpose, reason) }

	// CIRCL.
	add(goCircl+"sign/bls", "KeyGen", makesOn(curveBLS))
	add(goCircl+"sign/bls", "Sign Verify Aggregate VerifyAggregate", signsOn(curveBLS))
	add(goCircl+"ecc/bls12381", "Pair ProdPair ProdPairFrac G1Generator G2Generator", usedOn(curveBLS))
	add(goCircl+"abe/cpabe/tkn20", "Setup", usedOn(curveBLS))
	add(goCircl+"oprf", "GenerateKey DeriveKey", makesOn(""))
	add(goCircl+"oprf", "NewClient NewVerifiableClient NewPartialObliviousClient NewServer NewVerifiableServer NewPartialObliviousServer", usedOn(""))
	add(goCircl+"blindsign/blindrsa", "NewClient NewSigner NewVerifier NewRSASigner NewRSAVerifier NewDeterministicRSAVerifier", blindRSA())
	add(goCircl+"blindsign/blindrsa/partiallyblindrsa", "NewSigner NewVerifier", blindRSA())
	add(goCircl+"tss/rsa", "GenerateKey", atRisk("RSA", "", "key_generation", jsKeyGeneration))
	add(goCircl+"tss/rsa", "Deal CombineSignShares", atRisk("RSA", "", "signature", jsRSASignature))
	add(goCircl+"dh/x25519", "KeyGen", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add(goCircl+"dh/x25519", "Shared", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add(goCircl+"dh/x448", "KeyGen", makesOn("x448"))
	add(goCircl+"dh/x448", "Shared", agreesOn("x448"))
	add(goCircl+"dh/curve4q", "KeyGen", makesOn("FourQ"))
	add(goCircl+"dh/curve4q", "Shared", agreesOn("FourQ"))
	add(goCircl+"sign/ed25519", "GenerateKey", ed25519("key_generation", jsKeyGeneration))
	add(goCircl+"sign/ed25519", "NewKeyFromSeed", ed25519("signature", classicalSignature).loading())
	add(goCircl+"sign/ed25519", "Sign SignPh SignWithCtx Verify VerifyAny VerifyPh VerifyWithCtx", ed25519("signature", classicalSignature))
	add(goCircl+"sign/ed448", "GenerateKey", makesOn("ed448"))
	add(goCircl+"sign/ed448", "NewKeyFromSeed", loadsOn("ed448"))
	add(goCircl+"sign/ed448", "Sign SignPh Verify VerifyAny VerifyPh", signsOn("ed448"))

	// BLS signatures and pairings.
	add(goBLS, "Init VerifyPairing", usedOn(curveBLS))
	add(goBLS, "HashAndMapToSignature GetMasterPublicKey", signsOn(curveBLS))
	add(goBLS, "DHKeyExchange", agreesOn(curveBLS))
	add(goBlst, "KeyGen KeyGenV3 KeyGenV45 KeyGenV5 DeriveMasterEip2333", makesOn(curveBLS))
	add(goBlst, "CoreVerifyPkInG1 CoreVerifyPkInG2 PairingAggregatePkInG1 PairingAggregatePkInG2", signsOn(curveBLS))
	add(goBlst, "PairingCtx HashToG1 HashToG2 EncodeToG1 EncodeToG2 P1Generator P2Generator", usedOn(curveBLS))
	add("github.com/kilic/bls12-381", "NewEngine NewG1 NewG2", usedOn(curveBLS))
	for folder, curve := range gnarkCurves {
		path := goGnark + "ecc/" + folder
		add(path+"/ecdsa", "GenerateKey", makesOn(curve))
		if folder[0] != 'b' {
			continue // It has no pairing.
		}
		add(path, "Generators Pair PairingCheck MillerLoop PairFixedQ PairingCheckFixedQ HashToG1 HashToG2 EncodeToG1 EncodeToG2", usedOn(curve))
		add(path+"/kzg", "NewSRS Commit Open Verify BatchOpenSinglePoint BatchVerifySinglePoint BatchVerifyMultiPoints", usedOn(curve))
		add(path+"/twistededwards/eddsa", "GenerateKey", makesOn("")) // On a curve inside of this one.
	}
	add(goGnark+"ecc/bls12-381/bandersnatch/eddsa", "GenerateKey", makesOn("Bandersnatch"))
	add(goGnark+"signature/eddsa", "New", makesOn(""))

	// FROST, and work with the groups.
	add(goFrost, "NewKeyShare NewPublicKeyShare", loadsOn(""))
	add(goFrost, "VerifySignature", signsOn(""))
	add("github.com/taurusgroup/frost-ed25519/pkg/frost", "NewKeygenState", ed25519("key_generation", jsKeyGeneration))
	add("github.com/taurusgroup/frost-ed25519/pkg/frost", "NewSignState", ed25519("signature", classicalSignature))
	add("github.com/gtank/ristretto255", "NewElement NewIdentityElement NewGeneratorElement", usedOn(curveRistretto))
	add("filippo.io/edwards25519", "NewIdentityPoint NewGeneratorPoint", usedOn(curveEdwards))

	// Keys from a password. Its two groups can be other ones.
	add(goOpaq, "DefaultConfiguration", agreesOn(curveRistretto))
	add(goOpaq, "NewClient NewServer", agreesOn(""))
	add("salsa.debian.org/vasudev/gospake2", "SPAKE2A SPAKE2B SPAKE2Symmetric", agreesOn(curveEdwards))

	const tor = "github.com/cretz/bine/torutil/ed25519"
	add(tor, "GenerateKey", ed25519("key_generation", jsKeyGeneration))
	add(tor, "FromCryptoPrivateKey FromCryptoPublicKey", ed25519("signature", classicalSignature).loading())
	add(tor, "Sign Verify", ed25519("signature", classicalSignature))

	siv := listed("AES", "encryption").as("SIV")
	for _, path := range []string{"github.com/miscreant/miscreant.go", "github.com/miscreant/miscreant/go"} {
		add(path, "GenerateKey NewAEAD NewAESCMACSIV NewAESPMACSIV NewStreamEncryptor NewStreamDecryptor", siv) // It has no others.
	}

	// QUIC always has TLS 1.3 inside (RFC 9001). These calls are shown like the
	// ones of crypto/tls.
	add("github.com/quic-go/quic-go", "ListenAddr ListenAddrEarly Listen ListenEarly DialAddr DialAddrEarly Dial DialEarly", goTLS)
	add("github.com/quic-go/quic-go/http3", "ListenAndServeQUIC ListenAndServeTLS", goTLS)
	for _, path := range []string{"github.com/go-ldap/ldap", "github.com/go-ldap/ldap/v3"} {
		add(path, "DialTLS", goTLS)
	}
	add("net/smtp", "SendMail", goTLS) // It takes TLS when the server offers it.
}

var goTLS = sourceRule{algorithm: "TLS", purpose: "unknown", result: engine.Unknown, reason: sourceCue("go", "TLS", 0).Reason}

// goConnections are the types whose methods open a connection with TLS, and
// goConnected the functions that give a value of such a type.
var goConnections = map[string]map[string]bool{
	"github.com/quic-go/quic-go.Transport": wordSet("Dial DialEarly Listen ListenEarly"),
	"github.com/go-ldap/ldap.Conn":         wordSet("StartTLS"),
	"github.com/go-ldap/ldap/v3.Conn":      wordSet("StartTLS"),
	"net/smtp.Client":                      wordSet("StartTLS"),
}

var goConnected = map[string]string{
	"github.com/go-ldap/ldap.Dial":       "github.com/go-ldap/ldap.Conn",
	"github.com/go-ldap/ldap.DialURL":    "github.com/go-ldap/ldap.Conn",
	"github.com/go-ldap/ldap.NewConn":    "github.com/go-ldap/ldap.Conn",
	"github.com/go-ldap/ldap/v3.Dial":    "github.com/go-ldap/ldap/v3.Conn",
	"github.com/go-ldap/ldap/v3.DialURL": "github.com/go-ldap/ldap/v3.Conn",
	"github.com/go-ldap/ldap/v3.NewConn": "github.com/go-ldap/ldap/v3.Conn",
	"net/smtp.Dial":                      "net/smtp.Client",
	"net/smtp.NewClient":                 "net/smtp.Client",
}

// goChoices are the names in a package that choose a group or a method without
// a call, as in group.P256.HashToElement(data, nil) or frost.Ed25519.
var goChoices = func() map[string]sourceRule {
	values := map[string]sourceRule{}
	for name, curve := range map[string]string{"P256": "P-256", "P384": "P-384", "P521": "P-521", "Ristretto255": curveRistretto} {
		values[goCircl+"group."+name] = usedOn(curve)
		values[goCircl+"oprf.Suite"+name] = usedOn(curve)
		values[goFrost+"."+name] = signsOn(curve)
	}
	values[goFrost+".Default"] = signsOn(curveRistretto)
	values[goFrost+".Secp256k1"] = signsOn("secp256k1")
	values[goFrost+".Ed25519"] = atRisk("Ed25519", "", "signature", classicalSignature)
	for name, curve := range map[string]string{"RistrettoSha512": curveRistretto, "P256Sha256": "P-256", "P384Sha512": "P-384", "P521Sha512": "P-521"} {
		values[goOpaq+"."+name] = agreesOn(curve)
	}
	goWholeChoices(values)
	return values
}()

// goChoice gives the rule of such a name.
func goChoice(of ast.Expr, imports map[string]string) (sourceRule, bool) {
	if name, is := of.(*ast.SelectorExpr); is {
		if pkg, plain := name.X.(*ast.Ident); plain && imports[pkg.Name] != "" {
			rule, known := goChoices[imports[pkg.Name]+"."+name.Sel.Name]
			return rule, known
		}
	}
	return sourceRule{}, false
}

// goCurveTypes are types whose name gives the curve, as in
// var key bls.SecretKey or new(blst.P2Affine).Sign(...).
func goCurveTypes(types map[string]sourceRule) {
	add := func(path, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			types[path+"."+name] = rule
		}
	}
	add(goBLS, "SecretKey PublicKey Sign", loadsOn(curveBLS))
	add(goBlst, "SecretKey P1Affine P2Affine", loadsOn(curveBLS))
	for folder, curve := range gnarkCurves {
		add(goGnark+"ecc/"+folder+"/ecdsa", "PrivateKey PublicKey", loadsOn(curve))
		if folder[0] == 'b' {
			add(goGnark+"ecc/"+folder+"/twistededwards/eddsa", "PrivateKey PublicKey", loadsOn(""))
		}
	}
	add("github.com/bwesterb/go-ristretto", "Point", usedOn(curveRistretto))
	add("github.com/gtank/ristretto255", "Element", usedOn(curveRistretto))
	add("filippo.io/edwards25519", "Point", usedOn(curveEdwards))
}

// goGiven are the packages whose calls take such a name first. The call and
// the name are one finding.
var goGiven = map[string]bool{goCircl + "oprf": true, goFrost: true}

// goCalled is the function of a call, without the types in bls.Sign[bls.G1].
func goCalled(call *ast.CallExpr) ast.Expr {
	switch of := call.Fun.(type) {
	case *ast.IndexExpr:
		return of.X
	case *ast.IndexListExpr:
		return of.X
	}
	return call.Fun
}
