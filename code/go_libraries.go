// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// goAlso are more methods that a call uses.
var goAlso = map[string][]sourceRule{}

// goLibraries has the calls of well known modules, and those that read
// certificates or open SSH connections. The names are those of their own
// documentation, 23 December 2026.
func goLibraries(add func(path, names string, rule sourceRule)) {
	const x = "golang.org/x/crypto/"
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	ssh := listed("SSH", "key_establishment")

	for _, path := range []string{"github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5", "github.com/dgrijalva/jwt-go"} {
		add(path, "ParseRSAPrivateKeyFromPEM ParseRSAPrivateKeyFromPEMWithPassword ParseRSAPublicKeyFromPEM", atRisk("RSA", "", "", "").loaded())
		add(path, "ParseECPrivateKeyFromPEM ParseECPublicKeyFromPEM", atRisk("ECC", "", "", "").loaded())
		if path != "github.com/dgrijalva/jwt-go" {
			add(path, "ParseEdPrivateKeyFromPEM ParseEdPublicKeyFromPEM", atRisk("Ed25519", "", "", "").loaded())
		}
		add(path, "Parse ParseWithClaims", signs)
	}

	add("crypto/x509", "ParseCertificate ParseCertificates ParseCertificateRequest", reads)
	add("crypto/x509", "ParseRevocationList", readsRevoked)
	add(x+"ssh/knownhosts", "New", reads)
	add(x+"ssh", "PublicKeys PublicKeysCallback", signs)
	add(x+"ssh", "Dial NewClientConn NewServerConn", ssh)
	add("github.com/gliderlabs/ssh", "ListenAndServe Serve", ssh)

	add(x+"openpgp", "NewEntity", atRisk("RSA", "", "key_generation", jsKeyGeneration)) // It makes no others.
	add("github.com/ProtonMail/go-crypto/openpgp", "NewEntity", chosen("key_generation"))
	for _, path := range []string{x + "openpgp", "github.com/ProtonMail/go-crypto/openpgp"} {
		add(path, "ReadArmoredKeyRing ReadKeyRing ReadEntity", reads)
		add(path, "Sign DetachSign ArmoredDetachSign DetachSignText ArmoredDetachSignText CheckDetachedSignature CheckArmoredDetachedSignature", signs)
		add(path, "Encrypt ReadMessage", byKey("encryption"))
		add(path, "SymmetricallyEncrypt", chosen("encryption"))
	}

	add("filippo.io/age", "GenerateX25519Identity", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add("golang.zx2c4.com/wireguard/wgctrl/wgtypes", "GeneratePrivateKey", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add("filippo.io/age", "ParseX25519Identity ParseX25519Recipient", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	hybrid := newMethod("ML-KEM", "768", "key_generation") // Together with X25519.
	add("filippo.io/age", "GenerateHybridIdentity", hybrid)
	add("filippo.io/age", "ParseHybridIdentity ParseHybridRecipient", newMethod("ML-KEM", "768", engine.KeyLoading))
	add("filippo.io/age", "NewScryptIdentity NewScryptRecipient", listed("scrypt", "key_derivation"))
	add("filippo.io/age", "ParseIdentities ParseRecipients", reads)
	add("filippo.io/age", "Encrypt Decrypt", byKey("encryption"))

	// Bitcoin and Ethereum have one curve.
	bitcoin := func(purpose, reason string) sourceRule {
		return atRisk("ECC", "", purpose, reason).curved("secp256k1")
	}
	const ethereum = "github.com/ethereum/go-ethereum/crypto"
	add(ethereum, "GenerateKey", bitcoin("key_generation", jsKeyGeneration))
	add(ethereum, "Sign Ecrecover SigToPub VerifySignature", bitcoin("signature", classicalSignature))
	add(ethereum, "HexToECDSA ToECDSA LoadECDSA UnmarshalPubkey DecompressPubkey", bitcoin("signature", classicalSignature).loading())
	add(ethereum, "Keccak256 Keccak256Hash", listed("Keccak-256", "hash"))
	add(ethereum, "Keccak512", listed("Keccak-512", "hash"))
	for _, path := range []string{"github.com/decred/dcrd/dcrec/secp256k1/v4", "github.com/btcsuite/btcd/btcec/v2"} {
		add(path, "PrivKeyFromBytes ParsePubKey", bitcoin("signature", classicalSignature).loading())
		add(path, "GenerateSharedSecret", bitcoin("key_establishment", jsECDH))
	}
	add("github.com/decred/dcrd/dcrec/secp256k1/v4", "GeneratePrivateKey", bitcoin("key_generation", jsKeyGeneration))
	add("github.com/btcsuite/btcd/btcec/v2", "NewPrivateKey", bitcoin("key_generation", jsKeyGeneration))
	for _, path := range []string{"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa", "github.com/btcsuite/btcd/btcec/v2/ecdsa"} {
		add(path, "Sign SignCompact RecoverCompact", bitcoin("signature", classicalSignature))
	}
	add("github.com/btcsuite/btcd/btcec/v2/schnorr", "Sign", bitcoin("signature", classicalSignature))

	add("github.com/zeebo/blake3", "New NewKeyed Sum256 Sum512", listed("BLAKE3", "hash"))
	add("lukechampine.com/blake3", "New Sum256 Sum512", listed("BLAKE3", "hash"))
	add("github.com/alexedwards/argon2id", "CreateHash ComparePasswordAndHash", listed("Argon2id", "key_derivation"))

	// Images of containers are named by a hash. It is SHA-256 when nothing else
	// is said, see goDigests.
	for _, path := range goDigestPaths {
		add(path, "FromBytes FromString FromReader", listed("SHA-256", "hash"))
	}
	add("github.com/opencontainers/image-spec/identity", "ChainID ChainIDs", listed("SHA-256", "hash"))
	add("github.com/docker/go-connections/tlsconfig", "Client Server ClientDefault ServerDefault", connectsTLS)
	add("github.com/docker/go-connections/sockets", "NewTCPSocket", connectsTLS)
	for _, path := range []string{"github.com/coreos/go-systemd/activation", "github.com/coreos/go-systemd/v22/activation"} {
		add(path, "TLSListeners TLSListenersWithNames", connectsTLS)
	}
	add("github.com/hashicorp/memberlist", "NewKeyring", listed("AES", "encryption").in("gcm"))

	// Messages for browsers. Their keys are on P-256 alone.
	const push = "github.com/SherClockHolmes/webpush-go"
	add(push, "GenerateVAPIDKeys", cCurveKey.curved("p-256"))
	add(push, "SendNotification SendNotificationWithContext", cCurveAgrees.curved("p-256"))
	for _, name := range []string{"SendNotification", "SendNotificationWithContext"} {
		goAlso[push+"."+name] = []sourceRule{cCurveSigns.curved("p-256"), listed("AES", "encryption").sizedAs(128).in("gcm")}
	}

	// Codes for a second login step. The calls without options take SHA-1.
	for _, path := range goOneTimePaths {
		add(path, "GenerateCode Validate", atRisk("SHA-1", "", "mac", jsLegacyHash))
		add(path, "GenerateCodeCustom ValidateCustom", listed("HMAC", "mac"))
		add(path, "Generate", listed("HMAC", "key_generation"))
	}
}

var goOneTimePaths = []string{"github.com/pquerna/otp/totp", "github.com/pquerna/otp/hotp"}

// goOneTime is the MAC of totp.ValidateCustom(code, secret, now,
// totp.ValidateOpts{Algorithm: otp.AlgorithmSHA256}). It is SHA-1 when the
// options leave it out.
func goOneTime(call *ast.CallExpr) sourceRule {
	open := listed("HMAC", "mac")
	if len(call.Args) == 0 {
		return open
	}
	options, written := call.Args[len(call.Args)-1].(*ast.CompositeLit)
	if !written {
		return open
	}
	for _, one := range options.Elts {
		pair, named := one.(*ast.KeyValueExpr)
		if !named {
			return open
		}
		if key, plain := pair.Key.(*ast.Ident); !plain || key.Name != "Algorithm" {
			continue
		}
		if value, plain := pair.Value.(*ast.SelectorExpr); plain {
			return macWith(strings.TrimPrefix(value.Sel.Name, "Algorithm"))[0]
		}
		return open
	}
	return macWith("sha1")[0]
}

// goDigestPaths are the package that names images of containers, and the
// older one.
var goDigestPaths = []string{"github.com/opencontainers/go-digest", "github.com/docker/distribution/digest"}

// goDigests are the hashes in them, as in digest.SHA512.FromBytes(b).
var goDigests = map[string]sourceRule{
	"Canonical": listed("SHA-256", "hash"), "SHA256": listed("SHA-256", "hash"), "SHA384": listed("SHA-384", "hash"),
	"SHA512": listed("SHA-512", "hash"), "BLAKE3": listed("BLAKE3", "hash"),
}

// goDigest is what a call on one of these hashes shows.
func goDigest(name *ast.SelectorExpr, method string, imports map[string]string) (sourceRule, bool) {
	if rule, known := goHashName(name, imports); known { // crypto.SHA256.New()
		return rule, method == "New"
	}
	pkg, plain := name.X.(*ast.Ident)
	if !plain || !slices.Contains(goDigestPaths, imports[pkg.Name]) {
		return sourceRule{}, false
	}
	switch method {
	case "Digester", "New", "Hash", "FromBytes", "FromString", "FromReader":
		rule, known := goDigests[name.Sel.Name]
		return rule, known
	}
	return sourceRule{}, false
}

// goMayBePlain are calls that use TLS only when they get settings for it.
var goMayBePlain = map[string]bool{
	"github.com/docker/go-connections/sockets.NewTCPSocket":             true,
	"github.com/coreos/go-systemd/activation.TLSListeners":              true,
	"github.com/coreos/go-systemd/activation.TLSListenersWithNames":     true,
	"github.com/coreos/go-systemd/v22/activation.TLSListeners":          true,
	"github.com/coreos/go-systemd/v22/activation.TLSListenersWithNames": true,
}

// goLastIsNil says if the last argument of a call is nil.
func goLastIsNil(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	last, plain := call.Args[len(call.Args)-1].(*ast.Ident)
	return plain && last.Name == "nil"
}

// goPackageName is the name of a package whose folder has another one: a later
// version, as in example.com/jwt/v5, or jwt in github.com/dgrijalva/jwt-go.
func goPackageName(path string) string {
	switch path {
	case "github.com/bwesterb/go-xmssmt":
		return "xmssmt"
	case "github.com/dgrijalva/jwt-go":
		return "jwt"
	case "github.com/btcsuite/btcd/btcec/v2":
		return "btcec"
	case "github.com/kilic/bls12-381":
		return "bls12381"
	case "github.com/supranational/blst/bindings/go":
		return "blst"
	case "github.com/bwesterb/go-ristretto":
		return "ristretto"
	case "github.com/miscreant/miscreant.go", "github.com/miscreant/miscreant/go":
		return "miscreant"
	case "github.com/quic-go/quic-go":
		return "quic"
	case "github.com/ProtonMail/go-crypto/openpgp/v2": // The first version is openpgp, and a file can have both.
		return "v2"
	case "github.com/opencontainers/go-digest":
		return "digest"
	case "github.com/SherClockHolmes/webpush-go":
		return "webpush"
	case "github.com/go-jose/go-jose", "github.com/go-jose/go-jose/v3", "github.com/go-jose/go-jose/v4", "gopkg.in/square/go-jose.v2", "gopkg.in/go-jose/go-jose.v2":
		return "jose"
	case "github.com/russellhaering/goxmldsig":
		return "dsig"
	case "github.com/coreos/go-oidc":
		return "oidc"
	case "github.com/jedisct1/go-minisign":
		return "minisign"
	case "github.com/minio/sha256-simd":
		return "sha256"
	case "github.com/tyler-smith/go-bip32", "github.com/tyler-smith/go-bip39", "software.sslmate.com/src/go-pkcs12":
		return path[strings.LastIndexByte(path, '-')+1:]
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	if folder := strings.TrimSuffix(path, "/"+name); goMajor.MatchString(name) {
		name = folder[strings.LastIndexByte(folder, '/')+1:]
	}
	if strings.HasPrefix(path, goGnark) {
		name = strings.ReplaceAll(name, "-", "") // Its folder bls12-381 has the package bls12381.
	}
	return name
}
