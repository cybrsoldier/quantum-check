// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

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

	add("crypto/x509", "ParseCertificate ParseCertificates ParseCertificateRequest ParseRevocationList", reads)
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
