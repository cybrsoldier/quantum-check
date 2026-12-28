// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of Go that are listed for a full inventory, and those that use a
// key or a method that the call does not name. The packages in goCrypto are
// reported as a whole and are not here.
var goInventory = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	add := func(path, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[path+"."+name] = rule
		}
	}
	const x = "golang.org/x/crypto/"
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	add(x+"bcrypt", "GenerateFromPassword CompareHashAndPassword", derives("bcrypt"))
	add(x+"argon2", "IDKey", derives("Argon2id"))
	add(x+"argon2", "Key", derives("Argon2i"))
	add(x+"scrypt", "Key", derives("scrypt"))
	for _, path := range []string{x, "crypto/"} {
		add(path+"pbkdf2", "Key", derives("PBKDF2"))
		add(path+"hkdf", "New Key Extract Expand", derives("HKDF"))
		for _, size := range []string{"224", "256", "384", "512"} {
			add(path+"sha3", "New"+size+" Sum"+size, listed("SHA3-"+size, "hash"))
		}
		for _, size := range []string{"128", "256"} {
			add(path+"sha3", "NewShake"+size+" ShakeSum"+size+" NewSHAKE"+size+" SumSHAKE"+size, listed("SHAKE"+size, "hash"))
			add(path+"sha3", "NewCShake"+size+" NewCSHAKE"+size, listed("cSHAKE"+size, "hash"))
			add(path+"sha3", "NewLegacyKeccak"+size, listed("Keccak-"+size, "hash"))
		}
		add(path+"sha3", "NewLegacyKeccak512", listed("Keccak-512", "hash"))
	}
	add(x+"blake2b", "New New256 New384 New512 NewXOF Sum256 Sum384 Sum512", listed("BLAKE2b", "hash"))
	add(x+"blake2s", "New128 New256 NewXOF Sum256", listed("BLAKE2s", "hash"))
	add(x+"ripemd160", "New", listed("RIPEMD-160", "hash"))
	add(x+"poly1305", "New Sum Verify", listed("Poly1305", "mac"))
	add(x+"chacha20poly1305", "New", listed("ChaCha20-Poly1305", "encryption"))
	add(x+"chacha20poly1305", "NewX", listed("XChaCha20-Poly1305", "encryption"))
	add(x+"chacha20", "NewUnauthenticatedCipher", listed("ChaCha20", "encryption"))
	add(x+"salsa20", "XORKeyStream", listed("Salsa20", "encryption"))
	add(x+"nacl/secretbox", "Seal Open", listed("XSalsa20-Poly1305", "encryption"))
	add(x+"twofish", "NewCipher", listed("Twofish", "encryption"))
	add(x+"blowfish", "NewCipher NewSaltedCipher", weakCipher("Blowfish"))
	add(x+"cast5", "NewCipher", weakCipher("CAST5"))
	add("crypto/rc4", "NewCipher", weakCipher("RC4"))
	add(x+"md4", "New", hashRule("MD4"))

	// These use elliptic curves whatever they are given.
	add(x+"nacl/box", "GenerateKey", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add(x+"nacl/box", "Seal Open SealAnonymous OpenAnonymous Precompute", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add(x+"nacl/sign", "GenerateKey", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add(x+"nacl/sign", "Sign Open", atRisk("Ed25519", "", "signature", classicalSignature))
	add(x+"ed25519", "GenerateKey", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add(x+"ed25519", "NewKeyFromSeed", atRisk("Ed25519", "", "signature", classicalSignature).loading())
	add(x+"ed25519", "Sign Verify", atRisk("Ed25519", "", "signature", classicalSignature))
	add("crypto/ecdsa", "ParseRawPrivateKey ParseUncompressedPublicKey", atRisk("ECC", "", engine.KeyLoading, classicalSignature))
	add("crypto/dsa", "GenerateParameters", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	for _, path := range []string{"crypto/hpke", "filippo.io/hpke"} {
		add(path, "DHKEM", atRisk("ECC", "", "key_establishment", classicalAgreement))
		add(path, "AES128GCM AES256GCM", listed("AES", "encryption").in("gcm"))
		add(path, "ChaCha20Poly1305", listed("ChaCha20-Poly1305", "encryption"))
		add(path, "HKDFSHA256 HKDFSHA384 HKDFSHA512", derives("HKDF"))
		add(path, "NewKEM", chosen("key_establishment"))
		add(path, "NewSender NewRecipient Seal Open", byKey("encryption"))
	}
	add("github.com/cloudflare/circl/hpke", "NewSuite", chosen("key_establishment"))
	add("filippo.io/mlkem768", "GenerateKey NewKeyFromSeed Encapsulate Decapsulate", newMethod("ML-KEM", "768", "key_establishment"))

	add("crypto/x509", "ParsePKCS1PrivateKey ParsePKCS1PublicKey", atRisk("RSA", "", engine.KeyLoading, classicalRSA))
	add("crypto/x509", "ParseECPrivateKey", atRisk("ECC", "", engine.KeyLoading, classicalSignature))
	add("crypto/x509", "ParsePKCS8PrivateKey ParsePKIXPublicKey", byKey(engine.KeyLoading))
	add("crypto/x509", "CreateCertificate CreateCertificateRequest CreateRevocationList", byKey("signature"))
	add("crypto/x509", "EncryptPEMBlock DecryptPEMBlock", chosen("encryption"))
	add("crypto/x509", "SystemCertPool", byKey(engine.KeyLoading))
	add("crypto/cipher", "NewGCM NewGCMWithNonceSize NewGCMWithTagSize NewGCMWithRandomNonce", chosen("encryption").in("gcm"))
	add("crypto/cipher", "NewCBCEncrypter NewCBCDecrypter", chosen("encryption").in("cbc"))
	add("crypto/cipher", "NewCTR", chosen("encryption").in("ctr"))
	add("crypto/cipher", "NewCFBEncrypter NewCFBDecrypter", chosen("encryption").in("cfb"))
	add("crypto/cipher", "NewOFB", chosen("encryption").in("ofb"))

	add(x+"ssh", "ParsePrivateKey ParsePrivateKeyWithPassphrase ParseRawPrivateKey ParseRawPrivateKeyWithPassphrase ParsePublicKey "+
		"ParseAuthorizedKey ParseKnownHosts NewPublicKey", byKey(engine.KeyLoading))
	add(x+"ssh", "NewSignerFromKey NewSignerFromSigner NewSignerWithAlgorithms NewCertSigner", byKey("signature"))

	goLibraries(add)
	goCurves(add)
	goWhole(add)
	for name, size := range map[string]int{"P224": 224, "P256": 256, "P384": 384, "P521": 521} {
		add("crypto/elliptic", name, curveNamed("P-"+name[1:], size))
		add("filippo.io/nistec", "New"+name+"Point", curveNamed("P-"+name[1:], size))
	}
	return calls
}()

// goHashes are the hashes that an HMAC can be given, by package and call.
var goHashes = map[string]string{
	"crypto/sha256.New": "SHA-256", "crypto/sha256.New224": "SHA-224",
	"crypto/sha512.New": "SHA-512", "crypto/sha512.New384": "SHA-384", "crypto/sha512.New512_224": "SHA-512/224", "crypto/sha512.New512_256": "SHA-512/256",
	"crypto/sha3.New224": "SHA3-224", "crypto/sha3.New256": "SHA3-256", "crypto/sha3.New384": "SHA3-384", "crypto/sha3.New512": "SHA3-512",
}

// goHMAC is what hmac.New(sha256.New, key) shows when the hash is not an old one.
func goHMAC(call *ast.CallExpr, imports map[string]string, hidden map[string]bool) sourceRule {
	if len(call.Args) != 0 {
		if hash, ok := call.Args[0].(*ast.SelectorExpr); ok {
			if pkg, ok := hash.X.(*ast.Ident); ok && !hidden[pkg.Name] {
				path := strings.Replace(imports[pkg.Name], "golang.org/x/crypto/", "crypto/", 1)
				if name := goHashes[path+"."+hash.Sel.Name]; name != "" {
					return listed("HMAC-"+name, "mac")
				}
			} else if rule, known := goHashName(hash.X, imports); known && rule.listed() && !hidden["crypto"] { // crypto.SHA256.New
				return listed("HMAC-"+rule.algorithm, "mac")
			}
		}
	}
	return listed("HMAC", "mac") // The hash is not named here.
}
