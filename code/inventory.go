// SPDX-License-Identifier: Apache-2.0

package code

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of C# and Python to methods that are listed for a full inventory,
// such as AES and SHA-256. The old methods beside them count, as elsewhere.

func (r sourceRule) in(mode string) sourceRule {
	r.mode = mode
	return r
}

// wrapping marks a call such as Hash(SHA256()) or new RsaSecurityKey(
// RSA.Create(2048)), where a call inside says it all.
func (r sourceRule) wrapping() sourceRule {
	r.wraps = true
	return r
}

// holding marks a key in the form that another call takes, as in new
// X509EncodedKeySpec(bytes). The report has it when nothing near it names a
// method.
func (r sourceRule) holding() sourceRule {
	r.holds = holdsAny
	return r
}

// holdingPair is the same for a key that only a method with a public key can
// take.
func (r sourceRule) holdingPair() sourceRule {
	r.holds = holdsPair
	return r
}

type keyHolder byte

const (
	holdsAny keyHolder = iota + 1
	holdsPair
)

// A listedClass is a class with the calls on it. An empty member stands for
// new Class(...).
type listedClass struct {
	names, members string
	rule           sourceRule
}

const (
	hashCalls = "Create HashData HashDataAsync TryHashData"
	macCalls  = " HashData HashDataAsync TryHashData"
)

var csharpInventory = []listedClass{
	{"SHA256", hashCalls, listed("SHA-256", "hash")},
	{"SHA256Managed SHA256Cng SHA256CryptoServiceProvider", " Create", listed("SHA-256", "hash")},
	{"SHA384", hashCalls, listed("SHA-384", "hash")},
	{"SHA384Managed SHA384Cng SHA384CryptoServiceProvider", " Create", listed("SHA-384", "hash")},
	{"SHA512", hashCalls, listed("SHA-512", "hash")},
	{"SHA512Managed SHA512Cng SHA512CryptoServiceProvider", " Create", listed("SHA-512", "hash")},
	{"SHA3_256", hashCalls, listed("SHA3-256", "hash")},
	{"SHA3_384", hashCalls, listed("SHA3-384", "hash")},
	{"SHA3_512", hashCalls, listed("SHA3-512", "hash")},
	{"Shake128", " HashData HashDataAsync", listed("SHAKE128", "hash")},
	{"Shake256", " HashData HashDataAsync", listed("SHAKE256", "hash")},
	{"HMACSHA256", macCalls, listed("HMAC-SHA-256", "mac")},
	{"HMACSHA384", macCalls, listed("HMAC-SHA-384", "mac")},
	{"HMACSHA512", macCalls, listed("HMAC-SHA-512", "mac")},
	{"HMACSHA3_256", macCalls, listed("HMAC-SHA3-256", "mac")},
	{"HMACSHA3_384", macCalls, listed("HMAC-SHA3-384", "mac")},
	{"HMACSHA3_512", macCalls, listed("HMAC-SHA3-512", "mac")},
	{"Aes Rijndael", "Create", listed("AES", "encryption")},
	{"AesCng AesManaged AesCryptoServiceProvider RijndaelManaged", " Create", listed("AES", "encryption")},
	{"AesGcm", "", listed("AES", "encryption").in("gcm")},
	{"AesCcm", "", listed("AES", "encryption").in("ccm")},
	{"ChaCha20Poly1305", "", listed("ChaCha20-Poly1305", "encryption")},
	{"Rfc2898DeriveBytes", " Pbkdf2", listed("PBKDF2", "key_derivation")},
	{"HKDF", "DeriveKey Extract Expand", listed("HKDF", "key_derivation")},
	{"MD5", "TryHashData", hashRule("MD5")},
	{"SHA1", "TryHashData", hashRule("SHA-1")},
	{"HMACMD5", "TryHashData", atRisk("MD5", "", "mac", jsLegacyHash)},
	{"HMACSHA1", "TryHashData", atRisk("SHA-1", "", "mac", jsLegacyHash)},
	{"RC2", "Create", weakCipher("RC2")},
	{"RC2CryptoServiceProvider", " Create", weakCipher("RC2")},
}

// bouncyInventory has the same for the classes of Bouncy Castle and of the
// token library of .NET.
var bouncyInventory = []csharpClass{
	{identityTokens, "RsaSecurityKey", "", atRisk("RSA", "", "", "").loaded().wrapping()},
	{identityTokens, "ECDsaSecurityKey", "", atRisk("ECC", "", "", "").loaded().wrapping()},
	{identityTokens, "SymmetricSecurityKey", "", listed("HMAC", engine.KeyLoading)},
	{identityTokens, "X509SecurityKey", "", byKey(engine.KeyLoading)},
	{identityTokens, "JsonWebKey", "Create", byKey(engine.KeyLoading)},
	{bouncyCastle + ".Crypto.Digests", "MD5Digest", "", hashRule("MD5")},
	{bouncyCastle + ".Crypto.Digests", "Sha1Digest", "", hashRule("SHA-1")},
	{bouncyCastle + ".Crypto.Digests", "Sha224Digest", "", listed("SHA-224", "hash")},
	{bouncyCastle + ".Crypto.Digests", "Sha256Digest", "", listed("SHA-256", "hash")},
	{bouncyCastle + ".Crypto.Digests", "Sha384Digest", "", listed("SHA-384", "hash")},
	{bouncyCastle + ".Crypto.Digests", "Sha512Digest", "", listed("SHA-512", "hash")},
	{bouncyCastle + ".Crypto.Digests", "Sha3Digest", "", listed("SHA-3", "hash")},
	{bouncyCastle + ".Crypto.Digests", "ShakeDigest", "", listed("SHAKE", "hash")},
	{bouncyCastle + ".Crypto.Macs", "HMac", "", listed("HMAC", "mac")},
	{bouncyCastle + ".Crypto.Macs", "CMac", "", listed("CMAC", "mac")},
	{bouncyCastle + ".Crypto.Engines", "AesEngine", "", listed("AES", "encryption")},
	{bouncyCastle + ".Crypto.Engines", "AesFastEngine", "", listed("AES", "encryption")},
	{bouncyCastle + ".Crypto.Engines", "DesEngine", "", weakCipher("DES")},
	{bouncyCastle + ".Crypto.Engines", "DesEdeEngine", "", weakCipher("3DES")},
	{bouncyCastle + ".Crypto.Engines", "RC4Engine", "", weakCipher("RC4")},
	{bouncyCastle + ".Crypto.Engines", "BlowfishEngine", "", weakCipher("Blowfish")},
}

// csharpCertificates is where the calls below come from. They are found by
// their own name, since the certificate can come from anywhere.
const csharpCertificates = dotnet + ".X509Certificates"

var csharpCertificateKeys = withMore(csharpMoreKeys, map[string]sourceRule{
	"GetRSAPrivateKey":   atRisk("RSA", "", "", "").loaded(),
	"GetRSAPublicKey":    atRisk("RSA", "", "", "").loaded(),
	"GetECDsaPrivateKey": atRisk("ECC", "", "", "").loaded(),
	"GetECDsaPublicKey":  atRisk("ECC", "", "", "").loaded(),
	"GetDSAPrivateKey":   atRisk("DSA", "", "", "").loaded(),
	"GetDSAPublicKey":    atRisk("DSA", "", "", "").loaded(),

	"ImportFromPemFile": byKey(engine.KeyLoading), // Of an X509Certificate2Collection.
	"ImportFromPem":     byKey(engine.KeyLoading), // This one is there for other keys too, see certificateKey.

	"GetECDiffieHellmanPrivateKey": atRisk("ECC", "", "key_establishment", classicalAgreement),
	"GetECDiffieHellmanPublicKey":  atRisk("ECC", "", "key_establishment", classicalAgreement),
})

// withMore puts two lists of rules together.
func withMore(more, rules map[string]sourceRule) map[string]sourceRule {
	maps.Copy(rules, more)
	return rules
}

// certificateKey is what cert.GetRSAPrivateKey() shows, in a file that uses
// the certificates of .NET. A rule file that names the call comes first.
func (s *boundSource) certificateKey(call sourceCall) (sourceRule, bool) {
	if !s.certificates {
		return sourceRule{}, false
	}
	end := strings.LastIndexByte(call.name, '.')
	rule, known := csharpCertificateKeys[call.name[end+1:]]
	if !known || end < 0 || call.name[:end] == "this" || call.name[:end] == "base" ||
		slices.ContainsFunc(s.resolve(call.name), func(path string) bool { return s.more.calls[path].source != "" }) {
		return sourceRule{}, false
	}
	if call.name[end+1:] == "ImportFromPem" && !s.isCollection(call.name[:end]) {
		return sourceRule{}, false
	}
	if rule.reason == namedByArgument {
		rule = s.certificateHash(call)
	}
	return rule, !s.isDeclaration(call)
}

// csharpCollections finds the names that hold several certificates, as in
// X509Certificate2Collection all and var all = new X509Certificate2Collection().
var csharpCollections = regexp.MustCompile(`X509Certificate2Collection\??\s{1,9}(\w{1,99})|(\w{1,99})\s{0,9}=\s{0,9}new\s{1,9}X509Certificate2Collection\b`)

// isCollection says if a name holds several certificates.
func (s *boundSource) isCollection(name string) bool {
	if s.collections == nil {
		s.collections = map[string]bool{}
		for _, found := range csharpCollections.FindAllSubmatch(s.text, -1) {
			s.collections[string(found[1])+string(found[2])] = true
		}
	}
	return s.collections[strings.TrimPrefix(name, "this.")]
}

const pythonPrimitives = "cryptography.hazmat.primitives."

// addPythonInventory adds the calls of cryptography, PyCryptodome, hashlib and
// hmac that name another method than the ones for keys.
func addPythonInventory(calls map[string]sourceRule) {
	add := func(module, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[module+name] = rule
		}
	}
	for name, algorithm := range map[string]string{
		"SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
		"SHA512_224": "SHA-512/224", "SHA512_256": "SHA-512/256",
		"SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
		"SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "BLAKE2b": "BLAKE2b", "BLAKE2s": "BLAKE2s",
	} {
		calls[pythonPrimitives+"hashes."+name] = listed(algorithm, "hash")
	}
	calls[pythonPrimitives+"hmac.HMAC"] = listed("HMAC", "mac")
	calls[pythonPrimitives+"cmac.CMAC"] = listed("CMAC", "mac")
	add(pythonPrimitives+"poly1305.", "Poly1305 Poly1305.generate_tag Poly1305.verify_tag", listed("Poly1305", "mac"))
	add(pythonPrimitives+"ciphers.algorithms.", "AES AES128 AES256", listed("AES", "encryption"))
	add(pythonPrimitives+"ciphers.algorithms.", "ChaCha20", listed("ChaCha20", "encryption"))
	for _, module := range []string{pythonPrimitives, "cryptography.hazmat.decrepit."} {
		module += "ciphers.algorithms."
		add(module, "TripleDES", weakCipher("3DES"))
		add(module, "ARC4", weakCipher("RC4"))
		add(module, "Blowfish", weakCipher("Blowfish"))
		add(module, "CAST5", weakCipher("CAST5"))
		add(module, "IDEA", weakCipher("IDEA"))
		add(module, "SEED", weakCipher("SEED"))
		add(module, "RC2", weakCipher("RC2"))
	}
	aead := pythonPrimitives + "ciphers.aead."
	add(aead, "AESGCM AESGCM.generate_key", listed("AES", "encryption").in("gcm"))
	add(aead, "AESCCM AESCCM.generate_key", listed("AES", "encryption").in("ccm"))
	for name, variant := range map[string]string{"AESGCMSIV": "GCM-SIV", "AESSIV": "SIV", "AESOCB3": "OCB3"} {
		rule := listed("AES", "encryption")
		rule.variant = variant
		add(aead, name+" "+name+".generate_key", rule)
	}
	add(aead, "ChaCha20Poly1305 ChaCha20Poly1305.generate_key", listed("ChaCha20-Poly1305", "encryption"))
	add("cryptography.fernet.", "Fernet", listed("AES", "encryption").in("cbc"))
	add(pythonPrimitives+"keywrap.", "aes_key_wrap aes_key_unwrap aes_key_wrap_with_padding aes_key_unwrap_with_padding", listed("AES", "key_wrap"))
	kdf := pythonPrimitives + "kdf."
	add(kdf, "pbkdf2.PBKDF2HMAC", listed("PBKDF2", "key_derivation"))
	add(kdf, "hkdf.HKDF hkdf.HKDFExpand", listed("HKDF", "key_derivation"))
	add(kdf, "concatkdf.ConcatKDFHash concatkdf.ConcatKDFHMAC", listed("Concat KDF", "key_derivation"))
	add(kdf, "x963kdf.X963KDF", listed("X9.63 KDF", "key_derivation"))
	add(kdf, "kbkdf.KBKDFHMAC kbkdf.KBKDFCMAC", listed("KBKDF", "key_derivation"))
	add(kdf, "scrypt.Scrypt", listed("scrypt", "key_derivation"))
	add(kdf, "argon2.Argon2id", listed("Argon2id", "key_derivation"))

	for name, algorithm := range map[string]string{
		"sha224": "SHA-224", "sha384": "SHA-384", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
		"shake_128": "SHAKE128", "shake_256": "SHAKE256", "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
	} {
		calls["hashlib."+name] = listed(algorithm, "hash")
	}
	// Only for from hashlib import md5. hashlib.md5(x) is found by its name.
	add("hashlib.", "md5", hashRule("MD5"))
	add("hashlib.", "sha1", hashRule("SHA-1"))
	add("hashlib.", "sha256", listed("SHA-256", "hash"))
	add("hashlib.", "sha512", listed("SHA-512", "hash"))
	add("bcrypt.", "hashpw kdf", listed("bcrypt", "key_derivation"))
	add("hashlib.", "pbkdf2_hmac", listed("PBKDF2", "key_derivation"))
	add("hashlib.", "scrypt", listed("scrypt", "key_derivation"))

	for _, library := range []string{"Crypto.", "Cryptodome."} {
		for name, algorithm := range map[string]string{
			"SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
			"SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
			"SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "BLAKE2b": "BLAKE2b", "BLAKE2s": "BLAKE2s",
		} {
			calls[library+"Hash."+name+".new"] = listed(algorithm, "hash")
		}
		add(library+"Hash.", "MD5.new", hashRule("MD5"))
		add(library+"Hash.", "SHA1.new SHA.new", hashRule("SHA-1"))
		add(library+"Hash.", "HMAC.new", listed("HMAC", "mac"))
		add(library+"Hash.", "CMAC.new", listed("CMAC", "mac"))
		add(library+"Hash.", "Poly1305.new", listed("Poly1305", "mac"))
		add(library+"Cipher.", "AES.new", listed("AES", "encryption"))
		add(library+"Cipher.", "ChaCha20.new", listed("ChaCha20", "encryption"))
		add(library+"Cipher.", "ChaCha20_Poly1305.new", listed("ChaCha20-Poly1305", "encryption"))
		add(library+"Cipher.", "DES3.new", weakCipher("3DES"))
		add(library+"Cipher.", "DES.new", weakCipher("DES"))
		add(library+"Cipher.", "ARC4.new", weakCipher("RC4"))
		add(library+"Cipher.", "ARC2.new", weakCipher("RC2"))
		add(library+"Cipher.", "Blowfish.new", weakCipher("Blowfish"))
		add(library+"Cipher.", "CAST.new", weakCipher("CAST5"))
		add(library+"Protocol.KDF.", "PBKDF2", listed("PBKDF2", "key_derivation"))
		add(library+"Protocol.KDF.", "HKDF", listed("HKDF", "key_derivation"))
		add(library+"Protocol.KDF.", "scrypt", listed("scrypt", "key_derivation"))
	}

	// The method is in the key, or in a call or a name that is given.
	add(pythonPrimitives+"serialization.", "load_pem_private_key load_pem_public_key load_der_private_key load_der_public_key "+
		"load_ssh_private_key load_ssh_public_key load_ssh_public_identity pkcs12.load_key_and_certificates pkcs12.load_pkcs12", byKey(engine.KeyLoading))
	add("OpenSSL.crypto.", "load_privatekey load_publickey", byKey(engine.KeyLoading))
	add("OpenSSL.crypto.", "sign verify", byKey("signature"))
	add(pythonPrimitives, "hashes.Hash", chosen("hash").wrapping())
	add(pythonPrimitives, "ciphers.Cipher", chosen("encryption").wrapping())
	add("hashlib.", "new file_digest", chosen("hash"))
	add("bcrypt.", "checkpw", listed("bcrypt", "key_derivation"))
	for name, size := range pythonCurves {
		calls[pythonAsymmetric+"ec."+name] = curveNamed(size.name, size.bits)
	}

	// PyNaCl.
	add("nacl.signing.", "SigningKey.generate", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add("nacl.signing.", "SigningKey VerifyKey", atRisk("Ed25519", "", "signature", classicalSignature).loading())
	add("nacl.public.", "PrivateKey.generate", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add("nacl.public.", "PrivateKey PublicKey", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	add("nacl.public.", "Box SealedBox", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add("nacl.secret.", "SecretBox", listed("XSalsa20-Poly1305", "encryption"))
	add("nacl.secret.", "Aead", listed("XChaCha20-Poly1305", "encryption"))
	add("nacl.hash.", "sha256", listed("SHA-256", "hash"))
	add("nacl.hash.", "sha512", listed("SHA-512", "hash"))
	add("nacl.hash.", "blake2b", listed("BLAKE2b", "hash"))

	// Keys that are read and not made.
	for _, library := range []string{"Crypto.", "Cryptodome."} {
		add(library+"PublicKey.", "RSA.import_key RSA.importKey RSA.construct", atRisk("RSA", "", "", "").loaded())
		add(library+"PublicKey.", "DSA.import_key DSA.importKey DSA.construct", atRisk("DSA", "", "", "").loaded())
		add(library+"PublicKey.", "ECC.import_key ECC.construct", atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
		add(library+"Signature.", "DSS.new eddsa.new", byKey("signature"))
	}
	add("rsa.", "PrivateKey PublicKey PrivateKey.load_pkcs1 PublicKey.load_pkcs1 PublicKey.load_pkcs1_openssl_pem PublicKey.load_pkcs1_openssl_der",
		atRisk("RSA", "", "", "").loaded())
	add("rsa.", "sign verify sign_hash", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1))
	add("rsa.", "encrypt decrypt", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingPKCS1))
	add("ecdsa.", "SigningKey.from_pem SigningKey.from_der SigningKey.from_string SigningKey.from_secret_exponent "+
		"VerifyingKey.from_pem VerifyingKey.from_der VerifyingKey.from_string VerifyingKey.from_public_point", atRisk("ECC", "", "", "").loaded())
	addPythonWallets(add)
	add("paramiko.", "RSAKey RSAKey.from_private_key RSAKey.from_private_key_file", atRisk("RSA", "", "", "").loaded())
	add("paramiko.", "ECDSAKey ECDSAKey.from_private_key ECDSAKey.from_private_key_file", atRisk("ECC", "", "", "").loaded())
	add("paramiko.", "Ed25519Key Ed25519Key.from_private_key Ed25519Key.from_private_key_file", atRisk("Ed25519", "", "", "").loaded())
	add("paramiko.", "PKey.from_path PKey.from_private_key PKey.from_private_key_file PKey.from_type_string", byKey(engine.KeyLoading))
	add(pythonAsymmetric, "dh.DHPublicNumbers dh.DHPrivateNumbers", diffieHellman(0))
	add(pythonAsymmetric, "dsa.DSAPublicNumbers dsa.DSAPrivateNumbers dsa.DSAParameterNumbers", atRisk("DSA", "", "", "").loaded())
	add(pythonAsymmetric, "dsa.generate_parameters", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	add(pythonAsymmetric, "rsa.RSAPublicNumbers rsa.RSAPrivateNumbers", atRisk("RSA", "", "", "").loaded())
	add(pythonAsymmetric, "ec.EllipticCurvePublicNumbers ec.EllipticCurvePrivateNumbers ec.derive_private_key ec.EllipticCurvePublicKey.from_encoded_point",
		atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
	add(pythonAsymmetric, "ed25519.Ed25519PublicKey.from_public_bytes ed25519.Ed25519PrivateKey.from_private_bytes", atRisk("Ed25519", "", "", "").loaded())
	add(pythonAsymmetric, "ed448.Ed448PublicKey.from_public_bytes ed448.Ed448PrivateKey.from_private_bytes", atRisk("ECC", "ed448", "", "").loaded())
	add(pythonAsymmetric, "x25519.X25519PublicKey.from_public_bytes x25519.X25519PrivateKey.from_private_bytes", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	add(pythonAsymmetric, "x448.X448PublicKey.from_public_bytes x448.X448PrivateKey.from_private_bytes", atRisk("ECC", "x448", engine.KeyLoading, classicalKeyLoaded))
	addPythonLibraries(calls, add)
}

// hmacHashes are the names that Python takes for the hash of an HMAC.
var hmacHashes = map[string]string{
	"sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
	"sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
}

// cipherMode matches the mode after AES(key), as in
// Cipher(algorithms.AES(key), modes.GCM(nonce)).
var cipherMode = regexp.MustCompile(`^[^()]*(?:\([^()]*\)[^()]*)*\)\s*,\s*(?:mode\s*=\s*)?(?:\w+\.)*(GCM|CBC|CTR|ECB|CFB|OFB)\s*\(`)

// modeAfter is the mode of the cipher whose key is in this call.
func (s *boundSource) modeAfter(call sourceCall) string {
	end := min(len(s.text), call.arguments+400)
	s.read += uint(end - call.arguments)
	if found := cipherMode.FindSubmatch(s.text[call.arguments:end]); found != nil {
		return strings.ToLower(string(found[1]))
	}
	return ""
}

// modeNamed is the mode in AES.MODE_GCM.
func modeNamed(text string) string {
	switch mode, _ := strings.CutPrefix(text, "MODE_"); mode {
	case "GCM", "CBC", "CTR", "ECB", "CFB", "OFB", "CCM":
		return strings.ToLower(mode)
	}
	return ""
}

type curveSize struct {
	name string
	bits int
}

// pythonCurves are the curves of cryptography that are classes.
var pythonCurves = map[string]curveSize{
	"SECP192R1": {"P-192", 192}, "SECP224R1": {"P-224", 224}, "SECP256R1": {"P-256", 256}, "SECP384R1": {"P-384", 384}, "SECP521R1": {"P-521", 521},
	"SECP256K1": {"secp256k1", 256}, "BrainpoolP256R1": {"brainpoolP256r1", 256}, "BrainpoolP384R1": {"brainpoolP384r1", 384},
	"BrainpoolP512R1": {"brainpoolP512r1", 512},
}
