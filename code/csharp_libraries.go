// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const bouncyParameters = bouncyCastle + ".Crypto.Parameters"

// csharpLibraries has more classes of .NET, and those of well known packages
// for passwords and SSH. The names were compared with their own documentation
// on 23 December 2026, except those of Isopoh.
var csharpLibraries = []csharpClass{
	{dotnet, "CryptographicOperations", "HashData HashDataAsync HmacData HmacDataAsync", byArgument},
	{dotnet, "HashAlgorithm", "Create", byArgument},
	{dotnet, "SP800108HmacCounterKdf", " DeriveBytes", listed("KBKDF", "key_derivation")},

	{csharpCertificates, "X509CertificateLoader", "LoadCertificate LoadCertificateFromFile LoadPkcs12 LoadPkcs12FromFile LoadPkcs12Collection LoadPkcs12CollectionFromFile", byKey(engine.KeyLoading)},
	{csharpCertificates, "X509Certificate2", " CreateFromPem CreateFromPemFile CreateFromEncryptedPem CreateFromEncryptedPemFile", byKey(engine.KeyLoading)},
	{csharpCertificates, "X509Certificate", " CreateFromCertFile CreateFromSignedFile", byKey(engine.KeyLoading)},
	{csharpCertificates, "CertificateRequest", "", byKey("signature")},
	{csharpCertificates, "CertificateRequest", "LoadSigningRequest LoadSigningRequestPem", byKey(engine.KeyLoading)},
	{csharpCertificates, "X509SubjectKeyIdentifierExtension", "", byArgument},
	{dotnet, "PbeParameters", "", byArgument},

	{"System.Net.Security", "SslStream", "", connectsTLS},
	{"System.Net.Quic", "QuicConnection", "ConnectAsync", connectsTLS},
	{"System.Net.Quic", "QuicListener", "ListenAsync", connectsTLS},

	{"Microsoft.AspNetCore.Cryptography.KeyDerivation", "KeyDerivation", "Pbkdf2", listed("PBKDF2", "key_derivation")},
	{"BCrypt.Net", "BCrypt", "HashPassword EnhancedHashPassword Verify EnhancedVerify", listed("bcrypt", "key_derivation")},
	{"Konscious.Security.Cryptography", "Argon2id", "", listed("Argon2id", "key_derivation")},
	{"Konscious.Security.Cryptography", "Argon2i", "", listed("Argon2i", "key_derivation")},
	{"Konscious.Security.Cryptography", "Argon2d", "", listed("Argon2d", "key_derivation")},
	{"Konscious.Security.Cryptography", "HMACBlake2B", "", listed("BLAKE2b", "mac")},
	{"Isopoh.Cryptography.Argon2", "Argon2", " Hash Verify", listed("Argon2", "key_derivation")},

	{"Renci.SshNet", "SshClient", "", listed("SSH", "key_establishment")},
	{"Renci.SshNet", "SftpClient", "", listed("SSH", "key_establishment")},
	{"Renci.SshNet", "ScpClient", "", listed("SSH", "key_establishment")},
	{"Renci.SshNet", "PrivateKeyFile", "", byKey(engine.KeyLoading)},

	// A key that Bouncy Castle holds. See heldKey for one that is new.
	{bouncyParameters, "RsaKeyParameters", "", atRisk("RSA", "", "unknown", classicalRSA).loading()},
	{bouncyParameters, "RsaPrivateCrtKeyParameters", "", atRisk("RSA", "", "unknown", classicalRSA).loading()},
	{bouncyParameters, "ECPrivateKeyParameters", "", atRisk("ECC", "", "unknown", classicalCurve).loading()},
	{bouncyParameters, "ECPublicKeyParameters", "", atRisk("ECC", "", "unknown", classicalCurve).loading()},
	{bouncyParameters, "Ed25519PrivateKeyParameters", "", atRisk("Ed25519", "", "signature", classicalSignature).loading()},
	{bouncyParameters, "Ed25519PublicKeyParameters", "", atRisk("Ed25519", "", "signature", classicalSignature).loading()},
	{bouncyParameters, "X25519PrivateKeyParameters", "", atRisk("X25519", "", "key_establishment", classicalAgreement).loading()},
	{bouncyParameters, "X25519PublicKeyParameters", "", atRisk("X25519", "", "key_establishment", classicalAgreement).loading()},
	{bouncyParameters, "Ed448PrivateKeyParameters", "", cEd448Signs.loading()},
	{bouncyParameters, "Ed448PublicKeyParameters", "", cEd448Signs.loading()},
	{bouncyParameters, "X448PrivateKeyParameters", "", cX448Agrees.loading()},
	{bouncyParameters, "X448PublicKeyParameters", "", cX448Agrees.loading()},
	{bouncyParameters, "DsaPrivateKeyParameters", "", atRisk("DSA", "", "signature", classicalSignature).loading()},
	{bouncyParameters, "DsaPublicKeyParameters", "", atRisk("DSA", "", "signature", classicalSignature).loading()},
	{bouncyParameters, "DHPrivateKeyParameters", "", diffieHellman(0).loading()},
	{bouncyParameters, "DHPublicKeyParameters", "", diffieHellman(0).loading()},
	{dotnet, "SymmetricAlgorithm", "Create", byArgument},
	{bouncyCastle + ".Security", "PrivateKeyFactory", "CreateKey DecryptKey", byKey(engine.KeyLoading)},
	{bouncyCastle + ".Security", "PublicKeyFactory", "CreateKey", byKey(engine.KeyLoading)},
	{bouncyCastle + ".Security", "DigestUtilities", "GetDigest CalculateDigest", byArgument},
	{bouncyCastle + ".Security", "MacUtilities", "GetMac CalculateMac", byArgument},
	{bouncyCastle + ".OpenSsl", "PemReader", "", byKey(engine.KeyLoading)},
	{bouncyCastle + ".Crypto.Modes", "GcmBlockCipher", "", chosen("encryption").in("gcm").wrapping()},
	{bouncyCastle + ".Crypto.Modes", "CbcBlockCipher", "", chosen("encryption").in("cbc").wrapping()},
	{bouncyCastle + ".Crypto.Modes", "SicBlockCipher", "", chosen("encryption").in("ctr").wrapping()},
	{bouncyCastle + ".Crypto.Generators", "Pkcs5S2ParametersGenerator", "", listed("PBKDF2", "key_derivation")},
	{bouncyCastle + ".Crypto.Generators", "HkdfBytesGenerator", "", listed("HKDF", "key_derivation")},
	{bouncyCastle + ".Crypto.Generators", "Argon2BytesGenerator", "", listed("Argon2", "key_derivation")},
}

// csharpRoots are the first words of the namespaces, for a call by its whole
// name, as in BCrypt.Net.BCrypt.HashPassword(text).
var csharpRoots = func() map[string]bool {
	roots := map[string]bool{}
	for space := range csharpSpaces {
		first, _, _ := strings.Cut(space, ".")
		roots[first] = true
	}
	return roots
}()

// csharpMAC reads MacUtilities.GetMac("HMAC-SHA256") and GetMac("AESCMAC").
func csharpMAC(first sourceArgument) []sourceRule {
	name := strings.ToUpper(first.text)
	switch other := otherMAC(name); {
	case !first.plain || !first.quoted:
		return []sourceRule{chosen("mac")}
	case other != "":
		return []sourceRule{listed(other, "mac")}
	case strings.Contains(name, "HMAC"):
		return csharpHash(first, true)
	}
	return []sourceRule{otherName("mac")}
}

// csharpCipher reads SymmetricAlgorithm.Create("AES").
func csharpCipher(first sourceArgument) []sourceRule {
	if !first.plain || !first.quoted {
		return []sourceRule{chosen("encryption")}
	}
	name := strings.ToUpper(first.text[strings.LastIndexByte(first.text, '.')+1:])
	switch {
	case strings.HasPrefix(name, "AES"), strings.HasPrefix(name, "RIJNDAEL"):
		return []sourceRule{listed("AES", "encryption")}
	case strings.HasPrefix(name, "TRIPLE"):
		return []sourceRule{weakCipher("3DES")}
	}
	return orOtherName(cipherShown(name), "encryption")
}

// csharpHash reads the hash of IncrementalHash.CreateHash(HashAlgorithmName.SHA256),
// HashAlgorithm.Create("SHA256") and DigestUtilities.GetDigest("SHA-256").
func csharpHash(first sourceArgument, mac bool) []sourceRule {
	name := strings.ToUpper(first.text[strings.LastIndexByte(first.text, '.')+1:]) // "System.Security.Cryptography.SHA256"
	if !first.plain || !first.quoted && !first.dotted {
		if mac {
			return []sourceRule{listed("HMAC", "mac")} // The hash is not named here.
		}
		return []sourceRule{chosen("hash")}
	}
	if _, hash, with := strings.Cut(name, "HMAC"); with {
		name = strings.TrimLeft(hash, "-/")
	}
	rules := hashNamed(strings.ReplaceAll(name, "_", "-"))
	switch {
	case len(rules) == 0 && mac:
		return []sourceRule{listed("HMAC", "mac")}
	case len(rules) == 0:
		return []sourceRule{chosen("hash")}
	case !mac:
		return rules
	case rules[0].listed():
		return []sourceRule{listed("HMAC-"+rules[0].algorithm, "mac")}
	}
	return []sourceRule{atRisk(rules[0].algorithm, "", "mac", jsLegacyHash)}
}
