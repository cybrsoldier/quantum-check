// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This part completes the libraries of csharp_source.go, csharp_libraries.go
// and csharp_tokens.go with the rest of their classes: .NET with CNG, signed
// messages and XML, Bouncy Castle, the token libraries of Microsoft, SSH.NET
// and a few packages for passwords, codes and wallets. The names were compared
// with the documentation or the source of each library on 29 December 2026.

const (
	dotnetPkcs   = dotnet + ".Pkcs"
	dotnetXML    = dotnet + ".Xml"
	kestrelHTTPS = "Microsoft.AspNetCore.Server.Kestrel.Https"
	sshNet       = "Renci.SshNet"
	jwtNet       = "JWT.Algorithms"
	oneTimeNet   = "OtpNet"
)

// csharpWhole has these classes.
var csharpWhole = func() (list []csharpClass) {
	add := func(space, names, members string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			list = append(list, csharpClass{space, name, members, rule})
		}
	}
	reads, signsByKey, hides := byKey(engine.KeyLoading), byKey("signature"), chosen("encryption")
	readsRSA, readsECC, readsDSA := atRisk("RSA", "", "", "").loaded(), atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded), atRisk("DSA", "", "", "").loaded()
	signsRSA, signsECC := atRisk("RSA", "", "signature", jsRSASignature), atRisk("ECC", "", "signature", classicalSignature)
	signsDSA, signsEd25519 := atRisk("DSA", "", "signature", classicalSignature), atRisk("Ed25519", "", "signature", classicalSignature)
	hidesRSA, agrees := atRisk("RSA", "", "unknown", classicalEncryption), atRisk("ECC", "", "key_establishment", classicalAgreement)
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	mlKEM, mlDSA, slhDSA := newMethod("ML-KEM", "", "key_establishment"), newMethod("ML-DSA", "", "signature"), newMethod("SLH-DSA", "", "signature")

	// .NET itself.
	add(dotnet, "CngKey", "Create Import Open", byArgument)
	add(dotnet, "AsymmetricAlgorithm KeyedHashAlgorithm HMAC", "Create", byArgument)
	add(dotnet, "CryptoConfig", "CreateFromName", byArgument)
	add(dotnet, "CryptographicOperations", "TryHashData TryHmacData", byArgument)
	add(dotnet, "PasswordDeriveBytes", "", otherName("key_derivation"))
	add(dotnet, "Kmac128 KmacXof128", " HashData HashDataAsync", listed("KMAC128", "mac"))
	add(dotnet, "Kmac256 KmacXof256", " HashData HashDataAsync", listed("KMAC256", "mac"))
	add(dotnet, "RSAPKCS1SignatureFormatter RSAPKCS1SignatureDeformatter", "", signsRSA.padded(paddingPKCS1))
	add(dotnet, "DSASignatureFormatter DSASignatureDeformatter", "", signsDSA)
	add(dotnet, "RSAOAEPKeyExchangeFormatter RSAOAEPKeyExchangeDeformatter", "", hidesRSA.padded(paddingOAEP))
	add(dotnet, "RSAPKCS1KeyExchangeFormatter RSAPKCS1KeyExchangeDeformatter", "", hidesRSA.padded(paddingPKCS1))
	add(dotnet, "ECCurve", "CreateFromFriendlyName", byArgument)
	add(dotnet, "ECDiffieHellmanCngPublicKey", "FromByteArray FromXmlString Import", readsECC)
	add(dotnet, "MLKemCng MLKemOpenSsl", "", mlKEM.loading())
	add(dotnet, "MLDsaCng MLDsaOpenSsl CompositeMLDsaCng", "", mlDSA.loading())
	add(dotnet, "SlhDsaCng SlhDsaOpenSsl", "", slhDSA.loading())
	add(dotnet, "SafeEvpPKeyHandle", "OpenPrivateKeyFromEngine OpenPublicKeyFromEngine OpenKeyFromProvider", reads)

	add(csharpCertificates, "CertificateRevocationListBuilder", "", signsByKey)
	add(csharpCertificates, "CertificateRevocationListBuilder", "Load LoadPem", readsRevoked)
	add(csharpCertificates, "PublicKey", "CreateFromSubjectPublicKeyInfo", reads)
	add(csharpCertificates, "X509Store", "", reads)
	add(csharpCertificates, "X509Chain", " Create", signsByKey)
	add(csharpCertificates, "X509SignatureGenerator", "CreateForRSA", byArgument)
	add(csharpCertificates, "X509SignatureGenerator", "CreateForECDsa", signsECC)
	add(csharpCertificates, "X509SignatureGenerator", "CreateForMLDsa CreateForCompositeMLDsa", mlDSA)
	add(csharpCertificates, "X509SignatureGenerator", "CreateForSlhDsa", slhDSA)

	add(dotnetPkcs, "SignedCms CmsSigner", "", signsByKey)
	add(dotnetPkcs, "EnvelopedCms", "", hides)
	add(dotnetPkcs, "CmsRecipient", "", byKey("key_wrap"))
	add(dotnetPkcs, "Pkcs12Info", "Decode", reads)
	add(dotnetPkcs, "Pkcs8PrivateKeyInfo", "Create Decode DecryptAndDecode", reads)
	add(dotnetPkcs, "Rfc3161TimestampRequest", "CreateFromData CreateFromSignerInfo", byArgument)
	add(dotnetXML, "SignedXml", "", signsByKey)
	add(dotnetXML, "EncryptedXml", "", hides)
	add(dotnetXML, "EncryptedXml", "EncryptKey DecryptKey", byKey("key_wrap"))
	add(dotnetXML, "RSAKeyValue", "", readsRSA)
	add(dotnetXML, "DSAKeyValue", "", readsDSA)
	add(dotnetXML, "KeyInfoX509Data", "", reads)

	add("System.Net.Security", "SslClientAuthenticationOptions SslServerAuthenticationOptions", "", byArgument)
	add("System.Net.Security", "SslStreamCertificateContext", "Create", connectsTLS)
	add(kestrelHTTPS, "HttpsConnectionAdapterOptions", "", connectsTLS)
	add(kestrelHTTPS, "CertificateLoader", "LoadFromStoreCert", reads)
	add("Microsoft.AspNetCore.Identity", "PasswordHasher", "", derives("PBKDF2"))

	// ASP.NET before Core.
	add("Microsoft.AspNet.Identity", "PasswordHasher", "", derives("PBKDF2"))
	add("System.Web.Helpers", "Crypto", "HashPassword VerifyHashedPassword", derives("PBKDF2"))
	add("System.Web.Helpers", "Crypto", "SHA1", hashRule("SHA-1"))
	add("System.Web.Helpers", "Crypto", "SHA256", listed("SHA-256", "hash"))
	add("System.Web.Security", "MachineKey", "Protect Unprotect", hides)
	add("System.Web.Security", "FormsAuthentication", "HashPasswordForStoringInConfigFile", byArgument)

	// The token libraries of Microsoft.
	add(identityTokens, "MlDsaSecurityKey", "", mlDSA.loading())
	add(identityTokens, "JsonWebKey", "", reads)
	add(identityTokens, "JsonWebKeySet", " Create", reads)
	add(identityTokens, "JsonWebKeyConverter", "ConvertFromRSASecurityKey", readsRSA.wrapping())
	add(identityTokens, "JsonWebKeyConverter", "ConvertFromECDsaSecurityKey", readsECC.wrapping())
	add(identityTokens, "JsonWebKeyConverter", "ConvertFromX509SecurityKey ConvertFromSecurityKey", reads.wrapping())
	add(identityTokens, "SigningCredentials EncryptingCredentials AsymmetricSignatureProvider AuthenticatedEncryptionProvider", "", byArgument)
	add(identityTokens, "X509SigningCredentials", "", signsByKey)
	add(identityTokens, "X509EncryptingCredentials", "", byKey("key_wrap"))
	add(identityTokens, "SymmetricSignatureProvider", "", listed("HMAC", "mac"))
	add(identityTokens, "RsaKeyWrapProvider", "", hidesRSA)
	add(identityTokens, "SymmetricKeyWrapProvider", "", listed("AES", "key_wrap"))
	add(identityTokens, "EcdhKeyExchangeProvider", "", agrees)
	add(identityTokens, "TokenValidationParameters", "", signsByKey)
	add("Microsoft.IdentityModel.JsonWebTokens", "JsonWebTokenHandler", "", signsByKey)
	add("System.IdentityModel.Tokens.Jwt", "JwtSecurityTokenHandler", "", signsByKey)

	const oldTokens = "System.IdentityModel.Tokens" // Of .NET Framework.
	add(oldTokens, "JwtSecurityTokenHandler TokenValidationParameters X509SigningCredentials", "", signsByKey)
	add(oldTokens, "SigningCredentials", "", byArgument)
	add(oldTokens, "RsaSecurityKey", "", readsRSA.wrapping())
	add(oldTokens, "X509AsymmetricSecurityKey", "", reads)
	add(oldTokens, "InMemorySymmetricSecurityKey", "", listed("HMAC", engine.KeyLoading))

	// jose-jwt, JWT.NET and NSec.
	add("Jose.keys", "RsaKey", "New", readsRSA)
	add("Jose.keys", "EccKey", "New", readsECC)
	for _, size := range []string{"256", "384", "512"} {
		signs, _ := jwtMethod("RS" + size)
		add(jwtNet, "RS"+size+"Algorithm", "", signs)
		signs, _ = jwtMethod("ES" + size)
		add(jwtNet, "ES"+size+"Algorithm", "", signs)
		add(jwtNet, "HMACSHA"+size+"Algorithm", "", listed("HMAC-SHA-"+size, "mac"))
	}
	add(nsec, "PasswordBasedKeyDerivationAlgorithm", "Argon2id", derives("Argon2id"))
	add(nsec, "PasswordBasedKeyDerivationAlgorithm", "Scrypt", derives("scrypt"))

	// SSH.NET.
	ssh := listed("SSH", "key_establishment")
	add(sshNet, "NetConfClient ConnectionInfo PasswordConnectionInfo PrivateKeyConnectionInfo", "", ssh)
	add(sshNet, "PrivateKeyAuthenticationMethod", "", signsByKey.wrapping())
	add(sshNet+".Security", "RsaKey", "", readsRSA)
	add(sshNet+".Security", "EcdsaKey", "", readsECC)
	add(sshNet+".Security", "ED25519Key", "", signsEd25519.loading())
	add(sshNet+".Security.Cryptography", "RsaDigitalSignature", "", signsRSA)
	add(sshNet+".Security.Cryptography", "EcdsaDigitalSignature", "", signsECC)
	add(sshNet+".Security.Cryptography", "ED25519DigitalSignature", "", signsEd25519)

	// Passwords and the codes of a second login step.
	bcrypt := derives("bcrypt")
	add("BCrypt.Net", "BCrypt", "ValidateAndReplacePassword", bcrypt)
	add("BCryptNet", "BCrypt BCryptExtendedV2 BCryptExtendedV3", "HashPassword Verify ValidateAndUpgradeHash", bcrypt)
	add("Scrypt", "ScryptEncoder", "", derives("scrypt"))
	add(oneTimeNet, "Totp Hotp", "", byArgument)
	add(oneTimeNet, "KeyGeneration", "GenerateRandomKey", chosen("key_generation"))

	// OpenPGP, certificates from Let's Encrypt, wallets and Chaos.NaCl.
	wallet := func(purpose, reason string) sourceRule { return onCurve("secp256k1", purpose, reason) }
	makesWallet, loadsWallet := wallet("key_generation", jsKeyGeneration), wallet(engine.KeyLoading, classicalKeyLoaded)
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	add("PgpCore", "EncryptionKeys", "", reads)
	add("PgpCore", "PGP", "", chosen("unknown"))
	add("Certes", "KeyFactory", "NewKey", byArgument)
	add("Certes", "KeyFactory", "FromPem FromDer", reads)
	add("NBitcoin", "Key ExtKey", "", byArgument)
	add("NBitcoin", "ExtKey", "Parse CreateFromSeed CreateFromBytes", loadsWallet)
	add("Nethereum.Signer", "EthECKey", "", loadsWallet)
	add("Nethereum.Signer", "EthECKey", "GenerateKey", makesWallet)
	add("Nethereum.Signer", "EthECKey", "RecoverFromSignature", wallet("signature", classicalSignature))
	add("Nethereum.Signer", "EthereumMessageSigner", "", wallet("signature", classicalSignature))
	add("MimeKit.Cryptography", "DkimSigner ArcSigner", "", byKey("signature"))
	add("Chaos.NaCl", "Ed25519", "Sign Verify", signsEd25519)
	add("Chaos.NaCl", "Ed25519", "PublicKeyFromSeed ExpandedPrivateKeyFromSeed KeyPairFromSeed", signsEd25519.loading())
	add("Chaos.NaCl", "Ed25519", "KeyExchange", x25519)
	add("Chaos.NaCl", "MontgomeryCurve25519", "GetPublicKey KeyExchange", x25519)
	add("Chaos.NaCl", "XSalsa20Poly1305", "Encrypt TryDecrypt", listed("XSalsa20-Poly1305", "encryption"))

	addBouncyCSharp(func(place, names, members string, rule sourceRule) { add(bouncyCastle+"."+place, names, members, rule) })
	return list
}()

// addBouncyCSharp adds the classes of Bouncy Castle, by their namespace after
// Org.BouncyCastle.
func addBouncyCSharp(add func(place, names, members string, rule sourceRule)) {
	makes := func(algorithm, parameter string) sourceRule {
		return atRisk(algorithm, parameter, "key_generation", jsKeyGeneration)
	}
	reads, signsByKey, hides := byKey(engine.KeyLoading), byKey("signature"), chosen("encryption")
	signsRSA, signsECC := atRisk("RSA", "", "signature", jsRSASignature), atRisk("ECC", "", "signature", classicalSignature)
	signsDSA, signsEd25519 := atRisk("DSA", "", "signature", classicalSignature), atRisk("Ed25519", "", "signature", classicalSignature)
	agrees := atRisk("ECC", "", "key_establishment", classicalAgreement)
	readsRSA, readsECC := atRisk("RSA", "", "", "").loaded(), atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)
	mlKEM, mlDSA, slhDSA := newMethod("ML-KEM", "", "key_establishment"), newMethod("ML-DSA", "", "signature"), newMethod("SLH-DSA", "", "signature")

	add("Security", "GeneratorUtilities", "GetKeyGenerator", byArgument)
	add("Security", "SignerUtilities", "InitSigner", byArgument)
	add("Security", "AgreementUtilities", "GetBasicAgreementWithKdf GetRawAgreement", byArgument)
	add("Security", "WrapperUtilities", "GetWrapper", byArgument)
	add("Security", "KemUtilities", "GetEncapsulator GetDecapsulator", byArgument)
	add("Security", "PbeUtilities", "CreateEngine", hides)
	add("Security", "PbeUtilities", "GenerateCipherParameters GenerateAlgorithmParameters", chosen("key_derivation"))
	add("Security", "DotNetUtilities", "GetRsaKeyPair GetRsaPublicKey ToRSA ToRSAParameters", readsRSA)
	add("Security", "DotNetUtilities", "GetDsaKeyPair GetDsaPublicKey", signsDSA.loading())
	add("Security", "DotNetUtilities", "GetECDsaKeyPair GetECDsaPublicKey GetECKeyPair GetECPublicKey", readsECC)
	add("Security", "DotNetUtilities", "GetKeyPair FromX509Certificate ToX509Certificate", reads)

	const generators, signers, engines, agreement, digests = "Crypto.Generators", "Crypto.Signers", "Crypto.Engines", "Crypto.Agreement", "Crypto.Digests"
	add(generators, "BCrypt", "Generate", listed("bcrypt", "key_derivation"))
	add(generators, "OpenBsdBCrypt", "Generate CheckPassword", listed("bcrypt", "key_derivation"))
	add(generators, "SCrypt", "Generate", listed("scrypt", "key_derivation"))
	add(generators, "DHBasicKeyPairGenerator DHKeyPairGenerator", "", makes("DH", ""))
	add(generators, "DHParametersGenerator", "", diffieHellman(0))
	add(generators, "DsaParametersGenerator", "", makes("DSA", ""))
	add(generators, "Dstu4145KeyPairGenerator", "", makes("ECC", ""))
	add(generators, "Ed448KeyPairGenerator", "", makes("ECC", "ed448"))
	add(generators, "X448KeyPairGenerator", "", makes("ECC", "x448"))
	add(generators, "ElGamalKeyPairGenerator", "", otherName("key_generation"))
	add(generators, "Kdf1BytesGenerator Kdf2BytesGenerator", "", otherName("key_derivation"))
	add(generators, "Pkcs12ParametersGenerator", "", listed("PKCS12 KDF", "key_derivation"))
	add(generators, "Pkcs5S1ParametersGenerator", "", listed("PBKDF1", "key_derivation"))
	add(generators, "MLKemKeyPairGenerator", "", mlKEM.making())
	add(generators, "MLDsaKeyPairGenerator", "", mlDSA.making())
	add(generators, "SlhDsaKeyPairGenerator", "", slhDSA.making())

	add(signers, "Iso9796d2Signer Iso9796d2PssSigner X931Signer", "", signsRSA)
	add(signers, "DsaDigestSigner GenericSigner Gost3410DigestSigner", "", signsByKey.wrapping())
	add(signers, "ECNRSigner ECGost3410Signer", "", signsECC)
	add(signers, "Gost3410Signer", "", otherName("signature")) // The one of 1994 is on no curve.
	add(signers, "SM2Signer", "", atRisk("ECC", "SM2", "signature", classicalSignature))
	add(signers, "Ed25519ctxSigner Ed25519phSigner", "", signsEd25519)
	add(signers, "Ed448Signer Ed448phSigner", "", cEd448Signs)
	add(signers, "MLDsaSigner", "", mlDSA)
	add(signers, "HashMLDsaSigner", "", mlDSA.as("pre-hash"))
	add(signers, "SlhDsaSigner", "", slhDSA)
	add(signers, "HashSlhDsaSigner", "", slhDSA.as("pre-hash"))
	add("Crypto.Kems", "MLKemEncapsulator MLKemDecapsulator", "", mlKEM)

	add(agreement, "DHAgreement", "", diffieHellman(0))
	add(agreement, "ECDHWithKdfBasicAgreement ECDHCWithKdfBasicAgreement ECMqvBasicAgreement ECMqvWithKdfBasicAgreement", "", agrees)
	add(agreement, "X448Agreement", "", cX448Agrees)
	add(agreement, "SM2KeyExchange", "", atRisk("ECC", "SM2", "key_establishment", classicalAgreement))
	add(agreement+".JPake", "JPakeParticipant", "", otherName("key_establishment"))

	add(engines, "RsaBlindingEngine", "", atRisk("RSA", "", "unknown", classicalRSA))
	add(engines, "SM2Engine", "", atRisk("ECC", "SM2", "unknown", classicalEncryption))
	add(engines, "IesEngine", "", hides.wrapping())
	add(engines, "ElGamalEngine Cast6Engine RijndaelEngine", "", otherName("encryption"))
	add(engines, "AesLightEngine", "", listed("AES", "encryption"))
	add(engines, "AesWrapEngine AesWrapPadEngine", "", listed("AES", "key_wrap"))
	add(engines, "Rfc3394WrapEngine Rfc3211WrapEngine", "", chosen("key_wrap").wrapping())
	for names, algorithm := range map[string]string{
		"CamelliaEngine CamelliaLightEngine": "Camellia", "SM4Engine": "SM4", "TwofishEngine": "Twofish", "ChaChaEngine ChaCha7539Engine": "ChaCha20",
		"Salsa20Engine": "Salsa20", "XSalsa20Engine": "XSalsa20", "XChaCha20Engine": "XChaCha20",
	} {
		add(engines, names, "", listed(algorithm, "encryption"))
	}
	for name, algorithm := range map[string]string{"Cast5Engine": "CAST5", "IdeaEngine": "IDEA", "RC2Engine": "RC2", "DesEdeWrapEngine": "3DES"} {
		add(engines, name, "", weakCipher(algorithm))
	}
	for name, mode := range map[string]string{"Ccm": "ccm", "Cfb": "cfb", "Ofb": "ofb"} {
		add("Crypto.Modes", name+"BlockCipher", "", hides.in(mode).wrapping())
	}
	add("Crypto.Modes", "CtsBlockCipher EaxBlockCipher GcmSivBlockCipher OcbBlockCipher", "", hides.wrapping())
	add("Crypto.Modes", "ChaCha20Poly1305", "", listed("ChaCha20-Poly1305", "encryption"))
	add("Crypto.Modes", "XChaCha20Poly1305", "", listed("XChaCha20-Poly1305", "encryption"))
	add("Crypto.Paddings", "PaddedBufferedBlockCipher", "", hides.wrapping())
	add("Crypto", "BufferedBlockCipher", "", hides.wrapping())
	add("Crypto.Encodings", "OaepEncoding", "", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP))
	add("Crypto.Encodings", "Pkcs1Encoding", "", atRisk("RSA", "", "unknown", classicalRSA).padded(paddingPKCS1))

	add(digests, "RipeMD160Digest", "", listed("RIPEMD-160", "hash"))
	add(digests, "KeccakDigest", "", listed("Keccak", "hash"))
	add(digests, "SM3Digest", "", listed("SM3", "hash"))
	add(digests, "WhirlpoolDigest", "", listed("Whirlpool", "hash"))
	add(digests, "Blake2bDigest", "", listed("BLAKE2b", "hash"))
	add(digests, "Blake2sDigest", "", listed("BLAKE2s", "hash"))
	add(digests, "Blake3Digest", "", listed("BLAKE3", "hash"))
	add(digests, "MD2Digest", "", hashRule("MD2"))
	add(digests, "MD4Digest", "", hashRule("MD4"))
	for name, method := range map[string]string{"GMac": "GMAC", "KMac": "KMAC", "Poly1305": "Poly1305", "SipHash": "SipHash"} {
		add("Crypto.Macs", name, "", listed(method, "mac"))
	}
	add("Crypto.Macs", "SkeinMac", "", otherName("mac"))

	add("Crypto.Operators", "Asn1SignatureFactory Asn1VerifierFactory", "", byArgument)
	add("Crypto.Operators", "Asn1VerifierFactoryProvider", "", signsByKey)
	add("Asn1.X9", "ECNamedCurveTable", "GetByName", byArgument)
	add("X509", "X509V1CertificateGenerator X509V3CertificateGenerator X509V2CrlGenerator", "", signsByKey)
	add("X509", "X509CertificateParser", "", reads)
	add("Pkcs", "Pkcs12StoreBuilder Pkcs12Store", "", reads)
	add("Pkcs", "Pkcs10CertificationRequest", "", signsByKey)
	add("Cms", "CmsSignedData CmsSignedDataGenerator CmsSignedDataParser CmsSignedDataStreamGenerator", "", signsByKey)
	add("Cms", "CmsEnvelopedData CmsEnvelopedDataGenerator CmsAuthEnvelopedData", "", hides)
	add("Tls", "TlsClientProtocol TlsServerProtocol DtlsClientProtocol DtlsServerProtocol", "", connectsTLS)

	const pgp = "Bcpg.OpenPgp"
	add(pgp, "PgpPublicKeyRing PgpPublicKeyRingBundle PgpSecretKeyRing PgpSecretKeyRingBundle", "", reads)
	add(pgp, "PgpKeyRingGenerator", "", signsByKey)
	add(pgp, "PgpKeyPair PgpSignatureGenerator PgpEncryptedDataGenerator", "", byArgument)
}

// csharpExtended are extension methods, which csharpNamedAlone adds to its own.
// They open a port for TLS.
var csharpExtended = map[string]sourceRule{"UseHttps": connectsTLS, "ConfigureHttpsDefaults": connectsTLS}

// csharpMoreKeys are more calls on a certificate, for certificateKey.
var csharpMoreKeys = map[string]sourceRule{
	"GetMLKemPrivateKey":          newMethod("ML-KEM", "", "key_establishment").loading(),
	"GetMLKemPublicKey":           newMethod("ML-KEM", "", "key_establishment").loading(),
	"GetMLDsaPrivateKey":          newMethod("ML-DSA", "", "signature").loading(),
	"GetMLDsaPublicKey":           newMethod("ML-DSA", "", "signature").loading(),
	"GetSlhDsaPrivateKey":         newMethod("SLH-DSA", "", "signature").loading(),
	"GetSlhDsaPublicKey":          newMethod("SLH-DSA", "", "signature").loading(),
	"GetCompositeMLDsaPrivateKey": newMethod("ML-DSA", "", "signature").loading(),
	"GetCompositeMLDsaPublicKey":  newMethod("ML-DSA", "", "signature").loading(),

	"CopyWithPrivateKey":      byKey(engine.KeyLoading),
	"CreateSelfSigned":        byKey("signature"),
	"CreateSigningRequest":    byKey("signature"),
	"CreateSigningRequestPem": byKey("signature"),
	"GetCertHashString":       byArgument,
}

// cngKeys are the names of CngAlgorithm for a key.
var cngKeys = map[string]sourceRule{
	"Rsa": {algorithm: "RSA"}, "ECDsa": {algorithm: "ECC"}, "ECDiffieHellman": {algorithm: "ECC"},
	"ECDsaP256": {algorithm: "ECC", parameter: "P-256", bits: 256}, "ECDiffieHellmanP256": {algorithm: "ECC", parameter: "P-256", bits: 256},
	"ECDsaP384": {algorithm: "ECC", parameter: "P-384", bits: 384}, "ECDiffieHellmanP384": {algorithm: "ECC", parameter: "P-384", bits: 384},
	"ECDsaP521": {algorithm: "ECC", parameter: "P-521", bits: 521}, "ECDiffieHellmanP521": {algorithm: "ECC", parameter: "P-521", bits: 521},
}

// csharpPairs are the names of AsymmetricAlgorithm.Create("ECDsa").
var csharpPairs = map[string]string{
	"RSA": "RSA", "DSA": "DSA", "ECDSA": "ECC", "ECDSACNG": "ECC", "ECDH": "ECC", "ECDIFFIEHELLMAN": "ECC", "ECDIFFIEHELLMANCNG": "ECC",
}

// pgpKinds are the names of PublicKeyAlgorithmTag, by the name in pgpKeys.
var pgpKinds = map[string]string{
	"RsaGeneral": "RSA_GENERAL", "RsaSign": "RSA_SIGN", "RsaEncrypt": "RSA_ENCRYPT", "Dsa": "DSA", "ECDsa": "ECDSA", "ECDH": "ECDH", "EdDsa": "EDDSA",
	"EdDsa_Legacy": "EDDSA_LEGACY", "Ed25519": "Ed25519", "Ed448": "Ed448", "X25519": "X25519", "X448": "X448",
}

// oneTimeHash is a hash of Otp.NET, as in OtpHashMode.Sha256.
var oneTimeHash = regexp.MustCompile(`^Sha\d+$`)

// csharpWholeCall reads the calls of this file that say their method in an
// argument. It says if the call is one of them.
func (s *boundSource) csharpWholeCall(path string, call sourceCall) ([]sourceRule, bool) {
	arguments := s.callArguments(call.arguments, true)
	argument := func(i int) sourceArgument {
		if i < len(arguments) && arguments[i].plain {
			return arguments[i]
		}
		return sourceArgument{}
	}
	one := func(rule sourceRule) ([]sourceRule, bool) { return []sourceRule{rule}, true }
	first := argument(0)
	text := strings.ToUpper(first.text)
	makes := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "key_generation", jsKeyGeneration)
	}
	wanted := func(purpose string) ([]sourceRule, bool) { // For a name that the code does not have here.
		if first.quoted {
			return one(otherName(purpose))
		}
		return one(chosen(purpose))
	}
	parts := strings.Split(path, ".")
	class, method := parts[len(parts)-2], parts[len(parts)-1]
	switch class + "." + method {
	case "Security.SslClientAuthenticationOptions", "Security.SslServerAuthenticationOptions":
		if csharpVersions.Match(s.text[call.arguments:]) {
			return nil, true
		}
		return one(connectsTLS)
	case "CngKey.Create": // CngKey.Create(CngAlgorithm.ECDsaP256, name)
		if kind, known := cngKeys[first.text]; known && first.dotted {
			rule := makes(kind.algorithm)
			rule.parameter, rule.bits = kind.parameter, kind.bits
			return one(rule)
		}
		if rule, known := postQuantumMethod(first.text); known && first.dotted {
			return one(rule.making())
		}
		return one(chosen("key_generation"))
	case "CngKey.Import", "CngKey.Open": // CngKey.Import(bytes, CngKeyBlobFormat.EccPublicBlob)
		if method == "Import" && argument(1).dotted && strings.HasPrefix(argument(1).text, "Ecc") {
			return one(atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
		}
		return one(byKey(engine.KeyLoading))
	case "AsymmetricAlgorithm.Create":
		if algorithm, known := csharpPairs[text]; known && first.quoted {
			return one(makes(algorithm))
		}
		return wanted("key_generation")
	case "HMAC.Create", "KeyedHashAlgorithm.Create":
		return csharpMAC(first), true
	case "CryptoConfig.CreateFromName":
		text = text[strings.LastIndexByte(text, '.')+1:]
		for _, end := range []string{"CRYPTOSERVICEPROVIDER", "MANAGED", "CNG"} { // System.Security.Cryptography.SHA1CryptoServiceProvider
			text = strings.TrimSuffix(text, end)
		}
		switch algorithm, pair := csharpPairs[text]; {
		case !first.quoted:
		case strings.HasPrefix(text, "HMAC"):
			return csharpHash(first, true), true
		case pair:
			return one(makes(algorithm))
		case len(hashNamed(text)) != 0:
			return hashNamed(text), true
		case strings.HasPrefix(text, "AES"), strings.HasPrefix(text, "RIJNDAEL"), strings.HasPrefix(text, "TRIPLEDES"):
			return csharpCipher(first), true
		}
		return one(chosen("unknown"))
	case "CryptographicOperations.TryHashData", "CryptographicOperations.TryHmacData":
		return csharpHash(first, method == "TryHmacData"), true
	case "ECCurve.CreateFromFriendlyName", "ECNamedCurveTable.GetByName":
		name := strings.ToLower(first.text)
		if size, short := strings.CutPrefix(name, "nistp"); short {
			name = "p-" + size // Windows writes nistP256.
		}
		if curve, bits := namedCurve(name); first.quoted && curve != "" {
			return one(curveNamed(curve, bits))
		}
		return one(curveNamed("", 0))
	case "X509SignatureGenerator.CreateForRSA":
		rule := atRisk("RSA", "", "signature", jsRSASignature)
		switch argument(1).text {
		case "Pkcs1":
			rule = rule.padded(paddingPKCS1)
		case "Pss":
			rule = rule.padded(paddingPSS)
		}
		return one(rule)
	case "Rfc3161TimestampRequest.CreateFromData", "Rfc3161TimestampRequest.CreateFromSignerInfo":
		return csharpHash(argument(1), false), true
	case "FormsAuthentication.HashPasswordForStoringInConfigFile":
		return csharpHash(argument(1), false), true

	case "Tokens.SigningCredentials", "Tokens.EncryptingCredentials", "Tokens.AsymmetricSignatureProvider",
		"Tokens.AuthenticatedEncryptionProvider":
		found := false
		s.eachName(call, func(owner, name string, _ bool) {
			found = found || tokenConstant(owner, name)
		})
		switch {
		case found:
			return nil, true // names.go finds it where it stands.
		case method == "EncryptingCredentials", method == "AuthenticatedEncryptionProvider":
			return one(chosen("encryption"))
		}
		return one(byKey("signature"))
	case oneTimeNet + ".Totp", oneTimeNet + ".Hotp": // new Totp(secret, step, OtpHashMode.Sha256)
		place := 1
		if method == "Totp" {
			place = 2
		}
		mode, given := labelled(arguments, "mode", place)
		switch {
		case !given:
			return macWith("sha1"), true
		case mode.plain && mode.dotted && oneTimeHash.MatchString(mode.text):
			return macWith(mode.text), true
		}
		return one(listed("HMAC", "mac"))
	case "KeyFactory.NewKey": // KeyFactory.NewKey(KeyAlgorithm.ES256)
		if rule, known := jwtMethod(first.text); known && first.dotted {
			rule.purpose, rule.reason, rule.padding = "key_generation", jsKeyGeneration, ""
			if rule.algorithm == "RSA" {
				rule.bits = keySize(argument(1).text)
			}
			return one(rule)
		}
		return one(chosen("key_generation"))
	case "NBitcoin.Key", "NBitcoin.ExtKey": // new Key(), new Key(false) and new Key(bytes)
		if len(arguments) == 0 || text == "TRUE" || text == "FALSE" {
			return one(onCurve("secp256k1", "key_generation", jsKeyGeneration))
		}
		return one(onCurve("secp256k1", engine.KeyLoading, classicalKeyLoaded))

	case "GeneratorUtilities.GetKeyGenerator":
		if first.quoted {
			return orOtherName(followedRules("javax.crypto.KeyGenerator", first.text), "key_generation"), true
		}
		return one(chosen("key_generation"))
	case "SignerUtilities.InitSigner", "Operators.Asn1SignatureFactory", "Operators.Asn1VerifierFactory":
		if first.quoted {
			return s.javaRules("java.security.Signature.getInstance", arguments), true
		}
		return one(byKey("signature"))
	case "AgreementUtilities.GetBasicAgreementWithKdf", "AgreementUtilities.GetRawAgreement":
		if first.quoted {
			return s.javaRules("javax.crypto.KeyAgreement.getInstance", arguments), true
		}
		return one(chosen("key_establishment"))
	case "WrapperUtilities.GetWrapper": // GetWrapper("AESWRAP") and GetWrapper("RSA/NONE/OAEPPADDING")
		switch {
		case first.quoted && strings.HasPrefix(text, "AES"):
			return one(listed("AES", "key_wrap"))
		case first.quoted && strings.HasPrefix(text, "RSA"):
			return one(atRisk("RSA", "", "unknown", classicalEncryption))
		}
		return wanted("key_wrap")
	case "KemUtilities.GetEncapsulator", "KemUtilities.GetDecapsulator":
		if rule, known := postQuantumMethod(first.text); known {
			return one(rule)
		}
		return one(chosen("key_establishment"))
	case "OpenPgp.PgpKeyPair", "OpenPgp.PgpSignatureGenerator":
		rule, known := pgpKeys[pgpKinds[first.text]]
		known = known && first.dotted
		if method == "PgpSignatureGenerator" { // (PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha256)
			rules := []sourceRule{byKey("signature")}
			if known && rule.purpose == "signature" {
				rules[0] = rule
			}
			if len(arguments) > 1 && arguments[1].dotted {
				if old := oldHash(arguments[1].text); old != "" {
					rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
				}
			}
			return rules, true
		}
		switch {
		case !known:
			return one(byKey(engine.KeyLoading))
		case rule.algorithm == "RSA":
			return one(rule.loaded())
		case rule.purpose == "signature":
			return one(rule.loading())
		}
		rule.purpose, rule.reason = engine.KeyLoading, classicalKeyLoaded
		return one(rule)
	case "OpenPgp.PgpEncryptedDataGenerator": // new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.Aes256, true)
		if text == "TRIPLEDES" {
			return one(weakCipher("3DES"))
		}
		if rules := cipherShown(text); first.dotted && len(rules) != 0 {
			return rules, true
		}
		return one(chosen("encryption"))
	}
	return nil, false
}

// certificateHash reads certificate.GetCertHashString(HashAlgorithmName.SHA256).
// It takes SHA-1 when the code names none.
func (s *boundSource) certificateHash(call sourceCall) sourceRule {
	arguments := s.callArguments(call.arguments, true)
	if len(arguments) == 0 {
		return hashRule("SHA-1")
	}
	return csharpHash(arguments[0], false)[0]
}
