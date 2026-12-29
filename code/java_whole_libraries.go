// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This part completes the libraries of java_libraries.go and java_packages.go
// with the rest of their classes: Java itself, Bouncy Castle, Spring Security,
// Nimbus, jose4j, Tink, Jasypt, password4j, SSH, TLS and a few more. The names
// were compared with the documentation or the source of each library on
// 29 December 2026.

const (
	bouncyJava = "org.bouncycastle."
	jose4j     = "org.jose4j."
	jasypt     = "org.jasypt."
	password4j = "com.password4j."
	tinkJava   = "com.google.crypto.tink."
	springSafe = "org.springframework.security."
	eddsaJava  = "net.i2p.crypto.eddsa."
	web3j      = "org.web3j.crypto."
	mina       = "org.apache.sshd."
	ktor       = "io.ktor."
)

// springRSA are the packages of Spring with RsaSecretEncryptor.
var springRSA = []string{springCrypto + "encrypt.", springSafe + "rsa.crypto."}

// onlyNamed is the rule for settings that name a method, where the key is made
// or used by another call.
func onlyNamed(algorithm, parameter string) sourceRule {
	return sourceRule{algorithm: algorithm, parameter: parameter, purpose: "unknown", result: engine.Unknown, reason: engine.NamedReason}
}

// addWholeJavaLibraries adds the classes that are made with new.
func addWholeJavaLibraries(add func(place, names string, rule sourceRule)) {
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	makes := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "key_generation", jsKeyGeneration)
	}
	signs := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "signature", classicalSignature)
	}
	reads, signsByKey := byKey(engine.KeyLoading), byKey("signature")
	readsRSA, readsECC := atRisk("RSA", "", "", "").loaded(), atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)
	agrees := atRisk("ECC", "", "key_establishment", classicalAgreement)
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	signsRSA := atRisk("RSA", "", "signature", jsRSASignature)
	hides := chosen("encryption")
	ssh := listed("SSH", "key_establishment")

	// Java itself.
	const specs, cryptoSpecs = "java.security.spec.", "javax.crypto.spec."
	add("org.apache.xml.security.signature.", "XMLSignature", sourceRule{})
	add(specs, "RSAPublicKeySpec RSAPrivateKeySpec RSAPrivateCrtKeySpec RSAMultiPrimePrivateCrtKeySpec", readsRSA)
	add(specs, "DSAPublicKeySpec DSAPrivateKeySpec", signs("DSA").loading())
	add(specs, "DSAParameterSpec DSAGenParameterSpec", onlyNamed("DSA", ""))
	add(specs, "ECPublicKeySpec ECPrivateKeySpec", readsECC)
	add(specs, "EdECPublicKeySpec EdECPrivateKeySpec XECPublicKeySpec XECPrivateKeySpec", sourceRule{})
	add(specs, "X509EncodedKeySpec PKCS8EncodedKeySpec", reads.holdingPair())
	add(specs, "PSSParameterSpec", onlyNamed("RSA", "").padded(paddingPSS))
	add(cryptoSpecs, "OAEPParameterSpec", onlyNamed("RSA", "").padded(paddingOAEP))
	add(cryptoSpecs, "DHPublicKeySpec DHPrivateKeySpec", atRisk("DH", "", engine.KeyLoading, classicalKeyLoaded))
	add(cryptoSpecs, "DHParameterSpec DHGenParameterSpec", onlyNamed("DH", ""))
	add(cryptoSpecs, "PBEKeySpec", chosen("key_derivation").holding())
	add(cryptoSpecs, "DESKeySpec", weakCipher("DES"))
	add(cryptoSpecs, "DESedeKeySpec", weakCipher("3DES"))
	add("javax.crypto.", "SealedObject CipherInputStream CipherOutputStream", hides.wrapping())
	add("javax.crypto.", "EncryptedPrivateKeyInfo", reads)
	add("java.security.", "SignedObject", signsByKey.wrapping())
	add("java.security.", "DigestInputStream DigestOutputStream", chosen("hash").wrapping())
	add("javax.rmi.ssl.", "SslRMIClientSocketFactory SslRMIServerSocketFactory", connectsTLS)
	add("com.sun.net.httpserver.", "HttpsConfigurator", connectsTLS)
	add("jdk.security.jarsigner.", "JarSigner.Builder", signsByKey)
	add("sun.security.", "x509.CertAndKeyGen tools.keytool.CertAndKeyGen", sourceRule{})

	addBouncyJava(func(place, names string, rule sourceRule) { add(bouncyJava+place+".", names, rule) })

	// Spring Security.
	add(springCrypto, "password.DelegatingPasswordEncoder", chosen("key_derivation"))
	add(springCrypto, "password4j.Argon2Password4jPasswordEncoder", derives("Argon2"))
	add(springCrypto, "password4j.BcryptPassword4jPasswordEncoder", derives("bcrypt"))
	add(springCrypto, "password4j.ScryptPassword4jPasswordEncoder", derives("scrypt"))
	add(springCrypto, "password4j.Pbkdf2Password4jPasswordEncoder", derives("PBKDF2"))
	add(springCrypto, "encrypt.AesBytesEncryptor", sourceRule{})
	add(springCrypto, "encrypt.BouncyCastleAesCbcBytesEncryptor", listed("AES", "encryption").in("cbc").sizedAs(256))
	add(springCrypto, "encrypt.BouncyCastleAesGcmBytesEncryptor", listed("AES", "encryption").in("gcm").sizedAs(256))
	for _, place := range springRSA {
		add(place, "RsaSecretEncryptor RsaRawEncryptor", sourceRule{})
		add(place, "KeyStoreKeyFactory", reads)
	}
	add(springSafe, "oauth2.jwt.NimbusJwtEncoder", signsByKey)
	add(springSafe, "saml2.core.Saml2X509Credential", reads)

	// Nimbus.
	add(nimbus+"crypto.", "DirectEncrypter DirectDecrypter", hides)
	add(nimbus+"crypto.", "ECDH1PUEncrypter ECDH1PUDecrypter", agrees)
	add(nimbus+"crypto.", "ECDH1PUX25519Encrypter ECDH1PUX25519Decrypter", x25519)
	add(nimbus+"crypto.", "MultiEncrypter MultiDecrypter", byKey("encryption"))
	add(nimbus+"crypto.factories.", "DefaultJWSSignerFactory DefaultJWSVerifierFactory", signsByKey)
	add(nimbus+"crypto.factories.", "DefaultJWEDecrypterFactory", byKey("encryption"))
	add(nimbus+"jwk.", "RSAKey.Builder", readsRSA)
	add(nimbus+"jwk.", "ECKey.Builder OctetKeyPair.Builder", sourceRule{})
	add(nimbus+"jwk.", "OctetSequenceKey.Builder source.ImmutableSecret", chosen(engine.KeyLoading))
	add(nimbus+"jwk.gen.", "OctetSequenceKeyGenerator", chosen("key_generation"))
	add(nimbus+"jwk.source.", "RemoteJWKSet ImmutableJWKSet", reads)
	add(nimbus+"mint.", "DefaultJWSMinter", signsByKey)
	add("com.nimbusds.jwt.proc.", "DefaultJWTProcessor", signsByKey)
	add("com.auth0.jwk.", "UrlJwkProvider JwkProviderBuilder", reads)

	// jose4j.
	add(jose4j, "jws.JsonWebSignature jwt.consumer.JwtConsumerBuilder", signsByKey)
	add(jose4j, "jwe.JsonWebEncryption", byKey("encryption"))
	add(jose4j, "jwk.RsaJsonWebKey keys.RsaKeyUtil", readsRSA)
	add(jose4j, "jwk.EllipticCurveJsonWebKey jwk.OctetKeyPairJsonWebKey keys.EcKeyUtil", readsECC)
	add(jose4j, "jwk.OctetSequenceJsonWebKey", chosen(engine.KeyLoading))
	add(jose4j, "jwk.JsonWebKeySet jwk.HttpsJwks keys.X509Util keys.resolvers.HttpsJwksVerificationKeyResolver "+
		"keys.resolvers.JwksVerificationKeyResolver keys.resolvers.X509VerificationKeyResolver", reads)
	add(jose4j, "keys.AesKey", listed("AES", engine.KeyLoading))
	add(jose4j, "keys.HmacKey", listed("HMAC", engine.KeyLoading))
	add(jose4j, "keys.PbkdfKey", derives("PBKDF2"))

	// Jasypt. The names of its classes stand for one method each, or for one
	// that is set later.
	for _, kind := range []string{"text.%TextEncryptor", "binary.%BinaryEncryptor", "numeric.%IntegerNumberEncryptor", "numeric.%DecimalNumberEncryptor"} {
		named := func(strength string) string { return strings.Replace(kind, "%", strength, 1) }
		add(jasypt+"util.", named("Basic"), weakCipher("DES"))
		add(jasypt+"util.", named("Strong"), weakCipher("3DES"))
		add(jasypt+"util.", named("AES256"), listed("AES", "encryption").sizedAs(256))
	}
	add(jasypt+"util.password.", "BasicPasswordEncryptor rfc2307.RFC2307MD5PasswordEncryptor rfc2307.RFC2307SMD5PasswordEncryptor", hashRule("MD5"))
	add(jasypt+"util.password.", "rfc2307.RFC2307SHAPasswordEncryptor rfc2307.RFC2307SSHAPasswordEncryptor", hashRule("SHA-1"))
	add(jasypt+"util.password.", "StrongPasswordEncryptor", listed("SHA-256", "hash"))
	add(jasypt, "util.password.ConfigurablePasswordEncryptor util.digest.Digester digest.StandardByteDigester digest.StandardStringDigester "+
		"digest.PooledByteDigester digest.PooledStringDigester", chosen("hash"))
	for _, kind := range strings.Fields("String Byte BigInteger BigDecimal") {
		add(jasypt+"encryption.pbe.", "StandardPBE"+kind+"Encryptor PooledPBE"+kind+"Encryptor", hides)
	}

	// Tink, below its sets of keys. Those are in tink_keys.go.
	const subtle = tinkJava + "subtle."
	aes := listed("AES", "encryption")
	add(subtle, "Ed25519Sign Ed25519Verify", signs("Ed25519"))
	add(subtle, "EcdsaSignJce EcdsaVerifyJce", signs("ECC"))
	add(subtle, "RsaSsaPkcs1SignJce RsaSsaPkcs1VerifyJce", signsRSA.padded(paddingPKCS1))
	add(subtle, "RsaSsaPssSignJce RsaSsaPssVerifyJce", signsRSA.padded(paddingPSS))
	add(subtle, "EciesAeadHkdfHybridEncrypt EciesAeadHkdfHybridDecrypt EciesHkdfSenderKem EciesHkdfRecipientKem", agrees)
	add(subtle, "AesGcmJce", aes.in("gcm"))
	add(subtle, "AesEaxJce", aes.as("EAX"))
	add(subtle, "AesSiv", aes.as("SIV"))
	add(subtle, "AesCtrJceCipher", aes.in("ctr"))
	add(subtle, "AesCtrHmacStreaming AesGcmHkdfStreaming", aes)
	add(subtle, "Kwp", listed("AES", "key_wrap"))
	add(subtle, "ChaCha20Poly1305", listed("ChaCha20-Poly1305", "encryption"))
	add(subtle, "XChaCha20Poly1305", listed("XChaCha20-Poly1305", "encryption"))
	add(subtle, "PrfAesCmac", listed("CMAC", "mac"))
	add(subtle, "PrfHmacJce", sourceRule{})
	add(tinkJava, "aead.KmsEnvelopeAead", hides)

	// SSH.
	add("", "com.trilead.ssh2.Connection ch.ethz.ssh2.Connection "+mina+"client.SshClient "+mina+"server.SshServer", ssh)
	add(mina, "server.keyprovider.SimpleGeneratorHostKeyProvider", chosen("key_generation"))
	add(mina+"common.keyprovider.", "FileKeyPairProvider ClassLoadableResourceKeyPairProvider FileHostKeyCertificateProvider", reads)
	add("net.schmizz.sshj.userauth.keyprovider.", "OpenSSHKeyFile PKCS8KeyFile PuTTYKeyFile", reads)
	add("com.hierynomus.sshj.userauth.keyprovider.", "OpenSSHKeyV1KeyFile", reads)
	add("net.schmizz.sshj.signature.", "SignatureRSA", signsRSA)
	add("net.schmizz.sshj.signature.", "SignatureDSA", signs("DSA"))
	add("net.schmizz.sshj.signature.", "SignatureECDSA", signs("ECC"))
	add(eddsaJava, "EdDSAEngine", signs("Ed25519"))
	add(eddsaJava, "KeyPairGenerator", makes("Ed25519"))
	add(eddsaJava, "EdDSAPrivateKey EdDSAPublicKey spec.EdDSAPrivateKeySpec spec.EdDSAPublicKeySpec", signs("Ed25519").loading())

	// TLS.
	add("okhttp3.tls.", "HandshakeCertificates.Builder", connectsTLS)
	add("okhttp3.tls.", "HeldCertificate.Builder", sourceRule{})
	add("io.netty.handler.ssl.", "SslHandler JdkSslContext", connectsTLS)
	add("org.apache.http.", "conn.ssl.SSLSocketFactory nio.conn.ssl.SSLIOSessionStrategy", connectsTLS)
	add("org.apache.hc.client5.http.ssl.", "DefaultClientTlsStrategy ConscryptClientTlsStrategy", connectsTLS)

	// Codes for a second login step, wallets and the rest.
	add("com.webauthn4j.", "WebAuthnManager", signsByKey)
	add("org.abstractj.kalium.keys.", "SigningKey KeyPair", sourceRule{})
	add("org.abstractj.kalium.keys.", "VerifyKey", signs("Ed25519").loading())
	add("org.abstractj.kalium.crypto.", "Box SealedBox", x25519)
	add("org.abstractj.kalium.crypto.", "SecretBox", listed("XSalsa20-Poly1305", "encryption"))
	add(web3j, "ECKeyPair Bip32ECKeyPair", onCurve("secp256k1", engine.KeyLoading, classicalKeyLoaded))
	for _, place := range []string{"org.bitcoinj.core.", "org.bitcoinj.crypto."} {
		add(place, "ECKey", sourceRule{})
	}
	for _, name := range []string{"128", "256"} {
		add("org.kotlincrypto.macs.kmac.", "KMAC"+name, listed("KMAC"+name, "mac"))
	}
	for _, place := range []string{ktor + "server.sessions.", ktor + "sessions."} { // Ktor 1 had the second one.
		add(place, "SessionTransportTransformerMessageAuthentication SessionTransportTransformerEncrypt", sourceRule{})
	}
}

// addBouncyJava adds the classes of Bouncy Castle, by their package after
// org.bouncycastle.
func addBouncyJava(add func(place, names string, rule sourceRule)) {
	makes := func(algorithm, parameter string) sourceRule {
		return atRisk(algorithm, parameter, "key_generation", jsKeyGeneration)
	}
	curveSigns := atRisk("ECC", "", "signature", classicalSignature)
	agrees := atRisk("ECC", "", "key_establishment", classicalAgreement)
	signsRSA := atRisk("RSA", "", "signature", jsRSASignature)
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	hides, wraps, macs := chosen("encryption"), chosen("key_wrap"), chosen("mac")
	other, derives := otherName("encryption"), chosen("key_derivation")
	readsECC := atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)

	const generators, signers, engines, agreement, digests = "crypto.generators", "crypto.signers", "crypto.engines", "crypto.agreement", "crypto.digests"
	add(generators, "DHParametersGenerator", diffieHellman(0))
	add(generators, "DSAParametersGenerator", makes("DSA", ""))
	add(generators, "DSTU4145KeyPairGenerator ECCSIKeyPairGenerator", makes("ECC", ""))
	add(generators, "SM2KeyPairGenerator", makes("ECC", "SM2"))
	add(generators, "Ed448KeyPairGenerator", makes("ECC", "ed448"))
	add(generators, "X448KeyPairGenerator", makes("ECC", "x448"))
	add(generators, "ElGamalKeyPairGenerator ElGamalParametersGenerator GOST3410KeyPairGenerator", otherName("key_generation"))
	add(generators, "DESKeyGenerator", weakCipher("DES"))
	add(generators, "DESedeKeyGenerator", weakCipher("3DES"))
	add(generators, "KDFCounterBytesGenerator KDFFeedbackBytesGenerator KDFDoublePipelineIterationBytesGenerator", listed("KBKDF", "key_derivation"))
	add(generators, "KDF1BytesGenerator KDF2BytesGenerator OpenSSLPBEParametersGenerator", otherName("key_derivation"))
	add(generators, "PKCS12ParametersGenerator", listed("PKCS12 KDF", "key_derivation"))
	add(generators, "PKCS5S1ParametersGenerator", listed("PBKDF1", "key_derivation"))
	add(agreement+".kdf", "ConcatenationKDFGenerator", listed("Concat KDF", "key_derivation"))
	add(agreement+".kdf", "ECDHKEKGenerator DHKEKGenerator", otherName("key_derivation"))

	add(signers, "ISO9796d2Signer ISO9796d2PSSSigner X931Signer RSABlindSignatureClient RSABlindSignatureServer", signsRSA)
	add(signers, "ECNRSigner DSTU4145Signer ECCSISigner ECGOST3410Signer ECGOST3410_2012Signer", curveSigns)
	add(signers, "SM2Signer", atRisk("ECC", "SM2", "signature", classicalSignature))
	add(signers, "BIP340Signer", onCurve("secp256k1", "signature", classicalSignature))
	add(signers, "Ed448phSigner", cEd448Signs)
	add(signers, "GenericSigner DSADigestSigner", signs.wrapping())
	add(signers, "GOST3410Signer", otherName("signature"))
	add(signers, "HashMLDSASigner", newMethod("ML-DSA", "", "signature").as("pre-hash"))
	add(signers, "SLHDSASigner", newMethod("SLH-DSA", "", "signature"))
	add(signers, "HashSLHDSASigner", newMethod("SLH-DSA", "", "signature").as("pre-hash"))
	add(generators, "SLHDSAKeyPairGenerator", newMethod("SLH-DSA", "", "signature").making())

	add(agreement, "ECDHRawAgreement ECDHCRawAgreement ECDHCStagedAgreement ECDHCUnifiedAgreement ECMQVBasicAgreement ECMQVRawAgreement ECVKOAgreement", agrees)
	add(agreement, "XDHBasicAgreement XDHUnifiedAgreement", agrees) // With X25519 or X448.
	add(agreement, "SM2KeyExchange", atRisk("ECC", "SM2", "key_establishment", classicalAgreement))
	add(agreement, "MQVBasicAgreement DHUnifiedAgreement", diffieHellman(0))
	add(agreement, "ecjpake.ECJPAKEParticipant", agrees)
	add(agreement, "jpake.JPAKEParticipant srp.SRP6Client srp.SRP6Server srp.SRP6VerifierGenerator", otherName("key_establishment"))
	add("crypto.kems", "ECIESKEMGenerator ECIESKEMExtractor ECIESKeyEncapsulation", agrees)
	add("crypto.kems", "RSAKEMGenerator RSAKEMExtractor RSAKeyEncapsulation", atRisk("RSA", "", "key_establishment", classicalEncryption))
	add("crypto.hpke", "HPKE", chosen("key_establishment"))
	add("crypto.ec", "ECElGamalEncryptor ECElGamalDecryptor", atRisk("ECC", "", "unknown", classicalEncryption))
	add("crypto.encodings", "ISO9796d1Encoding", atRisk("RSA", "", "unknown", classicalRSA))

	add(engines, "RSABlindingEngine", atRisk("RSA", "", "unknown", classicalRSA))
	add(engines, "SM2Engine", atRisk("ECC", "SM2", "unknown", classicalEncryption))
	add(engines, "IESEngine OldIESEngine", hides.wrapping())
	for names, algorithm := range map[string]string{
		"ARIAEngine": "ARIA", "CamelliaEngine CamelliaLightEngine": "Camellia", "SM4Engine": "SM4", "TwofishEngine": "Twofish", "SerpentEngine": "Serpent",
		"Salsa20Engine": "Salsa20", "XSalsa20Engine": "XSalsa20", "XChaCha20Engine": "XChaCha20",
	} {
		add(engines, names, listed(algorithm, "encryption"))
	}
	for names, algorithm := range map[string]string{
		"CAST5Engine": "CAST5", "IDEAEngine": "IDEA", "SEEDEngine SEEDWrapEngine": "SEED", "RC2Engine RC2WrapEngine": "RC2", "DESedeWrapEngine": "3DES",
	} {
		add(engines, names, weakCipher(algorithm))
	}
	add(engines, "ElGamalEngine CAST6Engine GOST28147Engine GOST3412_2015Engine HC128Engine HC256Engine ISAACEngine RC532Engine RC564Engine RC6Engine "+
		"RijndaelEngine SkipjackEngine TEAEngine XTEAEngine ThreefishEngine", other)
	add(engines, "AESWrapPadEngine", listed("AES", "key_wrap"))
	add(engines, "ARIAWrapEngine ARIAWrapPadEngine", listed("ARIA", "key_wrap"))
	add(engines, "CamelliaWrapEngine", listed("Camellia", "key_wrap"))
	add(engines, "RFC3211WrapEngine RFC3394WrapEngine RFC5649WrapEngine", wraps.wrapping())
	for name, mode := range map[string]string{"CCM": "ccm", "CFB": "cfb", "OFB": "ofb"} {
		add("crypto.modes", name+"BlockCipher", hides.in(mode).wrapping())
	}
	add("crypto.modes", "CTSBlockCipher EAXBlockCipher GCMSIVBlockCipher OCBBlockCipher", hides.wrapping())
	add("crypto.modes", "XChaCha20Poly1305", listed("XChaCha20-Poly1305", "encryption"))
	add("crypto", "paddings.PaddedBufferedBlockCipher BufferedBlockCipher", hides.wrapping())

	add(digests, "MD2Digest", hashRule("MD2"))
	add(digests, "MD4Digest", hashRule("MD4"))
	add(digests, "Blake3Digest", listed("BLAKE3", "hash"))
	add(digests, "SM3Digest", listed("SM3", "hash"))
	add(digests, "WhirlpoolDigest", listed("Whirlpool", "hash"))
	add(digests, "SHA512tDigest", listed("SHA-512", "hash"))
	add(digests, "RIPEMD128Digest RIPEMD256Digest RIPEMD320Digest TigerDigest SkeinDigest GOST3411Digest", otherName("hash"))
	add("crypto.macs", "CMacWithIV", listed("CMAC", "mac"))
	add("crypto.macs", "GMac", listed("GMAC", "mac"))
	add("crypto.macs", "KMAC", listed("KMAC", "mac"))
	add("crypto.macs", "SipHash", listed("SipHash", "mac"))
	add("crypto.macs", "Blake3Mac", listed("BLAKE3", "mac"))
	add("crypto.macs", "OldHMac", listed("HMAC", "mac"))
	add("crypto.macs", "CBCBlockCipherMac CFBBlockCipherMac ISO9797Alg3Mac", macs.wrapping())
	add("crypto.macs", "SkeinMac", otherName("mac"))

	const params = "crypto.params"
	add(params, "KeyParameter", chosen(engine.KeyLoading).holding())
	add(params, "RSAKeyGenerationParameters", sourceRule{})
	add(params, "ECKeyGenerationParameters ECDomainParameters", curveNamed("", 0))
	add(params, "DSAKeyGenerationParameters", onlyNamed("DSA", ""))
	add(params, "DHKeyGenerationParameters", onlyNamed("DH", ""))
	add(params, "Ed25519KeyGenerationParameters", onlyNamed("Ed25519", ""))
	add(params, "X25519KeyGenerationParameters", onlyNamed("X25519", ""))
	add(params, "Ed448KeyGenerationParameters", onlyNamed("ECC", "ed448"))
	add(params, "X448KeyGenerationParameters", onlyNamed("ECC", "x448"))
	for _, name := range []string{"MLKEM", "MLDSA", "SLHDSA"} {
		for _, place := range []string{params, "pqc.crypto." + strings.ToLower(name)} {
			add(place, name+"KeyGenerationParameters "+name+"PrivateKeyParameters "+name+"PublicKeyParameters", sourceRule{})
		}
	}
	add("jce.spec", "ECPublicKeySpec ECPrivateKeySpec", readsECC)
	add("jce.spec", "ECNamedCurveGenParameterSpec", sourceRule{})

	// Certificates, signed messages and the keys in files.
	for name, rule := range map[string]sourceRule{"RSA": signsRSA, "EC": curveSigns, "DSA": atRisk("DSA", "", "signature", classicalSignature)} {
		add("operator.bc", "Bc"+name+"ContentSignerBuilder Bc"+name+"ContentVerifierProviderBuilder", rule)
	}
	add("operator.bc", "BcEdECContentSignerBuilder BcEdDSAContentVerifierProviderBuilder", curveSigns)
	add("operator.bc", "BcRSAAsymmetricKeyWrapper BcRSAAsymmetricKeyUnwrapper", atRisk("RSA", "", "unknown", classicalEncryption))
	add("operator.bc", "BcAESSymmetricKeyWrapper", listed("AES", "key_wrap"))
	add("operator.jcajce", "JcaContentVerifierProviderBuilder", signs)
	add("operator.jcajce", "JcaDigestCalculatorProviderBuilder", chosen("hash"))
	add("operator.jcajce", "JceAsymmetricKeyWrapper JceAsymmetricKeyUnwrapper JceKTSKeyWrapper JceKTSKeyUnwrapper", byKey("key_wrap"))
	add("operator.jcajce", "JceSymmetricKeyWrapper JceSymmetricKeyUnwrapper", wraps)
	add("cert", "X509CertificateHolder jcajce.JcaX509CertificateHolder", reads)
	add("cert", "X509v1CertificateBuilder X509v3CertificateBuilder X509v2CRLBuilder jcajce.JcaX509v1CertificateBuilder jcajce.JcaX509v3CertificateBuilder "+
		"jcajce.JcaX509v2CRLBuilder jcajce.JcaX509ContentVerifierProviderBuilder bc.BcX509v1CertificateBuilder bc.BcX509v3CertificateBuilder", signs)
	add("cms", "CMSSignedData CMSSignedDataGenerator CMSSignedDataParser CMSSignedDataStreamGenerator", signs)
	add("cms", "CMSEnvelopedData CMSEnvelopedDataGenerator CMSEnvelopedDataParser CMSEnvelopedDataStreamGenerator CMSAuthEnvelopedData CMSAuthEnvelopedDataGenerator "+
		"CMSEncryptedData CMSEncryptedDataGenerator", hides)
	add("cms", "CMSAuthenticatedData CMSAuthenticatedDataGenerator", macs)
	add("cms.jcajce", "JcaSimpleSignerInfoGeneratorBuilder", sourceRule{})
	add("cms.jcajce", "JcaSignerInfoGeneratorBuilder JcaSimpleSignerInfoVerifierBuilder", signs)
	add("cms.jcajce", "JceCMSContentEncryptorBuilder", sourceRule{})
	add("cms.jcajce", "JceKeyTransRecipientInfoGenerator JceKeyTransEnvelopedRecipient", byKey("key_wrap"))
	add("cms.jcajce", "JceKeyAgreeRecipientInfoGenerator JceKeyAgreeEnvelopedRecipient", byKey("key_establishment"))
	add("cms.bc", "BcRSASignerInfoVerifierBuilder", signsRSA)
	add("cms.bc", "BcECSignerInfoVerifierBuilder BcEdDSASignerInfoVerifierBuilder", curveSigns)
	add("cms.bc", "BcRSAKeyTransRecipientInfoGenerator BcRSAKeyTransEnvelopedRecipient", atRisk("RSA", "", "unknown", classicalEncryption))
	add("cms.bc", "BcCMSContentEncryptorBuilder", sourceRule{})
	add("openssl.jcajce", "JcaPEMKeyConverter", reads)
	add("openssl.jcajce", "JcePEMEncryptorBuilder", sourceRule{})
	add("openssl.jcajce", "JcePEMDecryptorProviderBuilder JceOpenSSLPKCS8DecryptorProviderBuilder JceOpenSSLPKCS8EncryptorBuilder", hides)
	add("pkcs", "PKCS10CertificationRequest PKCS10CertificationRequestBuilder jcajce.JcaPKCS10CertificationRequest jcajce.JcaPKCS10CertificationRequestBuilder", signs)
	add("jce", "PKCS10CertificationRequest", signs)
	add("pkcs", "PKCS12PfxPdu PKCS8EncryptedPrivateKeyInfo", reads)
	add("pkcs.jcajce", "JcePKCSPBEInputDecryptorProviderBuilder JcePKCSPBEOutputEncryptorBuilder", hides)
	add("pkcs.jcajce", "JcePKCS12MacCalculatorBuilder JcePKCS12MacCalculatorBuilderProvider", macs)

	add("tls", "TlsClientProtocol TlsServerProtocol DTLSClientProtocol DTLSServerProtocol", connectsTLS)
	add("tls.crypto.impl", "jcajce.JcaTlsCryptoProvider jcajce.JcaTlsCrypto bc.BcTlsCrypto", connectsTLS)
	add("tls.crypto.impl.jcajce", "JcaTlsRSASigner", signsRSA)
	add("tls.crypto.impl.jcajce", "JcaTlsRSAPSSSigner", signsRSA.padded(paddingPSS))
	add("tls.crypto.impl.jcajce", "JcaTlsECDSASigner", curveSigns)
	add("tls.crypto.impl.jcajce", "JcaTlsDSASigner", atRisk("DSA", "", "signature", classicalSignature))
	add("tls.crypto.impl.jcajce", "JcaTlsEd25519Signer", atRisk("Ed25519", "", "signature", classicalSignature))
	add("tls.crypto.impl.jcajce", "JcaTlsEd448Signer", cEd448Signs)

	// OpenPGP.
	add("openpgp", "PGPPublicKeyRing PGPPublicKeyRingCollection PGPSecretKeyRing PGPSecretKeyRingCollection", reads)
	add("openpgp.jcajce", "JcaPGPPublicKeyRing JcaPGPPublicKeyRingCollection JcaPGPSecretKeyRing JcaPGPSecretKeyRingCollection", reads)
	add("openpgp.bc", "BcPGPPublicKeyRing BcPGPPublicKeyRingCollection BcPGPSecretKeyRing BcPGPSecretKeyRingCollection", reads)
	add("openpgp", "PGPKeyPair operator.jcajce.JcaPGPKeyPair operator.bc.BcPGPKeyPair", sourceRule{})
	add("openpgp", "PGPKeyRingGenerator", signs)
	add("openpgp", "PGPSignatureGenerator PGPV3SignatureGenerator", signs.wrapping())
	add("openpgp", "PGPEncryptedDataGenerator", hides.wrapping())
	add("openpgp.operator", "jcajce.JcaPGPContentSignerBuilder bc.BcPGPContentSignerBuilder jcajce.JcePGPDataEncryptorBuilder bc.BcPGPDataEncryptorBuilder", sourceRule{})
	add("openpgp.operator", "jcajce.JcaPGPContentVerifierBuilderProvider bc.BcPGPContentVerifierBuilderProvider", signs)
	add("openpgp.operator", "jcajce.JcePublicKeyDataDecryptorFactoryBuilder bc.BcPublicKeyDataDecryptorFactory jcajce.JcePublicKeyKeyEncryptionMethodGenerator "+
		"bc.BcPublicKeyKeyEncryptionMethodGenerator", byKey("key_wrap"))
	add("openpgp.operator.jcajce", "JcaPGPKeyConverter", reads)
	add("openpgp.operator.jcajce", "JcaPGPDigestCalculatorProviderBuilder", chosen("hash"))
	add("openpgp.operator.jcajce", "JcePBESecretKeyDecryptorBuilder JcePBESecretKeyEncryptorBuilder JcePBEKeyEncryptionMethodGenerator JcePBEDataDecryptorFactoryBuilder", derives)
}

// addWholeJavaCalls adds the calls on a class.
func addWholeJavaCalls(add func(class, names string, rule sourceRule)) {
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	reads, signsByKey := byKey(engine.KeyLoading), byKey("signature")
	readsRSA, readsECC := atRisk("RSA", "", "", "").loaded(), atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)
	ed25519 := atRisk("Ed25519", "", "signature", classicalSignature)
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	named := sourceRule{}

	add("java.security.cert.CertPathValidator", "getInstance", signsByKey)
	add("java.security.cert.CertPathBuilder", "getInstance", signsByKey)
	add("java.security.KeyStore.Builder", "newInstance", reads)
	add("javax.security.cert.X509Certificate", "getInstance", reads)
	add("javax.crypto.KDF", "getInstance", named)
	add("javax.xml.crypto.dsig.XMLSignatureFactory", "getInstance", signsByKey)
	add("org.apache.xml.security.encryption.XMLCipher", "getInstance getProviderInstance", named)
	add("org.whispersystems.curve25519.Curve25519", "getInstance", atRisk("ECC", "curve25519", "key_establishment", classicalAgreement))
	add("javax.net.ssl.HttpsURLConnection", "getDefaultSSLSocketFactory setDefaultSSLSocketFactory", connectsTLS)
	add("com.sun.net.httpserver.HttpsServer", "create", connectsTLS)
	add("android.security.KeyChain", "getPrivateKey getCertificateChain", reads)

	add(bouncyJava+"crypto.util.PrivateKeyFactory", "createKey", reads)
	add(bouncyJava+"crypto.util.PublicKeyFactory", "createKey", reads)
	add(bouncyJava+"crypto.util.OpenSSHPrivateKeyUtil", "parsePrivateKeyBlob", reads)
	add(bouncyJava+"crypto.util.OpenSSHPublicKeyUtil", "parsePublicKey", reads)
	add(bouncyJava+"jce.ECNamedCurveTable", "getParameterSpec", named)
	add(bouncyJava+"crypto.ec.CustomNamedCurves", "getByName", named)
	add(bouncyJava+"asn1.x9.ECNamedCurveTable", "getByName", named)
	add(bouncyJava+"asn1.sec.SECNamedCurves", "getByName", named)
	add(bouncyJava+"asn1.nist.NISTNamedCurves", "getByName", named)
	add(bouncyJava+"crypto.generators.BCrypt", "pbkdfGenerate", derives("bcrypt"))

	add(javaDigestUtils, "md2 md2Hex getMd2Digest", hashRule("MD2"))
	add(javaDigestUtils, "getShaDigest", hashRule("SHA-1"))
	for _, size := range []string{"224", "256", "384", "512"} {
		add(javaDigestUtils, "getSha3_"+size+"Digest", listed("SHA3-"+size, "hash"))
	}
	add(javaDigestUtils, "getSha512_224Digest", listed("SHA-512/224", "hash"))
	add(javaDigestUtils, "getSha512_256Digest", listed("SHA-512/256", "hash"))
	add(javaHmacUtils, "getHmacMd5", atRisk("MD5", "", "mac", jsLegacyHash))
	add(javaHmacUtils, "getHmacSha1", atRisk("SHA-1", "", "mac", jsLegacyHash))
	for _, size := range []string{"256", "384", "512"} {
		add(javaHmacUtils, "getHmacSha"+size, listed("HMAC-SHA-"+size, "mac"))
	}
	const codec = "org.apache.commons.codec.digest."
	add(codec+"Crypt", "crypt", chosen("key_derivation"))
	add(codec+"UnixCrypt", "crypt", weakCipher("DES"))
	add(codec+"Md5Crypt", "md5Crypt apr1Crypt", hashRule("MD5"))
	add(codec+"Sha2Crypt", "sha256Crypt", derives("SHA-256"))
	add(codec+"Sha2Crypt", "sha512Crypt", derives("SHA-512"))
	add(codec+"Blake3", "hash initHash", listed("BLAKE3", "hash"))
	add(codec+"Blake3", "keyedHash initKeyedHash", listed("BLAKE3", "mac"))
	add(codec+"Blake3", "initKeyDerivationFunction", derives("BLAKE3"))

	add(springSafe+"core.token.Sha512DigestUtils", "sha shaHex", listed("SHA-512", "hash"))
	add(springCrypto+"encrypt.Encryptors", "queryableText", listed("AES", "encryption").sizedAs(256))
	add(springSafe+"converter.RsaKeyConverters", "pkcs8 x509", readsRSA)
	for _, class := range []string{"NimbusJwtDecoder", "NimbusReactiveJwtDecoder"} {
		add(springSafe+"oauth2.jwt."+class, "withIssuerLocation withJwkSetUri withJwkSource", signsByKey)
		add(springSafe+"oauth2.jwt."+class, "withPublicKey", atRisk("RSA", "", "signature", jsRSASignature))
		add(springSafe+"oauth2.jwt."+class, "withSecretKey", listed("HMAC", "mac"))
	}
	add(springSafe+"oauth2.jwt.NimbusJwtEncoder", "withKeyPair", signsByKey)
	add(springSafe+"oauth2.jwt.NimbusJwtEncoder", "withSecretKey", listed("HMAC", "mac"))
	add(springSafe+"oauth2.jwt.JwtDecoders", "fromIssuerLocation fromOidcIssuerLocation", signsByKey)
	add(springSafe+"oauth2.jwt.ReactiveJwtDecoders", "fromIssuerLocation fromOidcIssuerLocation", signsByKey)
	add(springSafe+"saml2.core.Saml2X509Credential", "signing verification", signsByKey)
	add(springSafe+"saml2.core.Saml2X509Credential", "encryption decryption", byKey("encryption"))

	add(nimbus+"jwk.RSAKey", "load parseFromPEMEncodedX509Cert", readsRSA)
	add(nimbus+"jwk.ECKey", "load parseFromPEMEncodedX509Cert", readsECC)
	add(nimbus+"jwk.JWK", "load parseFromPEMEncodedX509Cert", reads)
	add(nimbus+"jwk.OctetSequenceKey", "load parse", chosen(engine.KeyLoading))
	add(nimbus+"jwk.source.JWKSourceBuilder", "create", reads)
	add(jjwt+"Jwts", "builder", named)
	add(jjwt+"security.Jwks", "parser setParser builder", reads)
	add(jjwt+"security.Keys", "keyPairFor", named)
	add(jjwt+"security.Keys", "password", chosen("key_derivation"))
	add("com.auth0.jwt.JWT", "create", named)
	add("com.auth0.jwt.JWT", "require", signsByKey.wrapping())

	add(jose4j+"jwk.RsaJwkGenerator", "generateJwk", named)
	add(jose4j+"jwk.EcJwkGenerator", "generateJwk", named)
	add(jose4j+"jwk.OkpJwkGenerator", "generateJwk", named)
	add(jose4j+"jwk.OctJwkGenerator", "generateJwk", chosen("key_generation"))
	add(jose4j+"jwk.JsonWebKey.Factory", "newJwk", reads)
	add(jose4j+"jwk.PublicJsonWebKey.Factory", "newPublicJwk", reads)

	add(password4j+"Password", "hash check", named)
	for class, rule := range map[string]sourceRule{
		"Bcrypt": derives("bcrypt"), "Argon2": derives("Argon2"), "Scrypt": derives("scrypt"), "PBKDF2": derives("PBKDF2"), "CompressedPBKDF2": derives("PBKDF2"),
		"BalloonHashing": otherName("key_derivation"), "MessageDigest": chosen("hash"),
	} {
		add(password4j+class+"Function", "getInstance getInstanceFromHash", rule)
		add(password4j+"AlgorithmFinder", "get"+class+"Instance", rule)
	}
	add("com.lambdaworks.crypto.SCryptUtil", "scrypt check", derives("scrypt"))
	add("com.lambdaworks.crypto.SCrypt", "scrypt scryptN scryptJ", derives("scrypt"))
	add("at.favre.lib.hkdf.HKDF", "fromHmacSha256 fromHmacSha512 from", derives("HKDF"))

	const subtle = tinkJava + "subtle."
	add(subtle+"Ed25519Sign.KeyPair", "newKeyPair newKeyPairFromSeed", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add(subtle+"X25519", "generatePrivateKey", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add(subtle+"X25519", "computeSharedSecret publicFromPrivate", x25519)
	add(subtle+"Hkdf", "computeHkdf computeEciesHkdfSymmetricKey", derives("HKDF"))
	add(subtle+"EllipticCurves", "generateKeyPair getEcPublicKey getEcPrivateKey", named)
	add(subtle+"EllipticCurves", "computeSharedSecret", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add(subtle+"Ed25519Sign", "create", ed25519)
	add(subtle+"Ed25519Verify", "create", ed25519)
	add(subtle+"EciesAeadHkdfHybridEncrypt", "create", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add(subtle+"EciesAeadHkdfHybridDecrypt", "create", atRisk("ECC", "", "key_establishment", classicalAgreement))
	for _, class := range []string{"Sign", "Verify"} {
		signsRSA := atRisk("RSA", "", "signature", jsRSASignature)
		add(subtle+"Ecdsa"+class+"Jce", "create", atRisk("ECC", "", "signature", classicalSignature))
		add(subtle+"RsaSsaPkcs1"+class+"Jce", "create", signsRSA.padded(paddingPKCS1))
		add(subtle+"RsaSsaPss"+class+"Jce", "create", signsRSA.padded(paddingPSS))
	}
	add(subtle+"AesGcmJce", "create", listed("AES", "encryption").in("gcm"))
	add(subtle+"ChaCha20Poly1305", "create", listed("ChaCha20-Poly1305", "encryption"))
	add(tinkJava+"KeysetHandle", "generateNew", named)
	add(tinkJava+"KeysetHandle", "read readNoSecret readWithAssociatedData", reads)
	add(tinkJava+"CleartextKeysetHandle", "read parseFrom", reads)
	add(tinkJava+"TinkJsonProtoKeysetFormat", "parseKeyset parseKeysetWithoutSecret parseEncryptedKeyset", reads)

	ssh := listed("SSH", "key_establishment")
	add(mina+"client.SshClient", "setUpDefaultSimpleClient", ssh)
	add(mina+"client.ClientBuilder", "builder", ssh)
	add(mina+"server.ServerBuilder", "builder", ssh)
	add(mina+"common.config.keys.KeyUtils", "generateKeyPair", named)
	add(mina+"common.config.keys.KeyUtils", "loadPublicKey", reads)
	add(minaSecurity, "loadKeyPairIdentities", reads)
	for method := range minaMethods {
		add(minaSecurity, method, named)
	}
	add("com.trilead.ssh2.crypto.PEMDecoder", "decode decodeKeyPair", reads)

	add("okhttp3.tls.HeldCertificate", "decode", reads)
	add("org.apache.http.conn.ssl.SSLSocketFactory", "getSocketFactory getSystemSocketFactory", connectsTLS)
	add("org.conscrypt.Conscrypt", "newPreferredSSLContextSpi", connectsTLS)
	add("org.conscrypt.Conscrypt", "getDefaultX509TrustManager", loadsForTLS)
	for _, place := range []string{"io.grpc.netty.", "io.grpc.netty.shaded.io.grpc.netty."} {
		add(place+"GrpcSslContexts", "configure", connectsTLS)
	}

	add("com.yubico.webauthn.RelyingParty", "builder", signsByKey)
	add("com.webauthn4j.WebAuthnManager", "createNonStrictWebAuthnManager", signsByKey)

	wallet := func(purpose, reason string) sourceRule { return onCurve("secp256k1", purpose, reason) }
	makes, loads, signs := wallet("key_generation", jsKeyGeneration), wallet(engine.KeyLoading, classicalKeyLoaded), wallet("signature", classicalSignature)
	add(web3j+"Keys", "createEcKeyPair", makes)
	add(web3j+"Keys", "deserialize", loads)
	add(web3j+"ECKeyPair", "create", loads)
	add(web3j+"Credentials", "create", loads)
	add(web3j+"Bip32ECKeyPair", "generateKeyPair", makes)
	add(web3j+"Bip32ECKeyPair", "create deriveKeyPair", loads)
	add(web3j+"Sign", "signMessage signPrefixedMessage signTypedData signAuthorization signedMessageToKey signedPrefixedMessageToKey signedMessageHashToKey recoverFromSignature", signs)
	add(web3j+"TransactionEncoder", "signMessage", signs)
	add(web3j+"WalletUtils", "loadCredentials loadBip39Credentials", loads)
	add(web3j+"WalletUtils", "generateNewWalletFile generateFullNewWalletFile generateLightNewWalletFile generateBip39Wallet", makes)
	add(web3j+"Hash", "sha3 sha3String", listed("Keccak-256", "hash"))
	add(web3j+"Hash", "sha256", listed("SHA-256", "hash"))
	add(web3j+"Hash", "hmacSha512", listed("HMAC-SHA-512", "mac"))
	for _, place := range []string{"org.bitcoinj.core.", "org.bitcoinj.crypto."} {
		add(place+"ECKey", "random", makes)
		add(place+"ECKey", "fromPrivate fromPrivateAndPrecalculatedPublic fromPublicOnly fromASN1 fromEncrypted", loads)
		add(place+"ECKey", "verify signedMessageToKey recoverFromSignature", signs)
	}

	// Functions of Ktor, which belong to no class.
	add(ktor+"util", "sha1", hashRule("SHA-1"))
	add(ktor+"util", "sha256", listed("SHA-256", "hash"))
	add(ktor+"util", "Digest getDigestFunction", named)
	add(ktor+"network.tls.certificates", "generateCertificate", named)
	add(ktor+"network.tls.certificates", "buildKeyStore", chosen("key_generation"))
	add(ktor+"server.engine", "sslConnector", connectsTLS)
	add(ktor+"server.auth.jwt", "jwt", signsByKey)
	add(ktor+"auth.jwt", "jwt", signsByKey) // Ktor 1.
}

const minaSecurity = mina + "common.util.security.SecurityUtils"

// minaMethods are the calls of Apache MINA that stand for getInstance of Java.
var minaMethods = map[string]string{
	"getKeyFactory": "java.security.KeyFactory", "getCipher": "javax.crypto.Cipher", "getMessageDigest": "java.security.MessageDigest",
	"getKeyPairGenerator": "java.security.KeyPairGenerator", "getKeyAgreement": "javax.crypto.KeyAgreement", "getMac": "javax.crypto.Mac",
	"getSignature": "java.security.Signature", "getCertificateFactory": javaCertificates,
}

// pgpKeys are the kinds of keys that PGPPublicKey and PublicKeyAlgorithmTags name.
var pgpKeys = map[string]sourceRule{
	"RSA_GENERAL": atRisk("RSA", "", "signature", jsRSASignature), "RSA_SIGN": atRisk("RSA", "", "signature", jsRSASignature),
	"RSA_ENCRYPT": atRisk("RSA", "", "encryption", classicalEncryption),
	"DSA":         atRisk("DSA", "", "signature", classicalSignature), "ECDSA": atRisk("ECC", "", "signature", classicalSignature),
	"EDDSA": atRisk("ECC", "", "signature", classicalSignature), "EDDSA_LEGACY": atRisk("ECC", "", "signature", classicalSignature),
	"ECDH":    atRisk("ECC", "", "key_establishment", classicalAgreement),
	"Ed25519": atRisk("Ed25519", "", "signature", classicalSignature), "Ed448": cEd448Signs,
	"X25519": atRisk("X25519", "", "key_establishment", classicalAgreement), "X448": cX448Agrees,
}

// minaKeys are the kinds of keys of SSH, by their name or by the constant of
// KeyPairProvider for it.
var minaKeys = map[string]sourceRule{
	"ssh-rsa": {algorithm: "RSA"}, "SSH_RSA": {algorithm: "RSA"}, "ssh-dss": {algorithm: "DSA"}, "SSH_DSS": {algorithm: "DSA"},
	"ssh-ed25519": {algorithm: "Ed25519"}, "SSH_ED25519": {algorithm: "Ed25519"},
	"ecdsa-sha2-nistp256": {algorithm: "ECC", parameter: "P-256", bits: 256}, "ECDSA_SHA2_NISTP256": {algorithm: "ECC", parameter: "P-256", bits: 256},
	"ecdsa-sha2-nistp384": {algorithm: "ECC", parameter: "P-384", bits: 384}, "ECDSA_SHA2_NISTP384": {algorithm: "ECC", parameter: "P-384", bits: 384},
	"ecdsa-sha2-nistp521": {algorithm: "ECC", parameter: "P-521", bits: 521}, "ECDSA_SHA2_NISTP521": {algorithm: "ECC", parameter: "P-521", bits: 521},
}

// messageCiphers reads CMSAlgorithm.AES256_CBC.
var messageCiphers = regexp.MustCompile(`^(?:AES(128|192|256)_(CBC|GCM|CCM)|(DES_EDE3)_CBC|(DES)_CBC)$`)

// tinkCurveName reads EllipticCurves.CurveType.NIST_P256, and jose4jCurve reads
// EllipticCurves.P256.
var (
	tinkCurveName = regexp.MustCompile(`^NIST_P(256|384|521)$`)
	jose4jCurve   = regexp.MustCompile(`^P(256|384|521)$`)
)

// A laterCall is a call in the same chain, as in Password.hash(p).withBcrypt().
type laterCall struct {
	name      string
	arguments int
}

// laterCalls gives the calls that follow one in its chain. whole says that it
// came to the end of the chain.
func (s *boundSource) laterCalls(call sourceCall) (list []laterCall, whole bool) {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; ; {
		switch c.next().kind {
		case 0:
			return list, false
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth > 0 {
				continue
			}
			// Each call in the chain can be as long as the first.
			s.read += uint(argumentBytes - c.left)
			c.left = argumentBytes
			if !c.accept('.') || c.peek().kind != wordToken {
				return list, true
			}
			_, name, _ := c.dotted(c.next())
			if c.peek().kind != '(' {
				return list, true
			}
			list = append(list, laterCall{name, c.next().end})
			depth = 1
		}
	}
}

// tokenConstant says if names.go finds this constant, as in
// signWith(key, SignatureAlgorithm.RS256).
func tokenConstant(owner, name string) bool {
	_, signs := jwtConstant(owner, name)
	_, shared := sharedConstant(owner, name)
	return signs || shared
}

// javaWholeObject reads the calls of this file that say their method in an
// argument or in a call after them.
func (s *boundSource) javaWholeObject(class string, call sourceCall, arguments []sourceArgument) []sourceRule {
	argument := func(i int) sourceArgument {
		if i < len(arguments) && arguments[i].plain {
			return arguments[i]
		}
		return sourceArgument{}
	}
	one := func(rule sourceRule) []sourceRule { return []sourceRule{rule} }
	first := argument(0)
	makes := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "key_generation", jsKeyGeneration)
	}
	name := class[strings.LastIndexByte(class, '.')+1:]
	switch {
	case class == "org.apache.xml.security.signature.XMLSignature": // new XMLSignature(document, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256)
		rules := one(byKey("signature"))
		for _, given := range arguments[min(2, len(arguments)):] {
			if known := signedXML(given); len(known) != 0 {
				rules = known
			}
		}
		return rules
	case strings.HasPrefix(class, "org.apache.xml.security.encryption.XMLCipher."): // XMLCipher.getInstance(XMLCipher.RSA_OAEP)
		return one(lockedXML(first))
	case class == "javax.crypto.KDF.getInstance":
		if text, plain := s.javaText(first); plain && strings.HasPrefix(strings.ToUpper(text), "HKDF") {
			return one(listed("HKDF", "key_derivation"))
		}
		return one(chosen("key_derivation"))
	case name == "EdECPublicKeySpec" || name == "EdECPrivateKeySpec": // new EdECPublicKeySpec(NamedParameterSpec.ED25519, point)
		switch first.text {
		case "ED25519":
			return one(atRisk("Ed25519", "", "signature", classicalSignature).loading())
		case "ED448":
			return one(cEd448Signs.loading())
		}
		return one(atRisk("ECC", "", "signature", classicalSignature).loading())
	case name == "XECPublicKeySpec" || name == "XECPrivateKeySpec":
		switch first.text {
		case "X25519":
			return one(atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
		case "X448":
			return one(atRisk("ECC", "x448", engine.KeyLoading, classicalKeyLoaded))
		}
		return one(atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
	case name == "CertAndKeyGen": // new CertAndKeyGen("RSA", "SHA256WithRSA", null)
		if text, plain := s.javaText(first); plain {
			return orOtherName(javaKey(strings.ToUpper(text), "key_generation", jsKeyGeneration), "key_generation")
		}
		return one(chosen("key_generation"))

	case strings.HasPrefix(class, bouncyJava):
		return s.bouncyJavaObject(class, call, arguments, argument)

	case class == springCrypto+"encrypt.AesBytesEncryptor":
		rule := listed("AES", "encryption")
		switch {
		case argument(3).text == "GCM" || argument(2).text == "GCM":
			return one(rule.in("gcm"))
		case argument(3).text == "CBC" || argument(2).text == "CBC" || len(arguments) == 2:
			return one(rule.in("cbc"))
		}
		return one(rule)
	case name == "RsaSecretEncryptor" || name == "RsaRawEncryptor":
		if len(arguments) == 0 {
			return one(makes("RSA"))
		}
		return one(atRisk("RSA", "", "unknown", classicalEncryption))
	case class == nimbus+"jwk.ECKey.Builder":
		return one(atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded).curved(strings.ReplaceAll(first.text, "_", "-")))
	case class == nimbus+"jwk.OctetKeyPair.Builder":
		switch first.text {
		case "Ed25519":
			return one(atRisk("Ed25519", "", "signature", classicalSignature).loading())
		case "X25519":
			return one(atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
		}
		return one(atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))

	case class == jjwt+"Jwts.builder": // What it does stands in the chain.
		chain, whole := s.laterCalls(call)
		for _, later := range chain {
			purpose := map[string]string{"signWith": "signature", "encryptWith": "encryption"}[later.name]
			if purpose == "" {
				continue
			}
			named := false
			s.eachName(sourceCall{arguments: later.arguments}, func(owner, name string, _ bool) { named = named || tokenConstant(owner, name) })
			if named {
				return nil // names.go finds it where it stands.
			}
			return one(byKey(purpose))
		}
		if !whole {
			return one(byKey("signature"))
		}
		return nil
	case class == "com.auth0.jwt.JWT.create": // JWT.create().withIssuer("a").sign(Algorithm.RSA256(a, b))
		chain, _ := s.laterCalls(call)
		for _, later := range chain {
			if given := s.callArguments(later.arguments, false); later.name == "sign" && len(given) != 0 && !given[0].plain {
				return nil // The call inside says the method.
			}
		}
		return one(byKey("signature"))
	case class == jjwt+"security.Keys.keyPairFor": // Keys.keyPairFor(SignatureAlgorithm.ES256)
		switch first.text {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
			return one(makes("RSA"))
		case "ES256", "ES384", "ES512":
			return one(makes("ECC").curved(map[string]string{"256": "p-256", "384": "p-384", "512": "p-521"}[first.text[2:]]))
		}
		return one(chosen("key_generation"))
	case class == jose4j+"jwk.RsaJwkGenerator.generateJwk":
		return one(makes("RSA").sizedAs(keySize(first.text)))
	case class == jose4j+"jwk.EcJwkGenerator.generateJwk":
		rule := makes("ECC")
		if found := jose4jCurve.FindStringSubmatch(first.text); found != nil {
			rule = rule.curved("p-" + found[1])
		}
		return one(rule)
	case class == jose4j+"jwk.OkpJwkGenerator.generateJwk":
		switch strings.ToUpper(strings.TrimPrefix(first.text, "SUBTYPE_")) {
		case "ED25519":
			return one(makes("Ed25519"))
		case "X25519":
			return one(makes("X25519"))
		}
		return one(makes("ECC"))
	case class == password4j+"Password.hash", class == password4j+"Password.check":
		chain, _ := s.laterCalls(call)
		for _, later := range chain {
			if method, found := strings.CutPrefix(strings.TrimPrefix(later.name, "with"), "Compressed"); found || later.name != method {
				if rule, known := javaStatic[password4j+method+"Function.getInstance"]; known {
					return one(rule)
				}
			}
		}
		return one(chosen("key_derivation"))

	case class == tinkJava+"subtle.PrfHmacJce":
		if text, plain := s.javaText(first); plain {
			if rules := followedRules("javax.crypto.Mac", text); len(rules) != 0 && rules[0].listed() {
				return rules
			}
		}
		return one(listed("HMAC", "mac"))
	case strings.HasPrefix(class, tinkJava+"subtle.EllipticCurves."):
		rule := atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)
		if name == "generateKeyPair" {
			rule = makes("ECC")
		}
		if found := tinkCurveName.FindStringSubmatch(first.text); found != nil {
			rule = rule.curved("p-" + found[1])
		}
		return one(rule)
	case class == tinkJava+"KeysetHandle.generateNew":
		if first.plain && !first.dotted {
			return one(chosen("key_generation")) // Any other is found where the kind of key stands.
		}
		return nil

	case class == mina+"common.config.keys.KeyUtils.generateKeyPair": // KeyUtils.generateKeyPair(KeyPairProvider.SSH_RSA, 2048)
		kind, known := minaKeys[first.text]
		if !known {
			return one(chosen("key_generation"))
		}
		rule := makes(kind.algorithm)
		if rule.parameter, rule.bits = kind.parameter, kind.bits; kind.algorithm == "RSA" || kind.algorithm == "DSA" {
			rule.bits = keySize(argument(1).text)
		}
		return one(rule)
	case strings.HasPrefix(class, minaSecurity+"."):
		owner := minaMethods[name]
		text, plain := s.javaText(first)
		open := sourceRule{}
		if open = javaNamed[owner]; open.reason == "" {
			open = chosen(map[string]string{"java.security.Signature": "signature", "javax.crypto.KeyAgreement": "key_establishment"}[owner])
			if open.purpose == "" {
				open.purpose = "key_generation"
			}
		}
		if !plain || owner == javaCertificates {
			return one(open)
		}
		return orOtherName(followedRules(owner, text), open.purpose)
	case class == "okhttp3.tls.HeldCertificate.Builder": // It makes a key, unless it is given one.
		rule, whole := makes("ECC").curved("p-256"), false
		chain, _ := s.laterCalls(call)
		for _, later := range chain {
			switch later.name {
			case "rsa2048":
				rule = makes("RSA").sizedAs(2048)
			case "ecdsa256":
				rule = makes("ECC").curved("p-256")
			case "keyPair":
				return one(byKey("signature"))
			case "build":
				whole = true
			}
		}
		if !whole {
			return one(chosen("key_generation")) // The rest can stand in other lines.
		}
		return one(rule)
	case class == "org.abstractj.kalium.keys.SigningKey":
		if len(arguments) == 0 {
			return one(makes("Ed25519"))
		}
		return one(atRisk("Ed25519", "", "signature", classicalSignature).loading())
	case class == "org.abstractj.kalium.keys.KeyPair":
		if len(arguments) == 0 {
			return one(makes("X25519"))
		}
		return one(atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	case strings.HasPrefix(class, "org.bitcoinj.") && name == "ECKey": // new ECKey() makes a key, and so does new ECKey(random).
		if len(arguments) == 0 || len(arguments) == 1 && (strings.Contains(strings.ToLower(first.text), "random") || s.takesRandom(call)) {
			return one(onCurve("secp256k1", "key_generation", jsKeyGeneration))
		}
		return one(onCurve("secp256k1", engine.KeyLoading, classicalKeyLoaded))
	case strings.HasPrefix(class, ktor):
		return s.ktorObject(name, arguments, argument)
	}
	return nil
}

// bouncyJavaObject does the same for Bouncy Castle.
func (s *boundSource) bouncyJavaObject(class string, call sourceCall, arguments []sourceArgument, argument func(int) sourceArgument) []sourceRule {
	one := func(rule sourceRule) []sourceRule { return []sourceRule{rule} }
	first := argument(0)
	name := class[strings.LastIndexByte(class, '.')+1:]
	switch name {
	case "getParameterSpec", "getByName", "ECNamedCurveGenParameterSpec":
		text, plain := s.javaText(first)
		if !plain {
			text = ""
		}
		return one(curveNamed(namedCurve(strings.ToLower(text))))
	case "RSAKeyGenerationParameters": // new RSAKeyGenerationParameters(exponent, random, 2048, 80)
		rule := onlyNamed("RSA", "")
		return one(rule.sizedAs(keySize(argument(2).text)))
	case "JcaSimpleSignerInfoGeneratorBuilder": // new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", key, certificate)
		chain, _ := s.laterCalls(call)
		for _, later := range chain {
			if given := s.callArguments(later.arguments, true); later.name == "build" && len(given) != 0 {
				if _, plain := s.javaText(given[0]); plain {
					return s.javaRules("java.security.Signature.getInstance", given)
				}
			}
		}
		return one(byKey("signature"))
	case "JceCMSContentEncryptorBuilder", "BcCMSContentEncryptorBuilder":
		if found := messageCiphers.FindStringSubmatch(first.text); found != nil {
			switch {
			case found[3] != "":
				return one(weakCipher("3DES").in("cbc"))
			case found[4] != "":
				return one(weakCipher("DES").in("cbc"))
			}
			return one(listed("AES", "encryption").in(strings.ToLower(found[2])).sizedAs(keySize(found[1])))
		}
		return one(chosen("encryption"))
	case "JcePEMEncryptorBuilder", "JcePGPDataEncryptorBuilder", "BcPGPDataEncryptorBuilder": // "AES-256-CBC" or PGPEncryptedData.AES_256
		if text := strings.ReplaceAll(first.text, "_", "-"); first.quoted || first.dotted {
			if text == "TRIPLE-DES" {
				return one(weakCipher("3DES"))
			}
			if rules := cipherShown(strings.ToUpper(text)); len(rules) != 0 {
				return rules
			}
		}
		return one(chosen("encryption"))
	case "PGPKeyPair", "JcaPGPKeyPair", "BcPGPKeyPair":
		for i := range min(2, len(arguments)) { // Later versions have the version of the key first.
			if rule, known := pgpKeys[argument(i).text]; known && argument(i).dotted {
				if rule.algorithm == "RSA" {
					return one(rule.loaded())
				}
				if rule.purpose == "signature" {
					return one(rule.loading())
				}
				rule.purpose, rule.reason = engine.KeyLoading, classicalKeyLoaded
				return one(rule)
			}
		}
		return one(byKey(engine.KeyLoading))
	case "JcaPGPContentSignerBuilder", "BcPGPContentSignerBuilder": // (PGPPublicKey.RSA_GENERAL, HashAlgorithmTags.SHA256)
		rules := one(byKey("signature"))
		if rule, known := pgpKeys[first.text]; known && first.dotted && rule.purpose == "signature" {
			rules = one(rule)
		}
		if old := map[string]string{"SHA1": "SHA-1", "MD5": "MD5"}[argument(1).text]; old != "" && argument(1).dotted {
			rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
		return rules
	}
	// The new methods: new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768)
	for start, algorithm := range map[string]string{"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"} {
		if !strings.HasPrefix(name, start) {
			continue
		}
		rule, _ := postQuantumMethod(algorithm)
		for i := range min(2, len(arguments)) {
			if exact, known := postQuantumMethod(argument(i).text); known && argument(i).dotted {
				rule = exact
			}
		}
		if strings.HasSuffix(name, "KeyGenerationParameters") {
			return one(rule.making())
		}
		return one(rule.loading())
	}
	return nil
}

// ktorObject does the same for Ktor.
func (s *boundSource) ktorObject(name string, arguments []sourceArgument, argument func(int) sourceArgument) []sourceRule {
	switch name {
	case "Digest", "getDigestFunction":
		value, _ := labelled(arguments, map[string]string{"Digest": "name", "getDigestFunction": "algorithm"}[name], 0)
		text, plain := s.javaText(value)
		if !plain {
			return []sourceRule{chosen("hash")}
		}
		return orOtherName(hashNamed(strings.ToUpper(text)), "hash")
	case "generateCertificate": // It takes "SHA1withRSA" when nothing is said.
		if value, given := labelled(arguments, "algorithm", 1); given {
			if text, plain := s.javaText(value); plain && strings.Contains(strings.ToUpper(text), "WITH") {
				if rules := s.javaRules("java.security.Signature.getInstance", []sourceArgument{value}); len(rules) != 0 {
					rules[0].purpose, rules[0].reason = "key_generation", jsKeyGeneration
					return rules[:1]
				}
			}
			return []sourceRule{chosen("key_generation")}
		}
		return []sourceRule{atRisk("RSA", "", "key_generation", jsKeyGeneration)}
	case "SessionTransportTransformerMessageAuthentication":
		value, given := labelled(arguments, "algorithm", 1)
		if !given {
			return macWith("sha256")
		}
		if text, plain := s.javaText(value); plain {
			return orOtherName(followedRules("javax.crypto.Mac", text), "mac")
		}
		return []sourceRule{listed("HMAC", "mac")}
	case "SessionTransportTransformerEncrypt":
		return []sourceRule{listed("AES", "encryption"), listed("HMAC", "mac")}
	}
	return nil
}

// javaFunction says if a name without a class before it is a call of a library,
// after import static com.google.common.hash.Hashing.sha256 or, in Kotlin,
// import io.ktor.util.sha1. Both can also end in a star.
func (s *boundSource) javaFunction(name string) bool {
	for _, path := range s.names[name] {
		if _, known := javaStatic[path]; known {
			return true
		}
	}
	return slices.ContainsFunc(s.wildcards, func(place string) bool {
		if !javaStaticClasses[place] {
			return false
		}
		_, known := javaStatic[place+"."+name]
		return known
	})
}

// signedXML reads a method of Apache Santuario: XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256
// or its address in quotes. An old hash in it is a finding of its own.
func signedXML(given sourceArgument) []sourceRule {
	name, found := strings.CutPrefix(given.text, "ALGO_ID_")
	if given.quoted {
		_, name, found = strings.Cut(strings.ToUpper(strings.ReplaceAll(given.text, "-", "_")), "#")
	}
	if !found || !given.plain {
		return nil
	}
	if hash, shared := strings.CutPrefix(strings.TrimPrefix(name, "MAC_"), "HMAC_"); shared {
		return macWith(strings.TrimPrefix(hash, "NOT_RECOMMENDED_"))
	}
	name = strings.TrimPrefix(name, "SIGNATURE_")
	name = strings.TrimPrefix(name, "NOT_RECOMMENDED_")
	var rule sourceRule
	switch {
	case strings.Contains(name, "RSA") && strings.HasSuffix(name, "_MGF1"), name == "RSA_PSS":
		rule = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS)
	case strings.HasPrefix(name, "RSA_"):
		rule = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1)
	case strings.HasPrefix(name, "DSA"):
		rule = atRisk("DSA", "", "signature", classicalSignature)
	case strings.HasPrefix(name, "ECDSA_"):
		rule = atRisk("ECC", "", "signature", classicalSignature)
	case name == "EDDSA_ED25519":
		rule = atRisk("Ed25519", "", "signature", classicalSignature)
	case name == "EDDSA_ED448":
		rule = atRisk("ECC", "ed448", "signature", classicalSignature)
	default:
		return nil
	}
	rules := []sourceRule{rule}
	for _, part := range strings.Split(name, "_") {
		if old := oldHash(part); old != "" {
			return append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
	}
	if name == "DSA" { // Its name stands for the one with SHA-1.
		rules = append(rules, atRisk("SHA-1", "", "signature", jsLegacyHash))
	}
	return rules
}

// lockedXML reads the ciphers of the same library, such as XMLCipher.AES_256_GCM.
func lockedXML(given sourceArgument) sourceRule {
	name := given.text
	if !given.plain || given.quoted {
		return chosen("encryption")
	}
	switch {
	case name == "RSA_v1dot5":
		return atRisk("RSA", "", "encryption", classicalEncryption).padded(paddingPKCS1)
	case strings.HasPrefix(name, "RSA_OAEP"):
		return atRisk("RSA", "", "encryption", classicalEncryption).padded(paddingOAEP)
	case strings.HasPrefix(name, "TRIPLEDES"):
		return weakCipher("3DES")
	case strings.HasPrefix(name, "AES_"):
		rule := listed("AES", "encryption").sizedAs(keySize(strings.TrimPrefix(name, "AES_")[:min(3, len(name)-4)]))
		switch {
		case strings.HasSuffix(name, "_GCM"):
			return rule.in("gcm")
		case !strings.HasSuffix(name, "KeyWrap"):
			return rule.in("cbc")
		}
		rule.purpose = "key_wrap" // AES_256_KeyWrap
		return rule
	}
	return chosen("encryption")
}
