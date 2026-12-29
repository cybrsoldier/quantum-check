// SPDX-License-Identifier: Apache-2.0

package code

import (
	"go/ast"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// goPaths gives the path of a module with each of its versions, as in
// example.com/jwt, example.com/jwt/v2 and example.com/jwt/v3.
func goPaths(module, folder string, versions ...string) []string {
	paths := []string{module + folder}
	for _, version := range versions {
		paths = append(paths, module+"/"+version+folder)
	}
	return paths
}

var (
	goJOSE  = append(goPaths("github.com/go-jose/go-jose", "", "v3", "v4"), "gopkg.in/square/go-jose.v2", "gopkg.in/go-jose/go-jose.v2")
	goJWT   = append(goPaths("github.com/golang-jwt/jwt", "", "v4", "v5"), "github.com/dgrijalva/jwt-go")
	goTink  = []string{"github.com/google/tink/go/", "github.com/tink-crypto/tink-go/", "github.com/tink-crypto/tink-go/v2/"}
	goOIDC  = []string{"github.com/coreos/go-oidc", "github.com/coreos/go-oidc/v3/oidc"}
	goEcho  = goPaths("github.com/labstack/echo", "", "v4")
	goFiber = goPaths("github.com/gofiber/fiber", "", "v2", "v3")
)

// goTinkTemplates are the functions of Tink whose name says which kind of key
// they stand for, by their package.
var goTinkTemplates = map[string]string{
	"signature": "ECDSAP256KeyTemplate ECDSAP256KeyWithoutPrefixTemplate ECDSAP256RawKeyTemplate ECDSAP384KeyTemplate ECDSAP384KeyWithoutPrefixTemplate " +
		"ECDSAP384SHA384KeyTemplate ECDSAP384SHA384KeyWithoutPrefixTemplate ECDSAP384SHA512KeyTemplate ECDSAP521KeyTemplate ECDSAP521KeyWithoutPrefixTemplate " +
		"ED25519KeyTemplate ED25519KeyWithoutPrefixTemplate RSA_SSA_PKCS1_3072_SHA256_F4_Key_Template RSA_SSA_PKCS1_3072_SHA256_F4_RAW_Key_Template " +
		"RSA_SSA_PKCS1_4096_SHA512_F4_Key_Template RSA_SSA_PKCS1_4096_SHA512_F4_RAW_Key_Template RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template " +
		"RSA_SSA_PSS_3072_SHA256_32_F4_Raw_Key_Template RSA_SSA_PSS_4096_SHA512_64_F4_Key_Template RSA_SSA_PSS_4096_SHA512_64_F4_Raw_Key_Template",
	"aead": "AES128GCMKeyTemplate AES256GCMKeyTemplate AES128GCMNoPrefixKeyTemplate AES256GCMNoPrefixKeyTemplate AES128GCMSIVKeyTemplate AES256GCMSIVKeyTemplate " +
		"AES256GCMSIVNoPrefixKeyTemplate AES128CTRHMACSHA256KeyTemplate AES256CTRHMACSHA256KeyTemplate ChaCha20Poly1305KeyTemplate XChaCha20Poly1305KeyTemplate " +
		"XAES256GCM160BitNonceKeyTemplate XAES256GCM192BitNonceKeyTemplate",
	"mac": "AESCMACTag128KeyTemplate HMACSHA256Tag128KeyTemplate HMACSHA256Tag256KeyTemplate HMACSHA512Tag256KeyTemplate HMACSHA512Tag512KeyTemplate",
	"prf": "HKDFSHA256PRFKeyTemplate HMACSHA256PRFKeyTemplate HMACSHA512PRFKeyTemplate AESCMACPRFKeyTemplate",
	"jwt": "ES256Template ES384Template ES512Template HS256Template HS384Template HS512Template RawES256Template RawES384Template RawES512Template " +
		"RawHS256Template RawHS384Template RawHS512Template PS256_2048_F4_Key_Template PS256_3072_F4_Key_Template PS384_3072_F4_Key_Template " +
		"PS512_4096_F4_Key_Template RS256_2048_F4_Key_Template RS256_3072_F4_Key_Template RS384_3072_F4_Key_Template RS512_4096_F4_Key_Template",
}

// goWhole has the rest of the standard library and of well known modules, so
// that each is known as a whole. Names of the
// standard library, x/crypto and modules at hand were read in their source,
// 28 December 2026. Those of the other modules were not.
func goWhole(add func(path, names string, rule sourceRule)) {
	const x = "golang.org/x/crypto/"
	reads, signs, hides, makes := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption"), chosen("key_generation")
	rsaKey, rsaRead := atRisk("RSA", "", "key_generation", jsKeyGeneration), atRisk("RSA", "", "", "").loaded()
	ecRead := atRisk("ECC", "", "", "").loaded()
	edKey, edRead, edSigns := atRisk("Ed25519", "", "key_generation", jsKeyGeneration), atRisk("Ed25519", "", "", "").loaded(), atRisk("Ed25519", "", "signature", classicalSignature)
	bitcoin, p256 := makesOn("secp256k1"), makesOn("p-256")
	ssh := listed("SSH", "key_establishment")

	// The standard library.
	add("net/http", "ListenAndServeTLS ServeTLS", connectsTLS)
	add("net/http/httptest", "NewTLSServer", connectsTLS)
	add("crypto/x509", "ParseCRL ParseDERCRL", readsRevoked)
	for _, name := range []string{"LoadX509KeyPair", "X509KeyPair"} {
		goAlso["crypto/tls."+name] = []sourceRule{reads}
	}
	for _, path := range []string{"crypto/hpke", "filippo.io/hpke"} {
		add(path, "NewDHKEMPrivateKey NewDHKEMPublicKey", atRisk("ECC", "", engine.KeyLoading, classicalAgreement))
		add(path, "NewMLKEMPrivateKey NewMLKEMPublicKey NewHybridPrivateKey NewHybridPublicKey", newMethod("ML-KEM", "", engine.KeyLoading))
		add(path, "NewAEAD", chosen("encryption"))
		add(path, "NewKDF", chosen("key_derivation"))
		add(path, "SHAKE128", listed("SHAKE128", "key_derivation"))
		add(path, "SHAKE256", listed("SHAKE256", "key_derivation"))
	}

	// The rest of golang.org/x/crypto.
	add(x+"ssh", "NewClient", ssh)
	add(x+"ssh", "ParseDSAPrivateKey", atRisk("DSA", "", "", "").loaded())
	add(x+"ssh", "FingerprintSHA256", listed("SHA-256", "hash"))
	add(x+"ssh", "FingerprintLegacyMD5", hashRule("MD5"))
	add(x+"ssh", "GenerateCompositeKey", newMethod("ML-DSA", "44", "signature").making()) // Together with Ed25519.
	add(x+"ssh", "NewCompositePrivateKey", newMethod("ML-DSA", "44", "signature").loading())
	add(x+"ssh", "MarshalPrivateKeyWithPassphrase", listed("AES", "encryption").sizedAs(256).in("ctr"))
	add(x+"ssh/agent", "NewClient NewKeyring", signs)
	add(x+"ssh/knownhosts", "HashHostname", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add(x+"acme/autocert", "NewListener", connectsTLS)
	add(x+"acme", "JWKThumbprint", listed("SHA-256", "hash"))
	add(x+"pkcs12", "Decode ToPEM", reads)
	add(x+"ocsp", "ParseResponse ParseResponseForCert CreateResponse", signs)
	add(x+"xts", "NewCipher", listed("AES", "encryption").as("XTS")) // The block cipher comes first, see goBlockCipher.
	add(x+"bn256", "Pair Miller RandomG1 RandomG2", usedOn("BN256"))
	add(x+"nacl/auth", "Sum Verify", listed("HMAC-SHA-512", "mac"))
	add(x+"nacl/box", "SealAfterPrecomputation OpenAfterPrecomputation", listed("XSalsa20-Poly1305", "encryption"))
	add(x+"salsa20/salsa", "XORKeyStream", listed("Salsa20", "encryption"))
	add(x+"curve25519/ristretto255", "NewElement NewIdentityElement NewGeneratorElement", usedOn(curveRistretto))
	for _, path := range []string{x + "openpgp", "github.com/ProtonMail/go-crypto/openpgp", "github.com/ProtonMail/go-crypto/openpgp/v2"} {
		packet := strings.TrimSuffix(path, "/v2") + "/packet"
		add(packet, "NewRSAPrivateKey NewRSAPublicKey", rsaRead)
		add(packet, "NewDSAPrivateKey NewDSAPublicKey", atRisk("DSA", "", "", "").loaded())
		add(packet, "NewECDSAPrivateKey NewECDSAPublicKey", ecRead)
		add(packet, "NewEdDSAPrivateKey NewEdDSAPublicKey", edRead)
		add(packet, "NewSignerPrivateKey", reads)
		add(strings.TrimSuffix(path, "/v2")+"/clearsign", "Encode EncodeMulti", signs)
	}
	const openpgp = "github.com/ProtonMail/go-crypto/openpgp/v2"
	add(openpgp, "NewEntity", makes)
	add(openpgp, "ReadArmoredKeyRing ReadKeyRing ReadEntity", reads)
	add(openpgp, "Sign DetachSign ArmoredDetachSign CheckDetachedSignature CheckArmoredDetachedSignature VerifyDetachedSignature VerifyArmoredDetachedSignature", signs)
	add(openpgp, "Encrypt ReadMessage", hides)
	add(openpgp, "SymmetricallyEncrypt", chosen("encryption"))
	const proton = "github.com/ProtonMail/gopenpgp/v2/"
	add(proton+"crypto", "GenerateKey", makes)
	add(proton+"crypto", "GenerateRSAKeyWithPrimes", rsaKey)
	add(proton+"crypto", "NewKey NewKeyFromArmored NewKeyFromArmoredReader NewKeyFromReader NewKeyFromEntity NewKeyRing NewKeyRingFromBinary", reads)
	add(proton+"crypto", "EncryptMessageWithPassword DecryptMessageWithPassword EncryptSessionKeyWithPassword DecryptSessionKeyWithPassword", chosen("encryption"))
	add(proton+"helper", "GenerateKey", makes)
	add(proton+"helper", "EncryptMessageArmored DecryptMessageArmored EncryptBinaryMessageArmored DecryptBinaryMessageArmored EncryptSignMessageArmored "+
		"DecryptVerifyMessageArmored EncryptSignArmoredDetached DecryptVerifyArmoredDetached EncryptSignBinaryDetached DecryptVerifyBinaryDetached "+
		"EncryptAttachmentWithKey DecryptAttachmentWithKey EncryptSessionKey DecryptSessionKey", hides)
	add(proton+"helper", "EncryptMessageWithPassword DecryptMessageWithPassword", chosen("encryption"))
	add(proton+"helper", "SignCleartextMessage SignCleartextMessageArmored VerifyCleartextMessage VerifyCleartextMessageArmored", signs)

	// Login tokens.
	for _, path := range goJWT {
		add(path, "NewParser", signs)
	}
	for _, path := range goJOSE {
		add(path, "NewMultiSigner ParseSigned ParseSignedCompact ParseSignedJSON ParseDetached", signs)
		add(path, "NewMultiEncrypter ParseEncrypted ParseEncryptedCompact ParseEncryptedJSON", hides)
		add(path+"/jwt", "Signed ParseSigned ParseSignedCompact", signs)
		add(path+"/jwt", "Encrypted ParseEncrypted SignedAndEncrypted ParseSignedAndEncrypted", hides)
		add(path+"/cryptosigner", "Opaque", signs)
		add(path+"/cipher", "DeriveECDHES", agreesOn(""))
		add(path+"/cipher", "KeyWrap KeyUnwrap", listed("AES", "key_wrap"))
		add(path+"/cipher", "NewCBCHMAC", listed("AES", "encryption").in("cbc"))
		add(path+"/cipher", "NewConcatKDF", listed("Concat KDF", "key_derivation"))
	}
	for _, path := range goPaths("github.com/lestrrat-go/jwx", "", "v2", "v3") {
		add(path+"/jwt", "Sign Parse ParseString ParseReader ParseRequest ParseHeader ParseForm ParseCookie NewSerializer", signs)
		add(path+"/jws", "Sign Verify NewSigner NewVerifier", signs)
		add(path+"/jwe", "Encrypt EncryptStatic Decrypt", hides)
		add(path+"/jwk", "New FromRaw Import Parse ParseKey ParseString ParseReader ReadFile Fetch", reads)
	}
	for _, path := range goPaths("github.com/cristalhq/jwt", "", "v3", "v4", "v5") {
		add(path, "NewSignerHS NewVerifierHS", listed("HMAC", "mac"))
		add(path, "NewSignerRS NewVerifierRS", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1))
		add(path, "NewSignerPS NewVerifierPS", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS))
		add(path, "NewSignerES NewVerifierES", signsOn(""))
		add(path, "NewSignerEdDSA NewVerifierEdDSA", edSigns)
	}
	for _, path := range goOIDC {
		add(path, "NewVerifier NewRemoteKeySet", signs)
	}
	add("github.com/russellhaering/goxmldsig", "NewDefaultSigningContext", atRisk("RSA", "", "signature", jsRSASignature)) // Its keys are of no other kind.
	add("github.com/russellhaering/goxmldsig", "NewSigningContext NewDefaultValidationContext", signs)
	add("github.com/russellhaering/goxmldsig", "RandomKeyStoreForTest", rsaKey)
	add("github.com/crewjam/saml/samlsp", "New", signs)
	add("github.com/crewjam/saml/samlsp", "ParseSignedMetadata FetchSignedMetadata ParseSignedMetadataByEntityID FetchSignedMetadataByEntityID", signs)
	for _, path := range []string{"github.com/go-webauthn/webauthn/", "github.com/duo-labs/webauthn/"} {
		add(path+"webauthn", "New", signs)
		add(path+"protocol/webauthncose", "ParsePublicKey", reads)
		add(path+"protocol/webauthncose", "VerifySignature", signs)
	}

	// Connections.
	add("google.golang.org/grpc/credentials", "NewTLS NewClientTLSFromCert NewClientTLSFromFile NewServerTLSFromCert NewServerTLSFromFile", connectsTLS)
	add("google.golang.org/grpc/security/advancedtls", "NewClientCreds NewServerCreds", connectsTLS)
	add("google.golang.org/grpc/credentials/tls/certprovider/pemfile", "NewProvider", reads)
	add("github.com/caddyserver/certmagic", "HTTPS Listen TLS", connectsTLS)
	add("github.com/caddyserver/certmagic", "PEMDecodePrivateKey", reads)
	add("github.com/valyala/fasthttp", "ListenAndServeTLS ListenAndServeTLSEmbed ServeTLS ServeTLSEmbed", connectsTLS)
	add("github.com/go-sql-driver/mysql", "RegisterTLSConfig", connectsTLS)
	add("github.com/gliderlabs/ssh", "HostKeyFile HostKeyPEM", reads)
	add("github.com/melbahja/goph", "New NewConn NewUnknown", ssh)
	add("github.com/melbahja/goph", "Key RawKey", reads)
	add("github.com/spacemonkeygo/openssl", "GenerateRSAKey GenerateRSAKeyWithExponent", rsaKey)
	add("github.com/spacemonkeygo/openssl", "GenerateECKey", makesOn(""))
	add("github.com/spacemonkeygo/openssl", "LoadPrivateKeyFromPEM LoadPublicKeyFromPEM LoadCertificateFromPEM", reads)
	add("github.com/spacemonkeygo/openssl", "Dial Listen NewListener Client Server ListenAndServeTLS NewCtx NewCtxFromFiles", connectsTLS)

	// Keys and certificates in files.
	for _, path := range goPaths("github.com/go-acme/lego", "/certcrypto", "v3", "v4", "v5") {
		add(path, "GeneratePrivateKey", makes.wrapping())
		add(path, "GenerateCSR CreateCSR", signs)
		add(path, "ParsePEMPrivateKey ParsePEMBundle ParsePEMCertificate", reads)
	}
	add("software.sslmate.com/src/go-pkcs12", "Decode DecodeChain DecodeTrustStore ToPEM", reads)
	add("software.sslmate.com/src/go-pkcs12", "Encode EncodeTrustStore", chosen("encryption"))
	add("github.com/youmark/pkcs8", "ParsePrivateKey ParsePKCS8PrivateKey", reads)
	add("github.com/youmark/pkcs8", "ParsePKCS8PrivateKeyRSA", rsaRead)
	add("github.com/youmark/pkcs8", "ParsePKCS8PrivateKeyECDSA", ecRead)
	add("go.step.sm/crypto/keyutil", "GenerateDefaultKey GenerateDefaultKeyPair GenerateDefaultSigner", p256)
	add("go.step.sm/crypto/keyutil", "GenerateKey GenerateKeyPair GenerateSigner", makes)
	add("go.step.sm/crypto/pemutil", "Read ReadCertificate ReadCertificateBundle ReadCertificateRequest Parse ParseKey ParseDER ParseCertificate "+
		"ParseCertificateBundle ParseCertificateRequest ParseCosignPrivateKey ParseOpenSSHPrivateKey ParseSSH", reads)
	add("github.com/cloudflare/cfssl/helpers", "ParsePrivateKeyPEM ParsePrivateKeyPEMWithPassword ParseCertificatePEM ParseCertificatesPEM ParseCertificatesDER "+
		"ParseSelfSignedCertificatePEM ParseCSR ParseCSRPEM LoadClientCertificate LoadPEMCertPool", reads)
	add("github.com/cloudflare/cfssl/csr", "ParseRequest", makes)
	add("github.com/cloudflare/cfssl/initca", "New", makes)
	add("github.com/cloudflare/cfssl/signer/local", "NewSigner NewSignerFromFile", signs)
	add("k8s.io/client-go/util/cert", "GenerateSelfSignedCertKey GenerateSelfSignedCertKeyWithFixtures", rsaKey.sizedAs(2048))
	add("k8s.io/client-go/util/cert", "NewSelfSignedCACert MakeCSR MakeCSRFromTemplate", signs)
	add("k8s.io/client-go/util/cert", "CertsFromFile ParseCertsPEM NewPool NewPoolFromBytes", reads)
	add("k8s.io/client-go/util/keyutil", "MakeEllipticPrivateKeyPEM", p256)
	add("k8s.io/client-go/util/keyutil", "LoadOrGenerateKeyFile PrivateKeyFromFile ParsePrivateKeyPEM PublicKeysFromFile ParsePublicKeysPEM", reads)

	// Tink.
	for _, path := range goTink {
		add(path+"keyset", "NewHandle", makes.wrapping())
		add(path+"keyset", "Read ReadWithAssociatedData ReadWithNoSecrets NewHandleWithNoSecrets", reads)
		add(path+"insecurecleartextkeyset", "Read", reads)
		add(path+"aead", "New NewWithConfig NewKMSEnvelopeAEAD NewKMSEnvelopeAEAD2", chosen("encryption"))
		add(path+"streamingaead", "New", chosen("encryption"))
		add(path+"daead", "New NewWithConfig AESSIVKeyTemplate", listed("AES", "encryption").as("SIV"))
		add(path+"mac", "New NewWithConfig", chosen("mac"))
		add(path+"prf", "NewPRFSet", chosen("mac"))
		add(path+"signature", "NewSigner NewVerifier NewSignerWithConfig NewVerifierWithConfig", signs)
		add(path+"jwt", "NewSigner NewVerifier NewSignerWithConfig NewVerifierWithConfig", signs)
		add(path+"jwt", "NewMAC NewMACWithConfig", listed("HMAC", "mac"))
		add(path+"hybrid", "NewHybridEncrypt NewHybridDecrypt NewHybridEncryptWithConfig NewHybridDecryptWithConfig", hides)
		add(path+"hybrid", "ECIESHKDFAES128GCMKeyTemplate ECIESHKDFAES128CTRHMACSHA256KeyTemplate", p256)
		for folder, names := range goTinkTemplates {
			for _, name := range strings.Fields(names) {
				if rule, known := tinkRule(name); known {
					add(path+folder, name, rule)
				}
			}
		}
		for _, cipher := range []string{"AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305"} {
			for _, end := range []string{"_Key_Template", "_Raw_Key_Template"} {
				add(path+"hybrid", "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_"+cipher+end, atRisk("X25519", "", "key_generation", jsKeyGeneration))
				add(path+"hybrid", "DHKEM_P256_HKDF_SHA256_HKDF_SHA256_"+cipher+end, p256)
			}
		}
	}

	// Signatures and keys on one curve.
	const nkeys = "github.com/nats-io/nkeys"
	add(nkeys, "CreateUser CreateAccount CreateServer CreateCluster CreateOperator CreatePair", edKey)
	add(nkeys, "FromPublicKey FromRawSeed ParseDecoratedNKey ParseDecoratedUserNKey", edRead)
	add(nkeys, "FromSeed", reads) // The seed says if it is for signatures or for encryption.
	add(nkeys, "CreateCurveKeys", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add(nkeys, "FromCurveSeed", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	add("aead.dev/minisign", "GenerateKey", edKey)
	add("aead.dev/minisign", "PrivateKeyFromFile PublicKeyFromFile", reads)
	add("aead.dev/minisign", "Sign SignWithComments Verify", signs)
	add("github.com/jedisct1/go-minisign", "NewPublicKey NewPublicKeyFromFile DecodePublicKey", edRead)
	add("filippo.io/age/agessh", "NewRSAIdentity NewRSARecipient", rsaRead)
	add("filippo.io/age/agessh", "NewEd25519Identity NewEd25519Recipient", edRead)
	add("filippo.io/age/agessh", "ParseIdentity ParseRecipient NewEncryptedSSHIdentity", reads)
	add("filippo.io/edwards25519", "NewScalar", usedOn(curveEdwards))
	const btcec = "github.com/btcsuite/btcd/btcec"
	add(btcec, "NewPrivateKey", bitcoin)
	add(btcec, "PrivKeyFromBytes ParsePubKey", loadsOn("secp256k1"))
	add(btcec, "SignCompact RecoverCompact", signsOn("secp256k1"))
	add(btcec, "GenerateSharedSecret Encrypt Decrypt", agreesOn("secp256k1"))
	for _, path := range []string{"github.com/decred/dcrd/dcrec/secp256k1", "github.com/decred/dcrd/dcrec/secp256k1/v2", "github.com/decred/dcrd/dcrec/secp256k1/v3"} {
		add(path, "GeneratePrivateKey", bitcoin)
		add(path, "PrivKeyFromBytes ParsePubKey", loadsOn("secp256k1"))
		add(path, "GenerateSharedSecret", agreesOn("secp256k1"))
	}
	add("github.com/decred/dcrd/dcrec/secp256k1/v4/schnorr", "Sign", signsOn("secp256k1"))
	add("github.com/decred/dcrd/dcrec/secp256k1/v4/schnorr", "ParsePubKey", loadsOn("secp256k1"))
	add("github.com/btcsuite/btcd/btcec/v2/schnorr", "ParsePubKey", loadsOn("secp256k1"))
	const ethereum = "github.com/ethereum/go-ethereum/"
	add(ethereum+"crypto/ecies", "GenerateKey", makesOn(""))
	add(ethereum+"crypto/ecies", "Encrypt", agreesOn(""))
	add(ethereum+"crypto/ecies", "ImportECDSA ImportECDSAPublic", ecRead)
	add(ethereum+"accounts/keystore", "DecryptKey", loadsOn("secp256k1"))
	add(ethereum+"crypto/secp256k1", "Sign RecoverPubkey VerifySignature", signsOn("secp256k1"))
	for _, path := range []string{"github.com/libp2p/go-libp2p/core/crypto", "github.com/libp2p/go-libp2p-core/crypto"} {
		add(path, "GenerateEd25519Key", edKey)
		add(path, "GenerateRSAKeyPair", rsaKey)
		add(path, "GenerateSecp256k1Key", bitcoin)
		add(path, "GenerateECDSAKeyPair", p256)
		add(path, "GenerateKeyPair GenerateKeyPairWithReader", makes)
		add(path, "UnmarshalPrivateKey UnmarshalPublicKey", reads)
	}
	for _, path := range []string{"github.com/cosmos/cosmos-sdk/crypto/keys/", "github.com/cometbft/cometbft/crypto/", "github.com/tendermint/tendermint/crypto/"} {
		add(path+"ed25519", "GenPrivKey GenPrivKeyFromSecret", edKey)
		add(path+"secp256k1", "GenPrivKey", bitcoin)
	}
	sm2 := func(purpose, reason string) sourceRule { return atRisk("ECC", "SM2", purpose, reason).sizedAs(256) }
	for _, path := range []string{"github.com/tjfoc/gmsm/", "github.com/emmansun/gmsm/"} {
		add(path+"sm2", "GenerateKey", sm2("key_generation", jsKeyGeneration))
		add(path+"sm2", "Encrypt Decrypt EncryptAsn1 DecryptAsn1 EncryptASN1", sm2("encryption", classicalEncryption))
		add(path+"sm2", "SignASN1 VerifyASN1 Sm2Sign Sm2Verify", sm2("signature", classicalSignature))
		add(path+"sm3", "New Sm3Sum Sum", listed("SM3", "hash"))
		add(path+"sm4", "NewCipher Sm4Cbc Sm4Ecb Sm4CFB Sm4OFB", listed("SM4", "encryption"))
	}
	add("github.com/flynn/noise", "NewHandshakeState", chosen("key_establishment"))

	// The rest.
	add("github.com/emersion/go-msgauth/dkim", "Sign NewSigner Verify VerifyWithOptions", signs)
	add("github.com/gorilla/securecookie", "New CodecsFromPairs", listed("HMAC-SHA-256", "mac"))
	add("github.com/gorilla/sessions", "NewCookieStore NewFilesystemStore", listed("HMAC-SHA-256", "mac"))
	add("github.com/xlzd/gotp", "NewDefaultTOTP NewDefaultHOTP", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("github.com/xlzd/gotp", "NewTOTP NewHOTP", listed("HMAC", "mac"))
	add("github.com/minio/sha256-simd", "New Sum256", listed("SHA-256", "hash"))
	add("github.com/tyler-smith/go-bip39", "NewSeed NewSeedWithErrorChecking", listed("PBKDF2", "key_derivation"))
	add("github.com/tyler-smith/go-bip32", "NewMasterKey", bitcoin)
	add("github.com/tyler-smith/go-bip32", "B58Deserialize Deserialize", loadsOn("secp256k1"))
}

// goObjects are types whose methods use a key or open a connection, though the
// type does not name the method. goGives has the functions that give a value
// of such a type.
var goObjects = func() map[string]map[string]sourceRule {
	objects := map[string]map[string]sourceRule{}
	add := func(name, methods string, rule sourceRule) {
		if objects[name] == nil {
			objects[name] = map[string]sourceRule{}
		}
		for _, method := range strings.Fields(methods) {
			objects[name][method] = rule
		}
	}
	const x = "golang.org/x/crypto/"
	signs, hides := byKey("signature"), byKey("encryption")
	add("net/http.Server", "ListenAndServeTLS ServeTLS", connectsTLS)
	add("net/http/httptest.Server", "StartTLS", connectsTLS)
	add("crypto/tls.Dialer", "Dial DialContext", connectsTLS)
	add("crypto/tls.Conn", "Handshake HandshakeContext", connectsTLS)
	add(x+"acme/autocert.Manager", "TLSConfig Listener", connectsTLS)
	add("github.com/valyala/fasthttp.Server", "ListenAndServeTLS ListenAndServeTLSEmbed ServeTLS ServeTLSEmbed", connectsTLS)
	add("github.com/gin-gonic/gin.Engine", "RunTLS", connectsTLS)
	for _, path := range goEcho {
		add(path+".Echo", "StartTLS StartAutoTLS", connectsTLS)
	}
	for _, path := range goFiber {
		add(path+".App", "ListenTLS ListenMutualTLS", connectsTLS)
	}
	add("github.com/gliderlabs/ssh.Server", "ListenAndServe Serve HandleConn", listed("SSH", "key_establishment"))

	add("crypto.Signer", "Sign", signs)
	add("crypto.Decrypter", "Decrypt", hides)
	add("crypto/ecdh.PrivateKey", "ECDH", atRisk("ECC", "", "key_establishment", declaredCall))
	add("crypto/cipher.AEAD", "Seal Open", chosen("encryption"))
	add("crypto/cipher.Block", "Encrypt Decrypt", chosen("encryption"))
	add("crypto/cipher.BlockMode", "CryptBlocks", chosen("encryption"))
	add("crypto/cipher.Stream", "XORKeyStream", chosen("encryption"))
	add("crypto/x509.Certificate", "Verify CheckSignature CheckSignatureFrom CheckCRLSignature CreateCRL", signs)
	add("crypto/x509.CertificateRequest", "CheckSignature", signs)
	add("crypto/x509.RevocationList", "CheckSignatureFrom", signs)
	add(x+"ssh.Signer", "Sign SignWithAlgorithm", signs)
	add(x+"ssh.PublicKey", "Verify", signs)
	add(x+"ssh.Certificate", "SignCert Verify", signs)
	add(x+"acme.Client", "Register CreateCert CreateOrderCert RevokeCert AccountKeyRollover", signs)
	for _, path := range goJWT {
		add(path+".Token", "SignedString", signs)
		add(path+".Parser", "Parse ParseWithClaims", signs)
	}
	for _, path := range goJOSE {
		add(path+".Signer", "Sign", signs)
		add(path+".JSONWebSignature", "Verify DetachedVerify VerifyMulti DetachedVerifyMulti", signs)
		add(path+".Encrypter", "Encrypt EncryptWithAuthData", hides)
		add(path+".JSONWebEncryption", "Decrypt DecryptMulti", hides)
		add(path+"/jwt.JSONWebToken", "Claims", signs)
	}
	for _, path := range []string{"github.com/go-webauthn/webauthn/", "github.com/duo-labs/webauthn/"} {
		add(path+"webauthn.WebAuthn", "CreateCredential FinishRegistration ValidateLogin FinishLogin ValidateDiscoverableLogin FinishDiscoverableLogin "+
			"ValidatePasskeyLogin FinishPasskeyLogin", signs)
	}
	add("github.com/russellhaering/goxmldsig.SigningContext", "SignEnveloped ConstructSignature SignString", signs)
	add("github.com/russellhaering/goxmldsig.ValidationContext", "Validate", signs)
	add("github.com/ProtonMail/gopenpgp/v2/crypto.KeyRing", "SignDetached VerifyDetached", signs)
	add("github.com/ProtonMail/gopenpgp/v2/crypto.KeyRing", "Encrypt Decrypt", hides)
	add("github.com/nats-io/nkeys.KeyPair", "Sign Verify", atRisk("Ed25519", "", "signature", declaredCall))
	add("github.com/nats-io/nkeys.KeyPair", "Seal Open", atRisk("X25519", "", "key_establishment", declaredCall))
	add(goCircl+"hpke.Suite", "NewSender NewReceiver", chosen("key_establishment"))
	return objects
}()

var goGives = func() map[string]string {
	gives := map[string]string{
		"net/http/httptest.NewUnstartedServer":                "net/http/httptest.Server",
		"crypto/tls.Client":                                   "crypto/tls.Conn",
		"crypto/tls.Server":                                   "crypto/tls.Conn",
		"crypto/x509.ParseCertificate":                        "crypto/x509.Certificate",
		"crypto/x509.ParseCertificateRequest":                 "crypto/x509.CertificateRequest",
		"crypto/x509.ParseRevocationList":                     "crypto/x509.RevocationList",
		"github.com/gin-gonic/gin.Default":                    "github.com/gin-gonic/gin.Engine",
		"github.com/gin-gonic/gin.New":                        "github.com/gin-gonic/gin.Engine",
		"github.com/go-webauthn/webauthn/webauthn.New":        "github.com/go-webauthn/webauthn/webauthn.WebAuthn",
		"github.com/duo-labs/webauthn/webauthn.New":           "github.com/duo-labs/webauthn/webauthn.WebAuthn",
		"github.com/ProtonMail/gopenpgp/v2/crypto.NewKeyRing": "github.com/ProtonMail/gopenpgp/v2/crypto.KeyRing",
		goCircl + "hpke.NewSuite":                             goCircl + "hpke.Suite",
	}
	add := func(path, names, of string) {
		for _, name := range strings.Fields(names) {
			gives[path+"."+name] = of
		}
	}
	const dsig = "github.com/russellhaering/goxmldsig"
	add(dsig, "NewSigningContext NewDefaultSigningContext", dsig+".SigningContext")
	add(dsig, "NewDefaultValidationContext", dsig+".ValidationContext")
	for _, name := range []string{"NewSignerFromKey", "NewSignerFromSigner", "NewCertSigner", "ParsePrivateKey", "ParsePrivateKeyWithPassphrase"} {
		gives["golang.org/x/crypto/ssh."+name] = "golang.org/x/crypto/ssh.Signer"
	}
	add("golang.org/x/crypto/ssh", "ParsePublicKey ParseAuthorizedKey NewPublicKey", "golang.org/x/crypto/ssh.PublicKey")
	for _, path := range goEcho {
		add(path, "New", path+".Echo")
	}
	for _, path := range goFiber {
		add(path, "New", path+".App")
	}
	for _, path := range goJWT {
		add(path, "New NewWithClaims", path+".Token")
		add(path, "NewParser", path+".Parser")
	}
	for _, path := range goJOSE {
		add(path, "NewSigner NewMultiSigner", path+".Signer")
		add(path, "NewEncrypter NewMultiEncrypter", path+".Encrypter")
		add(path, "ParseSigned ParseSignedCompact ParseSignedJSON ParseDetached", path+".JSONWebSignature")
		add(path, "ParseEncrypted ParseEncryptedCompact ParseEncryptedJSON", path+".JSONWebEncryption")
		add(path+"/jwt", "ParseSigned ParseSignedCompact ParseEncrypted", path+"/jwt.JSONWebToken")
	}
	return gives
}()

// goWholeChoices are more names that choose a method without a call: the kind
// of key for a certificate, a mechanism of PKCS #11, or the agreement of Noise.
func goWholeChoices(values map[string]sourceRule) {
	add := func(path, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			values[path+"."+name] = rule
		}
	}
	rsaKey := atRisk("RSA", "", "key_generation", jsKeyGeneration)
	for _, path := range append(goPaths("github.com/go-acme/lego", "/certcrypto", "v3", "v4", "v5"), "github.com/caddyserver/certmagic") {
		for name, size := range map[string]int{"RSA2048": 2048, "RSA3072": 3072, "RSA4096": 4096, "RSA8192": 8192} {
			add(path, name, rsaKey.sizedAs(size))
		}
	}
	for _, path := range goPaths("github.com/go-acme/lego", "/certcrypto", "v3", "v4", "v5") {
		add(path, "EC256", makesOn("p-256"))
		add(path, "EC384", makesOn("p-384"))
	}
	add("github.com/caddyserver/certmagic", "P256", makesOn("p-256"))
	add("github.com/caddyserver/certmagic", "P384", makesOn("p-384"))
	add("github.com/caddyserver/certmagic", "ED25519", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add("github.com/flynn/noise", "DH25519", atRisk("X25519", "", "key_establishment", classicalAgreement))

	const token = "github.com/miekg/pkcs11"
	rsaSigns := atRisk("RSA", "", "signature", jsRSASignature)
	add(token, "CKM_RSA_PKCS_KEY_PAIR_GEN CKM_RSA_X9_31_KEY_PAIR_GEN", rsaKey)
	add(token, "CKM_RSA_PKCS", atRisk("RSA", "", "unknown", classicalRSA).padded(paddingPKCS1))
	add(token, "CKM_RSA_X_509", atRisk("RSA", "", "unknown", classicalRSA))
	add(token, "CKM_RSA_PKCS_OAEP", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP))
	add(token, "CKM_SHA1_RSA_PKCS CKM_SHA224_RSA_PKCS CKM_SHA256_RSA_PKCS CKM_SHA384_RSA_PKCS CKM_SHA512_RSA_PKCS", rsaSigns.padded(paddingPKCS1))
	add(token, "CKM_RSA_PKCS_PSS CKM_SHA1_RSA_PKCS_PSS CKM_SHA224_RSA_PKCS_PSS CKM_SHA256_RSA_PKCS_PSS CKM_SHA384_RSA_PKCS_PSS CKM_SHA512_RSA_PKCS_PSS", rsaSigns.padded(paddingPSS))
	add(token, "CKM_EC_KEY_PAIR_GEN CKM_ECDSA_KEY_PAIR_GEN", makesOn(""))
	add(token, "CKM_ECDSA CKM_ECDSA_SHA1 CKM_ECDSA_SHA224 CKM_ECDSA_SHA256 CKM_ECDSA_SHA384 CKM_ECDSA_SHA512", signsOn(""))
	add(token, "CKM_ECDH1_DERIVE CKM_ECDH1_COFACTOR_DERIVE", agreesOn(""))
	add(token, "CKM_DSA_KEY_PAIR_GEN", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	add(token, "CKM_DSA CKM_DSA_SHA1", atRisk("DSA", "", "signature", classicalSignature))
	add(token, "CKM_DH_PKCS_KEY_PAIR_GEN CKM_DH_PKCS_DERIVE", diffieHellman(0))
	aes := listed("AES", "encryption")
	for name, mode := range map[string]string{
		"CKM_AES_GCM": "gcm", "CKM_AES_CBC": "cbc", "CKM_AES_CBC_PAD": "cbc", "CKM_AES_CTR": "ctr", "CKM_AES_CCM": "ccm", "CKM_AES_ECB": "ecb",
	} {
		add(token, name, aes.in(mode))
	}
	add(token, "CKM_AES_KEY_GEN", listed("AES", "key_generation"))
	add(token, "CKM_AES_CMAC", listed("CMAC", "mac"))
	add(token, "CKM_AES_KEY_WRAP CKM_AES_KEY_WRAP_PAD", listed("AES", "key_wrap"))
	add(token, "CKM_SHA256_HMAC", listed("HMAC-SHA-256", "mac"))
	add(token, "CKM_SHA384_HMAC", listed("HMAC-SHA-384", "mac"))
	add(token, "CKM_SHA512_HMAC", listed("HMAC-SHA-512", "mac"))
}

// goInside says if a call or a name in the arguments has a finding of its own
// that says the method: keyset.NewHandle(signature.ED25519KeyTemplate()).
func goInside(call *ast.CallExpr, imports map[string]string) bool {
	for _, given := range call.Args {
		inner, called := given.(*ast.CallExpr)
		if called {
			given = inner.Fun
		}
		if sel, is := given.(*ast.SelectorExpr); is {
			if pkg, plain := sel.X.(*ast.Ident); plain && imports[pkg.Name] != "" {
				name := imports[pkg.Name] + "." + sel.Sel.Name
				rule := goChoices[name]
				if called {
					rule = goInventory[name]
				}
				if rule.algorithm != "" {
					return true
				}
			}
		}
	}
	return false
}

// goHashNames are the hashes of the package crypto, as in crypto.SHA256.New().
var goHashNames = map[string]sourceRule{
	"MD4": hashRule("MD4"), "MD5": hashRule("MD5"), "SHA1": hashRule("SHA-1"), "RIPEMD160": listed("RIPEMD-160", "hash"),
	"SHA224": listed("SHA-224", "hash"), "SHA256": listed("SHA-256", "hash"), "SHA384": listed("SHA-384", "hash"), "SHA512": listed("SHA-512", "hash"),
	"SHA512_224": listed("SHA-512/224", "hash"), "SHA512_256": listed("SHA-512/256", "hash"),
	"SHA3_224": listed("SHA3-224", "hash"), "SHA3_256": listed("SHA3-256", "hash"), "SHA3_384": listed("SHA3-384", "hash"), "SHA3_512": listed("SHA3-512", "hash"),
	"BLAKE2s_256": listed("BLAKE2s", "hash"), "BLAKE2b_256": listed("BLAKE2b", "hash"), "BLAKE2b_384": listed("BLAKE2b", "hash"), "BLAKE2b_512": listed("BLAKE2b", "hash"),
}

// goHashName is the hash that crypto.SHA256 names.
func goHashName(of ast.Expr, imports map[string]string) (sourceRule, bool) {
	if name, is := of.(*ast.SelectorExpr); is {
		if pkg, plain := name.X.(*ast.Ident); plain && imports[pkg.Name] == "crypto" {
			rule, known := goHashNames[name.Sel.Name]
			return rule, known
		}
	}
	return sourceRule{}, false
}

// goBlockCipher is what xts.NewCipher(aes.NewCipher, key) shows. Another block
// cipher is not named here.
func goBlockCipher(rule sourceRule, call *ast.CallExpr, imports map[string]string) sourceRule {
	if len(call.Args) != 0 {
		if given, is := call.Args[0].(*ast.SelectorExpr); is {
			if pkg, plain := given.X.(*ast.Ident); plain && imports[pkg.Name] == "crypto/aes" {
				return rule
			}
		}
	}
	return chosen(rule.purpose).as(rule.variant)
}

// goLists are the names of the variables that the file gives a list, as in
// methods := []jose.SignatureAlgorithm{jose.RS256}.
func goLists(file *ast.File) map[string]bool {
	lists := map[string]bool{}
	keep := func(name, value ast.Expr) {
		if of, plain := name.(*ast.Ident); plain {
			if list, is := value.(*ast.CompositeLit); is && len(list.Elts) != 0 {
				lists[of.Name] = true
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ValueSpec:
			for i := range min(len(node.Names), len(node.Values)) {
				keep(node.Names[i], node.Values[i])
			}
		case *ast.AssignStmt:
			for i := range min(len(node.Lhs), len(node.Rhs)) {
				keep(node.Lhs[i], node.Rhs[i])
			}
		}
		return true
	})
	return lists
}

// goListed says if a call gets such a list for each of the methods that it asks
// for: ParseEncrypted has one for the key and one for the text.
func goListed(call *ast.CallExpr, name string, lists map[string]bool) bool {
	wanted := 1
	switch {
	case strings.Contains(name, "SignedAndEncrypted"):
		wanted = 3
	case strings.Contains(name, "Encrypted"):
		wanted = 2
	}
	if len(call.Args) <= wanted {
		return false
	}
	for _, given := range call.Args[len(call.Args)-wanted:] {
		switch given := given.(type) {
		case *ast.CompositeLit:
			if len(given.Elts) == 0 {
				return false
			}
		case *ast.Ident:
			if !lists[given.Name] {
				return false
			}
		default:
			return false
		}
	}
	return true
}
