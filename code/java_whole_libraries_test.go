// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
)

// inMethod puts lines in a method after the imports. The first one is line 3.
func inMethod(imports string, lines ...string) string {
	source := ""
	for _, name := range strings.Fields(imports) {
		source += "import " + strings.ReplaceAll(name, "static:", "static ") + "; "
	}
	return source + "\nclass A { void f() {\n" + strings.Join(lines, "\n") + "\n} }\n"
}

func TestWholeJava(t *testing.T) {
	const bc = "org.bouncycastle."
	checkBound(t, "Input.java", []boundCase{
		{"a key for another call", inMethod("java.security.* java.security.spec.* javax.crypto.*", "KeyFactory.getInstance(\"RSA\").generatePublic(new X509EncodedKeySpec(b));", "send(new X509EncodedKeySpec(b));", "send(new PKCS8EncodedKeySpec(MessageDigest.getInstance(\"SHA-256\").digest(b)));"),
			[]string{"3 RSA key_loading at_risk", "5 SHA-256 hash unknown", "4 key_loading unknown", "5 key_loading unknown"}},
		{"keys of Java", inMethod("java.security.spec.* javax.crypto.spec.*", "new RSAPublicKeySpec(n, e);", "new ECPrivateKeySpec(s, p);", "new EdECPublicKeySpec(NamedParameterSpec.ED25519, a);", "new XECPrivateKeySpec(NamedParameterSpec.X25519, b);", "new DHPublicKeySpec(y, p, g);", "new PKCS8EncodedKeySpec(b);", "new PBEKeySpec(p, s, 9, 256);", "new DESKeySpec(b);"),
			[]string{"3 RSA key_loading at_risk", "4 ECC key_loading at_risk", "5 Ed25519 key_loading at_risk", "6 X25519 key_loading at_risk", "7 DH key_loading at_risk", "10 DES unknown unknown", "8 key_loading unknown", "9 key_derivation unknown"}},
		{"streams, stores and TLS of Java", inMethod("javax.crypto.* java.security.* java.security.cert.* com.sun.net.httpserver.HttpsServer", "new CipherInputStream(in, c);", "KeyStore.Builder.newInstance(k, p);", "CertPathValidator.getInstance(\"PKIX\");", "HttpsServer.create(a, 0);", "KDF.getInstance(\"HKDF-SHA256\");"),
			[]string{"6 TLS key_establishment unknown", "7 HKDF key_derivation unknown", "3 encryption unknown", "4 key_loading unknown", "5 signature unknown"}},
		{"Bouncy Castle", inMethod(bc+"crypto.signers.* "+bc+"crypto.engines.* "+bc+"crypto.agreement.* "+bc+"crypto.generators.* "+bc+"crypto.params.*", "new SM2Signer();", "new ISO9796d2Signer(e, d);", "new ECDHCRawAgreement();", "new RSAKeyGenerationParameters(e, r, 3072, 80);", "new ElGamalEngine();", "new SerpentEngine();", "new RC2Engine();", "new SLHDSASigner();"),
			[]string{"3 ECC SM2 signature at_risk", "4 RSA signature at_risk", "5 ECC key_establishment at_risk", "9 RC2 unknown unknown", "10 SLH-DSA signature unknown", "8 Serpent encryption unknown", "7 encryption unknown"}},
		{"new methods of Bouncy Castle", inMethod(bc+"crypto.params.* "+bc+"pqc.crypto.mldsa.*", "new MLKEMKeyGenerationParameters(r, MLKEMParameters.ml_kem_768);", "new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, b);", "new SLHDSAPublicKeyParameters(p, b);"),
			[]string{"3 ML-KEM 768 key_generation unknown", "4 ML-DSA 65 key_loading unknown", "5 SLH-DSA key_loading unknown"}},
		{"certificates and messages of Bouncy Castle", inMethod(bc+"cert.jcajce.* "+bc+"cms.* "+bc+"cms.jcajce.* "+bc+"openssl.jcajce.* "+bc+"jce.ECNamedCurveTable", "new JcaX509v3CertificateBuilder(a, b, c, d, e, f);", "new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).build();", "new JcaPEMKeyConverter();", "ECNamedCurveTable.getParameterSpec(\"secp256r1\");", "new JcaSimpleSignerInfoGeneratorBuilder().build(\"SHA256withRSA\", k, c);", "new JcePEMEncryptorBuilder(\"AES-128-CBC\");"),
			[]string{"7 RSA signature at_risk", "4 AES 256 encryption unknown", "8 AES 128 encryption unknown", "3 signature unknown", "5 key_loading unknown"}},
		{"OpenPGP", inMethod(bc+"openpgp.* "+bc+"openpgp.operator.jcajce.*", "new JcaPGPKeyPair(PGPPublicKey.RSA_GENERAL, k, d);", "new JcaPGPContentSignerBuilder(PGPPublicKey.RSA_SIGN, HashAlgorithmTags.SHA1);", "new JcePGPDataEncryptorBuilder(PGPEncryptedData.AES_256);", "new PGPSecretKeyRingCollection(in, f);", "new JcaPGPKeyPair(kind, k, d);"),
			[]string{"3 RSA key_loading at_risk", "4 RSA signature at_risk", "4 SHA-1 signature at_risk", "5 AES 256 encryption unknown", "6 key_loading unknown", "7 key_loading unknown"}},
		{"Spongy Castle", inMethod("org.spongycastle.crypto.signers.ECDSASigner org.spongycastle.openssl.*", "new ECDSASigner();", "new PEMParser(r);"), []string{"3 ECC signature at_risk", "4 key_loading unknown"}},
		{"Spring", inMethod("org.springframework.security.oauth2.jwt.* org.springframework.security.crypto.encrypt.* org.springframework.security.converter.RsaKeyConverters", "NimbusJwtDecoder.withPublicKey(k).build();", "NimbusJwtDecoder.withJwkSetUri(u).build();", "new AesBytesEncryptor(p, s);", "new RsaSecretEncryptor();", "RsaKeyConverters.pkcs8();", "new AesBytesEncryptor(p, s, g, CipherAlgorithm.GCM);"),
			[]string{"3 RSA signature at_risk", "6 RSA key_generation at_risk", "7 RSA key_loading at_risk", "5 AES encryption unknown", "8 AES encryption unknown", "4 signature unknown"}},
		{"tokens", inMethod("io.jsonwebtoken.Jwts io.jsonwebtoken.security.Keys com.auth0.jwt.JWT org.jose4j.jwk.* org.jose4j.keys.EllipticCurves org.jose4j.jws.JsonWebSignature", "Jwts.builder().subject(\"a\").signWith(k).compact();", "Jwts.builder().subject(\"a\").encryptWith(k, a, b).compact();", "Jwts.builder().subject(\"a\").compact();", "JWT.create().withIssuer(\"a\");", "RsaJwkGenerator.generateJwk(2048);", "EcJwkGenerator.generateJwk(EllipticCurves.P384);", "new JsonWebSignature();"),
			[]string{"7 RSA 2048 key_generation at_risk", "8 ECC P-384 key_generation at_risk", "3 signature unknown", "4 encryption unknown", "6 signature unknown", "9 signature unknown"}},
		{"passwords", inMethod("com.password4j.* org.jasypt.util.text.* org.jasypt.util.password.* org.apache.commons.codec.digest.*", "Password.hash(p).addRandomSalt().withArgon2();", "Password.check(p, h).withCompressedPBKDF2();", "Password.hash(p);", "new BasicTextEncryptor();", "new AES256TextEncryptor();", "new BasicPasswordEncryptor();", "Sha2Crypt.sha512Crypt(b);"),
			[]string{"6 DES unknown unknown", "8 MD5 unknown unknown", "3 Argon2 key_derivation unknown", "4 PBKDF2 key_derivation unknown", "7 AES 256 encryption unknown", "9 SHA-512 key_derivation unknown", "5 key_derivation unknown"}},
		{"Tink", inMethod("com.google.crypto.tink.subtle.* com.google.crypto.tink.KeysetHandle", "Ed25519Sign.KeyPair.newKeyPair();", "X25519.computeSharedSecret(a, b);", "EllipticCurves.generateKeyPair(EllipticCurves.CurveType.NIST_P256);", "new RsaSsaPssVerifyJce(k, a, b, 32);", "KeysetHandle.generateNew(template);", "new PrfHmacJce(\"HMACSHA256\", k);"),
			[]string{"3 Ed25519 key_generation at_risk", "4 X25519 key_establishment at_risk", "5 ECC P-256 key_generation at_risk", "6 RSA signature at_risk", "8 HMAC-SHA-256 mac unknown", "7 key_generation unknown"}},
		{"SSH", inMethod("org.apache.sshd.common.config.keys.KeyUtils org.apache.sshd.common.keyprovider.* org.apache.sshd.common.util.security.SecurityUtils com.trilead.ssh2.Connection", "KeyUtils.generateKeyPair(KeyPairProvider.SSH_RSA, 3072);", "KeyUtils.generateKeyPair(\"ecdsa-sha2-nistp256\", 256);", "SecurityUtils.getSignature(\"SHA256withRSA\");", "SecurityUtils.getKeyPairGenerator(kind);", "new Connection(host);", "KeyUtils.generateKeyPair(kind, 256);"),
			[]string{"3 RSA 3072 key_generation at_risk", "4 ECC P-256 key_generation at_risk", "5 RSA signature at_risk", "7 SSH key_establishment unknown", "6 key_generation unknown", "8 key_generation unknown"}},
		{"TLS", inMethod("okhttp3.tls.* io.netty.handler.ssl.SslHandler", "new HeldCertificate.Builder().commonName(\"a\").build();", "new HeldCertificate.Builder().rsa2048().build();", "new HandshakeCertificates.Builder();", "new SslHandler(e);", "HeldCertificate.Builder b = new HeldCertificate.Builder();"),
			[]string{"3 ECC P-256 key_generation at_risk", "4 RSA 2048 key_generation at_risk", "5 TLS key_establishment unknown", "6 TLS key_establishment unknown", "7 key_generation unknown"}},
		{"wallets", inMethod("org.web3j.crypto.* org.bitcoinj.core.ECKey", "Keys.createEcKeyPair();", "Credentials.create(k);", "new ECKey();", "ECKey.fromPrivate(b);", "Hash.sha3(b);"),
			[]string{"3 ECC secp256k1 key_generation at_risk", "4 ECC secp256k1 key_loading at_risk", "5 ECC secp256k1 key_generation at_risk", "6 ECC secp256k1 key_loading at_risk", "7 Keccak-256 hash unknown"}},
		{"static imports", inMethod("static:com.google.common.hash.Hashing.sha256 static:org.apache.commons.codec.digest.DigestUtils.md5Hex", "sha256().hashString(a, b);", "return md5Hex(a);"),
			[]string{"4 MD5 unknown unknown", "3 SHA-256 hash unknown"}},

		{"all of a class", inMethod("static:com.google.common.hash.Hashing.* static:com.acme.Digests.*", "sha512().hashString(a, b);", "md5Hex(a);", "x.sha512();", "goodFastHash(32);"), []string{"3 SHA-512 hash unknown"}},

		{"names of other packages", inMethod("acme.crypto.* com.acme.Password com.acme.Keys", "new ECKey();", "Password.hash(p);", "Keys.createEcKeyPair();", "new SslHandler(e);", "new RSAPublicKeySpec(n, e);", "new Connection(h);"), nil},
		{"own classes", "import org.web3j.crypto.Hash;\nclass Connection { Connection(String h) { } }\nclass B { void sha256(String a) { } void f() {\n  new Connection(h);\n  sha256(a);\n  this.sha256(a);\n} }\n", nil},
		{"own method and another static import", "import static com.acme.Hashing.sha256;\nclass B { String f() { return sha256(a); } }\n", nil},
		{"a method that hides the import", "import static com.google.common.hash.Hashing.sha256;\nclass B {\n  String f() { return sha256(a); }\n  String sha256(String a) { return a; }\n}\n", nil},
		{"comments and texts", inMethod("org.bouncycastle.crypto.engines.*", "// new SM2Engine();", "String a = \"new SM2Engine()\";"), nil},
	})
}

func TestWholeJavaNames(t *testing.T) {
	const bc = "org.bouncycastle."
	checkNames(t, "Input.java", []boundCase{
		{"settings that only name a method", inMethod("java.security.spec.* javax.crypto.spec.* "+bc+"jce.ECNamedCurveTable "+bc+"crypto.params.*", "ECNamedCurveTable.getParameterSpec(\"secp256r1\");", "new RSAKeyGenerationParameters(e, r, 3072, 80);", "new PSSParameterSpec(32);", "new DHParameterSpec(p, g);", "ECNamedCurveTable.getParameterSpec(name);"),
			[]string{"3 named ECC P-256 unknown", "4 named RSA 3072 unknown", "5 named RSA unknown", "6 named DH unknown", "7 named ECC unknown"}},
	})
}

func TestWholeKotlin(t *testing.T) {
	checkBound(t, "Input.kt", []boundCase{
		{"Ktor", "import io.ktor.util.sha1\nimport io.ktor.network.tls.certificates.*\nimport io.ktor.server.auth.jwt.*\nimport io.ktor.server.engine.sslConnector\nfun f() {\n  val a = sha1(b)\n  generateCertificate(file, keyAlias = \"a\")\n  install(Authentication) { jwt(\"x\") { } }\n  sslConnector(k, \"a\", { p }, { p }) { }\n}\n",
			[]string{"6 SHA-1 unknown unknown", "7 RSA key_generation at_risk", "9 TLS key_establishment unknown", "8 signature unknown"}},
		{"OkHttp and Bouncy Castle", "import okhttp3.tls.HeldCertificate\nimport org.bouncycastle.crypto.signers.SM2Signer\nfun f() {\n  val a = HeldCertificate.Builder().rsa2048().build()\n  val b = SM2Signer()\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 ECC SM2 signature at_risk"}},
		{"own functions", "import com.acme.sha1\nimport com.acme.jwt.*\nfun f() {\n  sha1(b)\n  jwt(\"x\")\n}\nfun sslConnector(a: String) { }\n", nil},
		{"functions of the same name", "import io.ktor.server.auth.jwt.*\nimport io.ktor.util.*\nclass B {\n  fun sha1(a: String) = a.reversed()\n  fun f() {\n    sha1(\"a\")\n    jwt(\"x\") { }\n    sha256(\"a\")\n  }\n}\nprivate fun jwt(name: String, block: () -> Unit) { }\n",
			[]string{"8 SHA-256 hash unknown"}},
		{"a socket", "import io.ktor.network.tls.*\nsuspend fun f() {\n  val a = socket.tls(context)\n}\n", []string{"3 TLS key_establishment unknown"}},
		{"another tls", "import com.acme.*\nfun f() {\n  val a = socket.tls(context)\n}\n", nil},
	})
}
