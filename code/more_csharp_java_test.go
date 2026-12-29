// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestCSharpTokenLibraries(t *testing.T) {
	const jose = "using Jose;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"signed", jose + "class A {\n object a = JWT.Encode(payload, key, JwsAlgorithm.RS256);\n object b = JWT.Encode(payload, key, JwsAlgorithm.ES384);\n object c = JWT.Encode(payload, key, JwsAlgorithm.HS512);\n object d = JWT.Encode(payload, key, JwsAlgorithm.MLDSA65); }\n",
			[]string{"3 RSA signature at_risk", "4 ECC P-384 signature at_risk", "6 ML-DSA 65 signature unknown", "5 HMAC-SHA-512 mac unknown"}},
		{"encrypted", jose + "class A {\n object a = JWT.Encode(payload, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM);\n object b = JWT.EncodeBytes(data, key, JweAlgorithm.ECDH_ES_A128KW, JweEncryption.A128CBC_HS256);\n object c = JWT.Encode(payload, key, JweAlgorithm.DIR, JweEncryption.A192GCM);\n object d = JWT.Encode(payload, \"password\", JweAlgorithm.PBES2_HS256_A128KW, JweEncryption.A256CBC_HS512); }\n",
			[]string{"3 RSA unknown at_risk", "4 ECC key_establishment at_risk", "3 AES 256 encryption unknown", "4 AES 128 key_wrap unknown", "4 AES 128 encryption unknown", "4 HMAC-SHA-256 mac unknown",
				"5 AES 192 encryption unknown", "6 PBKDF2 key_derivation unknown", "6 AES 128 key_wrap unknown", "6 AES 256 encryption unknown", "6 HMAC-SHA-512 mac unknown"}},
		{"names in a text", jose + "class A {\n object a = JWT.Encode(\"RS256\", \"ES256\", \"PS256\");\n object b = JWT.Decode(token, key, \"RSA-OAEP\", \"A128GCM\");\n object c = JWT.Encode(payload, key, \"ECDH-ES+A256KW\", \"A256GCM\"); }\n",
			[]string{"3 RSA signature at_risk", "4 RSA unknown at_risk", "5 ECC key_establishment at_risk", "4 AES 128 encryption unknown", "5 AES 256 key_wrap unknown", "5 AES 256 encryption unknown"}},
		{"over lines", jose + "class A { object a = JWT.Encode(payload, key,\n  JweAlgorithm.RSA1_5,\n  JweEncryption.A128GCM); }\n",
			[]string{"3 RSA unknown at_risk", "2 AES 128 encryption unknown"}},
		{"the key says it", jose + "class A {\n object a = JWT.Decode(token, key);\n object b = JWT.Decode<Dictionary<string, object>>(token, key);\n object c = JWT.Verify(token, key);\n object d = JWT.Decrypt(token, key);\n object e = JWT.Encode(payload, key, method);\n object f = JWT.Payload(token); }\n",
			[]string{"3 unknown unknown", "4 unknown unknown", "5 signature unknown", "6 encryption unknown", "7 unknown unknown"}},
		{"a type and a method", jose + "class A { object a = JWT.Decode<Claims>(token, key, JwsAlgorithm.PS512); object b = JWT.Decode<Claims>(token, key, JwsAlgorithm.HS256); }\n",
			[]string{"2 RSA signature at_risk", "2 HMAC-SHA-256 mac unknown"}},
		{"keys", jose + "class A {\n object a = new Jwk(\"P-256\", x, y, d);\n object b = new Jwk(bytes);\n object c = Jwk.FromJson(text);\n object d = JwkSet.FromJson(text, mapper); }\n",
			[]string{"3 ECC P-256 key_loading at_risk", "4 key_loading unknown", "5 key_loading unknown", "6 key_loading unknown"}},
		{"full names", "class A {\n object a = Jose.JWT.Encode(payload, key, Jose.JwsAlgorithm.RS256);\n object b = Jose.JWT.Encode(payload, key, Jose.JweAlgorithm.A256GCMKW, Jose.JweEncryption.A256GCM); }\n",
			[]string{"2 RSA signature at_risk", "3 AES 256 key_wrap unknown", "3 AES 256 encryption unknown"}},

		{"no using", "class A { object a = JWT.Encode(payload, key, method); object b = new Jwk(bytes); object c = JWT.Decode(token, key); }\n", nil},
		{"another library", "using Acme.Tokens;\nclass A { object a = JWT.Encode(payload, key, method); object b = Jwk.FromJson(text); }\n", nil},
		{"less than and more than", jose + "class A { bool a = JWT.Decode < x && y > (z); }\n", nil},
	})
}

func TestDataProtectionCalls(t *testing.T) {
	const protection = "using Microsoft.AspNetCore.DataProtection;\n"
	const usual = "AES 256 encryption unknown"
	checkBound(t, "Program.cs", []boundCase{
		{"as it comes", "builder.Services.AddDataProtection();\nservices\n  .AddDataProtection()\n  .SetApplicationName(\"shop\");\n",
			[]string{"1 " + usual, "1 HMAC-SHA-256 mac unknown", "2 " + usual, "2 HMAC-SHA-256 mac unknown"}},
		{"another method", "services.AddDataProtection()\n  .UseCryptographicAlgorithms(new AuthenticatedEncryptorConfiguration {\n    EncryptionAlgorithm = EncryptionAlgorithm.AES_128_GCM,\n    ValidationAlgorithm = ValidationAlgorithm.HMACSHA512 });\n",
			[]string{"2 AES 128 encryption unknown"}},
		{"another MAC", "services.AddDataProtection().UseCryptographicAlgorithms(new AuthenticatedEncryptorConfiguration() { ValidationAlgorithm = ValidationAlgorithm.HMACSHA512 });\n",
			[]string{"1 " + usual, "1 HMAC-SHA-512 mac unknown"}},
		{"new without a name", "services.AddDataProtection().UseCryptographicAlgorithms(new() { EncryptionAlgorithm = EncryptionAlgorithm.AES_192_CBC });\n",
			[]string{"1 AES 192 encryption unknown", "1 HMAC-SHA-256 mac unknown"}},
		{"a configuration in a name", "var c = new AuthenticatedEncryptorConfiguration { EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM };\nservices.AddDataProtection().UseCryptographicAlgorithms(c);\n",
			[]string{"1 " + usual, "2 encryption unknown"}},
		{"a method from the settings", "services.AddDataProtection().UseCryptographicAlgorithms(new() { EncryptionAlgorithm = settings.Cipher });\n", []string{"1 encryption unknown"}},
		{"a method of its own", "services.AddDataProtection().UseCustomCryptographicAlgorithms(new ManagedAuthenticatedEncryptorConfiguration());\n", []string{"1 encryption unknown"}},
		{"keys behind a certificate", "services.AddDataProtection().ProtectKeysWithCertificate(certificate);\n", []string{"1 " + usual, "1 HMAC-SHA-256 mac unknown", "1 key_wrap unknown"}},
		{"a protector", protection + "class A {\n A(IDataProtectionProvider provider) { p = provider.CreateProtector(\"Shop.v1\"); }\n object b = DataProtectionProvider.Create(\"shop\"); }\n",
			[]string{"4 " + usual, "4 HMAC-SHA-256 mac unknown", "3 encryption unknown"}},

		{"a protector of another library", "using Acme.Screens;\nclass A { object a = maker.CreateProtector(\"glass\"); object b = DataProtectionProvider.Create(\"x\"); }\n", nil},
		{"methods of these names", "static class More {\n public static void AddDataProtection(this IServiceCollection services) { }\n void IShop.AddJwtBearer(string name) { }\n void B() { AddSigningCredential(key); this.AddJwtBearer(name); }\n string c = \"services.AddDataProtection()\"; // services.AddDataProtection()\n}\n", nil},
	})
}

func TestTokensInASPNetCore(t *testing.T) {
	const tokens = "using Microsoft.IdentityModel.Tokens;\n"
	checkBound(t, "Program.cs", []boundCase{
		{"bearer tokens", "builder.Services.AddAuthentication()\n  .AddJwtBearer(options => {\n    options.Authority = address;\n  });\n", []string{"2 signature unknown"}},
		{"bearer tokens with a key", tokens + "services.AddAuthentication().AddJwtBearer(\"shop\", o => {\n o.TokenValidationParameters = new() { IssuerSigningKey = new RsaSecurityKey(key), ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 } }; });\n",
			[]string{"3 RSA key_loading at_risk", "3 RSA signature at_risk", "2 signature unknown"}},
		{"a key for tests", "services.AddIdentityServer().AddDeveloperSigningCredential();\nservices.AddIdentityServer()\n  .AddDeveloperSigningCredential(persistKey: false);\n", []string{"1 RSA 2048 key_generation at_risk", "3 RSA 2048 key_generation at_risk"}},
		{"a key", "identity.AddSigningCredential(certificate);\nidentity.AddSigningCredential(key, IdentityServerConstants.RsaSigningAlgorithm.PS256);\nidentity.AddSigningCredential(key, IdentityServerConstants.ECDsaSigningAlgorithm.ES256);\n",
			[]string{"2 RSA signature at_risk", "3 ECC P-256 signature at_risk", "1 signature unknown"}},
		{"a key with a method", tokens + "identity.AddSigningCredential(new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256));\n", []string{"2 ECC P-256 signature at_risk"}},
	})
}

func TestCSharpInheritedCreate(t *testing.T) {
	const using = "using System.Security.Cryptography;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"keys", using + "class A {\n object a = RSACryptoServiceProvider.Create();\n object b = RSACng.Create(3072);\n object c = DSACryptoServiceProvider.Create();\n object d = ECDsaCng.Create(ECCurve.NamedCurves.nistP256);\n object e = ECDiffieHellmanCng.Create(); }\n",
			[]string{"3 RSA key_generation at_risk", "4 RSA 3072 key_generation at_risk", "5 DSA key_generation at_risk", "6 ECC P-256 key_generation at_risk", "7 ECC key_establishment at_risk"}},
		{"a size that is set later", using + "class A { void B() {\n var rsa = RSACryptoServiceProvider.Create();\n rsa.KeySize = 1024; } }\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"a key that is read", using + "class A { void B() {\n var rsa = RSACryptoServiceProvider.Create();\n rsa.ImportParameters(parameters); } }\n", []string{"3 RSA key_loading at_risk"}},
		{"others", using + "class A { object a = MD5CryptoServiceProvider.Create(); object b = SHA1Managed.Create(); object c = SHA256Managed.Create(); object d = AesManaged.Create(); object e = DESCryptoServiceProvider.Create(); }\n",
			[]string{"2 MD5 unknown unknown", "2 SHA-1 unknown unknown", "2 DES unknown unknown", "2 SHA-256 hash unknown", "2 AES encryption unknown"}},
		{"protected by Windows", using + "class A {\n object a = ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser);\n object b = ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser); }\n", []string{"3 encryption unknown", "4 encryption unknown"}},

		{"no using", "class A { object a = RSACryptoServiceProvider.Create(); object b = ProtectedData.Protect(bytes, null, x); }\n", nil},
		{"its own class", "class RSACng { static object Create() => null; }\nclass A { object a = RSACng.Create(); }\n", nil},
	})
}

func TestCSharpSodium(t *testing.T) {
	const nsec = "using NSec.Cryptography;\n"
	const sodium = "using Sodium;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"NSec with a name", nsec + "class A { void B() {\n var algorithm = SignatureAlgorithm.Ed25519;\n using var key = Key.Create(algorithm);\n var s = algorithm.Sign(key, data); } }\n", []string{"4 Ed25519 key_generation at_risk", "5 Ed25519 signature at_risk"}},
		{"NSec", nsec + "class A {\n object a = Key.Create(SignatureAlgorithm.Ed25519);\n object b = Key.Create(KeyAgreementAlgorithm.X25519, parameters);\n object c = Key.Import(SignatureAlgorithm.Ed25519ph, bytes, format);\n object d = PublicKey.Import(KeyAgreementAlgorithm.X25519, bytes, format);\n object e = Key.Create(AeadAlgorithm.Aes256Gcm);\n object f = PublicKey.Import(method, bytes, format); }\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 X25519 key_generation at_risk", "5 Ed25519 key_loading at_risk", "6 X25519 key_loading at_risk", "7 AES 256 key_generation unknown", "8 key_loading unknown"}},
		{"NSec on a method", nsec + "class A {\n object a = SignatureAlgorithm.Ed25519.Sign(key, data);\n object b = KeyAgreementAlgorithm.X25519.Agree(key, other);\n object c = AeadAlgorithm.ChaCha20Poly1305.Encrypt(key, nonce, more, data);\n object d = HashAlgorithm.Sha256.Hash(data);\n object e = MacAlgorithm.HmacSha512.Mac(key, data);\n object f = KeyDerivationAlgorithm.HkdfSha256.DeriveKey(secret, salt, info, other); }\n",
			[]string{"3 Ed25519 signature at_risk", "4 X25519 key_establishment at_risk", "5 ChaCha20-Poly1305 encryption unknown", "6 SHA-256 hash unknown", "7 HMAC-SHA-512 mac unknown", "8 HKDF key_derivation unknown"}},
		{"Sodium.Core", sodium + "class A {\n object a = PublicKeyAuth.GenerateKeyPair();\n object b = PublicKeyAuth.SignDetached(data, key);\n object c = PublicKeyBox.GenerateKeyPair();\n object d = SealedPublicKeyBox.Create(data, other);\n object e = SecretBox.Create(data, nonce, key);\n object f = GenericHash.Hash(data, key, 32);\n object g = PasswordHash.ArgonHashString(text);\n object h = SecretKeyAuth.SignHmacSha256(data, key); }\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk", "5 X25519 key_generation at_risk", "6 X25519 key_establishment at_risk",
				"7 XSalsa20-Poly1305 encryption unknown", "8 BLAKE2b hash unknown", "9 Argon2 key_derivation unknown", "10 HMAC-SHA-256 mac unknown"}},

		{"no using", "class A { object a = Key.Create(method); object b = PublicKeyAuth.GenerateKeyPair(); object c = SecretBox.Create(data, nonce, key); }\n", nil},
		{"its own class", "using Acme.Boxes;\nclass SecretBox { public static object Create(int a) => null; }\nclass A { object a = SecretBox.Create(1); object b = Key.Create(2); }\n", nil},
	})
}

func TestSignalKeys(t *testing.T) {
	const protocol = "import org.signal.libsignal.protocol.*;\nimport org.signal.libsignal.protocol.ecc.*;\nimport org.signal.libsignal.protocol.kem.*;\n"
	checkBound(t, "Input.java", []boundCase{
		{"new keys", protocol + "class A {\n Object a = IdentityKeyPair.generate();\n Object b = Curve.generateKeyPair();\n Object c = ECKeyPair.generate();\n Object d = ECPrivateKey.generate();\n Object e = KEMKeyPair.generate(KEMKeyType.KYBER_1024); }\n",
			[]string{"5 ECC curve25519 key_generation at_risk", "6 ECC curve25519 key_generation at_risk", "7 ECC curve25519 key_generation at_risk", "8 ECC curve25519 key_generation at_risk", "9 Kyber 1024 key_generation unknown"}},
		{"keys that are read", protocol + "class A {\n Object a = new IdentityKeyPair(new IdentityKey(bytes, 0), key);\n Object b = new ECPublicKey(bytes);\n Object c = new ECPrivateKey(bytes);\n Object d = new KEMPublicKey(bytes); }\n",
			[]string{"5 ECC curve25519 key_loading at_risk", "6 ECC curve25519 key_loading at_risk", "7 ECC curve25519 key_loading at_risk", "8 Kyber 1024 key_loading unknown"}},
		{"sessions", protocol + "import org.signal.libsignal.metadata.SealedSessionCipher;\nclass A {\n Object a = new SessionCipher(store, address);\n Object b = new SealedSessionCipher(store, id, number, device); }\n", []string{"7 X25519 key_establishment at_risk", "6 Signal protocol key_establishment unknown"}},
		{"others", "import org.signal.libsignal.svr2.PinHash;\nimport org.signal.libsignal.crypto.*;\nclass A {\n Object a = PinHash.svr2(pin, name, group);\n Object b = new Aes256GcmSiv(key);\n Object c = new CryptographicMac(\"HmacSha256\", key);\n Object d = new CryptographicHash(\"SHA-1\"); }\n", []string{"7 SHA-1 unknown unknown", "4 Argon2id key_derivation unknown", "5 AES 256 encryption unknown", "6 HMAC-SHA-256 mac unknown"}},
		{"before", "import org.whispersystems.libsignal.*;\nimport org.whispersystems.libsignal.ecc.Curve;\nimport org.whispersystems.libsignal.util.KeyHelper;\nclass A {\n Object a = KeyHelper.generateIdentityKeyPair();\n Object b = Curve.calculateSignature(key, data);\n Object c = Curve.calculateAgreement(other, key);\n Object d = new SessionCipher(store, address); }\n", []string{"5 ECC curve25519 key_generation at_risk", "6 ECC curve25519 signature at_risk", "7 X25519 key_establishment at_risk", "8 X25519 key_establishment at_risk"}},
		{"other classes", "import com.example.shapes.*;\nclass A { Object a = Curve.generateKeyPair(); Object b = IdentityKeyPair.generate(); Object c = new SessionCipher(x, y); }\n", nil},
		{"a key from a store", protocol + "class A { void a() {\n byte[] a = store.getIdentityKeyPair().getPrivateKey().calculateAgreement(other);\n byte[] b = key.calculateSignature(data); } }\n",
			[]string{"5 X25519 key_establishment at_risk", "6 ECC curve25519 signature at_risk"}},
		{"a key of another library", "import com.example.keys.*;\nclass A { byte[] a = key.calculateAgreement(other); byte[] b = key.calculateSignature(data); }\n", nil},
		{"an own class", "import org.signal.libsignal.protocol.SignalProtocolAddress;\nclass SessionCipher { }\nclass A { Object c = new SessionCipher(x, y); }\n", nil},
	})
	checkBound(t, "Input.kt", []boundCase{
		{"Signal", "import org.signal.libsignal.protocol.IdentityKeyPair\nimport org.signal.libsignal.protocol.SessionCipher\nimport org.signal.libsignal.protocol.ecc.ECKeyPair\nimport org.signal.libsignal.protocol.ecc.ECPublicKey\nimport org.signal.libsignal.protocol.kem.KEMKeyPair\nimport org.signal.libsignal.protocol.kem.KEMKeyType\n" +
			"val a = IdentityKeyPair.generate()\nval b = ECKeyPair.generate()\nval c = ECPublicKey(bytes)\nval d = KEMKeyPair.generate(KEMKeyType.KYBER_1024)\nval e = SessionCipher(store, address)\n", []string{"7 ECC curve25519 key_generation at_risk", "8 ECC curve25519 key_generation at_risk", "9 ECC curve25519 key_loading at_risk", "10 Kyber 1024 key_generation unknown", "11 Signal protocol key_establishment unknown"}},
		{"other classes", "import com.example.IdentityKeyPair\nval a = IdentityKeyPair.generate()\nval b = ECPublicKey(bytes)\n", nil},
	})
}

func TestJSchCalls(t *testing.T) {
	const body = "class A { void b() throws Exception {\n JSch ssh = new JSch();\n ssh.addIdentity(file);\n ssh.setKnownHosts(hosts);\n Session session = ssh.getSession(user, host, 22);\n KeyPair a = KeyPair.genKeyPair(ssh, KeyPair.RSA, 2048);\n KeyPair b = KeyPair.genKeyPair(ssh, KeyPair.ECDSA, 384);\n KeyPair c = KeyPair.genKeyPair(ssh, KeyPair.ED25519);\n KeyPair d = KeyPair.genKeyPair(ssh, type);\n KeyPair e = KeyPair.load(ssh, file); } }\n"
	checkBound(t, "Input.java", []boundCase{
		{"JSch", "import com.jcraft.jsch.*;\n" + body, []string{"7 RSA 2048 key_generation at_risk", "8 ECC P-384 key_generation at_risk", "9 Ed25519 key_generation at_risk", "3 SSH key_establishment unknown", "6 SSH key_establishment unknown", "4 key_loading unknown", "5 key_loading unknown", "10 key_generation unknown", "11 key_loading unknown"}},
		{"another library", "import com.example.people.*;\nclass A { void b() { x.addIdentity(card); x.getSession(user); KeyPair.load(x); } }\n", nil},
	})
	checkBound(t, "Input.kt", []boundCase{
		{"JSch", "import com.jcraft.jsch.JSch\nfun f() {\n  val ssh = JSch()\n  ssh.addIdentity(file)\n  val session = ssh.getSession(user, host, 22)\n}\n", []string{"3 SSH key_establishment unknown", "5 SSH key_establishment unknown", "4 key_loading unknown"}},
	})
}

func TestKotlinLibraries(t *testing.T) {
	const provider = "import dev.whyoleg.cryptography.*\nimport dev.whyoleg.cryptography.algorithms.*\n"
	const sodium = "import com.ionspin.kotlin.crypto."
	checkBound(t, "Input.kt", []boundCase{
		{"cryptography-kotlin", provider + "val provider = CryptographyProvider.Default\nval a = provider.get(ECDSA)\nval b = provider.get(ECDSA).keyPairGenerator(EC.Curve.P384).generateKey()\nval c = provider.get(RSA.OAEP)\nval d = CryptographyProvider.Default.get(SHA512).hasher()\nval e = provider.get(AES.GCM)\nval f = provider.get(XDH).publicKeyDecoder(XDH.Curve.X25519)\nval g = provider.get(EdDSA)\nval h = provider.get(MD5)\n", []string{"4 ECC signature at_risk", "5 ECC P-384 key_generation at_risk", "6 RSA unknown at_risk", "9 X25519 key_loading at_risk", "10 ECC signature at_risk", "11 MD5 unknown unknown", "7 SHA-512 hash unknown", "8 AES encryption unknown"}},
		{"cryptography-kotlin by its class", "import dev.whyoleg.cryptography.algorithms.RSA\nimport dev.whyoleg.cryptography.algorithms.asymmetric.ECDH\nval a = provider.get(RSA.PSS)\nval b = provider.get(ECDH)\nval c = list.get(index)\nval d = map.get(RSA.name)\n", []string{"3 RSA signature at_risk", "4 ECC key_establishment at_risk"}},
		{"the size of a key", provider + "val a = provider.get(RSA.PSS).keyPairGenerator(3072.bits, SHA256)\nval b = provider.get(RSA.OAEP).keyPairGenerator(size)\nval c = provider.get(RSA.OAEP).privateKeyDecoder(SHA256)\n",
			[]string{"3 RSA 3072 key_generation at_risk", "4 RSA key_generation at_risk", "5 RSA key_loading at_risk"}},
		{"another get", "import com.example.*\nval a = provider.get(ECDSA)\nval b = map.get(RSA.OAEP)\n", nil},
		{"get with an own name", provider + "enum class HMAC { A }\nval a = map.get(HMAC)\nval b = map.get(key)\n", nil},
		{"Krypto", "import korlibs.crypto.*\nval a = data.md5()\nval b = data.sha256().hex\nval c = SHA1.digest(data)\nval d = AES.encryptAesCbc(data, key, iv, Padding.PKCS7Padding)\nval e = HMAC.hmacSHA256(key, data)\nval f = PBKDF2.pbkdf2WithHmacSHA256(password, salt, 1000, 256)\n", []string{"2 MD5 unknown unknown", "4 SHA-1 unknown unknown", "3 SHA-256 hash unknown", "5 AES encryption unknown", "6 HMAC-SHA-256 mac unknown", "7 PBKDF2 key_derivation unknown"}},
		{"Krypto by name", "import com.soywiz.krypto.sha1\nval a = data.sha1()\nval b = data.md5()\n", []string{"2 SHA-1 unknown unknown"}},
		{"another function", "import com.example.sha1\nval a = data.sha1()\nval b = data.md5()\n", nil},
		{"KotlinCrypto", "import org.kotlincrypto.hash.sha2.SHA256\nimport org.kotlincrypto.hash.md.MD5\nimport org.kotlincrypto.macs.hmac.sha1.HmacSHA1\nval a = SHA256()\nval b = MD5().digest(data)\nval c = HmacSHA1(key)\n", []string{"5 MD5 unknown unknown", "6 SHA-1 mac at_risk", "4 SHA-256 hash unknown"}},
		{"another hash", "import com.example.SHA256\nval a = SHA256()\nval b = MD5()\n", nil},
		{"libsodium", sodium + "signature.Signature\n" + sodium + "box.Box\n" + sodium + "kem.MlKem768\n" + sodium + "secretbox.SecretBox\nval a = Signature.keypair()\nval b = Signature.detached(data, key)\nval c = Box.easy(data, nonce, other, key)\nval d = MlKem768.keypair()\nval e = SecretBox.easy(data, nonce, key)\n", []string{"5 Ed25519 key_generation at_risk", "6 Ed25519 signature at_risk", "7 X25519 key_establishment unknown", "8 ML-KEM 768 key_generation unknown", "9 XSalsa20-Poly1305 encryption unknown"}},
		{"libsodium with no new method", sodium + "box.Box\nval a = Box.keypair()\nval b = Box.easy(data, nonce, other, key)\n", []string{"2 X25519 key_generation at_risk", "3 X25519 key_establishment at_risk"}},
		{"another box", "import com.example.shop.Box\nval a = Box.easy(data)\nval b = Box.keypair()\n", nil},
	})
}

func TestJavaCurveLibraries(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"blst", "import supranational.blst.*;\nclass A { void b() {\n SecretKey key = new SecretKey();\n Pairing pairing = new Pairing(true, name);\n P1_Affine p = new P1_Affine(bytes); } }\n", []string{"3 ECC BLS12-381 unknown at_risk", "4 ECC BLS12-381 signature at_risk", "5 ECC BLS12-381 unknown at_risk"}},
		{"Teku", "import tech.pegasys.teku.bls.*;\nclass A {\n Object a = BLSKeyPair.random(random);\n Object b = BLS.sign(key, data);\n Object c = BLSPublicKey.fromHexString(text); }\n", []string{"3 ECC BLS12-381 key_generation at_risk", "4 ECC BLS12-381 signature at_risk", "5 ECC BLS12-381 key_loading at_risk"}},
		{"Tuweni", "import org.apache.tuweni.crypto.SECP256K1;\nimport org.apache.tuweni.crypto.Hash;\nimport org.apache.tuweni.crypto.mikuli.BLS12381;\nclass A {\n Object a = SECP256K1.KeyPair.random();\n Object b = SECP256K1.sign(data, keys);\n Object c = Hash.keccak256(data);\n Object d = BLS12381.sign(keys, data, 1); }\n", []string{"5 ECC secp256k1 key_generation at_risk", "6 ECC secp256k1 signature at_risk", "8 ECC BLS12-381 signature at_risk", "7 Keccak-256 hash unknown"}},
		{"other classes", "import com.example.math.*;\nclass A { Object a = new Pairing(x, y); Object b = BLS.sign(key, data); Object c = Hash.keccak256(data); }\n", nil},
		{"a name for two curves", "import java.security.*;\nclass A { void b() throws Exception {\n KeyFactory a = KeyFactory.getInstance(\"EdDSA\");\n KeyPairGenerator c = KeyPairGenerator.getInstance(\"EdDSA\");\n KeyPairGenerator d = KeyPairGenerator.getInstance(\"Ed25519\"); } }\n", []string{"3 ECC key_loading at_risk", "4 ECC key_generation at_risk", "5 Ed25519 key_generation at_risk"}},
	})
	checkBound(t, "Input.kt", []boundCase{
		{"Teku", "import tech.pegasys.teku.bls.BLSKeyPair\nval a = BLSKeyPair.random(random)\n", []string{"2 ECC BLS12-381 key_generation at_risk"}},
	})
}

func TestJose4jKeyGeneration(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"jose4j", "import org.jose4j.jwk.EcJwkGenerator;\nimport org.jose4j.jwk.RsaJwkGenerator;\nimport org.jose4j.keys.EllipticCurves;\nclass Keys {\n    void make() throws Exception {\n        RsaJwkGenerator.generateJwk(2048);\n        EcJwkGenerator.generateJwk(EllipticCurves.P256);\n    }\n}\n", []string{"6 RSA 2048 key_generation at_risk", "7 ECC P-256 key_generation at_risk"}},
		{"other package", "import com.example.jwk.RsaJwkGenerator;\nclass Keys { void make() { RsaJwkGenerator.generateJwk(2048); } }\n", nil},
	})
}
