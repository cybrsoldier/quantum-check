// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestLibrariesInScripts(t *testing.T) {
	cases := []boundCase{
		{"passwords", "import argon2 from 'argon2';\nimport { hash, verify } from '@node-rs/bcrypt';\nawait argon2.hash(p);\nawait hash(p, 12);\nawait verify(p, h);\n",
			[]string{"3 Argon2 key_derivation unknown", "4 bcrypt key_derivation unknown", "5 bcrypt key_derivation unknown"}},
		{"libsodium", "import sodium from 'libsodium-wrappers';\nawait sodium.ready;\nsodium.crypto_sign_keypair();\nsodium.crypto_box_seal(m, k);\nsodium.crypto_secretbox_easy(m, n, k);\nsodium.randombytes_buf(24);\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 X25519 key_establishment at_risk", "5 XSalsa20-Poly1305 encryption unknown"}},
		{"SSH", "import { Client, utils } from 'ssh2';\nimport SftpClient from 'ssh2-sftp-client';\nconst a = new Client();\nconst b = new SftpClient();\nutils.generateKeyPairSync('ed25519');\nutils.generateKeyPairSync('rsa', { bits: 3072 });\nutils.parseKey(text);\n",
			[]string{"5 Ed25519 key_generation at_risk", "6 RSA 3072 key_generation at_risk", "3 SSH key_establishment unknown", "4 SSH key_establishment unknown", "7 key_loading unknown"}},
		{"tokens with nothing said", "import jwt from 'jsonwebtoken';\njwt.sign(body, secret);\njwt.sign(body, secret, { expiresIn: '1h' });\njwt.verify(text, key);\njwt.sign(body, key, options);\njwt.sign(body, key, { ...options });\n",
			[]string{"2 HMAC-SHA-256 mac unknown", "3 HMAC-SHA-256 mac unknown", "4 signature unknown", "5 signature unknown", "6 signature unknown"}},
		{"jsencrypt and jsrsasign", "import { JSEncrypt } from 'jsencrypt';\nimport { KEYUTIL, KJUR } from 'jsrsasign';\nnew JSEncrypt();\nKEYUTIL.generateKeypair('RSA', 2048);\nKEYUTIL.generateKeypair('EC', 'secp256r1');\nKEYUTIL.getKey(pem);\nKJUR.jws.JWS.verifyJWT(a, b, c);\n",
			[]string{"3 RSA unknown at_risk", "4 RSA 2048 key_generation at_risk", "5 ECC P-256 key_generation at_risk", "6 key_loading unknown", "7 signature unknown"}},
		{"OpenPGP", "import * as openpgp from 'openpgp';\nawait openpgp.generateKey({ type: 'rsa', rsaBits: 4096, userIDs });\nawait openpgp.generateKey({ userIDs });\nawait openpgp.readKey({ armoredKey });\nawait openpgp.encrypt({ message });\n",
			[]string{"2 RSA 4096 key_generation at_risk", "3 key_generation unknown", "4 key_loading unknown", "5 encryption unknown"}},
		{"objects for codes", "import { TOTP, Authenticator } from 'otplib';\nimport speakeasy from 'speakeasy';\nnew TOTP();\nnew Authenticator({ step: 30 });\nnew TOTP({ algorithm: 'sha256' });\nspeakeasy.time({ secret });\n",
			[]string{"3 SHA-1 mac at_risk", "4 SHA-1 mac at_risk", "6 SHA-1 mac at_risk", "5 HMAC-SHA-256 mac unknown"}},
		{"web push", "const webpush = require('web-push');\nwebpush.generateVAPIDKeys();\nwebpush.sendNotification(a, b);\nwebpush.sendNotification(a);\nwebpush.getVapidHeaders(a, b, c, d, 'aes128gcm');\nwebpush.sendNotification(a, null, { vapidDetails: b });\n",
			[]string{"2 ECC P-256 key_generation at_risk", "3 ECC P-256 key_establishment at_risk", "5 ECC P-256 signature at_risk", "6 ECC P-256 signature at_risk", "3 AES 128 encryption unknown"}},
		{"codes with settings in another place", "const { authenticator, totp } = require('otplib');\nauthenticator.options = { algorithm: 'sha256', digits: 8 };\nauthenticator.verify({ token, secret });\n",
			[]string{"3 HMAC mac unknown"}},
		{"codes for a second login step", "import { TOTP, URI } from 'otpauth';\nimport * as speakeasy from 'speakeasy';\nimport { generate, authenticator } from 'otplib';\nnew TOTP({ issuer: 'a', secret });\nnew TOTP({ algorithm: 'SHA256', secret });\nnew TOTP({ ...options });\nTOTP.generate(options);\nspeakeasy.totp({ secret: a, encoding: 'base32', algorithm: 'sha512' });\nspeakeasy.totp.verify({ secret: a, token: { algorithm: 'sha512' } });\ngenerate({ secret, algorithm });\nauthenticator.check(a, b);\nURI.parse(a);\nnew TOTP();\n",
			[]string{"4 SHA-1 mac at_risk", "9 SHA-1 mac at_risk", "11 SHA-1 mac at_risk", "13 SHA-1 mac at_risk", "5 HMAC-SHA-256 mac unknown", "6 HMAC mac unknown", "7 HMAC mac unknown", "8 HMAC-SHA-512 mac unknown", "10 HMAC mac unknown"}},
		{"Electron and TLS of Node.js", "import { safeStorage, app } from 'electron';\nimport tls from 'node:tls';\nimport { createServer } from 'https';\nimport { createServer as plain } from 'http';\nsafeStorage.encryptString(a);\ntls.createSecureContext(options);\ncreateServer(options);\nplain(options);\napp.connect(options);\ntls.checkServerIdentity(a, b);\nnew https.Server(options);\nimport https from 'https';\n",
			[]string{"6 TLS key_establishment unknown", "7 TLS key_establishment unknown", "11 TLS key_establishment unknown", "5 encryption unknown"}},
		{"parts of a package", "const forge = require('node-forge');\nconst { md, pki } = forge;\nconst rsa = forge.pki.rsa;\nmd.sha1.create();\npki.certificateFromPem(pem);\nrsa.generateKeyPair({ bits: 3072, e: 65537 });\n",
			[]string{"4 SHA-1 unknown unknown", "6 RSA 3072 key_generation at_risk", "5 key_loading unknown"}},
		{"parts with other names", "import CryptoJS from 'crypto-js';\nconst { PBKDF2, TripleDES: old } = CryptoJS;\nPBKDF2(p, s, { keySize: 8 });\nold.decrypt(m, k);\n",
			[]string{"4 3DES unknown unknown", "3 PBKDF2 key_derivation unknown"}},
		{"one file of a package", "import sha256 from 'crypto-js/sha256';\nimport AES from 'crypto-js/aes.js';\nimport { MD5 } from 'crypto-es';\nsha256(m);\nAES.encrypt(m, k);\nMD5(m);\n",
			[]string{"6 MD5 unknown unknown", "4 SHA-256 hash unknown", "5 AES encryption unknown"}},
		{"a hash in steps", "import { sha3_256 } from '@noble/hashes/sha3.js';\nconst h = sha3_256.create();\n", []string{"2 SHA3-256 hash unknown"}},

		{"names that are no library", "import { Client } from 'pg';\nimport { hash } from './argon2.js';\nconst { md, pki } = settings;\nnew Client();\nhash(p);\nmd.sha1.create();\npki.certificateFromPem(pem);\n", nil},
		{"a part of something else", "const forge = require('./forge');\nconst { md } = forge;\nmd.sha1.create();\n// const { md } = require('node-forge');\n", nil},
		{"another meaning later", "const forge = require('node-forge');\nconst { version } = forge;\nconst options = forge.options;\nversion(1);\noptions.sign(2);\n", nil},
	}
	checkBound(t, "input.ts", cases)
	checkBound(t, "input.js", cases)
}

func TestLibrariesInPython(t *testing.T) {
	checkBound(t, "input.py", []boundCase{
		{"passwords", "import argon2\nfrom argon2 import PasswordHasher\nfrom passlib.hash import bcrypt, md5_crypt\nfrom passlib.context import CryptContext\nPasswordHasher()\nargon2.low_level.hash_secret(a, b, 1, 2, 3, 4, t)\nbcrypt.hash(p)\nmd5_crypt.verify(p, h)\nCryptContext(schemes=[\"argon2\", \"bcrypt\"], deprecated=\"auto\")\n",
			[]string{"8 MD5 unknown unknown", "5 Argon2 key_derivation unknown", "6 Argon2 key_derivation unknown", "7 bcrypt key_derivation unknown", "9 Argon2 key_derivation unknown", "9 bcrypt key_derivation unknown"}},
		{"methods from the settings", "from passlib.context import CryptContext\nCryptContext(schemes=settings.SCHEMES)\n", []string{"2 key_derivation unknown"}},
		{"PyNaCl", "from nacl import bindings, pwhash\nbindings.crypto_box_keypair()\nbindings.crypto_scalarmult(a, b)\npwhash.argon2id.kdf(32, p, s)\nbindings.crypto_secretbox(m, n, k)\n",
			[]string{"2 X25519 key_generation at_risk", "3 X25519 key_establishment at_risk", "4 Argon2id key_derivation unknown", "5 XSalsa20-Poly1305 encryption unknown"}},
		{"SSH", "import paramiko\nimport asyncssh\nclient = paramiko.SSHClient()\nway = paramiko.Transport((host, 22))\nasyncssh.connect(host)\n",
			[]string{"3 SSH key_establishment unknown", "4 SSH key_establishment unknown", "5 SSH key_establishment unknown"}},
		{"certificates", "from cryptography import x509\nfrom cryptography.x509 import load_der_x509_certificate\nx509.load_pem_x509_certificate(pem)\nload_der_x509_certificate(der)\nx509.CertificateBuilder()\n",
			[]string{"3 key_loading unknown", "4 key_loading unknown", "5 signature unknown"}},
		{"keys for tokens", "from jwcrypto import jwk\njwk.JWK.generate(kty='RSA', size=3072)\njwk.JWK.generate(kty='EC', crv='P-384')\njwk.JWK.generate(kty='OKP', crv='Ed25519')\njwk.JWK.generate(kty='oct', size=256)\njwk.JWK.from_pem(pem)\n",
			[]string{"2 RSA 3072 key_generation at_risk", "3 ECC P-384 key_generation at_risk", "4 Ed25519 key_generation at_risk", "5 key_generation unknown", "6 key_loading unknown"}},
		{"tokens with nothing said", "import jwt\njwt.encode(body, key)\njwt.encode(body, key, algorithm=method)\njwt.decode(text, key, algorithms=methods)\n",
			[]string{"2 HMAC-SHA-256 mac unknown", "3 signature unknown", "4 signature unknown"}},
		{"older methods", "from Crypto.Hash import MD4, RIPEMD160\nfrom Crypto.Protocol.KDF import bcrypt\nMD4.new()\nRIPEMD160.new()\nbcrypt(p, 12)\n",
			[]string{"3 MD4 unknown unknown", "4 RIPEMD-160 hash unknown", "5 bcrypt key_derivation unknown"}},
		{"fastecdsa", "from fastecdsa import curve, keys\nprivate_key, public_key = keys.gen_keypair(curve.P256)\nd = keys.gen_private_key(curve.secp256k1)\n",
			[]string{"2 ECC P-256 key_generation at_risk", "3 ECC secp256k1 key_generation at_risk"}},
		{"curves of OpenPGP", "from pgpy import PGPKey\nfrom pgpy.constants import PubKeyAlgorithm, EllipticCurveOID\nPGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.Brainpool_P256)\nPGPKey.new(PubKeyAlgorithm.ECDH, EllipticCurveOID.SECP256K1)\nPGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P521)\n",
			[]string{"3 ECC brainpoolP256r1 key_generation at_risk", "4 ECC secp256k1 key_generation at_risk", "5 ECC P-521 key_generation at_risk"}},
		{"codes, messages and OpenPGP", "import hashlib\nimport gnupg\nimport pyotp\nfrom pgpy import PGPKey\nfrom pgpy.constants import PubKeyAlgorithm\nfrom pywebpush import webpush\npyotp.TOTP(secret)\npyotp.TOTP(secret, digest=hashlib.sha256).now()\npyotp.HOTP(secret, 6, method)\ngnupg.GPG(gnupghome=home)\nPGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 4096)\nPGPKey.new(kind, 4096)\nPGPKey.from_file(name)\nwebpush(info, data, vapid_private_key=key)\npyotp.random_base32()\nwebpush(info, vapid_private_key=key)\npyotp.TOTP(secret, **options)\npyotp.TOTP(secret, digest=None)\nPGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P256)\nPGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519)\nPGPKey.new(PubKeyAlgorithm.ECDH, EllipticCurveOID.Curve25519)\nPGPKey.new(PubKeyAlgorithm.DSA, 2048)\n",
			[]string{"7 SHA-1 mac at_risk", "11 RSA 4096 key_generation at_risk", "14 ECC P-256 key_establishment at_risk", "14 ECC P-256 signature at_risk", "16 ECC P-256 signature at_risk", "18 SHA-1 mac at_risk", "19 ECC P-256 key_generation at_risk", "20 Ed25519 key_generation at_risk", "21 X25519 key_generation at_risk", "22 DSA 2048 key_generation at_risk", "8 HMAC-SHA-256 mac unknown", "9 HMAC mac unknown", "14 AES 128 encryption unknown", "17 HMAC mac unknown", "10 unknown unknown", "12 key_generation unknown", "13 key_loading unknown"}},
		{"names that are no library", "import mycompany.argon2 as argon2\nfrom .ssh import SSHClient\nfrom myapp import keys\nargon2.PasswordHasher()\nSSHClient()\nkeys.gen_keypair(curve.P256)\nkeys.gen_private_key(curve.P256)\ntransport.connect(host)\n# paramiko.SSHClient()\ntext = 'paramiko.SSHClient()'\n", nil},
	})
}

func TestLibrariesInJava(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"TLS", "import javax.net.ssl.*;\nimport org.apache.hc.core5.ssl.SSLContextBuilder;\nclass A { void f() {\n  org.apache.http.ssl.SSLContexts.custom().build();\n  SSLContextBuilder.create();\n  KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());\n  TrustManagerFactory.getInstance(\"PKIX\");\n  new SSLContextBuilder();\n  SSLContextBuilder.other();\n} }\n",
			[]string{"4 TLS key_establishment unknown", "5 TLS key_establishment unknown", "6 TLS key_loading unknown", "7 TLS key_loading unknown", "8 TLS key_establishment unknown"}},
		{"codes, addresses and passwords", "import com.azure.storage.blob.sas.BlobServiceSasSignatureValues;\nimport com.eatthepath.otp.*;\nimport org.bouncycastle.crypto.generators.OpenBSDBCrypt;\nclass A { void f() {\n  new BlobServiceSasSignatureValues(end, rights);\n  new TimeBasedOneTimePasswordGenerator();\n  new TimeBasedOneTimePasswordGenerator(time, 6, \"HmacSHA256\");\n  new TimeBasedOneTimePasswordGenerator(time, 6, method);\n  new HmacOneTimePasswordGenerator(6);\n  OpenBSDBCrypt.generate(\"2y\", p, s, 12);\n  OpenBSDBCrypt.checkPassword(h, p);\n  new TimeBasedOneTimePasswordGenerator(d, 6, TimeBasedOneTimePasswordGenerator.TOTP_ALGORITHM_HMAC_SHA1);\n  new TimeBasedOneTimePasswordGenerator(d, 6, TimeBasedOneTimePasswordGenerator.TOTP_ALGORITHM_HMAC_SHA512);\n} }\n",
			[]string{"6 SHA-1 mac at_risk", "9 SHA-1 mac at_risk", "12 SHA-1 mac at_risk", "5 HMAC-SHA-256 mac unknown", "7 HMAC-SHA-256 mac unknown", "8 HMAC mac unknown", "10 bcrypt key_derivation unknown", "11 bcrypt key_derivation unknown", "13 HMAC-SHA-512 mac unknown"}},
		{"hashes", "import org.apache.commons.codec.digest.*;\nimport com.google.common.hash.Hashing;\nclass A { void f() {\n  DigestUtils.md5Hex(a);\n  DigestUtils.sha256Hex(a);\n  Hashing.sha1();\n  Hashing.sha512();\n  Hashing.murmur3_128();\n} }\n",
			[]string{"4 MD5 unknown unknown", "6 SHA-1 unknown unknown", "5 SHA-256 hash unknown", "7 SHA-512 hash unknown"}},
		{"MACs", "import org.apache.commons.codec.digest.HmacAlgorithms;\nimport org.apache.commons.codec.digest.HmacUtils;\nclass A { void f() {\n  new HmacUtils(HmacAlgorithms.HMAC_SHA_256, k).hmacHex(a);\n  new HmacUtils(HmacAlgorithms.HMAC_MD5, k);\n  new HmacUtils(method, k);\n  HmacUtils.hmacSha1Hex(k, a);\n} }\n",
			[]string{"5 MD5 mac at_risk", "7 SHA-1 mac at_risk", "4 HMAC-SHA-256 mac unknown", "6 HMAC mac unknown"}},
		{"passwords", "import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;\nimport org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\nimport org.mindrot.jbcrypt.BCrypt;\nclass A { void f() {\n  new BCryptPasswordEncoder(12);\n  Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();\n  BCrypt.hashpw(p, BCrypt.gensalt());\n} }\n",
			[]string{"5 bcrypt key_derivation unknown", "6 Argon2 key_derivation unknown", "7 bcrypt key_derivation unknown"}},
		{"tokens", "import io.jsonwebtoken.Jwts;\nimport io.jsonwebtoken.security.Keys;\nclass A { void f() {\n  Jwts.SIG.ES256.keyPair().build();\n  Jwts.SIG.RS512.keyPair();\n  Jwts.SIG.HS256.key().build();\n  Keys.hmacShaKeyFor(b);\n  Jwts.parser().verifyWith(k).build();\n} }\n",
			[]string{"4 ECC P-256 key_generation at_risk", "5 RSA key_generation at_risk", "6 HMAC-SHA-256 key_generation unknown", "7 HMAC key_loading unknown", "8 signature unknown"}},
		{"Nimbus", "import com.nimbusds.jose.crypto.*;\nimport com.nimbusds.jose.jwk.*;\nimport com.nimbusds.jose.jwk.gen.*;\nclass A { void f() {\n  new RSASSASigner(k);\n  new ECDSAVerifier(ECKey.parse(t));\n  new RSAKeyGenerator(3072).generate();\n  new ECKeyGenerator(Curve.P_256).generate();\n  RSAKey.parse(t);\n  new MACSigner(s);\n} }\n",
			[]string{"5 RSA signature at_risk", "6 ECC signature at_risk", "6 ECC key_loading at_risk", "7 RSA 3072 key_generation at_risk", "8 ECC P-256 key_generation at_risk", "9 RSA key_loading at_risk", "10 HMAC mac unknown"}},
		{"certificates and SSH", "import java.security.cert.CertificateFactory;\nimport com.jcraft.jsch.JSch;\nimport org.apache.sshd.client.SshClient;\nclass A { void f() {\n  CertificateFactory.getInstance(\"X.509\");\n  new JSch();\n  SshClient.setUpDefaultClient();\n} }\n",
			[]string{"6 SSH key_establishment unknown", "7 SSH key_establishment unknown", "5 key_loading unknown"}},
		{"the whole name", "class A { void f() {\n  org.apache.commons.codec.digest.DigestUtils.md5Hex(a);\n  com.example.codec.DigestUtils.md5Hex(a);\n} }\n", []string{"2 MD5 unknown unknown"}},
		{"names that are no library", "import com.example.DigestUtils;\nimport com.example.Keys;\nclass A { void f() {\n  DigestUtils.md5Hex(a);\n  Keys.hmacShaKeyFor(b);\n  new JSch();\n  // Hashing.sha1()\n  String s = \"Hashing.sha1()\";\n} }\n", nil},
	})
}

func TestLibrariesInCSharp(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"a hash that is chosen", "using System.Security.Cryptography;\nclass A { void F() {\n  IncrementalHash.CreateHash(HashAlgorithmName.SHA256);\n  IncrementalHash.CreateHMAC(HashAlgorithmName.SHA512, k);\n  IncrementalHash.CreateHash(name);\n  CryptographicOperations.HashData(HashAlgorithmName.SHA1, d);\n  HashAlgorithm.Create(\"SHA384\");\n} }\n",
			[]string{"6 SHA-1 unknown unknown", "3 SHA-256 hash unknown", "4 HMAC-SHA-512 mac unknown", "7 SHA-384 hash unknown", "5 hash unknown"}},
		{"passwords", "using Konscious.Security.Cryptography;\nusing Tool = BCrypt.Net.BCrypt;\nusing Microsoft.AspNetCore.Cryptography.KeyDerivation;\nclass A { void F() {\n  new Argon2id(p);\n  Tool.HashPassword(p, 12);\n  BCrypt.Net.BCrypt.Verify(p, h);\n  KeyDerivation.Pbkdf2(p, s, KeyDerivationPrf.HMACSHA256, 1000, 32);\n} }\n",
			[]string{"5 Argon2id key_derivation unknown", "6 bcrypt key_derivation unknown", "7 bcrypt key_derivation unknown", "8 PBKDF2 key_derivation unknown"}},
		{"certificates", "using System.Security.Cryptography.X509Certificates;\nclass A { void F() {\n  X509CertificateLoader.LoadPkcs12FromFile(a, b);\n  new X509Certificate2(a, b);\n  X509Certificate2.CreateFromPemFile(a, b);\n  new CertificateRequest(a, b, c);\n} }\n",
			[]string{"3 key_loading unknown", "4 key_loading unknown", "5 key_loading unknown", "6 signature unknown"}},
		{"SSH", "using Renci.SshNet;\nclass A { void F() {\n  using var a = new SftpClient(h, u, new PrivateKeyFile(p));\n} }\n", []string{"3 SSH key_establishment unknown", "3 key_loading unknown"}},
		{"Bouncy Castle", "using Org.BouncyCastle.Security;\nusing Org.BouncyCastle.Crypto.Parameters;\nclass A { void F() {\n  DigestUtilities.GetDigest(\"SHA-1\");\n  MacUtilities.GetMac(\"HMAC-SHA256\");\n  PrivateKeyFactory.CreateKey(b);\n  new Ed25519PrivateKeyParameters(b, 0);\n} }\n",
			[]string{"4 SHA-1 unknown unknown", "7 Ed25519 key_loading at_risk", "5 HMAC-SHA-256 mac unknown", "6 key_loading unknown"}},
		{"without brackets", "using System.Security.Cryptography;\nclass A { void F() {\n  var a = new TripleDESCryptoServiceProvider { Mode = CipherMode.CBC };\n  var b = new RSACng { KeySize = 3072 };\n  var c = new Order { Hash = 1 };\n} }\n",
			[]string{"3 3DES unknown unknown", "4 RSA key_generation at_risk"}},
		{"names that are no library", "using Example.Ssh;\nclass A { void F() {\n  new SftpClient(h);\n  BCrypt.HashPassword(p);\n  X509CertificateLoader.LoadCertificate(a);\n  // BCrypt.Net.BCrypt.Verify(p, h)\n} }\nclass Argon2id { }\n", nil},
	})
}

func TestLibrariesInGo(t *testing.T) {
	head := func(imports ...string) string {
		return "package a\nimport (\"" + strings.Join(imports, "\"; \"") + "\")\n"
	}
	checkBound(t, "input.go", []boundCase{
		{"tokens", head("github.com/golang-jwt/jwt/v5") + "func f() {\n\tjwt.ParseRSAPrivateKeyFromPEM(b)\n\tjwt.ParseECPublicKeyFromPEM(b)\n\tjwt.ParseWithClaims(t, c, k)\n}\n",
			[]string{"4 RSA key_loading at_risk", "5 ECC key_loading at_risk", "6 signature unknown"}},
		{"an older path", head("github.com/dgrijalva/jwt-go") + "func f() {\n\tjwt.ParseRSAPublicKeyFromPEM(b)\n}\n", []string{"4 RSA key_loading at_risk"}},
		{"certificates", head("crypto/x509") + "func f() {\n\tx509.ParseCertificate(b)\n\tx509.ParseCertificateRequest(b)\n\tx509.NewCertPool()\n}\n", []string{"4 key_loading unknown", "5 key_loading unknown"}},
		{"SSH", head("golang.org/x/crypto/ssh", "golang.org/x/crypto/ssh/knownhosts") + "func f() {\n\tknownhosts.New(p)\n\tssh.PublicKeys(s)\n\tssh.Dial(\"tcp\", a, c)\n}\n",
			[]string{"4 key_loading unknown", "5 signature unknown", "6 SSH key_establishment unknown"}},
		{"age", head("filippo.io/age") + "func f() {\n\tage.GenerateX25519Identity()\n\tage.NewScryptRecipient(p)\n}\n", []string{"4 X25519 key_generation at_risk", "5 scrypt key_derivation unknown"}},
		{"WireGuard", head("golang.zx2c4.com/wireguard/wgctrl/wgtypes") + "\n\nfunc main() {\n\tkey, err := wgtypes.GeneratePrivateKey()\n\twgtypes.GenerateKey()\n\t_, _ = key, err\n}\n", []string{"6 X25519 key_generation at_risk"}},
		{"WireGuard name in another package", head("example.com/wireguard/wgtypes") + "func f() {\n\twgtypes.GeneratePrivateKey()\n}\n", nil},
		{"Ethereum", head("github.com/ethereum/go-ethereum/crypto") + "func f() {\n\tcrypto.GenerateKey()\n\tcrypto.Keccak256(b)\n}\n", []string{"4 ECC secp256k1 key_generation at_risk", "5 Keccak-256 hash unknown"}},
		{"containers", head("github.com/opencontainers/go-digest", "github.com/opencontainers/image-spec/identity") + "func f() {\n\tdigest.FromBytes(b)\n\tdigest.Canonical.Digester()\n\tdigest.SHA512.FromString(s)\n\tidentity.ChainIDs(l)\n\tdigest.Canonical.String()\n\tdigest.Parse(s)\n\tother.Canonical.Digester()\n}\n",
			[]string{"4 SHA-256 hash unknown", "5 SHA-256 hash unknown", "6 SHA-512 hash unknown", "7 SHA-256 hash unknown"}},
		{"TLS for services", head("github.com/docker/go-connections/tlsconfig", "github.com/docker/go-connections/sockets", "github.com/coreos/go-systemd/v22/activation", "github.com/hashicorp/memberlist") + "func f() {\n\ttlsconfig.Client(o)\n\tsockets.NewTCPSocket(a, c)\n\tsockets.NewTCPSocket(a, nil)\n\tactivation.TLSListeners(c)\n\tactivation.TLSListeners(nil)\n\tactivation.Listeners()\n\tmemberlist.NewKeyring(l, l[0])\n}\n",
			[]string{"4 TLS key_establishment unknown", "5 TLS key_establishment unknown", "7 TLS key_establishment unknown", "10 AES encryption unknown"}},
		{"codes and messages", head("github.com/pquerna/otp/totp", "github.com/SherClockHolmes/webpush-go") + "func f() {\n\ttotp.Validate(c, s)\n\ttotp.ValidateCustom(c, s, t, o)\n\twebpush.SendNotification(b, s, o)\n\twebpush.GenerateVAPIDKeys()\n\ttotp.ValidateCustom(c, s, t, totp.ValidateOpts{Digits: 6})\n\ttotp.ValidateCustom(c, s, t, totp.ValidateOpts{Digits: 6, Algorithm: otp.AlgorithmSHA1})\n\ttotp.ValidateCustom(c, s, t, totp.ValidateOpts{Algorithm: otp.AlgorithmSHA256})\n\ttotp.ValidateCustom(c, s, t, totp.ValidateOpts{Algorithm: a})\n}\n",
			[]string{"4 SHA-1 mac at_risk", "6 ECC P-256 key_establishment at_risk", "6 ECC P-256 signature at_risk", "7 ECC P-256 key_generation at_risk", "8 SHA-1 mac at_risk", "9 SHA-1 mac at_risk", "5 HMAC mac unknown", "6 AES 128 encryption unknown", "10 HMAC-SHA-256 mac unknown", "11 HMAC mac unknown"}},
		{"names that are no library", head("example.com/jwt/v5", "example.com/ssh") + "func f() {\n\tjwt.ParseRSAPrivateKeyFromPEM(b)\n\tssh.Dial(\"tcp\", a, c)\n}\n", nil},
	})
}

func TestLibrariesInRust(t *testing.T) {
	checkBound(t, "input.rs", []boundCase{
		{"TLS", "use rustls::{ClientConfig, crypto::aws_lc_rs};\nuse native_tls::TlsConnector;\nfn f() {\n    ClientConfig::builder_with_provider(p);\n    aws_lc_rs::default_provider();\n    rustls::crypto::default_fips_provider();\n    TlsConnector::new();\n    reqwest::Identity::from_pem(b);\n    reqwest::Certificate::from_pem_bundle(b);\n    reqwest::Client::new();\n    tokio_rustls::rustls::ServerConfig::builder();\n}\n",
			[]string{"4 TLS key_establishment unknown", "5 TLS key_establishment unknown", "6 TLS key_establishment unknown", "7 TLS key_establishment unknown", "11 TLS key_establishment unknown", "8 key_loading unknown", "9 key_loading unknown"}},
		{"OpenID Connect", "use openidconnect::core::{CoreIdTokenVerifier, CoreJsonWebKeySet, CoreProviderMetadata};\nuse openidconnect::{PkceCodeChallenge, ProviderMetadataWithLogout};\nfn f() {\n    CoreIdTokenVerifier::new_public_client(a, b, c);\n    CoreJsonWebKeySet::fetch_async(a, b);\n    ProviderMetadataWithLogout::discover_async(a, b);\n    PkceCodeChallenge::new_random_sha256();\n    PkceCodeChallenge::new_random_plain();\n}\n",
			[]string{"7 SHA-256 hash unknown", "4 signature unknown", "5 key_loading unknown", "6 key_loading unknown"}},
		{"hashes", "use sha2::{Digest, Sha256};\nuse sha3::Sha3_512;\nfn f() {\n    Sha256::digest(b);\n    let h = Sha3_512::new();\n    blake3::hash(b);\n}\n",
			[]string{"4 SHA-256 hash unknown", "5 SHA3-512 hash unknown", "6 BLAKE3 hash unknown"}},
		{"MACs", "use hmac::{Hmac, Mac};\nuse sha2::Sha384;\ntype Tag = Hmac<Sha384>;\nfn f() {\n    Tag::new_from_slice(k);\n}\n", []string{"3 HMAC-SHA-384 mac unknown"}},
		{"ciphers", "use aes_gcm::{Aes256Gcm, KeyInit};\nuse chacha20poly1305::ChaCha20Poly1305;\nfn f() {\n    Aes256Gcm::new(k);\n    ChaCha20Poly1305::new_from_slice(k);\n    cbc::Encryptor::<aes::Aes128>::new(k, i);\n}\n",
			[]string{"4 AES 256 encryption unknown", "5 ChaCha20-Poly1305 encryption unknown", "6 AES 128 encryption unknown"}},
		{"a cipher by another name", "use cbc::Decryptor;\ntype Old = Decryptor<des::TdesEde3>;\nfn f() { Old::new(k, i); }\n", []string{"2 3DES unknown unknown"}},
		{"keys from passwords", "use argon2::Argon2;\nuse hkdf::Hkdf;\nuse sha2::Sha256;\nfn f() {\n    Argon2::default();\n    Hkdf::<Sha256>::new(None, k);\n    pbkdf2::pbkdf2_hmac::<Sha256>(p, s, 1000, o);\n    bcrypt::hash(p, 12);\n}\n",
			[]string{"5 Argon2 key_derivation unknown", "6 HKDF key_derivation unknown", "7 PBKDF2 key_derivation unknown", "8 bcrypt key_derivation unknown"}},
		{"ring", "use ring::{aead, digest, hmac};\nfn f() {\n    aead::UnboundKey::new(&aead::AES_256_GCM, k);\n    digest::digest(&digest::SHA384, b);\n    hmac::Key::new(hmac::HMAC_SHA512, k);\n}\n",
			[]string{"3 AES 256 encryption unknown", "4 SHA-384 hash unknown", "5 HMAC-SHA-512 mac unknown"}},
		{"OpenSSL", "use openssl::{ec::EcGroup, hash::MessageDigest, nid::Nid, pkey::PKey, symm::Cipher};\nfn f() {\n    MessageDigest::sha256();\n    Cipher::aes_256_cbc();\n    Cipher::des_ede3_cbc();\n    PKey::private_key_from_pem(b);\n    EcGroup::from_curve_name(Nid::SECP384R1);\n}\n",
			[]string{"5 3DES unknown unknown", "3 SHA-256 hash unknown", "4 AES 256 encryption unknown", "6 key_loading unknown"}},
		{"tokens and certificates", "use jsonwebtoken::{EncodingKey, Header};\nuse rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384};\nfn f() {\n    Header::default();\n    EncodingKey::from_secret(b);\n    KeyPair::generate();\n    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384);\n}\n",
			[]string{"6 ECC key_generation at_risk", "7 ECC P-384 key_generation at_risk", "4 HMAC-SHA-256 mac unknown", "5 HMAC key_loading unknown"}},
		{"names that are no library", "use crate::hashes::Sha256;\nstruct Aes256Gcm;\nfn f() {\n    Sha256::digest(b);\n    Aes256Gcm::new(k);\n    // sha2::Sha256::digest(b)\n    let s = \"blake3::hash(b)\";\n}\n", nil},
	})
}

func TestLibrariesInC(t *testing.T) {
	const evp = "#include <openssl/evp.h>\n"
	checkBound(t, "input.c", []boundCase{
		{"OpenSSL", evp + "void f(void) {\n  EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), NULL, k, i);\n  EVP_CIPHER_fetch(NULL, \"AES-256-CBC\", NULL);\n  PKCS5_PBKDF2_HMAC(p, n, s, m, 1000, EVP_sha512(), 32, o);\n  EVP_KDF_fetch(NULL, \"HKDF\", NULL);\n}\n",
			[]string{"3 AES 128 encryption unknown", "4 AES 256 encryption unknown", "5 PBKDF2 key_derivation unknown", "5 SHA-512 hash unknown", "6 HKDF key_derivation unknown"}},
		{"keys and certificates", evp + "#include <openssl/pem.h>\nvoid f(void) {\n  PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);\n  PEM_read_X509(f, NULL, NULL, NULL);\n}\n", []string{"4 key_loading unknown", "5 key_loading unknown"}},
		{"mbedTLS", "#include <mbedtls/gcm.h>\n#include <mbedtls/sha256.h>\nvoid f(void) {\n  mbedtls_sha256(a, n, o, 1);\n  mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, k, 256);\n}\n",
			[]string{"4 SHA-224 hash unknown", "5 AES 256 encryption unknown"}},
		{"libgcrypt", "#include <gcrypt.h>\nvoid f(void) {\n  gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0);\n  gcry_md_open(&m, GCRY_MD_SHA1, 0);\n  gcry_mac_open(&a, GCRY_MAC_HMAC_SHA256, 0, NULL);\n}\n",
			[]string{"4 SHA-1 unknown unknown", "3 AES 256 encryption unknown", "5 HMAC-SHA-256 mac unknown"}},
		{"GnuTLS", "#include <gnutls/crypto.h>\n#include <gnutls/abstract.h>\nvoid f(void) {\n  gnutls_hash_fast(GNUTLS_DIG_SHA384, a, n, o);\n  gnutls_privkey_generate(k, GNUTLS_PK_RSA, 3072, 0);\n  gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_256_CBC, &k, &i);\n}\n",
			[]string{"5 RSA 3072 key_generation at_risk", "4 SHA-384 hash unknown", "6 AES 256 encryption unknown"}},
		{"Argon2 and libsodium", "#include <argon2.h>\n#include <sodium.h>\nvoid f(void) {\n  argon2id_hash_raw(1, 2, 3, p, n, s, m, o, 32);\n  crypto_pwhash_str(o, p, n, a, b);\n  crypto_aead_xchacha20poly1305_ietf_encrypt(c, l, m, n, a, b, NULL, i, k);\n}\n",
			[]string{"4 Argon2id key_derivation unknown", "5 Argon2 key_derivation unknown", "6 XChaCha20-Poly1305 encryption unknown"}},
		{"names that are no library", "#include \"gcrypt_local.h\"\nvoid f(void) {\n  EVP_sha256();\n  gcry_md_open(&m, GCRY_MD_SHA1, 0);\n  argon2id_hash_raw(1);\n}\n", nil},
	})
}

func TestLibrariesInPHP(t *testing.T) {
	checkBound(t, "input.php", []boundCase{
		{"passwords", "<?php\npassword_hash($p, PASSWORD_ARGON2ID);\npassword_hash($p, PASSWORD_DEFAULT);\npassword_hash($p, $method);\nsodium_crypto_pwhash_str($p, 1, 2);\n",
			[]string{"2 Argon2id key_derivation unknown", "3 bcrypt key_derivation unknown", "5 Argon2 key_derivation unknown", "4 key_derivation unknown"}},
		{"hashes and ciphers", "<?php\nhash('sha3-256', $x);\nhash('crc32b', $x);\nhash_hkdf('sha256', $k);\nopenssl_encrypt($x, 'aes-256-gcm', $k);\nopenssl_encrypt($x, CIPHER, $k);\n",
			[]string{"2 SHA3-256 hash unknown", "4 HKDF key_derivation unknown", "5 AES 256 encryption unknown", "6 encryption unknown"}},
		{"tokens and SSH", "<?php\nuse Lcobucci\\JWT\\Signer\\Rsa\\Sha256;\nuse phpseclib3\\Net\\SFTP;\nnew Sha256();\nnew SFTP($host);\n", []string{"4 RSA signature at_risk", "5 SSH key_establishment unknown"}},
		{"names that are no library", "<?php\nnamespace App;\nuse App\\Net\\SFTP;\nnew SFTP($host);\nnew Sha256();\n$x->password_hash($p);\n", nil},
	})
}

// What is there for the list never counts, also when the file has a function
// or a class with the same name.
func TestLibrariesThatTheFileHasItself(t *testing.T) {
	for file, source := range map[string]string{
		"a.c":    "#include <openssl/sha.h>\nint SHA256_Init(SHA256_CTX *c) { return 1; }\nvoid f(void) { SHA256_Init(&c); EVP_aes_128_gcm(); }\n",
		"a.php":  "<?php\nnamespace App;\nfunction hash_hkdf($a, $b) { return $a; }\nhash_hkdf($a, $b);\npassword_hash($p, PASSWORD_BCRYPT);\n",
		"a.go":   "package a\nimport \"crypto/x509\"\nfunc f(x509 Reader) { x509.ParseCertificate(b) }\nfunc g() { x509.ParseCertificate(b) }\n",
		"a.py":   "from argon2 import PasswordHasher\nclass PasswordHasher: pass\nPasswordHasher()\n",
		"a.rs":   "use sha2::Sha256;\nmod own { struct Sha256; }\nfn f() { Sha256::digest(b); }\n",
		"a.ts":   "import argon2 from 'argon2';\nfunction f(argon2) { argon2.hash(p); }\nargon2.hash(p);\n",
		"A.java": "import org.mindrot.jbcrypt.BCrypt;\nclass A { class BCrypt { } void f() { BCrypt.hashpw(p, s); } }\n",
		"A.cs":   "using Konscious.Security.Cryptography;\nclass A { void F() { new Argon2id(p); } }\nclass Argon2id { }\n",
	} {
		run := scanFiles(t, map[string]string{file: source}, Defaults())
		if len(run.Observations) == 0 {
			t.Errorf("%s gives nothing", file)
		}
		for _, item := range run.Observations {
			if item.Kind != engine.Inventory {
				t.Errorf("%s: %s %s counts as %s: %s", file, item.Algorithm, item.Purpose, item.Kind, item.Reason)
			}
		}
	}
}
