// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

// The hash of a code for a login can stand in an argument with a name, or in a
// variable. Only what the library takes by itself is SHA-1.
func TestHashOfLoginCodes(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"Otp.NET", "using OtpNet;\nclass A { void f() {\nnew Totp(s, 30, mode);\nnew Totp(s, step: 30, mode: mode);\nnew Totp(s, mode: OtpHashMode.Sha256);\nnew Totp(s, o.Step, o.Mode, o.Size);\nnew Hotp(s, mode);\nnew Totp(s, 30);\nnew Hotp(s);\nnew Hotp(s, OtpHashMode.Sha512);\n} }\n",
			[]string{"8 SHA-1 mac at_risk", "9 SHA-1 mac at_risk", "3 HMAC mac unknown", "4 HMAC mac unknown", "5 HMAC-SHA-256 mac unknown", "6 HMAC mac unknown", "7 HMAC mac unknown", "10 HMAC-SHA-512 mac unknown"}},
	})
	checkBound(t, "input.php", []boundCase{
		{"otphp", "<?php\nuse OTPHP\\TOTP; use OTPHP\\HOTP;\nTOTP::create(period: 30, digest: 'sha256', digits: 6);\nHOTP::create(secret: $s, counter: 1, digest: 'sha512');\nTOTP::create($s, digest: $digest);\nTOTP::create($s);\nTOTP::create(secret: $s);\nTOTP::create(...$all);\nTOTP::create($s, 30, 'sha256', 6);\n",
			[]string{"6 SHA-1 mac at_risk", "7 SHA-1 mac at_risk", "3 HMAC-SHA-256 mac unknown", "4 HMAC-SHA-512 mac unknown", "5 HMAC mac unknown", "8 HMAC mac unknown", "9 HMAC-SHA-256 mac unknown"}},
		{"mhash with a key", "<?php\nmhash(MHASH_SHA256, $d, $k);\nmhash(MHASH_SHA1, $d, $k);\nmhash(MHASH_SHA1, $d);\n",
			[]string{"3 SHA-1 mac at_risk", "4 SHA-1 unknown unknown", "2 HMAC-SHA-256 mac unknown"}},
	})
	checkBound(t, "input.rb", []boundCase{
		{"rotp", "ROTP::TOTP.new(s, options)\nROTP::TOTP.new(s, issuer: 'x')\nROTP::TOTP.new(s, digest: 'sha256')\n",
			[]string{"2 SHA-1 mac at_risk", "1 HMAC mac unknown", "3 HMAC-SHA-256 mac unknown"}},
	})
}

func TestNamesOfArguments(t *testing.T) {
	checkBound(t, "Input.kt", []boundCase{
		{"Ktor", "import io.ktor.network.tls.certificates.*\nimport io.ktor.util.*\nimport io.ktor.server.sessions.*\nfun f() {\ngenerateCertificate(file = f, algorithm = \"SHA256withECDSA\")\ngenerateCertificate(file, algorithm = kind)\ngenerateCertificate(file)\nDigest(name = \"SHA-1\")\ngetDigestFunction(algorithm = \"SHA-256\") { \"a\" }\nSessionTransportTransformerMessageAuthentication(key, algorithm = \"HmacSHA512\")\nSessionTransportTransformerMessageAuthentication(key)\n}\n",
			[]string{"5 ECC key_generation at_risk", "7 RSA key_generation at_risk", "8 SHA-1 unknown unknown", "9 SHA-256 hash unknown", "10 HMAC-SHA-512 mac unknown", "11 HMAC-SHA-256 mac unknown", "6 key_generation unknown"}},
	})
	checkBound(t, "input.py", []boundCase{
		{"twisted", "from twisted.internet.ssl import KeyPair\nKeyPair.generate(kind)\nKeyPair.generate()\n", []string{"3 RSA key_generation at_risk", "2 key_generation unknown"}},
	})
	checkBound(t, "Input.cs", []boundCase{
		{"names of Windows", "using System.Security.Cryptography;\nclass A { void f() {\nCryptoConfig.CreateFromName(\"System.Security.Cryptography.SHA1CryptoServiceProvider\");\nCryptoConfig.CreateFromName(\"System.Text.Encoding\");\n} }\n",
			[]string{"3 SHA-1 unknown unknown", "4 unknown unknown"}},
	})
}

func TestCurveNameOfWindows(t *testing.T) {
	checkNames(t, "Input.cs", []boundCase{
		{"a curve", "using System.Security.Cryptography;\nclass A { void f() {\nECCurve.CreateFromFriendlyName(\"nistP384\");\nECCurve.CreateFromFriendlyName(name);\n} }\n", []string{"3 named ECC P-384 unknown", "4 named ECC unknown"}},
	})
}

// A key and the call that says its method are often two lines.
func TestKeyAndItsMethod(t *testing.T) {
	const head = "import java.security.*; import java.security.spec.*; import javax.crypto.*; import javax.crypto.spec.*;\nclass A {\n"
	checkBound(t, "Input.java", []boundCase{
		{"the method comes later", head + "byte[] f() {\nPBEKeySpec spec = new PBEKeySpec(p, s, 65536, 256);\nSecretKeyFactory f = SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");\nreturn f.generateSecret(spec).getEncoded();\n}\n}\n",
			[]string{"5 PBKDF2 key_derivation unknown", "6 PBKDF2 key_derivation unknown"}},
		{"in another block", head + "PublicKey f(byte[] b) {\nX509EncodedKeySpec spec = new X509EncodedKeySpec(b);\ntry { return KeyFactory.getInstance(\"RSA\").generatePublic(spec); } catch (Exception e) { return null; }\n}\n}\n",
			[]string{"5 RSA key_loading at_risk"}},
		{"in another method", head + "KeySpec f(byte[] b) {\nreturn new X509EncodedKeySpec(b);\n}\nKeyFactory g() {\nreturn KeyFactory.getInstance(\"RSA\");\n}\n}\n",
			[]string{"7 RSA key_loading at_risk", "4 key_loading unknown"}},
		{"of another kind", head + "void f(byte[] b) {\nuse(new X509EncodedKeySpec(b));\nSecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");\nMessageDigest.getInstance(\"SHA-256\");\n}\n}\n",
			[]string{"5 PBKDF2 key_derivation unknown", "6 SHA-256 hash unknown", "4 key_loading unknown"}},
		{"in a class inside", head + "KeyFactory k = KeyFactory.getInstance(\"RSA\");\nclass B {\nKeySpec g(byte[] b) { return new X509EncodedKeySpec(b); }\n}\n}\n",
			[]string{"3 RSA key_loading at_risk", "5 key_loading unknown"}},
	})
}

func TestMethodInsideOfTokens(t *testing.T) {
	const head = "import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm; import io.jsonwebtoken.Jwts;\nclass A { void f() {\n"
	long := "Jwts.builder().claim(\"a\", \"" + longText(1500) + "\").signWith(k).compact();\n"
	checkBound(t, "Input.java", []boundCase{
		{"java-jwt", head + "JWT.require(Algorithm.HMAC256(s)).build();\nJWT.create().withIssuer(\"a\").sign(Algorithm.RSA256(a, b));\nJWT.create().withIssuer(\"a\").sign(method);\nJWT.require(method).build();\n} }\n",
			[]string{"4 RSA signature at_risk", "3 HMAC-SHA-256 mac unknown", "5 signature unknown", "6 signature unknown"}},
		{"keys that lock another key", head + "Jwts.builder().encryptWith(k, Jwts.KEY.RSA_OAEP, Jwts.ENC.A256GCM).compact();\nJwts.builder().encryptWith(k, Jwts.KEY.ECDH_ES_A128KW, Jwts.ENC.A256GCM).compact();\n} }\n",
			[]string{"3 RSA unknown at_risk", "4 ECC key_establishment at_risk"}},
		{"a long chain", head + long + "} }\n", []string{"3 signature unknown"}},
	})
}

func longText(size int) string {
	text := make([]byte, size)
	for i := range text {
		text[i] = 'x'
	}
	return string(text)
}

func TestWrappedAgain(t *testing.T) {
	checkBound(t, "input.py", []boundCase{
		{"a context with a type", "import ssl\nctx: ssl.SSLContext = ssl.create_default_context()\nctx.wrap_socket(s)\n", []string{"2 TLS key_establishment unknown"}},
		{"a context for a block", "import ssl\nwith ssl.create_default_context() as c:\n    c.wrap_socket(s)\nother.wrap_socket(s)\n", []string{"2 TLS key_establishment unknown", "4 TLS key_establishment unknown"}},
	})
}

func TestWallets(t *testing.T) {
	const secp = " secp256k1 "
	script := []boundCase{
		{"a factory", "import ECPairFactory from 'ecpair';\nimport { BIP32Factory } from 'bip32';\nimport * as ecc from 'tiny-secp256k1';\nconst ECPair = ECPairFactory(ecc);\nconst bip32 = BIP32Factory(ecc);\nECPair.makeRandom();\nbip32.fromSeed(seed);\nother.makeRandom();\n",
			[]string{"6 ECC" + secp + "key_generation at_risk", "7 ECC" + secp + "key_loading at_risk"}},
		{"part of another package", "import * as bitcoin from 'bitcoinjs-lib';\nbitcoin.ECPair.fromWIF(w);\nbitcoin.payments.p2pkh({ pubkey });\n", []string{"2 ECC" + secp + "key_loading at_risk"}},
		{"a name of the file itself", "import * as ecc from 'tiny-secp256k1';\nconst ECPair = ECPairFactory(ecc);\nECPair.makeRandom();\n", nil},
	}
	checkBound(t, "input.ts", script)
	checkBound(t, "input.js", script)
	checkBound(t, "input.ts", []boundCase{
		{"with a type", "import ECPairFactory, { ECPairAPI } from 'ecpair';\nconst ECPair: ECPairAPI = ECPairFactory(ecc);\nECPair.makeRandom();\n", []string{"3 ECC" + secp + "key_generation at_risk"}},
	})
	checkBound(t, "input.rb", []boundCase{
		{"starkbank", "k = EllipticCurve::PrivateKey.new\nEllipticCurve::Ecdsa.sign('m', k)\nPrivateKey.new\n", []string{"1 ECC key_generation at_risk", "2 ECC signature at_risk"}},
	})
}

func TestPromiseCalledAtOnce(t *testing.T) {
	cases := []boundCase{
		{"Node.js", "import util, { promisify } from 'util';\nimport crypto, { generateKeyPair } from 'crypto';\nimport fs from 'fs';\nawait promisify(crypto.generateKeyPair)('rsa', { modulusLength: 3072 });\nawait util.promisify(crypto.generateKeyPair)('ec', { namedCurve: 'P-256' });\nawait promisify(generateKeyPair)('ed25519');\nawait promisify(crypto.scrypt)(p, s, 32);\nawait promisify(fs.readFile)('rsa');\n",
			[]string{"4 RSA 3072 key_generation at_risk", "5 ECC P-256 key_generation at_risk", "6 ECC ed25519 key_generation at_risk", "7 scrypt key_derivation unknown"}},
	}
	checkBound(t, "input.ts", cases)
	checkBound(t, "input.js", cases)
}

func TestMorePackages(t *testing.T) {
	cases := []boundCase{
		{"tokens", "const { V3, V4 } = require('paseto');\nV4.sign({ a: 1 }, key);\nV3.generateKey('public');\nV3.generateKey('local');\nV4.generateKey(kind);\n",
			[]string{"2 Ed25519 signature at_risk", "3 ECC P-384 key_generation at_risk", "4 AES 256 key_generation unknown", "5 key_generation unknown"}},
		{"signed messages", "const { SAML } = require('@node-saml/node-saml');\nnew SAML({ cert });\nnew Other({ cert });\n", []string{"2 signature unknown"}},
		{"curves", "const ed = require('ed25519');\nconst c = require('curve25519-js');\nconst e = require('ed2curve');\ned.MakeKeypair(seed);\nc.sharedKey(a, b);\ne.convertKeyPair(k);\ne.other(k);\n",
			[]string{"4 Ed25519 key_generation at_risk", "5 X25519 key_establishment at_risk", "6 X25519 key_loading at_risk"}},
		{"cookies", "const cookieSession = require('cookie-session');\ncookieSession({ name: 's', signed: false });\ncookieSession({ name: 's', keys });\n", []string{"3 SHA-1 mac at_risk"}},
		{"BLAKE3 with a key", "const blake3 = require('blake3');\nblake3.keyedHash(k, d);\nblake3.hash(d);\n", []string{"2 BLAKE3 mac unknown", "3 BLAKE3 hash unknown"}},
	}
	checkBound(t, "input.js", cases)
	checkBound(t, "Input.java", []boundCase{
		{"signed XML", "import org.apache.xml.security.signature.XMLSignature; import org.apache.xml.security.encryption.XMLCipher; import org.whispersystems.curve25519.Curve25519;\nclass A { void f() {\nnew XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);\nnew XMLSignature(d, \"\", \"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\");\nnew XMLSignature(d, \"\", method);\nnew XMLSignature(d, \"\", XMLSignature.ALGO_ID_MAC_HMAC_SHA256);\nXMLCipher.getInstance(XMLCipher.RSA_OAEP);\nXMLCipher.getInstance(XMLCipher.AES_256_GCM);\nXMLCipher.getInstance();\nCurve25519.getInstance(Curve25519.BEST);\n} }\n",
			[]string{"3 RSA signature at_risk", "4 ECC signature at_risk", "7 RSA encryption at_risk", "10 ECC curve25519 key_establishment at_risk", "6 HMAC-SHA-256 mac unknown", "8 AES 256 encryption unknown", "5 signature unknown", "9 encryption unknown"}},
		{"a class of the same name", "import com.example.XMLSignature;\nclass A { void f() {\nnew XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);\n} }\n", nil},
	})
	checkBound(t, "input.py", []boundCase{
		{"small libraries", "from fastecdsa import ecdsa\nfrom Crypto.PublicKey import ElGamal\nimport pysftp\necdsa.sign(m, d)\nElGamal.generate(2048, r)\npysftp.Connection('h', username='u')\nother.sign(m, d)\n",
			[]string{"4 ECC signature at_risk", "5 DH ElGamal key_generation at_risk", "6 SSH key_establishment unknown"}},
	})
	checkBound(t, "Input.cs", []boundCase{
		{"mail and GOST", "using MimeKit.Cryptography;\nusing Org.BouncyCastle.Crypto.Signers;\nclass A { void f() {\nnew DkimSigner(\"k.pem\", \"example.com\", \"s1\");\nnew Gost3410DigestSigner(s, d);\nnew OtherSigner(s);\n} }\n",
			[]string{"5 ECC signature at_risk", "4 signature unknown"}},
	})
	checkBound(t, "input.rb", []boundCase{
		{"signed mail", "Dkim.sign(mail)\nMail.sign(mail)\n", []string{"1 RSA signature at_risk"}},
	})
}
