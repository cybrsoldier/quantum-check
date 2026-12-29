// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
	"time"
)

// A key object that is made of random numbers is a new key.
func TestNewKeysOfRandomNumbers(t *testing.T) {
	const params, made, loaded = "org.bouncycastle.crypto.params.* java.security.SecureRandom org.bouncycastle.crypto.CryptoServicesRegistrar", " Ed25519 key_generation at_risk", " Ed25519 key_loading at_risk"
	checkBound(t, "Input.java", []boundCase{
		{"random numbers", inMethod(params, "var a = new SecureRandom();", "new Ed25519PrivateKeyParameters(a);", "SecureRandom b = new SecureRandom();", "new Ed25519PrivateKeyParameters(b);", "this.c = new java.security.SecureRandom();",
			"new Ed25519PrivateKeyParameters(this.c);", "new Ed25519PrivateKeyParameters(CryptoServicesRegistrar.getSecureRandom());", "new Ed25519PrivateKeyParameters(new SecureRandom());"),
			[]string{"4" + made, "6" + made, "8" + made, "9" + made, "10" + made}},
		{"other bytes", inMethod(params, "var a = new SecureRandom();", "new Ed25519PrivateKeyParameters(seed, 0);", "new Ed25519PrivateKeyParameters(stream);", "random = read();", "new Ed25519PrivateKeyParameters(random, 0);"),
			[]string{"4" + loaded, "5" + loaded, "7" + loaded}},
		{"Bitcoin", inMethod("org.bitcoinj.core.ECKey java.security.SecureRandom", "new ECKey(new SecureRandom());", "var rng = new SecureRandom();", "new ECKey(rng);", "new ECKey(other);", "new ECKey(rng, b);"),
			[]string{"3 ECC secp256k1 key_generation at_risk", "5 ECC secp256k1 key_generation at_risk", "6 ECC secp256k1 key_loading at_risk", "7 ECC secp256k1 key_loading at_risk"}},
	})
	checkBound(t, "Input.kt", []boundCase{
		{"Kotlin", "import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters\nimport java.security.SecureRandom\nprivate val rng = SecureRandom()\nfun a() = Ed25519PrivateKeyParameters(rng)\nfun b(seed: ByteArray) = Ed25519PrivateKeyParameters(seed)\n",
			[]string{"4" + made, "5" + loaded}},
	})
	checkBound(t, "Input.cs", []boundCase{
		{"C#", usingAll("Org.BouncyCastle.Crypto.Parameters Org.BouncyCastle.Security", "var random = new SecureRandom();", "new Ed25519PrivateKeyParameters(random);", "this._random = new SecureRandom();", "new Ed25519PrivateKeyParameters(this._random);", "new Ed25519PrivateKeyParameters(bytes, 0);"),
			[]string{"4" + made, "6" + made, "7" + loaded}},
	})
}

// The names for random numbers are looked for once in a file.
func TestManyKeysOfOneFile(t *testing.T) {
	source := inMethod("org.bouncycastle.crypto.params.* java.security.SecureRandom", strings.Repeat("new Ed25519PrivateKeyParameters(seed, 0); SecureRandom r;\n", 20000))
	start := time.Now()
	found(t, "Input.java", source)
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("a file with many keys took %s", took)
	}
}

func TestSecondLinesInJava(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"a stream around a method", inMethod("java.security.* javax.crypto.*", "new DigestInputStream(in, MessageDigest.getInstance(\"SHA-256\"));", "new CipherInputStream(in, Cipher.getInstance(\"AES/GCM/NoPadding\"));", "new SealedObject(o, Cipher.getInstance(\"DES\"));",
			"new SignedObject(o, k, Signature.getInstance(\"SHA256withRSA\"));"),
			[]string{"5 DES unknown unknown", "6 RSA signature at_risk", "3 SHA-256 hash unknown", "4 AES encryption unknown"}},
		{"a stream around another value", inMethod("java.security.* javax.crypto.*", "new DigestInputStream(in, digest);", "new CipherInputStream(in, cipher);", "new CipherInputStream(open(MessageDigest.getInstance(\"SHA-256\")), cipher);"),
			[]string{"5 SHA-256 hash unknown", "3 hash unknown", "4 encryption unknown", "5 encryption unknown"}},
		{"signed XML with an old hash", inMethod("org.apache.xml.security.signature.XMLSignature", "new XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA1);", "new XMLSignature(d, \"\", XMLSignature.ALGO_ID_MAC_HMAC_NOT_RECOMMENDED_MD5);",
			"new XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_NOT_RECOMMENDED_RSA_MD5);", "new XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_DSA);", "new XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_ECDSA_SHA512);", "new XMLSignature(d, \"\", XMLSignature.ALGO_ID_SIGNATURE_DSA_SHA256);"),
			[]string{"3 RSA signature at_risk", "3 SHA-1 signature at_risk", "4 MD5 mac at_risk", "5 RSA signature at_risk", "5 MD5 signature at_risk", "6 DSA signature at_risk", "6 SHA-1 signature at_risk", "7 ECC signature at_risk", "8 DSA signature at_risk"}},
		{"a key in XML", inMethod("org.apache.xml.security.encryption.XMLCipher", "XMLCipher.getInstance(XMLCipher.AES_256_KeyWrap);", "XMLCipher.getInstance(XMLCipher.AES_256);"),
			[]string{"3 AES 256 key_wrap unknown", "4 AES 256 encryption unknown"}},
	})
}

func TestSignersInCSharp(t *testing.T) {
	const bc = "Org.BouncyCastle."
	checkBound(t, "Input.cs", []boundCase{
		{"GOST", usingAll(bc+"Crypto.Signers", "new Gost3410DigestSigner(new Gost3410Signer(), d);", "new Gost3410DigestSigner(new ECGost3410Signer(), d);"),
			[]string{"4 ECC signature at_risk", "3 signature unknown"}},
		{"OpenPGP", usingAll(bc+"Bcpg "+bc+"Bcpg.OpenPgp", "new PgpSignatureGenerator(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha1);", "new PgpSignatureGenerator(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha256);", "new PgpSignatureGenerator(PublicKeyAlgorithmTag.RsaGeneral, Sha1);"),
			[]string{"3 RSA signature at_risk", "3 SHA-1 signature at_risk", "4 RSA signature at_risk", "5 RSA signature at_risk"}},
	})
}

func TestGroupsForAContextInPython(t *testing.T) {
	const load = " DH key_establishment at_risk"
	checkBound(t, "input.py", []boundCase{
		{"a context", "import ssl\nc = ssl.SSLContext()\nc.load_dh_params('a')\nself.ssl_context.load_dh_params('a')\nctx.load_dh_params('a')\n", []string{"3" + load, "4" + load, "5" + load, "2 TLS key_establishment unknown"}},
		{"another object", "import ssl\ndb.load_dh_params('a')\nself.ssl.store.load_dh_params('a')\n", nil},
	})
}
