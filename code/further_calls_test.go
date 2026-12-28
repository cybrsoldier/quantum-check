// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestFurtherCallsInPython(t *testing.T) {
	from := "from cryptography.hazmat.primitives.asymmetric import ed25519, x25519, rsa\n"
	checkBound(t, "input.py", []boundCase{
		{"sign and verify with a key and its public key", from + "key = ed25519.Ed25519PrivateKey.generate()\nsig = key.sign(b'data')\npub = key.public_key()\npub.verify(sig, b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk", "3 Ed25519 signature at_risk", "5 Ed25519 signature at_risk"}},
		{"an exchange", from + "mine = x25519.X25519PrivateKey.generate()\nshared = mine.exchange(peer)\n",
			[]string{"2 X25519 key_generation at_risk", "3 X25519 key_establishment at_risk"}},
		{"RSA decrypts", from + "k = rsa.generate_private_key(65537, 2048)\nplain = k.decrypt(c, p)\n",
			[]string{"2 RSA 2048 key_generation at_risk", "3 RSA 2048 unknown at_risk"}},
		{"another value in between", from + "key = ed25519.Ed25519PrivateKey.generate()\nkey = load_other()\nkey.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"another function", from + "def a():\n    key = ed25519.Ed25519PrivateKey.generate()\n    return key\ndef b(key):\n    return key.sign(b'data')\n",
			[]string{"3 Ed25519 key_generation at_risk"}},
		{"in the same function after a block", from + "def a():\n    key = ed25519.Ed25519PrivateKey.generate()\n    if x:\n        log()\n    return key.sign(b'data')\n",
			[]string{"3 Ed25519 key_generation at_risk", "6 Ed25519 signature at_risk"}},
		{"a method that does not fit", from + "mine = x25519.X25519PrivateKey.generate()\nmine.sign(b'data')\n",
			[]string{"2 X25519 key_generation at_risk"}},
		{"a name that is no known value", "key = make_key()\nkey.sign(b'data')\n", nil},
		{"a longer name", from + "self.key = ed25519.Ed25519PrivateKey.generate()\nself.key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a field of the object", from + "class A:\n  def f(self):\n    self.key = ed25519.Ed25519PrivateKey.generate()\n    self.key.sign(b'data')\n",
			[]string{"4 Ed25519 key_generation at_risk", "5 Ed25519 signature at_risk"}},
		{"a field of another object", from + "class A:\n  def f(self):\n    self.key = ed25519.Ed25519PrivateKey.generate()\n    other.key.sign(b'data')\n    self.other.key.sign(b'data')\n",
			[]string{"4 Ed25519 key_generation at_risk"}},
		{"a parameter of the same name", from + "key = ed25519.Ed25519PrivateKey.generate()\ndef f(key):\n    key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a lambda", from + "key = ed25519.Ed25519PrivateKey.generate()\nf = lambda key: key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a loop", from + "key = ed25519.Ed25519PrivateKey.generate()\nfor key in keys:\n    key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a list of keys", from + "key = ed25519.Ed25519PrivateKey.generate()\nsigs = [key.sign(b'd') for key in keys]\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"with and as", from + "key = ed25519.Ed25519PrivateKey.generate()\nwith open_key() as key:\n    key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a pair of names", from + "key = ed25519.Ed25519PrivateKey.generate()\nkey, other = load()\nkey.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"a parameter with a default", from + "key = ed25519.Ed25519PrivateKey.generate()\ndef f(key=None):\n    key.sign(b'data')\n",
			[]string{"2 Ed25519 key_generation at_risk"}},
		{"if and else", from + "if a:\n    key = ed25519.Ed25519PrivateKey.generate()\nelse:\n    key = rsa.generate_private_key(65537, 2048)\nkey.sign(b'data')\n",
			[]string{"3 Ed25519 key_generation at_risk", "5 RSA 2048 key_generation at_risk"}},
	})
}

func TestFurtherCallsInOtherLanguages(t *testing.T) {
	checkBound(t, "A.java", []boundCase{
		{"a signature object", "import java.security.Signature;\nclass A {\n  byte[] f() throws Exception {\n    Signature s = Signature.getInstance(\"SHA256withRSA\");\n    s.initSign(key);\n    s.update(data);\n    return s.sign();\n  }\n  void g() { s.update(x); }\n}\n",
			[]string{"4 RSA signature at_risk", "5 RSA signature at_risk", "6 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"a key pair", "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n    g.initialize(256);\n    var pair = g.generateKeyPair();\n  }\n}\n",
			[]string{"4 ECC 256 key_generation at_risk", "6 ECC 256 key_generation at_risk"}},
	})
	checkBound(t, "F.cs", []boundCase{
		{"a key signs", "using System.Security.Cryptography;\nclass F {\n  byte[] G(byte[] d) {\n    var rsa = RSA.Create(2048);\n    return rsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);\n  }\n  void H() { rsa.SignData(d); }\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 RSA 2048 signature at_risk"}},
		{"an agreement", "using System.Security.Cryptography;\nclass F {\n  void G() {\n    using var ecdh = ECDiffieHellman.Create();\n    var secret = ecdh.DeriveKeyMaterial(other);\n  }\n}\n",
			[]string{"4 ECC key_establishment at_risk", "5 ECC key_establishment at_risk"}},
	})
	checkBound(t, "lib.rs", []boundCase{
		{"an exchange in Rust", "use p256::ecdh::EphemeralSecret;\nfn f() {\n    let secret = EphemeralSecret::random(&mut OsRng);\n    let shared = secret.diffie_hellman(&peer);\n}\n",
			[]string{"3 ECC P-256 key_establishment at_risk", "4 ECC P-256 key_establishment at_risk"}},
		{"a signature in Rust", "use ed25519_dalek::SigningKey;\nfn f() {\n    let key = SigningKey::generate(&mut OsRng);\n    let sig = key.sign(b\"data\");\n    let public = key.verifying_key();\n    public.verify(b\"data\", &sig).unwrap();\n}\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk", "6 Ed25519 signature at_risk"}},
	})
	checkBound(t, "sign.ts", []boundCase{
		{"TypeScript signs", "import crypto from 'crypto';\nfunction f(key: string) {\n  const signer = crypto.createSign('RSA-SHA256');\n  signer.update(data);\n  return signer.sign(key);\n}\n",
			[]string{"3 RSA signature at_risk", "4 RSA signature at_risk", "5 RSA signature at_risk"}},
	})
	checkBound(t, "sign.js", []boundCase{
		{"Node signs", "const crypto = require('crypto');\nfunction f(key) {\n  const signer = crypto.createSign('RSA-SHA256');\n  signer.update(data);\n  return signer.sign(key);\n}\n",
			[]string{"3 RSA signature at_risk", "4 RSA signature at_risk", "5 RSA signature at_risk"}},
		{"another value", "const crypto = require('crypto');\nlet signer = crypto.createSign('RSA-SHA256');\nsigner = other();\nsigner.sign(key);\n",
			[]string{"2 RSA signature at_risk"}},
		{"a require in var", "var crypto = require('crypto');\nfunction f(bits, key) {\n  var signer = crypto.createSign('RSA-SHA' + bits);\n  return signer.sign(key);\n}\n",
			[]string{"3 RSA signature unknown", "4 RSA signature unknown"}},
		{"two calls on one line", "var crypto = require('crypto');\nvar signer = crypto.createSign('RSA-SHA256');\nvar sig = (signer.update(thing), signer.sign(key));\n",
			[]string{"2 RSA signature at_risk", "3 RSA signature at_risk"}},
		{"a require in let", "let { createSign } = require('crypto');\ncreateSign('RSA-' + hash);\n",
			[]string{"2 RSA signature unknown"}},
		{"a require in var that gets another value", "var crypto = require('crypto');\ncrypto = other;\ncrypto.createSign('RSA-SHA' + bits);\n", nil},
		{"a require in var declared again", "var crypto = require('crypto');\nvar crypto = other;\ncrypto.createSign('RSA-SHA' + bits);\n", nil},
		{"taken apart into a list", "var crypto = require('crypto');\n[crypto] = [other];\ncrypto.createHash('md5');\n", nil},
		{"taken apart into an object", "var crypto = require('crypto');\n({crypto} = lib);\ncrypto.createHash('md5');\n", nil},
		{"a loop of the name", "var crypto = require('crypto');\nfor (crypto of libs) {}\ncrypto.createHash('md5');\n", nil},
		{"a loop that declares the name again", "var crypto = require('crypto');\nfor (var crypto in libs) { crypto.createHash('md5'); }\n", nil},
		{"a name in brackets", "var crypto = require('crypto');\n(crypto) = fake;\ncrypto.createHash('md5');\n", nil},
		{"a require taken apart and changed", "var { createHash } = require('crypto');\n[createHash] = [fake];\ncreateHash('md5');\n", nil},
		{"another require before", "var c = require('./fake');\nc.createHash('md5');\nvar c = require('crypto');\n", nil},
		{"with", "var crypto = require('crypto');\nwith (obj) { crypto.createHash('md5'); }\n", nil},
		{"eval", "var crypto = require('crypto');\neval(code);\ncrypto.createHash('md5');\n", nil},
		{"two curves on one line", "const crypto = require('crypto');\nconst e1 = crypto.createECDH('prime256v1');\nconst e2 = crypto.createECDH('secp521r1');\nconst s = [e1.computeSecret(a), e2.computeSecret(b)];\n",
			[]string{"2 ECC P-256 key_establishment at_risk", "3 ECC P-521 key_establishment at_risk", "4 ECC P-256 key_establishment at_risk", "4 ECC P-521 key_establishment at_risk"}},
		{"another name of the same word", "const crypto = require('crypto');\nfunction f() { const signer = crypto.createSign('RSA-SHA256'); }\nfunction g(signer) { signer.sign(key); }\n",
			[]string{"2 RSA signature at_risk"}},
		{"a hash is not followed", "const crypto = require('crypto');\nconst h = crypto.createHash('md5');\nh.update(data);\n",
			[]string{"2 MD5 unknown unknown"}},
	})
}

func TestMoreCallsInCAndPHP(t *testing.T) {
	checkBound(t, "input.c", []boundCase{
		{"handles of Windows", "#include <windows.h>\n#include <bcrypt.h>\nvoid f() {\n  BCryptSignHash(k, NULL, h, n, s, m, &l, 0);\n  BCryptVerifySignature(k, NULL, h, n, s, m, 0);\n  BCryptSecretAgreement(a, b, &c, 0);\n  BCryptImportKeyPair(p, NULL, t, &k, b, n, 0);\n  BCryptFinalizeKeyPair(k, 0);\n}\n",
			[]string{"4 signature unknown", "5 signature unknown", "6 key_establishment unknown", "7 key_loading unknown"}},
		{"IBM i", "#include <qc3cci.h>\nvoid f() {\n  Qc3CalculateSignature(d, &n, f, &a, \"ALGD0400\", &k, \"KEYD0200\", &c, 0, s, &l, &r, &e);\n  Qc3CalculateHMAC(d, &n, f, &a, \"ALGD0500\", &k, \"KEYD0200\", &c, 0, m, &e);\n  Qc3GenPKAKeyPair(&t, &z, &x, &y, &w, &c, 0, p, &a, &b, q, &d, &g, &e);\n}\n",
			[]string{"3 signature unknown", "4 mac unknown", "5 key_generation unknown"}},
		{"IBM i without its header", "void f() { Qc3CalculateSignature(d); }\n", nil},
		{"OpenSSH", "#include \"includes.h\"\n#include \"sshkey.h\"\n#include \"authfile.h\"\nint\nsshkey_check(struct sshkey *k)\n{\n\tif ((r = sshkey_sign(key, &sig, &len, p, n, alg, NULL, NULL, 0)) != 0)\n\t\treturn r;\n\tr = sshkey_verify(key, sig, len, d, n, NULL, 0, NULL);\n\tsshkey_load_private(file, pass, &prv, NULL);\n\tsshkey_generate(KEY_ED25519, 0, &k);\n}\n",
			[]string{"7 signature unknown", "9 signature unknown", "10 key_loading unknown", "11 Ed25519 key_generation at_risk"}},
		{"OpenSSH defines its functions", "#include \"sshkey.h\"\nint\nsshkey_verify(const struct sshkey *key, const u_char *sig, size_t siglen)\n{\n\treturn 0;\n}\n", nil},
		{"OpenSSH without its header", "#include \"includes.h\"\nvoid f() { sshkey_sign(key, &sig, &len, p, n, alg, NULL, NULL, 0); }\n", nil},
		{"mbedTLS reads a key", "#include <mbedtls/pk.h>\nvoid f() { mbedtls_pk_parse_key(&k, b, n, NULL, 0, r, c); mbedtls_pk_encrypt(&k, i, n, o, &l, m, r, c); }\n",
			[]string{"2 key_loading unknown", "2 unknown unknown"}},
	})
	checkBound(t, "keys.php", []boundCase{
		{"PHP reads keys", "<?php\n$k = openssl_pkey_get_private($pem);\n$p = openssl_pkey_get_public($pem);\n",
			[]string{"2 key_loading unknown", "3 key_loading unknown"}},
	})
}

// A name that gets many values and calls must stay quick.
func TestFurtherCallsStayQuick(t *testing.T) {
	source := "from cryptography.hazmat.primitives.asymmetric import ed25519\n" +
		strings.Repeat("key = ed25519.Ed25519PrivateKey.generate()\nkey.sign(b'x')\n", 5000)
	if got := found(t, "many.py", source); len(got) != 10000 {
		t.Errorf("got %d findings", len(got))
	}
}

func TestDeclaredTypes(t *testing.T) {
	using := "using System.Security.Cryptography;\n"
	checkBound(t, "K.cs", []boundCase{
		{"a field of type RSA", using + "class K {\n  private readonly RSA _key;\n  public K(RSA key) { _key = key; }\n  public byte[] Sign(byte[] d) => _key.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);\n  public bool Check(byte[] d, byte[] s) { return this._key.VerifyData(d, s, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }\n}\n",
			[]string{"5 RSA signature at_risk", "6 RSA signature at_risk"}},
		{"a parameter and a nullable field", using + "class K {\n  ECDsa? signer;\n  byte[] A(ECDiffieHellman mine, ECDiffieHellmanPublicKey other) { return mine.DeriveKeyMaterial(other); }\n  byte[] B(byte[] d) { return signer.SignData(d, HashAlgorithmName.SHA256); }\n}\n",
			[]string{"4 ECC key_establishment at_risk", "5 ECC signature at_risk"}},
		{"a parameter ends with its method", using + "class K {\n  byte[] A(RSA key, byte[] d) { return key.SignData(d); }\n  byte[] B(IKey key, byte[] d) { return key.SignData(d); }\n}\n",
			[]string{"3 RSA signature at_risk"}},
		{"another declaration of the name", using + "class K {\n  RSA key;\n  void A(byte[] d) { var key = Load(); key.SignData(d); }\n  void B(byte[] d) { IOther key = Get(); key.SignData(d); }\n}\n", nil},
		{"a value keeps the type", using + "class K {\n  RSA key;\n  void A() { key = Load(); }\n  byte[] B(byte[] d) { return key.Encrypt(d, RSAEncryptionPadding.OaepSHA256); }\n}\n",
			[]string{"5 RSA unknown at_risk"}},
		{"a class of the same name", "using System.Security.Cryptography;\nclass RSA { }\nclass K { RSA key; void A() { key.SignData(d); } }\n", nil},
		{"without the namespace", "class K { RSA key; void A() { key.SignData(d); } }\n", nil},
		{"a method that does not fit", using + "class K { ECDiffieHellman key; void A() { key.SignData(d); } }\n", nil},
		{"a parameter of a method with no body", using + "abstract class K {\n  private HsmKey key;\n  void M(RSA key) => Use(key);\n  abstract void P(DSA key);\n  void N(byte[] d) { key.SignData(d); }\n}\n", nil},
	})
	imports := "import java.security.Signature;\nimport java.security.KeyPairGenerator;\nimport javax.crypto.KeyAgreement;\n"
	checkBound(t, "S.java", []boundCase{
		{"a field of type Signature", imports + "class S {\n  private Signature sig;\n  S(String alg) throws Exception { sig = Signature.getInstance(alg); }\n  byte[] sign(byte[] d) throws Exception {\n    sig.update(d);\n    return this.sig.sign();\n  }\n}\n",
			[]string{"6 signature unknown", "8 signature unknown", "9 signature unknown"}},
		{"a known value in the field", imports + "class S {\n  private Signature sig;\n  S() throws Exception { sig = Signature.getInstance(\"SHA256withECDSA\"); }\n  void a(PrivateKey k) throws Exception { sig.initSign(k); }\n}\n",
			[]string{"6 ECC signature at_risk", "7 ECC signature at_risk"}},
		{"an agreement and a key pair", imports + "class S {\n  void a(KeyAgreement ka, KeyPairGenerator g, Key k) throws Exception {\n    ka.doPhase(k, true);\n    KeyPair p = g.generateKeyPair();\n  }\n}\n",
			[]string{"6 key_establishment unknown", "7 key_generation unknown"}},
		{"a method that does not fit", imports + "class S { KeyPairGenerator g; void a() { g.update(d); g.sign(); } }\n", nil},
		{"a Signature of another library", "import com.example.Signature;\nclass S { Signature sig; void a() { sig.update(d); sig.sign(); } }\n", nil},
		{"a parameter of an abstract method", imports + "abstract class S {\n  abstract void n(Signature sig) throws Exception;\n  void o() { sig.update(d); }\n}\n", nil},
		{"a parameter of a method that throws", imports + "class S {\n  void n(Signature sig) throws GeneralSecurityException, IOException {\n    sig.update(d);\n  }\n}\n",
			[]string{"6 signature unknown"}},
	})
	checkBound(t, "L.java", []boundCase{
		{"a name in a variable", "import java.security.Signature;\nclass L {\n  byte[] a(String alg, PrivateKey k) throws Exception {\n    Signature s = Signature.getInstance(alg);\n    s.initSign(k);\n    return s.sign();\n  }\n}\n",
			[]string{"4 signature unknown", "5 signature unknown", "6 signature unknown"}},
		{"a local string", "import java.security.Signature;\nclass L {\n  byte[] a(PrivateKey k) throws Exception {\n    String alg = \"SHA256withRSA\";\n    Signature s = Signature.getInstance(alg);\n    s.initSign(k);\n    return s.sign();\n  }\n}\n",
			[]string{"5 RSA signature at_risk", "6 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"a local string that changes", "import java.security.Signature;\nclass L {\n  void a() throws Exception {\n    String alg = \"SHA256withRSA\";\n    if (x) alg = \"SHA256withECDSA\";\n    Signature.getInstance(alg);\n  }\n}\n",
			[]string{"6 RSA signature at_risk", "6 ECC signature at_risk"}},
		{"a local string of another method", "import java.security.Signature;\nclass L extends Base {\n  Signature make() throws Exception { return Signature.getInstance(algorithm); }\n  void test() { String algorithm = \"SHA1withDSA\"; check(algorithm); }\n  Signature later() throws Exception { return Signature.getInstance(algorithm); }\n}\n",
			[]string{"3 signature unknown", "5 signature unknown"}},
	})
}

// A crate under another name, in the file or in a module above it.
func TestRustRenamedCrates(t *testing.T) {
	sign := "use super::ring_like::signature::{self, EcdsaKeyPair};\nfn a() {\n    let k = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng);\n}\n"
	sha := "use super::hashing::Sha1;\nfn a() {\n    let h = Sha1::new();\n}\n"
	for _, test := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"in the file", map[string]string{"src/lib.rs": "use ring as ring_like;\nuse ring_like::signature::{self, EcdsaKeyPair};\nfn a() {\n    let k = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng);\n}\n"},
			[]string{"src/lib.rs:4 ECC key_loading at_risk"}},
		{"in the module above", map[string]string{"src/lib.rs": "mod crypto;\n", "src/crypto/mod.rs": "pub(crate) use ring as ring_like;\nmod kx;\n", "src/crypto/kx.rs": sign},
			[]string{"src/crypto/kx.rs:3 ECC key_loading at_risk"}},
		{"a module that gives the whole crate", map[string]string{"src/lib.rs": "mod ring_like;\nmod a;\n", "src/ring_like.rs": "#[cfg(feature = \"ring\")]\npub(crate) use ring::*;\n", "src/a.rs": "use crate::ring_like::signature::{self, EcdsaKeyPair};\nfn a() {\n    let k = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng);\n}\n"},
			[]string{"src/a.rs:3 ECC key_loading at_risk"}},
		{"a module of the project", map[string]string{"src/lib.rs": "pub mod ring_like {}\nmod a;\n", "src/a.rs": sign}, nil},
		{"a library and a program in one folder", map[string]string{"src/main.rs": "use ring as ring_like;\n", "src/lib.rs": "mod ring_like;\nmod a;\n", "src/ring_like.rs": "pub struct EcdsaKeyPair;\n", "src/a.rs": sign}, nil},
		{"a program in src/bin", map[string]string{"src/lib.rs": "pub use ring as backend;\n", "src/bin/tool.rs": "mod backend;\nuse crate::backend::signature::{self, EcdsaKeyPair};\nfn a() {\n    let k = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng);\n}\n", "src/bin/backend.rs": "pub struct EcdsaKeyPair;\n"}, nil},
		{"a name given only in tests", map[string]string{"src/lib.rs": "mod hashing;\nmod a;\n#[cfg(test)]\nmod tests {\n    use sha1 as hashing;\n}\n", "src/hashing.rs": "pub struct Sha1;\n", "src/a.rs": sha}, nil},
	} {
		options := Defaults()
		options.ShowPaths = true
		run := scanFiles(t, test.files, options)
		var got []string
		for _, item := range run.Observations {
			got = append(got, fmt.Sprintf("%s:%d %s", item.Locator, item.Line, strings.Join(strings.Fields(item.Algorithm+" "+item.Purpose+" "+item.Result), " ")))
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s gives %q, want %q", test.name, got, test.want)
		}
	}
}

// A module file read for its names counts once in the byte budget.
func TestRustModuleCountsOnce(t *testing.T) {
	files := map[string]string{
		"src/lib.rs": "pub(crate) use ring as ring_like;\nmod a;\nfn h() { let d = sha1::Sha1::digest(b\"x\"); }\n" + strings.Repeat("// padding\n", 1200),
		"src/a.rs":   "use super::ring_like::digest;\nfn b() { let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b\"x\"); }\n",
	}
	options := Defaults()
	options.MaxTotalBytes = int64(len(files["src/lib.rs"]) + len(files["src/a.rs"]))
	run := scanFiles(t, files, options)
	if len(run.Coverage.Skipped) != 0 || run.Coverage.Checked != 2 {
		t.Errorf("checked %d, skipped %v", run.Coverage.Checked, run.Coverage.Skipped)
	}
}
