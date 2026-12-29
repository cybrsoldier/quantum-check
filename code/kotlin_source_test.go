// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// everything gives all that a file shows, with what is only listed or named.
func everything(t *testing.T, file, source string) []string {
	t.Helper()
	run := scanFiles(t, map[string]string{file: source}, Defaults())
	if len(run.Coverage.Skipped) != 0 {
		t.Fatalf("%s has gaps: %+v", file, run.Coverage.Skipped)
	}
	var list []string
	for _, item := range run.Observations {
		size := ""
		if item.Bits != 0 {
			size = fmt.Sprint(item.Bits)
		}
		list = append(list, strings.Join(strings.Fields(fmt.Sprintf("%d %s %s %s %s %s %s %s", item.Line, item.Kind, item.Algorithm, item.Parameter, size, item.Mode, item.Purpose, item.Result)), " "))
	}
	slices.Sort(list)
	return list
}

// Kotlin and Java that say the same must give the same.
func TestKotlinIsLikeJava(t *testing.T) {
	const (
		security = "import java.security.*;"
		crypto   = "import javax.crypto.*;"
	)
	for _, tc := range []struct{ name, kotlin, java string }{
		{"a key", "fun f() { val k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(1024) }",
			"class A { void f() { var k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(1024); } }"},
		{"apply", "fun f() = KeyPairGenerator.getInstance(\"RSA\").apply { initialize(1024) }.generateKeyPair()",
			"class A { KeyPair f() { var k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(1024); return k.generateKeyPair(); } }"},
		{"also", "fun f(): KeyPair {\n  val k = KeyPairGenerator.getInstance(\"RSA\").also { it.initialize(1024) }\n  return k.genKeyPair()\n}",
			"class A { KeyPair f() {\n  final var k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(1024);\n  return k.genKeyPair();\n} }"},
		{"also with a name", "fun f() { val k = KeyPairGenerator.getInstance(\"RSA\").also { maker -> maker.initialize(1024) } }",
			"class A { void f() { final var k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(1024); } }"},
		{"run", "fun f() = KeyPairGenerator.getInstance(\"RSA\").run {\n  initialize(1024)\n  generateKeyPair()\n}",
			"class A { KeyPair f() { var k = KeyPairGenerator.getInstance(\"RSA\");\n  k.initialize(1024);\n  return k.generateKeyPair();\n} }"},
		{"with", "fun f(): KeyPair = with(KeyPairGenerator.getInstance(\"RSA\")) {\n  initialize(1024)\n  generateKeyPair()\n}",
			"class A { KeyPair f() { var k = KeyPairGenerator.getInstance(\"RSA\");\n  k.initialize(1024);\n  return k.generateKeyPair();\n} }"},
		{"let", "fun f() = KeyPairGenerator.getInstance(\"EC\").let { it.initialize(ECGenParameterSpec(\"secp384r1\")); it.generateKeyPair() }",
			"class A { KeyPair f() { var k = KeyPairGenerator.getInstance(\"EC\"); k.initialize(new ECGenParameterSpec(\"secp384r1\")); return k.generateKeyPair(); } }"},
		{"signature", "fun f(k: PrivateKey, d: ByteArray): ByteArray {\n  val s = Signature.getInstance(\"SHA256withRSA\").apply { initSign(k) }\n  s.update(d)\n  return s.sign()\n}",
			"class A { byte[] f(PrivateKey k, byte[] d) {\n  final var s = Signature.getInstance(\"SHA256withRSA\"); s.initSign(k);\n  s.update(d);\n  return s.sign();\n} }"},
		{"a field", "class A(private val key: PublicKey) {\n  private val s: Signature = Signature.getInstance(\"SHA1withDSA\")\n  fun f(d: ByteArray, v: ByteArray): Boolean {\n    s.initVerify(key)\n    s.update(d)\n    return s.verify(v)\n  }\n}",
			"class A { private PublicKey key;\n  private final Signature s = Signature.getInstance(\"SHA1withDSA\");\n  boolean f(byte[] d, byte[] v) {\n    s.initVerify(key);\n    s.update(d);\n    return s.verify(v);\n  }\n}"},
		{"later", "class A {\n  private lateinit var s: Signature\n  fun a() { s = Signature.getInstance(\"SHA1withRSA\") }\n  fun b(k: PrivateKey) { s.initSign(k) }\n}",
			"class A {\n  private Signature s;\n  void a() { s = Signature.getInstance(\"SHA1withRSA\"); }\n  void b(PrivateKey k) { s.initSign(k); }\n}"},
		{"a constant", "private const val NAME = \"DESede/CBC/PKCS5Padding\"\nfun f(): Cipher = Cipher.getInstance(NAME)",
			"class A { private static final String NAME = \"DESede/CBC/PKCS5Padding\";\nCipher f() { return Cipher.getInstance(NAME); } }"},
		{"a constant in a companion", "class A {\n  fun f(): Cipher = Cipher.getInstance(NAME)\n  companion object { private const val NAME = \"RC4\" }\n}",
			"class A {\n  Cipher f() { return Cipher.getInstance(NAME); }\n  private static final String NAME = \"RC4\";\n}"},
		{"a constant in an object", "object Settings { const val HASH = \"MD5\" }\nfun f() = MessageDigest.getInstance(Settings.HASH)",
			"class Settings { static final String HASH = \"MD5\"; }\nclass A { MessageDigest f() { return MessageDigest.getInstance(Settings.HASH); } }"},
		{"a constant with a class above", "const val SIZE = 1024\nclass A : Base(), Closeable {\n  fun f() { val k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(SIZE) }\n}",
			"class S { static final int SIZE = 1024; }\nclass A extends Base implements Closeable {\n  void f() { var k = KeyPairGenerator.getInstance(\"RSA\"); k.initialize(S.SIZE); }\n}"},
		{"a list", "fun f(e: javax.net.ssl.SSLEngine) {\n  e.enabledProtocols = arrayOf(\"TLSv1\", \"TLSv1.2\")\n  e.setEnabledCipherSuites(arrayOf(\"TLS_RSA_WITH_RC4_128_MD5\"))\n}",
			"class A { void f(javax.net.ssl.SSLEngine e) {\n  e.setEnabledProtocols(new String[] {\"TLSv1\", \"TLSv1.2\"});\n  e.setEnabledCipherSuites(new String[] {\"TLS_RSA_WITH_RC4_128_MD5\"});\n} }"},
		{"a list from listOf", "fun f(e: javax.net.ssl.SSLEngine) {\n  e.enabledProtocols = listOf(\"TLSv1.1\", \"TLSv1.2\").toTypedArray()\n}",
			"class A { void f(javax.net.ssl.SSLEngine e) {\n  e.setEnabledProtocols(List.of(\"TLSv1.1\", \"TLSv1.2\").toArray());\n} }"},
		{"settings in apply", "fun f(s: SSLSocket) = s.apply {\n  enabledProtocols = arrayOf(\"SSLv3\")\n}",
			"class A { SSLSocket f(SSLSocket s) {\n  s.setEnabledProtocols(new String[] {\"SSLv3\"}); return s;\n} }"},
		{"an AES key", "fun f(): SecretKey {\n  val g = KeyGenerator.getInstance(\"AES\")\n  g.init(256)\n  return g.generateKey()\n}",
			"class A { SecretKey f() {\n  final var g = KeyGenerator.getInstance(\"AES\");\n  g.init(256);\n  return g.generateKey();\n} }"},
		{"a cipher", "fun f(k: SecretKey, d: ByteArray): ByteArray =\n  Cipher.getInstance(\"AES/GCM/NoPadding\").run {\n    init(Cipher.ENCRYPT_MODE, k)\n    doFinal(d)\n  }",
			"class A { byte[] f(SecretKey k, byte[] d) {\n  var c = Cipher.getInstance(\"AES/GCM/NoPadding\");\n    c.init(Cipher.ENCRYPT_MODE, k);\n    return c.doFinal(d);\n  } }"},
		{"if", "fun f(old: Boolean): Signature {\n  val s = if (old) Signature.getInstance(\"SHA1withRSA\")\n    else Signature.getInstance(\"SHA256withRSA\")\n  return s\n}",
			"class A { Signature f(boolean old) {\n  Signature s; if (old) s = Signature.getInstance(\"SHA1withRSA\");\n    else s = Signature.getInstance(\"SHA256withRSA\");\n  return s;\n} }"},
		{"when", "fun f(n: Int) = when (n) {\n  1 -> MessageDigest.getInstance(\"MD5\")\n  2 -> MessageDigest.getInstance(\"SHA-1\")\n  else -> throw Problem()\n}",
			"class A { MessageDigest f(int n) { switch (n) {\n  case 1: return MessageDigest.getInstance(\"MD5\");\n  case 2: return MessageDigest.getInstance(\"SHA-1\");\n  default: throw new Problem(); }\n} }"},
		{"try", "fun f(): MessageDigest = try {\n  MessageDigest.getInstance(\"MD5\")\n} catch (e: Exception) {\n  throw IllegalStateException(e)\n}",
			"class A { MessageDigest f() { try {\n  return MessageDigest.getInstance(\"MD5\");\n} catch (Exception e) {\n  throw new IllegalStateException(e);\n} } }"},
		{"agreement", "fun f(p: KeyPair, o: PublicKey): ByteArray {\n  val a = KeyAgreement.getInstance(\"ECDH\")\n  a.init(p.private)\n  a.doPhase(o, true)\n  return a.generateSecret()\n}",
			"class A { byte[] f(KeyPair p, PublicKey o) {\n  final var a = KeyAgreement.getInstance(\"ECDH\");\n  a.init(p.getPrivate());\n  a.doPhase(o, true);\n  return a.generateSecret();\n} }"},
		{"digest in a chain", "fun String.md5() = MessageDigest.getInstance(\"MD5\").digest(toByteArray()).joinToString(\"\") { \"%02x\".format(it) }",
			"class A { static String md5(String s) { return hex(MessageDigest.getInstance(\"MD5\").digest(s.getBytes())); } }"},
		{"a chain over lines", "fun f() = SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA1\")\n  .generateSecret(PBEKeySpec(p, s, 1000, 160))\n  .encoded",
			"class A { byte[] f() { return SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA1\")\n  .generateSecret(new PBEKeySpec(p, s, 1000, 160))\n  .getEncoded(); } }"},
		{"nullable", "fun f(s: Signature?, k: PrivateKey) {\n  s?.initSign(k)\n  s!!.sign()\n}",
			"class A { void f(Signature s, PrivateKey k) {\n  s.initSign(k);\n  s.sign();\n} }"},
		{"a function with a value as a parameter", "fun f(size: Int = 2048) {\n  KeyPairGenerator.getInstance(\"RSA\").initialize(size)\n}",
			"class A { void f(int size) {\n  KeyPairGenerator.getInstance(\"RSA\").initialize(size);\n} }"},
		{"the new methods", "fun f() = KeyPairGenerator.getInstance(\"ML-KEM-768\").generateKeyPair()\nfun g() = KEM.getInstance(\"ML-KEM\")",
			"class A { KeyPair f() { return KeyPairGenerator.getInstance(\"ML-KEM-768\").generateKeyPair(); }\nKEM g() { return KEM.getInstance(\"ML-KEM\"); } }"},
		{"two classes", "class A { val s = Signature.getInstance(\"MD5withRSA\") }\nclass B { val s = Signature.getInstance(\"Ed25519\")\n  fun f() = s.sign() }",
			"class A { final Signature s = Signature.getInstance(\"MD5withRSA\"); }\nclass B { final Signature s = Signature.getInstance(\"Ed25519\");\n  byte[] f() { return s.sign(); } }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kotlin, java := security+crypto+"import java.security.spec.*;import javax.net.ssl.*\n", security+crypto+"import java.security.spec.*;import javax.net.ssl.*;\n"
			want := everything(t, "A.java", java+tc.java)
			if len(want) == 0 {
				t.Error("Java shows nothing")
			}
			for name, source := range map[string]string{"as it is": kotlin + tc.kotlin, "Windows lines": strings.ReplaceAll(kotlin+tc.kotlin, "\n", "\r\n")} {
				if got := everything(t, "A.kt", source); !slices.Equal(got, want) {
					t.Errorf("%s:\nKotlin %q\nJava   %q\n%s", name, got, want, kotlinAsJava(t.Context(), []byte(source), "A.kt"))
				}
			}
		})
	}
}

func TestKotlinItself(t *testing.T) {
	const all = "import java.security.*\nimport javax.crypto.*\n"
	checkBound(t, "A.kt", []boundCase{
		{"a block that perhaps does not run", all + "fun f(k: K?) {\n  var s = Signature.getInstance(\"SHA1withRSA\")\n  k?.run { s = Signature.getInstance(\"ML-DSA\") }\n  s.sign()\n}\n", []string{"4 RSA signature at_risk", "4 SHA-1 signature at_risk", "5 ML-DSA signature unknown", "6 RSA signature at_risk"}},
		{"a size that is perhaps set", all + "fun f(b: Int?) {\n  val g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(1024)\n  b?.let { g.initialize(4096) }\n  g.generateKeyPair()\n}\n", []string{"4 RSA 1024 key_generation at_risk", "5 RSA 4096 key_generation at_risk", "6 RSA key_generation at_risk"}},
		{"two blocks in a row", all + "fun f() {\n  var g = KeyPairGenerator.getInstance(\"RSA\").apply { initialize(4096) }\n  g = KeyPairGenerator.getInstance(\"DSA\").apply { initialize(1024) }.also { it.setProvider(r) }\n  g.generateKeyPair()\n}\n", []string{"4 RSA 4096 key_generation at_risk", "5 DSA 1024 key_generation at_risk", "6 DSA 1024 key_generation at_risk"}},
		{"on one line", all + "fun a() = KeyPairGenerator.getInstance(\"RSA\").apply { initialize(1024) }\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"a constant of another class", "import com.example.Other.HASH\n" + all + "class X { companion object { private const val HASH = \"SHA1\" } }\nclass Y { fun f() = Signature.getInstance(HASH + \"withRSA\") }\n", []string{"5 signature unknown"}},
		{"constants of one name", all + "object X { const val H = \"SHA1\"\n  fun f() = Signature.getInstance(\"${H}withRSA\") }\nobject Y { const val H = \"MD5\"\n  fun f() = Signature.getInstance(\"${H}withDSA\") }\n", []string{"4 RSA signature at_risk", "4 SHA-1 signature at_risk", "6 DSA signature at_risk", "6 MD5 signature at_risk"}},
		{"names that hide a constant", all + "const val H = \"SHA1\"\nfun f() { val (H, n) = p\n  Signature.getInstance(H + \"withRSA\") }\nfun g() { for (H in l) {\n  Signature.getInstance(H + \"withRSA\") } }\nfun h() = l.map { H, n ->\n  Signature.getInstance(H + \"withRSA\") }\n", []string{"5 signature unknown", "7 signature unknown", "9 signature unknown"}},
		{"a template with a call on it", all + "const val H = \"SHA1\"\nval s = Signature.getInstance(\"${H}withRSA\".replace(\"SHA1\", other))\n", []string{"4 signature unknown"}},
		{"a label", all + "fun f(k: PrivateKey) = Signature.getInstance(\"SHA256withRSA\").apply outer@{\n  Signature.getInstance(\"SHA256withDSA\").apply {\n    this@outer.initSign(k) } }\n", []string{"3 RSA signature at_risk", "4 DSA signature at_risk", "5 RSA signature at_risk"}},
		{"the object around", all + "fun f() = Signature.getInstance(\"SHA256withRSA\").apply {\n  KeyPairGenerator.getInstance(\"EC\").apply { initialize(256)\n    initSign(generateKeyPair().private) } }\n", []string{"3 RSA signature at_risk", "4 ECC 256 key_generation at_risk", "5 RSA signature at_risk", "5 ECC 256 key_generation at_risk"}},
		{"a value that another class can change", all + "open class A { open val size = 1024\n  protected open val hash: String get() = \"MD5\"\n  fun f() { val g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(size)\n    MessageDigest.getInstance(hash) } }\n", []string{"5 RSA key_generation at_risk", "6 hash unknown"}},
		{"a name of an inner block", all + "fun f(x: Signature) = Signature.getInstance(\"SHA256withRSA\").let { s ->\n  if (b) { val s = MessageDigest.getInstance(\"SHA-1\") }\n  s.sign()\n}\n", []string{"3 RSA signature at_risk", "4 SHA-1 unknown unknown", "5 RSA signature at_risk"}},
		{"an object of Android", "import javax.net.ssl.*\nfun f(s: Socket, old: Boolean, e: SSLEngine) {\n  (s as SSLSocket).enabledProtocols = arrayOf(\"TLSv1\")\n  e.enabledProtocols = if (old) arrayOf(\"TLSv1.1\") else arrayOf(\"SSLv3\")\n}\n", []string{"3 legacy TLS protocol_configuration at_risk", "4 legacy TLS protocol_configuration at_risk", "4 legacy TLS protocol_configuration at_risk"}},
		{"the block of a server", "import io.ktor.server.engine.*\nfun f() = sslConnector(a) {\n  enabledProtocols = listOf(\"TLSv1\")\n}\n", []string{"3 legacy TLS protocol_configuration at_risk", "2 TLS key_establishment unknown"}},
		{"a list outside of the class", "import javax.net.ssl.*\nprivate val OLD = arrayOf(\"TLSv1\")\nclass A : Base() { fun f(s: SSLSocket) {\n  s.enabledProtocols = OLD } }\n", []string{"4 legacy TLS protocol_configuration at_risk"}},
		{"get and set of others", all + "fun f() { val a = 1\n  set(MessageDigest.getInstance(\"MD5\").digest(b), 3) }\n", []string{"4 MD5 unknown unknown"}},
		{"a block on the next line", all + "val g = KeyPairGenerator.getInstance(\"RSA\").apply\n{\n  initialize(1024)\n}\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"it around a block with names", all + "fun f() = Signature.getInstance(\"SHA256withRSA\").also {\n  l.forEach { x ->\n    it.initSign(x) } }\n", []string{"3 RSA signature at_risk", "5 RSA signature at_risk"}},
		{"a companion by its name", all + "class A { companion object Names { const val ALG = \"RSA\" } }\nval g = KeyPairGenerator.getInstance(A.Names.ALG)\n", []string{"4 RSA key_generation at_risk"}},
		{"more signs before a text", all + "const val H = \"SHA1\"\nval a = Signature.getInstance($$\"SHA256withRSA\")\nval b = Signature.getInstance($$\"$${H}withDSA\")\n", []string{"4 RSA signature at_risk", "5 DSA signature at_risk", "5 SHA-1 signature at_risk"}},
		{"a type with another name", all + "typealias Hash = MessageDigest\nval d = Hash.getInstance(\"MD5\")\n", []string{"4 MD5 unknown unknown"}},
		{"another name for KeyProperties", all + "import android.security.keystore.KeyProperties as KP\nval g = KeyPairGenerator.getInstance(KP.KEY_ALGORITHM_RSA)\n", []string{"4 RSA key_generation at_risk"}},
		{"many branches", all + "fun f(a: Int) = " + strings.Repeat("if (a == 1) 1 else ", 200) + "KeyPairGenerator.getInstance(\"RSA\").apply { initialize(1024) }\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"another name for a class", "import java.security.MessageDigest as Hash\nval h = Hash.getInstance(\"MD5\")\n", []string{"2 MD5 unknown unknown"}},
		{"another name, and the same class of the file", "import java.security.Signature as Signer\nclass Signature\nval s = Signer.getInstance(\"SHA256withRSA\")\n", []string{"3 RSA signature at_risk"}},
		{"another name, and a class of this name from a package", "package a\nimport javax.net.ssl.*\n\nimport com.example.SSLContext as Own\n\nval c = SSLContext.getInstance(\"TLSv1.1\")\nval o = Own.getInstance(\"TLSv1.1\")\n",
			[]string{"6 legacy TLS protocol_configuration at_risk"}},
		{"another name for a library that its import shows", "import com.auth0.jwt.algorithms.Algorithm as Method\nclass Algorithm\nval m = Method.RSA256(p, k)\n", []string{"3 RSA signature at_risk"}},
		{"another name for a class like one of Java", "import java.security.*\nimport com.example.KeyPairGenerator as Own\nval g = KeyPairGenerator.getInstance(\"RSA\")\n", []string{"3 RSA key_generation at_risk"}},
		{"a type with another name, by its whole name", "package a\ntypealias Context = javax.net.ssl.SSLContext\nval c = Context.getInstance(\"TLSv1.1\")\n",
			[]string{"3 legacy TLS protocol_configuration at_risk"}},
		{"a type of your own with another name", "package a\nimport javax.net.ssl.*\ntypealias Context = com.example.SSLContext\nval c = Context.getInstance(\"TLSv1.1\")\n", nil},
		{"a size by its name", all + "val g = KeyPairGenerator.getInstance(algorithm = \"RSA\").apply { initialize(keysize = 1_024) }\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"a template", all + "const val HASH = \"SHA1\"\nval s = Signature.getInstance(\"${HASH}withRSA\")\n", []string{"4 RSA signature at_risk", "4 SHA-1 signature at_risk"}},
		{"a text of parts", all + "private const val A = \"DESede\"\nprivate const val B = \"$A/CBC\"\nval c = Cipher.getInstance(B + \"/PKCS5Padding\")\n", []string{"5 3DES unknown unknown"}},
		{"a template with something open", all + "fun f(h: String) = Signature.getInstance(\"${h}withRSA\")\n", []string{"3 signature unknown"}},
		{"a text over several lines", all + "val sql = \"\"\"\n  KeyPairGenerator.getInstance(\"RSA\")\n  \"\"\"\nval g = KeyPairGenerator.getInstance(\"DSA\")\n", []string{"6 DSA key_generation at_risk"}},
		{"comments in comments", all + "/* one /* two */ MessageDigest.getInstance(\"MD5\") */\nval d = MessageDigest.getInstance(\"SHA-1\") // and MD5\n", []string{"4 SHA-1 unknown unknown"}},
		{"lazy", all + "class A {\n  private val s by lazy { Signature.getInstance(\"SHA1withRSA\") }\n  val t by lazy(LazyThreadSafetyMode.NONE) {\n    val name = \"MD5\"\n    MessageDigest.getInstance(name)\n  }\n}\n", []string{"4 RSA signature at_risk", "4 SHA-1 signature at_risk", "7 MD5 unknown unknown"}},
		{"a getter", all + "val d: MessageDigest get() = MessageDigest.getInstance(\"MD5\")\nval e: MessageDigest\n  get() { return MessageDigest.getInstance(\"SHA1\") }\n", []string{"3 MD5 unknown unknown", "5 SHA-1 unknown unknown"}},
		{"a word of Java as a name", all + "fun f(new: PrivateKey) {\n  val default = Signature.getInstance(\"SHA1withRSA\")\n  default.initSign(new)\n}\n", []string{"4 RSA signature at_risk", "4 SHA-1 signature at_risk", "5 RSA signature at_risk"}},
		{"names in back quotes", all + "class ATest {\n  fun `md5 of a file, as \"RSA\"`() { MessageDigest.getInstance(\"MD5\") }\n}\n", []string{"4 MD5 unknown unknown"}},
		{"a value or nothing", all + "fun f(s: String?): Any {\n  val g = s?.let { KeyPairGenerator.getInstance(\"DSA\") } ?: KeyPairGenerator.getInstance(\"RSA\")\n  return g\n}\n", []string{"4 DSA key_generation at_risk", "4 RSA key_generation at_risk"}},
		{"in a coroutine", all + "suspend fun f() = withContext(Dispatchers.IO) {\n  val g = KeyPairGenerator.getInstance(\"RSA\")\n  g.initialize(1024)\n  g.generateKeyPair()\n}\n", []string{"4 RSA 1024 key_generation at_risk", "6 RSA 1024 key_generation at_risk"}},
		{"in a function of its own", all + "fun f() = names.map { name ->\n  MessageDigest.getInstance(\"MD5\").digest(name)\n}.forEach(::println)\n", []string{"4 MD5 unknown unknown"}},
		{"object", all + "object Keys {\n  private val g = KeyPairGenerator.getInstance(\"RSA\").apply { initialize(1024) }\n  fun next() = g.generateKeyPair()\n}\n", []string{"4 RSA 1024 key_generation at_risk", "5 RSA 1024 key_generation at_risk"}},
		{"as another type", all + "fun f(p: KeyPairGenerator) {\n  val k = (KeyPairGenerator.getInstance(\"EC\") as KeyPairGenerator)\n}\n", []string{"4 ECC key_generation at_risk"}},
		{"the class of the file itself", "package a\nclass Cipher { companion object { fun getInstance(n: String) = Cipher() } }\nval c = Cipher.getInstance(\"own\")\n", nil},
		{"an own function", "fun getInstance(name: String) = name\nval c = getInstance(\"RSA\")\n", nil},
		{"an annotation", all + "@Name(\"KeyPairGenerator.getInstance('RSA')\")\nclass A\n", nil},
		{"first line is a script", "#!/usr/bin/env kotlin\n" + all + "val d = MessageDigest.getInstance(\"MD5\")\n", []string{"4 MD5 unknown unknown"}},
	})
	checkBound(t, "a.main.kts", []boundCase{
		{"a script", "@file:DependsOn(\"org.example:keys:1.0\")\n" + all + "val g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(1024)\nprintln(g.generateKeyPair())\n",
			[]string{"4 RSA 1024 key_generation at_risk", "6 RSA 1024 key_generation at_risk"}},
	})
	checkBound(t, "build.gradle.kts", []boundCase{
		{"a build", "import java.security.MessageDigest\ndependencies {\n  implementation(\"org.bouncycastle:bcprov-jdk18on:1.87\")\n}\ntasks.register(\"sums\") {\n  doLast { println(MessageDigest.getInstance(\"MD5\").digest(all)) }\n}\n",
			[]string{"0 dependency_inventory unknown", "6 MD5 unknown unknown"}},
	})
}

// Helper functions are followed as in Java, also between the two languages.
func TestKotlinHelpers(t *testing.T) {
	files := map[string]string{
		"lib/Hash.kt": "package com.example.lib\nimport java.security.*\nfun hash(name: String, provider: String? = null) = MessageDigest.getInstance(name)\n" +
			"class Hasher(private val algorithm: String, val label: String = \"RSA\") {\n  fun of(b: ByteArray) = MessageDigest.getInstance(algorithm).digest(b)\n}\n" +
			"object Keys {\n  const val OLD = \"RSA\"\n  fun maker(kind: String): KeyPairGenerator { return KeyPairGenerator.getInstance(kind) }\n}\n" +
			"class Signer { companion object {\n  fun sign(label: String, scheme: String) = Signature.getInstance(scheme)\n} }\n",
		"lib/Other.kt": "package com.example.lib\nfun a() = hash(\"MD5\", \"BC\")\nclass Z { fun hash(name: String) = name\n  fun b() = hash(\"MD5\") }\n",
		"app/Use.kt": "package com.example.app\nimport com.example.lib.hash\nimport com.example.lib.Hasher\nimport com.example.lib.Keys\nimport com.example.lib.Signer\n" +
			"fun a() = hash(\"MD5\")\nfun b() = Hasher(\"SHA-1\").of(x)\nfun c() = Keys.maker(Keys.OLD)\nfun d() = Signer.sign(scheme = \"SHA256withDSA\", label = \"RSA\")\n" +
			"fun e() = Signer.sign(\"SHA256withDSA\", \"Ed25519\")\nfun f() = hash(provider = \"BC\", name = \"SHA-1\")\nfun g() = hash(provider = \"MD5\")\n",
		"app/Use.java": "package com.example.app;\nimport com.example.lib.*;\nclass Use { Object a = Keys.maker(\"DSA\");\n Object b = new Hasher(\"MD5\", \"x\"); }\n",
		"lib/Same.kt":  "import java.security.*\nfun make(name: String) = Signature.getInstance(name)\nclass A : Base() {\n  fun f() = make(\"Ed25519\") }\n",
	}
	files["src/commonMain/Bytes.kt"] = "package com.example.many\nexpect class Bytes {\n  fun md5(): Bytes\n}\nval a = 1\n"
	files["src/jvmMain/Real.kt"] = "package com.example.many\nimport java.security.*\nactual open class Bytes {\n  actual fun md5() = digest(\"MD5\")\n  private fun digest(name: String) = Bytes(MessageDigest.getInstance(name).digest(all))\n}\n"
	run := followed(t, files, Defaults())
	for file, want := range map[string][]string{
		"Use.kt":   {"10 Ed25519 at_risk Hash.kt:12", "11 SHA-1 unknown Hash.kt:3", "6 MD5 unknown Hash.kt:3", "7 SHA-1 unknown Hash.kt:5", "8 RSA at_risk Hash.kt:9", "9 DSA at_risk Hash.kt:12"},
		"Use.java": {"3 DSA at_risk Hash.kt:9", "4 MD5 unknown Hash.kt:5"},
		"Other.kt": {"2 MD5 unknown Hash.kt:3"},
		"Real.kt":  {"4 MD5 unknown Real.kt:5", "5 unknown"},
		"Same.kt":  {"2 unknown", "4 Ed25519 at_risk Same.kt:2"},
	} {
		got := foundIn(run, file)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", file, got, want)
		}
	}
	for _, item := range run.Observations {
		if want := strings.TrimPrefix(filepath.Ext(item.Locator), "."); want == "kt" && item.Source != "kotlin_source" || want == "java" && item.Source != "java_source" {
			t.Errorf("%s:%d is from %s", item.Locator, item.Line, item.Source)
		}
	}
}

// A name means what is nearest. When that is not clear, nothing is said.
func TestKotlinNearerNames(t *testing.T) {
	const hash = "import java.security.*\nfun hash(alg: String) = MessageDigest.getInstance(alg)\n"
	const use = "\nfun a() = H(\"MD5\")\n"
	for name, tc := range map[string]struct {
		source string
		more   string // Another file of the same package.
		want   []string
	}{
		"a function of the class above":      {hash + "class Y : Base() { fun f() = hash(\"MD5\") }\nfun g() = hash(\"SHA-1\")", "open class Base { fun hash(s: String) = println(s) }", []string{"4 SHA-1"}},
		"a private one of the class above":   {"import java.security.*\nopen class A { private fun d(alg: String) = MessageDigest.getInstance(alg)\n  fun f() = d(\"MD5\") }\nclass B : A() { fun f() = d(\"SHA-1\") }\nfun d(s: String) = println(s)", "", []string{"3 MD5"}},
		"a parameter that is a function":     {hash + "fun f(hash: (String) -> Unit) { hash(\"MD5\") }", "", nil},
		"a value that is a function":         {hash + "fun f() { val hash = { s: String -> println(s) }\n  hash(\"MD5\") }", "", nil},
		"a property that is a function":      {hash + "class A(val hash: suspend (String) -> String) { fun f() = hash(\"MD5\") }", "", nil},
		"a value of the same name":           {hash + "fun f() { val hash = hash(\"MD5\") }", "", []string{"3 MD5"}},
		"a function in a function":           {hash + "fun f() { fun hash(s: String) = println(s)\n  hash(\"MD5\") }\nfun g() = hash(\"SHA-1\")", "", []string{"5 SHA-1"}},
		"a function without a body":          {hash + "abstract class T { abstract fun hash(s: String)\n  fun g() { hash(\"MD5\") } }", "", nil},
		"a function of an object":            {hash + "fun f() = object : Runnable {\n  fun hash(s: String) = println(s)\n  override fun run() { hash(\"MD5\") } }", "", nil},
		"the object of a block":              {"import java.security.*\nclass L { fun d(s: String) = println(s) }\nfun d(alg: String) = MessageDigest.getInstance(alg)\nfun a(l: L) = l.apply { d(\"MD5\") }\nfun b(l: L) = with(l) { d(\"MD5\") }\nfun L.c() { d(\"MD5\") }\nfun e(m: M) = m.run { d(\"SHA-1\") }\nclass M", "", []string{"7 SHA-1"}},
		"a parameter of a lambda":            {"import java.security.*\nfun make(alg: String, l: List<String>) { l.forEach { alg -> MessageDigest.getInstance(alg) } }\nfun f() = make(\"MD5\", l)", "", nil},
		"two parameters of a lambda":         {"import java.security.*\nval ALG = \"MD5\"\nfun f() = m.map { ALG, b -> MessageDigest.getInstance(ALG) }\nval g = m.map { ALG -> MessageDigest.getInstance(ALG) }", "", nil},
		"a property above":                   {"import java.security.*\nval ALG = \"MD5\"\nopen class M { val ALG = System.getenv(\"X\") }\nclass K : M() { fun f() = MessageDigest.getInstance(ALG) }", "", nil},
		"a private one of another file":      {"import com.example.other.*\nfun f() = digest(\"MD5\")", "import java.security.*\nprivate fun digest(alg: String) = MessageDigest.getInstance(alg)\nfun g() = digest(\"SHA-1\")", []string{"More.kt:3 SHA-1"}},
		"a property that is made of it":      {"import java.security.*\nclass H(alg: String) { private val alg = alg.replace(\"MD5\", \"SHA-256\")\n  fun f() = MessageDigest.getInstance(alg) }" + use, "", nil},
		"a property that is the same":        {"import java.security.*\nclass H(alg: String) { private val alg = alg\n  fun f() = MessageDigest.getInstance(alg) }" + use, "", []string{"4 MD5"}},
		"a property of another name":         {"import java.security.*\nclass H(alg: String) { private val name: String = alg\n  fun f() = MessageDigest.getInstance(name) }" + use, "", []string{"4 MD5"}},
		"a parameter for the start":          {"import java.security.*\nclass H(alg: String) { private val md = MessageDigest.getInstance(alg) }" + use, "", []string{"3 MD5"}},
		"a parameter for the class above":    {"import java.security.*\nopen class B(val alg: String) { fun f() = MessageDigest.getInstance(alg) }\nclass H(alg: String) : B(alg)" + use, "", []string{"4 MD5"}},
		"a property that changes":            {"import java.security.*\nclass H(var alg: String) { fun f() = MessageDigest.getInstance(alg) }" + use, "", nil},
		"the class around":                   {"import java.security.*\nclass A { val alg = \"MD5\"\n  inner class B { val alg = \"SHA-1\"\n    fun f() = MessageDigest.getInstance(this@A.alg)\n    fun g() = MessageDigest.getInstance(this@B.alg) } }", "", []string{"5 SHA-1"}},
		"a function of the class around":     {"import java.security.*\nclass C { fun d(alg: String) = MessageDigest.getInstance(alg)\n  inner class I { fun d(s: String) = println(s)\n    fun b() = this@C.d(\"SHA-1\") } }", "", []string{"4 SHA-1"}},
		"a comma at the end":                 {hash + "val a = hash(\n  \"MD5\",\n)\nval b = hash(\n  alg = \"SHA-1\",\n)", "", []string{"3 MD5", "6 SHA-1"}},
		"values for the other parameters":    {"import java.security.*\nfun make(alg: String, r: SecureRandom = SecureRandom(), then: () -> Unit = {}, n: Int = 2 * 3) = MessageDigest.getInstance(alg)\nfun a() = make(\"MD5\")", "", []string{"3 MD5"}},
		"a value that calls the function":    {hash + "class K(val md: MessageDigest = hash(\"MD5\"))", "", []string{"3 MD5"}},
		"a type for the call":                {"import java.security.*\ninline fun <reified T> make(alg: String) = MessageDigest.getInstance(alg)\nfun a() = make<Foo>(\"MD5\")", "", []string{"3 MD5"}},
		"a constant of another file":         {"import java.security.*\nval a = MessageDigest.getInstance(OLD)\nval b = MessageDigest.getInstance(SECRET)", "const val OLD = \"MD5\"\nprivate const val SECRET = \"SHA-1\"", []string{"2 MD5"}},
		"a function on an object":            {"import java.security.*\nfun f(b: ByteArray) = b.hash(\"MD5\")\nfun g(b: ByteArray) = b.hash()", "import java.security.*\nfun ByteArray.hash(alg: String = \"SHA-256\") = MessageDigest.getInstance(alg).digest(this)", []string{"2 MD5", "More.kt:2 SHA-256"}},
		"a function on an object, not clear": {"import java.security.*\nfun f(b: Box) = b.hash(\"MD5\")\nclass Box { fun hash(name: String) = name }", "import java.security.*\nfun ByteArray.hash(alg: String = \"SHA-256\") = MessageDigest.getInstance(alg).digest(this)", []string{"More.kt:2 SHA-256"}},
		"brackets around the object":         {"import java.security.*\nfun f() { val g = (KeyPairGenerator.getInstance(\"RSA\") as? KeyPairGenerator) ?: return\n  g.initialize(1024) }", "", []string{"2 RSA 1024"}},
		"a block that can fail":              {"import java.security.*\nfun f() { val g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(4096)\n  runCatching { check(); g.initialize(1024) }\n  g.generateKeyPair() }", "", []string{"2 RSA 4096", "3 RSA 1024", "4 RSA"}},
		"a lazy value on one line":           {"import java.security.*\nval pair by lazy { val g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(1024); g.generateKeyPair() }", "", []string{"2 RSA 1024"}},
	} {
		files := map[string]string{"A.kt": "package com.example.app; " + tc.source + "\n"}
		if tc.more != "" {
			files["More.kt"] = "package com.example.app; " + tc.more + "\n"
		}
		run := followed(t, files, Defaults())
		var got []string
		for _, item := range run.Observations {
			line := fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm)
			if item.Bits != 0 {
				line += fmt.Sprintf(" %d", item.Bits)
			}
			if line = strings.TrimPrefix(line, "A.kt:"); item.Algorithm != "" && item.Kind != "NAMED" && !slices.Contains(got, line) {
				got = append(got, line)
			}
		}
		if slices.Sort(got); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// A mark in a comment, the names of findings and the guide.
func TestKotlinInTheReport(t *testing.T) {
	run := scanFiles(t, map[string]string{
		"src/Keys.kt": "import java.security.*\n/* one\n /* two */\n*/\nval a = KeyPairGenerator.getInstance(\"X25519\") // quantum-check: ignore: an old partner\n" +
			"// quantum-check: ignore\nval b = KeyPairGenerator.getInstance(\"X25519\")\nval c = \"// quantum-check: ignore\"; val d = KeyPairGenerator.getInstance(\"X25519\")\n",
	}, Defaults())
	if len(run.Observations) != 3 || run.Coverage.NotRead != nil {
		t.Fatalf("%+v", run)
	}
	for i, item := range run.Observations {
		if item.Source != "kotlin_source" || item.Fix != "kotlin" {
			t.Errorf("line %d is from %q, with the guide %q", item.Line, item.Source, item.Fix)
		}
		if want := i < 2; item.Ignored != want {
			t.Errorf("line %d: ignored is %v", item.Line, item.Ignored)
		}
	}
	if got := run.Observations[0].IgnoreReason; got != "an old partner" {
		t.Errorf("the reason is %q", got)
	}
}

// Programs in the way that apps are written, in Kotlin and in the other
// languages: a name is declared, and a try or an if gives it its value.
func TestValueAfterItsName(t *testing.T) {
	const java = "import java.security.*; import javax.crypto.*; import javax.net.ssl.*;\n"
	const script = "import crypto from 'crypto';\n"
	const csharp = "using System.Security.Cryptography;\n"
	for name, tc := range map[string]struct {
		file, source string
		want         []string
	}{
		"a try":           {"A.java", java + "class A { Object a() { KeyGenerator g;\n try { g = KeyGenerator.getInstance(\"AES\"); } catch (Exception e) { return null; }\n g.init(256);\n return g.generateKey(); } }", []string{"3 INVENTORY AES key_generation unknown", "4 INVENTORY AES 256 key_generation unknown", "5 INVENTORY AES 256 key_generation unknown"}},
		"an if":           {"A.java", java + "class A { Object a() { Mac m;\n if (x) { m = Mac.getInstance(\"HmacSHA256\"); } else { return null; }\n return m.doFinal(d); } }", []string{"3 INVENTORY HMAC-SHA-256 mac unknown", "4 INVENTORY HMAC-SHA-256 mac unknown"}},
		"two values":      {"A.java", java + "class A { Object a() { Mac m;\n if (x) { m = Mac.getInstance(\"HmacSHA512\"); } else { m = Mac.getInstance(\"HmacSHA256\"); }\n return m.doFinal(d); } }", []string{"3 INVENTORY HMAC-SHA-256 mac unknown", "3 INVENTORY HMAC-SHA-512 mac unknown"}},
		"one not known":   {"A.java", java + "class A { Object a() { Mac m;\n if (x) { m = Mac.getInstance(\"HmacSHA512\"); } else { m = other(); }\n return m.doFinal(d); } }", []string{"3 INVENTORY HMAC-SHA-512 mac unknown"}},
		"another method":  {"A.java", java + "class A { Object a() { Mac m;\n { m = Mac.getInstance(\"HmacSHA512\"); } return null; }\n Object b(Mac m) { return m.doFinal(d); } }", []string{"3 INVENTORY HMAC-SHA-512 mac unknown"}},
		"the name SSL":    {"A.java", java + "class A { Object a = SSLContext.getInstance(\"SSL\"); }", []string{"2 INFERRED TLS unknown unknown"}},
		"in TypeScript":   {"a.ts", script + "function a() { let h;\n try { h = crypto.createHash('sha256'); } catch (e) { return null; }\n return h.digest(); }", []string{"3 INVENTORY SHA-256 hash unknown", "4 INVENTORY SHA-256 hash unknown"}},
		"in C#":           {"A.cs", csharp + "class A { byte[] F() { HashAlgorithm h;\n if (x) { h = SHA256.Create(); } else { return null; }\n return h.ComputeHash(d); } }", []string{"3 INVENTORY SHA-256 hash unknown", "4 INVENTORY SHA-256 hash unknown"}},
		"in Kotlin":       {"A.kt", "import java.security.*\nimport javax.crypto.*\nfun a(): Key? {\n  val g = try { KeyGenerator.getInstance(\"AES\") } catch (e: Exception) {\n    log(e)\n    return null }\n  g.init(256)\n  return g.generateKey() }", []string{"4 INVENTORY AES key_generation unknown", "7 INVENTORY AES 256 key_generation unknown", "8 INVENTORY AES 256 key_generation unknown"}},
		"with a function": {"A.kt", "import android.security.keystore.*\nimport javax.crypto.*\nprivate const val KEY_SIZE: Int = 256\nclass A {\n  fun a(alias: String) = try { val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\")\n    g.init(spec(alias = alias))\n    g.generateKey() } catch (e: Exception) { null }\n  private fun spec(alias: String): KeyGenParameterSpec =\n    KeyGenParameterSpec\n      .Builder(alias, 3)\n      .setKeySize(KEY_SIZE)\n      .build() }", []string{"5 INVENTORY AES key_generation unknown", "6 INVENTORY AES 256 key_generation unknown", "7 INVENTORY AES 256 key_generation unknown"}},
		"a digest":        {"A.kt", "import android.security.keystore.KeyProperties\nimport java.security.MessageDigest\nval a = MessageDigest.getInstance(KeyProperties.DIGEST_SHA256)\nval b = MessageDigest.getInstance(KeyProperties.DIGEST_SHA1)", []string{"3 INVENTORY SHA-256 hash unknown", "4 INFERRED SHA-1 unknown unknown"}},
	} {
		if got := everything(t, tc.file, tc.source+"\n"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// A name that sounds like a secret is no reason to leave out a program.
	for _, file := range []string{"src/SecretKeys.kt", "sites-enabled/Keys.kt", "secrets.main.kts"} {
		if got := everything(t, file, "import java.security.*\nval a = KeyPairGenerator.getInstance(\"RSA\")\n"); len(got) != 1 {
			t.Errorf("%s: got %q", file, got)
		}
	}
}
