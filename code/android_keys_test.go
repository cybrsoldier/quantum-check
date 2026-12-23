// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestAndroidKeystore(t *testing.T) {
	const android = "import android.security.keystore.*; import java.security.*; import javax.crypto.*; import java.security.spec.*;\n"
	java := func(body string) string { return android + "class A { void f() throws Exception {\n" + body + "\n} }" }
	kotlin := func(body string) string { return strings.ReplaceAll(android, ";", "\n") + "fun f() {\n" + body + "\n}" }
	for _, tc := range []struct {
		name, java, kotlin string
		want               []string // By line in the body.
	}{
		{"RSA", "KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, \"AndroidKeyStore\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).setKeySize(1024).build());\ng.generateKeyPair();",
			"val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, \"AndroidKeyStore\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).setKeySize(1024).build())\ng.generateKeyPair()",
			[]string{"1 INFERRED RSA 1024 key_generation at_risk", "3 INFERRED RSA 1024 key_generation at_risk"}},
		{"a variable", "KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4)\n  .setKeySize(1024).build();\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(spec);",
			"val spec = KeyGenParameterSpec.Builder(\"k\", 4)\n  .setKeySize(1024).build()\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(spec)",
			[]string{"3 INFERRED RSA 1024 key_generation at_risk"}},
		{"a builder in a variable", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4);\nb.setKeySize(1024);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(b.build());",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4)\nb.setKeySize(1024)\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(b.build())",
			[]string{"3 INFERRED RSA 1024 key_generation at_risk"}},
		{"in run", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4);\nb.setKeySize(1024); KeyGenParameterSpec s = b.build();\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(s);",
			"val s = KeyGenParameterSpec.Builder(\"k\", 4).run {\n  setKeySize(1024); build() }\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(s)",
			[]string{"3 INFERRED RSA 1024 key_generation at_risk"}},
		{"a curve", "KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, \"AndroidKeyStore\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).setAlgorithmParameterSpec(new ECGenParameterSpec(\"secp256r1\")).build());",
			"val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, \"AndroidKeyStore\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", 4).setAlgorithmParameterSpec(ECGenParameterSpec(\"secp256r1\")).build())",
			[]string{"1 INFERRED ECC P-256 256 key_generation at_risk", "2 NAMED ECC P-256 256 unknown unknown"}},
		{"no size", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).build());",
			"val g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", 4).build())",
			[]string{"1 INFERRED RSA key_generation at_risk"}},
		{"a plain curve", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(new ECGenParameterSpec(\"secp256r1\"));",
			"val g = KeyPairGenerator.getInstance(\"EC\")\ng.initialize(ECGenParameterSpec(\"secp256r1\"))",
			[]string{"1 INFERRED ECC P-256 256 key_generation at_risk", "2 NAMED ECC P-256 256 unknown unknown"}},
		{"a curve by its size", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(384).build());",
			"val g = KeyPairGenerator.getInstance(\"EC\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(384).build())",
			[]string{"1 INFERRED ECC P-384 384 key_generation at_risk"}},
		{"two sizes", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024);\nif (big) b.setKeySize(4096);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(b.build());",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024)\nif (big) b.setKeySize(4096)\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(b.build())",
			[]string{"3 INFERRED RSA key_generation at_risk"}},
		{"a size from elsewhere", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(size).build());",
			"val g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(size).build())",
			[]string{"1 INFERRED RSA key_generation at_risk"}},
		{"another name for it", "KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build();\ns = other();\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(s);",
			"var s = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build()\ns = other()\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(s)",
			[]string{"3 INFERRED RSA key_generation at_risk"}},
		{"one of two", "KeyGenParameterSpec s;\nif (big) { s = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } else { s = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); }\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(s);",
			"val s: KeyGenParameterSpec\nif (big) { s = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build() } else { s = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build() }\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(s)",
			[]string{"3 INFERRED RSA key_generation at_risk"}},
		{"AES", "KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\");\ng.init(new KeyGenParameterSpec.Builder(\"k\", 3).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256).build());\nSecretKey k = g.generateKey();",
			"val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\")\ng.init(KeyGenParameterSpec.Builder(\"k\", 3).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256).build())\nval k = g.generateKey()",
			[]string{"1 INVENTORY AES key_generation unknown", "2 INVENTORY AES 256 key_generation unknown", "3 INVENTORY AES 256 key_generation unknown"}},
		{"before Android 6", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\", \"AndroidKeyStore\");\ng.initialize(new KeyPairGeneratorSpec.Builder(context).setAlias(\"k\").setKeySize(1024).build());",
			"val g = KeyPairGenerator.getInstance(\"RSA\", \"AndroidKeyStore\")\ng.initialize(KeyPairGeneratorSpec.Builder(context).setAlias(\"k\").setKeySize(1024).build())",
			[]string{"1 INFERRED RSA 1024 key_generation at_risk"}},
		{"a change after its use", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(b.build());\nb.setKeySize(1024);",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4)\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(b.build())\nb.setKeySize(1024)",
			[]string{"2 INFERRED RSA key_generation at_risk"}},
		{"one use after another", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\nb.setKeySize(1024); g.initialize(b.build());\ng.generateKeyPair();\nb.setKeySize(4096); g.initialize(b.build());\ng.generateKeyPair();",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4)\nval g = KeyPairGenerator.getInstance(\"RSA\")\nb.setKeySize(1024); g.initialize(b.build())\ng.generateKeyPair()\nb.setKeySize(4096); g.initialize(b.build())\ng.generateKeyPair()",
			[]string{"2 INFERRED RSA 1024 key_generation at_risk", "4 INFERRED RSA 1024 key_generation at_risk", "5 INFERRED RSA 4096 key_generation at_risk", "6 INFERRED RSA 4096 key_generation at_risk"}},
		{"a size that is not always set", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4);\nif (strong) b.setKeySize(4096);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(b.build());",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4)\nif (strong) b.setKeySize(4096)\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(b.build())",
			[]string{"3 INFERRED RSA key_generation at_risk"}},
		{"another function gets the builder", "KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024);\nharden(b);\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(b.build());",
			"val b = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024)\nharden(b)\nval g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(b.build())",
			[]string{"3 INFERRED RSA key_generation at_risk"}},
		{"a parameter of the same name", "KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build();\nall.forEach((spec2, x) -> { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(spec2); });\nall.forEach(spec3 -> { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(spec3); });",
			"val spec = KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build()\nall.forEach { spec, x -> val g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(spec) }\nall.forEach { spec -> val g = KeyPairGenerator.getInstance(\"RSA\")\ng.initialize(spec) }",
			[]string{"2 INFERRED RSA key_generation at_risk", "4 INFERRED RSA key_generation at_risk"}},
		{"the new method", "KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, \"AndroidKeyStore\");\ng.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).build());",
			"val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, \"AndroidKeyStore\")\ng.initialize(KeyGenParameterSpec.Builder(\"k\", 4).build())",
			[]string{"1 INFERRED ML-DSA 65 key_generation unknown", "2 INVENTORY ML-DSA 65 key_generation unknown"}},
		{"a method in pieces", "Cipher a = Cipher.getInstance(KeyProperties.KEY_ALGORITHM_RSA + \"/ECB/\" + KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1);\nCipher b = Cipher.getInstance(\"DESede/\" + KeyProperties.BLOCK_MODE_CBC + \"/PKCS5Padding\");",
			"val a = Cipher.getInstance(KeyProperties.KEY_ALGORITHM_RSA + \"/ECB/\" + KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)\nval b = Cipher.getInstance(\"DESede/\" + KeyProperties.BLOCK_MODE_CBC + \"/PKCS5Padding\")",
			[]string{"1 INFERRED RSA unknown at_risk", "2 INFERRED 3DES cbc unknown unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := func(list []string, before int) []string {
				for i, item := range list {
					line, rest, _ := strings.Cut(item, " ")
					number, _ := strconv.Atoi(line)
					list[i] = strconv.Itoa(number-before) + " " + rest
				}
				slices.Sort(list)
				return list
			}
			if got := lines(everything(t, "A.java", java(tc.java)), 2); !slices.Equal(got, tc.want) {
				t.Errorf("Java: got %q, want %q", got, tc.want)
			}
			if got := lines(everything(t, "A.kt", kotlin(tc.kotlin)), 6); !slices.Equal(got, tc.want) {
				t.Errorf("Kotlin: got %q, want %q\n%s", got, tc.want, kotlinAsJava(t.Context(), []byte(kotlin(tc.kotlin)), "A.kt"))
			}
		})
	}
}

// Fields, whose value any method can change.
func TestAndroidKeystoreFields(t *testing.T) {
	const start = "import android.security.keystore.*; import java.security.*; import java.security.spec.*;\nclass A { "
	const use = "\n  void use() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); }\n"
	const spec = "KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build();"
	for name, tc := range map[string]struct{ source, want string }{
		"one value":                           {spec + use + "}", "3 INFERRED RSA 1024 key_generation at_risk"},
		"one value, further down":             {use + spec + "}", "3 INFERRED RSA 1024 key_generation at_risk"},
		"in a block":                          {"KeyGenParameterSpec spec; { spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); }" + use + "}", "3 INFERRED RSA 1024 key_generation at_risk"},
		"the constructor":                     {spec + use + "  A(KeyGenParameterSpec s) { this.spec = s; } }", "3 INFERRED RSA key_generation at_risk"},
		"another method":                      {spec + use + "  void set() { spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"a builder that changes":              {"KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024);\n  void use() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); }\n  void set() { b.setKeySize(4096); } }", "3 INFERRED RSA key_generation at_risk"},
		"a loop over others":                  {spec + "\n  void use() throws Exception { for (KeyGenParameterSpec spec : all) { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); } } }", "3 INFERRED RSA key_generation at_risk"},
		"a handler that goes on":              {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096);\n try { check(); b.setKeySize(1024); } catch (Exception e) { log(e); }\n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "4 INFERRED RSA key_generation at_risk"},
		"a handler that leaves":               {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096);\n try { check(); b.setKeySize(1024); } catch (IOException e) { throw e; } catch (Exception e) { log(e); return; }\n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "4 INFERRED RSA 1024 key_generation at_risk"},
		"one of two values":                   {"void use() throws Exception { KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec != null ? other : spec); } }", "3 INFERRED RSA key_generation at_risk"},
		"a cast":                              {"void use() throws Exception { KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize((AlgorithmParameterSpec) spec); } }", "3 INFERRED RSA 1024 key_generation at_risk"},
		"a field of another object":           {"KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); } static void set(A a) { a.spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"a builder in another object":         {"KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } static void set(A a) { a.b.setKeySize(4096); } }", "3 INFERRED RSA key_generation at_risk"},
		"a harmless call on another object":   {"KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } static void set(A a) { a.b.setBlockModes(\"ECB\"); a.b.build(); } }", "3 INFERRED RSA 1024 key_generation at_risk"},
		"a builder that is cast for a call":   {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); \n harden((KeyGenParameterSpec.Builder) b); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "3 INFERRED RSA key_generation at_risk"},
		"a builder that another object keeps": {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); \n holder.b = b; holder.harden(); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "3 INFERRED RSA key_generation at_risk"},
		"a builder in a list":                 {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); \n KeyGenParameterSpec.Builder[] all = { b }; all[0].setKeySize(4096); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "3 INFERRED RSA key_generation at_risk"},
		"a method that runs in between":       {"KeyGenParameterSpec spec; void use() throws Exception { \n spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); swap(); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); } void swap() { spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"a class without a name":              {"Object o = new Object() { KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); \n void use() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); }\n void set() { spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }; }", "3 INFERRED RSA key_generation at_risk"},
		"a value of an enum":                  {"enum E { ONE { KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); \n void use() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); }\n void set() { spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }; } }", "3 INFERRED RSA key_generation at_risk"},
		"a field of a class above":            {"KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); \n class C extends D { void use() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); } }\n class D { KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"a size that is worked out":           {"void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(new KeyGenParameterSpec.Builder(\"k\", 4).setAlgorithmParameterSpec(new RSAKeyGenParameterSpec(1024 * k, e)).build()); } }", "3 INFERRED RSA key_generation at_risk"},
		"the next round of a loop":            {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); \n while (true) { try { g.initialize(b.build()); break; } catch (Exception e) { b.setKeySize(1024); } } } }", "2 INFERRED RSA key_generation at_risk"},
		"a lambda that runs later":            {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); \n Runnable r = () -> { g.initialize(b.build()); }; b.setKeySize(4096); r.run(); } }", "2 INFERRED RSA key_generation at_risk"},
		"a method that is not known":          {"void use() throws Exception { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024); \n b.setStrong(); KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(b.build()); } }", "3 INFERRED RSA key_generation at_risk"},
		"a method that returns it":            {"void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(make(\"a\")); } KeyGenParameterSpec make(String a) { KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(\"k\", 4); b.setKeySize(1024); return b.build(); } }", "3 INFERRED RSA 1024 key_generation at_risk"},
		"a method that returns one of two":    {"void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(make()); } KeyGenParameterSpec make() { if (old) return new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); return new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"two methods of one name":             {"void use() throws Exception { \n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(make()); } KeyGenParameterSpec make() { return new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(1024).build(); } KeyGenParameterSpec make(int a) { return new KeyGenParameterSpec.Builder(\"k\", 4).setKeySize(4096).build(); } }", "3 INFERRED RSA key_generation at_risk"},
		"a parameter":                         {spec + "\n  void use(KeyGenParameterSpec... spec) throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(spec); } }", "3 INFERRED RSA key_generation at_risk"},
	} {
		if got := everything(t, "A.java", start+tc.source); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// Only a use of the classes of Tink makes a key.
func TestTinkUses(t *testing.T) {
	for name, tc := range map[string]struct {
		source string
		want   []string
	}{
		"a comparison":       {"import com.google.crypto.tink.signature.*;\nclass A { boolean f(Object p) { return p.equals(PredefinedSignatureParameters.ECDSA_P256) || p == PredefinedSignatureParameters.ECDSA_P384; } }", nil},
		"a static import":    {"import static com.google.crypto.tink.signature.SignatureKeyTemplates.ECDSA_P256;\nimport static com.google.crypto.tink.KeyTemplates.get;\nclass A { Object a = make(ECDSA_P256);\n Object b = make(get(\"ED25519\")); }", []string{"3 INFERRED ECC P-256 256 key_generation at_risk", "4 INFERRED Ed25519 key_generation at_risk"}},
		"all of a class":     {"import static com.google.crypto.tink.signature.SignatureKeyTemplates.*;\nclass A { Object a = make(ECDSA_P256); }", []string{"2 INFERRED ECC P-256 256 key_generation at_risk"}},
		"the whole name":     {"class A { Object a = com.google.crypto.tink.KeyTemplates.get(\"ED25519\"); }", []string{"1 INFERRED Ed25519 key_generation at_risk"}},
		"a class of its own": {"import com.google.crypto.tink.*;\nclass KeyTemplates { static Object get(String a) { return a; } }\nclass A { Object a = KeyTemplates.get(\"ED25519\"); }", nil},
		"only a comment":     {"// We had com.google.crypto.tink before.\nclass A { Object a = VaultKeyManager.rsa2048PssTemplate(); Object b = KeyTemplates.get(\"ED25519\"); }", nil},
		"a list":             {"import com.google.crypto.tink.signature.*;\nclass A { Object a = Set.of(PredefinedSignatureParameters.ECDSA_P256, PredefinedSignatureParameters.ED25519);\n boolean b = Objects.equals(p, PredefinedSignatureParameters.ECDSA_P256) || a.contains(PredefinedSignatureParameters.ED25519); }", nil},
		"another package":    {"import com.google.crypto.tink.*;\nclass A { Object a = com.acme.KeyTemplates.get(\"ED25519\"); Object b = VaultKeyManager.rsa2048PssTemplate(); Object c = KeyScheme.ED25519; }", nil},
		"its own names":      {"import static com.google.crypto.tink.signature.SignatureKeyTemplates.*;\nclass A { enum Kind { ECDSA_P384, ED25519 }\n String ECDSA_P521 = \"x\"; Object a = make(ECDSA_P256); Object b = make(ECDSA_P521); }", []string{"3 INFERRED ECC P-256 256 key_generation at_risk"}},
		"from elsewhere":     {"import com.google.crypto.tink.Aead;\nimport org.example.KeyTemplates;\nclass A { Object a = KeyTemplates.get(\"ED25519\"); }", nil},
	} {
		got := slices.DeleteFunc(everything(t, "A.java", tc.source), func(item string) bool { return strings.Contains(item, " NAMED ") })
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestTink(t *testing.T) {
	const tink = "import com.google.crypto.tink.*; import com.google.crypto.tink.aead.*; import com.google.crypto.tink.signature.*; import com.google.crypto.tink.hybrid.*; import com.google.crypto.tink.jwt.*;\n"
	for _, tc := range []struct {
		name, value string
		want        []string
	}{
		{"AES", "KeyTemplates.get(\"AES256_GCM\")", []string{"INVENTORY AES 256 gcm encryption unknown"}},
		{"AES in counter mode", "KeyTemplates.get(\"AES128_CTR_HMAC_SHA256\")", []string{"INVENTORY AES 128 ctr encryption unknown"}},
		{"AES with a long nonce", "PredefinedAeadParameters.XAES_256_GCM_192_BIT_NONCE", []string{"INVENTORY AES 256 gcm encryption unknown"}},
		{"AES with salt", "PredefinedAeadParameters.X_AES_GCM_8_BYTE_SALT_NO_PREFIX", []string{"INVENTORY AES 256 gcm encryption unknown"}},
		{"AES GCM SIV", "KeyTemplates.get(\"AES256_GCM_SIV\")", []string{"INVENTORY AES 256 encryption unknown"}},
		{"a token", "KeyTemplates.get(\"JWT_ES512_RAW\")", []string{"INFERRED ECC P-521 521 key_generation at_risk"}},
		{"a token with RSA", "KeyTemplates.get(\"JWT_PS256_3072_F4\")", []string{"INFERRED RSA 3072 key_generation at_risk"}},
		{"a token with RSA by a method", "JwtRsaSsaPkcs1SignKeyManager.jwtRs256_2048_F4_Template()", []string{"INFERRED RSA 2048 key_generation at_risk"}},
		{"a token with HMAC", "JwtHmacKeyManager.hs256Template()", []string{"INVENTORY HMAC-SHA-256 mac unknown"}},
		{"a key derivation", "PrfKeyTemplates.HKDF_SHA256", []string{"INVENTORY HKDF key_derivation unknown"}},
		{"RSA by a call", "SignatureKeyTemplates.createRsaSsaPkcs1KeyTemplate(HashType.SHA256, 2048, b, c)", []string{"INFERRED RSA 2048 key_generation at_risk"}},
		{"RSA by a call with a name", "SignatureKeyTemplates.createRsaSsaPkcs1KeyTemplate(a, SIZE, b, c)", []string{"INFERRED RSA key_generation at_risk"}},
		{"ECDSA by a call", "SignatureKeyTemplates.createEcdsaKeyTemplate(HashType.SHA256, EllipticCurveType.NIST_P384, a, b)", []string{"INFERRED ECC P-384 384 key_generation at_risk"}},
		{"AES by a call", "AeadKeyTemplates.createAesGcmKeyTemplate(16)", []string{"INVENTORY AES 128 gcm encryption unknown"}},
		{"ML-DSA 44", "KeyTemplates.get(\"ML_DSA_44\")", []string{"INFERRED ML-DSA 44 key_generation unknown"}},
		{"CMAC with its size", "KeyTemplates.get(\"AES256_CMAC\")", []string{"INVENTORY CMAC mac unknown"}},
		{"AES by a method", "AesGcmKeyManager.aes256GcmTemplate()", []string{"INVENTORY AES 256 gcm encryption unknown"}},
		{"AES for names", "KeyTemplates.get(\"AES256_SIV\")", []string{"INVENTORY AES 256 encryption unknown"}},
		{"ChaCha20", "KeyTemplates.get(\"CHACHA20_POLY1305\")", []string{"INVENTORY ChaCha20-Poly1305 encryption unknown"}},
		{"ECDSA", "KeyTemplates.get(\"ECDSA_P256\")", []string{"INFERRED ECC P-256 256 key_generation at_risk"}},
		{"ECDSA by a constant", "SignatureKeyTemplates.ECDSA_P384", []string{"INFERRED ECC P-384 384 key_generation at_risk"}},
		{"ECDSA by a method", "EcdsaSignKeyManager.rawEcdsaP256Template()", []string{"INFERRED ECC P-256 256 key_generation at_risk"}},
		{"Ed25519", "Ed25519PrivateKeyManager.ed25519Template()", []string{"INFERRED Ed25519 key_generation at_risk"}},
		{"RSA", "KeyTemplates.get(\"RSA_SSA_PSS_3072_SHA256_F4\")", []string{"INFERRED RSA 3072 key_generation at_risk"}},
		{"RSA by a method", "RsaSsaPkcs1SignKeyManager.rsa4096SsaPkcs1Sha512F4Template()", []string{"INFERRED RSA 4096 key_generation at_risk"}},
		{"ECIES", "HybridKeyTemplates.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM", []string{"INFERRED ECC P-256 256 key_generation at_risk"}},
		{"ECIES, compressed", "KeyTemplates.get(\"ECIES_P256_COMPRESSED_HKDF_HMAC_SHA256_AES128_GCM\")", []string{"INFERRED ECC P-256 256 key_generation at_risk"}},
		{"HPKE", "KeyTemplates.get(\"DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM\")", []string{"INFERRED X25519 key_generation at_risk"}},
		{"HPKE with a curve", "PredefinedHybridParameters.HPKE_P256_HKDF_SHA256_AES_128_GCM", []string{"INFERRED ECC P-256 256 key_generation at_risk"}},
		{"HPKE with X-Wing", "PredefinedHybridParameters.HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305", []string{"INFERRED ML-KEM 768 key_generation unknown"}},
		{"ML-DSA", "PredefinedSignatureParameters.ML_DSA_65", []string{"INFERRED ML-DSA 65 key_generation unknown"}},
		{"SLH-DSA", "PredefinedSignatureParameters.SLH_DSA_SHA2_128S_NO_PREFIX", []string{"INFERRED SLH-DSA SHA2-128s key_generation unknown"}},
		{"HMAC", "MacKeyTemplates.HMAC_SHA256_128BITTAG", []string{"INVENTORY HMAC-SHA-256 mac unknown"}},
		{"CMAC", "PredefinedMacParameters.AES_CMAC", []string{"INVENTORY CMAC mac unknown"}},
		{"a name of its own", "KeyTemplates.get(\"DES_KEYS\")", nil},
		{"open", "KeyTemplates.get(name)", nil},
		{"another class", "other.Templates.ECDSA_P256()", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			java := "class A { static final Object a = 1;\n\n  void f() throws Exception { KeysetHandle h = KeysetHandle.generateNew(" + tc.value + "); }\n}\n"
			kotlin := "class A {\n  fun f() { val h = KeysetHandle.generateNew(" + tc.value + ") }\n}\n"
			var want []string
			for _, item := range tc.want {
				want = append(want, "4 "+item)
			}
			named := func(list []string) []string { // Names alone, which another reader finds.
				return slices.DeleteFunc(list, func(item string) bool { return strings.Contains(item, " NAMED ") })
			}
			if got := named(everything(t, "A.java", tink+java)); !slices.Equal(got, want) {
				t.Errorf("Java: got %q, want %q", got, want)
			}
			for i := range want {
				want[i] = "7" + want[i][1:]
			}
			if got := named(everything(t, "A.kt", strings.ReplaceAll(tink, "; ", "\n")+kotlin)); !slices.Equal(got, want) {
				t.Errorf("Kotlin: got %q, want %q", got, want)
			}
		})
	}
}

func TestAndroidLibraries(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         []string
	}{
		{"stored settings", "import androidx.security.crypto.*\nfun f(c: Context) = EncryptedSharedPreferences.create(c, \"a\",\n  MasterKey.Builder(c).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),\n  EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,\n  EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)\n",
			[]string{"2 INVENTORY AES 256 encryption unknown", "3 INVENTORY AES 256 gcm encryption unknown", "4 INVENTORY AES 256 encryption unknown", "5 INVENTORY AES 256 gcm encryption unknown"}},
		{"a stored file", "import androidx.security.crypto.EncryptedFile\nval f = EncryptedFile.Builder(file, c, name, EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build()\n",
			[]string{"2 INVENTORY AES 256 encryption unknown", "2 INVENTORY AES 256 gcm encryption unknown"}},
		{"OkHttp", "import okhttp3.*\nval s = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)\n  .tlsVersions(TlsVersion.TLS_1_1, TlsVersion.TLS_1_2)\n  .cipherSuites(CipherSuite.TLS_RSA_WITH_RC4_128_MD5)\n  .build()\n",
			[]string{"3 CONFIGURED TLS protocol_configuration at_risk", "3 CONFIGURED legacy TLS protocol_configuration at_risk", "4 CONFIGURED MD5 protocol_configuration at_risk", "4 CONFIGURED RC4 protocol_configuration at_risk", "4 CONFIGURED RSA key_establishment at_risk"}},
		{"Conscrypt", "import org.conscrypt.Conscrypt\nimport javax.net.ssl.SSLContext\nval c = SSLContext.getInstance(\"TLSv1.1\", Conscrypt.newProvider())\n", []string{"3 CONFIGURED legacy TLS protocol_configuration at_risk"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := everything(t, "A.kt", tc.source); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
