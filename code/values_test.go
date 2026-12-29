// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

type valueCase struct{ name, language, source, want string }

// In each source, use(NAME) is the place that may get the value. want is what
// stands there afterwards.
func checkValues(t *testing.T, cases []valueCase) {
	t.Helper()
	for _, one := range cases {
		hint := map[string]string{"python": "# crypto\n", "php": ""}[one.language]
		if hint == "" && one.language != "php" {
			hint = "// crypto\n"
		}
		source := hint + one.source
		if one.language == "php" {
			source = "<?php // crypto\n" + one.source
		}
		got := string(withValues(context.Background(), []byte(source), one.language))
		if strings.Count(got, "\n") != strings.Count(source, "\n") {
			t.Errorf("%s, %s: the lines are not the same: %q", one.language, one.name, got)
		}
		if one.want == "" {
			if got != source {
				t.Errorf("%s, %s: it is changed to %q", one.language, one.name, got)
			}
		} else if !strings.Contains(got, one.want) {
			t.Errorf("%s, %s: %q does not have %q", one.language, one.name, got, one.want)
		}
	}
}

func TestValuesArePut(t *testing.T) {
	checkValues(t, []valueCase{
		{"a constant", "go", "package a\nconst bits = 1024\nfunc f() { use(bits) }", "use(1024)"},
		{"a constant below", "go", "package a\nfunc f() { use(bits) }\nconst bits = 1024", "use(1024)"},
		{"a group", "go", "package a\nconst (\n\tname = \"x\"\n\tbits int = 0x400\n)\nfunc f() { use(name, bits) }", "use(name, 1024)"},
		{"a variable", "go", "package a\nfunc f() { bits := 2_048\n if x { use(r, bits) } }", "use(r, 2048)"},
		{"a curve", "go", "package a\nvar curve = elliptic.P384()\nfunc f() { use(curve) }", "use(elliptic.P384)"},
		{"a list", "go", "package a\nvar suites = []uint16{\n\ttls.TLS_RSA_WITH_RC4_128_SHA, // old\n\ttls.TLS_AES_128_GCM_SHA256,\n}\nvar c = tls.Config{CipherSuites: suites}", "CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_AES_128_GCM_SHA256}"},
		{"a return", "go", "package a\nconst bits = 1024\nfunc f() int { return bits }", "return 1024"},
		{"a named argument", "python", "KEY_SIZE = 1024\ndef f():\n    return use(65537, key_size=KEY_SIZE)\n", "key_size=1024)"},
		{"an argument of the same name", "python", "key_size = 1024\nuse(key_size=key_size)\n", "use(key_size=1024)"},
		{"a type", "python", "from typing import Final\nBITS: Final[int] = 1024\nuse(BITS)\n", "use(1024)"},
		{"in a class", "python", "class A:\n    BITS = 1024\n    def f(self):\n        return use(self.BITS, A.BITS)\n", "use(1024, 1024)"},
		{"of an object", "python", "class A:\n    def __init__(self):\n        self.alg = 'md5'\n    def f(self):\n        return use(self.alg)\n", "use('md5')"},
		{"in a function", "python", "def f():\n    alg = \"sha1\"\n    if x:\n        use(alg)\n", "use(\"sha1\")"},
		{"a tuple", "python", "NAMES = (\n    'TLSv1',  # old\n    'TLSv1.1',\n)\nuse(NAMES)\n", "use(['TLSv1', 'TLSv1.1'])"},
		{"a curve", "python", "CURVE = ec.SECP384R1()\nuse(CURVE)\n", "use(ec.SECP384R1)"},
		{"a constant", "javascript", "const BITS = 1024\nuse({ modulusLength: BITS, a: 1 })", "modulusLength: 1024,"},
		{"a short entry", "javascript", "const modulusLength = 1024;\nuse('rsa', { modulusLength });", "{ modulusLength: 1024 }"},
		{"a short entry in the middle", "javascript", "const modulusLength = 1024;\nconst o = { a, modulusLength, b };", "{ a, modulusLength: 1024, b }"},
		{"a list", "javascript", "export const names = ['RS256', 'ES256'];\nuse(names);", "use(['RS256', 'ES256'])"},
		{"without signs at the end", "javascript", "const alg = 'md5'\nconst b = 2\nuse(alg)\n", "use('md5')"},
		{"in a class", "typescript", "class A {\n  private static readonly ALG: string = 'md5';\n  private readonly bits = 1024;\n  f() { use(A.ALG, this.bits); }\n}", "use('md5', 1024)"},
		{"with a type", "typescript", "const alg: string = 'md5';\nfunction f(): void { use(alg); }", "use('md5')"},
		{"as a default", "typescript", "const BITS = 1024;\nfunction f(size = BITS) { return size; }", "size = 1024)"},
		{"a constant", "java", "class A {\n  private static final int BITS = 1024;\n  void f() { use(BITS); use(A.BITS); }\n}", "use(1024); use(1024)"},
		{"below", "java", "class A {\n  void f() { use(ALG); }\n  static final String ALG = \"MD5\";\n}", "use(\"MD5\")"},
		{"a list", "java", "class A {\n  static final String[] OLD = {\"TLSv1\", \"TLSv1.1\"};\n  void f() { use(OLD); }\n}", "use(new String[] {\"TLSv1\", \"TLSv1.1\"})"},
		{"a list after new", "java", "class A {\n  private String[] old = new String[] { \"TLSv1\" };\n  void f() { use(this.old); }\n}", "use(new String[] {\"TLSv1\"})"},
		{"a constant", "csharp", "class A {\n  private const int KeyBits = 1024;\n  void F() { use(KeyBits); }\n}", "use(1024)"},
		{"of another class", "csharp", "static class Sizes { public const int Bits = 1024; }\nclass A { void F() { use(Sizes.Bits); } }", "use(1024)"},
		{"a variable", "csharp", "class A {\n  void F() { var name = HashAlgorithmName.MD5; use(d, name, p); }\n}", "use(d, HashAlgorithmName.MD5, p)"},
		{"flags", "csharp", "class A {\n  const SslProtocols Old = SslProtocols.Tls;\n  void F() { h.P = SslProtocols.Tls12 | Old; }\n}", "| SslProtocols.Tls;"},
		{"a constant", "rust", "const BITS: usize = 1024;\nfn f() { use_it(&mut rng, BITS); }", "&mut rng, 1024)"},
		{"in an impl", "rust", "struct K;\nimpl K {\n  const BITS: u32 = 1024;\n  fn f() { use_it(Self::BITS); }\n}", "use_it(1024)"},
		{"a method", "rust", "static ALG: &dyn X = &signature::RSA_PKCS1_SHA1;\nfn f() { use_it(ALG); }", "use_it(signature::RSA_PKCS1_SHA1)"},
		{"a variable", "rust", "fn f() { let bits = 1024; use_it(rng, bits) }", "use_it(rng, 1024)"},
		{"defined", "c", "#define BITS 1024 /* old */\nvoid f() { use(BITS); }", "use(1024)"},
		{"defined in brackets", "c", "#ifndef BITS\n#  define BITS (1024)\n#endif\nvoid f() { use(BITS); }", "use(1024)"},
		{"a text", "c", "#define SUITES \"RC4-SHA\"\r\nvoid f() { use(ctx, SUITES); }\r\n", "use(ctx, \"RC4-SHA\")"},
		{"a function of OpenSSL", "c", "void f() { const EVP_MD *md = EVP_sha1(); use(md, 0); }", "use(EVP_sha1, 0)"},
		{"constexpr", "c", "constexpr int kBits = 1024;\nvoid f() { use(kBits); }", "use(1024)"},
		{"in a class", "c", "class K { static constexpr int kBits = 1024; };\nvoid f() { use(K::kBits); }", "use(1024)"},
		{"a constant", "php", "const BITS = 1024;\nuse_it(BITS);", "use_it(1024)"},
		{"defined", "php", "define('ALG', 'md5');\nuse_it(ALG);", "use_it('md5')"},
		{"in a class", "php", "class A { private const ALG = 'md5';\n function f() { use_it(self::ALG, static::ALG, A::ALG); } }", "use_it('md5', 'md5', 'md5')"},
		{"a variable", "php", "function f($d) { $alg = 'md5'; return use_it($alg, $d); }", "use_it('md5', $d)"},
		{"in a list", "php", "const BITS = 1024;\nuse_it(['private_key_bits' => BITS]);", "=> 1024]"},
	})
}

func TestValuesStay(t *testing.T) {
	checkValues(t, []valueCase{
		{"a parameter", "go", "package a\nconst bits = 1024\nfunc f(bits int) { use(bits) }", ""},
		{"a second value", "go", "package a\nfunc f() { bits := 1024\n if x { bits = 2048 }\n use(bits) }", ""},
		{"counted up", "go", "package a\nvar bits = 1024\nfunc f() { bits++; use(bits) }", ""},
		{"added to", "go", "package a\nvar bits = 1024\nfunc f() { bits += 8; use(bits) }", ""},
		{"its address", "go", "package a\nvar bits = 1024\nfunc f() { flag.IntVar(&bits, \"b\", 1, \"\"); use(bits) }", ""},
		{"another function", "go", "package a\nfunc f() { bits := 1024; _ = bits }\nfunc g() { use(bits) }", "func g() { use(bits) }"},
		{"a loop", "go", "package a\nconst bits = 1024\nfunc f() { for _, bits := range list { use(bits) } }", ""},
		{"a field", "go", "package a\nconst bits = 1024\nfunc f() { use(k.bits, T{bits: 1}) }", ""},
		{"a calculation", "go", "package a\nconst bits = 1024\nfunc f() { use(bits / 8) }", ""},
		{"a call with a value", "go", "package a\nvar h = sha1.New(x)\nfunc f() { use(h) }", ""},
		{"two results", "go", "package a\nfunc f() { bits, err := size(); use(bits, err) }\nconst bits = 1024", ""},
		{"a name that is reported where it stands", "go", "package a\nconst hybrid = tls.X25519MLKEM768\nfunc f() { use(hybrid) }", ""},
		{"nothing of interest", "go", "package a\nconst port, name = 443, \"abc\"\nfunc f() { use(port, name) }", ""},

		{"a parameter", "python", "bits = 1024\ndef f(bits):\n    use(bits)\n", ""},
		{"a parameter with a default", "python", "bits = 1024\ndef f(a, bits=2048):\n    use(bits)\n", ""},
		{"a parameter with a type", "python", "bits = 1024\ndef f(a, bits: int):\n    use(bits)\n", ""},
		{"a parameter of a lambda", "python", "bits = 1024\nf = lambda a, bits: use(bits)\n", ""},
		{"a second value", "python", "bits = 1024\nif new:\n    bits = 3072\nuse(bits)\n", ""},
		{"a second value that is no number", "python", "bits = 1024\nbits = int(environ['BITS'])\nuse(bits)\n", ""},
		{"a pair", "python", "bits = 1024\nbits, other = load()\nuse(bits)\n", ""},
		{"a pair in brackets", "python", "bits = 1024\n(other, bits) = load()\nuse(bits)\n", ""},
		{"a loop", "python", "bits = 1024\nfor bits in sizes:\n    use(bits)\n", ""},
		{"a loop of pairs", "python", "bits = 1024\nfor a, bits in sizes:\n    use(bits)\n", ""},
		{"with", "python", "alg = 'md5'\nwith x() as alg:\n    use(alg)\n", ""},
		{"an import", "python", "alg = 'md5'\nfrom settings import alg\nuse(alg)\n", ""},
		{"a walrus", "python", "bits = 1024\nif (bits := load()):\n    use(bits)\n", ""},
		{"added to", "python", "bits = 1024\nbits *= 2\nuse(bits)\n", ""},
		{"another function", "python", "def f():\n    alg = 'md5'\ndef g():\n    use(alg)\n", ""},
		{"a class without its name", "python", "class A:\n    alg = 'md5'\ndef g():\n    use(alg)\n", ""},
		{"an object that changes", "python", "class A:\n    alg = 'md5'\n    def f(self, alg):\n        self.alg = alg\n    def g(self):\n        use(self.alg)\n", ""},
		{"another object", "python", "class A:\n    alg = 'md5'\n    def g(self, other):\n        use(other.alg)\n", ""},
		{"a field without its object", "python", "class A:\n    alg = 'md5'\n    def f(self):\n        use(alg)\n", ""},
		{"used before", "python", "def f():\n    use(alg)\n    alg = 'md5'\n", ""},
		{"another name", "python", "ALG = SHA1\nuse(ALG)\n", ""},
		{"a condition", "python", "bits = 1024 if old else 2048\nuse(bits)\n", ""},
		{"a method on it", "python", "alg = 'MD5'\nuse(alg.lower())\n", ""},
		{"a format", "python", "alg = f'sha{x}'\nuse(alg)\n", ""},
		{"a call", "python", "h = hashlib.sha1(x)\nuse(h)\n", ""},

		{"a parameter", "javascript", "const bits = 1024;\nfunction f(bits) { use(bits); }", ""},
		{"a parameter of an arrow", "javascript", "const bits = 1024;\nconst f = (a, bits) => use(bits);", ""},
		{"one parameter of an arrow", "javascript", "const bits = 1024;\nconst f = bits => use(bits);", ""},
		{"a parameter with a default", "javascript", "const bits = 1024;\nfunction f(a, bits = 2048) { use(bits); }", ""},
		{"a parameter of a method", "javascript", "const bits = 1024;\nclass A { make(bits) { use(bits); } }", ""},
		{"taken apart", "javascript", "const bits = 1024;\nfunction f({ bits }) { use(bits); }", ""},
		{"taken apart in a statement", "javascript", "const alg = 'md5';\nfunction f(o) { const { alg } = o; use(alg); }", ""},
		{"a second value", "javascript", "let bits = 1024;\nif (x) bits = 2048;\nuse(bits);", ""},
		{"declared twice", "javascript", "function f() { const bits = 1024; }\nfunction g() { const bits = size(); use(bits); }", ""},
		{"another function", "javascript", "function f() { const bits = 1024; }\nfunction g() { use(bits); }", ""},
		{"a loop", "javascript", "const alg = 'md5';\nfor (const alg of list) use(alg);", ""},
		{"a catch", "javascript", "const alg = 'md5';\ntry { } catch (alg) { use(alg); }", ""},
		{"an entry of its own", "javascript", "const bits = 1024;\nuse({ bits: size });", ""},
		{"a field without its object", "typescript", "class A {\n  static readonly ALG = 'md5';\n  f() { use(ALG); }\n}", ""},
		{"an export", "javascript", "const alg = 'md5';\nexport { alg };", ""},
		{"a template", "javascript", "const alg = `sha${x}`;\nuse(alg);", ""},
		{"a parameter with a type", "typescript", "const alg = 'md5';\nfunction f(alg: string): void { use(alg); }", ""},
		{"a choice", "typescript", "const alg = 'md5' + x;\nuse(alg);", ""},

		{"a parameter", "java", "class A {\n  static final int bits = 1024;\n  void f(int bits) { use(bits); }\n}", ""},
		{"a second value", "java", "class A {\n  void f() { int bits = 1024; if (x) bits = 2048; use(bits); }\n}", ""},
		{"set in the constructor", "java", "class A {\n  private int bits = 1024;\n  A(int b) { this.bits = b; }\n  void f() { use(bits); }\n}", ""},
		{"open to others", "java", "class A {\n  public int bits = 1024;\n  void f() { use(bits); }\n}", ""},
		{"open to its package", "java", "class A {\n  static int bits = 1024;\n  void f() { use(bits); }\n}", ""},
		{"another method", "java", "class A {\n  void f() { String alg = \"MD5\"; }\n  void g() { use(alg); }\n}", ""},
		{"a lambda", "java", "class A {\n  static final int bits = 1024;\n  void f() { list.forEach(bits -> use(bits)); list.map((a, bits) -> use(bits)); }\n}", ""},
		{"another class", "java", "class A {\n  static final int BITS = 1024;\n  void f() { use(Other.BITS); }\n}", ""},
		{"a list that is not plain", "java", "class A {\n  static final String[] P = {\"TLSv1\", more()};\n  void f() { use(P); }\n}", ""},
		{"a property", "csharp", "class A {\n  public int Bits { get; set; } = 1024;\n  void F() { use(Bits); }\n}", ""},
		{"an entry of a new object", "csharp", "class A {\n  void F() { var o = new Options { Bits = 1024 }; use(Bits); }\n}", ""},
		{"out", "csharp", "class A {\n  int bits = 1024;\n  void F() { int.TryParse(x, out bits); use(bits); }\n}", ""},
		{"a loop", "csharp", "class A {\n  const string alg = \"MD5\";\n  void F() { foreach (var alg in list) use(alg); }\n}", ""},
		{"mut", "rust", "fn f() { let mut bits = 1024; use_it(bits) }", ""},
		{"a closure", "rust", "const X: u8 = 1;\nfn f() { let bits = 1024; list.map(|bits| use_it(bits)); }", ""},
		{"a parameter", "rust", "fn g() { let bits = 1024; }\nfn f(bits: usize) { use_it(bits) }", ""},
		{"a pattern", "rust", "fn f() { let bits = 1024; if let Some(bits) = x { use_it(bits) } }", ""},
		{"two definitions", "c", "#ifdef OLD\n#define BITS 1024\n#else\n#define BITS 3072\n#endif\nvoid f() { use(BITS); }", ""},
		{"a number that is no size", "c", "#define PORT 443\nvoid f() { use(PORT); }", ""},
		{"a definition with more", "c", "#define BITS 1024 * 2\nvoid f() { use(BITS); }", ""},
		{"a definition with arguments", "c", "#define ALG(x) \"MD5\"\nvoid f() { use(ALG); }", ""},
		{"a parameter", "c", "static const int bits = 1024;\nvoid f(int bits) { use(bits); }", ""},
		{"a pointer", "c", "static const int bits = 1024;\nvoid f(int *bits) { use(bits); }", ""},
		{"a second value", "c", "void f() { int bits = 1024; if (x) bits = 2048; use(bits); }", ""},
		{"a member", "c", "static const int bits = 1024;\nvoid f() { use(key->bits, key.bits); }", ""},
		{"its address", "c", "void f() { int bits = 1024; read(&bits); use(bits); }", ""},
		{"a parameter", "php", "$alg = 'md5';\nfunction f($alg) { use_it($alg); }", ""},
		{"a second value", "php", "function f() { $alg = 'md5'; if ($x) { $alg = 'sha256'; } use_it($alg); }", ""},
		{"a loop", "php", "$alg = 'md5';\nforeach ($list as $alg) { use_it($alg); }", ""},
		{"a list", "php", "$alg = 'md5';\n[$a, $alg] = load();\nuse_it($alg);", ""},
		{"a text with a name in it", "php", "$alg = \"sha$bits\";\nuse_it($alg);", ""},
		{"defined twice", "php", "define('ALG', 'md5');\nif ($x) { define('ALG', 'sha1'); }\nuse_it(ALG);", ""},
		{"by reference", "php", "$alg = 'md5';\nread_it(&$alg);\nuse_it($alg);", ""},
	})
}

// Many constants and many uses take a time that grows with the file, and the
// file does not grow without an end.
func TestValuesStayQuick(t *testing.T) {
	long := "'" + strings.Repeat("RC4-SHA:", 200) + "RC4-SHA'"
	for language, source := range map[string]string{
		"python":     "# ssl\nNAMES = " + long + "\n" + strings.Repeat("use(NAMES)\n", 50000),
		"javascript": "// ssl\nconst NAMES = " + long + ";\n" + strings.Repeat("use(NAMES);\n", 50000),
		"java":       "// ssl\nclass A { " + strings.Repeat("static final int B = 1024; void f() { use(B); }\n", 20000) + "}",
		"c":          "// ssl\n" + strings.Repeat("#define B 1024\n", 40000),
		"php":        "<?php // ssl\n" + strings.Repeat("$a = ['md5', ", 40000),
		"typescript": "// ssl\n" + strings.Repeat("const a = {", 100000) + strings.Repeat("(", 100000),
		"rust":       "// ssl\n" + strings.Repeat("let a: [", 100000),
	} {
		start := time.Now()
		got := withValues(context.Background(), []byte(source), language)
		if took := time.Since(start); took > timeFactor*5*time.Second {
			t.Errorf("%s takes %s", language, took)
		}
		if len(got) > len(source)+valueGrowth+len(long) {
			t.Errorf("%s grows from %d to %d", language, len(source), len(got))
		}
		if bytes.Count(got, []byte("\n")) != strings.Count(source, "\n") {
			t.Errorf("%s has other lines", language)
		}
	}
}
