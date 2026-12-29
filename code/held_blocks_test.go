// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
	"time"
)

// Statements without a block, and blocks that can stop halfway.
func TestValuesInShortStatements(t *testing.T) {
	java := func(name, body string, want ...string) boundCase {
		return boundCase{name, "import java.security.*;\nclass A {\nprivate KeyPairGenerator f;\nvoid m() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(4096);\n" + body + "\n} }\n", append([]string{"5 RSA 4096 key_generation at_risk"}, want...)}
	}
	const ec, weak = "g = KeyPairGenerator.getInstance(\"EC\");", "g.initialize(1024);"
	checkBound(t, "A.java", []boundCase{
		java("each case with an arrow", "switch (x) {\ncase 1 -> "+ec+"\ndefault -> "+ec+"\n}\ng.genKeyPair();", "7 ECC key_generation at_risk", "8 ECC key_generation at_risk", "10 ECC key_generation at_risk"),
		java("a lambda", "Runnable r = () -> "+weak+"\ng.genKeyPair();", "6 RSA 1024 key_generation at_risk", "7 RSA key_generation at_risk"),
		java("a lambda in a case", "switch (x) {\ncase 1 -> run(() -> "+strings.TrimSuffix(weak, ";")+");\ndefault -> g.genKeyPair();\n}", "7 RSA 1024 key_generation at_risk", "8 RSA 4096 key_generation at_risk"),
		java("two methods, then a size", "if (x) {\n"+ec+"\n}\ng.initialize(2048);\ng.genKeyPair();", "7 ECC key_generation at_risk", "10 RSA key_generation at_risk"),
		java("a handler that goes on", "try { work();\n"+weak+"\n} catch (Exception e) { log(e); }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("a handler that throws", "try { work();\n"+weak+"\n} catch (Exception e) { log(e); throw new Error(e); }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk"),
		java("inside a handler that throws", "try { work();\n"+weak+"\n} catch (Exception e) {\ng.genKeyPair(); throw e; }", "7 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("a long handler that throws", "try { work();\n"+weak+"\n} catch (Exception e) {\n"+strings.Repeat("log(e, 1, 2, 3); if (x) { log(e); }", 100)+"throw new Error(e) { int code; };\n}\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "11 RSA 1024 key_generation at_risk"),
		java("a handler that returns only sometimes", "try { work();\n"+weak+"\n} catch (Exception e) { log(e); if (x) { return; } }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("a value in a handler that throws", "try { work();\n"+weak+"\n} catch (Exception e) {\ng.initialize(2048); throw e;\n}\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA 2048 key_generation at_risk", "11 RSA 1024 key_generation at_risk"),
		java("two methods and then two sizes", "if (x) {\n"+ec+"\n}\nif (y) {\ng = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(4096);\n}\ng.initialize(2048);\ng.genKeyPair();", "7 ECC key_generation at_risk", "10 RSA 4096 key_generation at_risk", "13 RSA key_generation at_risk"),
		java("two handlers, one goes on", "try { work();\n"+weak+"\n} catch (Exception e) { return; } catch (Error e) { }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("a handler with the same value", "try { work();\n"+weak+"\n} catch (Exception e) {\n"+weak+"\n}\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk", "11 RSA 1024 key_generation at_risk"),
		java("a handler with another value", "try { work();\n"+weak+"\n} catch (Exception e) {\ng.initialize(2048);\n}\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA 2048 key_generation at_risk", "11 RSA key_generation at_risk"),
		java("a handler that stops a case", "switch (x) { case 1:\ntry { work();\n"+weak+"\n} catch (Exception e) { break; }\nbreak;\ndefault: "+weak+"\n}\ng.genKeyPair();", "8 RSA 1024 key_generation at_risk", "11 RSA 1024 key_generation at_risk", "13 RSA key_generation at_risk"),
		java("branches without a block that all give the same", "if (x) "+weak+"\nelse if (y) "+weak+"\nelse "+weak+"\ng.genKeyPair();", "6 RSA 1024 key_generation at_risk", "7 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk"),
		java("a first branch without a block", "if (x) log();\nelse if (y) { "+weak+" }\nelse { "+weak+" }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("a first branch and another one without a block", "if (x) log();\nelse if (y(1) && z) "+weak+"\nelse "+weak+"\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "9 RSA key_generation at_risk"),
		java("branches that all give the same", "if (x) { "+weak+" }\nelse if (y) { "+weak+" }\nelse { "+weak+" }\ng.genKeyPair();", "6 RSA 1024 key_generation at_risk", "7 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk"),
		java("a try without a handler", "try { work();\n"+weak+"\n} finally { log(); }\ng.genKeyPair();", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk"),
		java("a value for this.f", "this.f = KeyPairGenerator.getInstance(\"EC\");\nthis.f.initialize(256);\nf.genKeyPair();", "6 ECC 256 key_generation at_risk", "8 ECC 256 key_generation at_risk"),
	})
	checkBound(t, "A.java", []boundCase{
		{"the first size in a try", "import java.security.*;\nclass A { void m() {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ntry {\ng.initialize(1024);\n} catch (Exception e) { log(e); }\ng.genKeyPair();\n} }\n",
			[]string{"3 RSA key_generation at_risk", "5 RSA 1024 key_generation at_risk", "7 RSA key_generation at_risk"}},
		{"the first size in a try that throws", "import java.security.*;\nclass A { void m() {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ntry {\ng.initialize(1024);\n} catch (Exception e) { throw e; }\ng.genKeyPair();\n} }\n",
			[]string{"3 RSA 1024 key_generation at_risk", "7 RSA 1024 key_generation at_risk"}},
		{"a field with two values", "import java.security.*;\nclass A {\nprivate Signature s = Signature.getInstance(\"SHA256withRSA\");\nvoid m() throws Exception {\nthis.s = Signature.getInstance(\"SHA256withECDSA\");\nthis.s.update(d);\ns.update(d);\n} }\n",
			[]string{"3 RSA signature at_risk", "5 ECC signature at_risk", "6 ECC signature at_risk", "7 ECC signature at_risk"}},
	})
	checkBound(t, "a.cs", []boundCase{
		{"a method in one expression", "using System.Security.Cryptography;\nclass A {\nprivate RSA k = RSA.Create(1024);\nvoid Set() => k = RSA.Create(4096);\nbyte[] F(byte[] d) { return k.SignData(d, h, p); }\n}\n",
			[]string{"3 RSA 1024 key_generation at_risk", "4 RSA 4096 key_generation at_risk", "5 RSA signature at_risk"}},
		{"a local name like the field", "using System.Security.Cryptography;\nclass A {\nprivate AsymmetricAlgorithm key;\nvoid F() {\nvar key = RSA.Create(1024);\nthis.key.SignData(d, h, p);\nkey.SignData(d, h, p);\n} }\n",
			[]string{"5 RSA 1024 key_generation at_risk", "7 RSA 1024 signature at_risk"}},
		{"a value for the field beside a local name", "using System.Security.Cryptography;\nclass A {\nvoid F() {\nvar key = RSA.Create(4096);\nthis.key = RSA.Create(1024);\nkey.SignData(d, h, p);\n} }\n",
			[]string{"4 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA 4096 signature at_risk"}},
		{"two names in one declaration, then parameters", "using System.Security.Cryptography;\nclass A {\nvoid F() { RSA a, b; }\nbyte[] G(RSA key, byte[] d) { return key.SignData(d, h, p); }\nbyte[] H(byte[] d, ECDsa key) { return key.SignData(d, h, p); }\n}\n",
			[]string{"4 RSA signature at_risk", "5 ECC signature at_risk"}},
		{"parameters with brackets in them", "using System.Security.Cryptography;\nclass A {\nabstract void F((RSA a, int b) c, RSA key);\nvoid G([B(1, 2)] RSA key, (int, int[]) d) { key.SignData(d, h, p); }\nvoid H(RSA key, int n) => Use(n);\nvoid I(RSA key, int n) { key.SignData(d, h, p); }\n}\n",
			[]string{"4 RSA signature at_risk", "6 RSA signature at_risk"}},
		{"a method without a body, then one with", "using System.Security.Cryptography;\nabstract class A {\nabstract void F(RSA key);\nvoid G(RSA key) {\nkey.SignData(d, h, p);\n} }\n",
			[]string{"5 RSA signature at_risk"}},
		{"a field of a general type", "using System.Security.Cryptography;\nclass A {\nprivate AsymmetricAlgorithm key = RSA.Create(1024);\nvoid F() { key.SignData(d, h, p); }\nvoid G() { key = RSA.Create(4096); }\n}\n",
			[]string{"3 RSA 1024 key_generation at_risk", "4 RSA signature at_risk", "5 RSA 4096 key_generation at_risk"}},
		{"a handler with a condition", "using System.Security.Cryptography;\nclass A { void F() {\nvar k = RSA.Create(4096);\ntry { Work(); k = RSA.Create(1024); }\ncatch (Exception e) when (e.Old) { throw; }\ncatch { return; }\nk.SignData(d, h, p);\n} }\n",
			[]string{"3 RSA 4096 key_generation at_risk", "4 RSA 1024 key_generation at_risk", "7 RSA 1024 signature at_risk"}},
	})
	checkBound(t, "a.ts", []boundCase{
		{"a function in one expression", "import crypto from 'crypto';\nlet k = crypto.createDiffieHellman(1024);\nconst strong = () => k = crypto.createDiffieHellman(4096);\nk.generateKeys();\n",
			[]string{"2 DH 1024 key_establishment at_risk", "3 DH 4096 key_establishment at_risk", "4 DH key_generation at_risk"}},
		{"a written type", "import crypto from 'crypto';\nconst k: crypto.DiffieHellman | null = crypto.createDiffieHellman(1024);\nk.generateKeys();\n",
			[]string{"2 DH 1024 key_establishment at_risk", "3 DH 1024 key_generation at_risk"}},
		{"the colon of a case", "import crypto from 'crypto';\nlet k = load();\nswitch (x) { case k: other = crypto.createDiffieHellman(1024); k.generateKeys(); }\n",
			[]string{"3 DH 1024 key_establishment at_risk"}},
		{"a type with other signs", "import crypto from 'crypto';\nconst k: () => Key = crypto.createDiffieHellman(1024);\nk.generateKeys();\n",
			[]string{"2 DH 1024 key_establishment at_risk"}},
	})
	checkBound(t, "a.rs", []boundCase{
		{"a closure", "use rsa::RsaPrivateKey;\nfn f() {\nlet mut key = RsaPrivateKey::new(&mut r, 1024);\nlet mut set = || key = RsaPrivateKey::new(&mut r, 4096);\nkey.sign(p, d);\n}\n",
			[]string{"3 RSA 1024 key_generation at_risk", "4 RSA 4096 key_generation at_risk", "5 RSA signature at_risk"}},
		{"a written type", "use rsa::RsaPrivateKey;\nfn f() {\nlet key: rsa::RsaPrivateKey = RsaPrivateKey::new(&mut r, 1024)?;\nkey.sign(p, d);\nlet mut key: Vec<RsaPrivateKey> = other(d);\nkey.sign(p, d);\nlet mut key: &RsaPrivateKey = &RsaPrivateKey::new(&mut r, 2048)?;\nlet mut key: RsaPrivateKey = RsaPrivateKey::new(&mut r, 2048)?;\nkey.sign(p, d);\n}\n",
			[]string{"3 RSA 1024 key_generation at_risk", "4 RSA 1024 signature at_risk", "7 RSA 2048 key_generation at_risk", "8 RSA 2048 key_generation at_risk", "9 RSA 2048 signature at_risk"}},
		{"an arm", "use rsa::RsaPrivateKey;\nfn f() {\nlet mut key = RsaPrivateKey::new(&mut r, 3072);\nmatch n {\n0 => key = RsaPrivateKey::new(&mut r, 1024),\n_ => key.sign(p, d),\n}\nkey.sign(p, d);\n}\n",
			[]string{"3 RSA 3072 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA signature at_risk", "8 RSA signature at_risk"}},
	})
	python := func(name, body string, want ...string) boundCase {
		return boundCase{name, "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 4096)\n" + body, append([]string{"2 RSA 4096 key_generation at_risk"}, want...)}
	}
	const small = "key = rsa.generate_private_key(65537, 1024)\n"
	checkBound(t, "a.py", []boundCase{
		python("a function on one line", "def sign(key, d): return key.sign(d)\nkey.sign(d)\n", "4 RSA 4096 signature at_risk"),
		python("its parameters on two lines", "async def sign(key: Key = None,\n        d: dict[str, int] = {}) -> bytes: return key.sign(d)\nkey.sign(d)\n", "5 RSA 4096 signature at_risk"),
		python("a name in a function on one line", "def one(d): "+strings.TrimSpace(small)+"; return key.sign(d)\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk", "3 RSA 1024 signature at_risk", "4 RSA 4096 signature at_risk"),
		python("a method on one line", "class A:\n    def one(self, key): return key.sign(d)\nkey.sign(d)\n", "5 RSA 4096 signature at_risk"),
		python("a handler that goes on", "try:\n    "+small+"except X:\n    pass\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "7 RSA signature at_risk"),
		python("a handler that raises", "try:\n    "+small+"except X:\n    key.sign(d)\n    raise\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "6 RSA signature at_risk", "8 RSA 1024 signature at_risk"),
		python("a handler that raises only sometimes", "try:\n    "+small+"except X:\n    if y:\n        raise\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "8 RSA signature at_risk"),
		python("a handler on one line", "try:\n    "+small+"except X: pass\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "6 RSA signature at_risk"),
		python("one of two", "key = rsa.generate_private_key(65537, 1024) if old else rsa.generate_private_key(65537, 3072)\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk", "3 RSA 3072 key_generation at_risk", "4 RSA signature at_risk"),
		python("one of three", "key = rsa.generate_private_key(65537, 1024) if a else rsa.generate_private_key(65537, 1024) if b else rsa.generate_private_key(65537, 3072)\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk", "3 RSA 1024 key_generation at_risk", "3 RSA 3072 key_generation at_risk", "4 RSA signature at_risk"),
		python("the else of a try", "try:\n    "+small+"except X:\n    log()\nelse:\n    key.sign(d)\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "8 RSA 1024 signature at_risk", "9 RSA signature at_risk"),
		python("a value in the else of a try", "try:\n    "+small+"except X:\n    raise\nelse:\n    key = rsa.generate_private_key(65537, 2048)\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "8 RSA 2048 key_generation at_risk", "9 RSA 2048 signature at_risk"),
		python("with suppress", "with contextlib.suppress(X):\n    "+small+"key.sign(d)\n", "4 RSA 1024 key_generation at_risk", "5 RSA signature at_risk"),
		python("one of two, the other is not known", "key = rsa.generate_private_key(65537, 1024) if old else load()\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk"),
		python("one or the other", "key = rsa.generate_private_key(65537, 1024) or load()\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk"),
		python("the colon of an if", "if key: other = rsa.generate_private_key(65537, 1024)\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk"),
		python("a value in a handler that raises", "try:\n    "+small+"except X:\n    key = rsa.generate_private_key(65537, 2048)\n    raise\nkey.sign(d)\n", "4 RSA 1024 key_generation at_risk", "6 RSA 2048 key_generation at_risk", "8 RSA 1024 signature at_risk"),
		python("a condition inside the call", "key = rsa.generate_private_key(65537, 1024, x if y else z)\nif y:\n    pass\nkey.sign(d)\n", "3 RSA 1024 key_generation at_risk", "6 RSA 1024 signature at_risk"),
		python("a written type", "def f(d):\n    key: rsa.RSAPrivateKey = rsa.generate_private_key(65537, 1024)\n    key.sign(d)\n", "4 RSA 1024 key_generation at_risk", "5 RSA 1024 signature at_risk"),
		python("a match", "match x:\n    case 1:\n        "+small+"    case 2:\n        key.sign(d)\nkey.sign(d)\n", "5 RSA 1024 key_generation at_risk", "7 RSA 4096 signature at_risk", "8 RSA signature at_risk"),
		python("a match for every value", "match x:\n    case 1:\n        "+small+"    case _:\n        "+small+"key.sign(d)\n", "5 RSA 1024 key_generation at_risk", "7 RSA 1024 key_generation at_risk", "8 RSA 1024 signature at_risk"),
		python("a match with a condition", "match x:\n    case 1:\n        "+small+"    case _ if y:\n        "+small+"key.sign(d)\n", "5 RSA 1024 key_generation at_risk", "7 RSA 1024 key_generation at_risk", "8 RSA signature at_risk"),
		python("a name of the class", "class A:\n    "+small+"    def f(self):\n        key.sign(d)\n", "4 RSA 1024 key_generation at_risk", "6 RSA 4096 signature at_risk"),
		python("a name of the class with two values", "class A:\n    k = rsa.generate_private_key(65537, 1024)\n    if old:\n\n# Not in line.\n        k = rsa.generate_private_key(65537, 3072)\n    def f(self):\n        self.k.sign(d)\n", "4 RSA 1024 key_generation at_risk", "8 RSA 3072 key_generation at_risk"),
		python("a name of the class and one of a method", "class A:\n    k = rsa.generate_private_key(65537, 1024)\n    def f(self):\n        k = 3\n        self.k.sign(d)\n", "4 RSA 1024 key_generation at_risk", "7 RSA 1024 signature at_risk"),
	})
	checkValues(t, []valueCase{
		{"a text that can change", "c", "void f() { char alg[] = \"MD5\"; read(alg); use(ctx, alg); }", ""},
		{"a text that cannot change", "c", "void f() { const char alg[] = \"MD5\"; use(ctx, alg); }", "use(ctx, \"MD5\")"},
	})
}

// The end of a parameter list is looked for once, and not for each parameter.
func TestLongParameterLists(t *testing.T) {
	var list strings.Builder
	list.WriteString("using System.Security.Cryptography;\nclass A { void F(")
	for range 60000 {
		list.WriteString("RSA k, ")
	}
	list.WriteString("RSA key) {\nkey.SignData(d, h, p); } }\n")
	start := time.Now()
	if got := found(t, "a.cs", list.String()); len(got) != 1 || got[0] != "3 RSA signature at_risk" {
		t.Errorf("got %q", got)
	}
	if took := time.Since(start); took > timeFactor*5*time.Second {
		t.Errorf("it took %v", took)
	}
}
