// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// What a name holds after an if, an else and the cases of a switch.
func TestValuesInBranches(t *testing.T) {
	java := func(name, body string, want ...string) boundCase {
		return boundCase{name, "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n" + body + "\n} }\n", append([]string{"3 RSA key_generation at_risk"}, want...)}
	}
	ec, dsa := "g = KeyPairGenerator.getInstance(\"EC\");", "g = KeyPairGenerator.getInstance(\"DSA\");"
	checkBound(t, "A.java", []boundCase{
		java("an else starts with the value from before", "if (x) {\n"+ec+"\n} else {\ng.genKeyPair();\n}", "5 ECC key_generation at_risk", "7 RSA key_generation at_risk"),
		java("a case starts with the value from before", "switch (x) { case 1:\n"+ec+"\nbreak;\ncase 2:\ng.genKeyPair();\n}", "5 ECC key_generation at_risk", "8 RSA key_generation at_risk"),
		java("a case with a block", "switch (x) { case 1: {\n"+ec+"\nbreak; }\ncase 2:\ng.genKeyPair();\n}", "5 ECC key_generation at_risk", "8 RSA key_generation at_risk"),
		java("a case that goes on", "switch (x) { case 1:\n"+ec+" g.initialize(256);\ncase 2:\ng.genKeyPair();\n}", "5 ECC 256 key_generation at_risk", "7 RSA key_generation at_risk"),
		java("a case that goes on after another switch", "switch (x) { case 1:\n"+ec+"\nswitch (y) { case 3: break; }\ncase 2:\n"+dsa+"\nbreak;\ncase 4:\ng.genKeyPair(); }", "5 ECC key_generation at_risk", "8 DSA key_generation at_risk", "11 RSA key_generation at_risk"),
		java("a case with an arrow", "switch (x) { case 1 -> {\n"+ec+"\n}\ncase 2 -> {\ng.genKeyPair();\n} }", "5 ECC key_generation at_risk", "8 RSA key_generation at_risk"),
		java("all cases", "switch (x) { case 1:\n"+ec+"\nbreak;\ndefault:\n"+ec+"\n}\ng.genKeyPair();", "5 ECC key_generation at_risk", "8 ECC key_generation at_risk", "10 ECC key_generation at_risk"),
		java("both branches", "if (x) {\n"+ec+"\n} else {\n"+ec+"\n}\ng.genKeyPair();", "5 ECC key_generation at_risk", "7 ECC key_generation at_risk", "9 ECC key_generation at_risk"),
		java("both without a block", "if (x)\n"+ec+"\nelse\n"+ec+"\ng.genKeyPair();", "5 ECC key_generation at_risk", "7 ECC key_generation at_risk", "8 ECC key_generation at_risk"),
		java("an else for something else", "if (x)\n"+ec+"\nelse\nh = 3;\ng.genKeyPair();", "5 ECC key_generation at_risk", "8 RSA key_generation at_risk"),
		java("else if", "if (x) {\n"+ec+"\n} else if (y) {\n"+ec+"\n}\ng.genKeyPair();", "5 ECC key_generation at_risk", "7 ECC key_generation at_risk", "9 RSA key_generation at_risk"),
	})
	checkBound(t, "A.java", []boundCase{
		{"a size, then one that is not known", "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(1024);\ng.genKeyPair();\ng.initialize(bits);\ng.genKeyPair();\n} }\n",
			[]string{"3 RSA 1024 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "7 RSA key_generation at_risk"}},
		{"a size before the object is made", "import java.security.*;\nclass A {\nprivate KeyPairGenerator g;\nvoid f() throws Exception {\ng.initialize(1024);\ng = KeyPairGenerator.getInstance(\"RSA\");\ng.genKeyPair();\n} }\n",
			[]string{"5 RSA 1024 key_generation at_risk", "6 RSA key_generation at_risk", "7 RSA key_generation at_risk"}},
		{"a size that another method sets", "import java.security.*;\nclass A {\nprivate KeyPairGenerator g;\nA() throws Exception { g = KeyPairGenerator.getInstance(\"RSA\"); }\nvoid weak() { g.initialize(1024); }\nObject f() { return g.genKeyPair(); }\n}\n",
			[]string{"4 RSA key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA key_generation at_risk"}},
	})
	checkBound(t, "a.cs", []boundCase{
		{"a size, then one that is not known", "using System.Security.Cryptography;\nclass A { void F() {\nvar a = RSA.Create(1024);\na.KeySize = bits;\na.SignData(d, h, p);\n} }\n", []string{"3 RSA 1024 key_generation at_risk", "5 RSA signature at_risk"}},
		{"a field whose size another method changes", "using System.Security.Cryptography;\nclass A {\nprivate RSA a = RSA.Create(4096);\nvoid F() { a.KeySize = 1024; }\nvoid G() {\na.SignData(d, h, p);\n} }\n", []string{"3 RSA 4096 key_generation at_risk", "4 RSA 1024 key_generation at_risk", "6 RSA signature at_risk"}},
		{"the key of another object", "using System.Security.Cryptography;\nclass A {\nprivate RSA a = RSA.Create(4096);\nvoid F(B other) { other.a.SignData(d, h, p); }\nvoid G() { this.a.SignData(d, h, p); }\n}\n", []string{"3 RSA 4096 key_generation at_risk", "5 RSA 4096 signature at_risk"}},
		{"a field that a branch fills", "using System.Security.Cryptography;\nclass A {\nprivate RSA a;\nvoid F() {\nif (x) { a = RSA.Create(1024); }\na.SignData(d, h, p);\n}\nvoid G() { a = RSA.Create(4096); }\n}\n",
			[]string{"5 RSA 1024 key_generation at_risk", "6 RSA signature at_risk", "8 RSA 4096 key_generation at_risk"}},
	})
	checkBound(t, "a.go", []boundCase{
		{"an else starts with the value from before", "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() {\nkey, _ := rsa.GenerateKey(rand.Reader, 1024)\nif x {\nkey, _ = rsa.GenerateKey(rand.Reader, 4096)\n} else {\nkey.Sign(r, d, h)\n}\n}\n",
			[]string{"4 RSA 1024 key_generation at_risk", "6 RSA 4096 key_generation at_risk", "8 RSA 1024 signature at_risk"}},
		{"a case that goes on", "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() {\nkey, _ := rsa.GenerateKey(rand.Reader, 1024)\nswitch x {\ncase 1:\nkey, _ = rsa.GenerateKey(rand.Reader, 4096)\nfallthrough\ncase 2:\nkey.Sign(r, d, h)\n}\n}\n",
			[]string{"4 RSA 1024 key_generation at_risk", "7 RSA 4096 key_generation at_risk", "10 RSA signature at_risk"}},
		{"both branches", "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() {\nvar key *rsa.PrivateKey\nif x {\nkey, _ = rsa.GenerateKey(rand.Reader, 1024)\n} else {\nkey, _ = rsa.GenerateKey(rand.Reader, 1024)\n}\nkey.Sign(r, d, h)\n}\n",
			[]string{"6 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "10 RSA 1024 signature at_risk"}},
	})
}

// The same with curves, which show that a value from before is not kept.
func TestCurvesInBranches(t *testing.T) {
	const k1, r1, p384 = "key = crypto.createECDH('secp256k1');", "key = crypto.createECDH('prime256v1');", "key = crypto.createECDH('secp384r1');"
	curves := map[string]string{"k1": "secp256k1", "p256": "P-256", "p384": "P-384", "": ""}
	// one has a key with secp256k1 on line 3 and a use of it on the last line.
	// uses gives the curve of each use, from top to bottom.
	one := func(name, body string, uses ...string) boundCase {
		source := "import crypto from 'crypto';\nfunction f() {\nlet " + k1 + "\n" + body + "\nkey.computeSecret(d);\n}\n"
		var want []string
		for i, line := range strings.Split(source, "\n") {
			at := fmt.Sprint(i+1, " ECC ")
			for text, curve := range map[string]string{k1: "k1", r1: "p256", p384: "p384"} {
				if strings.Contains(line, text) {
					want = append(want, at+curves[curve]+" key_establishment at_risk")
				}
			}
			if strings.Contains(line, "computeSecret") {
				want = append(want, strings.Replace(at+curves[uses[0]]+" key_establishment at_risk", "  ", " ", 1))
				uses = uses[1:]
			}
		}
		return boundCase{name, source, want}
	}
	checkBound(t, "a.ts", []boundCase{
		one("an if", "if (x) {\n"+r1+"\n}", ""),
		one("the same bits", "if (x) {\n"+r1+"\n} else {\n"+k1+"\n}", ""),
		one("both branches", "if (x) {\n"+r1+"\n} else {\n"+r1+"\n}", "p256"),
		one("both without a block", "if (x)\n"+r1+"\nelse\n"+r1, "p256"),
		one("an else for something else", "if (x)\n"+r1+"\nelse\nh = 3;\nif (y) {\n"+r1+"\n}\nif (z) {\n"+p384+"\n} else {\n"+p384+"\n}", "p384"),
		one("an else for something else, then a block", "if (x)\n"+r1+"\nelse\nh = 3;\n{\nkey.computeSecret(d);\n}", "", ""),
		one("an else starts with the value from before", "if (x) {\n"+r1+"\n} else {\nkey.computeSecret(d);\n}", "k1", ""),
		one("a case starts with the value from before", "switch (x) { case 1:\n"+r1+"\nbreak;\ncase 2:\nkey.computeSecret(d);\n}", "k1", ""),
		one("a case with a block", "switch (x) { case 1: {\n"+r1+"\nbreak; }\ncase 2:\nkey.computeSecret(d);\n}", "k1", ""),
		one("a case that goes on after its block", "switch (x) { case 1: {\n"+r1+"\n}\nkey.computeSecret(d);\nbreak;\ndefault:\n"+r1+"\n}", "p256", "p256"),
		one("a case that goes on", "switch (x) { case 1:\n"+r1+"\ncase 2:\nkey.computeSecret(d);\n}", "", ""),
		one("a case that goes on after another switch", "switch (x) { case 1:\n"+r1+"\nswitch (y) { case 3: break; }\ncase 2:\nkey.computeSecret(d);\n}", "", ""),
		one("all cases", "switch (x) { case 1:\n"+r1+"\nbreak;\ndefault:\n"+r1+"\n}", "p256"),
		one("two cases in one", "switch (x) { case 1: case 2:\n"+r1+"\nbreak;\ndefault:\n"+r1+"\n}", "p256"),
		one("not all cases", "switch (x) { case 1:\n"+r1+"\nbreak;\ncase 2:\n"+r1+"\n}", ""),
		one("in more blocks than are followed, after one of them", strings.Repeat("if (x) { ", followedBlocks+4)+"{\nh = 3;\n}\n"+r1+"\nkey.computeSecret(d);\n"+strings.Repeat("}", followedBlocks+4), "", ""),
		one("in more blocks than are followed", strings.Repeat("if (x) { ", followedBlocks+4)+"{\nh = 3;\n}\n{\n"+r1+"\nkey.computeSecret(d);\n}\n"+strings.Repeat("}", followedBlocks+4), "", ""),
	})
	sharp := func(name, body string, want ...string) boundCase {
		return boundCase{name, "using System.Security.Cryptography;\nclass A { int F() {\nvar a = RSA.Create(4096);\nswitch (x) {\n" + body + "\n}\na.SignData(d, h, p);\n} }\n", append([]string{"3 RSA 4096 key_generation at_risk"}, want...)}
	}
	checkBound(t, "a.cs", []boundCase{
		sharp("a case that returns", "case 1:\na = RSA.Create(1024); return 1;\ncase 2:\na.SignData(d, h, p); break;", "6 RSA 1024 key_generation at_risk", "8 RSA 4096 signature at_risk", "10 RSA signature at_risk"),
		sharp("two cases in one", "case 1: case 2:\na = RSA.Create(1024); break;\ndefault:\na = RSA.Create(1024); break;", "6 RSA 1024 key_generation at_risk", "8 RSA 1024 key_generation at_risk", "10 RSA 1024 signature at_risk"),
	})
	checkBound(t, "A.java", []boundCase{
		{"a case with an arrow", "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(4096);\nswitch (x) {\ncase 1 -> { g.initialize(1024); }\ncase 2 -> { g.genKeyPair(); }\n}\n} }\n",
			[]string{"3 RSA 4096 key_generation at_risk", "6 RSA 1024 key_generation at_risk", "7 RSA 4096 key_generation at_risk"}},
		{"a size in a branch, then another", "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\nif (x) {\ng.initialize(1024);\n}\ng.initialize(4096);\n} }\n",
			[]string{"3 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk"}},
		{"a curve, then one that is not known", "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(new ECGenParameterSpec(\"secp256r1\"));\ng.initialize(new ECGenParameterSpec(\"another\"));\ng.genKeyPair();\n} }\n",
			[]string{"3 ECC P-256 key_generation at_risk", "6 ECC key_generation at_risk"}},
		{"a size for one of two objects", "import java.security.*;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\nif (x) {\ng = KeyPairGenerator.getInstance(\"RSA\");\n}\ng.initialize(4096);\n} }\n",
			[]string{"3 RSA key_generation at_risk", "5 RSA key_generation at_risk", "7 RSA 4096 key_generation at_risk"}},
		{"a field that one method empties", "import java.security.*;\nclass A {\nprivate KeyPairGenerator g;\nA(int a) throws Exception { g = KeyPairGenerator.getInstance(\"RSA\"); }\nA() throws Exception { g = KeyPairGenerator.getInstance(\"EC\"); }\nvoid close() { g = null; }\nObject f() { return g.genKeyPair(); }\n}\n",
			[]string{"4 RSA key_generation at_risk", "5 ECC key_generation at_risk", "7 RSA key_generation at_risk"}},
	})
	python := func(name, body string, want ...string) boundCase {
		return boundCase{name, "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n" + body, want}
	}
	const small, large = "key = rsa.generate_private_key(65537, 1024)\n", "key = rsa.generate_private_key(65537, 4096)\n"
	checkBound(t, "a.py", []boundCase{
		python("a function that changes a name of the file", large+"def f():\n    global key\n    "+small+"key.sign(d)\n", "3 RSA 4096 key_generation at_risk", "6 RSA 1024 key_generation at_risk"),
		python("a function with a name of its own", large+"def f():\n    "+small+"key.sign(d)\n", "3 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA 4096 signature at_risk"),
		python("a name of a class", "class A:\n    "+small+"key.sign(d)\n", "4 RSA 1024 key_generation at_risk"),
		python("the else of a loop", large+"for x in y:\n    "+small+"else:\n    key.sign(d)\n", "3 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "7 RSA signature at_risk"),
		python("an else on one line", large+"if x:\n    "+small+"else: pass\nkey.sign(d)\n", "3 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "7 RSA signature at_risk"),
		python("a key that is not always RSA", "key = AESGCM(k)\nif x:\n    "+small+"key.sign(d)\n", "5 RSA 1024 key_generation at_risk", "6 RSA signature at_risk", "3 AES encryption unknown"),
	})
	golang := func(name, body string, want ...string) boundCase {
		return boundCase{name, "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() {\nkey, _ := rsa.GenerateKey(rand.Reader, 4096)\n" + body + "\nkey.Sign(r, d, h)\n}\n", append([]string{"4 RSA 4096 key_generation at_risk"}, want...)}
	}
	const weak = "key, _ = rsa.GenerateKey(rand.Reader, 1024)"
	checkBound(t, "a.go", []boundCase{
		golang("a loop", "for range x {\n"+weak+"\n}", "6 RSA 1024 key_generation at_risk", "8 RSA signature at_risk"),
		golang("a loop with a condition", "for x {\n"+weak+"\n}", "6 RSA 1024 key_generation at_risk", "8 RSA signature at_risk"),
		golang("a loop without a condition", "for {\n"+weak+"\nbreak }", "6 RSA 1024 key_generation at_risk", "8 RSA signature at_risk"),
		golang("all cases", "switch x {\ncase 1:\n"+weak+"\ndefault:\n"+weak+"\n}", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk", "11 RSA 1024 signature at_risk"),
		golang("not all cases", "switch x {\ncase 1:\n"+weak+"\ncase 2:\n"+weak+"\n}", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk", "11 RSA signature at_risk"),
		golang("a select", "select {\ncase <-a:\n"+weak+"\ncase <-b:\n"+weak+"\n}", "7 RSA 1024 key_generation at_risk", "9 RSA 1024 key_generation at_risk", "11 RSA 1024 signature at_risk"),
	})
}

// A randomProgram has one key that gets other values in branches, and calls on
// it. It knows which sizes the key can have at each call. 0 is a key from
// somewhere else.
type randomProgram struct {
	*rand.Rand
	lines []string
	uses  map[int][]int
	lang  randomLanguage
}

type randomLanguage struct{ file, head, foot, make, other, use, branch, another, otherwise, end, try, tried string }

func (p *randomProgram) line(format string, values ...any) int {
	p.lines = append(p.lines, fmt.Sprintf(format, values...))
	return len(p.lines)
}

func (p *randomProgram) block(depth int, sizes []int) []int {
	in := strings.Repeat("  ", depth+1)
	for range 1 + p.Intn(4) {
		switch what := p.Intn(10); {
		case what < 3:
			sizes = []int{1024 * (1 + p.Intn(4))}
			p.line(in+p.lang.make, sizes[0])
		case what == 3:
			sizes = []int{0}
			p.line("%s", in+p.lang.other)
		case what < 7 || depth > 3:
			p.uses[p.line("%s", in+p.lang.use)] = sizes
		case what == 7:
			p.line("%s", in+p.lang.try)
			sizes = p.block(depth+1, sizes)
			p.line("%s", in+p.lang.tried)
		default:
			p.line("%s", in+p.lang.branch)
			ends := slices.Clone(p.block(depth+1, sizes))
			if p.Intn(2) == 0 {
				p.line("%s", in+p.lang.another)
				ends = append(ends, p.block(depth+1, sizes)...)
			}
			if p.Intn(2) == 0 {
				p.line("%s", in+p.lang.otherwise)
				ends = append(ends, p.block(depth+1, sizes)...)
			} else {
				ends = append(ends, sizes...)
			}
			p.line("%s", in+p.lang.end)
			slices.Sort(ends)
			sizes = slices.Compact(ends)
		}
	}
	return sizes
}

func TestValuesInRandomBranches(t *testing.T) {
	languages := []randomLanguage{
		{"a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\ndef f():", "", "key = rsa.generate_private_key(65537, %d)", "key = load()", "key.sign(d)", "if x:", "elif y:", "else:", "", "with z:", ""},
		{"a.cs", "using System.Security.Cryptography;\nclass A { void F() {", "} }", "key = RSA.Create(%d);", "key = Load();", "key.SignData(d, h, p);", "if (x) {", "} else if (y) {", "} else {", "}", "try {", "} finally { Done(); }"},
		{"a.go", "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() {", "}", "key, _ = rsa.GenerateKey(rand.Reader, %d)", "key = load()", "key.Sign(r, d, h)", "if x {", "} else if y {", "} else {", "}", "{", "}"},
	}
	for seed := range int64(600) {
		p := randomProgram{Rand: rand.New(rand.NewSource(seed)), uses: map[int][]int{}, lang: languages[seed%3]}
		p.lines = strings.Split(p.lang.head, "\n")
		first := strings.Replace(p.lang.make, "key, _ =", "key, _ :=", 1)
		if p.lang.file == "a.cs" {
			first = "var " + first
		}
		p.line("  "+first, 2048)
		p.block(0, []int{2048})
		p.line("%s", p.lang.foot)
		source := strings.Join(p.lines, "\n") + "\n"
		got := found(t, p.lang.file, source)
		for line, sizes := range p.uses {
			for _, size := range []int{1024, 2048, 3072, 4096} {
				claim := slices.Contains(got, fmt.Sprintf("%d RSA %d signature at_risk", line, size))
				if right := len(sizes) == 1 && sizes[0] == size; claim != right {
					t.Fatalf("seed %d, line %d can have %v, but %d is %v:\n%s", seed, line, sizes, size, claim, source)
				}
			}
		}
	}
}

// The mode and the padding of an object that has another one in a branch.
func TestModesInBranches(t *testing.T) {
	modes := func(file, source string) (list []string) {
		dir := t.TempDir()
		writeFile(t, dir, file, source)
		run := engine.NewRun("code", "x", "y")
		if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		for _, item := range run.Observations {
			list = append(list, strings.TrimSpace(fmt.Sprint(item.Line, " ", item.Variant, item.Mode, " ", item.Padding)))
		}
		slices.Sort(list)
		return list
	}
	java := "import javax.crypto.Cipher;\nclass A { void f() throws Exception {\nCipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\nif (x) {\nc = Cipher.getInstance(\"%s\");\n}\nc.doFinal(d);\n} }\n"
	for name, want := range map[string][]string{
		"AES/CBC/PKCS5Padding": {"3 cbc pkcs5", "5 cbc pkcs5", "7 cbc pkcs5"},
		"AES/ECB/PKCS5Padding": {"3 cbc pkcs5", "5 ecb pkcs5", "7  pkcs5"},
		"AES/CBC/NoPadding":    {"3 cbc pkcs5", "5 cbc", "7 cbc"},
	} {
		if got := modes("A.java", fmt.Sprintf(java, name)); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	for _, value := range []string{"other", "Load(x)", "CipherMode.ECB | more"} {
		sharp := "using System.Security.Cryptography;\nclass A { void F() {\nvar a = Aes.Create();\na.Mode = CipherMode.ECB;\na.CreateEncryptor();\na.Mode = " + value + ";\na.CreateEncryptor();\n} }\n"
		if got, want := modes("a.cs", sharp), []string{"3", "4 ecb", "5 ecb", "6", "7"}; !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", value, got, want)
		}
	}
	python := "from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV, AESSIV\nc = AESGCMSIV(k)\nif x:\n    c = AESSIV(k)\nc.encrypt(n, d, None)\n"
	if got, want := modes("a.py", python), []string{"2 GCM-SIV", "4 SIV", "5"}; !slices.Equal(got, want) {
		t.Errorf("another variant: got %q, want %q", got, want)
	}
}
