// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestCSharpInventory(t *testing.T) {
	const using = "using System.Security.Cryptography;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"hashes", using + "class A {\n object a = SHA256.Create();\n object b = SHA512.HashData(x);\n object c = new SHA384Managed(); }\n",
			[]string{"3 SHA-256 hash unknown", "4 SHA-512 hash unknown", "5 SHA-384 hash unknown"}},
		{"MACs", using + "class A {\n object a = new HMACSHA256(key);\n object b = HMACSHA512.HashData(key, x); }\n",
			[]string{"3 HMAC-SHA-256 mac unknown", "4 HMAC-SHA-512 mac unknown"}},
		{"ciphers and keys from passwords", using + "class A {\n object a = Aes.Create();\n object b = new AesGcm(key, 16);\n object c = Rfc2898DeriveBytes.Pbkdf2(p, s, 1, h, 32); }\n",
			[]string{"3 AES encryption unknown", "4 AES encryption unknown", "5 PBKDF2 key_derivation unknown"}},
		{"an old cipher counts", using + "class A { object a = RC2.Create(); }\n", []string{"2 RC2 unknown unknown"}},
		{"old hashes beside new ones", using + "class A {\n bool a = MD5.TryHashData(x, y, out n);\n bool b = HMACSHA1.TryHashData(k, x, y, out n); }\n",
			[]string{"3 MD5 unknown unknown", "4 SHA-1 mac at_risk"}},
		{"no using", "class A { object a = SHA256.Create(); object b = new HMACSHA256(key); }\n", nil},
		{"its own class", "class Aes { static Aes Create() => null; }\nclass B { object a = Aes.Create(); }\n", nil},
		{"Bouncy Castle", "using Org.BouncyCastle.Crypto.Digests;\nclass A { object a = new Sha256Digest(); object b = new MD5Digest(); }\n",
			[]string{"2 MD5 unknown unknown", "2 SHA-256 hash unknown"}},
		{"only a type", using + "class A { void F(SHA256 a, Aes b) { } }\n", nil},
	})
	const certificates = "using System.Security.Cryptography.X509Certificates;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"keys of a certificate", certificates + "class A { void F() {\n var a = cert.GetRSAPrivateKey();\n var b = Load().GetECDsaPublicKey();\n var c = this.cert.GetDSAPrivateKey(); } }\n",
			[]string{"3 RSA key_loading at_risk", "4 ECC key_loading at_risk", "5 DSA key_loading at_risk"}},
		{"used later", certificates + "class A { void F() {\n var key = cert.GetRSAPrivateKey();\n key.SignData(x, h, p); } }\n",
			[]string{"3 RSA key_loading at_risk", "4 RSA signature at_risk"}},
		{"a method that is made here", certificates + "class K : IKeys {\n RSA IKeys.GetRSAPrivateKey() { return null; }\n RSA IMore.GetRSAPublicKey() => null;\n void F() { this.GetRSAPublicKey(); base.GetRSAPublicKey(); } }\n", nil},
		{"inside other calls", certificates + "class A { void F() {\n using (var a = cert.GetRSAPrivateKey()) { }\n Use(cert.GetRSAPublicKey(), () => 1); } }\n",
			[]string{"3 RSA key_loading at_risk", "4 RSA key_loading at_risk"}},
		{"no using for certificates", using + "class A { void F() { var a = cert.GetRSAPrivateKey(); } }\n", nil},
		{"its own method", certificates + "class A { RSA GetRSAPrivateKey() { return null; } void F() { GetRSAPrivateKey(); } }\n", nil},
	})
}

func TestPythonInventory(t *testing.T) {
	const from = "from cryptography.hazmat.primitives import "
	checkBound(t, "input.py", []boundCase{
		{"hash and MAC", from + "hashes, hmac\nh = hmac.HMAC(key, hashes.SHA256())\n", []string{"2 HMAC mac unknown", "2 SHA-256 hash unknown"}},
		{"old hash in a MAC", from + "hashes, hmac\nh = hmac.HMAC(key, hashes.SHA1())\n", []string{"2 SHA-1 unknown unknown", "2 HMAC mac unknown"}},
		{"cipher", from + "ciphers\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nc = Cipher(algorithms.AES(key), modes.GCM(iv))\n", []string{"3 AES encryption unknown"}},
		{"old ciphers count", "from cryptography.hazmat.primitives.ciphers import algorithms\nfrom cryptography.hazmat.decrepit.ciphers.algorithms import ARC4\na = algorithms.TripleDES(k)\nb = ARC4(k)\n",
			[]string{"3 3DES unknown unknown", "4 RC4 unknown unknown"}},
		{"keys from passwords", "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\nk = PBKDF2HMAC(algorithm=h, length=32, salt=s, iterations=1)\n", []string{"2 PBKDF2 key_derivation unknown"}},
		{"key wrap", "from cryptography.hazmat.primitives.keywrap import aes_key_wrap\nk = aes_key_wrap(a, b)\n", []string{"2 AES key_wrap unknown"}},
		{"keys that are read", "from cryptography.hazmat.primitives.asymmetric import rsa, x25519\na = rsa.RSAPublicNumbers(e, n)\nb = x25519.X25519PublicKey.from_public_bytes(x)\n",
			[]string{"2 RSA key_loading at_risk", "3 X25519 key_loading at_risk"}},
		{"standard library", "import hashlib, hmac\na = hashlib.sha384(x)\nb = hmac.new(k, m, hashlib.sha256)\nc = hmac.new(k, m, h)\nd = hmac.new(k, m, 'sha1')\n",
			[]string{"5 SHA-1 mac at_risk", "2 SHA-384 hash unknown", "3 HMAC-SHA-256 mac unknown", "4 HMAC mac unknown"}},
		{"hashes by their own name", "from hashlib import md5, sha1 as old, sha256\na = md5(x)\nb = old(x)\nc = sha256(x)\n",
			[]string{"2 MD5 unknown unknown", "3 SHA-1 unknown unknown", "4 SHA-256 hash unknown"}},
		{"found by name as before", "import hashlib\na = hashlib.md5(x)\nb = hashlib.sha256(x)\n", []string{"2 MD5 unknown unknown", "3 SHA-256 unknown unknown"}},
		{"a function of its own", "from hashlib import sha256\ndef md5(x): pass\nmd5(x)\n", nil},
		{"PyCryptodome", "from Crypto.Cipher import AES, DES3\nfrom Crypto.Hash import SHA256\na = AES.new(k, AES.MODE_CBC, iv)\nb = DES3.new(k, m)\nc = SHA256.new(x)\n",
			[]string{"4 3DES unknown unknown", "3 AES encryption unknown", "5 SHA-256 hash unknown"}},
		{"another module", "from company import hashes, AES\na = hashes.SHA256()\nb = AES.new(k)\n", nil},
		{"named and not called", from + "hashes\nx = {'a': hashes.SHA256}\n", nil},
		{"text and comments", from + "hashes\n# hashes.SHA256()\nx = 'hashes.SHA256()'\n", nil},
	})
}

// scanned checks a folder with one file.
func scanned(t *testing.T, name, content string, options Options) *engine.Run {
	t.Helper()
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func TestInventoryModes(t *testing.T) {
	for source, want := range map[string]string{
		"algorithms.AES(key), modes.GCM(iv, tag)":               "gcm",
		"algorithms.AES(key.get(a, b)), mode=modes.CBC(iv)":     "cbc",
		"algorithms.AES(\n    key),\n    modes.CTR(iv)":         "ctr",
		"algorithms.AES(key), mode":                             "",
		"algorithms.AES(key), backend, other, modes.GCM(iv)":    "",
		"algorithms.AES(" + strings.Repeat("(", 500) + "key), ": "",
	} {
		run := scanned(t, "a.py", "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nCipher("+source+")\n", Defaults())
		if len(run.Observations) != 1 || run.Observations[0].Mode != want {
			t.Errorf("%.60q: %+v, want %q", source, run.Observations, want)
		}
	}
}

// What is listed for the inventory changes no exit code, is never new or gone
// in a way that counts, and takes no room from the findings.
func TestInventoryNeverCounts(t *testing.T) {
	const python = "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
	run := scanned(t, "a.py", python+strings.Repeat("hashes.SHA256()\n", 9), Defaults())
	if totals := run.Totals(); run.Status(true) != 0 || totals != (engine.Totals{Inventory: 9}) {
		t.Errorf("exit code %d, %+v", run.Status(true), totals)
	}
	if known, unsure := run.CompareWith(engine.BaselineOf(nil, engine.Coverage{})); known != 0 || unsure != 0 || run.Status(true) != 0 {
		t.Errorf("new against an empty baseline: %d, %d, exit code %d", known, unsure, run.Status(true))
	}

	options := Defaults()
	options.MaxFindings = 3
	run = scanned(t, "a.py", python+strings.Repeat("hashes.SHA256()\n", 9)+"rsa.generate_private_key(65537, 2048)\nrsa.generate_private_key(65537, 3072)\n", options)
	totals := run.Totals()
	if totals != (engine.Totals{Calls: 2, Inventory: 1}) || len(run.Coverage.Skipped) != 0 || run.Status(false) != 0 {
		t.Errorf("%+v, gaps %v, exit code %d", totals, run.Coverage.Skipped, run.Status(false))
	}
	if notes := strings.Join(run.Limitations, "\n"); !strings.Contains(notes, "for the inventory only were left out") {
		t.Error("the report does not say that some were left out")
	}

	run = scanned(t, "test_a.py", python+"hashes.SHA256()\n", Defaults())
	if totals := run.Totals(); totals != (engine.Totals{NotCounted: 1}) {
		t.Errorf("in a test: %+v", totals)
	}
}

func TestTotals(t *testing.T) {
	run := scanned(t, "a.py", "import jwt\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\nallowed = ['RS256', 'ES256']\n", Defaults())
	if totals := run.Totals(); totals != (engine.Totals{Calls: 1, Named: 2}) {
		t.Errorf("%+v from %+v", totals, run.Observations)
	}
}

func TestHashNotForSecurity(t *testing.T) {
	run := scanned(t, "a.py", "from hashlib import md5\nmd5(x, usedforsecurity=False)\nmd5(x)\n", Defaults())
	if len(run.Observations) != 2 || !run.Observations[0].Ignored || run.Observations[1].Ignored {
		t.Errorf("%+v", run.Observations)
	}
}

// A name with another meaning in the file is listed with that doubt.
func TestInventoryShowsDoubt(t *testing.T) {
	for file, source := range map[string]string{
		"a.py": "from hashlib import sha256\ndef sha256(x): return x\nsha256(1)\n",
		"a.cs": "using System.Security.Cryptography;\nclass Aes { public static Aes Create() { return null; } }\nclass B { object a = Aes.Create(); }\n",
	} {
		run := scanOne(t, file, source, Defaults())
		if len(run.Observations) != 1 || run.Observations[0].Kind != engine.Inventory || run.Observations[0].Reason != twoMeanings {
			t.Errorf("%s: %+v", file, run.Observations)
		}
	}
}

func TestInventoryRoomIsTheSetting(t *testing.T) {
	source := "from cryptography.hazmat.primitives import hashes\n" + strings.Repeat("hashes.SHA256()\n", 12000)
	for _, tc := range []struct {
		most, want int
		note       bool
	}{{20000, 12000, false}, {12000, 12000, false}, {11999, 11999, true}} {
		options := Defaults()
		options.MaxFindings = tc.most
		run := scanOne(t, "a.py", source, options)
		if note := strings.Contains(strings.Join(run.Limitations, " "), "listed for the inventory only were left out"); len(run.Observations) != tc.want || note != tc.note {
			t.Errorf("room for %d: %d found, note %v", tc.most, len(run.Observations), note)
		}
	}
}

// A rule file knows better than the inventory lists what a call protects.
func TestRulesBeforeTheInventory(t *testing.T) {
	for _, tc := range []struct {
		file, source    string
		rule            Rule
		purpose, result string
	}{
		{"a.py", "from Crypto.Hash import SHA1\nSHA1.new(x)\n", Rule{Language: "python", Library: "Crypto.Hash", Calls: []string{"Crypto.Hash.SHA1.new"}, Method: "SHA-1", Purpose: "signature", Result: engine.AtRisk}, "signature", engine.AtRisk},
		{"a.py", "from Crypto.Cipher import AES\nAES.new(x)\n", Rule{Language: "python", Library: "Crypto.Cipher", Calls: []string{"Crypto.Cipher.AES.new"}, Method: "AES", Purpose: "encryption", Result: engine.Unknown}, "unknown", engine.Unknown},
		{"a.cs", "using System.Security.Cryptography;\nclass A { object a = SHA256.Create(); }\n", Rule{Language: "csharp", Library: "System.Security.Cryptography", Calls: []string{"System.Security.Cryptography.SHA256.Create"}, Method: "SHA-256", Purpose: "hash", Result: engine.Unknown}, "unknown", engine.Unknown},
		{"a.cs", "using Acme.Certs;\nusing System.Security.Cryptography.X509Certificates;\nclass A { object a = Store.GetRSAPrivateKey(); }\n", Rule{Language: "csharp", Library: "Acme.Certs", Calls: []string{"Acme.Certs.Store.GetRSAPrivateKey"}, Method: "RSA", Purpose: "signature", Result: engine.AtRisk}, "signature", engine.AtRisk},
	} {
		options := Defaults()
		options.Rules = rulesOf(t, tc.rule)
		run := scanOne(t, tc.file, tc.source, options)
		if len(run.Observations) != 1 {
			t.Errorf("%s: %+v", tc.rule.Calls, run.Observations)
			continue
		}
		if item := run.Observations[0]; item.RuleSource == "" || item.Kind == engine.Inventory || item.Purpose != tc.purpose || item.Result != tc.result {
			t.Errorf("%s: %+v", tc.rule.Calls, item)
		}
	}
}

func scanOne(t *testing.T, file, source string, options Options) *engine.Run {
	t.Helper()
	return followed(t, map[string]string{file: source}, options)
}
