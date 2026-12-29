// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Forms of code that real projects use.
func TestRealForms(t *testing.T) {
	const dot = "using System.Security.Cryptography;\n"
	for _, test := range []struct{ language, text, want string }{
		// An editor's mark, then a condition, then the import.
		{"csharp", "\xef\xbb\xbf#if NET\n" + dot + "class A { object a = ECDiffieHellman.Create(); }\n#endif\n", "ECC key_establishment at_risk"},
		// The key is loaded, not made.
		{"csharp", dot + "class A { void F() { RSA = RSA.Create();\n RSA.ImportParameters(p); } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { using var rsa = RSA.Create(); rsa.ImportFromPem(text); } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { using (var key = ECDsa.Create()) { key.ImportPkcs8PrivateKey(b, out _); } } }", "ECC key_loading at_risk"},
		{"csharp", dot + "class A { void F() { this.rsa = RSA.Create(); this.rsa.FromXmlString(text); } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { var rsa = RSA.Create(); other.ImportParameters(p); } }", "RSA key_generation at_risk"},
		{"csharp", dot + "class A { void F() { var myrsa = RSA.Create(); rsa.ImportParameters(p); } }", "RSA key_generation at_risk"},
		{"csharp", dot + "class A { void F() { var rsa = RSA.Create(); rsa.KeySize = 4096; } }", "RSA key_generation at_risk"},
		{"csharp", dot + "class A { void F() { var rsa = RSA.Create(2048); rsa.ImportParameters(p); } }", "RSA key_generation at_risk"},
		{"csharp", dot + "class A { void F() { using (var rsa = new RSACryptoServiceProvider()) { rsa.FromXmlString(x); } } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { _rsa ??= RSA.Create(); _rsa.ImportFromPem(p); } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { var key = new ECDsaCng(); key?.ImportECPrivateKey(b, out _); } }", "ECC key_loading at_risk"},
		{"csharp", dot + "class A { void F() { var rsa = System.Security.Cryptography.RSA.Create(); rsa.ImportFromPem(b); } }", "RSA key_loading at_risk"},
		{"csharp", dot + "class A { void F() { var rsa = RSA.Create(); rsa.ImportantThing(b); } }", "RSA key_generation at_risk"},
		{"csharp", dot + "class A { object a = TripleDES.Create(); }", "3DES unknown unknown"},
		{"csharp", dot + "class A { object a = new DESCryptoServiceProvider(); }", "DES unknown unknown"},
		{"csharp", "using Org.BouncyCastle.Crypto.Agreement;\nclass A { object a = new ECDHCBasicAgreement(); }", "ECC key_establishment at_risk"},
		{"python", "from hmac import HMAC\nfrom hashlib import sha1\nHMAC(salt, name, sha1).digest()\n", "SHA-1 mac at_risk"},
		{"python", "import hmac, hashlib\nhmac.new(key, text, hashlib.md5)\n", "MD5 mac at_risk"},
		{"python", "import hmac\nhmac.new(key, digestmod='sha1')\n", "SHA-1 mac at_risk"},
		{"python", "import hmac\nhmac.digest(key, text, 'md5')\n", "MD5 mac at_risk"},
		{"python", "from cryptography.hazmat.primitives import hashes\na(algorithm=hashes.SHA1(), b=hashes.SHA256())\n", "SHA-1 unknown unknown, SHA-256 hash unknown"},
		{"python", "import hmac, hashlib\nhmac.new(key, text, hashlib.sha256)\nhmac.new(key, text, method)\nhmac.new(key, text)\n", "HMAC-SHA-256 mac unknown, HMAC mac unknown, HMAC mac unknown"},
	} {
		found, _, gap := tokenSource(context.Background(), test.language, true)([]byte(test.text), 100)
		var got []string
		for _, item := range found {
			got = append(got, fmt.Sprint(item.Algorithm, " ", item.Purpose, " ", item.Result))
		}
		if gap != "" || strings.Join(got, ", ") != test.want {
			t.Errorf("%s\n got %v %s\nwant %s", test.text, got, gap, test.want)
		}
	}
	found, _, _ := scanGoSource(context.Background(), []byte("package a\nimport \"crypto/tls\"\nvar a, b, c = tls.VersionName(1), tls.CipherSuiteName(1), tls.CipherSuites()\nvar d, _ = tls.Dial(n, o, e)\n"), 100)
	if len(found) != 1 || found[0].Line != 4 {
		t.Errorf("%+v", found)
	}
}

func TestTestFolders(t *testing.T) {
	for name, want := range map[string]string{
		"shop_integration_tests/a.py": "test", "shop/nginx-testdata/a.conf": "test", "a/unit-tests/b.js": "test",
		"lab-tests/a.py": "", "speed-test/a.py": "", "contests/a.py": "", "latest/a.py": "",
	} {
		if got := fileContext(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func testCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().UTC(), NotAfter: time.Now().UTC().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A file can hold many certificates, with text before and between them.
func TestManyBlocks(t *testing.T) {
	one, two := string(testCertificate(t)), string(testCertificate(t))
	agreement, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(agreement.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}))
	const private = "-----BEGIN PRIVATE KEY-----\nsynthetic-private-body\n-----END PRIVATE KEY-----\n"
	const parameters = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
	const request = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
	long := strings.Repeat("a license text that is long ", 10) + "\n"
	for name, test := range map[string]struct {
		text, want, gaps string
		limit            int
	}{
		"text before":          {"# us-east-2\r\n\r\n" + long + one, "ECC", "", 0},
		"a chain":              {one + "\nthe next one\n" + two + "the end\n", "ECC ECC", "", 0},
		"another kind of key":  {one + public, "ECC X25519", "", 0},
		"ends at a key":        {one + private + two, "ECC PKCS#8", afterKey, 0},
		"parameters and more":  {parameters + request + strings.ReplaceAll(private, "PRIVATE", "EC PRIVATE"), "ECC", pemParameters + ", " + pemOther + ", " + afterKey, 0},
		"ends in a first line": {one + "-----BEGIN CERTIF", "ECC", noPEMBlock, 0},
		"moved in":             {one + "  " + two, "ECC", pemUnclear, 0},
		"a list of old ones":   {one + "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n" + two, "ECC ECC", pemOther, 0},
		"a blank after END":    {strings.TrimSuffix(one, "\n") + " \n" + two, "ECC ECC", "", 0},
		"words about keys":     {"# The chain begins here. The private key is in the vault - safe.\n" + one + "# the chain begins above", "ECC", "", 0},
		"parameters, then key": {parameters + strings.ReplaceAll(private, "PRIVATE", "EC PRIVATE"), "ECC", "", 0},
		"a blank at the end":   {one + strings.Replace(two, "-----\n", "----- \n", 1), "ECC ECC", "", 0},
		"no last line end":     {one + strings.TrimSpace(two), "ECC ECC", "", 0},
		"old line ends":        {one + strings.ReplaceAll(two, "\n", "\r"), "ECC", "public PEM block was incomplete", 0},
		"not text in between":  {one + "\x00\n" + two, "ECC", noPEMBlock, 0},
		"exactly the limit":    {one + two, "ECC ECC", "", 2},
		"only parameters":      {parameters, "", pemParameters, 0},
		"a request":            {one + request + two + request, "ECC ECC", "PEM format is outside public metadata scope", 0},
		"one is broken":        {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + two, "ECC", "invalid X.509 certificate", 0},
		"no block":             {long + "synthetic-private-body", "", noPEMBlock, 0},
		"not text":             {"\x00\x01\n" + one, "", noPEMBlock, 0},
		"the limit":            {one + two + one, "ECC ECC", blocksLeft, 2},
	} {
		for _, file := range []string{"a.pem", "a.crt"} {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, file), []byte(test.text), 0o600); err != nil {
				t.Fatal(err)
			}
			options := Defaults()
			if test.limit != 0 {
				options.MaxFindings = test.limit
			}
			run := engine.NewRun("code", "synthetic", "test")
			if err := Scan(context.Background(), root, options, run); err != nil {
				t.Fatal(err)
			}
			var got, gaps []string
			prints := map[string]bool{}
			for _, item := range run.Observations {
				got = append(got, item.Algorithm)
				if prints[item.Fingerprint] {
					t.Errorf("%s: the same block twice", name)
				}
				prints[item.Fingerprint] = item.Fingerprint != ""
			}
			for _, gap := range run.Coverage.Skipped {
				if !strings.HasPrefix(gap.Reason, "no supported source") { // Said of every folder without findings.
					gaps = append(gaps, gap.Reason)
				}
			}
			if strings.Join(got, " ") != test.want || strings.Join(gaps, ", ") != test.gaps {
				t.Errorf("%s, %s: %v, gaps %v", name, file, got, gaps)
			}
		}
	}
}

// The body of a private key is never read, whatever the file looks like.
func TestKeysStayUnread(t *testing.T) {
	good := string(testCertificate(t))
	const body = "c3ludGhldGljLXByaXZhdGUtYm9keQ"
	block := func(name string) string {
		return "-----BEGIN " + name + "-----\n" + body + "\n-----END " + name + "-----\n"
	}
	key := block("PRIVATE KEY")
	for name, test := range map[string]struct {
		text  string
		found int // Certificates and private keys.
	}{
		"after text":              {"a note - with a dash\n" + key, 1},
		"after a certificate":     {good + key, 2},
		"moved in":                {"  key: " + key, 0},
		"old line ends":           {strings.ReplaceAll(key, "\n", "\r"), 1},
		"old line ends, second":   {good + strings.ReplaceAll(key, "\n", "\r"), 2},
		"windows line ends":       {strings.ReplaceAll(key, "\n", "\r\n"), 1},
		"one line":                {strings.ReplaceAll(key, "\n", `\n`), 1},
		"a blank after the line":  {good + strings.Replace(key, "-----\n", "----- \n", 1), 2},
		"a byte order mark":       {"\xef\xbb\xbf" + key, 0},
		"PGP":                     {good + block("PGP PRIVATE KEY BLOCK"), 1},
		"encrypted":               {block("ENCRYPTED PRIVATE KEY"), 1},
		"SSH2":                    {"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n" + body, 0},
		"small letters":           {"-----BEGIN private key-----\n" + body, 0},
		"PuTTY":                   {"PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + body, 0},
		"a JSON Web Key":          {`{"kty":"RSA","d":"` + body + `"}`, 0},
		"joined to a block":       {good + "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----" + block("OpenVPN Static key V1"), 1},
		"joined to text":          {good + "note\r" + strings.ReplaceAll(block("OpenVPN Static key V1"), "\n", "\r"), 1},
		"in an open block":        {"-----BEGIN CERTIFICATE-----\nAAAA\n  " + block("OpenVPN Static key V1"), 0},
		"in an open block, first": {"-----BEGIN CERTIFICATE-----\nAAAA\n" + block("OpenVPN Static key V1"), 0},
		"a secret key":            {"---- BEGIN SSH2 SECRET KEY ----\n" + body, 0},
		"a JSON Web Key, moved":   {"\xef\xbb\xbf \n {" + `"kty":"RSA","k":"0123456789","d":"` + body + `"}`, 0},
		"OpenVPN":                 {good + block("OpenVPN Static key V1"), 1},
		"a session":               {block("SSL SESSION PARAMETERS"), 0},
		"PKCS#12":                 {block("PKCS12"), 0},
		"after a block, no end":   {"-----BEGIN CERTIFICATE-----\nAAAA\n" + key + good, 0},
		"after a block, old ends": {"-----BEGIN CERTIFICATE-----\nAAAA\r" + strings.ReplaceAll(key, "\n", "\r"), 0},
		"after parameters":        {"-----BEGIN EC PARAMETERS-----\nAAAA\n-----END EC PARAMETERS-----\n" + block("EC PRIVATE KEY"), 1},
	} {
		for _, kind := range []string{"pem", "certificate", "key"} {
			input := bytes.NewBufferString(test.text)
			items, gaps := readMaterial(input, kind, int64(input.Len()), 100)
			if !strings.Contains(input.String(), body) {
				t.Errorf("%s, %s: the key was read, left %.60q", name, kind, input.String())
			}
			found := test.found
			if kind == "key" && name == "after text" {
				found = 0
			}
			if len(items) != found || found == 0 && len(gaps) == 0 {
				t.Errorf("%s, %s: %d found, gaps %v", name, kind, len(items), gaps)
			}
		}
	}
	// At any place in the pieces that are read, and after lines of any kind.
	for length := range 40 {
		for _, line := range []string{strings.Repeat("a", length), strings.Repeat("a", length) + "\n" + strings.Repeat("b", length), "a-\n" + strings.Repeat("b", length), strings.Repeat("a", length) + "\n-" + strings.Repeat("b", length)} {
			for _, header := range []string{"PRIVATE KEY", "X"} {
				input := bytes.NewBufferString("text\n" + line + "\n-----BEGIN " + header + "-----\n" + body)
				if items, gaps := readMaterial(input, "pem", int64(input.Len()), 100); !strings.Contains(input.String(), body) || len(items)+len(gaps) != 1 {
					t.Errorf("after %q the key was read, left %q, %v", line, input.String(), gaps)
				}
			}
		}
	}
	// Hostile files take no longer than others.
	start := time.Now()
	for _, text := range []string{strings.Repeat(" ", 1<<18), strings.Repeat("-", 1<<16), strings.Repeat("-BEGIN ", 1<<14), strings.Repeat("\n", 1<<16)} {
		for _, kind := range []string{"pem", "key"} {
			readMaterial(strings.NewReader(text), kind, int64(len(text)), 100)
		}
	}
	if took := time.Since(start); took > timeFactor*10*time.Second {
		t.Errorf("hostile files took %s", took)
	}
	// A file made for a key can hold a bare secret.
	for _, text := range []string{body, "\n" + body, good + body, good + "\n" + body + "\n"} {
		input := bytes.NewBufferString(text)
		if _, gaps := readMaterial(input, "key", int64(input.Len()), 100); !strings.Contains(input.String(), body[1:]) || len(gaps) != 1 {
			t.Errorf("a bare secret was read: left %q, gaps %v", input.String(), gaps)
		}
	}
	// Nothing is looked for after a container that is no PEM.
	if anotherPEM(engine.Observation{}, "DER key identity is unknown; payload was not opened") || anotherPEM(engine.Observation{Source: "der_certificate"}, "") {
		t.Error("a DER file was read on")
	}
}

// A scan that runs out of time says that it did not finish a file.
func TestDeadlineInKeyFile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	run := engine.NewRun("code", "synthetic", "test")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.pem"), testCertificate(t), 0o600); err != nil {
		t.Fatal(err)
	}
	folder, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	s := &scanner{ctx: ctx, root: folder, options: Defaults(), run: run}
	s.metadata("a.pem", entries[0], "pem")
	if len(run.Observations) != 0 || !slices.ContainsFunc(run.Coverage.Skipped, func(gap engine.Skip) bool { return gap.Reason == blocksLeft }) {
		t.Errorf("%+v", run.Coverage.Skipped)
	}
}

// A certificate with an old signature is two findings, and the limit counts both.
func TestLimitWithOldSignatures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var text []byte
	for i := range 5 {
		old := x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: x509.SHA1WithRSA}
		issuer := old
		issuer.Subject.CommonName = "issuer"
		der, err := x509.CreateCertificate(rand.Reader, &old, &issuer, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		text = append(text, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	for limit, want := range map[int]int{4: 4, 7: 7, 10: 10, 12: 10} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "a.pem"), text, 0o600); err != nil {
			t.Fatal(err)
		}
		options := Defaults()
		options.MaxFindings = limit
		run := engine.NewRun("code", "synthetic", "test")
		if err := Scan(context.Background(), root, options, run); err != nil {
			t.Fatal(err)
		}
		if len(run.Observations) != want || (len(run.Coverage.Skipped) == 0) != (limit >= 10) {
			t.Errorf("limit %d: %d findings, %+v", limit, len(run.Observations), run.Coverage.Skipped)
		}
	}
}

// Source code about secrets is read, and files that hold them are not.
func TestNamesOfSecrets(t *testing.T) {
	root := t.TempDir()
	const code = "import hashlib\nhashlib.md5(b'')\n"
	for _, name := range []string{"Media.Keyframes/a.py", "App.Environment/b.py", "secret_key.py", "secrets/c.py", ".env/d.py", ".envs/e.py", "prod.env.py"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options := Defaults()
	options.ShowPaths = true
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), root, options, run); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range run.Observations {
		got = append(got, item.Locator)
	}
	if strings.Join(got, " ") != "App.Environment/b.py Media.Keyframes/a.py secret_key.py secrets/c.py" || len(run.Coverage.Skipped) != 3 {
		t.Errorf("%v %+v", got, run.Coverage.Skipped)
	}
}
