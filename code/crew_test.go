// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// reportWith gives the whole report of a check, without the times in it.
func reportWith(t *testing.T, folder string, jobs int, change func(o *Options)) string {
	t.Helper()
	options := Defaults()
	options.ShowPaths, options.Jobs = true, jobs
	change(&options)
	run := engine.NewRun("code", "test", "test")
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	run.ID, run.StartedAt, run.EndedAt = "", time.Time{}, time.Time{}
	for i := range run.Observations {
		run.Observations[i].ObservedAt = time.Time{}
	}
	text, err := json.MarshalIndent(run, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func sameReport(t *testing.T, name, folder string, change func(o *Options)) {
	t.Helper()
	alone, together := reportWith(t, folder, 1, change), reportWith(t, folder, 7, change)
	if alone == together {
		return
	}
	a, b := strings.Split(alone, "\n"), strings.Split(together, "\n")
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			from := max(0, i-12)
			t.Fatalf("%s: line %d is not the same.\nOne after another:\n%s\nAt the same time:\n%s", name, i, strings.Join(a[from:min(i+6, len(a))], "\n"), strings.Join(b[from:min(i+6, len(b))], "\n"))
		}
	}
	t.Fatalf("%s: %d and %d lines", name, len(a), len(b))
}

// How many files are read at the same time must not change the report, also not
// near a limit, where it matters what is read first.
func TestJobsDoNotChangeTheReport(t *testing.T) {
	for _, folder := range []string{"testdata", "../accuracy/testdata", "../examples"} {
		sameReport(t, folder, folder, func(*Options) {})
		for _, most := range []int{1, 7, 60, 300} {
			sameReport(t, fmt.Sprintf("%s with %d findings", folder, most), folder, func(o *Options) { o.MaxFindings = most })
		}
		for _, most := range []int64{2_000, 40_000, 200_000, 1_000_000, 3_000_000} {
			sameReport(t, fmt.Sprintf("%s with %d bytes", folder, most), folder, func(o *Options) { o.MaxTotalBytes = most; o.MaxFileBytes = min(o.MaxFileBytes, most) })
		}
		for _, most := range []int{3, 50} {
			sameReport(t, fmt.Sprintf("%s with %d entries", folder, most), folder, func(o *Options) { o.MaxEntries = most })
		}
		sameReport(t, folder+" with small files", folder, func(o *Options) { o.MaxFileBytes = 900 })
		sameReport(t, folder+" and one folder deep", folder, func(o *Options) { o.MaxDepth = 1 })
	}
}

// Files that need others: constants, headers, modules, and calls with values.
func TestJobsDoNotChangeWhatFilesSayAboutEachOther(t *testing.T) {
	folder := t.TempDir()
	files := map[string]string{
		".quantum-check-ignore": "old/ # until 2099-01-01: goes away with the old shop\n",
		"go.mod":                "module example.com/shop\n",
		"src/lib.rs":            "mod keys;\n",
		"config/jwt.php":        "<?php\nreturn [\n    'algorithm' => 'RS256',\n];\n",
		"broken/half.go":        "package half\n\nfunc make( {\n",
		"broken/half.js":        "const crypto = require('crypto'); function ( {\n",
		"broken/zero.py":        "\x00\x01\x02",
		"tls/nginx.conf":        "server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n",
	}
	for i := range 40 {
		files[fmt.Sprintf("app/sizes%d.py", i)] = fmt.Sprintf("KEY_SIZE = %d\nMETHOD = 'RS%d'\n", 1024+1024*(i%4), 256+128*(i%3))
		files[fmt.Sprintf("app/keys%d.py", i)] = fmt.Sprintf("import jwt\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nfrom app.sizes%d import KEY_SIZE, METHOD\n\ndef make(bits=KEY_SIZE):\n    return rsa.generate_private_key(public_exponent=65537, key_size=bits)\n\ndef sign(data, key):\n    return jwt.encode(data, key, algorithm=METHOD)\n", (i+3)%40)
		files[fmt.Sprintf("app/use%d.py", i)] = fmt.Sprintf("from app.keys%d import make, sign\n\nmake(%d)\nmake()\nsign({}, make(3072))\n", (i+7)%40, 1024+1024*(i%3))
		files[fmt.Sprintf("web/sizes%d.js", i)] = fmt.Sprintf("module.exports = { BITS: %d, ALG: 'ES%d' };\n", 2048+1024*(i%2), 256+128*(i%2))
		files[fmt.Sprintf("web/keys%d.js", i)] = fmt.Sprintf("const crypto = require('crypto');\nconst { BITS, ALG } = require('./sizes%d');\nexports.make = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits || BITS });\nexports.hash = (strong) => crypto.createHash(strong ? 'sha256' : 'md5');\nexports.alg = ALG;\n", (i+5)%40)
		files[fmt.Sprintf("web/use%d.ts", i)] = fmt.Sprintf("import { make, hash } from './keys%d';\nmake(1024);\nhash(false);\n", (i+9)%40)
		files[fmt.Sprintf("pkg%d/keys.go", i)] = fmt.Sprintf("package pkg%d\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nconst Bits = %d\n\nfunc Make(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }\n", i, 2048+1024*(i%3))
		files[fmt.Sprintf("pkg%d/use.go", i)] = fmt.Sprintf("package pkg%d\n\nimport other \"example.com/shop/pkg%d\"\n\nfunc use() { other.Make(other.Bits); Make(1024) }\n", i, (i+1)%40)
		files[fmt.Sprintf("native/sizes%d.h", i)] = fmt.Sprintf("#include <openssl/rsa.h>\n#define RSA_BITS_%d %d\n", i, 1024+1024*(i%3))
		files[fmt.Sprintf("native/keys%d.c", i)] = fmt.Sprintf("#include \"sizes%d.h\"\n\nvoid make(EVP_PKEY_CTX *ctx) {\n    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, RSA_BITS_%d);\n}\n", i, i)
		files[fmt.Sprintf("java/Sizes%d.java", i)] = fmt.Sprintf("package shop;\n\npublic class Sizes%d {\n    public static final int BITS = %d;\n}\n", i, 1024+1024*(i%3))
		files[fmt.Sprintf("java/Keys%d.java", i)] = fmt.Sprintf("package shop;\n\nimport java.security.KeyPairGenerator;\n\nclass Keys%d {\n    void make() throws Exception {\n        KeyPairGenerator one = KeyPairGenerator.getInstance(\"RSA\");\n        one.initialize(Sizes%d.BITS);\n    }\n}\n", i, (i+2)%40)
		files[fmt.Sprintf("src/keys%d.rs", i)] = fmt.Sprintf("use rsa::RsaPrivateKey;\n\npub const BITS: usize = %d;\n\npub fn make() {\n    let mut rng = rand::thread_rng();\n    RsaPrivateKey::new(&mut rng, BITS).unwrap();\n}\n", 2048+1024*(i%3))
		files[fmt.Sprintf("ruby/keys%d.rb", i)] = fmt.Sprintf("require 'openssl'\nrequire_relative 'sizes%d'\n\ndef make\n  OpenSSL::PKey::RSA.new(Sizes%d::BITS)\nend\n", i, i)
		files[fmt.Sprintf("ruby/sizes%d.rb", i)] = fmt.Sprintf("module Sizes%d\n  BITS = %d\nend\n", i, 1024+1024*(i%3))
		files[fmt.Sprintf("net/Sizes%d.cs", i)] = fmt.Sprintf("namespace Shop.Sizes%d;\n\npublic static class Lengths%d\n{\n    public const int Bits = %d;\n}\n", i, i, 1024+1024*(i%3))
		files[fmt.Sprintf("net/Keys%d.cs", i)] = fmt.Sprintf("global using Shop.Sizes%d;\nusing System.Security.Cryptography;\n\nclass Keys%d\n{\n    RSA Make() => RSA.Create(Lengths%d.Bits);\n}\n", (i+1)%40, i, (i+4)%40)
		files[fmt.Sprintf("old/keys%d.py", i)] = "import hashlib\nhashlib.md5(b'')\n"
	}
	for name, content := range files {
		place := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(place), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	all := reportWith(t, folder, 7, func(*Options) {})
	for _, sign := range []string{`"key_bits": 3072`, `"key_bits": 1024`, `"callers"`, `"algorithm": "ECC"`, `"one_of_several": true`, "goes away with the old shop"} {
		if !strings.Contains(all, sign) {
			t.Errorf("the report has no %s, so this test does not say much", sign)
		}
	}
	sameReport(t, "all", folder, func(*Options) {})
	for _, most := range []int{1, 90, 200, 333, 400} {
		sameReport(t, fmt.Sprintf("%d findings", most), folder, func(o *Options) { o.MaxFindings = most })
	}
	for _, most := range []int64{20_000, 60_000, 90_000, 120_000, 200_000} {
		sameReport(t, fmt.Sprintf("%d bytes", most), folder, func(o *Options) { o.MaxTotalBytes, o.MaxFileBytes = most, 20_000 })
	}
	sameReport(t, "some files", folder, func(o *Options) {
		o.OnlyFiles = []string{"app/keys3.py", "web/keys4.js", "pkg5/use.go", "native/keys6.c", "java/Keys7.java"}
	})
}

// A mistake in a reader costs one file, as without helpers.
func TestMistakeInAHelper(t *testing.T) {
	folder := t.TempDir()
	for i := range 30 {
		if err := os.WriteFile(filepath.Join(folder, fmt.Sprintf("a%d.js", i)), fmt.Appendf(nil, "require('crypto').createHash('md5') // %d\n", i), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func(before bool) { panicsEndScan = before }(panicsEndScan)
	panicsEndScan = false
	fails := func(o *Options) {
		o.JavaScriptAtOnce = true
		o.JavaScriptParser = func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
			if strings.Contains(string(content), "// 7") {
				panic("a mistake")
			}
			return scanJavaScriptContext(ctx, content, limit)
		}
	}
	sameReport(t, "a mistake", folder, fails)
	if all := reportWith(t, folder, 7, fails); strings.Count(all, readerFailed) != 1 {
		t.Errorf("not one file with a mistake:\n%s", all)
	}
}

// When the check is stopped, the helpers end too, and what was found is there.
func TestStopWithHelpers(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	options := Defaults()
	options.Jobs, options.JavaScriptAtOnce = 7, true
	options.JavaScriptParser = func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
		cancel(engine.ErrStoppedByUser)
		return nil, false, jsDeadlineGap
	}
	run := engine.NewRun("code", "test", "test")
	if err := Scan(ctx, "../accuracy/testdata", options, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Coverage.Skipped) == 0 {
		t.Error("the report does not say that the check was stopped")
	}
}
