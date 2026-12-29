// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestFileContext(t *testing.T) {
	for name, want := range map[string]string{
		"src/app.py":                               "",
		"tests/keys.py":                            "test",
		"src/test/java/a/KeyIT.java":               "test",
		"web/__tests__/a.js":                       "test",
		"a/testdata/x.pem":                         "test",
		"spec/fixtures/a.rb":                       "test",
		"pkg/keys_test.go":                         "test",
		"app/test_keys.py":                         "test",
		"app/keys_test.py":                         "test",
		"web/login.test.ts":                        "test",
		"web/login.spec.js":                        "test",
		"src/KeysTest.java":                        "", // Only its folder tells.
		"src/KeysTests.cs":                         "",
		"MyApp.Tests/KeyTests.cs":                  "test",
		"MyApp.UnitTests/A.cs":                     "test",
		"app/src/test/java/com/acme/KeysTest.java": "test",
		// Below src/main, and in the package names of Java and Kotlin, these
		// folder names are part of the product.
		"src/main/java/com/example/app/Keys.java":             "",
		"src/main/java/com/acme/spec/Keys.java":               "",
		"src/main/java/com/acme/crypto/SelfTest.java":         "",
		"src/main/resources/test/a.pem":                       "",
		"com/example/Keys.java":                               "",
		"org/acme/vendor/Keys.kt":                             "",
		"examples/java/com/acme/A.java":                       "example",
		"web/example/a.js":                                    "example",
		"lib/vendor/a.js":                                     "vendored",
		"src/main/webapp/app/login.spec.ts":                   "test",
		"sdks/java/io/kafka/src/test/java/org/x/KeyTest.java": "test",
		"app/src/androidTest/java/com/acme/Keys.kt":           "test",
		"shared/src/commonTest/kotlin/Keys.kt":                "test",
		"shared/src/androidHostTest/kotlin/a/Keys.kt":         "test",
		"shared/src/commonMain/kotlin/example/Keys.kt":        "",
		"example/src/commonMain/kotlin/a/Keys.kt":             "example",
		"app/src/testFixtures/java/com/acme/Keys.java":        "test",
		"src/SpeedTest/Keys.java":                             "",
		"src/SpeedTest/com/acme/Keys.java":                    "",
		"src/Test/java/com/acme/Keys.java":                    "test",
		"src/testimonials/Keys.java":                          "",
		"src/Latest.java":                                     "",
		"src/contest.py":                                      "",
		"src/test.go":                                         "",
		"src/testing/a.go":                                    "",
		"examples/shop/a.js":                                  "example",
		"docs/samples/a.py":                                   "example",
		"vendor/github.com/x/a.go":                            "vendored",
		"third_party/x/a.c":                                   "vendored",
		"vendor/x/tests/a_test.go":                            "vendored",
		"Tests/a.py":                                          "test",
		"src/key_test.c":                                      "test",
		"src/test_key.cpp":                                    "test",
		"src/key_unittest.cc":                                 "test",
		"src/latest.h":                                        "",
		"src/contest.c":                                       "",
		"src/3rdparty/x/a.c":                                  "vendored",
		"src/thirdparty/x/a.hpp":                              "vendored",
		"src/thirdparty/x/a.js":                               "",
		"src/SpeedTest.php":                                   "",
		"tests/KeyTest.php":                                   "test",
		"vendor/acme/keys/src/Key.php":                        "vendored",
		"src/Vault.t.sol":                                     "test",
		"src/Vault.sol":                                       "",
		"script/Deploy.s.sol":                                 "",
		"lib/solady/src/utils/ECDSA.sol":                      "vendored",
		"lib/openzeppelin-contracts/contracts/access/A.sol":   "vendored",
		"packages/a/lib/solmate/src/tokens/ERC20.sol":         "vendored",
		"src/lib/ECDSA.sol":                                   "",
		"contracts/lib/math/ECDSA.sol":                        "",
		"lib/keys/src/key.js":                                 "",
	} {
		if got := fileContext(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func readPatterns(text string) (*ignoreList, []string) {
	return readIgnoreFile(strings.NewReader(text), 8<<20, defaultIgnoreWildcards, "2026-12-20")
}

func (r ignoreRules) size() int { return len(r.plain) + len(r.globs) }

func TestIgnoreFile(t *testing.T) {
	patterns, notes := readPatterns(strings.Join([]string{
		"# generated",
		"gen/",
		"*.min.js",
		"/build",
		"docs/**/old",
		"**/legacy.py",
		"!keep.js",
		"[bad",
		"/",
		"../up",
		"  ",
	}, "\n"))
	if patterns.active.size() != 5 || len(notes) != 4 || !strings.Contains(notes[0], "Line 7 of .quantum-check-ignore") {
		t.Fatalf("%d patterns, notes %q", patterns.active.size(), notes)
	}
	for name, want := range map[string]int{
		"gen/a.go":            2,
		"src/gen/a.go":        2,
		"gen":                 0, // A file named gen is not a folder.
		"web/app.min.js":      3,
		"web/app.js":          0,
		"build/a.py":          4,
		"src/build/a.py":      0,
		"docs/old/a.py":       5,
		"docs/a/b/old/x.conf": 5,
		"legacy.py":           6,
		"a/b/legacy.py":       6,
		"keep.js":             0,
	} {
		if got := int(patterns.active.match(context.Background(), name)); got != want {
			t.Errorf("%s: got line %d, want %d", name, got, want)
		}
	}

	// Many ** in a row, against a deep path, must not take long.
	deep := strings.Repeat("a/", 60) + "b.py"
	slow, _ := readPatterns(strings.Repeat("**/", 40) + "z?z\n" + strings.Repeat("*/**/", 30) + "c/**/zzz\na/**/a/**/b.py\n")
	if slow.active.size() != 3 || len(slow.active.globs[0].parts) != 2 {
		t.Fatalf("%+v", slow)
	}
	if got := slow.active.match(context.Background(), deep); got != 3 {
		t.Errorf("deep path: got line %d", got)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if got := patterns.active.match(stopped, "web/app.min.js"); got != 0 {
		t.Error("after the deadline nothing is ignored, so every finding counts")
	}
	long := strings.Repeat("a", 70<<10)
	if patterns, notes := readPatterns("one\n" + long + "\ntwo\n"); patterns.active.size() != 1 || len(notes) != 1 {
		t.Fatalf("a long line: %d patterns, %q", patterns.active.size(), notes)
	}
}

func TestCommentMarks(t *testing.T) {
	for _, tc := range []struct {
		name, language, content string
		want                    map[int]string
	}{
		{"python line", "python", "a = 1  # quantum-check: ignore\n", map[int]string{1: markerReason}},
		{"python above", "python", "# Quantum-Check: Ignore: only for tests\nkey = rsa()\n",
			map[int]string{1: "only for tests", 2: "only for tests"}},
		{"in a string", "python", "s = 'quantum-check: ignore'; key = rsa()\n", map[int]string{}},
		{"in a string, then a comment", "python", "s = 'quantum-check: ignore'; key = rsa()  # quantum-check: ignore: real\n",
			map[int]string{1: "real"}},
		{"java block", "java", "/* quantum-check: ignore: legacy partner API */\nKeyPairGenerator.getInstance(\"RSA\");\n",
			map[int]string{1: "legacy partner API", 2: "legacy partner API"}},
		{"the reason ends with the comment", "java",
			"/* quantum-check: ignore: legacy */ String pw = \"hunter2\"; KeyPairGenerator.getInstance(\"RSA\");\n",
			map[int]string{1: "legacy"}},
		{"code before the comment does not mark the next line", "typescript",
			"a(); // quantum-check: ignore\nb();\n", map[int]string{1: markerReason}},
		{"regular expression", "javascript",
			"const re = /quantum-check: ignore/; generateKeyPairSync('rsa', {})\n", map[int]string{}},
		{"go", "go", "x := \"quantum-check: ignore\"\n// quantum-check: ignore\nrsa.GenerateKey(r, 2048)\n",
			map[int]string{2: markerReason, 3: markerReason}},
		{"a lone carriage return ends a Python line", "python",
			"x = 1\rkey2 = rsa()\n# quantum-check: ignore: next\nkey3 = rsa()\n", map[int]string{3: "next", 4: "next"}},
		{"but not a Go line", "go",
			"x := 1\r// quantum-check: ignore\nrsa.GenerateKey(r, 2048)\n", map[int]string{1: markerReason}},
		{"settings", "", "ssl_protocols TLSv1;   # quantum-check: ignore\n# quantum-check:ignore\nssl_ciphers RC4;\n",
			map[int]string{1: markerReason, 2: markerReason, 3: markerReason}},
		{"settings without a comment", "", "server_name quantum-check: ignore;\n", map[int]string{}},
		{"settings with the marker in quotes", "", "ssl_protocols TLSv1; add_header X \"# quantum-check: ignore\";\n", map[int]string{}},
		{"a # inside a word", "", "url=https://a.example/#quantum-check: ignore\n", map[int]string{}},
		{"settings without a space", "", "ssl_protocols TLSv1;# quantum-check: ignore\n", map[int]string{1: markerReason}},
		{"settings with an escaped quote", "", "log_format a \"\\\"\"; # quantum-check: ignore\n", map[int]string{1: markerReason}},
		{"settings with a semicolon comment", "", "; quantum-check: ignore: old\nMinProtocol = TLSv1\n", map[int]string{1: "old", 2: "old"}},
		{"regular expression at the start of a line", "javascript", "/quantum-check: ignore/.test(s) && generateKeyPairSync('rsa', {})\n", map[int]string{}},
		{"comment after a regular expression", "javascript", "x = /a/ // quantum-check: ignore\n", map[int]string{1: markerReason}},
		{"JSX at the start of a line", "typescript", "const a = (\n  <p>quantum-check: ignore: from JSX</p>); generateKeyPairSync('rsa', {});\n", map[int]string{}},
		{"C# directive", "csharp", "#region quantum-check: ignore\nRSA.Create();\n", map[int]string{}},
		{"Go raw string that ends in a backslash", "go", "package a\nvar p = `C:\\keys\\` // quantum-check: ignore\n", map[int]string{2: markerReason}},
		{"Go comment over two lines", "go", "package a\n/* first\r\n quantum-check: ignore: both */\nvar a = 1\n", map[int]string{3: "both", 4: "both"}},
		{"an arrow in the reason", "python", "# quantum-check: ignore: old --> new\n", map[int]string{1: "old --> new", 2: "old --> new"}},
		{"byte order mark in settings", "", "\xef\xbb\xbf# quantum-check: ignore\nssl_protocols TLSv1;\n", map[int]string{1: markerReason, 2: markerReason}},
		{"byte order mark in source", "python", "\xef\xbb\xbf# quantum-check: ignore\nkey = rsa()\n", map[int]string{1: markerReason, 2: markerReason}},
		{"byte order mark in Go", "go", "\xef\xbb\xbf// quantum-check: ignore\npackage a\n", map[int]string{1: markerReason, 2: markerReason}},
		{"another word", "python", "# quantum-check: ignored\n", map[int]string{}},
		{"windows lines", "python", "# quantum-check: ignore: x\r\nkey = rsa()\r\n", map[int]string{1: "x", 2: "x"}},
		{"none", "python", "key = rsa()\n", nil},
	} {
		got := commentMarks(context.Background(), []byte(tc.content), tc.language)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			continue
		}
		for line, reason := range tc.want {
			if got[line].reason != reason || got[line].until != "" {
				t.Errorf("%s: line %d is %q, want %q", tc.name, line, got[line], reason)
			}
		}
	}
	if reason := cleanReason(" a\x00b " + strings.Repeat("c", 300)); len(reason) != 200 || strings.ContainsRune(reason, 0) {
		t.Errorf("%q", reason)
	}
}

// Marks and matching take time in proportion to the file. Work that grows with
// the square of the size would run into these deadlines.
func TestMarksStayQuick(t *testing.T) {
	const size = 2 << 20
	many := strings.Repeat("quantum-check: ignore ", size/22)
	for name, tc := range map[string][2]string{
		"settings value":   {"", "ssl_protocols TLSv1; add_header X \"" + many + "\"; # quantum-check: ignore\n"},
		"settings comment": {"", "ssl_protocols TLSv1; # " + many + "\n"},
		"JSX text":         {"typescript", "const a = <p>" + many + "</p>; // quantum-check: ignore\n"},
		"many comments":    {"typescript", strings.Repeat("a();/* quantum-check: ignore */", size/31) + "\n"},
		"go comments":      {"go", "package a; " + strings.Repeat("/* quantum-check: ignore */", size/27) + "\n"},
		"many lines":       {"python", strings.Repeat("a()  # quantum-check: ignore\n", size/29)},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*10*time.Second)
		if marks := commentMarks(ctx, []byte(tc[1]), tc[0]); len(marks) == 0 || marks[1].reason != markerReason {
			t.Errorf("%s: %d marks", name, len(marks))
		}
		cancel()
	}
	patterns, _ := readPatterns(strings.Repeat("gen/a/*.py\n", 200))
	ctx, cancel := context.WithTimeout(context.Background(), timeFactor*10*time.Second)
	defer cancel()
	for range 20000 {
		patterns.match(ctx, "src/app/module/file.py")
	}
	if ctx.Err() != nil {
		t.Error("200 patterns and 20,000 files took more than 10 seconds")
	}
}

// Findings of real settings carry advice that fits the directive.
func TestSettingsReplacements(t *testing.T) {
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"nginx.conf":    "ssl_protocols TLSv1;\nssl_ciphers RC4:MD5:NULL-SHA:EXP-X:DES-CBC3-SHA;\n",
		"sshd_config":   "KexAlgorithms diffie-hellman-group1-sha1\nMACs hmac-sha1,hmac-md5\nCiphers 3des-cbc\n",
		"src/marked.py": "import hashlib\na = hashlib.md5(b'', usedforsecurity=False)  # quantum-check: ignore: file name\n",
	}, options)
	// A site file named like Rust code has the comments of settings.
	site := scanTree(t, map[string]string{"sites-enabled/shop.rs": "ssl_protocols TLSv1; # quantum-check: ignore: old tills\n"}, options)
	if len(site.Observations) != 1 || site.Observations[0].IgnoreReason != "old tills" {
		t.Errorf("%+v", site.Observations)
	}
	const suites = "remove it, and use cipher suites with AES-GCM or ChaCha20-Poly1305"
	want := map[string]string{
		"nginx.conf:1 legacy TLS":  "TLS 1.3, which post quantum key exchange needs, or TLS 1.2 at least",
		"nginx.conf:2 RC4":         suites,
		"nginx.conf:2 MD5":         suites,
		"nginx.conf:2 3DES":        suites,
		"nginx.conf:2 legacy TLS":  suites,
		"sshd_config:1 SHA-1":      "remove it, and use SSH methods with SHA-256 or stronger",
		"sshd_config:2 HMAC-SHA-1": "HMAC-SHA-256",
		"sshd_config:2 MD5":        "HMAC-SHA-256",
		"sshd_config:3 3DES":       suites,
		"src/marked.py:2 MD5":      "", // The code says that it is not for security.
	}
	found := map[string]bool{}
	for _, item := range run.Observations {
		where := item.Locator + ":" + strconv.Itoa(item.Line) + " " + item.Algorithm
		found[where] = true
		if advice, known := want[where]; !known || item.ReplaceWith != advice {
			t.Errorf("%s: %q, want %q", where, item.ReplaceWith, advice)
		}
	}
	if len(found) != len(want) {
		t.Errorf("found %v", found)
	}
}

func TestFileLines(t *testing.T) {
	// The digest of a line is the same with other spaces and line breaks.
	unix := fileLines([]byte("a\nkey  =  rsa()\n"), true)
	mac := fileLines([]byte("a\rkey = rsa()\r"), true)
	windows := fileLines([]byte("a\r\nkey = rsa()\r\n"), false)
	if unix(2) != mac(2) || unix(2) != windows(2) || unix(2) == unix(1) || unix(9) != "" {
		t.Error("line digests differ")
	}
	if fileLines([]byte("a\rb"), false)(1) == fileLines([]byte("a"), false)(1) {
		t.Error("a Go line goes on after a lone carriage return")
	}
}

// scanTree writes the files and checks the folder.
func scanTree(t *testing.T, files map[string]string, options Options) *engine.Run {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), root, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

const pythonKey = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"

func TestMarkedFindings(t *testing.T) {
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"src/app.py":          pythonKey,
		"src/marked.py":       pythonKey + "other = rsa.generate_private_key(65537, 3072)  # quantum-check: ignore: signs test data\n",
		"tests/test_keys.py":  pythonKey,
		"vendor/lib/keys.py":  pythonKey,
		"examples/demo.py":    pythonKey,
		"generated/keys.py":   pythonKey,
		IgnoreFile:            "generated/\n!nothing\n",
		"server/nginx.conf":   "ssl_protocols TLSv1; # quantum-check: ignore\n",
		"server/package.json": "{\n  \"dependencies\": {\"node-forge\": \"1.3.1\", \"x\": \"# quantum-check: ignore\"}\n}\n",
	}, options)
	found := map[string]engine.Observation{}
	for _, item := range run.Observations {
		if item.MatchKey == "" || len(item.MatchKey) != 64 {
			t.Errorf("%s has no match key", item.Locator)
		}
		found[item.Locator+":"+strconv.Itoa(item.Line)] = item
	}
	for where, want := range map[string]struct {
		context, by string
		counts      bool
	}{
		"src/app.py:2":         {"", "", true},
		"src/marked.py:2":      {"", "", true},
		"src/marked.py:3":      {"", "comment", false},
		"tests/test_keys.py:2": {"test", "", false},
		"vendor/lib/keys.py:2": {"vendored", "", false},
		"examples/demo.py:2":   {"example", "", false},
		"generated/keys.py:2":  {"", "file", false},
		"server/nginx.conf:1":  {"", "comment", false},
	} {
		item, ok := found[where]
		if !ok {
			t.Errorf("%s is missing from %v", where, keys(found))
			continue
		}
		if item.Context != want.context || item.IgnoredBy != want.by || item.Ignored != (want.by != "") || run.Counts(item) != want.counts {
			t.Errorf("%s: %+v", where, item)
		}
		if item.ReplaceWith == "" {
			t.Errorf("%s has no suggested replacement", where)
		}
	}
	if reason := found["src/marked.py:3"].IgnoreReason; reason != "signs test data" {
		t.Errorf("reason %q", reason)
	}
	if reason := found["generated/keys.py:2"].IgnoreReason; reason != "matches line 1 of .quantum-check-ignore" {
		t.Errorf("reason %q", reason)
	}
	json := 0
	for _, item := range run.Observations {
		if strings.HasPrefix(item.Locator, "server/package.json") {
			json++
			if item.Ignored {
				t.Error("JSON has no comments, so nothing in it is marked")
			}
		}
	}
	if json == 0 {
		t.Error("package.json gave no finding, so the test checks nothing")
	}
	if !strings.Contains(strings.Join(run.Limitations, " "), "Line 2 of .quantum-check-ignore was not used") {
		t.Error(run.Limitations)
	}
	if found["src/app.py:2"].MatchKey == found["tests/test_keys.py:2"].MatchKey {
		t.Error("the same line in another file needs another key")
	}

	// Lines that move keep their key; a changed line gets a new one.
	moved := scanTree(t, map[string]string{"src/app.py": "\n\n" + strings.Replace(pythonKey, "key = ", "key   =  ", 1)}, options)
	changed := scanTree(t, map[string]string{"src/app.py": strings.Replace(pythonKey, "2048", "4096", 1)}, options)
	if moved.Observations[0].MatchKey != found["src/app.py:2"].MatchKey {
		t.Error("a moved line got a new key")
	}
	if changed.Observations[0].MatchKey == found["src/app.py:2"].MatchKey {
		t.Error("a changed line kept its key")
	}
	hidden := scanTree(t, map[string]string{"src/app.py": pythonKey}, Defaults())
	if hidden.Observations[0].Locator == "src/app.py" || hidden.Observations[0].MatchKey != found["src/app.py:2"].MatchKey {
		t.Error("the key must not depend on --show-paths")
	}
}

func TestIgnoreFileProblems(t *testing.T) {
	run := scanTree(t, map[string]string{"a.py": pythonKey, IgnoreFile + "/x": ""}, Defaults())
	if !strings.Contains(strings.Join(run.Limitations, " "), "not a regular file") || len(run.Coverage.Skipped) != 0 {
		t.Error(run.Limitations, run.Coverage.Skipped)
	}
	if run.Status(true) != 1 {
		t.Error("a problem with the ignore file must not change the result")
	}
}

func TestNotForSecurity(t *testing.T) {
	scan := boundedSource(context.Background(), "python")
	found, _, _ := scan([]byte(strings.Join([]string{
		"import hashlib",
		"a = hashlib.md5(data, usedforsecurity=False)",
		"b = hashlib.new('sha1', data, usedforsecurity=False)",
		"c = hashlib.md5(data)",
		"d = hashlib.sha1(data, usedforsecurity=True)",
		"e = hashlib.md5(data, usedforsecurity=flag)",
		"f = hashlib.md5(\n    data,\n    usedforsecurity=False,\n)",
		"g = other.md5(data, usedforsecurity=False)",
	}, "\n")), 100)
	var got []string
	for _, item := range found {
		got = append(got, strconv.Itoa(item.Line)+" "+item.Algorithm+" "+item.Result+" "+item.IgnoredBy)
	}
	want := "2 MD5 unknown code,3 SHA-1 unknown code,4 MD5 unknown ,5 SHA-1 unknown ,6 MD5 unknown ,7 MD5 unknown code"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(got, ","), want)
	}
	// It is listed and does not count, with no replacement to suggest.
	if !found[0].Ignored || found[0].IgnoreReason != notForSecurity || engine.Replacement(found[0]) != "" || engine.Replacement(found[2]) == "" {
		t.Errorf("%+v", found[0])
	}
	run := &engine.Run{Observations: found}
	if run.Counts(found[0]) || !run.Counts(found[2]) {
		t.Error("a hash marked usedforsecurity=False must not count")
	}
}

func keys(found map[string]engine.Observation) []string {
	var list []string
	for key := range found {
		list = append(list, key)
	}
	return list
}
