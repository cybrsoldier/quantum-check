// SPDX-License-Identifier: Apache-2.0

package code

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// checkOf writes what counts: the place, the method, its size and what is said
// about it.
func checkOf(run *engine.Run) string {
	var out []string
	for _, item := range run.Observations {
		if item.Kind == engine.Named || item.Kind == engine.Inventory && item.Algorithm != "" {
			continue
		}
		line := fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm)
		if item.Bits != 0 {
			line += fmt.Sprint(" ", item.Bits)
		}
		if item.Ignored {
			line += " ignored: " + item.IgnoreReason
		} else if item.IgnoreUntil != "" {
			line += " was ignored until " + item.IgnoreUntil
		}
		if item.New != nil && *item.New {
			line += " new"
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// A mark at the values also stands for the call that gets them, when all of
// the values that lead to a finding have one.
func TestMarksAtTheValues(t *testing.T) {
	const rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	const mark = "  # quantum-check: ignore"
	for title, one := range map[string]struct {
		files map[string]string
		want  string
	}{
		"both": {map[string]string{"a.py": rsa + "SIZES = {\n    \"a\": 1024," + mark + ": till\n    \"b\": 2048," + mark + ": shop\n}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n"},
			"a.py:7 RSA 1024 ignored: till, a.py:7 RSA 2048 ignored: shop"},
		"one": {map[string]string{"a.py": rsa + "SIZES = {\n    \"a\": 1024," + mark + ": till\n    \"b\": 2048,\n}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n"},
			"a.py:7 RSA 1024 ignored: till, a.py:7 RSA 2048"},
		"a day that is over": {map[string]string{"a.py": rsa + "def f(old):\n    size = 3072\n    if old:\n        size = 1024" + mark + " until 2020-01-31: till\n    return rsa.generate_private_key(65537, size)\n"},
			"a.py:6 RSA 1024 was ignored until 2020-01-31, a.py:6 RSA 3072"},
		"the first day counts": {map[string]string{"a.py": rsa + "def f(old, new):\n    size = 3072\n    if old:\n        size = 1024" + mark + " until 2099-01-31: till\n    elif new:\n        size = 1024" + mark + " until 2020-01-31: shop\n    return rsa.generate_private_key(65537, size)\n"},
			"a.py:8 RSA 1024 was ignored until 2020-01-31, a.py:8 RSA 3072"},
		"the same value twice": {map[string]string{"a.py": rsa + "def f(old, new):\n    size = 3072\n    if old:\n        size = 1024" + mark + ": till\n    elif new:\n        size = 1024\n    return rsa.generate_private_key(65537, size)\n"},
			"a.py:8 RSA 1024, a.py:8 RSA 3072"},
		"another file": {map[string]string{"a.py": rsa + "from sizes import OLD, NEW\ndef f(old):\n    return rsa.generate_private_key(65537, OLD if old else NEW)\n", "sizes.py": "OLD = 1024" + mark + ": till\nNEW = 3072\n"},
			"a.py:4 RSA 1024 ignored: till, a.py:4 RSA 3072"},
		"the mark at the call": {map[string]string{"a.py": rsa + "def f(old):\n    size = 1024 if old else 3072" + mark + ": till\n    return rsa.generate_private_key(65537, size)" + mark + ": shop\n"},
			"a.py:4 RSA 1024 ignored: shop, a.py:4 RSA 3072 ignored: shop"},
		"Ruby": {map[string]string{"a.rb": "require \"openssl\"\ndef f(old)\n  size = 3072" + mark + ": till\n  size = 1024 if old" + mark + ": till\n  OpenSSL::PKey::RSA.new(size)\nend\n"},
			"a.rb:5 RSA 1024 ignored: till, a.rb:5 RSA 3072 ignored: till"},
		"Ruby, one": {map[string]string{"a.rb": "require \"openssl\"\ndef f(old)\n  size = 3072\n  size = 1024 if old" + mark + ": till\n  OpenSSL::PKey::RSA.new(size)\nend\n"},
			"a.rb:5 RSA 1024, a.rb:5 RSA 3072"},
	} {
		shown := Defaults()
		shown.ShowPaths = true
		if got := checkOf(scanFiles(t, one.files, shown)); got != one.want {
			t.Errorf("%s: got %s, want %s", title, got, one.want)
		}
	}
}

// Another size in a table or in another file is something new, although the
// line of the call stays the same. What an older version showed without its
// size is not.
func TestChoicesWithABaseline(t *testing.T) {
	const keys = "from cryptography.hazmat.primitives.asymmetric import rsa\nimport sizes\nSIZES = {\"a\": sizes.TILL, \"b\": 3072}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n"
	const java = "import java.security.*;\nclass Keys {\n  void f(KeyPairGenerator g) throws Exception {\n    KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSA\");\n    k.initialize(Sizes.TILL);\n    MessageDigest.getInstance(Sizes.SUM);\n  }\n}\n"
	const sizes = "class Sizes {\n  static final int TILL = 4096;\n  static final String SUM = \"SHA-256\";\n}\n"
	const sums = "const crypto = require('crypto');\nconst settings = require('./settings');\nexports.sum = (data) => crypto.createHash(settings.HASH).update(data).digest('hex');\n"
	shown := Defaults()
	shown.ShowPaths = true
	before := map[string]string{"keys.py": keys, "sizes.py": "TILL = 4096\n", "Keys.java": java, "Sizes.java": sizes, "sums.js": sums, "settings.js": "module.exports = {\n  HASH: 'sha256',\n};\n"}
	saved := func(change func(map[string]any)) *engine.Baseline {
		t.Helper()
		data, err := json.Marshal(scanFiles(t, before, shown))
		if err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		change(report)
		if data, err = json.Marshal(report); err != nil {
			t.Fatal(err)
		}
		baseline, err := engine.ReadBaseline(data)
		if err != nil {
			t.Fatal(err)
		}
		return baseline
	}
	now := saved(func(map[string]any) {})
	older := saved(func(report map[string]any) { // As a version that did not look for the values writes it.
		report["rules"] = "version-three.26"
		var kept []any
		lines := map[string]bool{}
		for _, one := range report["observations"].([]any) {
			item := one.(map[string]any)
			if key, found := item["line_key"].(string); found {
				if lines[key] {
					continue
				}
				lines[key], item["match_key"] = true, key
				delete(item, "line_key")
				delete(item, "key_bits")
			}
			kept = append(kept, item)
		}
		report["observations"] = kept
	})
	for title, one := range map[string]struct {
		baseline *engine.Baseline
		change   map[string]string
		only     []string
		want     string
	}{
		"nothing changed":         {baseline: now},
		"a lower size":            {baseline: now, change: map[string]string{"sizes.py": "TILL = 1024\n"}, want: "keys.py:5 RSA 1024 new"},
		"one more size":           {baseline: now, change: map[string]string{"keys.py": strings.Replace(keys, "3072}", "3072, \"c\": 1024}", 1)}, want: "keys.py:5 RSA 1024 new"},
		"an older version":        {baseline: older},
		"an older version, lower": {baseline: older, change: map[string]string{"sizes.py": "TILL = 1024\n"}},
		"one file of Python":      {baseline: now, only: []string{"keys.py"}},
		"one file of JavaScript":  {baseline: now, only: []string{"sums.js"}},
		"one file of Java":        {baseline: now, only: []string{"Keys.java"}},
		"the file with the size":  {baseline: now, only: []string{"sizes.py"}},
	} {
		files := maps.Clone(before)
		maps.Copy(files, one.change)
		options := shown
		options.OnlyFiles = one.only
		run := scanFiles(t, files, options)
		run.CompareWith(one.baseline)
		run.Observations = slices.DeleteFunc(run.Observations, func(item engine.Observation) bool { return !*item.New })
		if got := checkOf(run); got != one.want {
			t.Errorf("%s: %q is new, want %q", title, got, one.want)
		}
	}
}
