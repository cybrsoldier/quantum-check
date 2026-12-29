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
		"the entry with a value of another file": {map[string]string{"a.py": rsa + "import sizes\nSIZES = {\n    \"a\": sizes.OLD," + mark + ": till\n    \"b\": 3072,\n}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n", "sizes.py": "OLD = 1024\n"},
			"a.py:8 RSA 1024 ignored: till, a.py:8 RSA 3072"},
		"the other file, and not the entry": {map[string]string{"a.py": rsa + "import sizes\nSIZES = {\n    \"a\": sizes.OLD,\n    \"b\": 3072,\n}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n", "sizes.py": "OLD = 1024" + mark + ": till\n"},
			"a.py:8 RSA 1024, a.py:8 RSA 3072"},
		"the entry in JavaScript": {map[string]string{"a.js": "const crypto = require('crypto');\nconst sizes = require('./sizes');\nconst SIZES = {\n  a: sizes.OLD, // quantum-check: ignore: till\n  b: 3072,\n};\nexports.f = (kind) => crypto.generateKeyPairSync('rsa', { modulusLength: SIZES[kind] });\n", "sizes.js": "exports.OLD = 1024;\n"},
			"a.js:7 RSA 1024 ignored: till, a.js:7 RSA 3072"},
		"the mark at the call": {map[string]string{"a.py": rsa + "def f(old):\n    size = 1024 if old else 3072" + mark + ": till\n    return rsa.generate_private_key(65537, size)" + mark + ": shop\n"},
			"a.py:4 RSA 1024 ignored: shop, a.py:4 RSA 3072 ignored: shop"},
		"Ruby": {map[string]string{"a.rb": "require \"openssl\"\ndef f(old)\n  size = 3072" + mark + ": till\n  size = 1024 if old" + mark + ": till\n  OpenSSL::PKey::RSA.new(size)\nend\n"},
			"a.rb:5 RSA 1024 ignored: till, a.rb:5 RSA 3072 ignored: till"},
		"Ruby, one": {map[string]string{"a.rb": "require \"openssl\"\ndef f(old)\n  size = 3072\n  size = 1024 if old" + mark + ": till\n  OpenSSL::PKey::RSA.new(size)\nend\n"},
			"a.rb:5 RSA 1024 ignored: till, a.rb:5 RSA 3072"},
		"a table of Ruby": {map[string]string{"a.rb": "require \"openssl\"\nSIZES = {\n  \"a\" => 1024," + mark + ": till\n  \"b\" => 3072\n}\ndef f(kind)\n  OpenSSL::PKey::RSA.new(SIZES[kind])\nend\n"},
			"a.rb:7 RSA 1024 ignored: till, a.rb:7 RSA 3072"},
		"another file of Ruby": {map[string]string{"a.rb": "require \"openssl\"\nrequire_relative \"sizes\"\nOpenSSL::PKey::RSA.new(Sizes::OLD)\n", "sizes.rb": "module Sizes\n  OLD = 1024" + mark + ": till\nend\n"},
			"a.rb:3 RSA 1024 ignored: till"},
		"a branch of Swift": {map[string]string{"a.swift": "import CryptoSwift\nfunc make(old: Bool) throws {\n  var size = 3072\n  if old {\n    size = 1024 // quantum-check: ignore: till\n  }\n  _ = try RSA(keySize: size)\n}\n"},
			"a.swift:7 RSA 1024 ignored: till, a.swift:7 RSA 3072"},
		"two files for two systems": {map[string]string{"go.mod": "module example.test/a\n", "keys.go": "package a\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc Make() { rsa.GenerateKey(rand.Reader, Size) }\n",
			"sizes_linux.go": "package a\n\nconst Size = 1024 // quantum-check: ignore: till\n", "sizes_windows.go": "package a\n\nconst Size = 1024\n"},
			"keys.go:8 RSA 1024"},
		"two branches of another file": {map[string]string{"a.py": rsa + "from sizes import SIZE\nrsa.generate_private_key(65537, SIZE)\n", "sizes.py": "import os\nif os.name == 'nt':\n    SIZE = 1024" + mark + ": till\nelse:\n    SIZE = 1024" + mark + ": shop\n"},
			"a.py:3 RSA 1024 ignored: till"},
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

// A line that did not change is not new when an older version saw its calls and
// not what they give. One more line with the same text is, and so is a call with
// another size. When no caller says any more which entry of a table it takes,
// the other ones are new.
func TestCallsWithABaseline(t *testing.T) {
	const rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	const table = rsa + "SIZES = {\"a\": 1024, \"b\": 3072}\ndef make(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n"
	const branch = rsa + "def make(bits, old=False):\n    size = bits\n    if old:\n        size = 1024\n    return rsa.generate_private_key(65537, size)\n"
	const twice = rsa + "def one(old):\n    size = 1024 if old else 3072\n    return rsa.generate_private_key(65537, size)\n"
	shown := Defaults()
	shown.ShowPaths = true
	read := func(run *engine.Run, change func(map[string]any)) *engine.Baseline {
		t.Helper()
		data, err := json.Marshal(run)
		var report map[string]any
		if err == nil {
			err = json.Unmarshal(data, &report)
		}
		if err != nil {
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
	older := func(report map[string]any) { // As version 0.18.0 writes it, with the calls and without a size.
		report["rules"] = "version-three.26"
		lines, callers := map[string]map[string]any{}, map[string][]any{}
		for _, one := range report["observations"].([]any) {
			item := one.(map[string]any)
			key, found := item["line_key"].(string)
			if !found {
				key = item["match_key"].(string)
			}
			place := key + fmt.Sprint(item["line"])
			if lines[place] == nil {
				lines[place], item["match_key"] = item, key
				delete(item, "line_key")
				delete(item, "key_bits")
				delete(item, "one_of_several")
			}
			if calls, found := item["callers"].([]any); found && len(calls) > len(callers[place]) {
				callers[place], lines[place]["callers"] = calls, calls
			}
		}
		var kept []any
		for _, item := range lines {
			kept = append(kept, item)
		}
		report["observations"] = kept
	}
	same := func(map[string]any) {}
	for title, one := range map[string]struct {
		before, after map[string]string
		older         string
		same          string
	}{
		"nothing":             {map[string]string{"keys.py": branch, "shop.py": "from keys import make\nmake(3072)\n"}, nil, "", ""},
		"the callers go away": {map[string]string{"keys.py": table, "shop.py": "from keys import make\nmake(\"b\")\n"}, map[string]string{"shop.py": "x = 1\n"}, "", "keys.py:4 RSA 1024 new"},
		"a new caller": {map[string]string{"keys.py": branch, "shop.py": "from keys import make\nmake(3072)\n"}, map[string]string{"bank.py": "from keys import make\nmake(2048)\n"},
			"keys.py:6 RSA 2048 new", "keys.py:6 RSA 2048 new"},
		"the callers move": {map[string]string{"keys.py": branch, "shop.py": "from keys import make\nmake(3072)\n"}, map[string]string{"shop.py": "from keys import make\n\n\nmake(3072)\n"}, "", ""},
		"one more line": {map[string]string{"keys.py": twice}, map[string]string{"keys.py": twice + strings.Replace(strings.TrimPrefix(twice, rsa), "one", "two", 1)},
			"keys.py:7 RSA 1024 new, keys.py:7 RSA 3072 new", "keys.py:7 RSA 1024 new, keys.py:7 RSA 3072 new"},
		"the size moves into the file": {map[string]string{"keys.py": rsa + "from sizes import BITS\nrsa.generate_private_key(65537, BITS)\n", "sizes.py": "BITS = 4096\n"},
			map[string]string{"keys.py": rsa + "BITS = 1024\nrsa.generate_private_key(65537, BITS)\n"}, "", "keys.py:3 RSA 1024 new"},
		"the same size moves into the file": {map[string]string{"keys.py": rsa + "from sizes import BITS\nrsa.generate_private_key(65537, BITS)\n", "sizes.py": "BITS = 1024\n"},
			map[string]string{"keys.py": rsa + "BITS = 1024\nrsa.generate_private_key(65537, BITS)\n"}, "", ""},
		"a function that chooses now": {map[string]string{"keys.py": rsa + "def make(size):\n    return rsa.generate_private_key(65537, size)\n", "shop.py": "from keys import make\nmake(3072)\n"},
			map[string]string{"keys.py": rsa + "SIZES = {\"a\": 1024, \"b\": 3072}\ndef make(kind):\n    size = SIZES[kind]\n    return rsa.generate_private_key(65537, size)\n", "shop.py": "x = 1\n"}, "", "keys.py:5 RSA 1024 new"},
		"a function that is called now": {map[string]string{"keys.py": twice}, map[string]string{"shop.py": "from keys import one\none(True)\n"}, "", ""},
	} {
		files := maps.Clone(one.before)
		maps.Copy(files, one.after)
		for i, want := range []string{one.older, one.same} {
			run := scanFiles(t, files, shown)
			run.CompareWith(read(scanFiles(t, one.before, shown), []func(map[string]any){older, same}[i]))
			run.Observations = slices.DeleteFunc(run.Observations, func(item engine.Observation) bool { return !*item.New })
			if got := checkOf(run); got != want {
				t.Errorf("%s, %s: %q is new, want %q", title, []string{"older version", "same version"}[i], got, want)
			}
		}
	}
}

// Two calls in one line are two findings, also when their size stands in
// another file or in a table.
func TestTwoCallsInOneLine(t *testing.T) {
	shown := Defaults()
	shown.ShowPaths = true
	const call = "rsa.generate_private_key(65537, sizes.OLD)"
	run := scanFiles(t, map[string]string{"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nimport sizes\nkeys = [" + call + ", " + call + "]\n", "sizes.py": "OLD = 1024\n"}, shown)
	if got, want := checkOf(run), "a.py:3 RSA 1024, a.py:3 RSA 1024"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// The calls of a function are listed with each of the sizes that it chooses
// from, although they do not say which one.
func TestCallsOfAFunctionThatChooses(t *testing.T) {
	shown := Defaults()
	shown.ShowPaths = true
	run := scanFiles(t, map[string]string{
		"keys.py": "import os\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\ndef make():\n    size = 1024 if os.name == \"nt\" else 3072\n    return rsa.generate_private_key(65537, size)\n",
		"shop.py": "from keys import make\nmake()\n",
	}, shown)
	if len(run.Observations) != 2 {
		t.Fatalf("got %s", checkOf(run))
	}
	for _, item := range run.Observations {
		if len(item.Callers) != 1 || item.Callers[0] != (engine.Caller{Locator: "shop.py", Line: 2}) || !item.OneOfSeveral {
			t.Errorf("RSA %d is called from %v", item.Bits, item.Callers)
		}
	}
}
