// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// No call in the tables of the readers may be left out because it only shows
// or counts what it gets.
func TestCallsThatOnlyShow(t *testing.T) {
	both := []string{}
	for _, words := range []map[string]bool{showsText, givesText} {
		for name := range words {
			if methodCalls()[strings.ToLower(name)] {
				both = append(both, name)
			}
		}
	}
	if slices.Sort(both); len(both) != 0 {
		t.Errorf("these calls are in a table: %q", both)
	}
}

// A place that has nothing to do with a method does not cost a reading.
func TestIdlePlaces(t *testing.T) {
	for _, one := range []struct {
		name, language, source string
		readings               int
	}{
		{"a size to copy", "c", "#include <openssl/evp.h>\nvoid f(int wide) {\n\tmemcpy(a, b, wide ? 2048 : 1024);\n}\n", 0},
		{"nothing or a text", "c", "#include <openssl/evp.h>\nvoid f(struct q *q) {\n\tshow_text(b, q ? q->ssl_name : NULL);\n}\n", 0},
		{"nothing for a function of the project", "c", "#include <openssl/evp.h>\nvoid f(int on) {\n\topen_key(b, on ? NULL : q->ssl_name);\n}\n", 0},
		{"a field with a long name", "c", "#include <openssl/evp.h>\nvoid f(int on) {\n\tshow_text(b, on ? NULL : q->pSslName);\n}\n", 0},
		{"a text that only looks like a method", "python", "import hashlib\ndef f(old):\n    show('falcon-h1' if old else 'sha256sum.txt')\n", 0},
		{"a kind of key in the cloud", "python", "import boto3, hashlib\ndef f(old):\n    show('RSA_2048' if old else 'ECC_NIST_P256')\n", 2},
		{"an index", "go", "package a\nimport \"crypto/rsa\"\nfunc f(on bool) {\n\tname := \"P256\"\n\tif on {\n\t\tname = \"P384\"\n\t}\n\tuse(x[len(name):])\n\t_ = rsa.GenerateKey\n}\n", 0},
		{"a text that is made of it", "python", "import hashlib\ndef f(old):\n    hashlib.new(format('sha1' if old else 'sha256'))\n", 2},
		{"a size for a key", "c", "#include <openssl/rsa.h>\nvoid f(int wide) {\n\tRSA_generate_key_ex(r, wide ? 2048 : 1024, e, NULL);\n}\n", 2},
		{"a size for a function of the project", "c", "#include <openssl/rsa.h>\nvoid f(int wide) {\n\tmy_key(r, wide ? 2048 : 1024);\n}\n", 2},
		{"a method that is shown", "python", "import hashlib\ndef f(old):\n    assertIn('sha1' if old else 'sha256', x)\n", 0},
		{"a method", "python", "import hashlib\ndef f(old):\n    hashlib.new('sha1' if old else 'sha256')\n", 2},
		{"a method for another function", "python", "import hashlib\ndef f(old):\n    start('sha1' if old else 'sha256')\n", 2},
		{"a method in a call that is shown", "python", "import hashlib\ndef f(old):\n    print(hashlib.new('sha1' if old else 'sha256'))\n", 2},
		{"nothing in a script", "typescript", "const c = require('crypto');\nfunction f(on) {\n\topenKey(on ? null : undefined);\n}\n", 0},
		{"a message with NULL", "typescript", "const c = require('crypto');\nfunction f(on) {\n\tshowKey(on ? \"Unexpected NULL character\" : \"Unexpected end\");\n}\n", 0},
		{"a name with rsa in it", "typescript", "const c = require('crypto');\nfunction f(on) {\n\tdraw({label: on ? t.hideConversation : t.showConversation});\n}\n", 0},
		{"a size for a function of the file", "typescript", "const c = require('crypto');\nconst draw = (n) => n + 1;\nfunction f(on) {\n\tdraw(on ? 256 : 512);\n}\n", 0},
		{"a size for another name of a method", "typescript", "const c = require('crypto');\nconst draw = c.generateKeyPairSync;\nfunction f(on) {\n\tdraw(on ? 1024 : 2048);\n}\n", 2},
		{"a number for a plain setting", "typescript", "const c = require('crypto');\nfunction f(on) {\n\tconst o = {lane: on ? 256 : 512};\n}\n", 0},
		{"a number for a size", "typescript", "const c = require('crypto');\nfunction f(on) {\n\tconst o = {modulusLength: on ? 1024 : 2048};\n}\n", 2},
		{"a number for a setting with one letter", "typescript", "const c = require('crypto');\nfunction f(on) {\n\tconst o = {n: on ? 1024 : 2048};\n}\n", 2},
		{"NULL as a cipher", "typescript", "const c = require('crypto');\nfunction f(on) {\n\topenKey(on ? 'NULL' : 'aes-128-gcm');\n}\n", 2},
		{"a method with spaces", "csharp", "using System.Security.Cryptography;\nclass A {\n\tvoid F(bool on) {\n\t\tSymmetricAlgorithm.Create(on ? \"Triple DES\" : \"Rijndael\");\n\t}\n}\n", 2},
	} {
		choices := readChoices(context.Background(), []byte(one.source), one.language, Defaults().choiceBounds())
		if choices == nil || len(choices.sites) == 0 {
			if one.readings != 0 {
				t.Errorf("%s: there is no place", one.name)
			}
			continue
		}
		choices.withoutIdle(nil, true)
		choices.plan()
		got := choices.sure.turns
		for _, track := range choices.tracks {
			got += track.turns
		}
		if got != one.readings {
			t.Errorf("%s: %d readings, want %d", one.name, got, one.readings)
		}
	}
}

// A method that counts in its list stays there, and is not there again with the
// call.
func TestMethodsInAMessage(t *testing.T) {
	const head = "package a\n\nimport (\n\t\"crypto/rsa\"\n\t\"github.com/go-jose/go-jose/v4\"\n)\n\nfunc f(key *rsa.PrivateKey) {\n\tlist := []jose.SignatureAlgorithm{jose.RS256, jose.ES256}\n\tfor _, alg := range list {\n"
	listed := []string{"a.go:9 ECC 256 signature at_risk", "a.go:9 RSA signature at_risk"}
	for _, one := range []struct {
		name, source string
		want         []string
	}{
		{"used", "\t\tsign(alg)\n", listed},
		{"used and written", "\t\tsign(alg)\n\t\tt.Error(\"done\", alg)\n", listed},
		{"only written", "\t\tt.Error(\"done\", alg)\n", listed},
	} {
		got := shownIn(t, map[string]string{"a.go": head + one.source + "\t}\n}\n"})
		if slices.Sort(got); !slices.Equal(got, one.want) {
			t.Errorf("%s: got %q, want %q", one.name, got, one.want)
		}
	}
}

// The line of a call that does not say its method is always read.
func TestIdlePlaceBesideAnOpenCall(t *testing.T) {
	const source = "import hashlib\ndef f(old):\n    assertIn('sha1' if old else 'sha256', x)\n"
	choices := readChoices(context.Background(), []byte(source), "python", Defaults().choiceBounds())
	if choices == nil || len(choices.sites) != 1 {
		t.Fatal("the place is not there")
	}
	if choices.withoutIdle(map[int]bool{3: true}, true); len(choices.sites) != 1 {
		t.Error("the place is left out")
	}
}

// A call that a user has added with a rule of their own takes a value like any
// other one.
func TestIdlePlacesAndRulesOfAUser(t *testing.T) {
	const source = "import hashlib\nimport acme\ndef f(wide):\n    acme.begin(2048 if wide else 1024)\n    acme.append(2048 if wide else 1024)\n"
	rules := rulesOf(t, Rule{Language: "python", Library: "acme", Calls: []string{"acme.begin", "acme.append"}, Method: "RSA", Purpose: "signature", Result: engine.AtRisk})
	for want, ctx := range []context.Context{context.Background(), rules.with(context.Background())} {
		choices := readChoices(ctx, []byte(source), "python", Defaults().choiceBounds())
		if choices == nil {
			t.Fatal("no place is there")
		}
		if choices.withoutIdle(nil, true); len(choices.sites) != 2*want {
			t.Errorf("%d places are left, want %d", len(choices.sites), 2*want)
		}
	}
}

// One function with many places does not take long.
func TestManyIdlePlacesInOneFunction(t *testing.T) {
	source := "#include <openssl/evp.h>\nvoid f(int wide) {\n" + strings.Repeat("\tstep(1, (2), a[3]);\n", 100_000) + strings.Repeat("\tcopy_it(a, wide ? 2048 : 1024);\n", 1000) + "}\n"
	start := time.Now()
	choices := readChoices(context.Background(), []byte(source), "c", Defaults().choiceBounds())
	if choices == nil || len(choices.sites) == 0 {
		t.Fatal("no place is there")
	}
	if choices.withoutIdle(nil, true); len(choices.sites) != 0 {
		t.Errorf("%d places are left", len(choices.sites))
	}
	if time.Since(start) > timeFactor*20*time.Second {
		t.Errorf("it took %s", time.Since(start))
	}
}

// In a script that shows no method at all, plain numbers do not cost a reading.
func TestNumbersWithoutAMethod(t *testing.T) {
	const head = "const c = require('crypto');\n"
	for title, one := range map[string]struct {
		source       string
		without, has int // The places that are left when the file shows no method, and when it does.
	}{
		"another name for a function": {head + "const lane = c.generateKeyPairSync;\nfunction f(on) {\n\tlane(on ? 1024 : 2048);\n}\n", 0, 1},
		"for a size":                  {head + "function f(on) {\n\topen({modulusLength: on ? 1024 : 2048});\n}\n", 1, 1},
		"in a call for a method":      {head + "const lane = c.generateKeyPairSync;\nfunction f(on) {\n\tc.createHash(lane(on ? 1024 : 2048));\n}\n", 1, 1},
		"a call with the word key":    {head + "function f(on) {\n\topenKey(on ? 1024 : 2048);\n}\n", 1, 1},
		"the name of a method":        {head + "const lane = c.createHash;\nfunction f(on) {\n\tlane(on ? 'md5' : 'sha256');\n}\n", 1, 1},
	} {
		for methods, want := range map[bool]int{false: one.without, true: one.has} {
			choices := readChoices(t.Context(), []byte(one.source), "typescript", Defaults().choiceBounds())
			if choices == nil {
				t.Fatalf("%s: there is no place", title)
			}
			if choices.withoutIdle(nil, methods); len(choices.sites) != want {
				t.Errorf("%s, %t: %d places are left, want %d", title, methods, len(choices.sites), want)
			}
		}
	}
}

// Texts for people have spaces, and so have some names of methods.
func TestSentences(t *testing.T) {
	for text, want := range map[string]bool{
		`"Unexpected NULL character"`:                 true,
		`"Equivalent to a curve with high numbers"`:   true,
		"Enter the text for the RSA key":              true,
		`"Bad certificate."`:                          true,
		`"Handshake failure!"`:                        true,
		`"Triple DES."`:                               false,
		`"SHA256."`:                                   false,
		`"Triple DES"`:                                false,
		`"Triple DES with three keys"`:                false,
		`"SHA256 with RSA"`:                           false,
		`"Microsoft Software Key Storage Provider"`:   false,
		`"Microsoft Base Smart Card Crypto Provider"`: false,
		`"NULL"`: false,
		"":       false,
	} {
		if isSentence(text) != want {
			t.Errorf("%s: got %t", text, !want)
		}
	}
	for text, want := range map[string]string{
		`"NULL"`: `"NULL"`, "EVP_enc_null": "EVP_enc_null", "null": "", "e.createNull": "e.create", "G.NULL_CHARACTER": "G._CHARACTER", `"${1:null}"`: `"${1:}"`,
		"TLS_RSA_WITH_NULL_SHA": "TLS_RSA_WITH__SHA", "nullable": "nullable",
	} {
		if got := withoutNull(text); got != want {
			t.Errorf("%s: got %s, want %s", text, got, want)
		}
	}
}

// A cipher that is written out takes numbers from a table of bytes. They are no
// sizes, and nothing is read again for them. A table of sizes is not one of these.
func TestTableOfBytes(t *testing.T) {
	var bytes, sizes strings.Builder
	for i := range 256 {
		fmt.Fprintf(&bytes, "%d,", i*167%256)
		fmt.Fprintf(&sizes, "%d,", 1024+8*i)
	}
	for source, want := range map[string]int{
		"const TABLE = [" + bytes.String() + "];\nfunction mix(key, i) { key.putByte(TABLE[key.at(i) & 255]); }\n":                        0,
		"const SIZES = [" + sizes.String() + "];\nfunction make(i) { crypto.generateKeyPairSync('rsa', { modulusLength: SIZES[i] }); }\n": 1,
		"const SIZES = [128, 192];\nfunction make(i) { crypto.generateKeyPairSync('rsa', { modulusLength: SIZES[i] }); }\n":               1,
	} {
		got := 0
		if choices := readChoices(t.Context(), []byte(source), "javascript", Defaults().choiceBounds()); choices != nil {
			got = len(choices.sites)
		}
		if got != want {
			t.Errorf("%.40s: %d places, want %d", source, got, want)
		}
	}
}

// In a packed script, everything is in one function, and a name with one letter
// belongs to thousands of functions. Looking for them takes no longer for it.
func TestPackedScript(t *testing.T) {
	var source strings.Builder
	source.WriteString("var c=require('crypto');(function(){function k(on){return c.generateKeyPairSync('rsa',{modulusLength:on?1024:2048})}")
	for i := range 4000 {
		name := string(rune('d' + i%20))
		fmt.Fprintf(&source, "function %s(e,t){var s=null;function n(r){return r?s:%s(r,s)}function a(r){s=n(r);return a(s)}return t&&a(e),b(s?null:t)}", name, name)
	}
	source.WriteString("})();\n")
	start := time.Now()
	got := shownIn(t, map[string]string{"a.js": source.String()})
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("it took %s", took)
	}
	t.Log(source.Len(), time.Since(start).Round(time.Millisecond))
	if want := []string{"a.js:1 RSA 1024 key_generation at_risk", "a.js:1 RSA 2048 key_generation at_risk"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
