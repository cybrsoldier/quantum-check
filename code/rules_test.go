// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func rulesOf(t *testing.T, rules ...Rule) *Rules {
	t.Helper()
	for i := range rules {
		rules[i].Finds, rules[i].Ignores = []string{"x"}, []string{"y"}
	}
	data, err := json.Marshal(RuleFile{RuleFormat, "lab", rules})
	if err != nil {
		t.Fatal(err)
	}
	file, err := ReadRules(data)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := NewRules(file)
	return out
}

func TestRulesInEveryLanguage(t *testing.T) {
	for _, sample := range []struct {
		file, library, call string
		finds, ignores      []string
	}{
		{"a.py", "acme.seal", "acme.seal.sign",
			[]string{"import acme.seal\nacme.seal.sign(x)", "from acme import seal\nseal.sign(x)", "from acme.seal import sign as go\ngo(x)", "import acme\nacme.seal.sign(x)"},
			[]string{"seal.sign(x)", "from other import seal\nseal.sign(x)", "# import acme.seal\n# acme.seal.sign(x)", "def sign(x): pass\nsign(1)"}},
		{"a.ts", "@acme/seal", "@acme/seal.sign",
			[]string{"import { sign } from '@acme/seal';\nsign(x);", "import * as s from '@acme/seal';\ns.sign(x);", "import s from '@acme/seal';\ns.sign(x);"},
			[]string{"import { sign } from '@acme/other';\nsign(x);", "import type { sign } from '@acme/seal';\nsign(x);", "const t = \"import { sign } from '@acme/seal'; sign(x)\";"}},
		{"a.js", "@acme/seal", "@acme/seal.sign",
			[]string{"const { sign } = require('@acme/seal');\nsign(x);", "const s = require('@acme/seal');\ns.sign(x);"},
			[]string{"function sign() {}\nsign(x);"}},
		{"a.jsx", "@acme/seal", "@acme/seal.sign", []string{"import { sign } from '@acme/seal';\nconst a = <b>c</b>;\nsign(x);"}, nil},
		{"A.java", "com.acme", "com.acme.Seal.sign",
			[]string{"import com.acme.Seal;\nclass A { void f() { Seal.sign(x); } }", "import com.acme.*;\nclass A { void f() { Seal.sign(x); } }", "class A { void f() { com.acme.Seal.sign(x); } }"},
			[]string{"import org.other.Seal;\nclass A { void f() { Seal.sign(x); } }"}},
		{"A.kt", "com.acme", "com.acme.Seal.sign",
			[]string{"import com.acme.Seal\nfun f() = Seal.sign(x)", "import com.acme.*\nfun f() { Seal.sign(x) }", "import com.acme.Seal as Other\nval a = Other.sign(x)", "fun f() = com.acme.Seal.sign(x)"},
			[]string{"import org.other.Seal\nfun f() = Seal.sign(x)", "import com.acme.Seal\n/* /* */ Seal.sign(x) */"}},
		{"B.kt", "com.acme", "com.acme.Seal", []string{"import com.acme.Seal\nval a = Seal(x)", "import com.acme.Seal\nval a = Seal(x).apply { open() }"}, []string{"import com.acme.Seal\nfun f(a: Seal) = a"}},
		{"A.cs", "Acme.Seal", "Acme.Seal.Signer",
			[]string{"using Acme.Seal;\nclass A { void F() { var s = new Signer(); } }", "class A { object F() => new Acme.Seal.Signer(); }"},
			[]string{"using Other.Seal;\nclass A { void F() { var s = new Signer(); } }"}},
		{"a.rs", "acme_seal", "acme_seal::Signer::sign",
			[]string{"use acme_seal::Signer;\nfn f() { Signer::sign(x); }", "use acme_seal::*;\nfn f() { Signer::sign(x); }", "fn f() { acme_seal::Signer::sign(x); }"},
			[]string{"use other::Signer;\nfn f() { Signer::sign(x); }", "mod acme_seal {}\n"}},
		{"a.go", "example.com/seal/v2", "example.com/seal/v2.Sign",
			[]string{"package a\nimport \"example.com/seal/v2\"\nfunc f() { seal.Sign(x) }", "package a\nimport s \"example.com/seal/v2\"\nfunc f() { s.Sign(x) }"},
			[]string{"package a\nimport \"example.com/seal\"\nfunc f() { seal.Sign(x) }", "package a\nimport \"example.com/seal/v2\"\nfunc f() { seal.Other(x) }"}},
	} {
		language := sourceLanguage(sample.file)
		if language == "kotlin" {
			language = "java" // One rule is for both.
		}
		options := Defaults()
		options.Rules = rulesOf(t, Rule{Language: language, Library: sample.library, Calls: []string{sample.call}, Method: "Ed25519", Purpose: "signature", Result: engine.AtRisk})
		scan := func(text string, options Options) []engine.Observation {
			folder := t.TempDir()
			if err := os.WriteFile(filepath.Join(folder, sample.file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun("code", "lab", "test")
			if err := Scan(context.Background(), folder, options, run); err != nil {
				t.Fatal(err)
			}
			return run.Observations
		}
		for _, text := range sample.finds {
			found := scan(text, options)
			if len(found) != 1 || found[0].Algorithm != "Ed25519" || found[0].RuleSource != "lab" || found[0].Result != engine.AtRisk || found[0].Line == 0 || found[0].MatchKey == "" {
				t.Errorf("%s: %q gave %+v", sample.file, text, found)
			}
			if found := scan(text, Defaults()); len(found) != 0 {
				t.Errorf("%s: %q was found without the rules: %+v", sample.file, text, found)
			}
		}
		for _, text := range sample.ignores {
			if found := scan(text, options); len(found) != 0 {
				t.Errorf("%s: %q gave %+v", sample.file, text, found)
			}
		}
	}
}

// Nothing that the program finds by itself may change with a rule file.
func TestRulesLeaveBuiltInFindingsAlone(t *testing.T) {
	const source = "import hashlib, acme\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nhashlib.md5(b'')\nrsa.generate_private_key(65537, 2048)\nacme.new(1)\n"
	rules := rulesOf(t,
		Rule{Language: "python", Library: "cryptography", Calls: []string{"cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"}, Method: "AES", Purpose: "encryption", Result: engine.Unknown},
		Rule{Language: "python", Library: "acme", Calls: []string{"acme.new"}, Method: "X25519", Purpose: "key_establishment", Result: engine.AtRisk})
	before, _, _ := boundedSource(context.Background(), "python")([]byte(source), 100)
	after, _, _ := boundedSource(rules.with(context.Background()), "python")([]byte(source), 100)
	if len(after) != len(before)+1 {
		t.Fatalf("%d findings became %d", len(before), len(after))
	}
	for i, item := range before {
		if after[i].Algorithm != item.Algorithm || after[i].Result != item.Result || after[i].Reason != item.Reason || after[i].RuleSource != "" {
			t.Errorf("%+v became %+v", item, after[i])
		}
	}
}

func TestNewRulesSaysWhatItLeavesOut(t *testing.T) {
	file := func(name, method, call string) *RuleFile {
		return &RuleFile{RuleFormat, name, []Rule{{Language: "go", Library: "crypto/rsa", Calls: []string{call}, Method: method, Purpose: "signature", Result: engine.AtRisk, Finds: []string{"a"}, Ignores: []string{"b"}}}}
	}
	if _, notes := NewRules(file("first", "RSA", "crypto/rsa.GenerateKey")); len(notes) != 1 || !strings.Contains(notes[0], "knows already") {
		t.Errorf("built-in call: %q", notes)
	}
	one, two := file("first", "RSA", "example.com/a.Sign"), file("second", "DSA", "example.com/a.Sign")
	one.Rules[0].Library, two.Rules[0].Library = "example.com/a", "example.com/a"
	rules, notes := NewRules(one, two)
	if len(notes) != 1 || !strings.Contains(notes[0], "second") || rules.languages["go"].calls["example.com/a.Sign"].algorithm != "RSA" {
		t.Errorf("second file: %q", notes)
	}
}

func TestReadRulesRefusesWhatItCannotUse(t *testing.T) {
	good := `{"language":"python","library":"acme","calls":["acme.a"],"method":"RSA","purpose":"signature","result":"at_risk","finds":["x"],"ignores":["y"]}`
	file := func(rule string) string { return `{"format":1,"name":"lab","rules":[` + rule + `]}` }
	if _, err := ReadRules([]byte(file(good))); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"empty": "", "other json": "[]", "cut": file(good)[:40], "more after it": file(good) + "{}", "no rules": file(""),
		"later format":   strings.Replace(file(good), `"format":1`, `"format":2`, 1),
		"unknown field":  file(strings.Replace(good, `"method"`, `"regex":".*","method"`, 1)),
		"strange name":   strings.Replace(file(good), `"lab"`, `"lab\u001b[31m"`, 1),
		"long name":      strings.Replace(file(good), `"lab"`, `"`+strings.Repeat("a", 81)+`"`, 1),
		"language":       file(strings.Replace(good, "python", "cobol", 1)),
		"other library":  file(strings.Replace(good, `"acme.a"`, `"acmex.a"`, 1)),
		"call with args": file(strings.Replace(good, `"acme.a"`, `"acme.a(1)"`, 1)),
		"long call":      file(strings.Replace(good, `"acme.a"`, `"acme.`+strings.Repeat("a", 400)+`"`, 1)),
		"no call":        file(strings.Replace(good, `"acme.a"`, ``, 1)),
		"method":         file(strings.Replace(good, "RSA", "ROT13", 1)),
		"purpose":        file(strings.Replace(good, "signature", "mac", 1)),
		"safe":           file(strings.Replace(good, "at_risk", "ready", 1)),
		"AES at risk":    file(strings.NewReplacer("RSA", "AES", "signature", "encryption").Replace(good)),
		"new at risk":    file(strings.Replace(good, "RSA", "ML-DSA-65", 1)),
		"no example":     file(strings.Replace(good, `["x"]`, `[]`, 1)),
		"no negative":    file(strings.Replace(good, `["y"]`, `[]`, 1)),
		"bits":           file(strings.Replace(good, `"result"`, `"bits":-1,"result"`, 1)),
	} {
		if _, err := ReadRules([]byte(text)); err == nil {
			t.Errorf("%s was taken", name)
		} else if strings.ContainsAny(err.Error(), "\x1b\n") || len(err.Error()) > 600 {
			t.Errorf("%s: the message is not fit to print: %q", name, err)
		}
	}
}

func TestRuleExamples(t *testing.T) {
	data, err := os.ReadFile("../examples/rules/acme-seal.json")
	if err != nil {
		t.Fatal(err)
	}
	file, err := ReadRules(data)
	if err != nil {
		t.Fatal(err)
	}
	if failed := file.Test(context.Background()); len(failed) != 0 {
		t.Errorf("the example file fails: %q", failed)
	}
	file.Rules[0].Finds, file.Rules[1].Ignores = file.Rules[0].Ignores, file.Rules[1].Finds
	if failed := file.Test(context.Background()); len(failed) != 3 {
		t.Errorf("wrong examples gave %q", failed)
	}

	// The documentation shows the first rule of that file.
	text, err := os.ReadFile("../docs/rules.md")
	if err != nil {
		t.Fatal(err)
	}
	_, shown, _ := strings.Cut(string(text), "```json\n")
	shown, _, _ = strings.Cut(shown, "```")
	inDocs, err := ReadRules([]byte(shown))
	if err != nil {
		t.Fatalf("the rule in docs/rules.md: %v", err)
	}
	if failed := inDocs.Test(context.Background()); len(failed) != 0 {
		t.Errorf("the rule in docs/rules.md: %q", failed)
	}
	for name := range ruleMethods {
		if !strings.Contains(string(text), "`"+name+"`") {
			t.Errorf("docs/rules.md does not name the method %s", name)
		}
	}
}

// Checks with different rules run at the same time in other programs.
func TestRulesOfOneCheckStayThere(t *testing.T) {
	var group sync.WaitGroup
	for i := range 8 {
		group.Go(func() {
			name := fmt.Sprintf("acme%d", i)
			rules, _ := NewRules(&RuleFile{RuleFormat, name, []Rule{{Language: "python", Library: name, Calls: []string{name + ".sign"}, Method: "RSA", Purpose: "signature", Result: engine.AtRisk, Finds: []string{"a"}, Ignores: []string{"b"}}}})
			var source strings.Builder
			for j := range 8 {
				fmt.Fprintf(&source, "import acme%d\nacme%d.sign(1)\n", j, j)
			}
			found, _, _ := boundedSource(rules.with(context.Background()), "python")([]byte(source.String()), 100)
			if len(found) != 1 || found[0].RuleSource != name {
				t.Errorf("%s found %+v", name, found)
			}
		})
	}
	group.Wait()
}
