// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/engine"
)

func planOf(t *testing.T, mode string, items ...engine.Observation) *Plan {
	t.Helper()
	run := engine.NewRun(mode, "synthetic", "test")
	run.Coverage = engine.Coverage{Visited: 1, Selected: 1, Checked: 1}
	for _, item := range items {
		run.Add(item)
	}
	var saved bytes.Buffer
	if err := Write(&saved, run, "json"); err != nil {
		t.Fatal(err)
	}
	plan, err := ReadPlan(saved.Bytes(), "before.json")
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func titles(tasks []*Task) []string {
	list := []string{}
	for _, task := range tasks {
		list = append(list, strings.TrimSpace(task.Priority+" "+task.Title))
	}
	return list
}

// Each finding is in one task, one question or one line of what is left out.
func TestPlanSortsFindings(t *testing.T) {
	setting := func(algorithm, version, place, reason string, line int) engine.Observation {
		item := engine.Observation{Source: "server_settings", Kind: "CONFIGURED", Purpose: "protocol_configuration", Algorithm: algorithm, ProtocolVersion: version,
			Locator: place, Line: line, Result: engine.AtRisk, Reason: reason, Fix: "nginx"}
		if algorithm == "TLS" {
			item.Result = engine.Unknown
		}
		return item
	}
	call := func(algorithm, purpose, place, result, reason string) engine.Observation {
		return engine.Observation{Source: "python_source", Kind: "INFERRED", Purpose: purpose, Algorithm: algorithm, Locator: place, Line: 3, Result: result, Reason: reason}
	}
	curve := func(name, purpose, place string) engine.Observation {
		source := map[string]string{".ts": "typescript_source", ".go": "go_source"}[place[1:]] // Each language has a task of its own.
		return engine.Observation{Source: source, Kind: "INFERRED", Purpose: purpose, Algorithm: "ECC", Parameter: name, Locator: place, Line: 3, Result: engine.AtRisk, Reason: "x"}
	}
	certificate := func(place, expiry string, bits int) engine.Observation {
		return engine.Observation{Source: "pem_certificate", Kind: "OBSERVED", Purpose: "key_material", Algorithm: "RSA", Bits: bits, Locator: place, Result: engine.AtRisk,
			NotAfter: "2026-01-01T00:00:00Z", Expiry: expiry}
	}
	for _, tc := range []struct {
		name          string
		items         []engine.Observation
		tasks, review []string
		left          int
	}{
		{"one nginx file", []engine.Observation{setting("legacy TLS", "1.0", "a/nginx.conf", "TLS 1.0 selected", 4), setting("legacy TLS", "1.1", "a/nginx.conf", "TLS 1.1 selected", 4),
			setting("RC4", "", "a/nginx.conf", "RC4 cipher option configured", 5)}, []string{"now Turn off old TLS and old ciphers in a/nginx.conf"}, nil, 0},
		{"two nginx files", []engine.Observation{setting("legacy TLS", "1.0", "b/nginx.conf", "x", 4), setting("legacy TLS", "1.1", "a/nginx.conf", "x", 4)},
			[]string{"now Turn off old TLS in a/nginx.conf", "now Turn off old TLS in b/nginx.conf"}, nil, 0},
		{"TLS 1.3 is not allowed", []engine.Observation{setting("TLS", "1.2", "nginx.conf", engine.NoTLS13+"; more", 4)}, []string{"next Allow TLS 1.3 in nginx.conf"}, nil, 0},
		{"both in one file", []engine.Observation{setting("TLS", "1.2", "nginx.conf", engine.NoTLS13+"; more", 4), setting("legacy TLS", "1.1", "nginx.conf", "x", 4)},
			[]string{"now Turn off old TLS in nginx.conf"}, nil, 0},
		{"the order", []engine.Observation{call("RSA", "signature", "a.py", engine.AtRisk, "x"), call("RSA", "key_generation", "b.py", engine.AtRisk, "x"), call("X25519", "key_establishment", "c.py", engine.AtRisk, "x"),
			call("RSA", "unknown", "d.py", engine.AtRisk, engine.EncryptionReason), call("MD5", "mac", "e.py", engine.AtRisk, "x"), call("SHA-1", "signature", "f.py", engine.AtRisk, "x")},
			[]string{"now Replace SHA-1 in signatures in f.py", "now Replace HMAC-MD5 in e.py", "next Change the key exchange with X25519 in c.py", "next Change what is encrypted with RSA in d.py",
				"later Find out what the RSA key is for in b.py", "later Plan new signatures for RSA in a.py"}, nil, 0},
		{"the same change in more files", []engine.Observation{call("RSA", "signature", "a.py", engine.AtRisk, "x"), call("RSA", "signature", "b.py", engine.AtRisk, "x"), call("RSA", "signature", "b.py", engine.AtRisk, "x")},
			[]string{"later Plan new signatures for RSA in 2 files"}, nil, 0},
		{"what ends first", []engine.Observation{call("ECC", "signature", "a.py", engine.AtRisk, "x"), curve("P-256", "signature", "a.ts"), curve("P-384", "signature", "a.go"), call("Ed25519", "signature", "b.py", engine.AtRisk, "x"),
			call("X25519", "key_establishment", "c.py", engine.AtRisk, "x"), call("RSA", "key_establishment", "d.py", engine.AtRisk, "x"), call("DSA", "signature", "e.py", engine.AtRisk, "x"), call("MD5", "mac", "f.py", engine.AtRisk, "x"),
			with(call("ECC", "unknown", "g.py", engine.AtRisk, engine.PairingReason), func(o *engine.Observation) { o.Parameter = "BN254" }), call("RSA", "signature", "h.py", engine.AtRisk, "x")},
			[]string{"now Replace HMAC-MD5 in f.py", "now Plan new signatures for DSA in e.py", "now Ask about the proofs on elliptic curves in g.py", "next Change the key exchange with X25519 in c.py", "next Change the key exchange with RSA in d.py",
				"next Plan new signatures for ECC in a.ts", "next Plan new signatures for Ed25519 in b.py", "next Plan new signatures for ECC in a.py", "later Plan new signatures for ECC in a.go", "later Plan new signatures for RSA in h.py"}, nil, 0},
		{"small keys", []engine.Observation{with(call("RSA", "key_generation", "a.py", engine.AtRisk, "x"), func(o *engine.Observation) { o.Bits = 1024 })}, []string{"now Replace the small RSA key in a.py"}, nil, 0},
		{"questions", []engine.Observation{call("MD5", "unknown", "a.py", engine.Unknown, "x"), call("3DES", "unknown", "b.py", engine.Unknown, "x"), call("RSA", "key_material", "k.pem", engine.Unknown, "x"),
			call("", "unknown", "c.py", engine.Unknown, "nobody knows")}, nil, []string{"What is MD5 for in a.py?", "Is 3DES still in use in b.py?", "What is the RSA key for in k.pem?", "What is used here in c.py?"}, 0},
		{"a draft and a hybrid", []engine.Observation{call("Kyber", "unknown", "a.py", engine.Unknown, engine.DraftReason), call("X25519", "unknown", "b.py", engine.Unknown, engine.HybridReason)},
			[]string{"later Move from the early draft to the standard in a.py"}, []string{"Do the older and the new method work together in b.py?"}, 0},
		{"certificates", []engine.Observation{certificate("old.pem", engine.Expired, 2048), certificate("small.pem", "", 1024), certificate("good.pem", "", 3072), certificate("also.pem", "", 2048)},
			[]string{"now Renew the certificate in old.pem", "now Renew the certificate in small.pem", "later Plan new certificates for RSA keys in 2 files"}, nil, 0},
		{"nothing to do", []engine.Observation{{Kind: engine.Inventory, Algorithm: "AES", Result: engine.Unknown}, {Kind: engine.Named, Algorithm: "RSA", Result: engine.Unknown}, {Package: "x", Purpose: "dependency_inventory", Result: engine.Unknown},
			{Algorithm: "ML-KEM", Result: engine.Unknown, Reason: engine.NewMethodReason}, with(call("RSA", "signature", "a", engine.AtRisk, "x"), func(o *engine.Observation) { o.Ignored = true }),
			with(call("RSA", "signature", "a", engine.AtRisk, "x"), func(o *engine.Observation) { o.Context = "test" }), {Kind: engine.Inventory, Result: engine.Unknown, Reason: engine.KeyReason}}, nil, nil, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := planOf(t, "code", tc.items...)
			if got := titles(plan.Tasks); !slices.Equal(got, append([]string{}, tc.tasks...)) {
				t.Errorf("tasks %q", got)
			}
			if got := titles(plan.Review); !slices.Equal(got, append([]string{}, tc.review...)) {
				t.Errorf("review %q", got)
			}
			left, all := 0, 0
			for _, one := range plan.LeftOut {
				left += one.Count
			}
			for _, task := range append(slices.Clone(plan.Tasks), plan.Review...) {
				all += len(task.Findings)
				if task.Ref == "" || task.Question == "" && (task.Why == "" || task.Now == "") || task.Question != "" && (task.IfYes == "" || task.IfNo == "") {
					t.Errorf("a task without words: %+v", task)
				}
			}
			if left != tc.left || all+left != len(tc.items) {
				t.Errorf("%d findings in tasks and %d left out, of %d", all, left, len(tc.items))
			}
			slices.Reverse(tc.items)
			if again := planOf(t, "code", tc.items...); !slices.Equal(titles(again.Tasks), titles(plan.Tasks)) || !slices.EqualFunc(again.Tasks, plan.Tasks, func(a, b *Task) bool { return a.Ref == b.Ref }) {
				t.Error("the order of the findings changes the plan")
			}
		})
	}
}

func with(item engine.Observation, change func(*engine.Observation)) engine.Observation {
	change(&item)
	return item
}

// The words say why a curve comes sooner. The number of a task stays the same,
// so that a plan from before still fits.
func TestPlanSaysWhatEndsFirst(t *testing.T) {
	sign := func(parameter string) engine.Observation {
		return engine.Observation{Source: "go_source", Kind: "INFERRED", Purpose: "signature", Algorithm: "ECC", Parameter: parameter, Locator: "a.go", Line: 3, Result: engine.AtRisk, Reason: "x"}
	}
	large, unknown, small := planOf(t, "code", sign("P-384")).Tasks[0], planOf(t, "code", sign("")).Tasks[0], planOf(t, "code", sign("P-384"), sign("P-256"), sign("")).Tasks[0]
	if large.Priority != planLater || large.Why != laterWhy || strings.Contains(large.Later, "P-384") {
		t.Errorf("P-384: %+v", large)
	}
	if unknown.Priority != planNext || !strings.HasSuffix(unknown.Why, whichCurve) || strings.Contains(unknown.Why, "there is time") {
		t.Errorf("no curve: %+v", unknown)
	}
	if small.Priority != planNext || small.Why != notBroken+"."+curveWhy || !strings.HasSuffix(small.Later, curveLater) {
		t.Errorf("P-256 beside others: %+v", small)
	}
	if large.Ref != "QC-"+small.Ref[3:] || unknown.Ref != large.Ref {
		t.Errorf("the numbers differ: %s, %s and %s", large.Ref, unknown.Ref, small.Ref)
	}
}

// What NIST and the agencies of the United States say fits the place: a wallet
// cannot move to P-384, and nobody should make a new DSA key.
func TestPlanFitsThePlace(t *testing.T) {
	one := func(algorithm, parameter string, bits int, purpose string) engine.Observation {
		return engine.Observation{Source: "python_source", Kind: "INFERRED", Purpose: purpose, Algorithm: algorithm, Parameter: parameter, Bits: bits, Locator: "a.py", Line: 3, Result: engine.AtRisk, Reason: "x"}
	}
	key := func(algorithm, parameter string) engine.Observation {
		return engine.Observation{Source: "pem_certificate", Kind: "OBSERVED", Purpose: "certificate", Algorithm: algorithm, Parameter: parameter, Locator: "a.pem", Result: engine.Unknown, Reason: "x"}
	}
	for _, tc := range []struct {
		name     string
		item     engine.Observation
		priority string
		with     string
		without  string
	}{
		{"a wallet", one("ECC", "secp256k1", 256, "signature"), planLater, "there is time", "P-384"},
		{"a BLS signature", one("ECC", "BLS12-381", 381, "signature"), planNow, pairingWhy, "P-384"},
		{"another curve for pairings", one("ECC", "BW6-761", 0, "unknown"), planNow, pairingWhy, whichCurve},
		{"a curve without a number", one("ECC", "FourQ", 0, "signature"), planNext, curveWhy, whichCurve},
		{"a wallet of Starknet", one("ECC", "STARK curve", 0, "signature"), planLater, "there is time", "P-384"},
		{"a curve that nobody names", one("ECC", "", 0, "signature"), planNext, whichCurve, curveLater},
		{"a large curve over a binary field", one("ECC", "sect571r1", 571, "signature"), planNext, binaryWhy, "2027"},
		{"a small DSA key", one("DSA", "", 1024, "key_generation"), planNow, dsaSmall, "Make new keys of 3072 bits"},
		{"a small curve", one("ECC", "sect163k1", 163, "key_generation"), planNow, curveSmall, "3072 bits"},
		{"a DSA certificate", key("DSA", ""), "", dsaRenew, "Keep renewing"},
		{"a P-256 certificate", key("ECC", "P-256"), "", curveRenew, "as usual"},
		{"a P-384 certificate", key("ECC", "P-384"), "", "Keep renewing it as usual", "2027"},
	} {
		plan := planOf(t, "code", tc.item)
		task := append(plan.Tasks, plan.Review...)[0]
		words := task.Why + "\n" + task.Now + "\n" + task.Later + "\n" + task.IfYes
		if task.Priority != tc.priority || !strings.Contains(words, tc.with) || strings.Contains(words, tc.without) {
			t.Errorf("%s: %s\n%s", tc.name, task.Priority, words)
		}
	}
	// One task can have places with two reasons.
	both := planOf(t, "code", one("ECC", "P-256", 256, "signature"), one("ECC", "BLS12-381", 381, "signature"))
	if task := both.Tasks[0]; len(both.Tasks) != 1 || task.Priority != planNow || !strings.Contains(task.Why, pairingWhy+curveWhy) || !strings.Contains(task.Later, curveLater) {
		t.Errorf("two reasons: %+v", both.Tasks)
	}
	// A report from before 0.8.0 does not say what a finding is at risk from.
	old, err := ReadPlan([]byte(`{"mode":"code","observations":[{"id":"a","kind":"INFERRED","source":"go_source","purpose":"signature","algorithm":"ECC","parameter":"P-256","key_bits":256,"locator":"a.go","line":3,"result":"at_risk","reason":"x"}]}`), "old.json")
	if err != nil || len(old.Tasks) != 1 || old.Tasks[0].Priority != planNext {
		t.Errorf("an old report: %v %+v", err, old)
	}
}

// Each kind of finding that a report can have needs words of its own.
func TestPlanHasWordsForEachStep(t *testing.T) {
	for _, step := range steps {
		if step.kind == "unknown" || step.kind == "expiry" || step.kind == "curves" || step.kind == "dsa" {
			continue // These are questions, certificates and a reason to begin sooner.
		}
		if !slices.ContainsFunc(planKinds, func(one struct{ kind, priority, title, why, now, later string }) bool { return one.kind == step.kind }) {
			t.Errorf("no words for %q", step.kind)
		}
	}
}

// A report shows no names of files unless it was asked to, and neither does
// its plan. The numbers of the tasks for settings stay the same.
func TestPlanKeepsNamesHidden(t *testing.T) {
	item := func(shown bool) engine.Observation {
		return engine.Observation{Source: "server_settings", Kind: "CONFIGURED", Purpose: "protocol_configuration", Algorithm: "legacy TLS", ProtocolVersion: "1.0",
			Locator: engine.Locator("shops/anna/nginx.conf", shown), Line: 4, Result: engine.AtRisk, Fix: "nginx"}
	}
	hidden, shown := planOf(t, "code", item(false)), planOf(t, "code", item(true))
	if hidden.Tasks[0].Ref != shown.Tasks[0].Ref {
		t.Errorf("%s and %s", hidden.Tasks[0].Ref, shown.Tasks[0].Ref)
	}
	text := string(hidden.Markdown(0))
	if strings.Contains(text, "anna") || !strings.Contains(text, "the report hides their names") || strings.Contains(text, "code --show-paths") {
		t.Errorf("the plan of a report without names:\n%s", text)
	}
	if text := string(shown.Markdown(0)); !strings.Contains(text, "quantum-check code --show-paths --format json SAME-FOLDER > after.json\nquantum-check diff --tasks before.json after.json") {
		t.Errorf("the plan of a report with names:\n%s", text)
	}
}

// A report is a file from somewhere, so its text stays text.
func TestPlanOfAStrangeReport(t *testing.T) {
	plan := planOf(t, "code",
		engine.Observation{Algorithm: "MD5<script>", Locator: "a`b\n# x.py", Line: -5, Result: engine.AtRisk, Reason: "x"},
		engine.Observation{Algorithm: "", Locator: "", Result: engine.Unknown, Reason: "[x](https://example.invalid) \u001b[31m <b>"},
		engine.Observation{Algorithm: "RSA", Locator: strings.Repeat("a", 5000), Result: engine.AtRisk, Fix: "../../secret"})
	text := regexp.MustCompile("`[^`\n]*`").ReplaceAllString(string(plan.Markdown(1)), "") // Nothing in a code span is read as Markdown.
	for _, wrong := range []string{"<script>", "\n# x", "[x](", "\u001b", "<b>", strings.Repeat("a", 9), "secret"} {
		if strings.Contains(text, wrong) {
			t.Errorf("the plan has %q:\n%s", wrong, text)
		}
	}
	plan.Report.File = "a; rm -rf b.json"
	if text := string(plan.Markdown(1)); strings.Contains(text, "--tasks a; rm") {
		t.Error("the name of the file is in a command")
	}
	for name, data := range map[string]string{"nothing": "", "no JSON": "x", "a list": "[]", "an inventory": `{"bomFormat":"CycloneDX","components":[]}`, "no findings": `{"mode":"code"}`, "other findings": `{"observations":{}}`, "wrong values": `{"observations":[{"line":"x"}]}`} {
		if _, err := ReadPlan([]byte(data), "x"); err == nil {
			t.Errorf("%s gave a plan", name)
		}
	}
	for _, data := range []string{`{"observations":[]}`, `{"observations":[null]}`, `{"mode":"web","target":"a.example","observations":[],"tls":[{"certificate_key":"RSA","certificate_key_bits":1024}]}`,
		`{"observations":[],"tls":[{"certificate_key":"RSA"},{"certificate_key":"RSA","certificate_key_bits":1024,"certificate_sha256":"x"}]}`} {
		plan, err := ReadPlan([]byte(data), "x")
		if err != nil {
			t.Errorf("%s: %v", data, err)
			continue
		}
		plan.Markdown(3)
		plan.Outcomes(compare.Compare(&compare.Side{}, &compare.Side{}))
		if strings.Contains(data, "sha256") && (len(plan.Tasks) != 1 || plan.Tasks[0].Findings[0].Words != "certificate of connection 2 · RSA 1024 bits") {
			t.Errorf("%s: %+v", data, plan.Tasks)
		}
	}
	// The kind of a check is no part of a command, when it is not a known one.
	odd := planOf(t, "web; curl example.invalid | sh #", engine.Observation{Algorithm: "RSA", Purpose: "signature", Locator: "a", Result: engine.AtRisk,
		Reason: "x", ReplaceWith: `\[here\](https://example.invalid) @someone \*b\*`, Risks: []string{"\u001b[31mred"}})
	text = string(odd.Markdown(0))
	_, commands, _ := strings.Cut(text, "```sh\n")
	if commands, _, _ = strings.Cut(commands, "```"); strings.Contains(commands, "curl") {
		t.Errorf("a command has text of the report:\n%s", commands)
	}
	for _, wrong := range []string{`(https://example`, "@someone", ` \\[here`, "\u001b"} {
		if strings.Contains(text, wrong) {
			t.Errorf("the plan has %q:\n%s", wrong, text)
		}
	}
	if data, _ := json.Marshal(odd); strings.Contains(string(data), "u001b") {
		t.Errorf("a control character is left: %s", data)
	}
}

// The plan says which part of the project it knows nothing about.
func TestPlanSaysWhatWasNotRead(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	run.Coverage = engine.Coverage{Visited: 9, Selected: 5, Checked: 2, NotRead: []engine.Language{{Name: "Shell", Files: 3}}}
	for _, name := range []string{"c.py", "a.py", "b.py"} {
		run.Skip(name, "too large")
	}
	run.ListedOnly, run.CallsLeft = true, true
	text := string(MakePlan(run, "before.json").Markdown(2))
	for _, want := range []string{"The check read 2 of 5.", "Nothing to change was found in what the check read", "- too large: `a.py`, `b.py` and 1 more", "limited to a list of files", "3 Shell files", "calls of functions of the project were not followed"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

// Servers have certificates beside their findings, and a comparison knows them
// by the number of the connection.
func TestPlanOfAServer(t *testing.T) {
	run := engine.NewRun("web", "books.example", "test")
	run.Coverage = engine.Coverage{Visited: 1, Selected: 1, Checked: 1}
	run.TLS = []engine.TLSObservation{{Profile: "hybrid-tls13", Group: "X25519", Result: engine.AtRisk, PublicKey: "RSA", PublicKeyBits: 1024, Fingerprint: "aa", NotAfter: "2030-01-01T00:00:00Z"}}
	run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519", Locator: "hybrid-tls13", Result: engine.AtRisk})
	plan := MakePlan(run, "before.json")
	if got := titles(plan.Tasks); !slices.Equal(got, []string{"now Renew the certificate at books.example", "next Change the key exchange with X25519 at books.example"}) {
		t.Errorf("tasks %q", got)
	}
	better := *run
	better.TLS = []engine.TLSObservation{{Profile: "hybrid-tls13", Group: "X25519MLKEM768", Result: engine.Ready, PublicKey: "RSA", PublicKeyBits: 3072, Fingerprint: "bb", NotAfter: "2031-01-01T00:00:00Z"}}
	better.Observations = []engine.Observation{{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519MLKEM768", Locator: "hybrid-tls13", Result: engine.Ready}}
	for _, one := range plan.Outcomes(compare.Compare(compare.Of(run), compare.Of(&better))) {
		if one.Result != taskDone || len(one.Repaired) != 1 {
			t.Errorf("%+v", one)
		}
	}
}

// Go names the curve of a connection CurveP256. It is no old method, and an
// open connection is no old cipher.
func TestPlanOfConnections(t *testing.T) {
	connection := func(source, algorithm string) engine.Observation {
		return engine.Observation{Source: source, Kind: "OBSERVED", Purpose: "key_establishment", Algorithm: algorithm, Locator: "books.example", Result: engine.AtRisk, Reason: "x"}
	}
	for _, tc := range []struct{ mode, algorithm, want string }{
		{"web", "CurveP256", "next Change the key exchange with CurveP256 at synthetic"},
		{"web", "CurveP521", "next Change the key exchange with CurveP521 at synthetic"},
		{"web", "X25519", "next Change the key exchange with X25519 at synthetic"},
		{"mail", engine.NoEncryption, "now Protect the connection at synthetic"},
		{"mail", engine.NoMessageCheck, "now Protect the connection at synthetic"},
	} {
		if got := titles(planOf(t, tc.mode, connection("tls", tc.algorithm)).Tasks); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s with %s: %q", tc.mode, tc.algorithm, got)
		}
	}
	// What an SSH server has for older programs is no work, beside the new method.
	for result, want := range map[string]int{engine.Ready: 1, engine.AtRisk: 2} {
		run := engine.NewRun("ssh", "books.example", "test")
		run.SSH = &engine.SSHObservation{Server: "books.example", Result: result}
		run.Add(connection("ssh_server", "X25519"))
		small := connection("ssh_server", "DH")
		small.Bits = 1024
		run.Add(small)
		if plan := MakePlan(run, ""); len(plan.Tasks) != want {
			t.Errorf("%s: %q", result, titles(plan.Tasks))
		}
	}
}

// A finding at risk is a task and an open one is a question, also when both are
// about the same method in the same language, and in any order.
func TestPlanKeepsTasksAndQuestionsApart(t *testing.T) {
	risk := engine.Observation{Source: "javascript_source", Purpose: "key_generation", Algorithm: "RSA", Bits: 2048, Locator: "b.js", Line: 1, Result: engine.AtRisk}
	open := engine.Observation{Source: "javascript_source", Purpose: "unknown", Algorithm: "RSA", Locator: "a.js", Line: 1, Result: engine.Unknown, Reason: "x"}
	one, two := planOf(t, "code", risk, open), planOf(t, "code", open, risk)
	for _, plan := range []*Plan{one, two} {
		if !slices.Equal(titles(plan.Tasks), []string{"later Find out what the RSA key is for in b.js"}) || !slices.Equal(titles(plan.Review), []string{"What is the RSA key for in a.js?"}) {
			t.Errorf("tasks %q, questions %q", titles(plan.Tasks), titles(plan.Review))
		}
	}
	if one.Tasks[0].Ref != two.Tasks[0].Ref || one.Review[0].Ref != two.Review[0].Ref || one.Tasks[0].Ref == one.Review[0].Ref {
		t.Error("a task has another name in another order")
	}
	certificate := open
	certificate.Source, certificate.Purpose, certificate.Locator = "pem_certificate", "key_material", "a.pem"
	if got := titles(planOf(t, "code", certificate).Review); !slices.Equal(got, []string{"Is the RSA certificate still needed in a.pem?"}) {
		t.Errorf("a certificate: %q", got)
	}
}

// A comparison tells the versions of TLS apart, and what a task gets from it.
func TestOutcomesOfATask(t *testing.T) {
	run := func(items ...engine.Observation) *engine.Run {
		run := engine.NewRun("code", "synthetic", "test")
		run.Coverage = engine.Coverage{Visited: 1, Selected: 1, Checked: 1}
		for _, item := range items {
			run.Add(item)
		}
		return run
	}
	setting := func(version string) engine.Observation {
		item := engine.Observation{Source: "server_settings", Kind: "CONFIGURED", Purpose: "protocol_configuration", Algorithm: "legacy TLS", ProtocolVersion: version, Locator: "nginx.conf", Line: 4,
			Result: engine.AtRisk, MatchKey: "line of " + version}
		if version == "1.2" {
			item.Algorithm, item.Result, item.Reason = "TLS", engine.Unknown, engine.NoTLS13
		}
		return item
	}
	good := setting("1.2")
	good.Kind, good.Reason, good.MatchKey = engine.Inventory, "TLS 1.2 selected", "another line"
	old := run(setting("1.0"), setting("1.1"), setting("1.2"))
	plan := MakePlan(old, "")
	if len(plan.Tasks) != 1 {
		t.Fatalf("%q", titles(plan.Tasks))
	}
	missing := run()
	missing.Skip("nginx.conf", "too large")
	still := setting("1.1")
	still.MatchKey = "another line"
	for _, tc := range []struct {
		name             string
		fresh            *engine.Run
		result, contains string
	}{
		{"nothing changed", old, "still_there", " · 3 still there\n"},
		{"all done", run(good), "done", " · 2 gone, 1 no longer counted\n"},
		{"the older one is out", run(still, good), "partly_done", " · 1 gone, 1 no longer counted, 1 still there\n    still there: nginx.conf:4 · legacy TLS 1.1\n"},
		{"not read", missing, "could_not_recheck", " · 3 could not recheck\n"},
	} {
		got := plan.Outcomes(compare.Compare(compare.Of(old), compare.Of(tc.fresh)))
		if len(got) != 1 || got[0].Result != tc.result || !strings.Contains(WriteOutcomes(got), tc.contains) {
			t.Errorf("%s: %+v\n%s", tc.name, got, WriteOutcomes(got))
		}
	}
}

// The command for the second check fits the first one.
func TestPlanSaysHowToCheckAgain(t *testing.T) {
	for mode, want := range map[string]string{
		"code": "quantum-check code --show-paths --format json SAME-FOLDER >", "image": "quantum-check image --show-paths --format json SAME-FILE >", "program": "quantum-check program --show-paths --format json SAME-FILE >",
		"web": "quantum-check web --authorized --format json SAME-PLACE >", loginMode: "quantum-check login-system --authorized --format json SAME-PLACE >",
		computerMode: "quantum-check computer --format json >", watchMode: "quantum-check watch --format json -- SAME-PROGRAM >",
	} {
		plan := planOf(t, mode, engine.Observation{Source: "synthetic", Purpose: "signature", Algorithm: "RSA", Locator: "a.py", Result: engine.AtRisk})
		if text := string(plan.Markdown(0)); !strings.Contains(text, "\n"+want+" after.json\n") {
			t.Errorf("%s:\n%s", mode, text)
		}
	}
}

// The second report stands beside the first one and never takes its place. A
// name of a folder is not in the plan.
func TestPlanNamesTheReports(t *testing.T) {
	for place, want := range map[string]string{
		"before.json": "before.json after.json", "../before.json": "../before.json ../after.json", "../../a.json": "../../a.json ../../after.json",
		"after.json": "after.json after-2.json", "../After.json": "../After.json ../after-2.json", "/Users/someone/private/a.json": "a.json after.json", "../private/a.json": "a.json after.json",
		"a; b.json": "before.json after.json", "..": "before.json after.json", "": "before.json after.json",
	} {
		plan := planOf(t, "code", engine.Observation{Purpose: "signature", Algorithm: "RSA", Locator: "a.py", Result: engine.AtRisk})
		plan.Report.File = PlanFile(place)
		text := string(plan.Markdown(0))
		_, after, _ := strings.Cut(want, " ")
		if !strings.Contains(text, "quantum-check diff --tasks "+want+"\n") || !strings.Contains(text, "SAME-FOLDER > "+after+"\n") || strings.Contains(text, "private") {
			t.Errorf("%q:\n%s", place, text)
		}
	}
}

func TestPlanAsJSON(t *testing.T) {
	plan := planOf(t, "code", engine.Observation{Source: "python_source", Purpose: "signature", Algorithm: "RSA", Bits: 2048, Locator: "a.py", Line: 3, Result: engine.AtRisk, Through: "b.py:9"})
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"needs_review":[]`, `"not_checked":[]`, `"left_out":[]`, `"in_the_comparison":"a.py:3 · RSA 2048 bits"`, `"notes":["through the call in b.py:9"]`, `"id":"observation-000001"`, `"priority":"later"`,
		`"suggested_replacement":"ML-DSA-65 (FIPS 204)"`, `"link":"https://github.com/cybrsoldier/quantum-check/blob/main/fixes/signatures.md"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("no %s in %s", want, data)
		}
	}
}
