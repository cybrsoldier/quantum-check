// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/csv"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func auditRun() *engine.Run {
	run := sharedRun()
	old := false
	run.Add(engine.Observation{Source: "go_source", Algorithm: "X25519", Purpose: "key_establishment", Locator: "b.go", Line: 9, Result: engine.AtRisk, Reason: "exchange", New: &old})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "ECC", Purpose: "signature", Locator: "b.go", Line: 2, Result: engine.AtRisk, Reason: "curve"})
	run.Add(engine.Observation{Source: "python_source", Algorithm: "MD5", Purpose: "unknown", Locator: "h.py", Line: 1, Result: engine.Unknown, Reason: "hash"})
	run.Add(engine.Observation{Source: "python_source", Algorithm: "MD5", Purpose: "unknown", Locator: "i.py", Line: 1, Result: engine.Unknown, Reason: "hash", Ignored: true, IgnoredBy: "comment", IgnoreReason: "only a cache name", IgnoreUntil: "2027-03-01"})
	run.Add(engine.Observation{Source: "go_source", Kind: engine.Inventory, Algorithm: "AES", Mode: "gcm", Purpose: "encryption", Locator: "j.go", Line: 5, Result: engine.Unknown, Reason: "listed"})
	run.Add(engine.Observation{Source: "go_source", Kind: engine.Inventory, Purpose: "signature", Locator: "k.go", Line: 6, Result: engine.Unknown, Reason: engine.KeyReason})
	run.Add(engine.Observation{Source: "manifest", Package: "pynacl", Version: "1.5", Purpose: "dependency_inventory", Locator: "requirements.txt", Result: engine.Unknown, Reason: "library"})
	run.Skip("big.js", "too large")
	return run
}

func plainText(page []byte) string {
	text := regexp.MustCompile(`<style>[\s\S]*?</style>|<[^>]+>`).ReplaceAllString(string(page), " ")
	return strings.Join(strings.Fields(text), " ")
}

func TestAuditReport(t *testing.T) {
	run := auditRun()
	page, err := Audit(run, true, "3 of 4 fields.", []PackFile{{"report.html", "This report."}})
	if err != nil {
		t.Fatal(err)
	}
	text := plainText(page)
	for _, want := range []string{
		"1 Small keys", "2 Key exchange", "3 Elliptic curves below 384 bits", "4 Signatures", "5 Unknown", // The order.
		"1 part could not be checked", "1 × too large big.js",
		"F2 ECC · signs or checks a signature Curve.",
		"b.go:2, 3 c.go:4", // A file once, with its lines in order.
		"Only a cache name. Marked by a comment at the line, until 2027-03-01.",
		"1 entry in test code.",
		"1 open question could belong here",
		"AES encryption listed only 1", "pynacl 1.5 libraries library in use 1",
		"The key says which method this is", "k.go:6",
		"1 library with cryptography: pynacl.",
		"Yes, in 1 place: RSA (1024 bits). A person has to look at 1 more use of old methods",
		"3 places sign or check a signature", "3 of 4 fields.", "Reviewed by", "was there before", "Made with",
		"Deprecated after 2028, not allowed after 2032, as NIST plans it",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not have %q", want)
		}
	}
	for _, word := range []string{"complian", "quantum safe", "quantum-safe", "quantum proof", "certified", "guarantee", "ZgotmplZ", "0 places"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(word)) {
			t.Errorf("the report says %q", word)
		}
	}
	for _, link := range regexp.MustCompile(`href="#([^"]+)"`).FindAllStringSubmatch(string(page), -1) {
		if !strings.Contains(string(page), `id="`+link[1]+`"`) {
			t.Errorf("a link leads nowhere: %s", link[1])
		}
	}
	if without, _ := Audit(run, false, "", nil); strings.Contains(string(without), "Made with") {
		t.Error("the credit is still there")
	}
}

// Text from the checked code is never markup or a link.
func TestAuditReportIsSafe(t *testing.T) {
	run := engine.NewRun("code", hostile, hostile)
	run.SourceRevision = hostile
	run.Add(engine.Observation{Source: "go_source", Algorithm: hostile, Purpose: hostile, Locator: hostile, Line: 1, Result: engine.AtRisk, Reason: hostile, RuleSource: hostile, Subject: hostile, NotAfter: hostile})
	run.Add(engine.Observation{Kind: engine.Inventory, Locator: hostile, Reason: engine.KeyReason})
	run.Add(engine.Observation{Algorithm: hostile, Locator: hostile, Ignored: true, IgnoredBy: hostile, IgnoreReason: hostile, IgnoreUntil: hostile})
	run.Add(engine.Observation{Algorithm: hostile, Kind: engine.Named, Locator: hostile})
	run.Gone = []engine.Gone{{Locator: hostile, Algorithm: hostile}}
	run.Skip(hostile, hostile)
	page, err := Audit(run, true, hostile, []PackFile{{hostile, hostile}})
	if err != nil {
		t.Fatal(err)
	}
	if text := strings.ToLower(string(page)); strings.Contains(text, "<script") || strings.Contains(text, "<img") {
		t.Error("text of the checked code became markup")
	}
}

func TestAuditReportOfAWebsite(t *testing.T) {
	run := engine.NewRun("web", "example.com", "test")
	run.Profiles = []string{"hybrid-tls13", comparisonProfile}
	run.Coverage = engine.Coverage{Visited: 2, Selected: 2, Checked: 2}
	run.TLS = []engine.TLSObservation{
		{Profile: "hybrid-tls13", Group: "X25519MLKEM768", Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", Result: engine.Ready, Reason: "seen", PublicKey: "RSA", PublicKeyBits: 4096},
		{Profile: comparisonProfile, Group: "CurveP384", Result: engine.AtRisk, Reason: "seen", PublicKey: "RSA"},
	}
	run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519MLKEM768", Locator: "hybrid-tls13", Result: engine.Ready})
	run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "CurveP384", Locator: comparisonProfile, Result: engine.AtRisk})
	page, err := Audit(run, true, "", nil)
	text := plainText(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 Signatures", "RSA (4096 bits)", "TLS 1.3, TLS_AES_128_GCM_SHA256", "A check of the code can help 1.",
		"agreed on a key with X25519MLKEM768. With a client that knows older methods only, it agreed with CurveP384."} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not have %q", want)
		}
	}
	for _, wrong := range []string{"Looked for, and nothing seen", "Key exchange Start here", "Everything that was seen", "this code"} {
		if strings.Contains(text, wrong) {
			t.Errorf("the report has %q", wrong)
		}
	}
}

// A server that knows older methods only fails the first connection, and the
// second one shows what it does.
func TestAuditReportOfAServerWithoutNewMethods(t *testing.T) {
	run := engine.NewRun("mail", "example.com", "test")
	run.Profiles = []string{"hybrid-tls13", comparisonProfile}
	run.Coverage = engine.Coverage{Visited: 2, Selected: 2, Checked: 2}
	for _, server := range []string{"new.example.com", "old.example.com"} {
		if server == "new.example.com" {
			run.TLS = append(run.TLS, engine.TLSObservation{Server: server, Profile: "hybrid-tls13", Group: "X25519MLKEM768", Result: engine.Ready})
		}
		run.TLS = append(run.TLS, engine.TLSObservation{Server: server, Profile: comparisonProfile, Group: "X25519", Result: engine.AtRisk, PublicKey: "RSA", PublicKeyBits: 1024,
			Signature: "SHA1-RSA", Fingerprint: server, NotAfter: "2020-01-01T00:00:00Z", Expiry: engine.Expired})
		run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519", Locator: server + " " + comparisonProfile, Result: engine.AtRisk})
	}
	page, err := Audit(run, true, "", nil)
	text := plainText(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 Old settings and hashes They are weak already, so fix them soon. SHA-1 Now. 2", "2 Small keys", "3 Certificates that have expired or end soon", "Now where the date has passed.",
		"4 Key exchange Start here if the data must stay private for many years. It can be recorded today and read later. X25519 First of the work for quantum computers. Before the end of 2030 where the data is sensitive. 1 "} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not have %q\n%s", want, text[:2500])
		}
	}
	data, err := FindingsCSV(run)
	if err != nil || strings.Count(string(data), "\ncertificate-") != 4 || strings.Count(string(data), "made to compare") != 1 {
		t.Errorf("%v\n%s", err, data)
	}

	run = engine.NewRun("web", "example.com", "test")
	run.Skip("example.com", "certificate expired")
	page, _ = Audit(run, true, "", nil)
	if text := plainText(page); !strings.Contains(text, "Nothing could be checked, so this report cannot say what to change.") {
		t.Error("a check of nothing reads as good news")
	}
}

func TestDraftAnswers(t *testing.T) {
	const allOpen = "No cryptography was seen"
	for _, tc := range []struct {
		name, question string
		item           engine.Observation
		want, wrong    string
	}{
		{"open key file", "asd-2026 q11", engine.Observation{Algorithm: "RSA", Purpose: "key_material", Result: engine.Unknown}, "0 for other uses, and 1 where a person has to say what it is for", ""},
		{"encryption", "asd-2026 q08", engine.Observation{Algorithm: "RSA", Purpose: "unknown", Result: engine.AtRisk, Reason: engine.EncryptionReason}, "1 place agrees on a key or encrypts", "No place"},
		{"certificate", "asd-2026 q13", engine.Observation{Source: "pem_certificate", Algorithm: "RSA", Purpose: "key_material", Result: engine.AtRisk}, "A person has to look at 1 more place with a key", ""},
		{"open signature", "asd-2026 q13", engine.Observation{Kind: engine.Inventory, Purpose: "signature", Result: engine.Unknown, Reason: engine.KeyReason}, "A person has to look at 1 more place with a key", ""},
		{"open cipher", "asd-2026 q01", engine.Observation{Kind: engine.Inventory, Purpose: "encryption", Result: engine.Unknown, Reason: engine.ChosenReason}, "1 more call uses a method that is not clear", allOpen},
		{"library", "auscert-1-0 q02", engine.Observation{Package: "cryptography", Purpose: "dependency_inventory", Result: engine.Unknown}, "1 library with cryptography is in the dependency files", allOpen},
		{"nothing weak", "auscert-1-0 q10", engine.Observation{Algorithm: "RSA", Bits: 3072, Result: engine.AtRisk}, "That does not prove that there is nothing.", "Yes"},
	} {
		run := engine.NewRun("code", "x", "test")
		run.Add(tc.item)
		found, _ := evidenceOf(run).answer(tc.question, "code")
		if !strings.Contains(found, tc.want) || tc.wrong != "" && strings.Contains(found, tc.wrong) {
			t.Errorf("%s: %q", tc.name, found)
		}
	}
	if found, _ := evidenceOf(engine.NewRun("code", "x", "test")).answer("asd-2026 q01", "code"); !strings.Contains(found, allOpen) {
		t.Errorf("nothing: %q", found)
	}
	run := engine.NewRun("code", "x", "test")
	run.Add(engine.Observation{Kind: engine.Inventory, Purpose: "encryption", Result: engine.Unknown, Reason: engine.ChosenReason})
	if page, _ := Audit(run, true, "", nil); strings.Contains(string(page), allOpen) {
		t.Error("the report says that nothing was seen, next to a place to look at")
	}
}

func TestAuditReportOfAPartOfTheFiles(t *testing.T) {
	run := auditRun()
	run.Skip(engine.WholeTree, "time limit reached")
	page, _ := Audit(run, true, "", nil)
	text := plainText(page)
	if !strings.Contains(text, "The check stopped before it saw every file") || !strings.Contains(text, "2 files were checked before it stopped.") || strings.Contains(text, "2 of 3 selected") {
		t.Error("a stopped check looks complete")
	}
	run = engine.NewRun("code", "x", "test")
	run.ListedOnly, run.Listed = true, []string{"a.go"}
	page, _ = Audit(run, true, "", nil)
	text = plainText(page)
	if !strings.Contains(text, "Only 1 listed file of a folder of source code") || !strings.Contains(text, "The other files of the folder were not checked.") || strings.Contains(text, "No selected part was left unread") {
		t.Error("a check of some files looks like one of all")
	}
}

func TestAuditWords(t *testing.T) {
	for want, item := range map[string]engine.Observation{
		"legacy TLS 1.1": {Algorithm: "legacy TLS", ProtocolVersion: "1.1"}, "TLS 1.3": {Algorithm: "TLS", ProtocolVersion: "1.3"}, "SSL 3.0": {Algorithm: "legacy TLS", ProtocolVersion: "SSL 3.0"},
		"legacy TLS": {Algorithm: "legacy TLS"}, "RSA (1024 bits)": {Algorithm: "RSA", Bits: 1024},
	} {
		if got := auditWords(item); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// With --include-tests the list has what test code uses, too.
func TestAuditReportWithTestCode(t *testing.T) {
	run := engine.NewRun("code", "x", "test")
	run.Add(engine.Observation{Source: "go_source", Kind: engine.Inventory, Algorithm: "AES", Purpose: "encryption", Locator: "a_test.go", Context: "test", Result: engine.Unknown})
	page, _ := Audit(run, true, "", nil)
	if text := plainText(page); !strings.Contains(text, "1 entry in test code.") || strings.Contains(text, "AES encryption") {
		t.Error("test code counts without being asked for")
	}
	run.Counted = []string{"test"}
	page, _ = Audit(run, true, "", nil)
	data, _ := FindingsCSV(run)
	if text := plainText(page); strings.Contains(text, "1 entry in test code.") || !strings.Contains(text, "AES encryption") || !strings.Contains(string(data), "for the inventory only") {
		t.Error("test code does not count although it was asked for")
	}
}

func TestFindingsTable(t *testing.T) {
	run := auditRun()
	run.Add(engine.Observation{Source: "go_source", Algorithm: "RSA", Locator: "=HYPERLINK(\"x\"),a.go", Reason: "+1", Result: engine.AtRisk})
	data, err := FindingsCSV(run)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != len(run.Observations)+1 {
		t.Fatalf("%d rows for %d entries: %v", len(rows), len(run.Observations), err)
	}
	column := func(row []string, name string) string { return row[slices.Index(rows[0], name)] }
	for i, item := range run.Observations {
		row := rows[i+1]
		if counts := column(row, "counts") == "yes"; column(row, "id") != item.ID || counts != run.Counts(item) || counts == (column(row, "why_it_does_not_count") != "") {
			t.Errorf("row %d: %q", i+1, row)
		}
		if (column(row, "finding") != "") != run.Counts(item) {
			t.Errorf("row %d is in no group or in a wrong one: %q", i+1, row)
		}
	}
	last := rows[len(rows)-1]
	if column(last, "place") != "'=HYPERLINK(\"x\"),a.go" || column(last, "reason") != "'+1" {
		t.Errorf("a cell can be read as a formula: %q", last)
	}
	if got := column(rows[1], "official_rules"); got != "small-keys us-keys us-signatures quantum-eu quantum-uk" {
		t.Errorf("rules of a small key: %q", got)
	}
}

func TestOfficialRules(t *testing.T) {
	run := engine.NewRun("code", "x", "test")
	for want, item := range map[string]engine.Observation{
		"triple-des":           {Algorithm: "3DES"},
		"des":                  {Algorithm: "DES"},
		"rc4":                  {Algorithm: "RC4", Source: "server_settings"},
		"md5":                  {Algorithm: "MD5"},
		"old-tls":              {Algorithm: "legacy TLS", ProtocolVersion: "TLS 1.1"},
		"sha1":                 {Algorithm: "HMAC-SHA-1", Purpose: "mac"},
		"sha1-signatures sha1": {Algorithm: "SHA-1", Purpose: "signature"},
		"small-keys us-keys us-signatures quantum-eu quantum-uk": {Algorithm: "ECC", Bits: 192},
		"nist-curves us-signatures quantum-eu quantum-uk":        {Algorithm: "Ed25519"},
		"dsa us-signatures quantum-eu quantum-uk":                {Algorithm: "DSA", Bits: 2048},
		"quantum-nist us-keys quantum-eu quantum-uk":             {Algorithm: "RSA", Bits: 2048, Purpose: "encryption"},
	} {
		item.Result = engine.AtRisk
		item.Risks = engine.Risks(item)
		if got := strings.Join(officialCodes(run, item), " "); got != want {
			t.Errorf("%s: got %q, want %q", item.Algorithm, got, want)
		}
		if item.Ignored = true; officialCodes(run, item) != nil {
			t.Errorf("%s counts although it is accepted", item.Algorithm)
		}
	}
	// The texts are not about these.
	for _, item := range []engine.Observation{{Algorithm: "RC4", Source: "ssh_server"}, {Algorithm: "MD5", Purpose: "mac"}, {Algorithm: "legacy TLS", ProtocolVersion: "SSLv3"}} {
		if item.Result = engine.AtRisk; officialCodes(run, item) != nil {
			t.Errorf("%s: a rule that is not about it", item.Algorithm)
		}
	}
	// Nobody knows yet what these are for. AES and new methods are not about a rule.
	for name, want := range map[string]int{"SHA-1": 2, "RSA": 4, "AES": 0, "ML-KEM": 0} {
		open := 0
		for _, rule := range officialRules {
			if openFor(run, rule, engine.Observation{Algorithm: name, Purpose: "signature", Result: engine.Unknown}) {
				open++
			}
		}
		if open != want {
			t.Errorf("%s: %d open rules, want %d", name, open, want)
		}
	}
	for _, rule := range officialRules {
		if !strings.HasPrefix(rule.Link, "https://") || rule.Says == "" || rule.When == "" || (rule.about == nil) != (rule.needs != "") {
			t.Errorf("%s is not complete", rule.Code)
		}
	}
}

// Each question has a topic, and each one that a check can support has an answer.
func TestEveryOfficialQuestionHasWords(t *testing.T) {
	var file questionList
	if err := json.Unmarshal(questionFile, &file); err != nil {
		t.Fatal(err)
	}
	for _, list := range file.Lists {
		if len(topics[list.Code]) != len(list.Questions) || listTerms[list.Code] == "" || list.Link == "" {
			t.Errorf("%s: %d topics for %d questions", list.Code, len(topics[list.Code]), len(list.Questions))
		}
		for _, question := range list.Questions {
			for _, mode := range question.Modes {
				if found, add := (evidence{}).answer(list.Code+" "+question.Code, mode); found == "" || add == "" {
					t.Errorf("%s %s has no answer for %s", list.Code, question.Code, mode)
				}
			}
		}
	}
}

func TestStatefulKeysAreForSigning(t *testing.T) {
	for _, name := range []string{"ML-DSA", "LMS", "XMSS"} {
		run := engine.NewRun("code", "synthetic", "test")
		run.Add(engine.Observation{Source: "go", Line: 1, Algorithm: name, Purpose: "key_generation", Kind: "INFERRED", Result: engine.Unknown, Reason: engine.StatefulReason})
		if got := evidenceOf(run); got.signature != 1 || got.other != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
