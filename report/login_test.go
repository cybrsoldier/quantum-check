// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func loginRun(result, progress string, items ...engine.Observation) *engine.Run {
	run := engine.NewRun(loginMode, "https://login.example.com:8443/a", "test")
	run.Coverage = engine.Coverage{Visited: 2, Selected: 2, Checked: 2}
	run.Login = &engine.LoginObservation{Address: run.Target, Standard: "openid", KeysRead: true, NewMethod: progress, Result: result, Reason: "it publishes <keys>",
		Contacted: []engine.LoginContact{{Page: "settings", Server: "login.example.com:8443", Address: "93.184.216.34"}, {Page: "keys", Server: "keys.example.com"}}, Notes: []string{"none: <b>a note</b>"}}
	for _, item := range items {
		item.Source, item.Purpose, item.Locator, item.Reason = loginSource, "signature", run.Target, "seen"
		run.Add(item)
		run.Login.Keys = append(run.Login.Keys, engine.LoginKey{Use: "signature", Algorithm: item.Algorithm, Parameter: item.Parameter, Bits: item.Bits})
	}
	return run
}

var (
	loginOld    = engine.Observation{Algorithm: "RSA", Bits: 2048, Result: engine.AtRisk, OfferedNames: []string{"RS256"}, ReplaceWith: "ML-DSA"}
	loginSecret = engine.Observation{Algorithm: engine.SecretShown, Result: engine.AtRisk, ReplaceWith: "a new key"}
	loginNew    = engine.Observation{Algorithm: "ML-DSA", Parameter: "65", Result: engine.Ready, OfferedNames: []string{"ML-DSA-65"}}
)

func TestLoginSteps(t *testing.T) {
	for _, tc := range []struct {
		run  *engine.Run
		want []string
	}{
		{loginRun(engine.AtRisk, engine.LoginNotOffered, loginOld), []string{"Ask your login provider, or the maker of your login software: when can", "Test your apps before that day"}},
		{loginRun(engine.AtRisk, engine.LoginStarted, loginOld), []string{"Ask your login provider, or the maker of your login software: from when", "Test your apps before that day"}},
		{loginRun(engine.AtRisk, engine.LoginOffered, loginOld, loginNew), []string{"Move your apps to ML-DSA", "When no app needs the older keys"}},
		{loginRun(engine.Ready, engine.LoginOffered, loginNew), []string{"Ask the people who own each app"}},
		{loginRun(engine.AtRisk, engine.LoginNotOffered, loginSecret, loginOld), []string{"Tell the people who run the login system today", "Ask your login provider", "Test your apps"}},
		{loginRun(engine.AtRisk, engine.LoginOffered, loginSecret, loginNew), []string{"Tell the people who run the login system today"}},
		{loginRun(engine.AtRisk, engine.LoginNotOffered, engine.Observation{Algorithm: "RSA", Bits: 1024, Result: engine.AtRisk}), []string{"Ask the people who run the login system to replace the small keys now", "Ask your login provider", "Test your apps"}},
		{loginRun(engine.Unknown, engine.LoginOffered, loginNew, engine.Observation{Result: engine.Unknown}), []string{"Ask the people who run the login system what the keys are"}},
	} {
		got := loginSteps(tc.run) // Without the step for connections, because the port is not 443.
		if len(got) != len(tc.want) {
			t.Errorf("%s, %s: %d steps, expected %d: %q", tc.run.Login.Result, tc.run.Login.NewMethod, len(got), len(tc.want), got)
			continue
		}
		for i := range got {
			if !strings.HasPrefix(got[i], tc.want[i]) {
				t.Errorf("%q, expected %q", got[i], tc.want[i])
			}
		}
	}
}

func TestShareForALoginSystem(t *testing.T) {
	run := loginRun(engine.AtRisk, engine.LoginOffered, loginOld, loginNew)
	page, err := HTML(run, true)
	text := string(page)
	for _, want := range []string{"Cryptography of https://login.example.com:8443/a", "This login system publishes &lt;keys&gt;.", "2 of 2 selected pages were checked.", "none: &lt;b&gt;a note&lt;/b&gt;",
		"Contacted: login.example.com:8443 at 93.184.216.34 (settings); keys.example.com, without a connection (keys).", "Move your apps to ML-DSA", "could break these signing keys", "New methods offered", "RS256"} {
		if err != nil || !strings.Contains(text, want) {
			t.Errorf("%v, no %q", err, want)
		}
	}
	for _, wrong := range []string{"in the code", "one connection", "recorded now can be read later", "The server offers", "<b>a note"} {
		if strings.Contains(text, wrong) {
			t.Errorf("the page has %q", wrong)
		}
	}
	audit, err := Audit(run, true, "", nil)
	if text = plainText(audit); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Plan the move to ML-DSA with the people who run the login system.", "NIST", "none: "} {
		if !strings.Contains(text, want) {
			t.Errorf("the audit report has no %q\n%s", want, text)
		}
	}
	table, err := FindingsCSV(run)
	if err != nil || !bytes.Contains(table, []byte("quantum-nist")) || !bytes.Contains(table, []byte("RS256")) {
		t.Errorf("%v\n%s", err, table)
	}
}

// The connections come up only when nothing else is urgent, and they can be
// checked only on the usual port.
func TestLoginStepForConnections(t *testing.T) {
	for _, tc := range []struct {
		address string
		item    engine.Observation
		want    bool
	}{
		{"https://login.example.com/a", loginOld, true}, {"https://login.example.com:8443", loginOld, false},
		{"https://login.example.com", loginSecret, false}, {"https://login.example.com", engine.Observation{Algorithm: "RSA", Bits: 1024, Result: engine.AtRisk}, false},
	} {
		run := loginRun(engine.AtRisk, engine.LoginNotOffered, tc.item)
		run.Login.Address = tc.address
		all := strings.Join(loginSteps(run), "\n")
		if strings.Contains(all, "quantum-check web --authorized login.example.com") != tc.want {
			t.Errorf("%s, %s: %s", tc.address, tc.item.Algorithm, all)
		}
	}
}

func TestLoginProgress(t *testing.T) {
	words := map[string]bool{}
	for _, progress := range []string{engine.LoginOffered, engine.LoginStarted, engine.LoginNotOffered} {
		for _, read := range []bool{true, false} {
			text := progressWords(&engine.LoginObservation{NewMethod: progress, KeysRead: read})
			words[text] = true
			if !read && progress != engine.LoginOffered && strings.Contains(text, "offer") {
				t.Errorf("without the keys: %s", text)
			}
		}
	}
	if len(words) != 5 || progressWords(&engine.LoginObservation{NewMethod: engine.Unknown}) != "" {
		t.Errorf("%v", words)
	}
}

func TestReportsOfAPublishedSecretKey(t *testing.T) {
	run := loginRun(engine.AtRisk, engine.LoginNotOffered, loginSecret, loginOld)
	run.Observations[0].Purpose = "protocol_configuration"
	audit, err := Audit(run, true, "", nil)
	table, errTable := FindingsCSV(run)
	if text := plainText(audit); err != nil || errTable != nil || !strings.Contains(text, "1 Published secret keys Anyone who sees one can use it") || !strings.Contains(text, "Today") || strings.Contains(text, "Old settings and hashes") || !bytes.Contains(table, []byte("Published secret keys")) {
		t.Errorf("%v, %v\n%s\n%s", err, errTable, text, table)
	}
	data, err := cbom.Build(run)
	if err != nil || !bytes.Contains(data, []byte(engine.SecretShown)) || bytes.Count(data, []byte(`"verify"`)) != 1 || !bytes.Contains(data, []byte(`"primitive": "other"`)) { // The one of the RSA key.
		t.Errorf("%v\n%s", err, data)
	}
}

// A new key can be there long before apps get its signature.
func TestReportsOfANewKeyThatIsNotOffered(t *testing.T) {
	alone := engine.Observation{Algorithm: "ML-DSA", Parameter: "65", Result: engine.Unknown, Kind: engine.Named}
	run := loginRun(engine.AtRisk, engine.LoginStarted, loginOld, alone)
	page, err := HTML(run, true)
	table, errTable := FindingsCSV(run)
	if err != nil || errTable != nil || !strings.Contains(string(page), "1 kind of key for ML-DSA, because nothing shows that apps can get its signature yet.") || strings.Contains(string(page), "not seen in use") ||
		!bytes.Contains(table, []byte(loginNamed)) || bytes.Contains(table, []byte("not seen in use")) {
		t.Errorf("%v, %v\n%s\n%s", err, errTable, page, table)
	}
	if got := Explain(run.Observations[1]); !strings.Contains(strings.Join(got.Why, " "), "nothing shows that apps can get its signature yet") || strings.Contains(strings.Join(got.Why, " "), "what it is") {
		t.Errorf("%+v", got)
	}
}

func TestExplainALoginSystem(t *testing.T) {
	run := loginRun(engine.AtRisk, engine.LoginNotOffered, loginOld, loginNew, loginSecret, engine.Observation{Result: engine.Unknown})
	for i, want := range []string{"make login tokens for anyone", "offers a signature made to resist", "anyone who reads the page can use that key today", "Someone who knows the login system"} {
		got := Explain(run.Observations[i])
		all := strings.Join(append(got.Why, got.NextSteps...), "\n")
		if !strings.Contains(all, want) || strings.Contains(all, "the code") || strings.Contains(all, "read later") || strings.Contains(got.Finding, ": ,") {
			t.Errorf("%s\n%s", got.Finding, all)
		}
	}
}
