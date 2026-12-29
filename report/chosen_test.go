// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func chosenRun() *engine.Run {
	run := engine.NewRun("code", "synthetic", "test")
	item := engine.Observation{Source: "python_source", Locator: "keys.py", Line: 3, Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Reason: "makes a key", Kind: "INFERRED", Result: engine.AtRisk, OneOfSeveral: true}
	run.Add(item)
	item.Algorithm, item.Parameter, item.Bits, item.Line = "ECC", "P-256", 256, 4
	run.Add(item)
	item.Algorithm, item.Parameter, item.Bits, item.Line = "MD5", "", 0, 5
	run.Add(item)
	item.Algorithm, item.Bits, item.Line, item.OneOfSeveral = "RSA", 3072, 6, false
	run.Add(item)
	return run
}

// Every report says when a method is one of several that the code can choose.
func TestOneOfSeveralInTheReports(t *testing.T) {
	run := chosenRun()
	var out strings.Builder
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"one of several that the code can choose, with 1024 bits", "one of several that the code can choose, with P-256", "one of several that the code can choose\n"} {
		if strings.Count(text, want) != 1 {
			t.Errorf("want %q once in\n%s", want, text)
		}
	}
	if strings.Count(text, "one of several") != 3 {
		t.Errorf("the last one is not one of several:\n%s", text)
	}

	if notes := string(Annotations(run, "", 10)); strings.Count(notes, ". One of several that the code can choose") != 3 || !strings.Contains(notes, "makes a key. One of several that the code can choose, with P-256.\n") {
		t.Error(notes)
	}
	if comment := string(Comment(run, "")); strings.Count(comment, "<br>One of several that the code can choose") != 3 {
		t.Error(comment)
	}
	for i, item := range run.Observations {
		if said := strings.Contains(strings.Join(Explain(item).Why, "\n"), "This is one of several that it can choose."); said != (i < 3) {
			t.Errorf("%d: %q", i, Explain(item).Why)
		}
	}

	page, err := HTML(run, false)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := Audit(run, false, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, page := range map[string]string{"HTML": string(page), "audit": string(pack)} {
		if count := strings.Count(page, "Makes a key. One of several that the code can choose.</p>"); count != 3 || strings.Count(page, "Makes a key.</p>") != 1 {
			t.Errorf("the %s page says it %d times", name, count)
		}
	}

	called := run.Observations[0]
	called.Callers, called.LineKey = []engine.Caller{{Locator: "app.py", Line: 4}}, "key"
	if note, from := chosenNote(called), calledFrom(called, callerPlace); note != "one of several that the code can choose, with 1024 bits" || from != "Called from app.py:4" {
		t.Errorf("the code chooses the size and not its caller: %q, %q", note, from)
	}

	raw, err := SARIF(run, "")
	if err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Runs []struct {
			Results []struct{ Message struct{ Text string } }
		}
	}
	if err := json.Unmarshal(raw, &sarif); err != nil {
		t.Fatal(err)
	}
	said := 0
	for _, result := range sarif.Runs[0].Results {
		if strings.Contains(result.Message.Text, ". One of several that the code can choose") {
			said++
		}
	}
	if said != 3 {
		t.Errorf("%d of the results say it: %+v", said, sarif.Runs[0].Results)
	}

	table, err := FindingsCSV(run)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(table), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 5 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	reason := slices.Index(rows[0], "reason")
	if rows[2][reason] != "makes a key; one of several that the code can choose, with P-256" || rows[4][reason] != "makes a key" {
		t.Errorf("%q", rows)
	}
}
