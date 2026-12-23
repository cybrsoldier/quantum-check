// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func calledRun(callers, more int) *engine.Run {
	run := engine.NewRun("code", "synthetic", "test")
	item := engine.Observation{Source: "python_source", Locator: "keys.py", Line: 3, Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Reason: "makes a key",
		Kind: "INFERRED", Result: engine.AtRisk, MoreCallers: more}
	for i := range callers {
		item.Callers = append(item.Callers, engine.Caller{Locator: fmt.Sprintf("app[%d].py", i), Line: i + 1})
	}
	run.Add(item)
	return run
}

// Every report says from where a function with a finding in it is called.
func TestCallersInTheReports(t *testing.T) {
	for _, one := range []struct {
		callers, more int
		want          string
	}{
		{0, 0, ""},
		{1, 0, "Called from app[0].py:1"},
		{2, 0, "Called from app[0].py:1 and app[1].py:2"},
		{5, 0, "Called from app[0].py:1, app[1].py:2, app[2].py:3, app[3].py:4 and app[4].py:5"},
		{6, 0, "Called from app[0].py:1, app[1].py:2, app[2].py:3, app[3].py:4, app[4].py:5 and 1 more place"},
		{6, 300, "Called from app[0].py:1, app[1].py:2, app[2].py:3, app[3].py:4, app[4].py:5 and 301 more places"},
	} {
		run := calledRun(one.callers, one.more)
		var out strings.Builder
		if err := Write(&out, run, "text"); err != nil {
			t.Fatal(err)
		}
		text, notes := out.String(), string(Annotations(run, "", 10))
		explained := strings.Join(Explain(run.Observations[0]).Why, "\n")
		if one.want == "" {
			if strings.Contains(text+notes+explained, "alled from") {
				t.Errorf("nobody calls it:\n%s\n%s\n%s", text, notes, explained)
			}
			continue
		}
		if !strings.Contains(text, "\n    "+one.want+"\n") || !strings.Contains(notes, one.want+".") || !strings.Contains(explained, "It is in a function of your own project. "+one.want+".") {
			t.Errorf("want %q in\n%s\n%s\n%s", one.want, text, notes, explained)
		}
	}

	for want, change := range map[string]func(*engine.Observation){
		"With 1024 bits when called from ": func(*engine.Observation) {},
		"With P-256 when called from ":     func(item *engine.Observation) { item.Algorithm, item.Parameter, item.Bits = "ECC", "P-256", 256 },
		"With TLS 1.1 when called from ": func(item *engine.Observation) {
			item.Algorithm, item.ProtocolVersion, item.Bits = "legacy TLS", "1.1", 0
		},
		"With SSL 3.0 when called from ": func(item *engine.Observation) {
			item.Algorithm, item.ProtocolVersion, item.Bits = "legacy TLS", "SSL 3.0", 0
		},
		"Called from ": func(item *engine.Observation) { item.Algorithm, item.Bits = "MD5", 0 },
	} {
		item := calledRun(1, 0).Observations[0]
		item.LineKey = "the key of the line"
		change(&item)
		if got := calledFrom(item, callerPlace); got != want+"app[0].py:1" {
			t.Errorf("%q, want %q", got, want)
		}
	}

	run := calledRun(7, 2)
	if comment := string(Comment(run, "shop")); !strings.Contains(comment, "`shop/keys.py:3`<br>Called from `shop/app[0].py:1`, `shop/app[1].py:2`, ") || !strings.Contains(comment, "and 4 more places |") {
		t.Error(comment)
	}

	raw, err := SARIF(run, "shop")
	if err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Runs []struct {
			Results []struct {
				Message struct{ Text string }
				Related []struct {
					ID       int
					Physical struct {
						Artifact struct{ URI string } `json:"artifactLocation"`
						Region   struct{ StartLine int }
					} `json:"physicalLocation"`
				} `json:"relatedLocations"`
			}
		}
	}
	if err := json.Unmarshal(raw, &sarif); err != nil {
		t.Fatal(err)
	}
	result := sarif.Runs[0].Results[0]
	if len(result.Related) != 7 || result.Related[1].ID != 2 || result.Related[1].Physical.Artifact.URI != "shop/app%5B1%5D.py" || result.Related[1].Physical.Region.StartLine != 2 ||
		!strings.Contains(result.Message.Text, `Called from [app\[0\].py:1](1), [app\[1\].py:2](2)`) || !strings.Contains(result.Message.Text, "and 4 more places. ") {
		t.Errorf("%+v", result)
	}

	table, err := FindingsCSV(run)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(table))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	last := len(rows[0]) - 1
	if rows[0][last] != "called_from" || !strings.HasPrefix(rows[1][last], "app[0].py:1\napp[1].py:2\n") || !strings.HasSuffix(rows[1][last], "\nand 2 more") {
		t.Errorf("%q", rows)
	}
}

// The pages name the callers too, and no cell of the table is too long for Excel.
func TestCallersInThePagesAndTheTable(t *testing.T) {
	run := calledRun(7, 0)
	run.Add(engine.Observation{Source: "python_source", Locator: "keys.py", Line: 9, Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Reason: "makes a key", Kind: "INFERRED", Result: engine.AtRisk})
	audit, err := Audit(run, true, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := HTML(run, true)
	if err != nil {
		t.Fatal(err)
	}
	const want = "keys.py:3 (called from app[0].py:1, app[1].py:2, app[2].py:3, app[3].py:4, app[4].py:5 and 2 more places)"
	for name, text := range map[string]string{"audit report": plainText(audit), "report": plainText(page)} {
		if !strings.Contains(text, want) || !strings.Contains(text, "keys.py:9") {
			t.Errorf("the %s does not have %q", name, want)
		}
	}

	table, err := FindingsCSV(calledRun(5_000, 40))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(table))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	cell := rows[1][len(rows[1])-1]
	lines := strings.Split(cell, "\n")
	if len(cell) > 32_767 || lines[len(lines)-1] != fmt.Sprintf("and %d more", 5_040-len(lines)+1) {
		t.Errorf("%d characters that end with %q", len(cell), lines[len(lines)-1])
	}
}
