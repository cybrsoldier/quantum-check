// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A folder with only such files must not look like one without cryptography.
func TestLanguagesThatAreNotRead(t *testing.T) {
	const words = "100 Swift files and 1 Ruby file"
	run := engine.NewRun("code", "synthetic", "test")
	run.Coverage = engine.Coverage{Visited: 103, Selected: 2, Checked: 2, Excluded: 101}
	forms := func() map[string]string {
		var text, data strings.Builder
		if err := Write(&text, run, "text"); err != nil {
			t.Fatal(err)
		}
		if err := Write(&data, run, "json"); err != nil {
			t.Fatal(err)
		}
		page, err := HTML(run, true)
		if err != nil {
			t.Fatal(err)
		}
		pack, err := Audit(run, true, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"text": text.String(), "json": data.String(), "page": string(page), "pack": string(pack), "comment": string(Comment(run, ""))}
	}
	for name, text := range forms() {
		if strings.Contains(text, "Swift") || strings.Contains(text, "not_read") || strings.Contains(text, "Not read") || strings.Contains(text, "not read:") {
			t.Errorf("%s says something without such files", name)
		}
	}
	run.Coverage.NotRead = []engine.Language{{Name: "Swift", Files: 100}, {Name: "Ruby", Files: 1}}
	for name, text := range forms() {
		if name != "json" && !strings.Contains(text, words) {
			t.Errorf("%s does not say it:\n%s", name, text)
		}
	}
	if text := forms()["text"]; !strings.Contains(text, "Found: nothing\nNot read: "+words+". ") {
		t.Errorf("it belongs right after what was found:\n%s", text)
	}
	var read engine.Run
	if err := json.Unmarshal([]byte(forms()["json"]), &read); err != nil || read.Coverage.NotReadWords() != words {
		t.Errorf("%v %+v", err, read.Coverage)
	}
}
