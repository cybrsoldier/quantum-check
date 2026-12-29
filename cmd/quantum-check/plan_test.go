// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/report"
)

// planShop is a copy of the example that a test can change.
type planShop struct {
	*testing.T
	folder, out string
}

func newPlanShop(t *testing.T) planShop {
	t.Helper()
	shop := planShop{t, t.TempDir(), t.TempDir()}
	example := os.DirFS("../../examples/pebble-books")
	err := fs.WalkDir(example, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(example, path)
		if err != nil {
			return err
		}
		target := filepath.Join(shop.folder, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return shop
}

func (s planShop) run(want int, args ...string) string {
	s.Helper()
	executable, err := os.Executable()
	if err != nil {
		s.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	command := exec.Command(executable, append([]string{testCLIMarker}, args...)...) // JavaScript needs a program of its own.
	command.Stdout, command.Stderr = &output, &diagnostics
	var exit *exec.ExitError
	if err := command.Run(); err != nil && !errors.As(err, &exit) {
		s.Fatal(err)
	}
	if got := command.ProcessState.ExitCode(); got != want {
		s.Fatalf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
	}
	return output.String()
}

// check saves a JSON report and an inventory of the shop, or of a list of its
// files, and gives their names.
func (s planShop) check(name string, only ...string) (reportFile, inventory string) {
	s.Helper()
	reportFile, inventory = filepath.Join(s.out, name+".json"), filepath.Join(s.out, name+".cdx.json")
	args := []string{"code", "--show-paths", "--allow-unknown", "--timeout", "2m", "--javascript-file-timeout", "1m", "--format", "json", "--cbom", inventory}
	if len(only) != 0 {
		list := filepath.Join(s.out, name+".txt")
		if err := os.WriteFile(list, []byte(strings.Join(only, "\n")), 0o600); err != nil {
			s.Fatal(err)
		}
		args = append(args, "--only-files", list)
	}
	if err := os.WriteFile(reportFile, []byte(s.run(0, append(args, s.folder)...)), 0o600); err != nil {
		s.Fatal(err)
	}
	return reportFile, inventory
}

func (s planShop) change(file, from, to string) {
	s.Helper()
	path := filepath.Join(s.folder, file)
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte(from)) {
		s.Fatalf("%s has no %q: %v", file, from, err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte(from), []byte(to), 1), 0o600); err != nil {
		s.Fatal(err)
	}
}

// The walkthrough in the documents goes this way: find, plan, change, verify.
func TestPlanAndVerifyTheExampleShop(t *testing.T) {
	const target, oldTLS = "server/nginx.conf:4 · legacy TLS 1.1", "Turn off old TLS in server/nginx.conf"
	shop := newPlanShop(t)
	before, beforeList := shop.check("before")

	text := shop.run(0, "plan", before)
	for _, want := range []string{"**3 tasks and 1 question for a person.**", "### 1. Turn off old TLS in `server/nginx.conf`", "`quantum-check fix nginx`", "`" + target + "`",
		"## Needs review", "What is MD5 for in `web/login.js`?", "quantum-check diff --tasks before.json after.json", "## Not checked"} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan has no %q:\n%s", want, text)
		}
	}
	if again := shop.run(0, "plan", before); again != text {
		t.Error("the same report gave another plan")
	}
	var plan report.Plan
	if err := json.Unmarshal([]byte(shop.run(0, "plan", "--format", "json", before)), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Tasks) != 3 || len(plan.Review) != 1 || plan.Tasks[0].Title != oldTLS || plan.Tasks[0].Priority != "now" || plan.Tasks[0].Findings[0].Words != target {
		t.Fatalf("%+v", plan)
	}

	type outcome struct {
		Gone, Could_not_recheck, Changed []json.RawMessage
		Same                             int
		Tasks                            []report.TaskOutcome
	}
	// verify compares both forms of the two checks, as text and as JSON.
	verify := func(name, state, result string, fresh, freshList string) {
		t.Helper()
		for _, pair := range [][2]string{{before, fresh}, {beforeList, freshList}, {before, freshList}, {beforeList, fresh}} {
			text := shop.run(0, "diff", pair[0], pair[1])
			_, part, _ := strings.Cut(text, "\n"+state+": ")
			if part, _, _ = strings.Cut(part, "\n\n"); !strings.Contains(part, "  "+target+" ") {
				t.Errorf("%s: %q is not under %q:\n%s", name, target, state, text)
			}
			var got outcome
			if err := json.Unmarshal([]byte(shop.run(0, "diff", "--format", "json", pair[0], pair[1])), &got); err != nil {
				t.Fatal(err)
			}
			list := map[string][]json.RawMessage{"gone": got.Gone, "could not recheck": got.Could_not_recheck}[state]
			if !slices.ContainsFunc(list, func(one json.RawMessage) bool {
				var item compare.Finding
				return json.Unmarshal(one, &item) == nil && item.Words() == target
			}) || got.Tasks != nil {
				t.Errorf("%s in JSON: %+v", name, got)
			}
			if pair[0] != before {
				shop.run(4, "diff", "--tasks", pair[0], pair[1]) // An inventory has not all that a plan needs.
				continue
			}
			if text := shop.run(0, "diff", "--tasks", pair[0], pair[1]); !strings.Contains(text, plan.Tasks[0].Ref+" · "+oldTLS+" · 1 "+state+"\n") || !strings.Contains(text, " · 1 still there\n") {
				t.Errorf("%s, tasks:\n%s", name, text)
			}
			if err := json.Unmarshal([]byte(shop.run(0, "diff", "--tasks", "--format", "json", pair[0], pair[1])), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Tasks) != 4 || got.Tasks[0].Result != result || got.Tasks[1].Result != "still_there" {
				t.Errorf("%s, tasks: %+v", name, got.Tasks)
			}
		}
	}
	// These pages show the beginning of the plan, and the end of the comparison.
	_, list, _ := strings.Cut(text, "\n\n**3 tasks")
	list, _, _ = strings.Cut(list, "\n\n## Tasks")
	shown := func(page, part string) {
		t.Helper()
		data, err := os.ReadFile("../../" + page)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n>", "\n")
		if !strings.Contains(strings.ReplaceAll(lines, "\n ", "\n"), strings.ReplaceAll(part, "\n ", "\n")) {
			t.Errorf("%s does not show this:\n%s", page, part)
		}
	}
	shown("README.md", "**3 tasks"+list)
	shown("docs/quick-start.md", "**3 tasks"+list)
	tasks := func(old, fresh string) string {
		t.Helper()
		_, end, _ := strings.Cut(shop.run(0, "diff", "--tasks", old, fresh), "\ntasks of the old report")
		return "tasks of the old report" + end + "```"
	}

	part, partList := shop.check("part", "web/login.js", "api/receipts.py", "tools/checksum.go")
	verify("the file is not in the list", "could not recheck", "could_not_recheck", part, partList)

	shop.change("server/nginx.conf", "TLSv1.1 ", "")
	after, afterList := shop.check("after")
	verify("the setting is repaired", "gone", "done", after, afterList)
	shown("docs/quick-start.md", tasks(before, after))

	part, partList = shop.check("repaired-part", "web/login.js", "api/receipts.py", "tools/checksum.go")
	verify("repaired, and the file is not in the list", "could not recheck", "could_not_recheck", part, partList)
	shown("docs/quick-start.md", tasks(before, part))

	// The answer to the question stays in the code.
	shop.change("web/login.js", ".digest('hex');", ".digest('hex'); // quantum-check: ignore: only names a picture")
	marked, _ := shop.check("marked")
	if text := shop.run(0, "diff", "--tasks", before, marked); !strings.Contains(text, plan.Review[0].Title+" · 1 no longer counted\n") {
		t.Errorf("the question is still open in\n%s", text)
	}
}

// A repaired server setting is no open question, so a check that stops only
// for new problems goes on.
func TestARepairedSettingPassesWithABaseline(t *testing.T) {
	shop := newPlanShop(t)
	before, _ := shop.check("before")
	shop.change("server/nginx.conf", "TLSv1.1 ", "")
	shop.run(0, "code", "--fail-on-risk", "--timeout", "2m", "--javascript-file-timeout", "1m", "--baseline", before, shop.folder)
	shop.change("server/nginx.conf", "TLSv1.2 ", "TLSv1 TLSv1.2 ")
	shop.run(1, "code", "--fail-on-risk", "--timeout", "2m", "--javascript-file-timeout", "1m", "--baseline", before, shop.folder)
}

func TestPlanCommand(t *testing.T) {
	shop := newPlanShop(t)
	before, list := shop.check("before")
	target := filepath.Join(shop.out, "plan.md")
	if text := shop.run(0, "plan", "--save", target, before); text != "" {
		t.Errorf("it printed %q", text)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != shop.run(0, "plan", before) {
		t.Errorf("the saved plan is another one: %v", err)
	}
	shop.run(4, "plan", "--save", target, before) // It takes the place of no file.
	shop.run(4, "plan", list)
	shop.run(4, "plan", filepath.Join(shop.out, "none"))
	shop.run(4, "plan", filepath.Join(shop.folder, "web", "login.js"))
	shop.run(3, "plan")
	shop.run(3, "plan", before, before)
	shop.run(3, "plan", "--format", "xml", before)
	shop.run(3, "plan", "--wrong", before)
	if text := shop.run(0, "plan", "--help"); !strings.Contains(text, "-max-places") {
		t.Errorf("help: %q", text)
	}
	// PowerShell can save the report in UTF-16.
	raw, err := os.ReadFile(before)
	if err != nil {
		t.Fatal(err)
	}
	wide := []byte{0xff, 0xfe}
	for _, letter := range string(raw) {
		wide = append(wide, byte(letter), byte(letter>>8))
	}
	other := filepath.Join(t.TempDir(), "before.json")
	if err := os.WriteFile(other, wide, 0o600); err != nil {
		t.Fatal(err)
	}
	if shop.run(0, "plan", other) != string(data) {
		t.Error("a report in UTF-16 gives another plan")
	}
}
