// SPDX-License-Identifier: Apache-2.0

package code

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A baseline knows a finding again whose size or curve the callers give, and
// another size is something new, although the line of the finding is the same.
func TestCalledFindingsWithABaseline(t *testing.T) {
	const keys = "from cryptography.hazmat.primitives.asymmetric import ec, rsa\nimport hashlib\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\ndef curve(c):\n    return ec.generate_private_key(c)\ndef digest(n):\n    return hashlib.new(n)\n"
	const app = "from cryptography.hazmat.primitives.asymmetric import ec\nfrom keys import make, curve, digest\nmake(4096)\ncurve(ec.SECP256R1())\ndigest('md5')\n"
	folder := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(only ...string) *engine.Run {
		t.Helper()
		options := Defaults()
		options.ShowPaths, options.OnlyFiles = true, only
		run := engine.NewRun("code", "synthetic", "test")
		if err := Scan(t.Context(), folder, options, run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	saved := func(run *engine.Run, change func(map[string]any)) *engine.Baseline {
		t.Helper()
		data, err := json.Marshal(run)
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
	fresh := func(run *engine.Run) string {
		only := *run
		only.Observations = slices.DeleteFunc(slices.Clone(run.Observations), func(item engine.Observation) bool { return item.Kind == engine.Named || !*item.New })
		words := calledList(&only)
		for _, gone := range run.Gone {
			words = append(words, "gone "+gone.Algorithm)
		}
		return strings.Join(words, "; ")
	}
	same := func(map[string]any) {}

	write("keys.py", keys)
	write("app.py", app)
	first := check()
	if got := strings.Join(calledList(first), "; "); got != "keys.py:4 RSA 4096 <- app.py:3; keys.py:6 ECC P-256 <- app.py:4; keys.py:8 MD5 <- app.py:5" {
		t.Fatal(got)
	}
	run := check()
	if run.CompareWith(saved(first, same)); fresh(run) != "" {
		t.Errorf("nothing changed, and new is %s", fresh(run))
	}

	// Only the file with the functions: nobody sees what the callers give.
	run = check("keys.py")
	if run.CompareWith(saved(first, same)); fresh(run) != "" || len(run.Observations) != 3 {
		t.Errorf("one file of the same project, and new is %s", fresh(run))
	}
	write("keys.py", keys+"rsa.generate_private_key(65537, 1024)\n")
	run = check("keys.py")
	if run.CompareWith(saved(first, same)); fresh(run) != "keys.py:9 RSA 1024" {
		t.Errorf("only the last line is new, and not %s", fresh(run))
	}
	write("keys.py", keys)

	write("app.py", strings.Replace(app, "4096", "1024", 1))
	run = check()
	if run.CompareWith(saved(first, same)); fresh(run) != "keys.py:4 RSA 1024 <- app.py:3; gone RSA" {
		t.Errorf("a smaller key is new, and not %s", fresh(run))
	}
	write("app.py", app)

	// The line is known, whatever its callers give or stop to give.
	for name, text := range map[string]string{
		"nobody calls it": "", "only a test calls it": "", "nobody knows the size": "from keys import make\nimport sizes\nmake(sizes.first)\n",
		"one more caller, and nobody knows its size": app + "import sizes\nmake(sizes.first)\n",
	} {
		write("app.py", text)
		run = check()
		if run.CompareWith(saved(first, same)); strings.Contains(fresh(run), "RSA") || strings.Contains(fresh(run), "ECC") {
			t.Errorf("%s, and new is %s", name, fresh(run))
		}
	}
	// One more line with the same text is new.
	write("app.py", app)
	write("keys.py", keys+"def other(bits):\n    return rsa.generate_private_key(65537, bits)\n")
	for _, only := range [][]string{nil, {"keys.py"}} {
		run = check(only...)
		if run.CompareWith(saved(first, same)); fresh(run) != "keys.py:10 RSA" {
			t.Errorf("only the last function is new, and not %s", fresh(run))
		}
	}
	write("keys.py", keys)
	// When the time was not enough for the calls, nothing is new and nothing is gone.
	write("app.py", "")
	run = check()
	write("app.py", app)
	run.CallsLeft = true
	if run.CompareWith(saved(first, same)); fresh(run) != "" {
		t.Errorf("the calls were not followed, and new is %s", fresh(run))
	}

	// A version that did not follow calls had these three findings.
	write("app.py", "")
	before := check()
	write("app.py", app)
	run = check()
	run.CompareWith(saved(before, func(report map[string]any) { report["rules"] = "version-one" }))
	if fresh(run) != "keys.py:8 MD5 <- app.py:5" {
		t.Errorf("with an older baseline only the hash is new, and not %s", fresh(run))
	}
	run = check()
	run.CompareWith(saved(before, func(report map[string]any) {
		report["rules"], report["limitations"] = "version-three.21", []string{engine.CallsFailed}
	}))
	if fresh(run) != "keys.py:8 MD5 <- app.py:5" {
		t.Errorf("when that check could not follow calls only the hash is new, and not %s", fresh(run))
	}
	run = check()
	run.CompareWith(saved(before, func(report map[string]any) { report["rules"] = "version-three.21" }))
	if !strings.HasPrefix(fresh(run), "keys.py:4 RSA 4096 <- app.py:3; ") {
		t.Errorf("version 0.14.0 followed calls, so new callers are new findings, and not %s", fresh(run))
	}
	run = check()
	if run.CompareWith(saved(before, same)); !strings.HasPrefix(fresh(run), "keys.py:4 RSA 4096 <- app.py:3; keys.py:6 ECC P-256 <- app.py:4; keys.py:8 MD5 <- app.py:5") {
		t.Errorf("new callers are new findings, and not %s", fresh(run))
	}
}
