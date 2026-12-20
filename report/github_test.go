// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func riskRun() *engine.Run {
	run := engine.NewRun("code", "synthetic", "test")
	for _, item := range []engine.Observation{
		{Source: "python_source", Locator: "sign.py", Line: 4, Algorithm: "RSA", Purpose: "signature", Reason: "signs", ReplaceWith: "ML-DSA", Result: engine.AtRisk},
		{Source: "go_source", Locator: "share.go", Line: 9, Algorithm: "X25519", Purpose: "key_establishment", Reason: "shares a key", Result: engine.AtRisk},
		{Source: "server_settings", Locator: "nginx.conf", Line: 2, Algorithm: "legacy TLS", Purpose: "protocol_configuration", Reason: "TLS 1.0", Result: engine.AtRisk},
		{Source: "pem_certificate", Locator: "file-0123456789abcdef", Algorithm: "RSA", Bits: 1024, Purpose: "peer_authentication", Reason: "small", Result: engine.AtRisk},
		{Source: "python_source", Locator: "old.py", Line: 1, Algorithm: "RSA", Purpose: "signature", Reason: "signs.", Result: engine.AtRisk, IgnoreUntil: "2026-06-30"},
		{Source: "python_source", Locator: "quiet.py", Line: 1, Algorithm: "RSA", Result: engine.AtRisk, Ignored: true, IgnoreReason: "::error::no"},
		{Source: "python_source", Locator: "tests/a.py", Line: 1, Algorithm: "RSA", Result: engine.AtRisk, Context: "test"},
		{Source: "python_source", Locator: "hash.py", Line: 1, Algorithm: "MD5", Reason: "hash", Result: engine.Unknown},
	} {
		run.Add(item)
	}
	return run
}

func TestAnnotations(t *testing.T) {
	want := `::warning title=Weak today%3A RSA::small.
::warning file=shop/nginx.conf,line=2,title=Weak today%3A legacy TLS::TLS 1.0.
::warning file=shop/share.go,line=9,title=At risk from quantum%3A X25519::shares a key.
::warning file=shop/sign.py,line=4,title=At risk from quantum%3A RSA::signs. Suggested replacement: ML-DSA.
::warning file=shop/old.py,line=1,title=At risk from quantum%3A RSA::signs.. The ignore mark ended on 2026-06-30.
`
	want = strings.Replace(want, "signs.. The", "signs. The", 1)
	run := riskRun()
	// The certificate comes after the settings in the list, and both are weak today.
	lines := strings.SplitAfter(want, "\n")
	lines[0], lines[1] = lines[1], lines[0]
	want = strings.Join(lines, "")
	if got := string(Annotations(run, "shop", 10)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	got := string(Annotations(run, "shop", 2))
	if want := strings.Join(lines[:2], "") + "::notice title=Quantum Check::3 more findings at risk are not shown here. The summary of this run has all of them.\n"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	old, fresh := false, true
	for i := range run.Observations {
		run.Observations[i].New = &old
	}
	run.Observations[1].New = &fresh
	if got := string(Annotations(run, "", 10)); got != "::warning file=share.go,line=9,title=At risk from quantum%3A X25519::shares a key.\n" {
		t.Errorf("only new findings: %s", got)
	}
	if got := Annotations(engine.NewRun("code", "synthetic", "test"), "", 10); len(got) != 0 {
		t.Errorf("%s", got)
	}
}

// Nothing from the checked code becomes a command of its own or a part of the
// comment that people did not write.
func TestHostileText(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	const hostile = "a,line=1::x\r\n::error::b%0A`|<img src=x>\n| c | [d](https://example.test)"
	run.Add(engine.Observation{Locator: hostile, Line: 3, Algorithm: hostile, Reason: hostile, ReplaceWith: hostile, Result: engine.AtRisk})
	run.Gone = []engine.Gone{{Locator: hostile, Line: 3, Algorithm: hostile}}
	got := string(Annotations(run, hostile, 10))
	if strings.Count(got, "\n") != 1 || strings.Contains(got, "\r") || !strings.HasSuffix(got, "\n") {
		t.Errorf("%q", got)
	}
	properties, _, _ := strings.Cut(strings.TrimPrefix(got, "::warning "), "::")
	if !regexp.MustCompile(`^file=[^,:]*,line=3,title=[^,:]*$`).MatchString(properties) {
		t.Errorf("%q", properties)
	}
	comment := string(Comment(run, hostile))
	outside := regexp.MustCompile("`[^`\n]*`").ReplaceAllString(comment, "")
	for _, part := range []string{"<img", "]("} {
		if strings.Contains(outside, part) {
			t.Errorf("%q is outside of a code span:\n%s", part, comment)
		}
	}
	for _, line := range strings.Split(outside, "\n") {
		if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| ---") && strings.Count(line, "|") != 5 && strings.Count(line, "|") != 3 {
			t.Errorf("broken row %q", line)
		}
	}
}

func TestComment(t *testing.T) {
	run := riskRun()
	first, rest, _ := strings.Cut(string(Comment(run, "shop")), "\n")
	if !regexp.MustCompile(`^<!-- quantum-check [0-9a-f]{16} -->$`).MatchString(first) || !strings.Contains(rest, "\n5 findings at risk.\n") ||
		!strings.Contains(rest, "| At risk from quantum | `shop/sign.py:4` | `RSA` | ML-DSA |\n") || !strings.Contains(rest, "| Weak today | `file-0123456789abcdef` | `RSA` |") ||
		strings.Contains(rest, "quiet.py") || strings.Contains(rest, "tests/a.py") || strings.Contains(rest, "MD5") || strings.Contains(rest, "both lists") {
		t.Errorf("%s\n%s", first, rest)
	}
	if other, _, _ := strings.Cut(string(Comment(run, "other")), "\n"); other == first {
		t.Error("two folders must have two comments")
	}

	var earlier []engine.Observation
	for i := range run.Observations {
		run.Observations[i].MatchKey = fmt.Sprint(i)
		if i != 1 {
			earlier = append(earlier, run.Observations[i])
		}
	}
	earlier = append(earlier, engine.Observation{MatchKey: "x", Locator: "gone.py", Line: 8, Algorithm: "DSA", Result: engine.AtRisk},
		engine.Observation{MatchKey: "y", Locator: "gone.py", Line: 9, Algorithm: "MD5", Result: engine.Unknown})
	run.CompareWith(engine.BaselineOf(earlier, engine.Coverage{}))
	got := string(Comment(run, "shop"))
	if !strings.Contains(got, "\nThis change adds 1 finding at risk and removes 1.\n") || !strings.Contains(got, "| `shop/gone.py:8` | `DSA` |\n") ||
		!strings.Contains(got, "A finding on a line that changed is in both lists.") || strings.Contains(got, "gone.py:9") {
		t.Error(got)
	}
	// Nothing that a baseline says can become a link or a mention.
	for _, name := range []string{"www.example.test/login", "owner/repo#1", "#1", strings.Repeat("a", 40)} {
		run.Gone = []engine.Gone{{Locator: "a.py", Algorithm: name}}
		if got := string(Comment(run, "shop")); !strings.Contains(got, "| `shop/a.py` | `"+name+"` |\n") {
			t.Error(got)
		}
	}
	run.Gone = nil
	run.CompareWith(engine.BaselineOf(run.Observations, engine.Coverage{}))
	if got := string(Comment(run, "shop")); !strings.Contains(got, "This change adds nothing at risk.") || strings.Contains(got, "\n| ") {
		t.Error(got)
	}

	// GitHub refuses a comment that is too long, so the list ends early.
	long := engine.NewRun("code", "synthetic", "test")
	for i := range 5000 {
		item := engine.Observation{Locator: fmt.Sprintf("folder/%04d.go", i), Line: 1, Algorithm: "RSA", Result: engine.AtRisk}
		long.Add(item)
		long.Gone = append(long.Gone, engine.Gone{Locator: item.Locator, Algorithm: "RSA"})
	}
	got = string(Comment(long, ""))
	if len(got) > 65_536 || strings.Count(got, " more are in the summary of the run.") != 1 || strings.Count(got, " more are not shown here.") != 1 {
		t.Errorf("%d bytes", len(got))
	}
}
