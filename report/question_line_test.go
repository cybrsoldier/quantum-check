// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This test uses only Write, so it also runs against the report before the
// count was added, where it fails.
func TestTextReportShowsQuestionCount(t *testing.T) {
	run := &engine.Run{Mode: "code", Coverage: engine.Coverage{Selected: 2, Checked: 2}}
	var out bytes.Buffer
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "up to 8 of the 39 post quantum questions") || !strings.Contains(text, "6 more need") ||
		!strings.Contains(text, "25 need your own answers") || strings.Contains(text, "coverage gaps") {
		t.Fatalf("report:\n%s", text)
	}
	// The report names which questions need the platform.
	if !strings.Contains(text, "(ASD q09, q10, q16, q28; AUSCERT q04, q05)") {
		t.Fatalf("the report does not say which questions need the platform:\n%s", text)
	}
	lower := strings.ToLower(text)
	for _, banned := range []string{"complian", "certif", "quantum safe", "quantum proof"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("the report says %q", banned)
		}
	}

	// A website scan sees one connection, never code, so it claims less.
	web := &engine.Run{Mode: "web", Coverage: engine.Coverage{Selected: 1, Checked: 1}}
	out.Reset()
	if err := Write(&out, web, "text"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "A website scan like this can give evidence for up to 3 of the 39") ||
		!strings.Contains(out.String(), "A code scan can give evidence for 5 more.") {
		t.Fatalf("web report:\n%s", out.String())
	}

	run.Coverage.Checked = 1
	out.Reset()
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "This scan has coverage gaps, so its evidence is partial.") {
		t.Fatal("a partial scan must say its evidence is partial")
	}
}
