// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"text/template"

	"github.com/cybrsoldier/quantum-check/engine"
)

//go:embed badge.svg
var badgeText string

var badgeTemplate = template.Must(template.New("badge").Parse(badgeText))

const badgeName = "quantum check"

// badgeWords says how many tasks are done when that was asked for, what counts,
// what was not checked and the day. It has no grade and no word such as safe,
// because a check of files cannot know that.
func badgeWords(run *engine.Run) string {
	counts := map[string]int{}
	for _, item := range run.Observations {
		counts[partFor(run, item)]++
	}
	var words []string
	if done := progressCount(run.Progress); done != "" {
		words = append(words, done)
	}
	words = append(words, fmt.Sprintf("%d weak today", counts["weak"]), fmt.Sprintf("%d at risk", counts["quantum"]))
	if counts["unknown"] != 0 {
		words = append(words, fmt.Sprintf("%d unknown", counts["unknown"]))
	}
	if run.Coverage.Checked == 0 {
		words = []string{"nothing was checked"}
	} else if len(run.Coverage.Skipped) != 0 || run.Coverage.Checked < run.Coverage.Selected || run.ListedOnly {
		words = append(words, "partly checked")
	}
	return strings.Join(append(words, run.StartedAt.UTC().Format("2 Jan 2006")), " · ")
}

// textWidth is about how wide a text is at 11 pixels. The picture then tells
// the browser to use exactly this width, whatever its letters are.
func textWidth(text string) int {
	width := 0.0
	for _, letter := range text {
		switch {
		case strings.ContainsRune("il ·.,", letter):
			width += 3.6
		case strings.ContainsRune("mwMW", letter):
			width += 9.6
		default:
			width += 6.6
		}
	}
	return int(width + 0.5)
}

// Badge gives the counts and the day as a small picture for a README. Its
// color is always the same, because green would look like a promise.
func Badge(run *engine.Run, _ bool) ([]byte, error) {
	words := badgeWords(run)
	name, text := textWidth(badgeName), textWidth(words)
	var out bytes.Buffer
	err := badgeTemplate.Execute(&out, struct {
		Name, Words                                        string
		NameWidth, WordsWidth, Left, Right, Width, WordsAt int
	}{badgeName, words, name, text, name + 14, text + 14, name + text + 28, name + 21})
	return out.Bytes(), err
}
