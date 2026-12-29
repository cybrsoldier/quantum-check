// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

const chosenSizes = "from cryptography.hazmat.primitives.asymmetric import rsa\nSIZES = {\"a\": 1024, \"b\": 2048, \"c\": 3072, \"d\": 4096}\ndef f(kind):\n    return rsa.generate_private_key(65537, SIZES[kind])\n"

func notesOf(run *engine.Run) string {
	var notes []string
	for _, note := range run.Limitations {
		if strings.Contains(note, "that the code chooses from") {
			notes = append(notes, note)
		}
	}
	return strings.Join(notes, " ")
}

// What is not tried is said, and the call stays there without a size.
func TestChoicesWithoutRoom(t *testing.T) {
	const call = "a.py:4 RSA"
	large := chosenSizes + strings.Repeat("# nothing\n", 400)
	for title, one := range map[string]struct {
		text   string
		change func(*Options)
		want   string
		says   string
	}{
		"usual":        {chosenSizes, func(*Options) {}, "a.py:4 RSA 1024, a.py:4 RSA 2048, a.py:4 RSA 3072, a.py:4 RSA 4096", ""},
		"bytes":        {large, func(o *Options) { o.MaxFileBytes = int64(2*len(large) + 100) }, "a.py:4 RSA, a.py:4 RSA 1024, a.py:4 RSA 2048", "--max-file-bytes"},
		"observations": {chosenSizes, func(o *Options) { o.MaxFindings = 2 }, call, "--max-findings"},
		"nothing asks": {"SIZES = {\"a\": 1024, \"b\": 2048}\nBITS = 2048\nrsa_size = SIZES[kind]\n" + strings.Repeat("# rsa sha256\n", 400), func(o *Options) { o.MaxFileBytes = 6000 }, "", ""},
	} {
		options := Defaults()
		options.ShowPaths = true
		one.change(&options)
		run := scanFiles(t, map[string]string{"a.py": one.text}, options)
		if got := checkOf(run); got != one.want {
			t.Errorf("%s: got %s, want %s", title, got, one.want)
		}
		if got := notesOf(run); one.says == "" && got != "" || !strings.Contains(got, one.says) {
			t.Errorf("%s: the notes are %q, want one about %q", title, got, one.says)
		}
	}
}

// The choices take only a part of the time, so that a check of a large project
// gets to all of its files.
func TestChoicesWithoutTime(t *testing.T) {
	readings := 0
	bounds := Defaults().choiceBounds()
	bounds.late = func() bool { return readings >= 2 }
	choices := readChoices(t.Context(), []byte(chosenSizes), "python", bounds)
	if choices == nil {
		t.Fatal("no choices")
	}
	again := func(content []byte) []engine.Observation {
		readings++
		found, _, _ := boundedSource(t.Context(), "python")(content, 100)
		return found
	}
	first := again([]byte(chosenSizes))
	readings = 0
	out := choices.read(first, false, again)
	if readings != 2 || out.gap != choicesLate || len(out.added) != 2 || len(out.removed) != 0 {
		t.Errorf("%d readings, gap %d, %d added, %d removed", readings, out.gap, len(out.added), len(out.removed))
	}
	for _, item := range out.added {
		if !item.OneOfSeveral {
			t.Errorf("%s %d is shown as the only one", item.Algorithm, item.Bits)
		}
	}

	s := &scanner{options: Defaults(), choiceLimit: time.Second}
	s.shared.scan = s
	if s.choiceBounds().late() {
		t.Error("it is late before anything is read")
	}
	s.choiceBounds().took(time.Now().Add(-2 * time.Second))
	if !s.choiceBounds().late() {
		t.Error("two seconds of one are not late")
	}
	s.shared.leaves("a.py", choicesLate)
	s.shared.leaves("b.py", choicesLate)
	if notes := s.shared.notes(); len(notes) != 1 || !strings.HasPrefix(notes[0], "In 2 files, ") || !strings.Contains(notes[0], "--timeout") {
		t.Errorf("the notes are %q", notes)
	}
}

// A long line of entries, or thousands of statements in brackets, are read in one go.
func TestLongLinesOfChoices(t *testing.T) {
	const call = "\nconst crypto = require('crypto');\ncrypto.createHash(names[kind]);\n"
	for title, one := range map[string][2]string{
		"entries of a module": {"module.exports={otp:{v:0},", "k%d:{v:1024,w:1},"},
		"entries":             {"const names={", "k%d:{v:1024,w:1},"},
		"statements":          {"define(function(){", "if(a%d){x=1024}else{x=2048}"},
		"arrows":              {"const names=[", "a%d=>1024,"},
		"names":               {"", "const g%d = a => h(a);\n"},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			var text strings.Builder
			text.WriteString(one[0])
			for i := 0; text.Len() < 600_000; i++ {
				fmt.Fprintf(&text, one[1], i)
			}
			start := time.Now()
			readChoices(t.Context(), []byte(text.String()+call), "javascript", Defaults().choiceBounds())
			if took := time.Since(start); took > timeFactor*3*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
}
