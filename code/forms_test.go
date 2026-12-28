// SPDX-License-Identifier: Apache-2.0

package code

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

var updateForms = flag.Bool("update", false, "write what the files in testdata/forms and testdata/examples give, to read it before a commit")

// The files in testdata/forms use keys and methods in many ways. What each line
// gives is in expected.txt beside them. A line with + counts, one with ~ is only
// named, and the others are listed.
func TestForms(t *testing.T) {
	for _, folder := range []string{"cloud", "libraries"} {
		t.Run(folder, func(t *testing.T) {
			place := filepath.Join("testdata", "forms", folder)
			files, err := os.ReadDir(place)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for _, file := range files {
				if file.Name() == "expected.txt" {
					continue
				}
				source, err := os.ReadFile(filepath.Join(place, file.Name()))
				if err != nil {
					t.Fatal(err)
				}
				lines = append(lines, formsOf(file.Name(), scanFiles(t, map[string]string{file.Name(): string(source)}, Defaults()))...)
			}
			got, expected := strings.Join(lines, "\n")+"\n", filepath.Join(place, "expected.txt")
			if *updateForms {
				if err := os.WriteFile(expected, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(expected)
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != got {
				t.Errorf("something else is found.\nmissing:\n%s\nnew:\n%s", linesOnlyIn(string(want), got), linesOnlyIn(got, string(want)))
			}
		})
	}
}

func formsOf(name string, run *engine.Run) (lines []string) {
	slices.SortStableFunc(run.Observations, func(a, b engine.Observation) int { return a.Line - b.Line })
	for _, item := range run.Observations {
		mark := "+"
		switch item.Kind {
		case engine.Inventory:
			mark = " "
		case engine.Named:
			mark = "~"
		}
		text := fmt.Sprintf("%s %s:%d", mark, name, item.Line)
		for _, part := range []string{item.Algorithm, item.Parameter, item.Mode, item.Variant, item.Padding} {
			if part != "" {
				text += " " + part
			}
		}
		if item.Bits != 0 {
			text += fmt.Sprintf(" (%d)", item.Bits)
		}
		lines = append(lines, text+", "+item.Purpose)
	}
	return lines
}

func linesOnlyIn(text, other string) string {
	var only []string
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.Contains("\n"+other, "\n"+line+"\n") {
			only = append(only, line)
		}
	}
	return strings.Join(only, "\n")
}
