// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The files in testdata/examples have small pieces of code under a line with
// === and a name. After #=> stands what is found in a line, and nothing else
// may be found. A name that is only mentioned is in brackets, and ! says that a
// quantum computer breaks it, or that it is weak.
func TestExamples(t *testing.T) {
	for _, tc := range []struct{ list, file string }{{"ruby.txt", "input.rb"}, {"swift.txt", "input.swift"}} {
		path := filepath.Join("testdata", "examples", tc.list)
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut("\n"+string(content), "\n=== ")
		var all []string
		for _, piece := range strings.Split(rest, "\n=== ") {
			name, code, _ := strings.Cut(piece, "\n")
			lines := strings.Split(code, "\n")
			for i := range lines {
				before, _, _ := strings.Cut(lines[i], "#=>")
				lines[i] = strings.TrimRight(before, " ")
			}
			plain := strings.Join(lines, "\n")
			t.Run(tc.list+"/"+name, func(t *testing.T) {
				got := withFindings(t, tc.file, plain, lines)
				if !*updateForms && got != code {
					t.Errorf("got:\n%s\nwant:\n%s", got, code)
				}
				if windows := withFindings(t, tc.file, strings.ReplaceAll(plain, "\n", "\r\n"), lines); windows != got {
					t.Errorf("with the line ends of Windows:\n%s", windows)
				}
				all = append(all, "=== "+name+"\n"+got)
			})
		}
		if *updateForms {
			if err := os.WriteFile(path, []byte(strings.Join(all, "\n")), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func withFindings(t *testing.T, file, source string, lines []string) string {
	t.Helper()
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, file), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	shown := make([][]string, len(lines))
	for _, item := range run.Observations {
		detail := item.Parameter
		if detail == "" && item.Bits != 0 {
			detail = fmt.Sprint(item.Bits)
		}
		text := strings.Join(strings.Fields(strings.Join([]string{item.Algorithm, item.ProtocolVersion, detail, item.Mode, item.Padding, item.Purpose}, " ")), " ")
		if item.Result == engine.AtRisk {
			text += "!"
		}
		if item.Kind == engine.Named {
			text = "(" + text + ")"
		}
		shown[item.Line-1] = append(shown[item.Line-1], text)
	}
	list := make([]string, len(lines))
	for i, line := range lines {
		if list[i] = line; len(shown[i]) != 0 {
			list[i] += " #=> " + strings.Join(shown[i], ", ")
		}
	}
	return strings.Join(list, "\n")
}
