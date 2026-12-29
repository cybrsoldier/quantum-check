// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

// readRules reads the files from --rules. One that cannot be used gives a
// warning, and the check goes on without it.
func readRules(paths []string, stderr io.Writer, run *engine.Run) *code.Rules {
	var files []*code.RuleFile
	for i, path := range paths {
		data, err := os.ReadFile(path)
		var file *code.RuleFile
		if err != nil {
			err = errors.New("it could not be read")
		} else {
			file, err = code.ReadRules(data)
		}
		if err != nil {
			// The path can show a private name, so the report has only its place.
			fmt.Fprintf(stderr, "The rule file %s was not used: %v.\n", path, err)
			run.Limitations = append(run.Limitations, fmt.Sprintf("Rule file %d of %d was not used: %v.", i+1, len(paths), err))
			continue
		}
		files = append(files, file)
		run.RuleFiles = append(run.RuleFiles, file.Name)
		run.Limitations = append(run.Limitations, fmt.Sprintf("The rule file %s was used. Its rules are not part of Quantum Check.", file.Name))
	}
	if len(files) == 0 {
		return nil
	}
	rules, notes := code.NewRules(files...)
	for _, note := range notes {
		fmt.Fprintln(stderr, note)
	}
	run.Limitations = append(run.Limitations, notes...)
	return rules
}

// testRules runs the examples in rule files.
func testRules(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const how = "Usage: quantum-check rules test <file ...>\nRun the examples in rule files. The format is in docs/rules.md."
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, how)
		return 0
	}
	if len(args) < 2 || args[0] != "test" {
		return commandError(stderr, 3, how)
	}
	status := 0
	for _, path := range args[1:] {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stdout, "%s: could not be read\n", path)
			status = 1
			continue
		}
		file, err := code.ReadRules(data)
		if err != nil {
			fmt.Fprintf(stdout, "%s: %v\n", path, err)
			status = 1
			continue
		}
		failed := file.Test(ctx)
		for _, line := range failed {
			fmt.Fprintf(stdout, "%s: %s\n", path, line)
			status = 1
		}
		if len(failed) == 0 {
			fmt.Fprintf(stdout, "%s: all examples of %d rules work as written\n", path, len(file.Rules))
		}
		_, notes := code.NewRules(file)
		for _, note := range notes {
			fmt.Fprintf(stdout, "%s: %s\n", path, note)
		}
	}
	return status
}
