// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/patch"
)

// shownLeft is how many settings for a person are printed. The others are in
// the report of quantum-check code.
const shownLeft = 20

// makePatch prints changes that turn old versions of TLS off. It writes no file
// of the project.
func makePatch(ctx context.Context, args []string, stdout, stderr io.Writer, executable string, active *activeRun) int {
	flags := flag.NewFlagSet("patch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	options := code.Defaults()
	timeout := defaultCodeTimeout
	save := flags.String("save", "", "save the patch as a new file, and print only what is in it")
	includeTests := flags.Bool("include-tests", false, "also change settings in test code and example folders")
	registerBudget(flags, stderr, "timeout", &timeout, false, time.ParseDuration, "overall check duration budget")
	registerBudget(flags, stderr, "max-file-bytes", &options.MaxFileBytes, false, parseInt64Budget, "maximum input bytes per selected file")
	registerBudget(flags, stderr, "max-total-bytes", &options.MaxTotalBytes, false, parseInt64Budget, "total input bytes budget")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: quantum-check patch [flags] <folder>\nPrint a patch that turns old TLS off in settings and code: SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1. It changes no file.\nLook at the patch, then put it in with git apply, or with patch -p1. It never changes keys, signatures or ciphers.")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, "one or more command flags are invalid or missing a value; use quantum-check patch --help")
	}
	if flags.NArg() != 1 {
		return commandError(stderr, 3, "provide one folder after the command flags")
	}
	folder := flags.Arg(0)
	options.ShowPaths = true
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := engine.NewRun("code", "local source tree", version)
	if *includeTests {
		run.Counted = append(run.Counted, "test", "example")
	}
	if err := active.scanFolder(ctx, executable, folder, options, defaultJavaScriptFileTimeout, run); err != nil {
		return commandError(stderr, 4, err.Error())
	}
	result, err := patch.Make(ctx, folder, options, run)
	if err != nil {
		return commandError(stderr, 4, "the patch could not be made in time; use a higher --timeout")
	}
	text := result.Unified()
	if *save != "" && len(text) != 0 {
		if err := active.publisher.Save(*save, bytes.NewReader(text)); err != nil {
			return commandError(stderr, 4, err.Error())
		}
	} else if _, err := stdout.Write(text); err != nil {
		return commandError(stderr, 4, "the patch could not be written")
	}
	explainPatch(stderr, result, *save, len(run.Coverage.Skipped))
	return 0
}

// inShell writes the name of a file so that it can be copied into a command. On
// Windows a backslash is part of each name, and no name can have a quote in it.
func inShell(name string, windows bool) string {
	plain, quoted := "/:._-+@%~", "'"+strings.ReplaceAll(name, "'", `'\''`)+"'"
	if windows {
		plain, quoted = plain+`\`, `"`+name+`"`
	}
	if strings.ContainsFunc(name, func(sign rune) bool {
		return !strings.ContainsRune(plain, sign) && !unicode.IsLetter(sign) && !unicode.IsDigit(sign)
	}) {
		return quoted
	}
	return name
}

// explainPatch goes beside the patch, so that a file with the patch has nothing else.
func explainPatch(w io.Writer, result *patch.Result, saved string, skipped int) {
	files := map[string]bool{}
	for _, change := range result.Changes {
		files[change.File] = true
	}
	switch {
	case len(result.Changes) != 0:
		fmt.Fprintf(w, "%s in %s. No file was changed.\n", counted(len(result.Changes), "change"), counted(len(files), "file"))
		fmt.Fprintln(w, "After this, programs and visitors that know only TLS 1.1 or older can no longer connect.")
		name := "FILE"
		if saved != "" { // The whole name, because the command runs in another folder.
			if whole, err := filepath.Abs(saved); err == nil {
				saved = whole
			}
			name = inShell(printableName(saved), runtime.GOOS == "windows")
		}
		fmt.Fprintf(w, "Look at the patch. Then, in the folder that was checked: git apply %s\nTest the program or the server before you use it. To undo: git apply -R %s\n", name, name)
	case len(result.Left) == 0:
		fmt.Fprintln(w, "No setting for TLS that lets TLS 1.1 or older in was found, so there is no patch.")
	default:
		fmt.Fprintln(w, "There is no patch, because each old setting here needs a person.")
	}
	if len(result.Left) != 0 {
		fmt.Fprintf(w, "\n%s for a person:\n", counted(len(result.Left), "setting"))
		places := map[string][]string{}
		var reasons []string
		for i, left := range result.Left {
			if i == shownLeft {
				break
			}
			if places[left.Reason] == nil {
				reasons = append(reasons, left.Reason)
			}
			places[left.Reason] = append(places[left.Reason], fmt.Sprintf("%s:%d", printableName(left.File), left.Line))
		}
		for _, reason := range reasons {
			fmt.Fprintf(w, "- %s: %s\n", strings.Join(places[reason], ", "), reason)
		}
		if more := len(result.Left) - shownLeft; more > 0 {
			fmt.Fprintf(w, "- %d more, which quantum-check code --show-paths lists\n", more)
		}
	}
	if skipped != 0 {
		fmt.Fprintf(w, "\n%s could not be checked; quantum-check code names them.\n", counted(skipped, "file"))
	}
}

// printableName keeps a name from changing what a terminal shows.
func printableName(name string) string {
	return strings.Map(func(sign rune) rune {
		if unicode.IsPrint(sign) {
			return sign
		}
		return '?'
	}, name)
}

func counted(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
