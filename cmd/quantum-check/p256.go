// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/p256"
	"github.com/cybrsoldier/quantum-check/web"
)

const p256Usage = `Usage: quantum-check p256 [flags] <folder, certificate file or site> ...
Am I affected? On 15 March 2027 the large browsers stop trusting public
certificate authorities with a P-256 key. This says if a certificate of yours
comes from one, and lists where else P-256 is used.

  quantum-check p256 ./my-project
  quantum-check p256 --authorized www.example.com
  quantum-check p256 --authorized ./my-project fullchain.pem www.example.com
`

// checkP256 answers one question about folders, files and sites together.
func checkP256(ctx context.Context, args []string, stdout, stderr io.Writer, executable string, active *activeRun,
	scanWebsite func(context.Context, string, time.Duration, *engine.Run) error,
) int {
	flags := flag.NewFlagSet("p256", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "text", "result format: text or json")
	authorized := flags.Bool("authorized", false, "confirm you own the sites, or have authorization for this check")
	failOnAffected := flags.Bool("fail-on-affected", false, "exit 1 when browsers will refuse a certificate that was found")
	allowUnknown := flags.Bool("allow-unknown", false, "end with code 0 and not 2 when something could not be decided or checked; the result still says so")
	includeTests := flags.Bool("include-tests", false, "count certificates and code in test and example folders")
	includeVendored := flags.Bool("include-vendored", false, "count certificates and code in copied library folders, such as vendor")
	options := code.Defaults()
	options.P256 = true
	flags.BoolVar(&options.ShowPaths, "show-paths", false, "show the names of the files")
	folderTime, siteTime, jsTime := defaultCodeTimeout, defaultTimeout, defaultJavaScriptFileTimeout
	var chosen time.Duration
	flags.Func("timeout", fmt.Sprintf("time for each folder, file or site (default %v for a folder or file, %v for a site)", folderTime, siteTime), func(raw string) error {
		value, err := time.ParseDuration(raw)
		if err != nil || value <= 0 {
			fmt.Fprintln(stderr, "invalid --timeout value; using the defaults. Use --help to set a positive value.")
			return nil
		}
		chosen = value
		return nil
	})
	registerBudget(flags, stderr, "max-entries", &options.MaxEntries, false, parseIntBudget, "maximum directory entries examined")
	registerBudget(flags, stderr, "max-file-bytes", &options.MaxFileBytes, false, parseInt64Budget, "maximum input bytes per selected file")
	registerBudget(flags, stderr, "max-total-bytes", &options.MaxTotalBytes, false, parseInt64Budget, "total input bytes budget")
	registerBudget(flags, stderr, "max-depth", &options.MaxDepth, false, parseIntBudget, "source tree depth budget")
	registerBudget(flags, stderr, "max-findings", &options.MaxFindings, false, parseIntBudget, "observations budget")
	registerBudget(flags, stderr, "javascript-file-timeout", &jsTime, true, time.ParseDuration, "per-file duration budget for supervised JavaScript parsing")

	var names []string
	err := flags.Parse(args)
	for err == nil && flags.NArg() != 0 { // An option can also come after a name.
		names = append(names, flags.Arg(0))
		err = flags.Parse(flags.Args()[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, p256Usage)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check p256 --help")
	}
	if len(names) == 0 {
		return commandError(stderr, 3, "name a folder, a certificate file or a site; use quantum-check p256 --help")
	}
	if *format != "text" && *format != "json" {
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	if chosen > 0 {
		folderTime, siteTime = chosen, chosen
	}

	// Every name is looked at before the first check, so a typing mistake does
	// not show only at the end.
	targets := make([]p256.Target, len(names))
	for i, name := range names {
		targets[i] = p256.Target{Name: name, Kind: "folder"}
		if info, err := os.Stat(name); err == nil {
			if !info.IsDir() {
				targets[i].Kind = "file"
				if !info.Mode().IsRegular() {
					return commandError(stderr, 3, fmt.Sprintf("%q is no ordinary file; save what it holds to a file and name that", name))
				}
			}
			continue
		}
		host, err := web.ParseTarget(name)
		if err != nil {
			return commandError(stderr, 3, fmt.Sprintf("%q is no folder or file here, and no name of a public site", name))
		}
		if !*authorized {
			return commandError(stderr, 5, fmt.Sprintf("%q is no folder or file here, so it is read as a site; if you own it or have permission to check it, rerun with --authorized", name))
		}
		targets[i] = p256.Target{Name: host, Kind: "website"}
	}
	roots, err := web.PublicRoots()
	if err != nil {
		return commandError(stderr, 4, "the list of public authorities could not be loaded; use an intact build of quantum-check")
	}

	answer := p256.New(version, time.Now())
	answer.PathsShown = options.ShowPaths
	refused := false
	var files []p256.Files
	for _, target := range targets {
		if target.Kind == "website" {
			continue
		}
		run := engine.NewRun("code", "local source tree", version)
		folder, limited := target.Name, options
		if target.Kind == "file" {
			// A program that renews certificates often leaves a link to the newest one.
			place, err := filepath.EvalSymlinks(target.Name)
			if err != nil {
				place = target.Name
			}
			folder, limited.OnlyFiles, limited.NoIgnoreFile = filepath.Dir(place), []string{filepath.Base(place)}, true
			if !code.Reads(filepath.Base(place), limited) {
				limited.CertificateFile = filepath.Base(place)
			}
		}
		folderCtx, cancel := context.WithTimeout(ctx, folderTime)
		err := active.scanFolder(folderCtx, executable, folder, limited, jsTime, run)
		cancel()
		if err != nil {
			return commandError(stderr, 4, target.Name+": "+err.Error()+"; choose a folder or file that can be read")
		}
		if *includeTests || target.Kind == "file" { // Somebody who names one file means it.
			run.Counted = append(run.Counted, "test", "example")
		}
		if *includeVendored || target.Kind == "file" {
			run.Counted = append(run.Counted, "vendored")
		}
		if target.Kind == "file" {
			for i := range run.Observations {
				run.Observations[i].Locator = target.Name // The reader gave the name, so it is no secret here.
			}
			for i := range run.Coverage.Skipped {
				run.Coverage.Skipped[i].Locator = target.Name
			}
		}
		files = append(files, p256.Files{Target: target, Run: run})
	}
	judgeCtx, cancel := context.WithTimeout(ctx, folderTime)
	answer.AddFiles(judgeCtx, files, roots)
	cancel()
	for _, target := range targets {
		if target.Kind != "website" {
			continue
		}
		run := engine.NewRun("web", target.Name, version)
		siteCtx, cancel := context.WithTimeout(ctx, siteTime)
		err := scanWebsite(siteCtx, target.Name, siteTime, run)
		cancel()
		if errors.Is(err, web.ErrScope) {
			refused = true
			fmt.Fprintln(stderr, target.Name+": "+err.Error())
		} else if err != nil {
			return commandError(stderr, 4, "the check of "+target.Name+" could not be initialized")
		}
		answer.AddSite(run)
	}
	if err := answer.Write(stdout, *format); err != nil {
		return commandError(stderr, 4, "the result could not be written")
	}
	switch {
	case refused:
		return 5
	case *failOnAffected && answer.Browsers.Answer == p256.Affected:
		return 1
	case answer.Unclear() && !*allowUnknown:
		return 2
	}
	return 0
}
