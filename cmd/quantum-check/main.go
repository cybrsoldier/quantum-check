// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
	"github.com/cybrsoldier/quantum-check/web"
)

var version = "0.7.0"
var revisionPattern = regexp.MustCompile(`^[a-fA-F0-9]{7,64}$`)
var digestPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

const (
	defaultTimeout               = 15 * time.Second
	defaultJavaScriptFileTimeout = 5 * time.Second
	defaultInterruptCleanup      = 50 * time.Millisecond
	defaultExpiryDays            = 30
)

type outputConfig struct {
	format      string
	cbomPath    string
	sarifPath   string
	failOnRisk  bool
	revision    string
	scopeDigest string
	baseline    string
}

type activeRun struct {
	worker         atomic.Pointer[code.JavaScriptWorker]
	cleanupTimeout atomic.Int64
	publisher      cbom.Publisher
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == code.JavaScriptWorkerCommand {
		os.Exit(runJavaScriptWorker(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	executable, _ := os.Executable()
	var active activeRun
	ctx, stop := interruptContext(&active)
	status := run(ctx, os.Args[1:], os.Stdout, os.Stderr, executable, &active)
	stop()
	os.Exit(status)
}

func runJavaScriptWorker(args []string, input io.Reader, stdout, stderr io.Writer) int {
	if err := code.ServeJavaScriptWorker(args, input, stdout); err != nil {
		return commandError(stderr, 4, "JavaScript worker could not initialize or read its private input; run quantum-check code to start it")
	}
	return 0
}

func interruptContext(active *activeRun) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	interrupts := make(chan os.Signal, 2)
	done := make(chan struct{})
	signal.Notify(interrupts, os.Interrupt)
	go func() {
		select {
		case <-interrupts:
			cancel(engine.ErrStoppedByUser)
		case <-done:
			return
		}
		select {
		case <-interrupts:
			if worker := active.worker.Load(); worker != nil {
				worker.KillActiveProcess()
			}
			if path := active.publisher.TakeTemporaryPathForExit(); path != "" {
				active.tryRemoveTemporaryCBOM(path, os.Remove, time.After)
			}
			os.Exit(130)
		case <-done:
		}
	}()
	return ctx, func() {
		signal.Stop(interrupts)
		close(done)
		cancel(nil)
	}
}

func (active *activeRun) tryRemoveTemporaryCBOM(path string, remove func(string) error, after func(time.Duration) <-chan time.Time) {
	timeout := time.Duration(active.cleanupTimeout.Load())
	if timeout == 0 {
		timeout = defaultInterruptCleanup
	}
	removed := make(chan struct{})
	go func() {
		_ = remove(path)
		close(removed)
	}()
	// A stuck filesystem must not stop the forced exit.
	select {
	case <-removed:
	case <-after(timeout):
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: quantum-check code [flags] <folder>")
	fmt.Fprintln(w, "       quantum-check web --authorized [flags] <site>")
	fmt.Fprintln(w, "       quantum-check version")
	fmt.Fprintln(w, "Run a command with --help to view its flags.")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, executable string, active *activeRun) int {
	return runWithWebsiteScanner(ctx, args, stdout, stderr, executable, active, web.Scan)
}

func runWithWebsiteScanner(ctx context.Context, args []string, stdout, stderr io.Writer, executable string, active *activeRun,
	scanWebsite func(context.Context, string, time.Duration, *engine.Run) error,
) int {
	if active == nil {
		active = &activeRun{}
	}
	if len(args) == 0 {
		usage(stderr)
		return 3
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	case "version", "--version":
		if len(args) != 1 {
			return commandError(stderr, 3, "version takes no arguments")
		}
		fmt.Fprintf(stdout, "quantum-check %s (%s)\n", version, runtime.Version())
		return 0
	case "code", "web":
	default:
		usage(stderr)
		return 3
	}

	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var output outputConfig
	flags.StringVar(&output.format, "format", "text", "report format: text or json")
	flags.StringVar(&output.cbomPath, "cbom", "", "save a validated CBOM to a new file")
	flags.StringVar(&output.revision, "revision", "", "record source revision as a hexadecimal commit ID")
	flags.StringVar(&output.scopeDigest, "scope-digest", "", "record the approved scope SHA-256 digest")
	flags.BoolVar(&output.failOnRisk, "fail-on-risk", false, "exit 1 when the completed check has at-risk findings")
	timeout := defaultTimeout
	jsTimeout := defaultJavaScriptFileTimeout
	cleanup := defaultInterruptCleanup
	expiryDays := defaultExpiryDays
	registerBudget(flags, stderr, "expiry-days", &expiryDays, false, parseIntBudget, "note a certificate that ends within this many days")
	registerBudget(flags, stderr, "timeout", &timeout, false, time.ParseDuration, "overall check duration budget")
	registerBudget(flags, stderr, "interrupt-cleanup-timeout", &cleanup, false, time.ParseDuration, "maximum duration to try removing an unfinished CBOM on the second interrupt")
	authorized, includeTests, includeVendored := false, false, false
	options := code.Defaults()
	if mode == "code" {
		registerBudget(flags, stderr, "max-entries", &options.MaxEntries, false, parseIntBudget, "maximum directory entries examined")
		registerBudget(flags, stderr, "max-file-bytes", &options.MaxFileBytes, false, parseInt64Budget, "maximum input bytes per selected file")
		registerBudget(flags, stderr, "max-site-probe-bytes", &options.MaxSiteProbeBytes, true, parseInt64Budget, "maximum bytes searched for a TLS or SSH directive in a site file")
		registerBudget(flags, stderr, "max-total-bytes", &options.MaxTotalBytes, false, parseInt64Budget, "total input bytes budget")
		registerBudget(flags, stderr, "javascript-file-timeout", &jsTimeout, true, time.ParseDuration, "per-file duration budget for supervised JavaScript parsing")
		registerBudget(flags, stderr, "max-depth", &options.MaxDepth, false, parseIntBudget, "source tree depth budget")
		registerBudget(flags, stderr, "max-findings", &options.MaxFindings, false, parseIntBudget, "observations budget")
		registerBudget(flags, stderr, "max-ignore-wildcards", &options.MaxIgnoreWildcards, true, parseIntBudget, "patterns with wildcards used from .quantum-check-ignore")
		flags.BoolVar(&options.CertificateNames, "certificate-names", false, "include the subject and issuer names of certificates, which can show people and internal server names")
		flags.BoolVar(&options.ShowPaths, "show-paths", false, "include conventional relative paths in local output")
		flags.StringVar(&output.sarifPath, "sarif", "", "save the at-risk findings to a new SARIF file for GitHub code scanning; turns on --show-paths")
		flags.StringVar(&output.baseline, "baseline", "", "an earlier JSON report; findings already in it do not change the exit code")
		flags.BoolVar(&includeTests, "include-tests", false, "count findings in test code and example folders")
		flags.BoolVar(&includeVendored, "include-vendored", false, "count findings in copied library folders, such as vendor")
	} else {
		flags.BoolVar(&authorized, "authorized", false, "confirm you own the site or have authorization for this TLS check")
	}

	parseErr := flags.Parse(args[1:])
	if errors.Is(parseErr, flag.ErrHelp) {
		usage(stdout)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if parseErr != nil {
		return commandError(stderr, 3, "one or more command flags are invalid or missing a value; use --help for supported flags")
	}
	if flags.NArg() != 1 {
		return commandError(stderr, 3, "provide one folder or site after the command flags; use --help for supported flags")
	}
	if output.format != "text" && output.format != "json" {
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	if output.revision != "" && (mode != "code" || !revisionPattern.MatchString(output.revision)) {
		return commandError(stderr, 3, "use --revision only with code and supply a hexadecimal commit ID of 7 to 64 characters")
	}
	if output.scopeDigest != "" && !digestPattern.MatchString(output.scopeDigest) {
		return commandError(stderr, 3, "supply a 64-character hexadecimal SHA-256 digest to --scope-digest")
	}

	argument := flags.Arg(0)
	options.ShowPaths = options.ShowPaths || output.sarifPath != ""
	target := "local source tree"
	if mode == "web" {
		host, err := web.ParseTarget(argument)
		if err != nil {
			return commandError(stderr, 3, err.Error())
		}
		if !authorized {
			return commandError(stderr, 5, "if you own the site or have permission to check it, rerun with --authorized")
		}
		target = host
	}
	snapshot := engine.NewRun(mode, target, version)
	active.cleanupTimeout.Store(int64(cleanup))
	snapshot.Budgets["interrupt_cleanup_ms"] = cleanup.Milliseconds()
	snapshot.SourceRevision, snapshot.ScopeDigest = output.revision, output.scopeDigest
	snapshot.Budgets["deadline_ms"] = timeout.Milliseconds()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	status, inventory := 0, ""
	if mode == "web" {
		err := scanWebsite(ctx, target, timeout, snapshot)
		if errors.Is(err, web.ErrScope) {
			status = commandError(stderr, 5, err.Error())
		} else if errors.Is(err, web.ErrTrustStore) {
			return commandError(stderr, 4, "website check could not verify its certificate trust store; use an intact build of quantum-check")
		} else if err != nil {
			return commandError(stderr, 4, "website check could not be initialized; verify the website target and check settings")
		}
	} else {
		worker := code.NewJavaScriptWorker(ctx, executable, options.MaxFileBytes, options.MaxFindings)
		active.worker.Store(worker)
		snapshot.Budgets["javascript_file_ms"] = jsTimeout.Milliseconds()
		options.JavaScriptParser = func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
			fileCtx, cancelFile := context.WithTimeout(ctx, jsTimeout)
			defer cancelFile()
			items, overflow, reason := worker.Parse(fileCtx, content, limit)
			if errors.Is(fileCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return nil, false, "JavaScript per-file time limit reached"
			}
			return items, overflow, reason
		}
		err := code.Scan(ctx, argument, options, snapshot)
		worker.Close()
		active.worker.Store(nil)
		if err != nil {
			return commandError(stderr, 4, err.Error()+"; choose a readable directory")
		}
	}

	if includeTests {
		snapshot.Counted = append(snapshot.Counted, "test", "example")
	}
	if includeVendored {
		snapshot.Counted = append(snapshot.Counted, "vendored")
	}
	if output.baseline != "" {
		compareWithBaseline(snapshot, output.baseline, stderr)
	}
	snapshot.MarkExpiry(expiryDays)
	snapshot.EndedAt = time.Now().UTC()
	if status == 0 && output.cbomPath != "" {
		data, err := cbom.Build(snapshot)
		if err != nil {
			return commandError(stderr, 4, "CBOM validation failed")
		}
		if err := active.publisher.Save(output.cbomPath, bytes.NewReader(data)); err != nil {
			return commandError(stderr, 4, "could not publish CBOM; choose a new file in a writable directory")
		}
		if fields, err := cbom.CountFields(data); err == nil {
			inventory = fields.Line()
		}
	}
	if status == 0 && output.sarifPath != "" {
		data, err := report.SARIF(snapshot, folderFromHere(argument))
		if err == nil {
			err = active.publisher.Save(output.sarifPath, bytes.NewReader(data))
		}
		if err != nil {
			return commandError(stderr, 4, "could not publish the SARIF file; choose a new file in a writable directory")
		}
	}
	err := report.Write(stdout, snapshot, output.format)
	if err == nil && inventory != "" && output.format == "text" {
		_, err = fmt.Fprintf(stdout, "\n%s\n", inventory)
	}
	if err != nil && status == 0 {
		return commandError(stderr, 4, "report write failed")
	}
	if status != 0 {
		return status
	}
	return snapshot.Status(output.failOnRisk)
}

// compareWithBaseline marks the findings that an earlier report has. A
// baseline that cannot be used gives a warning, and then every finding counts,
// as it would without one.
func compareWithBaseline(run *engine.Run, file string, stderr io.Writer) {
	warn := func(why string) {
		message := "The baseline " + why + ", so every finding counts."
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		warn("could not be read")
		return
	}
	var earlier struct {
		Observations *[]struct {
			MatchKey string `json:"match_key"`
		} `json:"observations"`
	}
	if err := json.Unmarshal(data, &earlier); err != nil || earlier.Observations == nil {
		warn("is not a JSON report of Quantum Check")
		return
	}
	keys := map[string]int{}
	for _, item := range *earlier.Observations {
		if item.MatchKey != "" {
			keys[item.MatchKey]++
		}
	}
	if len(keys) == 0 && len(*earlier.Observations) != 0 {
		warn("has no match keys; make it again with version 0.7.0 or later")
		return
	}
	known := run.CompareWith(keys)
	run.Limitations = append(run.Limitations,
		fmt.Sprintf("Compared with a baseline: %d of %d findings were already in it.", known, len(run.Observations)))
	if known == 0 && len(keys) != 0 && len(run.Observations) != 0 {
		message := "No finding of the baseline was found again. If it was made from another folder, make it again from this one."
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
}

// folderFromHere gives the checked folder as seen from the working directory,
// which is the repository when the check runs in a pipeline.
func folderFromHere(folder string) string {
	here, err := filepath.Abs(".")
	if err != nil {
		return ""
	}
	if folder, err = filepath.Abs(folder); err != nil {
		return ""
	}
	if folder, err = filepath.Rel(here, folder); err != nil || !filepath.IsLocal(folder) {
		return ""
	}
	return filepath.ToSlash(folder)
}

func registerBudget[T ~int | ~int64](flags *flag.FlagSet, stderr io.Writer, name string, target *T, zeroSelectsDefault bool, parse func(string) (T, error), usage string) {
	fallback := *target
	if zeroSelectsDefault {
		usage += " (0 uses the default)"
	}
	flags.Func(name, fmt.Sprintf("%s (default %v)", usage, fallback), func(raw string) error {
		value, err := parse(raw)
		if err == nil && value > 0 {
			*target = value
			return nil
		}
		*target = fallback
		if err != nil || value != 0 || !zeroSelectsDefault {
			fmt.Fprintf(stderr, "invalid --%s value; using the default %v. Use --help to set a positive value.\n", name, fallback)
		}
		return nil
	})
}

func parseIntBudget(value string) (int, error) {
	number, err := strconv.ParseInt(value, 0, strconv.IntSize)
	return int(number), err
}

func parseInt64Budget(value string) (int64, error) {
	return strconv.ParseInt(value, 0, 64)
}

func commandError(stderr io.Writer, status int, message string) int {
	fmt.Fprintln(stderr, message)
	return status
}
