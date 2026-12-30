// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/computer"
	"github.com/cybrsoldier/quantum-check/container"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/fixes"
	"github.com/cybrsoldier/quantum-check/login"
	"github.com/cybrsoldier/quantum-check/report"
	"github.com/cybrsoldier/quantum-check/watch"
	"github.com/cybrsoldier/quantum-check/web"
)

var version = "0.20.0"
var revisionPattern = regexp.MustCompile(`^[a-fA-F0-9]{7,64}$`)
var digestPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

const (
	defaultTimeout               = 15 * time.Second
	defaultCodeTimeout           = time.Minute // A large project has many files to read.
	defaultJavaScriptFileTimeout = 5 * time.Second
	defaultInterruptCleanup      = 50 * time.Millisecond
	defaultExpiryDays            = 30
	defaultMailTimeout           = 2 * time.Minute // A domain can have many servers, and some are slow to answer.
	defaultLoginTimeout          = 1 * time.Minute // Up to three pages, on up to two servers.
)

type outputConfig struct {
	format      string
	cbomPath    string
	sarifPath   string
	annotations string
	comment     string
	shown       int
	failOnRisk  bool
	revision    string
	scopeDigest string
	baseline    string
	summaryOutput
}

type activeRun struct {
	workers        atomic.Pointer[[]*code.JavaScriptWorker]
	cleanupTimeout atomic.Int64
	publisher      cbom.Publisher
	watched        atomic.Pointer[func()] // Ends the programs that quantum-check watch or computer has started.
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
			if workers := active.workers.Load(); workers != nil {
				for _, worker := range *workers {
					worker.KillActiveProcess()
				}
			}
			if kill := active.watched.Load(); kill != nil {
				(*kill)()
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
	fmt.Fprintln(w, "       quantum-check image [flags] <saved image>")
	fmt.Fprintln(w, "       quantum-check program [flags] <program, .jar file or folder>")
	fmt.Fprintln(w, "       quantum-check web --authorized [flags] <site>")
	fmt.Fprintln(w, "       quantum-check ssh --authorized [flags] <server>")
	fmt.Fprintln(w, "       quantum-check mail --authorized [flags] <domain>")
	fmt.Fprintln(w, "       quantum-check login-system --authorized [flags] <address>")
	fmt.Fprintln(w, "       quantum-check computer [flags]")
	fmt.Fprintln(w, "       quantum-check watch [flags] [-- <program> ...]")
	fmt.Fprintln(w, "       quantum-check p256 [flags] <folder, certificate file or site> ...")
	fmt.Fprintln(w, "       quantum-check plan [flags] <report>")
	fmt.Fprintln(w, "       quantum-check diff [flags] <old report or inventory> <new one>")
	fmt.Fprintln(w, "       quantum-check merge [flags] <list or folder of lists> ...")
	fmt.Fprintln(w, "       quantum-check fix [--for-ai] [name ...]")
	fmt.Fprintln(w, "       quantum-check patch [flags] <folder>")
	fmt.Fprintln(w, "       quantum-check rules test <file ...>")
	fmt.Fprintln(w, "       quantum-check mcp [--network]")
	fmt.Fprintln(w, "       quantum-check version")
	fmt.Fprintln(w, "Run a command with --help to view its flags.")
}

// printGuides prints the guides with the given names, or a list of all.
func printGuides(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("fix", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	forAI := flags.Bool("for-ai", false, "print the guide as a task for an AI coding tool, with the rule to change nothing else")
	var names []string
	err := flags.Parse(args)
	for err == nil && flags.NArg() != 0 { // An option can also come after a name.
		names = append(names, flags.Arg(0))
		err = flags.Parse(flags.Args()[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: quantum-check fix [--for-ai] [name ...]\nPrint how to make a change, test it and undo it. Without a name, list the guides.")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	} else if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check fix --help")
	}
	var text strings.Builder
	for i, name := range names {
		guide := fixes.Guide(strings.ToLower(name))
		if guide == "" {
			return commandError(stderr, 3, fmt.Sprintf("there is no guide with the name %q; choose from: %s", name, strings.Join(fixes.Names(), ", ")))
		}
		if i != 0 {
			text.WriteString("\n")
		} else if *forAI {
			text.WriteString(fixes.ForAI)
		}
		text.WriteString(guide)
	}
	if len(names) == 0 {
		text.WriteString("Print one with: quantum-check fix <name>\n\n")
		for _, name := range fixes.Names() {
			fmt.Fprintf(&text, "  %-12s %s\n", name, fixes.Title(name))
		}
	}
	if _, err := io.WriteString(stdout, text.String()); err != nil {
		return commandError(stderr, 4, "the guide could not be written")
	}
	return 0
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
	case "fix":
		return printGuides(args[1:], stdout, stderr)
	case "patch":
		return makePatch(ctx, args[1:], stdout, stderr, executable, active)
	case "diff":
		return compareFiles(args[1:], stdout, stderr)
	case "plan":
		return makePlan(args[1:], stdout, stderr, &active.publisher)
	case "merge":
		return mergeLists(args[1:], stdout, stderr, &active.publisher)
	case "rules":
		return testRules(ctx, args[1:], stdout, stderr)
	case "p256":
		return checkP256(ctx, args[1:], stdout, stderr, executable, active, scanWebsite)
	case computer.Mode:
		return checkComputer(ctx, args[1:], stdout, stderr, active)
	case watch.Mode:
		return watchConnections(ctx, args[1:], stdout, stderr, active)
	case "mcp":
		return serveMCP(ctx, args[1:], os.Stdin, stdout, stderr, executable)
	case "code", "image", "program", "web", "ssh", "mail", "login-system":
	default:
		usage(stderr)
		return 3
	}

	mode := args[0]
	readsFiles := mode == "code" || mode == "image" || mode == "program"
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var output outputConfig
	flags.StringVar(&output.format, "format", "text", "report format: text or json")
	flags.StringVar(&output.cbomPath, "cbom", "", "save a validated CBOM to a new file")
	flags.StringVar(&output.revision, "revision", "", "record source revision as a hexadecimal commit ID")
	flags.StringVar(&output.scopeDigest, "scope-digest", "", "record the approved scope SHA-256 digest")
	flags.BoolVar(&output.failOnRisk, "fail-on-risk", false, "exit 1 when the completed check has at-risk findings")
	output.register(flags)
	var listed fileList
	timeout := defaultTimeout
	switch mode {
	case "mail":
		timeout = defaultMailTimeout
	case "login-system":
		timeout = defaultLoginTimeout
	case "code":
		timeout = defaultCodeTimeout
	}
	jsTimeout := defaultJavaScriptFileTimeout
	cleanup := defaultInterruptCleanup
	expiryDays := defaultExpiryDays
	options, limits := code.Defaults(), container.DefaultLimits()
	choice := ""
	var ruleFiles []string
	if mode == "image" {
		timeout, options = container.DefaultTimeout, container.Defaults()
		registerBudget(flags, stderr, "max-image-bytes", &limits.MaxBytes, true, parseInt64Budget, "maximum bytes of all layers after unpacking")
		registerBudget(flags, stderr, "max-image-entries", &limits.MaxEntries, true, parseIntBudget, "maximum files, folders and links in all layers")
		flags.StringVar(&choice, "select", "", "the name, tag or platform of the image to check, when the file holds several")
		flags.BoolVar(&options.TrustStore, "list-authorities", false, "list every certificate authority that the system trusts, and not only their number")
	}
	if mode == "program" {
		timeout, options = container.DefaultTimeout, code.ProgramDefaults()
	}
	if mode == "image" {
		flags.BoolVar(&options.Programs, "programs", false, "also look into compiled programs and Java archives in the image; raises the default of --max-total-bytes to 4 GiB")
	}
	if mode == "image" || mode == "program" {
		options.MaxProgramBytes = code.DefaultProgramBytes
		registerBudget(flags, stderr, "max-program-bytes", &options.MaxProgramBytes, true, parseInt64Budget, "maximum bytes of one compiled program")
	}
	registerBudget(flags, stderr, "expiry-days", &expiryDays, false, parseIntBudget, "note a certificate that ends within this many days")
	registerBudget(flags, stderr, "timeout", &timeout, false, time.ParseDuration, "overall check duration budget")
	registerBudget(flags, stderr, "interrupt-cleanup-timeout", &cleanup, false, time.ParseDuration, "maximum duration to try removing an unfinished CBOM on the second interrupt")
	authorized, includeTests, includeVendored, countNames := false, false, false, false
	if readsFiles {
		registerBudget(flags, stderr, "max-entries", &options.MaxEntries, false, parseIntBudget, "maximum directory entries examined")
		registerBudget(flags, stderr, "max-file-bytes", &options.MaxFileBytes, false, parseInt64Budget, "maximum input bytes per selected file")
		registerBudget(flags, stderr, "max-site-probe-bytes", &options.MaxSiteProbeBytes, true, parseInt64Budget, "maximum bytes searched for a TLS or SSH directive in a site file")
		registerBudget(flags, stderr, "max-total-bytes", &options.MaxTotalBytes, false, parseInt64Budget, "total input bytes budget")
		registerBudget(flags, stderr, "javascript-file-timeout", &jsTimeout, true, time.ParseDuration, "per-file duration budget for supervised JavaScript parsing")
		registerBudget(flags, stderr, "max-depth", &options.MaxDepth, false, parseIntBudget, "source tree depth budget")
		registerBudget(flags, stderr, "max-findings", &options.MaxFindings, false, parseIntBudget, "observations budget")
		registerBudget(flags, stderr, "max-callers", &options.MaxCallers, true, parseIntBudget, "calls listed with a finding in a function of your own")
		registerBudget(flags, stderr, "max-ignore-wildcards", &options.MaxIgnoreWildcards, true, parseIntBudget, "patterns with wildcards used from .quantum-check-ignore")
		flags.BoolVar(&options.CertificateNames, "certificate-names", false, "include the subject and issuer names of certificates, which can show people and internal server names")
		flags.BoolVar(&options.ShowPaths, "show-paths", false, "include conventional relative paths in local output")
		flags.Func("rules", "a file with rules for more libraries, see docs/rules.md; can be given more than once", func(path string) error {
			ruleFiles = append(ruleFiles, path)
			return nil
		})
		flags.StringVar(&output.sarifPath, "sarif", "", "save the at-risk findings to a new SARIF file for GitHub code scanning; turns on --show-paths")
		flags.StringVar(&output.badgePath, "badge", "", "save the counts at risk and the day as a new SVG badge, for the README of a project")
		output.shown = report.DefaultAnnotations
		flags.StringVar(&output.annotations, "annotations", "", "save the at-risk findings to a new file as warnings for a GitHub Actions log; turns on --show-paths")
		registerBudget(flags, stderr, "max-annotations", &output.shown, true, parseIntBudget, "warnings in the --annotations file; GitHub shows 10 for each step")
		flags.StringVar(&output.comment, "comment", "", "save the at-risk findings to a new file as a comment for a pull request; turns on --show-paths")
		flags.StringVar(&output.baseline, "baseline", "", "an earlier JSON report, or a folder with an earlier version of the code; findings already in it do not change the exit code")
		flags.BoolVar(&includeTests, "include-tests", false, "count findings in test code and example folders")
		flags.BoolVar(&includeVendored, "include-vendored", false, "count findings in copied library folders, such as vendor")
		if mode == "code" {
			listed.register(flags)
		}
		flags.BoolVar(&countNames, "count-names", false, "count methods that a list or a setting only names, without a call that uses them")
	} else {
		flags.BoolVar(&authorized, "authorized", false, map[bool]string{false: "confirm you own the site or server, or have authorization for this check",
			true: "confirm that your own apps use this login system, or that you have authorization for this check"}[mode == "login-system"])
		if mode == "web" || mode == "mail" {
			flags.BoolVar(&options.CertificateNames, "certificate-names", false, "include the subject and issuer names of certificates")
		}
	}
	server := registerServerFlags(flags, stderr, mode)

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
	if mode == "image" && options.Programs && !given(flags, "max-total-bytes") {
		options.MaxTotalBytes = container.ProgramBytes
	}
	if mode == "code" {
		if err := listed.read(flags, &options, os.Stdin); err != nil {
			return commandError(stderr, 3, err.Error())
		}
	}
	if flags.NArg() != 1 && mode == "image" {
		return commandError(stderr, 3, "provide one saved image after the command flags; make one with docker save --output image.tar <name>")
	}
	if flags.NArg() != 1 && mode == "program" {
		return commandError(stderr, 3, "provide one program, Java archive or folder after the command flags; use --help for supported flags")
	}
	if flags.NArg() != 1 && !listed.arguments {
		return commandError(stderr, 3, "provide one folder or site after the command flags; use --help for supported flags")
	}
	if output.format != "text" && output.format != "json" {
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	if output.revision != "" && (!readsFiles || !revisionPattern.MatchString(output.revision)) {
		return commandError(stderr, 3, "use --revision only with code, image or program and supply a hexadecimal commit ID of 7 to 64 characters")
	}
	if output.scopeDigest != "" && !digestPattern.MatchString(output.scopeDigest) {
		return commandError(stderr, 3, "supply a 64-character hexadecimal SHA-256 digest to --scope-digest")
	}

	if err := output.readDates(); err != nil {
		return commandError(stderr, 3, err.Error())
	}
	if err := freePack(output.auditFolder, output.cbomPath, output.sarifPath, output.annotations, output.comment, output.htmlPath, output.picturePath, output.badgePath); err != nil {
		return commandError(stderr, 3, err.Error())
	}

	argument := flags.Arg(0)
	if listed.arguments {
		argument = "."
	}
	options.ShowPaths = options.ShowPaths || output.sarifPath != "" || output.annotations != "" || output.comment != "" || output.auditFolder != ""
	target := "local source tree"
	var loginSystem login.Address
	if mode == "image" {
		target = "container image"
	}
	if mode == "program" {
		target = "compiled software"
	}
	if !readsFiles {
		parse, kind := web.ParseTarget, "site"
		if mode != "web" {
			parse, kind = web.ParseHost, "server"
		}
		if mode == "login-system" {
			parse = func(argument string) (string, error) {
				var err error
				loginSystem, err = web.ParseLoginSystem(argument)
				return loginSystem.String(), err
			}
		}
		host, err := parse(argument)
		if err == nil {
			err = server.valid()
		}
		if err != nil {
			return commandError(stderr, 3, err.Error())
		}
		if !authorized {
			who := "you own the " + kind + " or"
			if mode == "login-system" {
				who = "your own apps use this login system, or you"
			}
			return commandError(stderr, 5, "if "+who+" have permission to check it, rerun with --authorized")
		}
		target = host
	}
	snapshot := engine.NewRun(mode, target, version)
	options.Rules = readRules(ruleFiles, stderr, snapshot)
	active.cleanupTimeout.Store(int64(cleanup))
	snapshot.Budgets["interrupt_cleanup_ms"] = cleanup.Milliseconds()
	snapshot.SourceRevision, snapshot.ScopeDigest = output.revision, output.scopeDigest
	snapshot.Budgets["deadline_ms"] = timeout.Milliseconds()
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	status, inventory := 0, ""
	if !readsFiles {
		snapshot.CertificateNames = options.CertificateNames
		var err error
		switch mode {
		case "web":
			snapshot.TryNewer = true
			err = scanWebsite(ctx, target, timeout, snapshot)
		case "ssh":
			err = web.ScanSSH(ctx, target, server.ssh, snapshot)
		case "mail":
			err = web.ScanMail(ctx, target, server.mail, snapshot)
		case "login-system":
			err = web.ScanLogin(ctx, loginSystem, server.login, snapshot)
		}
		if errors.Is(err, web.ErrScope) {
			status = commandError(stderr, 5, err.Error())
		} else if errors.Is(err, web.ErrTrustStore) {
			return commandError(stderr, 4, checkName[mode]+" check could not verify its certificate trust store; use an intact build of quantum-check")
		} else if err != nil {
			return commandError(stderr, 4, checkName[mode]+" check could not be initialized; verify the target and check settings")
		}
	} else {
		snapshot.Budgets["javascript_file_ms"] = jsTimeout.Milliseconds()
		if mode == "image" {
			notes, err := active.scanImage(ctx, executable, argument, choice, limits, options, jsTimeout, snapshot)
			if err != nil {
				return commandError(stderr, 4, err.Error())
			}
			for _, note := range notes {
				fmt.Fprintln(stderr, note)
			}
		} else if err := active.scanFolder(ctx, executable, argument, options, jsTimeout, snapshot); err != nil {
			return commandError(stderr, 4, err.Error()+"; choose a readable "+map[bool]string{true: "file or folder", false: "directory"}[mode == "program"])
		}
	}

	if includeTests {
		snapshot.Counted = append(snapshot.Counted, "test", "example")
	}
	if includeVendored {
		snapshot.Counted = append(snapshot.Counted, "vendored")
	}
	snapshot.CountNames = countNames
	if output.baseline != "" {
		compareWithBaseline(snapshot, output.baseline, stderr, func(folder string) (*engine.Run, error) {
			ctx, cancel := context.WithTimeout(parent, timeout) // The baseline has as much time as the check itself.
			defer cancel()
			earlier := engine.NewRun(mode, target, version)
			if mode == "image" {
				_, err := active.scanImage(ctx, executable, folder, choice, limits, options, jsTimeout, earlier)
				return earlier, err
			}
			return earlier, active.scanFolder(ctx, executable, folder, options, jsTimeout, earlier)
		})
	}
	inRepository := func() string {
		if mode == "image" {
			return "" // Its files are not those of a repository.
		}
		return folderFromHere(argument)
	}
	snapshot.MarkExpiry(expiryDays)
	output.compareDates(snapshot)
	output.compareTasks(snapshot, stderr)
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
			// The line names the option, so only where it would change something.
			fields.NamesLeftOut = fields.NamesLeftOut && readsFiles && !options.CertificateNames
			inventory = fields.Line()
		}
	}
	if status == 0 && output.sarifPath != "" {
		data, err := report.SARIF(snapshot, inRepository())
		if err == nil {
			err = active.publisher.Save(output.sarifPath, bytes.NewReader(data))
		}
		if err != nil {
			return commandError(stderr, 4, "could not publish the SARIF file; choose a new file in a writable directory")
		}
	}
	for _, extra := range []struct {
		path string
		data func() []byte
	}{
		{output.annotations, func() []byte { return report.Annotations(snapshot, inRepository(), output.shown) }},
		{output.comment, func() []byte { return report.Comment(snapshot, inRepository()) }},
	} {
		if status == 0 && extra.path != "" {
			if err := active.publisher.Save(extra.path, bytes.NewReader(extra.data())); err != nil {
				return commandError(stderr, 4, "could not publish the file for GitHub; choose a new file in a writable directory")
			}
		}
	}
	if status == 0 {
		if err := output.save(snapshot, &active.publisher); err != nil {
			return commandError(stderr, 4, "could not publish the summary; choose a new file in a writable directory")
		}
		if err := output.saveAuditPack(snapshot, &active.publisher, stderr); err != nil {
			// The result is still printed, because a check can take long.
			status = commandError(stderr, 4, "could not save the audit pack, and nothing of it was left behind; choose a new folder in a writable directory")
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
	return output.status(snapshot, output.failOnRisk)
}

func (active *activeRun) scanFolder(ctx context.Context, executable, folder string, options code.Options, jsTimeout time.Duration, run *engine.Run) error {
	defer active.superviseJavaScript(ctx, executable, &options, jsTimeout)()
	return code.Scan(ctx, folder, options, run)
}

func (active *activeRun) scanImage(ctx context.Context, executable, place, choice string, limits container.Limits, options code.Options, jsTimeout time.Duration, run *engine.Run) ([]string, error) {
	defer active.superviseJavaScript(ctx, executable, &options, jsTimeout)()
	return container.Scan(ctx, place, choice, limits, options, run)
}

// mostJavaScriptWorkers is how many processes read JavaScript. The rest of the
// work on such a file takes longer, so more of them would mostly take memory.
const mostJavaScriptWorkers = 4

// superviseJavaScript lets other processes read JavaScript, and gives what ends
// them. Each one starts when it is needed.
func (active *activeRun) superviseJavaScript(ctx context.Context, executable string, options *code.Options, jsTimeout time.Duration) func() {
	var workers []*code.JavaScriptWorker
	for range min(mostJavaScriptWorkers, runtime.GOMAXPROCS(0)) {
		workers = append(workers, code.NewJavaScriptWorker(ctx, executable, options.MaxFileBytes, options.MaxFindings))
	}
	active.workers.Store(&workers)
	// The one that was used last comes first, so that a few files start one process.
	var lock sync.Mutex
	free, room := slices.Clone(workers), make(chan struct{}, len(workers))
	take := func() *code.JavaScriptWorker {
		room <- struct{}{}
		lock.Lock()
		defer lock.Unlock()
		worker := free[len(free)-1]
		free = free[:len(free)-1]
		return worker
	}
	giveBack := func(worker *code.JavaScriptWorker) {
		lock.Lock()
		free = append(free, worker)
		lock.Unlock()
		<-room
	}
	options.JavaScriptAtOnce = true
	options.JavaScriptParser = func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
		worker := take()
		defer giveBack(worker)
		fileCtx, cancelFile := context.WithTimeout(ctx, jsTimeout)
		defer cancelFile()
		items, overflow, reason := worker.Parse(fileCtx, content, limit)
		if errors.Is(fileCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return nil, false, "JavaScript per-file time limit reached"
		}
		return items, overflow, reason
	}
	return func() {
		for _, worker := range workers {
			worker.Close()
		}
		active.workers.Store(nil)
	}
}

// compareWithBaseline marks the findings that an earlier report has, or an
// earlier version of the folder, which is then checked in the same way. A
// baseline that cannot be used gives a warning, and then every finding counts,
// as it would without one.
func compareWithBaseline(run *engine.Run, place string, stderr io.Writer, check func(folder string) (*engine.Run, error)) {
	warn := func(why string) {
		message := "The baseline " + why + ", so every finding counts."
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
	var baseline *engine.Baseline
	if info, err := os.Stat(place); err == nil && info.IsDir() {
		earlier, err := check(place)
		if err != nil {
			warn("could not be checked")
			return
		}
		baseline = engine.BaselineOf(earlier.Observations, earlier.Coverage)
	} else {
		data, err := os.ReadFile(place)
		if err != nil {
			warn("could not be read")
			return
		}
		if baseline, err = engine.ReadBaseline(data); err != nil {
			warn(err.Error())
			return
		}
	}
	known, unsure := run.CompareWith(baseline)
	total := 0
	for _, item := range run.Observations {
		if item.Kind != engine.Inventory {
			total++
		}
	}
	compared := fmt.Sprintf("Compared with a baseline: %d of %d findings were already in it.", known, total)
	if len(run.Gone) != 0 {
		compared += fmt.Sprintf(" At risk there and gone now: %d.", len(run.Gone))
	}
	run.Limitations = append(run.Limitations, compared)
	if baseline.Partial {
		message := "The check that made the baseline stopped early, so an old finding can count as new."
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
	if unsure != 0 {
		message := fmt.Sprintf("The baseline did not read the files of %d findings that count as new, so they can be old.", unsure)
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
	if known == 0 && !run.ListedOnly && !baseline.Empty() && total != 0 {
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

// given says if the person used a flag.
func given(flags *flag.FlagSet, name string) bool {
	used := false
	flags.Visit(func(one *flag.Flag) { used = used || one.Name == name })
	return used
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
