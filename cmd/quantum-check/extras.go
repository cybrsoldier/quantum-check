// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

// summaryOutput is the report for a person who does not read code, and how the
// check ends for a program.
type summaryOutput struct {
	htmlPath, picturePath string
	auditFolder           string
	noCredit              bool
	allowUnknown          bool
	badgePath             string
	since                 string
	dates, datesOn        string
	failOnDates           bool
	dateLists             []string
	day                   time.Time
}

func (o *summaryOutput) register(flags *flag.FlagSet) {
	flags.StringVar(&o.htmlPath, "html", "", "save a report to share as one new HTML file")
	flags.StringVar(&o.picturePath, "picture", "", "save a small summary as a new SVG picture")
	flags.StringVar(&o.auditFolder, "audit-pack", "", "save an audit report with its evidence in this new folder; turns on --show-paths")
	flags.BoolVar(&o.noCredit, "no-credit", false, "leave out the line about Quantum Check at the end of the HTML reports and the picture")
	flags.BoolVar(&o.allowUnknown, "allow-unknown", false, "end with code 0 and not 2 when something is unknown or could not be checked; the report still says so")
	flags.StringVar(&o.since, "since", "", "an earlier JSON report; this one then says how many of its tasks are done, and so do the web page and the badge")
	flags.StringVar(&o.dates, "dates", "", "compare the findings with the dates in official rules: nist, us, ietf, eu, uk or all, with a comma between them")
	flags.StringVar(&o.datesOn, "dates-on", "", "the day for --dates, as in 2028-01-01, to see what a later day brings; the default is today")
	flags.BoolVar(&o.failOnDates, "fail-on-dates", false, "exit 1 when a finding that counts has an official date that has passed on the day of --dates")
}

// readDates reads the options about official dates before the check starts.
// Each of the last two works without --dates, and then means every list.
func (o *summaryOutput) readDates() error {
	if o.dates == "" && o.datesOn == "" && !o.failOnDates {
		return nil
	}
	var err error
	if o.dateLists, err = report.DateLists(o.dates); err != nil {
		return err
	}
	o.day, err = report.Day(o.datesOn)
	return err
}

func (o *summaryOutput) compareDates(run *engine.Run) {
	if o.dateLists != nil {
		run.OfficialDates = report.OfficialDates(run, o.dateLists, o.day)
	}
}

// compareTasks says how many tasks of the report for --since are done. The check
// goes on without it when that file cannot be used.
func (o *summaryOutput) compareTasks(run *engine.Run, stderr io.Writer) {
	if o.since == "" {
		return
	}
	warn := func(why string) {
		message := "The report for --since " + why + ", so the progress is not shown."
		fmt.Fprintln(stderr, message)
		run.Limitations = append(run.Limitations, message)
	}
	data, err := os.ReadFile(o.since)
	if err != nil {
		warn("could not be read")
		return
	}
	earlier, err := report.ReadRun(data)
	if err != nil {
		warn(err.Error())
		return
	}
	if earlier.Mode != run.Mode {
		warn("is from another kind of check")
		return
	}
	progress := report.ProgressSince(earlier, run, "")
	run.Progress = &progress.Progress
	for _, note := range progress.Notes {
		run.Limitations = append(run.Limitations, "Compared with the report for --since: "+note)
	}
}

func (o *summaryOutput) save(run *engine.Run, publisher *cbom.Publisher) error {
	for _, file := range []struct {
		path string
		data func(*engine.Run, bool) ([]byte, error)
	}{{o.htmlPath, report.HTML}, {o.picturePath, report.Picture}, {o.badgePath, report.Badge}} {
		if file.path == "" {
			continue
		}
		data, err := file.data(run, !o.noCredit)
		if err != nil {
			return err
		}
		if err := publisher.Save(file.path, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

func (o *summaryOutput) status(run *engine.Run, failOnRisk bool) int {
	status := run.Status(failOnRisk)
	if status == 2 && !o.allowUnknown {
		return status
	}
	if failOnRisk && run.AtRisk() || o.failOnDates && run.OfficialDates != nil && run.OfficialDates.Passed != 0 {
		return 1
	}
	return 0
}

// fileList is the list of files that a check is limited to.
type fileList struct {
	path      string
	arguments bool
}

func (l *fileList) register(flags *flag.FlagSet) {
	flags.StringVar(&l.path, "only-files", "", "check only the files in this list, one path on each line or NUL separated; - reads the list from standard input")
	flags.BoolVar(&l.arguments, "files-as-arguments", false, "check only the files named after the flags, in the folder you are in")
}

func (l *fileList) read(flags *flag.FlagSet, options *code.Options, input io.Reader) error {
	switch {
	case l.arguments && l.path != "":
		return errors.New("use --only-files or --files-as-arguments, not both")
	case l.arguments:
		options.OnlyFiles = append([]string{}, flags.Args()...)
	case l.path != "":
		var data []byte
		var err error
		if l.path == "-" {
			data, err = io.ReadAll(input)
		} else {
			data, err = os.ReadFile(l.path)
		}
		if err != nil {
			return errors.New("the list of files for --only-files could not be read")
		}
		options.OnlyFiles = code.FileList(string(engine.UTF8(data)))
	}
	return nil
}

// compareFiles prints what changed between two reports or inventories.
func compareFiles(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "text", "result format: text or json")
	tasks := flags.Bool("tasks", false, "say what became of each task that quantum-check plan makes from the old report")
	failOnNewRisk := flags.Bool("fail-on-new-risk", false, "exit 1 when the new file has something at risk that the old one has not")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: quantum-check diff [flags] <old> <new>\nCompare two JSON reports or two CycloneDX inventories, such as from last month and from today.")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check diff --help")
	}
	if flags.NArg() != 2 {
		return commandError(stderr, 3, "provide the old and the new file after the command flags")
	}
	if *format != "text" && *format != "json" {
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	var sides [2]*compare.Side
	var plan *report.Plan
	for i, name := range []string{"old", "new"} {
		data, err := os.ReadFile(flags.Arg(i))
		if err != nil {
			return commandError(stderr, 4, "the "+name+" file could not be read")
		}
		if sides[i], err = compare.Read(data); err != nil {
			return commandError(stderr, 4, "the "+name+" file "+err.Error())
		}
		if *tasks && i == 0 {
			if plan, err = report.ReadPlan(data, ""); err != nil {
				return commandError(stderr, 4, "with --tasks, the old file "+err.Error())
			}
		}
	}
	result := compare.Compare(sides[0], sides[1])
	var outcomes []report.TaskOutcome
	if plan != nil {
		outcomes = plan.Outcomes(result)
	}
	if *format == "json" {
		err = writeJSON(stdout, struct {
			*compare.Result
			Tasks []report.TaskOutcome `json:"tasks,omitempty"`
		}{result, outcomes})
	} else if err = result.Write(stdout); err == nil && plan != nil {
		_, err = io.WriteString(stdout, report.WriteOutcomes(outcomes))
	}
	if err != nil {
		return commandError(stderr, 4, "report write failed")
	}
	if *failOnNewRisk && result.NewRisks != 0 {
		return 1
	}
	return 0
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// makePlan turns a saved report into a list of tasks.
func makePlan(args []string, stdout, stderr io.Writer, publisher *cbom.Publisher) int {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "markdown", "result format: markdown or json")
	since := flags.String("since", "", "an earlier JSON report of the same place; the plan then says how many of its tasks are done")
	most := flags.Int("max-places", report.PlanPlaces, "places that the Markdown form shows for one task; 0 shows all")
	save := flags.String("save", "", "save the plan as a new file, and print nothing")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: quantum-check plan [flags] <report>\nTurn a saved JSON report into a short list of tasks, each with its places, the guide for the change and what to look for in the comparison afterwards. It reads only that file.")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check plan --help")
	}
	if flags.NArg() != 1 {
		return commandError(stderr, 3, "provide one report after the command flags, such as one from quantum-check code --show-paths --format json")
	}
	if *format != "markdown" && *format != "json" {
		return commandError(stderr, 3, "choose --format markdown or --format json")
	}
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		return commandError(stderr, 4, "the report could not be read")
	}
	plan, err := report.ReadPlan(data, report.PlanFile(flags.Arg(0)))
	if err != nil {
		return commandError(stderr, 4, "the file "+err.Error())
	}
	if *since != "" {
		earlier, err := os.ReadFile(*since)
		if err != nil {
			return commandError(stderr, 4, "the earlier report could not be read")
		}
		if err := plan.Since(data, earlier, report.PlanFile(*since)); err != nil {
			return commandError(stderr, 4, "the earlier report "+err.Error())
		}
	}
	var text bytes.Buffer
	if *format == "json" {
		err = writeJSON(&text, plan)
	} else {
		text.Write(plan.Markdown(*most))
	}
	if err == nil && *save != "" {
		if err := publisher.Save(*save, &text); err != nil {
			return commandError(stderr, 4, err.Error())
		}
		return 0
	}
	if err == nil {
		_, err = text.WriteTo(stdout)
	}
	if err != nil {
		return commandError(stderr, 4, "the plan could not be written")
	}
	return 0
}
