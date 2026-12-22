// SPDX-License-Identifier: Apache-2.0

// Command accuracy measures how much cryptography a tool finds in the samples
// of this folder, whose right answers are written down. See README.md.
package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	samples  = "testdata/samples"
	projects = "testdata/projects"
	results  = "results.csv"
	readme   = "README.md"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "accuracy:", err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("accuracy", flag.ContinueOnError)
	folder := flags.String("folder", "accuracy", "the folder with README.md and testdata")
	boms := flags.String("cbom", "", "measure another tool: its inventories in the format CycloneDX, separated by commas")
	list := flags.Bool("list", false, "list each place that was not right, and each false alarm")
	update := flags.Bool("update", false, "write the results of Quantum Check to results.csv and README.md")
	real := flags.String("projects", "", "measure with the open source projects in place of the samples; git gets those that are not in this folder yet")
	if err := flags.Parse(args); err != nil {
		return err
	}
	set := samples
	if *real != "" {
		set = projects
	}
	answers, err := readAnswers(os.DirFS(filepath.Join(*folder, filepath.FromSlash(set))))
	if err != nil {
		return err
	}
	var reports []report
	switch {
	case *boms != "":
		for name := range strings.SplitSeq(*boms, ",") {
			more, err := cbomFile(name, answers)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			reports = append(reports, more...)
		}
	case *real != "":
		if err := getProjects(ctx, filepath.Join(*folder, filepath.FromSlash(projects), "projects.csv"), *real, output); err != nil {
			return err
		}
		reports, err = scan(ctx, *real, answers)
	default:
		reports, err = scan(ctx, filepath.Join(*folder, filepath.FromSlash(samples)), answers)
	}
	if err != nil {
		return err
	}
	found, alarms := judge(answers, reports)
	if *real != "" {
		alarms = nil // Not every place of these projects has an answer.
	}
	if *update {
		if *real != "" || *boms != "" {
			return errors.New("-update is for Quantum Check and the samples only")
		}
		return save(*folder, found, alarms)
	}
	if *list {
		for _, one := range found {
			if one.Result != right {
				fmt.Fprintf(output, "%s:%d: %s: %s: %s", one.File, one.Line, one.Result, one.Code, words(one.Method, one.Detail))
				if one.Said != "" {
					fmt.Fprintf(output, " (the tool says %s)", one.Said)
				}
				fmt.Fprintln(output)
			}
		}
		for _, one := range alarms {
			fmt.Fprintf(output, "%s:%d: false alarm: %s\n", one.File, one.Line, words(one.Name, one.Detail))
		}
		fmt.Fprintln(output)
	}
	_, err = io.WriteString(output, tables(found, alarms, *real == ""))
	return err
}

func cbomFile(name string, answers []answer) ([]report, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readCBOM(file, answers)
}

// scan checks each folder that has answers with Quantum Check.
func scan(ctx context.Context, folder string, answers []answer) ([]report, error) {
	var parts []string
	files := map[string]string{}
	for _, one := range answers {
		part, name, _ := strings.Cut(one.File, "/")
		// A report hides the names of files that can hold secrets, such as
		// readers.pem. The user knows them, and so do we.
		files[part+"/"+engine.Locator(name, true)] = one.File
		if !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	var out []report
	for _, part := range parts {
		check := engine.NewRun("code", part, "accuracy")
		options := code.Defaults()
		options.ShowPaths, options.NoIgnoreFile, options.MaxFindings = true, true, 1_000_000
		if err := code.Scan(ctx, filepath.Join(folder, part), options, check); err != nil {
			return nil, err
		}
		for _, item := range check.Observations {
			if file := files[part+"/"+item.Locator]; file != "" {
				out = append(out, reportOf(file, item))
			}
		}
	}
	return out, nil
}

func reportOf(file string, item engine.Observation) report {
	name := item.Algorithm
	if strings.HasPrefix(name, "unknown") {
		name = "" // It saw a key, and says that it does not know which kind.
	}
	if item.Purpose == "mac" { // The method in the result is the hash.
		name = words("HMAC", name)
	}
	if item.Package != "" {
		name = item.Package
	}
	bits := ""
	if item.Bits != 0 {
		bits = strconv.Itoa(item.Bits)
	}
	return report{file, item.Line, name, words(bits, item.Parameter, item.Variant, item.Mode, item.ProtocolVersion)}
}

// getProjects gets the projects that are not there yet, each at the commit
// that was read. Nothing of them is run.
func getProjects(ctx context.Context, table, folder string, output io.Writer) error {
	file, err := os.Open(table)
	if err != nil {
		return err
	}
	defer file.Close()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		return err
	}
	for _, row := range rows[1:] {
		name, address, commit := row[0], row[1], row[2]
		target := filepath.Join(folder, name)
		if _, err := os.Stat(target); err == nil {
			continue
		}
		fmt.Fprintf(output, "Getting %s from %s\n", name, address)
		if err := os.MkdirAll(target, 0o755); err != nil {
			return err
		}
		for _, args := range [][]string{{"init", "-q"}, {"fetch", "-q", "--depth", "1", address, commit}, {"checkout", "-q", "FETCH_HEAD"}} {
			git := exec.CommandContext(ctx, "git", append([]string{"-C", target, "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.autocrlf=false"}, args...)...)
			git.Stderr = os.Stderr
			if err := git.Run(); err != nil {
				return fmt.Errorf("could not get %s; remove %s before you try again: %w", name, target, err)
			}
		}
	}
	return nil
}

const (
	begin = "<!-- The program writes the tables between these two lines. -->\n"
	end   = "<!-- End of the tables. -->\n"
)

// save writes the results of Quantum Check, so that each change of them is
// seen in a review.
func save(folder string, found []result, alarms []report) error {
	if err := os.WriteFile(filepath.Join(folder, results), resultTable(found, alarms), 0o644); err != nil {
		return err
	}
	name := filepath.Join(folder, readme)
	text, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	fresh, err := withTables(string(text), tables(found, alarms, true))
	if err != nil {
		return err
	}
	return os.WriteFile(name, []byte(fresh), 0o644)
}

func withTables(text, tables string) (string, error) {
	before, rest, first := strings.Cut(text, begin)
	_, after, second := strings.Cut(rest, end)
	if !first || !second {
		return "", errors.New("README.md has no place for the tables")
	}
	return before + begin + "\n" + tables + "\n" + end + after, nil
}

func resultTable(found []result, alarms []report) []byte {
	rows := [][]string{{"file", "line", "kind", "method", "result", "reported"}}
	for _, one := range found {
		rows = append(rows, []string{one.File, strconv.Itoa(one.Line), one.Kind, words(one.Method, one.Detail), one.Result, one.Said})
	}
	var more [][]string
	for _, one := range alarms {
		more = append(more, []string{one.File, strconv.Itoa(one.Line), "", "", "false alarm", words(one.Name, one.Detail)})
	}
	slices.SortStableFunc(more, func(a, b []string) int { return slices.Compare(a, b) })
	var out strings.Builder
	writer := csv.NewWriter(&out)
	_ = writer.WriteAll(append(rows, more...)) // A strings.Builder takes everything.
	return []byte(out.String())
}

// kindNames are the kinds in words.
var kindNames = map[string]string{"call": "Calls of a library", "step": "Later steps with an object", "setting": "Settings", "name": "Methods that are only named",
	"library": "Libraries in dependency files", "material": "Certificates and public keys"}

var folderNames = map[string]string{"c": "C and C++", "csharp": "C#", "go": "Go", "java": "Java", "javascript": "JavaScript and TypeScript", "material": "Certificates and public keys",
	"php": "PHP", "python": "Python", "rust": "Rust", "settings": "Settings and dependency files"}

type tally struct {
	all, sized, withSize, alarms int
	of                           map[string]int
}

func (t *tally) add(one result) {
	if t.of == nil {
		t.of = map[string]int{}
	}
	t.all++
	t.of[one.Result]++
	if one.Result == right && one.Method != "" && one.size() != "" {
		t.withSize++
		if one.Sized {
			t.sized++
		}
	}
}

func (t *tally) row(name string, alarms bool) string {
	size := "none"
	if t.withSize != 0 {
		size = fmt.Sprintf("%d of %d", t.sized, t.withSize)
	}
	text := fmt.Sprintf("| %s | %d | %d (%d%%) | %d | %d | %d | %s |", name, t.all, t.of[right], (t.of[right]*100+t.all/2)/max(t.all, 1), t.of[place], t.of[wrong], t.of[missed], size)
	if alarms {
		text += fmt.Sprintf(" %d |", t.alarms)
	}
	return text + "\n"
}

// tables gives the score as Markdown, by kind and by folder.
func tables(found []result, alarms []report, all bool) string {
	var out strings.Builder
	kinds, folders, total := map[string]*tally{}, map[string]*tally{}, &tally{}
	get := func(in map[string]*tally, name string) *tally {
		if in[name] == nil {
			in[name] = &tally{}
		}
		return in[name]
	}
	for _, one := range found {
		folder, _, _ := strings.Cut(one.File, "/")
		get(kinds, one.Kind).add(one)
		get(folders, folder).add(one)
		total.add(one)
	}
	for _, one := range alarms {
		folder, _, _ := strings.Cut(one.File, "/")
		get(folders, folder).alarms++
		total.alarms++
	}
	head := " | Places | Right | Place only | Wrong | Missed | Size right |"
	line := "| --- | --- | --- | --- | --- | --- | --- |"
	out.WriteString("| Kind" + head + "\n" + line + "\n")
	for _, kind := range counted {
		if kinds[kind] != nil {
			out.WriteString(kinds[kind].row(kindNames[kind], false))
		}
	}
	out.WriteString(total.row("All", false))
	out.WriteString("\n| Folder" + head)
	if all {
		out.WriteString(" False alarms |")
		line += " --- |"
	}
	out.WriteString("\n" + line + "\n")
	names := make([]string, 0, len(folders))
	for name := range folders {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		title := folderNames[name]
		if title == "" {
			title = name
		}
		out.WriteString(folders[name].row(title, all))
	}
	out.WriteString(total.row("All", all))
	return out.String()
}
