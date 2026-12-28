// SPDX-License-Identifier: Apache-2.0

// Command accuracy measures how much cryptography a tool finds in the samples
// of this folder, whose right answers are written down. See README.md.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	samples  = "testdata/samples"
	cloud    = "testdata/cloud"
	helpers  = "testdata/helpers"
	projects = "testdata/projects"
	results  = "results.csv"
	clouds   = "cloud.csv"
	called   = "helpers.csv"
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
	keys := flags.Bool("cloud", false, "measure with the samples for keys in cloud services in place of the others")
	calls := flags.Bool("helpers", false, "measure with the samples that call cryptography through functions of their own in place of the others")
	update := flags.Bool("update", false, "write the results of Quantum Check to results.csv, cloud.csv, helpers.csv and README.md")
	real := flags.String("projects", "", "measure with the open source projects in place of the samples; git gets those that are not in this folder yet")
	if err := flags.Parse(args); err != nil {
		return err
	}
	set := samples
	switch {
	case *real != "" && *keys, *real != "" && *calls, *keys && *calls:
		return errors.New("choose one of -cloud, -helpers and -projects")
	case *real != "":
		set = projects
	case *keys:
		set = cloud
	case *calls:
		set = helpers
	}
	answers, err := readAnswers(os.DirFS(filepath.Join(*folder, filepath.FromSlash(set))))
	if err != nil {
		return err
	}
	files := filepath.Join(*folder, filepath.FromSlash(set))
	if *real != "" {
		if err := getProjects(ctx, filepath.Join(*folder, filepath.FromSlash(projects)), *real, output); err != nil {
			return err
		}
		files = *real
	}
	var reports []report
	switch {
	case *boms != "":
		for name := range strings.SplitSeq(*boms, ",") {
			more, lost, err := cbomFile(name, answers)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if lost != (left{}) {
				fmt.Fprintf(output, "%s: %d entries do not say where they were seen, %d places are in no file that has answers, and %d places have a file and no line.\n\n", name, lost.noPlace, lost.noFile, lost.noLine)
			}
			reports = append(reports, more...)
		}
	default:
		reports, _, err = scan(ctx, files, answers)
	}
	if err != nil {
		return err
	}
	found, mistakes, err := score(files, answers, reports)
	if err != nil {
		return err
	}
	if *real != "" { // Not every place of these projects has an answer.
		mistakes = nil
	}
	if *update {
		if *real != "" || *boms != "" {
			return errors.New("-update is for Quantum Check and the samples only")
		}
		return save(ctx, *folder)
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
		for _, one := range mistakes {
			fmt.Fprintf(output, "%s:%d: %s: %s\n", one.File, one.Line, one.Kind, words(one.Name, one.Detail))
		}
		fmt.Fprintln(output)
	}
	_, err = io.WriteString(output, tables(found, mistakes, *real == ""))
	return err
}

// score reads which lines are imports, and compares.
func score(folder string, answers []answer, reports []report) ([]result, []mistake, error) {
	neutral, err := importLines(os.DirFS(folder), answers)
	if err != nil {
		return nil, nil, err
	}
	found, mistakes := judge(answers, reports, neutral)
	return found, mistakes, nil
}

func cbomFile(name string, answers []answer) ([]report, left, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, left{}, err
	}
	defer file.Close()
	return readCBOM(file, answers)
}

// scan checks each folder that has answers with Quantum Check. It also gives
// the inventories of the same checks, for each folder.
func scan(ctx context.Context, folder string, answers []answer) ([]report, map[string][]byte, error) {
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
	boms := map[string][]byte{}
	for _, part := range parts {
		check := engine.NewRun("code", part, "accuracy")
		options := code.Defaults()
		options.ShowPaths, options.NoIgnoreFile, options.MaxFindings = true, true, 1_000_000
		if err := code.Scan(ctx, filepath.Join(folder, part), options, check); err != nil {
			return nil, nil, err
		}
		data, err := cbom.Build(check)
		if err != nil {
			return nil, nil, err
		}
		boms[part] = data
		for _, item := range check.Observations {
			if file := files[part+"/"+item.Locator]; file != "" {
				one := reportOf(file, item)
				var callers []string
				for _, call := range item.Callers {
					callers = append(callers, fmt.Sprintf("%s/%s:%d", part, call.Locator, call.Line))
				}
				one.Callers = strings.Join(callers, " ")
				out = append(out, one)
			}
		}
	}
	return out, boms, nil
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
	return report{File: file, Line: item.Line, Name: name, Detail: words(bits, item.Parameter, item.Variant, item.Mode, item.ProtocolVersion)}
}

// getProjects gets the projects that are not there yet, each at the commit
// that was read. Nothing of them is run.
func getProjects(ctx context.Context, table, folder string, output io.Writer) error {
	file, err := os.Open(filepath.Join(table, "projects.csv"))
	if err != nil {
		return err
	}
	defer file.Close()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		return err
	}
	git := func(target string, args ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, "git", append([]string{"-C", target, "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.autocrlf=false"}, args...)...)
		command.Env = append(os.Environ(), "GIT_LFS_SKIP_SMUDGE=1")
		command.Stderr = os.Stderr
		return command.Output()
	}
	for _, row := range rows[1:] {
		name, address, commit := row[0], row[1], row[2]
		if _, err := os.Stat(filepath.Join(table, name, "answers.csv")); err != nil {
			continue // The reader found no call in the files of this one.
		}
		target := filepath.Join(folder, name)
		if _, err := os.Stat(target); err == nil {
			if _, err := os.Stat(filepath.Join(target, ".git")); err != nil {
				return fmt.Errorf("%s is no copy of %s; remove it and try again", target, address)
			}
			if now, err := git(target, "rev-parse", "HEAD"); err != nil || strings.TrimSpace(string(now)) != commit {
				fmt.Fprintf(output, "Warning: %s is not at the commit that was read, %s. The result can be another one.\n", target, commit)
			}
			continue
		}
		fmt.Fprintf(output, "Getting %s from %s\n", name, address)
		half := target + ".part"
		if err := os.MkdirAll(half, 0o755); err != nil {
			return err
		}
		for _, args := range [][]string{{"init", "-q"}, {"fetch", "-q", "--depth", "1", address, commit}, {"checkout", "-q", "-f", "FETCH_HEAD"}} {
			if _, err := git(half, args...); err != nil {
				return fmt.Errorf("could not get %s: %w", name, err)
			}
		}
		if err := os.Rename(half, target); err != nil {
			return err
		}
	}
	return nil
}

const (
	begin = "<!-- The program writes the tables between these two lines. -->\n"
	end   = "<!-- End of the tables. -->\n"
)

// save writes the results of Quantum Check with each set of samples, so that
// each change of them is seen in a review.
func save(ctx context.Context, folder string) error {
	text := ""
	for _, one := range []struct{ set, table string }{{cloud, clouds}, {helpers, called}, {samples, results}} {
		table, tables, err := written(ctx, folder, one.set)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(folder, one.table), table, 0o644); err != nil {
			return err
		}
		text = tables // README.md has those of the samples.
	}
	name := filepath.Join(folder, readme)
	old, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	fresh, err := withTables(string(old), text)
	if err != nil {
		return err
	}
	return os.WriteFile(name, []byte(fresh), 0o644)
}

// written gives the results of Quantum Check with a set of samples, for its
// table and README.md.
func written(ctx context.Context, folder, set string) ([]byte, string, error) {
	files := filepath.Join(folder, filepath.FromSlash(set))
	answers, err := readAnswers(os.DirFS(files))
	if err != nil {
		return nil, "", err
	}
	reports, boms, err := scan(ctx, files, answers)
	if err != nil {
		return nil, "", err
	}
	found, mistakes, err := score(files, answers, reports)
	if err != nil {
		return nil, "", err
	}
	var listed []report
	for part, data := range boms {
		more, _, err := readCBOM(bytes.NewReader(data), in(answers, part))
		if err != nil {
			return nil, "", err
		}
		listed = append(listed, more...)
	}
	other, wrong, err := score(files, answers, listed)
	if err != nil {
		return nil, "", err
	}
	text := tables(found, mistakes, true) + "\nThis is what the inventory of Quantum Check has (`--cbom`). Compare other tools with these lines, because they are measured the same way:\n\n" + kindTable(other, wrong, true)
	return resultTable(found, mistakes), text, nil
}

func in(answers []answer, part string) []answer {
	return slices.DeleteFunc(slices.Clone(answers), func(one answer) bool { return !strings.HasPrefix(one.File, part+"/") })
}

func withTables(text, tables string) (string, error) {
	before, rest, first := strings.Cut(text, begin)
	_, after, second := strings.Cut(rest, end)
	if !first || !second {
		return "", errors.New("README.md has no place for the tables")
	}
	return before + begin + "\n" + tables + "\n" + end + after, nil
}

func resultTable(found []result, mistakes []mistake) []byte {
	rows := [][]string{{"file", "line", "kind", "method", "result", "reported"}}
	withCallers := slices.ContainsFunc(found, func(one result) bool { return one.Callers != "" })
	if withCallers {
		rows[0] = append(rows[0], "callers")
	}
	for _, one := range found {
		row := []string{one.File, strconv.Itoa(one.Line), one.Kind, words(one.Method, one.Detail), one.Result, one.Said}
		if withCallers {
			row = append(row, one.callers())
		}
		rows = append(rows, row)
	}
	for _, one := range mistakes {
		row := []string{one.File, strconv.Itoa(one.Line), "", "", one.Kind, words(one.Name, one.Detail)}
		if withCallers {
			row = append(row, "")
		}
		rows = append(rows, row)
	}
	var out strings.Builder
	writer := csv.NewWriter(&out)
	_ = writer.WriteAll(rows) // A strings.Builder takes everything.
	return []byte(out.String())
}

// kindNames are the kinds in words.
var kindNames = map[string]string{"call": "Calls of a library", "step": "Later steps with an object", "setting": "Settings", "name": "Methods that are only named",
	"library": "Libraries in dependency files", "material": "Certificates and public keys"}

var folderNames = map[string]string{"c": "C and C++", "csharp": "C#", "go": "Go", "java": "Java", "javascript": "JavaScript and TypeScript", "mixed": "Several languages", "material": "Certificates and public keys",
	"kotlin": "Kotlin", "php": "PHP", "python": "Python", "ruby": "Ruby", "rust": "Rust", "settings": "Settings and dependency files", "swift": "Swift"}

type tally struct {
	all, sized, withSize, right, place, missed, wrong, alarms int
}

func (t *tally) add(one result) {
	t.all++
	switch one.Result {
	case right:
		t.right++
		if len(one.size()) != 0 {
			t.withSize++
			if one.Sized {
				t.sized++
			}
		}
	case place:
		t.place++
	default:
		t.missed++
	}
}

func (t *tally) row(name string, mistakes bool) string {
	size := "none"
	if t.withSize != 0 {
		size = fmt.Sprintf("%d of %d", t.sized, t.withSize)
	}
	text := fmt.Sprintf("| %s | %d | %d (%d%%) | %d | %d | %s |", name, t.all, t.right, (t.right*100+t.all/2)/max(t.all, 1), t.place, t.missed, size)
	if mistakes {
		text += fmt.Sprintf(" %d | %d |", t.wrong, t.alarms)
	}
	return text + "\n"
}

func head(first string, mistakes bool) string {
	text, line := "| "+first+" | Places | Right | Place only | Missed | Size right |", "| --- | --- | --- | --- | --- | --- |"
	if mistakes {
		text, line = text+" Wrong names | False alarms |", line+" --- | --- |"
	}
	return text + "\n" + line + "\n"
}

func group(found []result, name func(result) string) (map[string]*tally, *tally) {
	groups, total := map[string]*tally{}, &tally{}
	for _, one := range found {
		if groups[name(one)] == nil {
			groups[name(one)] = &tally{}
		}
		groups[name(one)].add(one)
		total.add(one)
	}
	return groups, total
}

func (t *tally) mistake(one mistake) {
	if one.Kind == wrongName {
		t.wrong++
	} else {
		t.alarms++
	}
}

func folderOf(file string) string {
	folder, _, _ := strings.Cut(file, "/")
	return folder
}

// kindTable gives the score for each kind of place as Markdown. A mistake has
// no kind, so only the last line has their number.
func kindTable(found []result, mistakes []mistake, all bool) string {
	var out strings.Builder
	out.WriteString(head("Kind", false))
	kinds, total := group(found, func(one result) string { return one.Kind })
	for _, kind := range counted {
		if kinds[kind] != nil {
			out.WriteString(kinds[kind].row(kindNames[kind], false))
		}
	}
	for _, one := range mistakes {
		total.mistake(one)
	}
	out.WriteString(total.row("All", false))
	if all {
		fmt.Fprintf(&out, "\nWrong names: %d. False alarms: %d.\n", total.wrong, total.alarms)
	}
	callers := map[string]int{}
	for _, one := range found {
		if result := one.callers(); result != "" {
			callers[result]++
		}
	}
	if sum := callers[allCallers] + callers[someCallers] + callers[noCallers]; sum != 0 {
		fmt.Fprintf(&out, "\nOf the right places, %d have callers in the answers. All of these and no others are listed for %d places, some for %d and none for %d.\n", sum, callers[allCallers], callers[someCallers], callers[noCallers])
	}
	return out.String()
}

// tables gives the score as Markdown, by kind and by folder.
func tables(found []result, mistakes []mistake, all bool) string {
	var out strings.Builder
	out.WriteString(kindTable(found, mistakes, all) + "\n" + head("Folder", all))
	folders, total := group(found, func(one result) string { return folderOf(one.File) })
	for _, one := range mistakes {
		total.mistake(one)
		if folder := folders[folderOf(one.File)]; folder != nil {
			folder.mistake(one)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(folders)) {
		out.WriteString(folders[name].row(cmp.Or(folderNames[name], name), all))
	}
	out.WriteString(total.row("All", all))
	return out.String()
}
