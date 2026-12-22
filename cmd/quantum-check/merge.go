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
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/suppliers"
)

// A listFile is a list to join, with the name that the person gave it.
type listFile struct {
	name, path string
	found      bool // In a folder, where other JSON files can be too.
}

// otherList knows lists in another form than JSON by their names.
var otherList = regexp.MustCompile(`(?i)\.(?:spdx|rdf|cdx)$|(?:bom|cdx|spdx|cyclonedx).*\.(?:xml|ya?ml|tag|tv|protobuf)$`)

// listFiles reads the arguments of merge: a file, a folder of files, or either
// with a name for it, as in "Example Ltd=lists/example.json".
func listFiles(arguments []string) (files []listFile, notes []string) {
	for _, argument := range arguments {
		name, path := "", argument
		if _, err := os.Stat(path); err != nil {
			if before, after, found := strings.Cut(argument, "="); found && before != "" {
				name, path = strings.TrimSpace(before), after
			}
		}
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			files = append(files, listFile{name: name, path: path})
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			notes = append(notes, suppliers.Plain("The folder "+filepath.Base(path)+" could not be read."))
			continue
		}
		before := len(files)
		for _, entry := range entries {
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
				if !entry.IsDir() && otherList.MatchString(entry.Name()) {
					notes = append(notes, suppliers.Plain(entry.Name()+" is not in the result. Lists are read in JSON only, and most tools can save them that way too."))
				}
				continue
			}
			one := listFile{path: filepath.Join(path, entry.Name()), found: true}
			if name != "" {
				one.name = name + " " + listName(entry.Name())
			}
			files = append(files, one)
		}
		if len(files) == before {
			notes = append(notes, suppliers.Plain("The folder "+filepath.Base(path)+" has no JSON file."))
		}
	}
	return files, notes
}

// listName is the name of a file without the endings that such lists have.
func listName(path string) string {
	name := filepath.Base(path)
	for {
		end := filepath.Ext(name)
		if !slices.Contains([]string{".json", ".cdx", ".spdx", ".cbom", ".sbom", ".bom"}, strings.ToLower(end)) || end == name {
			return name
		}
		name = strings.TrimSuffix(name, end)
	}
}

// mergeLists joins the lists of several suppliers into one.
func mergeLists(args []string, stdout, stderr io.Writer, publisher *cbom.Publisher) int {
	flags := flag.NewFlagSet("merge", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "text", "result format: text or json")
	htmlPath := flags.String("html", "", "save a report to share as one new HTML file")
	cbomPath := flags.String("cbom", "", "save all entries of all lists as one new CycloneDX file")
	csvPath := flags.String("csv", "", "save a table for a spreadsheet as a new CSV file")
	noCredit := flags.Bool("no-credit", false, "leave out the line about Quantum Check at the end of the HTML report")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: quantum-check merge [flags] <list or folder of lists> ...\n"+
			"Join the lists of your suppliers and your own reports into one: JSON reports of this tool, and CycloneDX and SPDX lists in JSON from any tool.\n"+
			"The name of a file is the name of its supplier. Give another one with \"Example Ltd=list.json\".")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check merge --help")
	}
	if flags.NArg() == 0 {
		return commandError(stderr, 3, "provide the lists, or a folder with them, after the command flags")
	}
	if *format != "text" && *format != "json" {
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	files, notes := listFiles(flags.Args())
	missing := len(notes) != 0
	note := func(text string) { notes = append(notes, suppliers.Plain(text)) }
	var sources []*suppliers.Source
	for _, file := range files {
		data, err := os.ReadFile(file.path)
		if err != nil {
			note(filepath.Base(file.path) + " could not be read, so it is not in the result.")
			missing = true
			continue
		}
		name := file.name
		if name == "" {
			name = listName(file.path)
		}
		source, err := suppliers.Read(name, data)
		if err != nil {
			note(filepath.Base(file.path) + " is not in the result. It " + err.Error() + ".")
			missing = missing || !file.found || !errors.Is(err, suppliers.ErrFormat)
			continue
		}
		sources = append(sources, source)
	}
	if len(sources) == 0 {
		for _, note := range notes {
			fmt.Fprintln(stderr, note)
		}
		return commandError(stderr, 4, "there is no list to join")
	}
	joined := suppliers.Join(sources, time.Now())
	joined.Notes = notes
	if *cbomPath != "" {
		data, problems, err := joined.CBOM(version)
		if err == nil {
			err = publisher.Save(*cbomPath, bytes.NewReader(data))
		}
		if err != nil {
			return commandError(stderr, 4, "the joined CycloneDX file could not be saved; choose a new file name in a folder that you can write to")
		}
		joined.Notes = append(joined.Notes, problems...)
	}
	for _, file := range []struct {
		path string
		data func() ([]byte, error)
	}{{*csvPath, joined.CSV}, {*htmlPath, func() ([]byte, error) { return joined.HTML(version, !*noCredit) }}} {
		if file.path == "" {
			continue
		}
		data, err := file.data()
		if err == nil {
			err = publisher.Save(file.path, bytes.NewReader(data))
		}
		if err != nil {
			return commandError(stderr, 4, filepath.Base(file.path)+" could not be saved; choose a new file name in a folder that you can write to")
		}
	}
	if *format == "json" {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(joined)
	} else {
		err = joined.Write(stdout)
	}
	if err != nil {
		return commandError(stderr, 4, "report write failed")
	}
	if missing {
		return 2 // As in a check: something could not be read.
	}
	return 0
}
