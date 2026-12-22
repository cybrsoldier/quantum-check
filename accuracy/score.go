// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// An answer is one line of a file that has to do with cryptography, or that
// only looks like it.
type answer struct {
	File                             string
	Line                             int
	Kind, Code, Method, Detail, Note string
}

// These kinds are counted. The others are trap, which has nothing to find, and
// outside, such as random numbers, where a report is neither right nor wrong.
var counted = []string{"call", "step", "setting", "name", "library", "material"}

const (
	trap    = "trap"
	outside = "outside"
)

// A report is what a tool says about one line. Line is 0 when it names only
// the file.
type report struct {
	File   string
	Line   int
	Name   string // Empty when the tool says that a person has to look there.
	Detail string // Size, curve, version and mode.
}

// open says if the tool names no method. The name of a protocol, such as SSH,
// does not say how a key or a signature is made.
func (r report) open() bool {
	return !slices.ContainsFunc(spelling, func(one form) bool {
		return !slices.Contains([]string{"TLS", "SSH", "PGP", "JWT"}, one.method) && says(r.Name, one.method)
	}) && (r.Name == "" || slices.ContainsFunc(spelling, func(one form) bool { return says(r.Name, one.method) }))
}

// These are the results of an answer.
const (
	right  = "right"  // The place and its method. When the code does not show the method: the place, and no method.
	place  = "place"  // The place, without the method that the code shows.
	wrong  = "wrong"  // The place, with a method that is not there.
	missed = "missed" // Nothing.
)

type result struct {
	answer
	Result string
	Said   string
	Sized  bool // The size, curve or version is right too.
}

// near is how many lines a report may be away from the line of an answer when
// it has the right method. Tools differ in the line that they give for a call
// over several lines.
const near = 2

var sizes = regexp.MustCompile(`(?i)^([0-9][0-9.]*|p-[0-9]+|secp\w+|brainpool\w+|sha2-\w+|shake-\w+)$`)

// size is the size, curve or version of the method. The other details, such
// as the hash of a signature, are there for the reader.
func (a answer) size() string {
	for detail := range strings.SplitSeq(a.Detail, ";") {
		detail = strings.TrimSpace(detail)
		if sizes.MatchString(detail) {
			return detail
		}
		if number := regexp.MustCompile(`[0-9]{3}$`).FindString(detail); number != "" && a.Method != "" && strings.HasPrefix(a.Method, "SHA-") {
			return number
		}
	}
	return ""
}

// judge compares the reports of a tool with the answers. It also gives the
// false alarms: the reports for places where there is nothing.
func judge(answers []answer, reports []report) ([]result, []report) {
	type spot struct {
		file string
		line int
	}
	at := map[spot][]int{}
	files := map[string][]int{}
	for number, one := range answers {
		at[spot{one.File, one.Line}] = append(at[spot{one.File, one.Line}], number)
		files[one.File] = append(files[one.File], number)
	}
	said := make([][]report, len(answers))
	var alarms []report
	for _, one := range reports {
		rows := at[spot{one.File, one.Line}]
		if one.Line == 0 {
			rows = inFile(one, answers, files[one.File])
		}
		for away := 1; away <= near && len(rows) == 0 && one.Line != 0; away++ {
			for _, line := range []int{one.Line - away, one.Line + away} {
				for _, number := range at[spot{one.File, line}] {
					if answers[number].Method != "" && says(one.Name, answers[number].Method) {
						rows = append(rows, number)
					}
				}
			}
		}
		real := false
		for _, number := range rows {
			if answers[number].Kind != trap {
				real = true
				said[number] = append(said[number], one)
			}
		}
		if !real {
			alarms = append(alarms, one)
		}
	}

	var results []result
	for number, one := range answers {
		if !slices.Contains(counted, one.Kind) {
			continue
		}
		out := result{answer: one, Result: missed}
		var names []string
		for _, report := range said[number] {
			names = append(names, cmp.Or(strings.TrimSpace(report.Name+" "+report.Detail), "?"))
			value := missed
			switch {
			case one.Kind == "library", one.Method != "" && says(report.Name, one.Method), one.Method == "" && report.open():
				value = right
				out.Sized = out.Sized || one.size() != "" && saysDetail(report.Name+" "+report.Detail, one.size())
			case report.open():
				value = place
			case !belongs(report, answers, at[spot{one.File, one.Line}]):
				value = wrong
			}
			if rank(value) > rank(out.Result) {
				out.Result = value
			}
		}
		slices.Sort(names)
		out.Said = strings.Join(slices.Compact(names), "; ")
		results = append(results, out)
	}
	return results, alarms
}

// inFile finds the answers for a report that names a file and no line, as many
// tools do for certificates and libraries.
func inFile(one report, answers []answer, rows []int) []int {
	var method, sized, certificates, libraries []int
	name := one.Name[strings.LastIndex(one.Name, ":")+1:] // Of "group:artifact" the file has two lines.
	for _, number := range rows {
		row := answers[number]
		switch {
		case row.Kind == "material":
			certificates = append(certificates, number)
			if row.Method != "" && says(one.Name, row.Method) {
				method = append(method, number)
				if saysDetail(one.Name+" "+one.Detail, row.size()) {
					sized = append(sized, number)
				}
			}
		case plain(name) != "" && strings.Contains(plain(row.Code), plain(name)):
			libraries = append(libraries, number)
		}
	}
	switch {
	case len(sized) != 0: // One file can hold a chain of certificates.
		return sized
	case len(method) != 0:
		return method
	case len(certificates) != 0:
		return certificates
	}
	return libraries
}

// belongs says if a report is about another answer on the same line, or about
// the hash of a signature.
func belongs(report report, answers []answer, rows []int) bool {
	return slices.ContainsFunc(rows, func(number int) bool {
		one := answers[number]
		if one.Method != "" && says(report.Name, one.Method) {
			return true
		}
		return slices.ContainsFunc(spelling, func(other form) bool {
			return says(one.Detail+" "+one.Note, other.method) && says(report.Name, other.method)
		})
	})
}

func rank(value string) int { return slices.Index([]string{missed, wrong, place, right}, value) }

// readAnswers reads the answers of every folder, and puts the name of the
// folder before each file.
func readAnswers(files fs.FS) ([]answer, error) {
	tables, err := fs.Glob(files, "*/answers.csv")
	if err != nil || len(tables) == 0 {
		return nil, errors.Join(err, errors.New("there are no answers"))
	}
	var out []answer
	for _, table := range tables {
		file, err := files.Open(table)
		if err != nil {
			return nil, err
		}
		rows, err := parseAnswers(file)
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table, err)
		}
		for _, row := range rows {
			row.File = path.Join(path.Dir(table), row.File)
			out = append(out, row)
		}
	}
	return out, nil
}

var columns = []string{"file", "line", "kind", "code", "method", "detail", "note"}

func parseAnswers(input io.Reader) ([]answer, error) {
	rows, err := csv.NewReader(input).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 || !slices.Equal(rows[0], columns) {
		return nil, fmt.Errorf("the first line has to be %s", strings.Join(columns, ","))
	}
	var out []answer
	for _, row := range rows[1:] {
		line, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, err
		}
		out = append(out, answer{row[0], line, row[2], row[3], row[4], row[5], row[6]})
	}
	return out, nil
}

// readCBOM reads what another tool found, from an inventory in the format
// CycloneDX that says where each entry was seen.
func readCBOM(input io.Reader, answers []answer) ([]report, error) {
	type component struct {
		Name     string `json:"name"`
		Evidence struct {
			Occurrences []struct {
				Location string `json:"location"`
				Line     int    `json:"line"`
			} `json:"occurrences"`
		} `json:"evidence"`
		Crypto struct {
			Algorithm struct {
				Parameter string `json:"parameterSetIdentifier"`
				Curve     string `json:"curve"`
				Elliptic  string `json:"ellipticCurve"`
				Mode      string `json:"mode"`
			} `json:"algorithmProperties"`
			Material struct {
				Size int `json:"size"`
			} `json:"relatedCryptoMaterialProperties"`
			Protocol struct {
				Type    string `json:"type"`
				Version string `json:"version"`
			} `json:"protocolProperties"`
		} `json:"cryptoProperties"`
	}
	var list struct {
		Format     string      `json:"bomFormat"`
		Components []component `json:"components"`
	}
	if err := json.NewDecoder(input).Decode(&list); err != nil {
		return nil, err
	}
	if list.Format != "CycloneDX" {
		return nil, errors.New("this is no CycloneDX file")
	}
	var files []string
	for _, one := range answers {
		files = append(files, one.File)
	}
	slices.Sort(files)
	files = slices.Compact(files)
	var out []report
	for _, part := range list.Components {
		crypto := part.Crypto
		details := []string{crypto.Algorithm.Parameter, crypto.Algorithm.Curve, crypto.Algorithm.Elliptic, crypto.Algorithm.Mode, crypto.Protocol.Type, crypto.Protocol.Version}
		if crypto.Material.Size != 0 {
			details = append(details, strconv.Itoa(crypto.Material.Size))
		}
		for _, seen := range part.Evidence.Occurrences {
			if file := sampleFile(files, seen.Location); file != "" {
				out = append(out, report{file, seen.Line, part.Name, words(details...)})
			}
		}
	}
	return out, nil
}

// sampleFile finds the file that a tool means. It can write the whole path or
// only the end of it, as long as one file alone fits.
func sampleFile(files []string, location string) string {
	location = path.Clean(strings.ReplaceAll(location, `\`, "/"))
	found := ""
	for _, file := range files {
		if location == file || strings.HasSuffix(location, "/"+file) {
			return file
		}
		if strings.HasSuffix(file, "/"+location) {
			if found != "" {
				return ""
			}
			found = file
		}
	}
	return found
}

func words(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return part == "" }), " ")
}
