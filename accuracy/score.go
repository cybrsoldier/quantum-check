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

	"github.com/cybrsoldier/quantum-check/methods"
)

// An answer is one line of a file that has to do with cryptography, or that
// only looks like it.
type answer struct {
	File                             string
	Line                             int
	Kind, Code, Method, Detail, Note string
	Callers                          string // The calls of the function around it, as path:line, with spaces between them.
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

	Callers string // As in an answer, when the tool lists them.
}

// These are the results of an answer.
const (
	right  = "right"  // The place and its method. When the code does not show the method: the place, and no method.
	place  = "place"  // The place, with no method, only its family, or a wrong one.
	missed = "missed" // Nothing.
)

type result struct {
	answer
	Result string
	Said   string
	Sized  bool   // The size, curve or version is right too.
	Called string // The callers that the tool lists.
}

// These are the results for the callers of an answer.
const (
	allCallers  = "all"
	someCallers = "some"
	noCallers   = "none"
)

// callers compares the callers that a tool lists with those of the answer.
func (r result) callers() string {
	want, got := strings.Fields(r.Callers), strings.Fields(r.Called)
	slices.Sort(want)
	switch {
	case len(want) == 0 || r.Result != right:
		return ""
	case slices.Equal(want, got):
		return allCallers
	case slices.ContainsFunc(got, func(one string) bool { return slices.Contains(want, one) }):
		return someCallers
	}
	return noCallers
}

// A mistake is a report that says something that is not so.
type mistake struct {
	report
	Kind string
}

const (
	wrongName  = "wrong name"  // There is cryptography on this line, and not this method.
	falseAlarm = "false alarm" // There is nothing on this line.
)

// near is how many lines a report may be away from the line of an answer when
// it has the right method. Tools differ in the line that they give for a call
// over several lines.
const near = 2

// Of these methods, the detail has a size, curve or version. Of the others,
// such as PBKDF2, a number only says how long the result is.
var withSize = []string{"RSA", "ECC", "DSA", "DH", "AES", "SHA-2", "SHA-3", "ML-KEM", "ML-DSA", "SLH-DSA", "TLS"}

var sizes = regexp.MustCompile(`(?i)^([0-9][0-9.]*|p-[0-9]+|secp\w+|brainpool\w+|sha2-\w+|shake-\w+)$`)

// size gives the sizes, curves and versions of the method. The other details,
// such as the hash of a signature, are there for the reader.
func (a answer) size() []string {
	if !slices.Contains(withSize, a.Method) {
		return nil
	}
	var out []string
	for detail := range strings.SplitSeq(a.Detail, ";") {
		detail = strings.TrimSpace(detail)
		if strings.HasPrefix(a.Method, "SHA-") {
			detail = detail[strings.LastIndex(detail, "-")+1:]
		}
		if sizes.MatchString(detail) {
			out = append(out, detail)
		}
	}
	return out
}

func (a answer) sizedBy(text string) bool {
	return len(a.size()) != 0 && !slices.ContainsFunc(a.size(), func(size string) bool { return !methods.SaysSize(text, a.Method, size) })
}

type spot struct {
	file string
	line int
}

// judge compares the reports of a tool with the answers. One report counts for
// one answer, or for one of each method that it names. The lines in neutral
// belong to no answer, and a report there is no mistake.
func judge(answers []answer, reports []report, neutral map[spot]bool) ([]result, []mistake) {
	at := map[spot][]int{}
	files := map[string][]int{}
	for number, one := range answers {
		at[spot{one.File, one.Line}] = append(at[spot{one.File, one.Line}], number)
		files[one.File] = append(files[one.File], number)
	}
	results := make([]result, len(answers))
	for number, one := range answers {
		results[number] = result{answer: one, Result: missed}
	}
	details := make([]string, len(answers))
	give := func(number int, one report, value string) {
		row := &results[number]
		if value == right {
			details[number] = words(details[number], one.Name, one.Detail)
			called := append(strings.Fields(row.Called), strings.Fields(one.Callers)...)
			slices.Sort(called)
			row.Called = strings.Join(slices.Compact(called), " ")
			row.Sized = row.sizedBy(details[number])
		}
		if row.Result != right {
			row.Result = value
		}
		said := cmp.Or(words(one.Name, one.Detail), "?")
		if parts := strings.Split(row.Said, "; "); !slices.Contains(parts, said) {
			parts = append(slices.DeleteFunc(parts, func(part string) bool { return part == "" }), said)
			slices.Sort(parts)
			row.Said = strings.Join(parts, "; ")
		}
	}
	// name gives a report to the answers with its method, one of each. An
	// answer that nobody has given yet comes first, and one with this size.
	name := func(rows []int, one report) bool {
		best := map[string]int{}
		worth := func(number int) int {
			value := 0
			if results[number].Result != right {
				value += 2
			}
			if answers[number].sizedBy(words(one.Name, one.Detail)) {
				value += 4
			}
			return value
		}
		for _, number := range rows {
			row := answers[number]
			if !slices.Contains(counted, row.Kind) || !fits(one, row) {
				continue
			}
			if old, is := best[row.Method]; !is || worth(number) > worth(old) {
				best[row.Method] = number
			}
		}
		for _, number := range best {
			give(number, one, right)
		}
		return len(best) != 0
	}
	order := slices.Clone(reports)
	slices.SortFunc(order, func(a, b report) int { // The result does not depend on the order of the tool.
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Detail, b.Detail))
	})
	var mistakes []mistake
	for _, one := range order {
		here := spot{one.File, one.Line}
		rows := slices.DeleteFunc(slices.Clone(at[here]), func(number int) bool { return answers[number].Kind == trap })
		if one.Line == 0 {
			rows = slices.DeleteFunc(slices.Clone(files[one.File]), func(number int) bool { return !inFile(one, answers[number]) })
		}
		scored := slices.DeleteFunc(slices.Clone(rows), func(number int) bool { return !slices.Contains(counted, answers[number].Kind) })
		switch {
		case name(rows, one):
		case len(rows) != 0 && len(scored) == 0: // Only what is neither right nor wrong.
		case len(scored) != 0 && (one.open() || family(one.Name, answers[scored[0]].Method)):
			number := scored[0]
			for _, other := range scored { // The one that nothing was said about.
				if results[other].Result == missed {
					number = other
					break
				}
			}
			give(number, one, place)
		case len(scored) != 0 && beside(one, answers, rows):
		case len(scored) != 0:
			give(scored[0], one, place)
			mistakes = append(mistakes, mistake{one, wrongName})
		default:
			found := false
			for away := 1; away <= near && !found && one.Line != 0; away++ {
				for _, line := range []int{one.Line - away, one.Line + away} {
					close := at[spot{one.File, line}]
					if found = !one.open() && name(close, one) || beside(one, answers, close); found {
						break
					}
				}
			}
			if !found && !neutral[here] {
				mistakes = append(mistakes, mistake{one, falseAlarm})
			}
		}
	}
	return slices.DeleteFunc(results, func(one result) bool { return !slices.Contains(counted, one.Kind) }), mistakes
}

// fits says if a report gives the right name for an answer.
func fits(one report, row answer) bool {
	switch {
	case row.Kind == "library":
		return sameLibrary(one.Name, row.Code) || row.Method != "" && methods.Says(one.Name, row.Method)
	case row.Method == "":
		return one.open()
	}
	return methods.Says(one.Name, row.Method)
}

// sameLibrary compares the name of a library with its line. Of "group:artifact"
// some files have two lines.
func sameLibrary(name, code string) bool {
	name = methods.Plain(name[strings.LastIndex(name, ":")+1:])
	return len(name) > 2 && strings.Contains(methods.Plain(code), name)
}

// inFile says if a report that names a file and no line can be about an
// answer, as many tools do for certificates and libraries.
func inFile(one report, row answer) bool {
	switch row.Kind {
	case "material":
		return one.open() || methods.Says(one.Name, row.Method)
	case "library":
		return sameLibrary(one.Name, row.Code)
	}
	return false
}

// open says if the tool names no method that we know. The name of a protocol,
// such as SSH, does not say how a key or a signature is made.
func (r report) open() bool {
	return !slices.ContainsFunc(methods.Names, func(one string) bool {
		return !slices.Contains([]string{"TLS", "SSH", "PGP", "JWT"}, one) && methods.Says(r.Name, one)
	})
}

// family says if a tool gives only the family of a method. X25519 is a method
// with an elliptic curve too, so that name is not wrong, only less exact.
func family(name, method string) bool {
	return slices.Contains([]string{"X25519", "X448", "Ed25519", "Ed448"}, method) && slices.Contains([]string{"ecc", "ec", "ecdh", "xdh", "eddsa", "ellipticcurve"}, methods.Plain(name))
}

// beside says if a report is about a part of an answer that has no row of its
// own, such as the hash of a signature.
func beside(one report, answers []answer, rows []int) bool {
	return slices.ContainsFunc(rows, func(number int) bool {
		row := answers[number]
		return row.Kind != trap && slices.ContainsFunc(methods.Names, func(other string) bool {
			return methods.Says(row.Detail+" "+row.Note, other) && methods.Says(one.Name, other)
		})
	})
}

// imports are the forms of the lines that only bring in a library.
var imports = map[string]*regexp.Regexp{
	".py": regexp.MustCompile(`^\s*(import|from)\s`), ".go": regexp.MustCompile(`^\s*(import\s+)?([\w.]+\s+)?"[^"]+"$`), ".java": regexp.MustCompile(`^\s*import\s`), ".kt": regexp.MustCompile(`^\s*import\s`), ".kts": regexp.MustCompile(`^\s*import\s`),
	".cs": regexp.MustCompile(`^\s*(global\s+)?using\s[^(]*;`), ".rs": regexp.MustCompile(`^\s*(pub\s+)?(use|extern crate)\s`), ".php": regexp.MustCompile(`^\s*(use|require|require_once|include)\s`),
	".js": script, ".mjs": script, ".ts": script, ".c": include, ".cpp": include,
}

var (
	script  = regexp.MustCompile(`^\s*(import\s|export\s.*\sfrom\s|\}\s*from\s|(const|let|var)\s.*\brequire\()`)
	include = regexp.MustCompile(`^\s*#\s*include\b`)
)

// importLines finds the lines that bring in a library. A tool may name the
// method there, which is no mistake, and most of them have no answer.
func importLines(files fs.FS, answers []answer) (map[spot]bool, error) {
	out := map[spot]bool{}
	seen := map[string]bool{}
	for _, one := range answers {
		form := imports[path.Ext(one.File)]
		if seen[one.File] || form == nil {
			continue
		}
		seen[one.File] = true
		data, err := fs.ReadFile(files, one.File)
		if err != nil {
			return nil, err
		}
		for number, line := range strings.Split(string(data), "\n") {
			if form.MatchString(strings.TrimRight(line, "\r")) {
				out[spot{one.File, number + 1}] = true
			}
		}
	}
	return out, nil
}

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
			callers := strings.Fields(row.Callers)
			for i := range callers {
				callers[i] = path.Join(path.Dir(table), callers[i])
			}
			row.Callers = strings.Join(callers, " ")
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
	if len(rows) == 0 || !slices.Equal(rows[0], columns) && !slices.Equal(rows[0], append(slices.Clip(columns), "callers")) {
		return nil, fmt.Errorf("the first line has to be %s", strings.Join(columns, ","))
	}
	var out []answer
	for _, row := range rows[1:] {
		line, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, err
		}
		one := answer{File: row[0], Line: line, Kind: row[2], Code: row[3], Method: row[4], Detail: row[5], Note: row[6]}
		if len(row) > len(columns) {
			one.Callers = row[len(columns)]
		}
		out = append(out, one)
	}
	return out, nil
}

// left counts the entries of an inventory that could not be used.
type left struct{ noPlace, noFile, noLine int }

// readCBOM reads what a tool found, from an inventory in the format CycloneDX
// that says where each entry was seen.
func readCBOM(input io.Reader, answers []answer) ([]report, left, error) {
	type component struct {
		Ref      string `json:"bom-ref"`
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
			Certificate struct {
				Key string `json:"subjectPublicKeyRef"`
			} `json:"certificateProperties"`
			Material struct {
				Size      int    `json:"size"`
				Algorithm string `json:"algorithmRef"`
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
	var lost left
	if err := json.NewDecoder(input).Decode(&list); err != nil {
		return nil, lost, err
	}
	if list.Format != "CycloneDX" {
		return nil, lost, errors.New("this is no CycloneDX file")
	}
	var files []string
	for _, one := range answers {
		files = append(files, one.File)
	}
	slices.Sort(files)
	files = slices.Compact(files)
	refs := map[string]component{}
	for _, part := range list.Components {
		if part.Ref != "" {
			refs[part.Ref] = part
		}
	}
	var out []report
	for _, part := range list.Components {
		// A certificate names its key, and a key its method.
		name, details := part.Name, []string(nil)
		for step, one := 0, part; step < 3; step++ {
			crypto := one.Crypto
			if step != 0 && (report{Name: name}).open() {
				name = one.Name
			}
			details = append(details, crypto.Algorithm.Parameter, crypto.Algorithm.Curve, crypto.Algorithm.Elliptic, crypto.Algorithm.Mode, crypto.Protocol.Type, crypto.Protocol.Version)
			if crypto.Material.Size != 0 {
				details = append(details, strconv.Itoa(crypto.Material.Size))
			}
			next, is := refs[cmp.Or(crypto.Certificate.Key, crypto.Material.Algorithm)]
			if !is {
				break
			}
			one = next
		}
		if len(part.Evidence.Occurrences) == 0 {
			lost.noPlace++
		}
		for _, seen := range part.Evidence.Occurrences {
			file := sampleFile(files, seen.Location)
			switch {
			case file == "":
				lost.noFile++
				continue
			case seen.Line == 0:
				lost.noLine++
			}
			out = append(out, report{File: file, Line: seen.Line, Name: name, Detail: words(details...)})
		}
	}
	return out, lost, nil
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
