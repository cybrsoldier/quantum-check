// SPDX-License-Identifier: Apache-2.0

// Package patch proposes changes to settings that let old versions of TLS in.
// It gives them as a text that git apply and patch understand, and writes no
// file itself.
//
// It keeps to changes with one clear answer. It takes SSL 2.0, SSL 3.0, TLS 1.0
// and TLS 1.1 out of a list that has TLS 1.2 too, and it raises the
// lowest version to TLS 1.2. Keys, signatures and ciphers are never changed,
// because the other side must change with them.
//
// Each change is checked before it is shown: the file is read again with the
// change in it, in memory. The old version must be gone, a newer one must be
// there, and nothing else may be different. What does not pass is left to a
// person, with the reason.
package patch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing/fstest"
	"unicode"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

// A Change is one line that becomes another.
type Change struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Left is a setting that a person has to look at.
type Left struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Result has the changes, and what is left.
type Result struct {
	Changes []Change
	Left    []Left
	files   []changedFile
}

type changedFile struct {
	name          string
	before, after []string // The lines, each with its end.
}

// Why a setting is left to a person.
const (
	noSimpleChange = "it has no simple change; quantum-check plan names the guide for it"
	lookTogether   = "another old setting in this file stays as it is, so look at both together"
	newestIsOld    = "the newest version that is allowed in this file is old too, so both must change together"
	betweenServers = "it is for mail between servers, and a server that knows only old versions would then send without any encryption; decide this by hand"
	notRead        = "the file could not be read again"
	notWhole       = "the file can be read only in part, so a change could not be checked"
	ownAddresses   = "CloudFront with addresses of its own (ssl_support_method = vip) knows only some of the names; look at its documentation"
	oddSigns       = "the file has control signs, which a patch would send to your screen"
	oddName        = "the name of the file has signs that a patch cannot hold"
)

var oldVersions = map[string]bool{"SSL 2.0": true, "SSL 3.0": true, "1.0": true, "1.1": true}

func isOld(item engine.Observation) bool {
	return item.Algorithm == "legacy TLS" && item.Result == engine.AtRisk && oldVersions[item.ProtocolVersion]
}

// Make looks for changes to the settings that a check of the folder found. The
// check needs options with ShowPaths.
func Make(ctx context.Context, folder string, options code.Options, run *engine.Run) (*Result, error) {
	places := map[string][]int{}
	for _, item := range run.Observations {
		if isOld(item) && run.Counts(item) && item.Package == "" && item.Line > 0 && !slices.Contains(places[item.Locator], item.Line) {
			places[item.Locator] = append(places[item.Locator], item.Line)
		}
	}
	result := &Result{}
	if len(places) == 0 {
		return result, nil
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, errors.New("could not open the folder again")
	}
	defer root.Close()
	names := make([]string, 0, len(places))
	for name := range places {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		slices.Sort(places[name])
		one := file{name: name, options: options, at: places[name]}
		if reason := one.read(root); reason != "" {
			for _, line := range one.at {
				result.Left = append(result.Left, Left{name, line, reason})
			}
			continue
		}
		one.change(ctx)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for _, line := range one.at {
			if reason, left := one.left[line]; left {
				result.Left = append(result.Left, Left{name, line, reason})
				continue
			}
			result.Changes = append(result.Changes, Change{name, line, withoutEnd(one.lines[line-1]), withoutEnd(one.changed[line])})
		}
		if len(one.changed) != 0 {
			result.files = append(result.files, changedFile{name, one.lines, one.with(one.changed)})
		}
	}
	return result, nil
}

type file struct {
	name    string
	options code.Options
	at      []int // The lines with old versions.
	lines   []string
	before  []engine.Observation
	changed map[int]string
	left    map[int]string
}

func (f *file) read(root *os.Root) string {
	if strings.ContainsFunc(f.name, func(sign rune) bool { return !unicode.IsPrint(sign) || sign == '"' || sign == '\\' }) {
		return oddName
	}
	if _, err := root.Lstat(f.name); err != nil && hiddenName.MatchString(f.name) {
		return oddName // The check does not show such a name.
	}
	if base := strings.ToLower(path.Base(f.name)); base == "main.cf" || base == "master.cf" {
		return betweenServers
	}
	opened, err := root.Open(f.name)
	if err != nil {
		return notRead
	}
	defer opened.Close()
	data, err := io.ReadAll(io.LimitReader(opened, f.options.MaxFileBytes+1))
	if err != nil || int64(len(data)) > f.options.MaxFileBytes || len(data) == 0 {
		return notRead
	}
	if bytes.ContainsFunc(data, changesScreen) {
		return oddSigns
	}
	f.lines = strings.SplitAfter(string(data), "\n")
	if last := len(f.lines) - 1; f.lines[last] == "" {
		f.lines = f.lines[:last]
	}
	if f.at[len(f.at)-1] > len(f.lines) {
		return notRead // Somebody changed it after the check.
	}
	return ""
}

var hiddenName = regexp.MustCompile(`^file-[0-9a-f]+$`)

// changesScreen says if a sign can hide or move what a terminal shows.
func changesScreen(sign rune) bool {
	return unicode.IsControl(sign) && !strings.ContainsRune("\t\r\n\f", sign) || unicode.Is(unicode.Bidi_Control, sign) || sign == 0x2028 || sign == 0x2029
}

// with gives the lines of the file with some of them changed.
func (f *file) with(changed map[int]string) []string {
	lines := slices.Clone(f.lines)
	for line, text := range changed {
		lines[line-1] = text
	}
	return lines
}

// check reads the file alone, with these lines.
func (f *file) check(ctx context.Context, lines []string) ([]engine.Observation, bool) {
	options := f.options
	options.ShowPaths, options.OnlyFiles, options.NoIgnoreFile = true, nil, true
	run := engine.NewRun("code", "one file", "")
	files := fstest.MapFS{f.name: &fstest.MapFile{Data: []byte(strings.Join(lines, "")), Mode: 0o600}}
	if err := code.ScanFS(ctx, files, options, run); err != nil || len(run.Coverage.Skipped) != 0 {
		return nil, false
	}
	return run.Observations, true
}

func (f *file) change(ctx context.Context) {
	f.changed, f.left = map[int]string{}, map[int]string{}
	var readable bool
	f.before, readable = f.check(ctx, f.lines)
	first, raised := map[int]string{}, map[int]bool{}
	var lines []int
	for _, line := range f.at {
		text, raises, found := newer(f.lines[line-1], f.newerToo(line))
		switch {
		case !readable:
			f.left[line] = notWhole
		case !found, !raises && taken(f.lines[line-1], f.lines):
			f.left[line] = noSimpleChange
		case strings.Contains(text, cloudFrontName) && slices.ContainsFunc(f.lines, vipOnly.MatchString):
			f.left[line] = ownAddresses
		default:
			first[line], raised[line] = text, raises
			lines = append(lines, line)
		}
	}
	if groups := f.settle(ctx, first, lines); groups > 1 && !f.good(ctx, f.changed).all { // They were not tried together.
		for line := range f.changed {
			f.left[line] = noSimpleChange
		}
		clear(f.changed)
	}
	f.keepTogether(raised)
}

// settle keeps the changes that are good. Mostly all of them are, so it tries
// them together, and looks for the others only when it has to. It says how many
// groups of good ones there were.
func (f *file) settle(ctx context.Context, first map[int]string, lines []int) int {
	if len(lines) == 0 || ctx.Err() != nil {
		return 0
	}
	some := map[int]string{}
	for _, line := range lines {
		some[line] = first[line]
	}
	result := f.good(ctx, some)
	switch {
	case result.all:
		for line, text := range some {
			f.changed[line] = text
		}
		return 1
	case len(result.wrong) != 0:
		var rest []int
		for _, line := range lines {
			if result.wrong[line] {
				f.left[line] = noSimpleChange
			} else {
				rest = append(rest, line)
			}
		}
		return f.settle(ctx, first, rest)
	case len(lines) == 1:
		f.left[lines[0]] = noSimpleChange
		return 0
	}
	half := len(lines) / 2
	return f.settle(ctx, first, lines[:half]) + f.settle(ctx, first, lines[half:])
}

// keepTogether takes changes back that could let nobody in: a lowest version
// above the newest one, or in a program above the one version that another line
// asks for. Settings of a server or a cloud stand more on their own.
func (f *file) keepTogether(raised map[int]bool) {
	reason := ""
	for _, item := range f.before { // Also one that somebody marked as checked.
		if _, changes := f.changed[item.Line]; changes || !isOld(item) || item.Line < 1 {
			continue
		}
		if newestVersion.MatchString(f.lines[item.Line-1]) {
			reason = newestIsOld
			break
		} else if strings.HasSuffix(item.Source, "_source") {
			reason = lookTogether
		}
	}
	for line := range f.changed {
		if reason != "" && raised[line] {
			delete(f.changed, line)
			f.left[line] = reason
		}
	}
}

var newestVersion = regexp.MustCompile(`(?i)max|highest|newest|upper`)

// newerToo says if a setting on the line allows TLS 1.2 or 1.3 as well.
func (f *file) newerToo(line int) bool {
	return slices.ContainsFunc(f.before, func(item engine.Observation) bool { return item.Line == line && isNew(item) })
}

func isNew(item engine.Observation) bool {
	return item.Algorithm == "TLS" && (item.ProtocolVersion == "1.2" || item.ProtocolVersion == "1.3")
}

// place is what must stay the same about a finding.
type place struct {
	line                                   int
	kind, algorithm, parameter, version    string
	purpose, reason, mode, padding, result string
}

func places(items []engine.Observation) map[place]int {
	count := map[place]int{}
	for _, item := range items {
		count[place{item.Line, string(item.Kind), item.Algorithm, item.Parameter, item.ProtocolVersion,
			item.Purpose, item.Reason, item.Mode, item.Padding, string(item.Result)}]++
	}
	return count
}

// A verdict says if all changes are good, and else which ones are surely wrong.
type verdict struct {
	all   bool
	wrong map[int]bool
}

// good reads the file with the changes in it and compares what was found.
func (f *file) good(ctx context.Context, changed map[int]string) verdict {
	items, readable := f.check(ctx, f.with(changed))
	if !readable {
		return verdict{}
	}
	out, newOnes := verdict{all: true, wrong: map[int]bool{}}, map[int]bool{}
	for _, item := range items {
		if _, here := changed[item.Line]; here {
			if isOld(item) {
				out.wrong[item.Line] = true
			}
			newOnes[item.Line] = newOnes[item.Line] || isNew(item)
		}
	}
	for line := range changed {
		if !newOnes[line] {
			out.wrong[line] = true
		}
	}
	before, after := places(f.before), places(items)
	for one, count := range before {
		if _, here := changed[one.line]; !here && after[one] != count {
			out.all = false
		}
	}
	for one, count := range after {
		if count <= before[one] {
			continue
		}
		if _, here := changed[one.line]; !here {
			out.all = false
		} else if one.algorithm != "TLS" || one.result == string(engine.AtRisk) || strings.HasPrefix(one.reason, engine.NoTLS13) {
			out.wrong[one.line] = true // Such as a setting that would keep TLS 1.3 out.
		}
	}
	out.all = out.all && len(out.wrong) == 0
	return out
}
