// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// IgnoreFile is the file at the top of the checked folder that lists paths
// whose findings are ignored, one pattern a line.
const IgnoreFile = ".quantum-check-ignore"

const defaultIgnoreWildcards = 10_000

const (
	ignoreLineBytes = 64 << 10 // A longer line cannot be a path.
	ignoreNotes     = 20       // Problems that are named one by one.
)

// ignoreKey is a pattern without wildcards. It is looked up, not tried, so
// the number of these does not matter.
type ignoreKey struct {
	text     string
	folder   bool // A pattern that ends in a slash matches folders only.
	anywhere bool // A single name matches at any depth.
}

// ignorePattern has wildcards. It is tried for every file.
type ignorePattern struct {
	parts  []ignorePart // ** stands for any number of folders.
	folder bool
	line   int32
}

type ignorePart struct{ text, prefix, suffix string }

// ignoreRules are lines of the ignore file that work today, or lines that
// have ended.
type ignoreRules struct {
	plain map[ignoreKey]int32
	globs []ignorePattern
}

type ignoreList struct {
	active, ended ignoreRules
	ends          map[int32]ignoreEnd // Lines that say until when.
}

type ignoreEnd struct{ until, reason string }

// The end of a line with a date: legacy/ # until 2027-06-30: reason.
var ignoreLineEnd = regexp.MustCompile(`(?i)^(.*?)[ \t]+#[ \t]*until\b[ \t]*([^ \t:]*)[ \t]*:?(.*)$`)

const dateFormat = "2006-01-02"

// lastDay reads the last day of a mark. It gives false for a date that does
// not exist, such as 2027-02-30.
func lastDay(text string) (string, bool) {
	day, err := time.Parse(dateFormat, text)
	if err != nil {
		return "", false
	}
	return day.Format(dateFormat), true
}

// ended says if the last day is over. Days are written so that their order is
// the order of the text.
func ended(until, today string) bool { return until != "" && until < today }

// readIgnoreFile reads the patterns. A line it cannot use becomes a note and
// is left out; the check goes on.
func readIgnoreFile(content io.Reader, limit int64, wildcards int, today string) (*ignoreList, []string) {
	list := &ignoreList{ends: map[int32]ignoreEnd{}}
	var notes []string
	unused, left := 0, 0
	data, err := io.ReadAll(io.LimitReader(content, limit+1))
	whole := err == nil && int64(len(data)) <= limit
	if !whole {
		// The last line may be cut, and a part of a path can match too much.
		data = data[:max(0, bytes.LastIndexByte(data[:min(int64(len(data)), limit)], '\n'))]
	}
	rest, number := string(data), int32(0)
	for more := len(rest) != 0; more; {
		var text string
		text, rest, more = strings.Cut(rest, "\n")
		if len(text) > ignoreLineBytes {
			whole = false
			break
		}
		number++
		if text = strings.TrimSpace(text); text == "" || text[0] == '#' {
			continue
		}
		note := func(format string, values ...any) {
			if unused++; unused <= ignoreNotes {
				notes = append(notes, fmt.Sprintf("Line %d of %s "+format+".", append([]any{number, IgnoreFile}, values...)...))
			}
		}
		rules := &list.active
		if strings.IndexByte(text, '#') > 0 {
			if parts := ignoreLineEnd.FindStringSubmatch(text); parts != nil {
				text = parts[1]
				until, valid := lastDay(parts[2])
				if !valid {
					note("has a date that could not be read, so it has no end. Write the date as 2027-06-30")
				}
				list.ends[number] = ignoreEnd{until, cleanReason(parts[3])}
				if ended(until, today) {
					rules = &list.ended
				}
			}
		}
		pattern, why := parseIgnorePattern(text)
		if why != "" {
			note("was not used: %s", why)
			continue
		}
		pattern.line = number
		if !rules.add(pattern, wildcards) {
			left++
		}
	}
	if more := unused - ignoreNotes; more > 0 {
		notes = append(notes, fmt.Sprintf("%d more lines of %s have a problem like this.", more, IgnoreFile))
	}
	if left > 0 {
		notes = append(notes, fmt.Sprintf("%d lines with wildcards in %s were not used, because only %d are tried. Raise --max-ignore-wildcards to use them.", left, IgnoreFile, wildcards))
	}
	if !whole {
		notes = append(notes, fmt.Sprintf("%s was read only up to line %d: a line is too long, the file is larger than --max-file-bytes, or it could not be read.", IgnoreFile, number))
	}
	return list, notes
}

func parseIgnorePattern(text string) (pattern ignorePattern, why string) {
	if strings.HasPrefix(text, "!") {
		return pattern, "a pattern that starts with ! is not supported"
	}
	text = strings.ReplaceAll(text, "\\", "/")
	if strings.HasSuffix(text, "/") {
		pattern.folder, text = true, strings.TrimRight(text, "/")
	}
	anchored := strings.Contains(text, "/")
	text = strings.TrimLeft(text, "/")
	if text == "" {
		return pattern, "the pattern is empty"
	}
	for part := range strings.SplitSeq(text, "/") {
		if _, err := path.Match(part, ""); err != nil || part == "." || part == ".." || part == "" {
			return pattern, "the pattern is not valid"
		}
		// More than one ** in a row means the same as one.
		if last := len(pattern.parts) - 1; part == "**" && last >= 0 && pattern.parts[last].text == "**" {
			continue
		}
		pattern.parts = append(pattern.parts, newIgnorePart(part))
	}
	if !anchored && pattern.parts[0].text != "**" {
		pattern.parts = append([]ignorePart{{text: "**"}}, pattern.parts...)
	}
	return pattern, ""
}

const wildcardSigns = "*?["

func newIgnorePart(text string) ignorePart {
	first := strings.IndexAny(text, wildcardSigns)
	if first < 0 {
		return ignorePart{text: text}
	}
	return ignorePart{text, text[:first], text[strings.LastIndexAny(text, "*?]")+1:]}
}

// plainText gives a pattern without wildcards as it is looked up.
func (p ignorePattern) plainText() (ignoreKey, bool) {
	key, parts := ignoreKey{folder: p.folder}, p.parts
	if len(parts) == 2 && parts[0].text == "**" {
		key.anywhere, parts = true, parts[1:]
	}
	for i, part := range parts {
		if strings.ContainsAny(part.text, wildcardSigns) {
			return key, false
		}
		if i != 0 {
			key.text += "/"
		}
		key.text += part.text
	}
	return key, true
}

// add keeps a pattern. The first line of the same pattern counts. It gives
// false when there are too many with wildcards.
func (r *ignoreRules) add(pattern ignorePattern, wildcards int) bool {
	key, plain := pattern.plainText()
	if !plain {
		if len(r.globs) >= wildcards {
			return false
		}
		r.globs = append(r.globs, pattern)
		return true
	}
	if r.plain == nil {
		r.plain = map[ignoreKey]int32{}
	}
	if _, known := r.plain[key]; !known {
		r.plain[key] = pattern.line
	}
	return true
}

// match gives the first line that matches the file or a folder above it, or
// 0. When time runs out it gives 0, so the findings count.
func (r *ignoreRules) match(ctx context.Context, name string) int32 {
	found := int32(0)
	if len(r.plain) != 0 {
		keep := func(key ignoreKey) {
			if line := r.plain[key]; line != 0 && (found == 0 || line < found) {
				found = line
			}
		}
		for start := 0; start <= len(name); {
			end, folder := len(name), false
			if slash := strings.IndexByte(name[start:], '/'); slash >= 0 {
				end, folder = start+slash, true
				keep(ignoreKey{name[:end], true, false})
				keep(ignoreKey{name[start:end], true, true})
			}
			keep(ignoreKey{name[:end], false, false})
			keep(ignoreKey{name[start:end], false, true})
			if !folder {
				break
			}
			start = end + 1
		}
	}
	if len(r.globs) == 0 {
		return found
	}
	parts := strings.Split(name, "/")
	reach := make([]bool, len(parts)+1)
	for _, pattern := range r.globs {
		if found != 0 && pattern.line > found {
			break
		}
		if ctx.Err() != nil {
			return 0
		}
		if pattern.matches(parts, reach) {
			return pattern.line
		}
	}
	return found
}

func (p ignorePart) matches(name string) bool {
	if !strings.HasPrefix(name, p.prefix) || !strings.HasSuffix(name, p.suffix) {
		return false // Most names end here.
	}
	matched, _ := path.Match(p.text, name)
	return matched
}

// matches tries the pattern against the file and every folder above it in
// one pass: reach[n] says if the parts so far match the first n names. So
// many ** cost no more than other parts, and most patterns end early.
func (p ignorePattern) matches(names []string, reach []bool) bool {
	clear(reach)
	reach[0] = true
	for _, part := range p.parts {
		open := false
		if part.text == "**" {
			for n := 1; n < len(reach); n++ {
				reach[n] = reach[n] || reach[n-1]
			}
			continue
		}
		for n := len(names); n > 0; n-- {
			reach[n] = reach[n-1] && part.matches(names[n-1])
			open = open || reach[n]
		}
		reach[0] = false
		if !open {
			return false
		}
	}
	last := len(names)
	if p.folder {
		last--
	}
	return slices.Contains(reach[1:last+1], true)
}

// match gives the line that ignores a file. If none does today, it gives one
// that did until its last day.
func (l *ignoreList) match(ctx context.Context, name string) commentMark {
	if l == nil {
		return commentMark{}
	}
	line := l.active.match(ctx, name)
	if line == 0 {
		line = l.ended.match(ctx, name)
	}
	if line == 0 {
		return commentMark{}
	}
	end := l.ends[line]
	mark := commentMark{reason: fmt.Sprintf("matches line %d of %s", line, IgnoreFile), until: end.until}
	if end.reason != "" {
		mark.reason += ": " + end.reason
	}
	return mark
}
