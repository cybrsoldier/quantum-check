// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Most of the work of a check is to read each file by itself. Helpers do that
// ahead, many files at the same time. The scanner still takes the files one
// after another, in their order.
//
// A helper gives nothing for a file that it could not read in the usual way,
// or that is near a limit of the check. The scanner then reads that file itself.

// An aheadFile is a file that waits for its turn.
type aheadFile struct {
	name  string
	entry os.DirEntry
	do    func()   // What to do in place of reading a file.
	job   *sideJob // Nil when no helper reads it.
	size  int64
	good  bool

	content, text []byte
	language      string
	first         firstReading
	constants     *sharedConstants // Those of this file.
	index         *projectIndex    // With this file.
	brings        *rustBrings
	second        *secondReading // Nil when it can wait for other files.
}

// A firstReading is what a file shows by itself.
type firstReading struct {
	values                         []byte // The file with its constants in the places that use them.
	observations, inventory, named []engine.Observation
	overflow                       bool
	follows                        bool // It can have calls that get one of several methods.
	reason                         string
	cloud                          map[calledKey]bool
	most                           int // The most findings that there were at one time.
}

// A secondReading is what a file shows with the methods that its calls choose
// from.
type secondReading struct {
	observations, inventory, named []engine.Observation
	overflow, chooses              bool
	moved                          []engine.Observation
}

// aheadFiles are the files that wait for their turn.
type aheadFiles struct {
	turns []*aheadFile
	held  int64      // Bytes of the files that helpers have.
	mine  *aheadFile // The one whose turn it is.
}

// aheadBytes is how much source code the helpers can have in memory. A larger
// file is read when it is its turn.
const aheadBytes = 64 << 20

// next lets a file have its turn, after those that came before it.
func (s *scanner) next(name string, entry os.DirEntry) {
	if s.crew == nil {
		s.file(name, entry)
		return
	}
	file := &aheadFile{name: name, entry: entry}
	if size, can := s.canHelp(name, entry); can {
		for len(s.ahead.turns) != 0 && s.ahead.held+size > aheadBytes {
			s.oneTurn()
		}
		if s.stopped {
			return
		}
		file.size = size
		s.ahead.held += size
		file.job = s.aside(func(s *scanner) { file.read(s) })
	}
	s.ahead.turns = append(s.ahead.turns, file)
	for len(s.ahead.turns) >= s.crew.ahead() {
		s.oneTurn()
	}
}

// inTurn does something else after the files that came before it.
func (s *scanner) inTurn(do func()) {
	if len(s.ahead.turns) == 0 {
		do()
		return
	}
	s.ahead.turns = append(s.ahead.turns, &aheadFile{do: do})
}

// oneTurn lets the first one that waits have its turn.
func (s *scanner) oneTurn() {
	file := s.ahead.turns[0]
	s.ahead.turns[0] = nil // It can go from memory.
	s.ahead.turns = s.ahead.turns[1:]
	switch {
	case s.stopped: // The check has ended before this one.
	case file.do != nil:
		file.do()
	default:
		s.ahead.mine = file
		s.file(file.name, file.entry)
		s.ahead.mine = nil
	}
	s.ahead.held -= file.size
}

func (s *scanner) everyTurn() {
	for len(s.ahead.turns) != 0 {
		s.oneTurn()
	}
}

// canHelp says if a helper can read a file with source code, and its size.
func (s *scanner) canHelp(name string, entry os.DirEntry) (size int64, can bool) {
	if !entry.Type().IsRegular() || !s.last && readLast(name) || sourceLanguage(name) == "" || s.codeReader(name, nil) == nil {
		return 0, false
	}
	info, err := entry.Info()
	if err != nil || info.Size() > min(s.options.MaxFileBytes, aheadBytes) {
		return 0, false
	}
	return info.Size(), true
}

// takeAhead gives what a helper found in the file whose turn it is, or nil when
// the scanner has to read it itself.
func (s *scanner) takeAhead(name string, isCode bool, limit int64) *aheadFile {
	file := s.ahead.mine
	if file == nil || file.name != name || file.job == nil {
		return nil
	}
	if !s.done(file.job) || !file.good || !isCode || limit < s.options.MaxFileBytes {
		return nil
	}
	if room := s.room(); file.first.most >= room && room != s.options.MaxFindings { // With all of the room, the scanner would find the same.
		return nil
	}
	return file
}

// read does what oneFile does with a file, as far as it needs no other one.
func (file *aheadFile) read(s *scanner) {
	name := file.name
	content, reason := s.readFile(name, s.options.MaxFileBytes, false, false)
	if reason != "" || s.ctx.Err() != nil {
		return
	}
	file.content = content
	s.shared = sharedConstants{scan: s}
	where, language := s.facts(name), sourceLanguage(name)
	outside := &outsideNames{shared: &s.shared, family: sharedFamily(language), file: name, test: where.context != "", text: content}
	scan := s.codeReader(name, outside)
	if outside.family != "" {
		file.constants = &sharedConstants{scan: s}
		file.constants.read(s.ctx, name, language, where.context, content)
	}
	most := s.options.MaxFindings
	file.text, file.language = asRead(s.ctx, name, language, content, false)
	file.first = s.readCode(name, file.language, content, file.text, scan, most)
	first := &file.first
	if first.reason != "" && first.reason != jsEncodingGap && !strings.HasSuffix(first.reason, noSyntax) {
		return // It can also be for lack of time.
	}
	if first.follows && !first.open() { // Else it may wait for other files.
		file.second = s.readSecond(name, file.text, file.language, outside, *first, scan, most)
	}
	if language == "rust" && where.context != "test" && where.context != "example" {
		file.brings = rustModulesIn(s.ctx, content)
	}
	if language := projectLanguage(name); language != "" {
		file.index = newProjectIndex()
		file.index.add(s.ctx, name, language, where.context, content)
	}
	file.good = true
}

// join adds the constants of one file, as read would. It says no when there is
// not enough room for all of them.
func (c *sharedConstants) join(name string, one *sharedConstants) bool {
	if one == nil || c.full(c.count+one.count) || c.full(c.classes+one.classes) || c.full(c.changed+one.changed) {
		return false
	}
	from := one.files[name]
	if from == nil { // Of a copied library.
		return true
	}
	file := c.about(name, from.family, "", nil)
	file.pack, file.test, file.read, file.later = from.pack, from.test, from.read, from.later
	c.count, c.changed = c.count+one.count, c.changed+one.changed
	c.named = joined(c.named, one.named)
	c.changing = joined(c.changing, one.changing)
	for base, classes := range one.heirs {
		for _, class := range classes {
			if !slices.Contains(c.heirs[base], class) {
				if c.heirs == nil {
					c.heirs = map[string][]string{}
				}
				c.classes++
				c.heirs[base] = append(c.heirs[base], class)
			}
		}
	}
	for at := range one.owned {
		if !c.owned[at] {
			if c.owned == nil {
				c.owned = map[string]bool{}
			}
			c.classes++
			c.owned[at] = true
		}
	}
	return true
}

func joined[T any](all, more map[string][]T) map[string][]T {
	if all == nil {
		return more
	}
	for name, list := range more {
		if known := all[name]; known != nil {
			list = append(known, list...)
		}
		all[name] = list
	}
	return all
}

// join adds a file that was read into an index of its own.
func (p *projectIndex) join(one *projectIndex) {
	at, file := len(p.files), one.files[0]
	p.files = append(p.files, file)
	p.byName[file.name] = at
	for _, lists := range [][2]map[string][]int{{p.folders, one.folders}, {p.classes, one.classes}, {p.bases, one.bases}, {p.declared, one.declared}} {
		for name := range lists[1] {
			lists[0][name] = append(lists[0][name], at)
		}
	}
	for folder, pack := range one.packs {
		if p.packs[folder] == "" {
			p.packs[folder] = pack
		}
	}
	p.usings, p.statics = append(p.usings, one.usings...), append(p.statics, one.statics...)
	for name, others := range one.others {
		p.others[name] = append(p.others[name], others...)
	}
	for name, others := range one.renamed {
		for _, other := range others {
			p.renamed[name] = append(p.renamed[name], givenName{other.name, int32(at)})
		}
	}
}

// open says if a value of the file can stand in another one.
func (r *firstReading) open() bool {
	return slices.ContainsFunc(r.observations, isOpen) || slices.ContainsFunc(r.inventory, isOpen)
}

// readSecond reads a file again, for what its calls choose from.
func (s *scanner) readSecond(name string, text []byte, language string, outside *outsideNames, first firstReading, scan textReader, findingsLeft int) *secondReading {
	s.chooses, s.moved = false, nil
	out := &secondReading{observations: first.observations, inventory: first.inventory, named: first.named, overflow: first.overflow}
	if first.follows {
		out.observations, out.inventory, out.named, out.overflow = s.withChoices(name, text, first.values, language, outside, first.cloud, scan, slices.Clone(first.observations), slices.Clone(first.inventory), slices.Clone(first.named), findingsLeft)
	} else if chainLanguage(language) && s.shared.ready && first.reason == "" && !first.overflow && s.ctx.Err() == nil {
		if found, full, gap := scan(text, findingsLeft); !full && gap == "" {
			out.observations, out.inventory, out.named = splitInventory(found)
		}
	}
	out.chooses, out.moved = s.chooses, s.moved
	return out
}

// asRead gives the text and the language that the reader of a file takes.
func asRead(ctx context.Context, name, language string, content []byte, settings bool) ([]byte, string) {
	if language == "kotlin" && !settings {
		return kotlinAsJava(ctx, content, name), "java"
	}
	if language == "java" {
		return androidText(ctx, content), language
	}
	return content, language
}

// noSyntax is the end of a reason, when a reader does not know the syntax.
const noSyntax = "syntax could not be fully parsed"

// readCode reads a file by itself for the first time.
func (s *scanner) readCode(name, language string, content, text []byte, scan textReader, findingsLeft int) (first firstReading) {
	see := func(counts ...int) {
		sum := 0
		for _, count := range counts {
			sum += count
		}
		first.most = max(first.most, sum)
	}
	values := withValues(s.ctx, text, language)
	observations, overflow, reason := scan(values, findingsLeft)
	if strings.HasSuffix(reason, noSyntax) && len(values) != 0 && &values[0] != &text[0] && s.ctx.Err() == nil {
		see(len(observations))
		values = text // With the values in it, the syntax may not be clear. When the time was over, a second reading would only take more of it.
		observations, overflow, reason = scan(values, findingsLeft)
	}
	see(len(observations))
	if reason != jsEncodingGap && !overflow && sourceLanguage(name) == "javascript" && !strings.EqualFold(path.Ext(name), ".jsx") {
		before := len(observations)
		observations, overflow = s.withMoreScript(values, observations, findingsLeft)
		see(before, len(observations))
	}
	if path.Base(name) == gradleKotlin && !overflow {
		libraries, more, gap := scanGradleContext(s.ctx, content, findingsLeft-len(observations))
		observations, overflow = append(libraries, observations...), more
		if reason == "" {
			reason = gap
		}
		see(len(observations))
	}
	first.values, first.overflow, first.reason = values, overflow, reason
	var curves []engine.Observation
	first.observations, first.inventory, curves = splitInventory(observations)
	if reason == notKubernetes || reason == notProxy {
		return first
	}
	if chainLanguage(language) {
		first.named = curves // Its reader knows the names in the file already.
	} else if language != "" && !infrastructure(language) && !overflow {
		before := len(observations)
		first.observations, first.inventory, first.named, first.overflow = s.withNames(text, values, language, first.observations, first.inventory, curves, findingsLeft)
		first.follows, first.cloud = reason == "" && !first.overflow, s.cloud
		see(before, len(first.observations))
	}
	if sourceLanguage(name) == "kotlin" {
		fromKotlin(first.observations, first.inventory, first.named)
	}
	return first
}
