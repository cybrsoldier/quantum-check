// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Most of the work of a check is to read each file by itself. Helpers do that
// ahead, many files at the same time. The scanner still takes the files one
// after another, in their order, and puts what the helpers found into the
// report. So the report is the same as from a check without helpers.
//
// A helper gives nothing for a file that it could not read in the usual way,
// or that is near a limit of the check. The scanner then reads that file itself.

// An aheadFile is a file that a helper reads before its turn.
type aheadFile struct {
	name   string
	size   int64
	helped bool          // A helper has it. All below is there when done is closed.
	done   chan struct{} // Nil for a file that waits only for its turn.
	good   bool

	content, text []byte
	language      string
	bytes         int64 // How many were read.
	first         firstReading
	constants     *sharedConstants // Those of this file.
	index         *projectIndex    // With this file.
	brings        *rustBrings
	modules       []moduleRead // The other files that were read for it.

	chose   bool // The calls that get one of several methods were looked at.
	chosen  firstReading
	chooses bool
	moved   []engine.Observation
	left    []choiceGap
	took    time.Duration
	entry   os.DirEntry
	do      func() // What to do in place of reading a file.
}

// A moduleRead is a file that was read for another one.
type moduleRead struct {
	name  string
	bytes int64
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

// aheadFiles are the files that wait for their turn, and those who help.
type aheadFiles struct {
	turns []*aheadFile
	held  int64 // Bytes of the files that helpers have.
	work  chan *aheadFile
	quit  atomic.Bool
	mine  *aheadFile   // The one whose turn it is.
	took  atomic.Int64 // How much later the choices let the check end, see choiceShare.
}

const (
	// aheadTurns is how many files can wait for their turn, for each helper.
	aheadTurns = 16
	// aheadBytes is how much source code the helpers can have in memory. A
	// larger file is read when it is its turn.
	aheadBytes = 64 << 20
)

// startAhead starts the helpers. The function that it gives ends them.
func (s *scanner) startAhead() func() {
	jobs := s.options.Jobs
	if jobs <= 0 {
		jobs = runtime.GOMAXPROCS(0)
	}
	if jobs == 1 || s.work != nil || s.root == nil || s.options.Programs || s.only != "" {
		return func() {}
	}
	ahead := &aheadFiles{work: make(chan *aheadFile, jobs*aheadTurns)}
	s.ahead = ahead
	headers, rubies := sync.OnceValue(s.helper(nil, nil).headerPlaces), sync.OnceValue(s.helper(nil, nil).rubyPlaces)
	var all sync.WaitGroup
	for range jobs {
		all.Go(func() {
			helper := s.helper(headers, rubies)
			defer helper.folders.close()
			for file := range ahead.work {
				if !ahead.quit.Load() {
					helper.choiceTime = time.Duration(ahead.took.Load())
					helper.help(file, jobs)
					ahead.took.Add(int64(file.took))
				}
				close(file.done)
			}
		})
	}
	return func() {
		ahead.quit.Store(true)
		close(ahead.work)
		all.Wait()
		s.ahead = nil
	}
}

// helper is a scanner of its own for the same folder. Nothing that it does
// changes the first one.
func (s *scanner) helper(headers, rubies func() map[string][]string) *scanner {
	h := &scanner{root: s.root, folder: s.folder, options: s.options, ignore: s.ignore, listed: s.listed, today: s.today, siteRoot: s.siteRoot, choiceLimit: s.choiceLimit, run: &engine.Run{}, counted: map[string]int64{}}
	h.ctx = context.WithValue(s.ctx, lastMaskKey{}, &lastMask{})
	h.shared.scan = h
	h.crates = newCrateModules(h.ctx, h.moduleFile, h.rustOwner, h.rustNames)
	h.includes = newCIncludes(h.ctx, h.moduleFile, h.headerNames, headers)
	h.python = newPythonFiles(h.moduleFile, h.pythonNames)
	h.ruby = newRubyFiles(h.moduleFile, rubies)
	if s.options.JavaScriptParser != nil && s.options.MoreJavaScriptParsers != nil {
		h.options.JavaScriptParser = s.options.MoreJavaScriptParsers()
	}
	return h
}

// next lets a file have its turn, after those that came before it.
func (s *scanner) next(name string, entry os.DirEntry) {
	if s.ahead == nil {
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
		file.size, file.helped, file.done = size, true, make(chan struct{})
		s.ahead.held += size
		s.ahead.work <- file
	}
	s.ahead.turns = append(s.ahead.turns, file)
	for len(s.ahead.turns) >= cap(s.ahead.work) {
		s.oneTurn()
	}
}

// inTurn does something else after the files that came before it.
func (s *scanner) inTurn(do func()) {
	if s.ahead == nil || len(s.ahead.turns) == 0 {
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
	for s.ahead != nil && len(s.ahead.turns) != 0 {
		s.oneTurn()
	}
}

// canHelp says if a helper can read a file with source code, and its size.
func (s *scanner) canHelp(name string, entry os.DirEntry) (size int64, can bool) {
	if !entry.Type().IsRegular() || !s.last && readLast(name) || sourceLanguage(name) == "" || s.codeReader(name, nil) == nil {
		return 0, false
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs":
		if s.options.JavaScriptParser != nil && s.options.MoreJavaScriptParsers == nil {
			return 0, false
		}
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
	if s.ahead == nil || s.ahead.mine == nil || s.ahead.mine.name != name || !s.ahead.mine.helped {
		return nil
	}
	file := s.ahead.mine
	<-file.done
	if !file.good || !isCode || s.ctx.Err() != nil || limit < s.options.MaxFileBytes || file.first.most >= s.room() {
		return nil
	}
	left := s.options.MaxTotalBytes - s.readBytes - file.bytes
	for _, module := range file.modules {
		left -= module.bytes
	}
	if left < max(s.options.MaxFileBytes, moduleFileBytes) {
		return nil // Near the limit it matters what was read first.
	}
	return file
}

// counts adds the bytes of other files that a helper read. Each file counts once.
func (s *scanner) counts(modules []moduleRead) {
	for _, module := range modules {
		if _, read := s.counted[module.name]; !read {
			s.counted[module.name] = module.bytes
			s.readBytes += module.bytes
		}
	}
}

// help reads one file. A mistake in a reader leaves the file to the scanner,
// which has the same one and says so in the report.
func (s *scanner) help(file *aheadFile, jobs int) {
	defer func() {
		if recover() != nil {
			file.good = false
		}
	}()
	s.readBytes, s.modules, s.shared.left = 0, nil, nil
	before := s.choiceTime
	s.chooses, s.moved, s.cloud = false, nil, nil
	name := file.name
	content, reason := s.readFile(name, s.options.MaxFileBytes, false, false)
	if reason != "" || s.ctx.Err() != nil {
		return
	}
	file.content, file.bytes = content, s.readBytes
	s.readBytes = 0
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
	if first.overflow || first.reason != "" && first.reason != jsEncodingGap && !strings.HasSuffix(first.reason, noSyntax) {
		return // It can also be for lack of time.
	}
	if first.follows && !slices.ContainsFunc(slices.Concat(first.observations, first.inventory), isOpen) { // Else it may wait for other files.
		chosen := &file.chosen
		chosen.observations, chosen.inventory, chosen.named, chosen.overflow = s.withChoices(name, file.text, first.values, file.language, outside, first.cloud, scan, slices.Clone(first.observations), slices.Clone(first.inventory), slices.Clone(first.named), most)
		file.chose, file.chooses, file.moved = true, s.chooses, s.moved
		file.took = (s.choiceTime - before) / time.Duration(jobs) // The others work at the same time.
		for _, gap := range slices.Sorted(maps.Keys(s.shared.left)) {
			file.left = append(file.left, gap)
		}
	}
	if language == "rust" && where.context != "test" && where.context != "example" {
		file.brings = rustModulesIn(s.ctx, content)
	}
	if language := projectLanguage(name); language != "" {
		file.index = newProjectIndex()
		file.index.add(s.ctx, name, language, where.context, content)
	}
	file.modules = s.modules
	file.good = s.ctx.Err() == nil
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
