// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	goscanner "go/scanner"
	"go/token"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Findings in these folders are listed but do not count, unless the user asks
// for them. A folder name counts at any depth, as in web/tests/login.js.
var contextFolders = map[string]string{
	"test": "test", "tests": "test", "__tests__": "test", "testdata": "test", "fixtures": "test", "spec": "test",
	"examples": "example", "example": "example", "samples": "example",
	"vendor": "vendored", "third_party": "vendored", "third-party": "vendored",
}

// Sets of test sources in a Maven or Gradle project, as in src/test and
// src/androidTest/java. The folder of a language tells src/androidTest from a
// product named src/SpeedTest.
var testSources = regexp.MustCompile(`^(?i:src/test/)|^src/(?:test[A-Z][^/]*|[^/]*Test)/(?:java|kotlin|scala|groovy)/`)

// fileContext says if a file is test code, an example or a copied library.
// The first folder from the top decides, so vendor/x/tests is vendored. Below
// src/main, the product in a Maven or Gradle project, folder names say
// nothing. In files for the Java platform, neither do the folders below com,
// org, net or io, which are a package name as in com/example/app, except for
// a set of test sources such as src/test or src/androidTest.
func fileContext(name string) string {
	parts := strings.Split(name, "/")
	base := parts[len(parts)-1]
	extension := strings.ToLower(path.Ext(base))
	jvm := extension == ".java" || extension == ".kt" || extension == ".kts" || extension == ".scala" || extension == ".groovy"
	inPackage := false
	for i, folder := range parts[:len(parts)-1] {
		lower := strings.ToLower(folder)
		if i > 0 && strings.EqualFold(parts[i-1], "src") {
			if lower == "main" {
				break
			}
			if jvm && testSources.MatchString(strings.Join(parts[i-1:], "/")) {
				return "test"
			}
		}
		if jvm && (lower == "com" || lower == "org" || lower == "net" || lower == "io") {
			inPackage = true
		}
		if inPackage {
			continue
		}
		if context, found := contextFolders[lower]; found {
			return context
		}
		// A .NET test project, as in MyApp.Tests or MyApp.UnitTests.
		if dot := strings.LastIndexByte(folder, '.'); dot > 0 {
			if last := folder[dot+1:]; last == "Test" || strings.HasSuffix(last, "Tests") {
				return "test"
			}
		}
	}
	lower := strings.ToLower(base)
	stem := strings.TrimSuffix(lower, extension)
	switch extension {
	case ".go":
		if strings.HasSuffix(lower, "_test.go") {
			return "test" // Go builds these only for tests.
		}
	case ".py":
		if strings.HasPrefix(lower, "test_") || strings.HasSuffix(stem, "_test") {
			return "test"
		}
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		if strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
			return "test"
		}
	}
	return ""
}

// IgnoreFile is the file at the top of the checked folder that lists paths
// whose findings are ignored, one pattern a line.
const IgnoreFile = ".quantum-check-ignore"

type ignorePattern struct {
	parts     []string // ** stands for any number of folders.
	directory bool     // A pattern that ends in a slash matches folders only.
	line      int
}

// readIgnoreFile reads the patterns. A line it cannot use becomes a note and
// is left out; the check goes on.
func readIgnoreFile(content io.Reader) (patterns []ignorePattern, notes []string) {
	lines := bufio.NewScanner(content)
	lines.Buffer(nil, 64<<10)
	number := 0
	for lines.Scan() {
		number++
		text := strings.TrimSpace(lines.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		note := func(why string) {
			notes = append(notes, fmt.Sprintf("Line %d of %s was not used: %s.", number, IgnoreFile, why))
		}
		if strings.HasPrefix(text, "!") {
			note("a pattern that starts with ! is not supported")
			continue
		}
		pattern := ignorePattern{line: number}
		text = strings.ReplaceAll(text, "\\", "/")
		if strings.HasSuffix(text, "/") {
			pattern.directory, text = true, strings.TrimRight(text, "/")
		}
		anchored := strings.Contains(text, "/")
		text = strings.TrimLeft(text, "/")
		if text == "" {
			note("the pattern is empty")
			continue
		}
		valid := true
		for _, part := range strings.Split(text, "/") {
			if _, err := path.Match(part, ""); err != nil || part == "." || part == ".." || part == "" {
				valid = false
			}
			// More than one ** in a row means the same as one.
			if part != "**" || len(pattern.parts) == 0 || pattern.parts[len(pattern.parts)-1] != "**" {
				pattern.parts = append(pattern.parts, part)
			}
		}
		if !valid {
			note("the pattern is not valid")
			continue
		}
		if !anchored && pattern.parts[0] != "**" {
			pattern.parts = append([]string{"**"}, pattern.parts...)
		}
		patterns = append(patterns, pattern)
	}
	if lines.Err() != nil {
		notes = append(notes, fmt.Sprintf("%s was read only up to line %d: a line is too long or the file could not be read.", IgnoreFile, number))
	}
	return patterns, notes
}

// ignoredBy gives the line of the first pattern that matches the file or a
// folder above it, or 0. When time runs out it gives 0, so the findings count.
func ignoredBy(ctx context.Context, patterns []ignorePattern, name string) int {
	if len(patterns) == 0 {
		return 0
	}
	parts := strings.Split(name, "/")
	reach := make([]bool, len(parts)+1)
	for _, pattern := range patterns {
		if ctx.Err() != nil {
			return 0
		}
		if pattern.matches(parts, reach) {
			return pattern.line
		}
	}
	return 0
}

// matches tries the pattern against the file and every folder above it in
// one pass: reach[n] says if the parts so far match the first n names. So
// many ** cost no more than other parts, and most patterns end early.
func (p ignorePattern) matches(names []string, reach []bool) bool {
	clear(reach)
	reach[0] = true
	for _, part := range p.parts {
		open := false
		if part == "**" {
			for n := 1; n < len(reach); n++ {
				reach[n] = reach[n] || reach[n-1]
			}
			continue
		}
		for n := len(names); n > 0; n-- {
			matched := false
			if reach[n-1] {
				matched, _ = path.Match(part, names[n-1])
			}
			reach[n] = matched
			open = open || matched
		}
		reach[0] = false
		if !open {
			return false
		}
	}
	last := len(names)
	if p.directory {
		last--
	}
	return slices.Contains(reach[1:last+1], true)
}

// The marker in a comment: quantum-check: ignore, with a reason after a
// colon if the writer gives one.
var ignoreMarker = regexp.MustCompile(`(?i)quantum-check:[ \t]*ignore\b(?:[ \t]*:)?`)

const markerReason = "marked in the code"

// hasMarker is a quick test before the file is read line by line.
func hasMarker(content []byte) bool {
	const word = "quantum-check"
	for at := 0; ; {
		next := bytes.IndexAny(content[at:], "qQ")
		if next < 0 {
			return false
		}
		at += next
		if len(content)-at >= len(word) && bytes.EqualFold(content[at:at+len(word)], []byte(word)) {
			return true
		}
		at++
	}
}

// sourceLanguage gives the language whose lexer finds the comments of a file.
// It is empty for server settings, where # starts a comment.
func sourceLanguage(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".cs":
		return "csharp"
	case ".rs":
		return "rust"
	case ".go":
		return "go"
	}
	return ""
}

// loneReturns says if a carriage return alone ends a line for the scanner of
// this language. It does not in Go and in server settings.
func loneReturns(language string) bool {
	return language != "" && language != "go"
}

// commentSpans finds where the comments are. It gives false when time ran out.
func commentSpans(ctx context.Context, content []byte, language string, lines [][2]int) (spans [][2]int, done bool) {
	switch language {
	case "":
		for i, line := range lines {
			if i%1024 == 0 && ctx.Err() != nil {
				return nil, false
			}
			if at := settingsComment(content[line[0]:line[1]]); at >= 0 {
				spans = append(spans, [2]int{line[0] + at, line[1]})
			}
		}
	case "go":
		var source goscanner.Scanner
		file := token.NewFileSet().AddFile("", -1, len(content))
		source.Init(file, content, func(token.Position, string) {}, goscanner.ScanComments)
		for i := 0; ; i++ {
			if i%1024 == 0 && ctx.Err() != nil {
				return nil, false
			}
			position, kind, _ := source.Scan()
			if kind == token.EOF {
				break
			}
			if kind != token.COMMENT {
				continue
			}
			start := file.Offset(position)
			ending, width := "\n", 0
			if content[start+1] == '*' {
				ending, width = "*/", 2
			}
			end := len(content)
			if length := bytes.Index(content[start+2:], []byte(ending)); length >= 0 {
				end = start + 2 + length + width
			}
			spans = append(spans, [2]int{start, end})
		}
	default:
		masked, _ := sourceMaskComments(ctx, content, language, func(start, end int) {
			spans = append(spans, [2]int{start, end})
		})
		if masked == nil {
			return nil, false
		}
	}
	return spans, ctx.Err() == nil
}

// settingsComment finds the comment in a line of server settings, or gives
// -1. As in settingsDirectives, quotes and a backslash hide the # sign.
func settingsComment(line []byte) int {
	if trimmed := bytes.TrimLeft(line, " \t"); len(trimmed) != 0 && trimmed[0] == ';' {
		return len(line) - len(trimmed)
	}
	var quote byte
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			if i == 0 || strings.IndexByte(" \t;{}", line[i-1]) >= 0 {
				return i
			}
			return -1 // Part of a word, as in a web address.
		}
	}
	return -1
}

// lineSpans gives where each line starts and ends, without its line break,
// counted the way the scanner of the file counts them.
func lineSpans(content []byte, loneCR bool) [][2]int {
	var spans [][2]int
	start := 0
	for i := 0; i < len(content); i++ {
		switch {
		case content[i] == '\n':
			end := i
			if !loneCR && end > start && content[end-1] == '\r' {
				end-- // A Windows line break.
			}
			spans = append(spans, [2]int{start, end})
			start = i + 1
		case loneCR && content[i] == '\r':
			spans = append(spans, [2]int{start, i})
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	return append(spans, [2]int{start, len(content)})
}

// commentMarks finds the lines with the marker in a comment. A marker on a
// line with only a comment also marks the next line. Nothing is found if the
// file cannot be read in time; its findings then count, as they did before.
func commentMarks(ctx context.Context, content []byte, language string) map[int]string {
	if !hasMarker(content) {
		return nil
	}
	if bytes.HasPrefix(content, []byte(settingsBOM)) {
		content = append([]byte("   "), content[len(settingsBOM):]...)
	}
	lines := lineSpans(content, loneReturns(language))
	comments, done := commentSpans(ctx, content, language, lines)
	if !done {
		return nil
	}
	code := bytes.Clone(content)
	for _, comment := range comments {
		for i := comment[0]; i < comment[1]; i++ {
			code[i] = ' '
		}
	}
	marks := map[int]string{}
	line, marked := 0, -1
	for i, comment := range comments {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		start, end := comment[0], comment[1]
		if bytes.HasPrefix(content[start:], []byte("/*")) && language != "" {
			end = start + len(bytes.TrimSuffix(content[start:end], []byte("*/")))
		}
		for _, match := range ignoreMarker.FindAllIndex(content[start:end], -1) {
			for lines[line][1] < start+match[0] {
				line++
			}
			if line == marked {
				continue // The first marker of a line decides.
			}
			marked = line
			reason := markerReason
			if after := start + match[1]; content[after-1] == ':' {
				if given := cleanReason(string(content[after:max(after, min(end, lines[line][1]))])); given != "" {
					reason = given
				}
			}
			marks[line+1] = reason
			if len(bytes.TrimSpace(code[lines[line][0]:lines[line][1]])) == 0 {
				marks[line+2] = reason
			}
		}
	}
	return marks
}

// cleanReason keeps a short, printable reason.
func cleanReason(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(text))
	if runes := []rune(text); len(runes) > 200 {
		text = string(runes[:200])
	}
	return strings.TrimSpace(text)
}

// fileLines gives a digest of each line of a file, for the match key. Spaces
// do not change it. Each line is read once, however many findings it has.
func fileLines(content []byte, loneCR bool) func(int) string {
	var spans [][2]int
	digests := map[int]string{}
	return func(line int) string {
		if spans == nil {
			spans = lineSpans(content, loneCR)
		}
		if line < 1 || line > len(spans) {
			return ""
		}
		if digest, done := digests[line]; done {
			return digest
		}
		hash := sha256.New()
		for i, word := range bytes.Fields(content[spans[line-1][0]:spans[line-1][1]]) {
			if i != 0 {
				hash.Write([]byte{' '})
			}
			hash.Write(word)
		}
		digest := hex.EncodeToString(hash.Sum(nil))
		digests[line] = digest
		return digest
	}
}

// fileFacts is what the scanner knows about a file, for each of its findings.
type fileFacts struct {
	name    string
	context string
	ignore  int            // The line of the ignore file that matches, or 0.
	marks   map[int]string // Lines marked in a comment, with the reason.
	lines   func(int) string
}

func (s *scanner) facts(name string) fileFacts {
	return fileFacts{name: name, context: fileContext(name), ignore: ignoredBy(s.ctx, s.ignore, name)}
}

// read adds what the file itself says: its marks and its lines. A finding in
// a dependency file has no line, so it cannot be marked in a comment. The
// settings of a site may be in a file named after it, such as shop.rs.
func (p *fileFacts) read(ctx context.Context, content []byte, settings bool, findings []engine.Observation) {
	language := ""
	if !settings {
		language = sourceLanguage(p.name)
	}
	if slices.ContainsFunc(findings, func(item engine.Observation) bool { return item.Line > 0 }) {
		p.marks = commentMarks(ctx, content, language)
	}
	p.lines = fileLines(content, loneReturns(language))
}

// annotate adds what the scanner knows about where a finding is: its context,
// whether it is ignored, its match key and a suggested replacement.
func (p fileFacts) annotate(item *engine.Observation) {
	item.Context = p.context
	reason, marked := p.marks[item.Line]
	switch {
	case item.Ignored: // The code itself says that it is not for security.
	case marked && item.Line > 0:
		item.Ignored, item.IgnoredBy, item.IgnoreReason = true, "comment", reason
	case p.ignore != 0:
		item.Ignored, item.IgnoredBy, item.IgnoreReason = true, "file", fmt.Sprintf("matches line %d of %s", p.ignore, IgnoreFile)
	}
	content := item.Fingerprint
	if p.lines != nil {
		content = p.lines(item.Line)
	}
	item.MatchKey = engine.MatchKey(*item, p.name, content)
	item.ReplaceWith = engine.Replacement(*item)
}
