// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	goscanner "go/scanner"
	"go/token"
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

// Not every name that ends in tests: lab-tests can be a product.
var testEndings = []string{"integration_tests", "integration-tests", "unit_tests", "unit-tests", "_testdata", "-testdata"}

// fileContext says if a file is test code, an example or a copied library.
// The first folder from the top decides, so vendor/x/tests is vendored. Below
// src/main, the product in a Maven or Gradle project, folder names say
// nothing, and in Kotlin the same goes for src/commonMain. In files for the
// Java platform, neither do the folders below com, org, net or io, which are a
// package name as in com/example/app, except for a set of test sources such as
// src/test or src/androidTest.
func fileContext(name string) string {
	parts := strings.Split(name, "/")
	base := parts[len(parts)-1]
	extension := strings.ToLower(path.Ext(base))
	jvm := extension == ".java" || extension == ".kt" || extension == ".kts" || extension == ".scala" || extension == ".groovy"
	inPackage := false
	for i, folder := range parts[:len(parts)-1] {
		lower := strings.ToLower(folder)
		if i > 0 && strings.EqualFold(parts[i-1], "src") {
			if lower == "main" || jvm && strings.HasSuffix(folder, "Main") { // src/commonMain/kotlin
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
		// Projects in C and C++ also keep copied libraries under these names.
		if sourceLanguage(base) == "c" && (lower == "3rdparty" || lower == "thirdparty") {
			return "vendored"
		}
		if (extension == ".swift" || extension == ".plist") && (folder == "Pods" || folder == "Carthage" || folder == ".build" || folder == "SourcePackages") {
			return "vendored"
		}
		// Foundry keeps what a project uses in lib, as in lib/solady/src/utils.
		if extension == ".sol" && lower == "lib" && i+3 < len(parts) && (parts[i+2] == "src" || parts[i+2] == "contracts") {
			return "vendored"
		}
		// A package of tests, as in shop_integration_tests or nginx-testdata.
		if slices.ContainsFunc(testEndings, func(end string) bool { return strings.HasSuffix(lower, end) }) {
			return "test"
		}
		// A .NET test project, as in MyApp.Tests or MyApp.UnitTests.
		if dot := strings.LastIndexByte(folder, '.'); dot > 0 {
			if last := folder[dot+1:]; last == "Test" || strings.HasSuffix(last, "Tests") {
				return "test"
			}
		}
		if extension == ".swift" && (folder == "Tests" || strings.HasSuffix(folder, "UITests") || strings.HasSuffix(folder, "Tests")) {
			return "test" // Xcode names them after the app, as in ShopTests.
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
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm":
		// As in test_key.c, key_test.cc and key_unittest.cc.
		if strings.HasPrefix(lower, "test_") || strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, "_unittest") {
			return "test"
		}
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		if strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
			return "test"
		}
	case ".sol":
		if strings.HasSuffix(stem, ".t") {
			return "test" // As in Vault.t.sol, for Foundry.
		}
	case ".rb":
		if strings.HasPrefix(lower, "test_") || strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, "_spec") {
			return "test"
		}
	case ".swift":
		if name := strings.TrimSuffix(base, path.Ext(base)); strings.HasSuffix(name, "Tests") || strings.HasSuffix(name, "Test") || stem == "tests" {
			return "test" // As in VaultTests.swift, but not Contests.swift.
		}
	}
	return ""
}

// The marker in a comment: quantum-check: ignore, with a last day and, after a
// colon, a reason if the writer gives them.
var ignoreMarker = regexp.MustCompile(`(?i)quantum-check:[ \t]*ignore\b(?:[ \t]+` + untilDay + `)?(?:[ \t]*:)?`)

const markerReason = "marked in the code"

// unreadDay is the last day of a mark with a date that cannot be read. It is
// over on every day, so a typing mistake hides no finding.
const unreadDay = "0000-00-00"

// A commentMark says why findings are ignored, and until which day.
type commentMark struct{ reason, until string }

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

// rubyNames are files of Ruby code that have no ending.
var rubyNames = map[string]bool{
	"Rakefile": true, "rakefile": true, "Capfile": true, "Fastfile": true,
	"Vagrantfile": true, "Guardfile": true, "Thorfile": true, "Dangerfile": true,
}

// sourceLanguage gives the language whose lexer finds the comments of a file.
// It is empty for server settings, where # starts a comment.
func sourceLanguage(name string) string {
	if rubyNames[path.Base(name)] {
		return "ruby"
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte":
		return "typescript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".cs":
		return "csharp"
	case ".rs":
		return "rust"
	case ".go":
		return "go"
	case ".tf", ".tofu":
		return "terraform"
	case ".yaml", ".yml":
		return "kubernetes"
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm":
		return "c"
	case ".php":
		return "php"
	case ".sol":
		return "solidity"
	case ".rb", ".rake", ".ru":
		return "ruby"
	case ".swift":
		return "swift"
	}
	return ""
}

// chainLanguage says if a language has a reader of its own, see chainReader.
func chainLanguage(language string) bool { return language == "ruby" || language == "swift" }

// loneReturns says if a carriage return alone ends a line for the scanner of
// this language. It does not in Go, in infrastructure files and in settings.
func loneReturns(language string) bool {
	return language != "" && language != "go" && language != "terraform" && language != "kubernetes"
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
	case "terraform":
		return terraformComments(ctx, content)
	case "kubernetes":
		return yamlComments(ctx, content)
	case "kotlin":
		kotlinTokens(&parseWork{ctx: ctx}, content, func(start, end int) { spans = append(spans, [2]int{start, end}) })
	case "ruby":
		_, spans = rubyTokens(&parseWork{ctx: ctx}, string(content))
	case "swift":
		_, spans = swiftTokens(&parseWork{ctx: ctx}, string(content))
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
func commentMarks(ctx context.Context, content []byte, language string) map[int]commentMark {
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
	marks := map[int]commentMark{}
	line, marked := 0, -1
	for i, comment := range comments {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		start, end := comment[0], comment[1]
		if bytes.HasPrefix(content[start:], []byte("/*")) && language != "" {
			end = start + len(bytes.TrimSuffix(content[start:end], []byte("*/")))
		}
		for _, match := range ignoreMarker.FindAllSubmatchIndex(content[start:end], -1) {
			for lines[line][1] < start+match[0] {
				line++
			}
			if line == marked {
				continue // The first marker of a line decides.
			}
			marked = line
			mark := commentMark{reason: markerReason}
			if after := start + match[1]; bytes.IndexByte([]byte(":,;"), content[after-1]) >= 0 {
				if given := cleanReason(string(content[after:max(after, min(end, lines[line][1]))])); given != "" {
					mark.reason = given
				}
			}
			if day := max(match[2], match[4]); day >= 0 {
				var valid bool
				if mark.until, valid = lastDay(string(content[start+day : start+max(match[3], match[5])])); !valid {
					mark.until = unreadDay
				}
			}
			marks[line+1] = mark
			alone := bytes.TrimSpace(code[lines[line][0]:lines[line][1]])
			if language == "php" { // <?php /* quantum-check: ignore */ ?> has only a comment too.
				alone = bytes.TrimSpace(bytes.TrimSuffix(bytes.TrimPrefix(alone, []byte("<?php")), []byte("?>")))
			}
			if len(alone) == 0 {
				marks[line+2] = mark
			}
		}
	}
	return marks
}

// cleanReason keeps a short, printable reason.
func cleanReason(text string) string { return printable(text, 200) }

// printable leaves out what is no text, and keeps the start of a long one.
func printable(text string, longest int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(text))
	if runes := []rune(text); len(runes) > longest {
		text = string(runes[:longest])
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
	today   string
	ignore  commentMark // From the ignore file. Without a reason, no line matches.
	marks   map[int]commentMark
	lines   func(int) string
	tests   []lineRange // The parts of a Rust file that only a test has.
}

func (s *scanner) facts(name string) fileFacts {
	context := fileContext(name)
	if context == "" && s.options.System && inSystemFolder(name) {
		context = "vendored"
	}
	return fileFacts{name: name, context: context, today: s.today, ignore: s.ignore.match(s.ctx, name)}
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
		if language == "rust" && p.context == "" {
			p.tests = rustTests(ctx, content)
		}
	}
	p.lines = fileLines(content, loneReturns(language))
}

const dateAdvice = "its date could not be read; write it as 2027-06-30"

// line is the line of the ignore file that a mark is from.
func (m commentMark) line() string {
	place, _, _ := strings.Cut(strings.TrimPrefix(m.reason, "matches "), ": ")
	return place
}

// annotate adds what the scanner knows about where a finding is: its context,
// whether it is ignored, its match key and a suggested replacement.
func (p fileFacts) annotate(item *engine.Observation) {
	item.Context = p.context
	if item.Context == "" && item.Line > 0 && inParts(p.tests, item.Line) {
		item.Context = "test"
	}
	var mark commentMark
	if item.Line > 0 {
		mark = p.marks[item.Line]
	}
	choice := item.Choice
	if item.Choice = nil; choice != nil && mark.reason == "" {
		mark = commentMark{choice.Reason, choice.Until} // Those who marked the values mean what is made with them.
	}
	switch {
	case item.Ignored: // The code itself says that it is not for security.
	case mark.reason != "" && !ended(mark.until, p.today):
		item.Ignored, item.IgnoredBy, item.IgnoreReason, item.IgnoreUntil = true, "comment", mark.reason, mark.until
	case p.ignore.reason != "" && !ended(p.ignore.until, p.today):
		item.Ignored, item.IgnoredBy, item.IgnoreReason, item.IgnoreUntil = true, "file", p.ignore.reason, p.ignore.until
	case mark.until == unreadDay:
		item.IgnoreProblem = "the ignore mark does not hold, because " + dateAdvice
	case p.ignore.until == unreadDay:
		item.IgnoreProblem = p.ignore.line() + " does not hold, because " + dateAdvice
	case mark.until != "":
		item.IgnoreUntil = mark.until // It ended, so the finding counts again.
	default:
		item.IgnoreUntil = p.ignore.until
	}
	content := item.Fingerprint
	if p.lines != nil {
		content = p.lines(item.Line)
	}
	item.MatchKey = engine.MatchKey(*item, p.name, content)
	if choice != nil {
		if choice.Plain != nil {
			item.LineKey = engine.MatchKey(*choice.Plain, p.name, content)
		}
		item.MatchKey = engine.GivenBy(*item)
	}
	item.ReplaceWith = engine.Replacement(*item)
	item.Fix = engine.FixFor(*item)
	if item.Fix == "java" && path.Ext(p.name) == ".kt" {
		item.Fix = "kotlin" // Kotlin is compiled to the classes of Java.
	}
}

// kept is what stays of a file for findings on these lines that come later,
// so that its text does not.
func (p fileFacts) kept(ctx context.Context, content []byte, lines []int) fileFacts {
	if p.marks == nil {
		p.marks = commentMarks(ctx, content, sourceLanguage(p.name))
	}
	texts := map[int]string{}
	for _, line := range lines {
		texts[line] = p.lines(line)
	}
	p.lines = func(line int) string { return texts[line] }
	return p
}
