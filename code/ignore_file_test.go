// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Looking a path up gives the same line as trying every pattern in turn.
func TestIgnoreLookup(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	names := []string{"a", "b", "gen", "a.py", "b.py"}
	parts := append([]string{"*", "**", "a*", "*.py", "[ab]", "?"}, names...)
	pick := func(list []string) string { return list[random.IntN(len(list))] }
	matched := 0
	for range 20_000 {
		var lines []string
		for range 1 + random.IntN(6) {
			line := pick(parts)
			for range random.IntN(3) {
				line += "/" + pick(parts)
			}
			lines = append(lines, pick([]string{"", "", "/"})+line+pick([]string{"", "", "/"}))
		}
		list, notes := readPatterns(strings.Join(lines, "\n"))
		if len(notes) != 0 {
			t.Fatal(lines, notes)
		}
		file := pick(names)
		for range random.IntN(4) {
			file = pick(names) + "/" + file
		}
		want := 0
		for i, line := range lines {
			pattern, _ := parseIgnorePattern(line)
			if folders := strings.Split(file, "/"); pattern.matches(folders, make([]bool, len(folders)+1)) {
				want = i + 1
				matched++
				break
			}
		}
		if got := int(list.active.match(context.Background(), file)); got != want {
			t.Fatalf("%q in %s: line %d, want %d", lines, file, got, want)
		}
	}
	if matched < 5000 || matched > 19_000 {
		t.Errorf("only %d of the paths say something", matched)
	}
}

func TestIgnorePartFilter(t *testing.T) {
	for _, text := range []string{"*", "a*", "*a", "a*a", "?", "a?b", "[ab]c", "a[b-d]", "*[ab]", "[ab]*", "a]b*", "*.min.js", "x[]]y"} {
		part := newIgnorePart(text)
		for _, name := range []string{"", "a", "b", "aa", "aba", "ac", "bc", "ab", "x.min.js", "a]b", "a]bc", "abc", "x]y"} {
			if want, _ := path.Match(text, name); part.matches(name) != want {
				t.Errorf("%s and %s: want %v", text, name, want)
			}
		}
	}
}

// The number of lines and of files must not be multiplied.
func TestLargeIgnoreFile(t *testing.T) {
	var text strings.Builder
	for i := 0; text.Len() < 4<<20; i++ {
		fmt.Fprintf(&text, "gen%d\nsrc/a%d/\n", i, i)
	}
	text.WriteString("src/app/last.py\n")
	list, notes := readPatterns(text.String())
	if len(notes) != 0 {
		t.Fatal(notes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeFactor*10*time.Second)
	defer cancel()
	for i := range 20_000 {
		if mark := list.match(ctx, fmt.Sprintf("src/app/module/file%d.py", i)); mark.reason != "" {
			t.Fatal(mark)
		}
	}
	if mark := list.match(ctx, "src/app/last.py"); !strings.HasPrefix(mark.reason, "matches line ") || ctx.Err() != nil {
		t.Error(mark, ctx.Err())
	}

	// Problems are named one by one only at first.
	_, notes = readPatterns(strings.Repeat("!x\n", 100_000))
	if len(notes) != ignoreNotes+1 || notes[ignoreNotes] != "99980 more lines of .quantum-check-ignore have a problem like this." {
		t.Error(len(notes), notes[len(notes)-1])
	}
}

func TestIgnoreFileBudgets(t *testing.T) {
	read := func(text string, limit int64, wildcards int) (*ignoreList, string) {
		list, notes := readIgnoreFile(strings.NewReader(text), limit, wildcards, "2026-12-20")
		return list, strings.Join(notes, " ")
	}
	list, notes := read("*.a\n*.b\nplain\n*.c\nother\n", 100, 2)
	for name, want := range map[string]bool{"x.a": true, "x.b": true, "x.c": false, "plain": true, "other": true} {
		if got := list.active.match(context.Background(), name) != 0; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if !strings.Contains(notes, "1 lines with wildcards in .quantum-check-ignore were not used, because only 2 are tried. Raise --max-ignore-wildcards") {
		t.Error(notes)
	}
	// A path that is cut in the middle would match another folder.
	list, notes = read("gen/\nsrc/legacy/old\n", 10, 2)
	if list.active.size() != 1 || list.active.match(context.Background(), "src/a.py") != 0 || !strings.Contains(notes, "only up to line 1") {
		t.Error(list, notes)
	}
	if list, notes = read("gen/\nold/", 100, 2); list.active.size() != 2 || notes != "" {
		t.Error("the last line needs no line break", notes)
	}
	if list, notes = read("", 100, 2); list.active.size() != 0 || notes != "" {
		t.Error(notes)
	}
}

// A mark whose date cannot be read goes on, so the report says it once.
func TestUnreadDateIsSaid(t *testing.T) {
	root := t.TempDir()
	const line = "key = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore until summer: old tills\n"
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("from cryptography.hazmat.primitives.asymmetric import rsa\n"+line+line), 0o600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), root, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(run.Limitations, "\n"); strings.Count(notes, "2 findings are ignored without an end, because the date in the comment could not be read.") != 1 {
		t.Error(notes)
	}
}

// The highest number is a limit like any other.
func TestIgnoreFileLimits(t *testing.T) {
	for _, limit := range []int64{20, math.MaxInt64 - 1, math.MaxInt64} {
		list, notes := readIgnoreFile(strings.NewReader("\ufeffold/\ngen/\n"), limit, 100, "2026-12-20")
		if len(notes) != 0 || list.match(context.Background(), "old/a.py").reason == "" || list.match(context.Background(), "gen/a.py").reason == "" {
			t.Errorf("%d: %q", limit, notes)
		}
	}
}

func TestIgnoreFileDates(t *testing.T) {
	list, notes := readPatterns(strings.Join([]string{
		"old/ # until 2026-12-19: replaced in spring",
		"today/\t#until 2026-12-20",
		"later/*.py # Until 2027-06-30 : partner API",
		"never/ # until 2027-02-30: typing mistake",
		"none/ # until",
		"a#b # c",
		"old/keep.py",
		"both/ # until 2026-01-01",
		"both/ # until 2027-01-01",
		"colon/ # until: 2027-1-2, partner API",
		"time/ # until 2027-01-02T10:00:00Z: partner API",
	}, "\n"))
	for name, want := range map[string]commentMark{
		"old/a.py":    {"matches line 1 of .quantum-check-ignore: replaced in spring", "2026-12-19"},
		"old/keep.py": {"matches line 7 of .quantum-check-ignore", ""},
		"today/a.py":  {"matches line 2 of .quantum-check-ignore", "2026-12-20"},
		"later/a.py":  {"matches line 3 of .quantum-check-ignore: partner API", "2027-06-30"},
		"never/a.py":  {"matches line 4 of .quantum-check-ignore: typing mistake", ""},
		"none/a.py":   {"matches line 5 of .quantum-check-ignore", ""},
		"a#b # c":     {"matches line 6 of .quantum-check-ignore", ""}, // As before: a name with a # sign.
		"both/a.py":   {"matches line 9 of .quantum-check-ignore", "2027-01-01"},
		"colon/a.py":  {"matches line 10 of .quantum-check-ignore: partner API", "2027-01-02"},
		"time/a.py":   {"matches line 11 of .quantum-check-ignore: partner API", "2027-01-02"},
		"src/a.py":    {},
	} {
		if got := list.match(context.Background(), name); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	want := "Line 4 of .quantum-check-ignore has a date that could not be read, so it has no end. Write the date as 2027-06-30."
	if len(notes) != 3 || notes[0] != want || !strings.HasPrefix(notes[1], "Line 5 ") || !strings.HasPrefix(notes[2], "Line 6 of .quantum-check-ignore has a # after the pattern") {
		t.Errorf("%q", notes)
	}
}

func TestCommentDates(t *testing.T) {
	for text, want := range map[string]commentMark{
		"# quantum-check: ignore until 2027-06-30: partner API":   {"partner API", "2027-06-30"},
		"# quantum-check: ignore until 2027-06-30":                {markerReason, "2027-06-30"},
		"# Quantum-Check:ignore  Until\t2027-06-30 : x":           {"x", "2027-06-30"},
		"# quantum-check: ignore until 2027-02-30: partner API":   {"partner API" + unreadDate, ""},
		"# quantum-check: ignore until 30.06.2027: partner API":   {"partner API" + unreadDate, ""},
		"# quantum-check: ignore until: 2027-06-30: partner API":  {"partner API", "2027-06-30"},
		"# quantum-check: ignore until 2027-6-3, partner API":     {"partner API", "2027-06-03"},
		"# quantum-check: ignore until 2027-06-30T10:00Z: x":      {"x", "2027-06-30"},
		"# quantum-check: ignore until Tuesday: partner API":      {"partner API" + unreadDate, ""},
		"# quantum-check: ignore until we move":                   {markerReason + unreadDate, ""},
		"# quantum-check: ignore until: partner API":              {"partner API" + unreadDate, ""},
		"# quantum-check: ignore untilled fields":                 {markerReason, ""},
		"# quantum-check: ignore: until 2027-06-30 it is in use":  {"until 2027-06-30 it is in use", ""},
		"x # quantum-check: ignore until 2027-06-30 and then not": {markerReason, "2027-06-30"},
	} {
		if got := commentMarks(context.Background(), []byte(text+"\nkey = rsa()\n"), "python")[1]; got != want {
			t.Errorf("%s: %+v, want %+v", text, got, want)
		}
	}
	block := commentMarks(context.Background(), []byte("/* quantum-check: ignore until 2027-06-30*/\nKeyPairGenerator.getInstance(\"RSA\");\n"), "java")
	if want := (commentMark{markerReason, "2027-06-30"}); block[1] != want || block[2] != want {
		t.Errorf("%+v", block)
	}
}

// A mark works through its last day in UTC. After that the finding counts.
func TestEndedMarks(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"comment.py":      "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore until 2026-06-30: old tills\n",
		"legacy/keys.py":  pythonKey,
		"both/keys.py":    strings.TrimSpace(pythonKey) + "  # quantum-check: ignore until 2026-06-30\n",
		"checksum/sum.py": "import hashlib\na = hashlib.md5(b'', usedforsecurity=False)  # quantum-check: ignore until 2020-01-01\n",
		IgnoreFile:        "legacy/ # until 2026-06-30: old tills\nboth/\n",
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	east := time.FixedZone("", 14*60*60)
	for _, tc := range []struct {
		now     time.Time
		ignored bool
	}{
		{time.Date(2026, 6, 30, 23, 59, 59, 0, time.UTC), true},
		{time.Date(2026, 7, 1, 13, 59, 0, 0, east), true}, // Still the last day in UTC.
		{time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), false},
	} {
		options := Defaults()
		options.ShowPaths = true
		run := engine.NewRun("code", "synthetic", "test")
		run.StartedAt = tc.now
		if err := Scan(context.Background(), root, options, run); err != nil {
			t.Fatal(err)
		}
		if len(run.Observations) != 4 {
			t.Fatalf("%+v", run.Observations)
		}
		for _, item := range run.Observations {
			ignored, until := tc.ignored, "2026-06-30"
			switch {
			case item.Locator == "checksum/sum.py":
				ignored, until = true, "" // The code itself says so.
			case item.Locator == "both/keys.py" && !tc.ignored:
				ignored, until = true, "" // The ignore file goes on.
			}
			if item.Ignored != ignored || item.IgnoreUntil != until || run.Counts(item) == ignored {
				t.Errorf("%s at %s: %+v", item.Locator, tc.now, item)
			}
		}
		if want := map[bool]int{true: 0, false: 1}[tc.ignored]; run.Status(true) != want {
			t.Errorf("%s: exit code %d, want %d", tc.now, run.Status(true), want)
		}
	}
}
