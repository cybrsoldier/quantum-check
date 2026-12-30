// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

type Options struct {
	MaxEntries        int
	MaxFileBytes      int64
	MaxTotalBytes     int64
	NoIgnoreFile      bool // Only say that there is one.
	MaxSiteProbeBytes int64
	MaxDepth          int
	MaxFindings       int
	ShowPaths         bool

	// The names in certificates are left out unless this is set, because they
	// can show people and the names of internal servers.
	CertificateNames bool

	// Patterns with wildcards in the ignore file. Zero selects the default.
	MaxIgnoreWildcards int

	// OnlyFiles limits the check to these paths. They are relative to the
	// folder or absolute. Nil checks everything, and an empty list nothing.
	OnlyFiles []string

	// Rules are the rules of other people, from --rules.
	Rules *Rules

	// System says that the files are a whole installed system, as in a container
	// image. Folders of the system and of installed packages then count as
	// copied libraries, and its trusted authorities are counted, not listed.
	System bool

	// TrustStore lists every authority of a system one by one.
	TrustStore bool

	// Programs says to look into compiled programs and packed files too, and
	// lets the check take one file in place of a folder.
	Programs bool

	// MaxProgramBytes is the largest program that is read. Zero selects the default.
	MaxProgramBytes int64

	// P256 is for quantum-check p256. It keeps each certificate with its
	// finding, shows the place of one when ShowPaths is set, and lists the
	// server settings that name P-256.
	P256 bool

	// CertificateFile is read as a certificate, whatever its name says. Only
	// for quantum-check p256, when somebody names one file.
	CertificateFile string

	// MaxCallers is how many calls of a function of the project are listed with
	// a finding in it. Zero lists all.
	MaxCallers int

	JavaScriptParser func(context.Context, []byte, int) ([]engine.Observation, bool, string)

	// JavaScriptAtOnce says that JavaScriptParser can read several files at the
	// same time. Without it, a check with such a parser reads one after another.
	JavaScriptAtOnce bool

	// Jobs is how many files are read at the same time. Zero takes as many as
	// the computer has processors for, and 1 reads one after another. The report
	// is the same with each number.
	Jobs int

	openBytes int // For the tests: the memory for files whose calls are followed.
}

func Defaults() Options {
	return Options{MaxEntries: 20000, MaxFileBytes: 32 << 20, MaxTotalBytes: 512 << 20, MaxSiteProbeBytes: defaultSiteProbeBytes,
		MaxDepth: 40, MaxFindings: 10000, MaxIgnoreWildcards: defaultIgnoreWildcards, MaxCallers: 1000}
}

func (o Options) Valid() bool {
	return o.MaxEntries > 0 && o.MaxFileBytes > 0 && o.MaxTotalBytes > 0 && o.MaxSiteProbeBytes >= 0 && o.MaxDepth > 0 && o.MaxFindings > 0 && o.MaxIgnoreWildcards >= 0
}

type scanner struct {
	ctx       context.Context
	root      *os.Root
	folders   openFolders
	files     fs.FS  // Takes the place of root when the files are in no folder.
	only      string // The one file of root to check, or nothing for all.
	run       *engine.Run
	options   Options
	work      *sourceScanWork
	readBytes int64
	entries   int // Of all folders that were opened. Some of them can still wait for their turn.
	crew      *crew
	ahead     aheadFiles
	siteRoot  bool
	stopped   bool
	chooses   bool                 // A call of the file that is read now gets one of several methods.
	moved     []engine.Observation // What stands in such a call now, and stood where the value is written.
	names     []engine.Observation // Added last, so they never take the room of other findings.
	namesLeft int                  // Names that had no room in the report.

	choiceTime, choiceLimit time.Duration // For reading files again for their choices, see choiceBounds. Zero is no limit.

	inventory     []engine.Observation // What is there for the inventory only. It comes after the names.
	inventoryLeft bool                 // Some of it had no room.
	today         string               // The day of the check in UTC, as 2027-06-30.
	ignore        *ignoreList
	listed        *listedFiles // Nil without a list.
	folder        string       // Where root is.
	later         []laterFile
	last          bool // The files of later are read now.
	shared        sharedConstants
	waited        bool          // Some files did.
	waiting       []waitingFile // Files with a call whose value can stand in another one.
	waitingBytes  int64
	order         map[string]int     // By the locator, which file was read first, second and so on.
	waitingFound  int                // How many findings the files that wait have.
	cloud         map[calledKey]bool // The methods that cloudKeys found in the last text.
	probe         *bool              // Only says if a file would be read.
	unread        map[string]int     // Files in languages that no reader knows.
	unreadMarks   map[string]bool    // Places of ignore marks with a date that cannot be read.
	system        systemNotes
	secret        string            // The folder with a sensitive name that is open. Only source code in it is read.
	secretLeft    bool              // Something in it was left out.
	java          *javaFollower     // What the Java files say about each other.
	project       *projectIndex     // What the files in other languages call.
	unindexed     bool              // There was an error in that.
	crates        *crateModules     // The names that Rust modules give to crates.
	rustFiles     map[string]string // The Rust files with findings that are not in a folder for tests, by their locator.
	includes      *cIncludes        // The libraries that the headers of a C project include.
	python        *pythonFiles      // The libraries that the modules of a Python project give to others.
	ruby          *rubyFiles        // The classes that the Ruby files of the project have of their own.
	inside        []packedFiles     // The packed files that are open, the innermost last.
	held          int64             // Bytes of packed files that are open in memory.
	modules       []moduleRead      // The same in their order. Only a helper that reads ahead empties it.
	counted       map[string]int64  // Files read for others, such as Rust modules, by the bytes counted, so no file counts twice.
}

// gradleKotlin is a build script that is a program in Kotlin.
const gradleKotlin = "build.gradle.kts"

const totalBytesGap = "total read budget reached; a larger --max-total-bytes reads more"

const fileByteBudgetGap = "file exceeds available byte budget"

// open gives a file of the folder, where a link cannot lead out of it, or of
// the other files that are checked.
func (s *scanner) open(name string) (fs.File, error) {
	for _, packed := range slices.Backward(s.inside) {
		if name == packed.name {
			return packed.files.Open(".")
		}
		if rest, found := strings.CutPrefix(name, packed.name+"/"); found {
			return packed.files.Open(rest)
		}
	}
	if s.files != nil {
		return s.files.Open(name)
	}
	file, err := s.folders.open(s.root, name)
	if err != nil {
		return nil, err // A nil *os.File would not be a nil fs.File.
	}
	return file, nil
}

func Scan(ctx context.Context, folder string, options Options, run *engine.Run) error {
	only := ""
	if info, err := os.Stat(folder); options.Programs && err == nil && info.Mode().IsRegular() {
		if real, err := filepath.EvalSymlinks(folder); err == nil {
			folder = real // Homebrew, for one, has only links in its bin folder.
		}
		folder, only = filepath.Dir(folder), filepath.Base(folder)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		if options.MaxSiteProbeBytes < 0 {
			return errProbeBudget
		}
		return errors.New("could not open the selected source root")
	}
	defer root.Close()
	folderPath, _ := filepath.Abs(folder)
	s := &scanner{root: root, folder: folder, only: only, siteRoot: isSiteSettingsDirectory(filepath.Base(folderPath))}
	defer s.folders.close()
	return s.scan(ctx, options, run)
}

// ScanFS checks files that are in no folder of this computer, such as those in
// a container image. Names are paths from the top, without a slash before them.
func ScanFS(ctx context.Context, files fs.FS, options Options, run *engine.Run) error {
	return (&scanner{files: files}).scan(ctx, options, run)
}

// Reads says if a check with these options would read a file with this name.
func Reads(name string, options Options) bool {
	reads := false
	s := scanner{ctx: context.Background(), run: &engine.Run{}, options: options, probe: &reads}
	if name == IgnoreFile {
		return true
	}
	for folder := path.Dir(name); folder != "."; folder = path.Dir(folder) {
		if base := path.Base(folder); base == ".git" || base == "node_modules" || engine.SensitiveName(folder) && !engine.MayHoldCode(folder) {
			return false
		}
	}
	if engine.SensitiveName(name) && !isMetadataInput(name) {
		return false
	}
	s.file(name, namedEntry(path.Base(name)))
	return reads
}

// A namedEntry is a regular file of which only the name is known.
type namedEntry string

func (e namedEntry) Name() string             { return string(e) }
func (namedEntry) IsDir() bool                { return false }
func (namedEntry) Type() fs.FileMode          { return 0 }
func (namedEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

var errProbeBudget = errors.New("invalid site settings probe byte budget")

func (s *scanner) scan(ctx context.Context, options Options, run *engine.Run) error {
	if options.MaxSiteProbeBytes < 0 {
		return errProbeBudget
	}
	if options.MaxSiteProbeBytes == 0 {
		options.MaxSiteProbeBytes = defaultSiteProbeBytes
	}
	if options.MaxProgramBytes <= 0 {
		options.MaxProgramBytes = DefaultProgramBytes
	}
	if options.MaxIgnoreWildcards <= 0 {
		options.MaxIgnoreWildcards = defaultIgnoreWildcards
	}

	run.Budgets["entries"] = int64(options.MaxEntries)
	run.Budgets["file_bytes"] = options.MaxFileBytes
	run.Budgets["total_bytes"] = options.MaxTotalBytes
	run.Budgets["site_probe_bytes"] = options.MaxSiteProbeBytes
	run.Budgets["depth"] = int64(options.MaxDepth)
	run.Budgets["observations"] = int64(options.MaxFindings)
	run.Budgets["ignore_wildcards"] = int64(options.MaxIgnoreWildcards)
	if options.Programs {
		run.Budgets["program_bytes"] = options.MaxProgramBytes
		run.Limitations = append(run.Limitations, programLimits...)
	}
	run.Limitations = append(run.Limitations,
		"Selected source patterns in JavaScript, TypeScript, Python, Java, Kotlin, C#, Rust, Go, C, C++, PHP, Ruby, Swift and Solidity, selected key and TLS settings in Terraform, Kubernetes, Helm, Traefik and Envoy files, and supported text manifests only.",
		"Textual source cues and server settings do not establish runtime behavior. Protected key bodies and unreadable formats remain unknown.",
		"Server settings cover recognized directives in bounded local files. Includes, defaults, conditional behavior and installed cipher availability remain unobserved.",
		"A site settings file is read past its initial probe only when the prefix contains a supported directive.",
		"Binary site files and site files with no supported directive in the initial probe are outside settings coverage.",
		"Dependency evidence describes declarations or lockfile entries. Runtime loading is unobserved.",
		"Methods named in a list or a setting are shown apart. A name alone does not prove use.",
		"Code reachability, computed algorithms and cryptographic behavior at runtime remain unobserved.")

	ctx = context.WithValue(options.Rules.with(ctx), lastMaskKey{}, &lastMask{}) // Both readers of a file share its mask.
	s.ctx, s.run, s.options, s.work = ctx, run, options, sourceWork(ctx)
	s.java = &javaFollower{types: map[string]*javaType{}, alone: map[string]*javaType{}, loose: map[string]*javaType{}, named: map[string]bool{}, room: followedCalls * options.MaxFindings}
	s.project = newProjectIndex()
	s.shared.scan = s
	if deadline, limited := ctx.Deadline(); limited {
		s.choiceLimit = max(1, time.Until(deadline)/choiceShare)
	}
	s.crates, s.counted = newCrateModules(ctx, s.moduleFile, s.rustOwner, s.rustNames), map[string]int64{}
	s.rustFiles = map[string]string{}
	s.includes = newCIncludes(ctx, s.moduleFile, s.headerNames, s.headerPlaces)
	s.python = newPythonFiles(s.moduleFile, s.pythonNames)
	s.ruby = newRubyFiles(s.moduleFile, s.rubyPlaces)
	s.today = run.StartedAt.UTC().Format(dateFormat)
	s.readIgnoreFile()
	if options.OnlyFiles != nil {
		s.listFiles(s.folder)
	}
	if s.only != "" {
		s.onlyFile()
	} else {
		s.crew = s.newCrew()
		defer func() { s.crew.end() }()
		s.directory(".", 0)
	}
	s.everyTurn()
	s.last = true
	for _, file := range s.later {
		if s.stopped {
			break
		}
		s.next(file.name, file.entry)
	}
	s.everyTurn()
	s.finishWaiting()
	if s.work != nil {
		s.work.fileBytes += uint(s.readBytes)
	}
	s.systemReport()
	run.Coverage.NotRead = s.unreadList()
	if s.listed != nil {
		s.finishList()
	} else if run.Coverage.Checked == 0 {
		run.Skip(engine.WholeTree, engine.NothingToCheck)
	}
	s.markRustTests()
	finish := s.followed()
	s.followCalls()
	finish()
	s.inOrder()
	for i, name := range s.names {
		if len(run.Observations) >= options.MaxFindings {
			s.namesLeft += len(s.names) - i
			break
		}
		run.Add(name)
	}
	run.Limitations = append(run.Limitations, s.shared.notes()...)
	if s.namesLeft != 0 {
		run.ListsLeft = true
		run.Limitations = append(run.Limitations, fmt.Sprintf("%d methods that are only named were left out, because the observations budget was reached. Set it with --max-findings.", s.namesLeft))
	}
	// What is there for the inventory only comes last, so it takes no room from
	// anything else, and a full budget is a note and no gap.
	room := max(0, options.MaxFindings-len(run.Observations))
	for _, item := range s.inventory[:min(len(s.inventory), room)] {
		run.Add(item)
	}
	if s.inventoryLeft || len(s.inventory) > room {
		run.ListsLeft = true
		run.Limitations = append(run.Limitations, "Some methods that are listed for the inventory only were left out, because the observations budget was reached. Set it with --max-findings.")
	}
	for _, item := range run.Observations {
		if item.IgnoreProblem != "" && !strings.Contains(item.IgnoreProblem, IgnoreFile) {
			s.unreadMark(item.Locator, item.Line)
		}
	}
	if count := len(run.Coverage.PartOnly); count != 0 {
		run.Limitations = append(run.Limitations, fmt.Sprintf("Long files in folders for sites that were left out, because the part that was read shows no setting: %d. Read more of them with --max-site-probe-bytes.", count))
	}
	if marks := slices.Sorted(maps.Keys(s.unreadMarks)); len(marks) != 0 {
		more := ""
		if left := len(marks) - ignoreNotes; left > 0 {
			marks, more = marks[:ignoreNotes], fmt.Sprintf(" and %d more", left)
		}
		run.Limitations = append(run.Limitations, "An ignore mark does not hold and the finding counts, because the date in the comment could not be read: "+strings.Join(marks, ", ")+more+". Write it as 2027-06-30.")
	}
	return nil
}

// unreadMark keeps the place of a comment with a date that cannot be read.
func (s *scanner) unreadMark(locator string, line int) {
	if s.unreadMarks == nil {
		s.unreadMarks = map[string]bool{}
	}
	s.unreadMarks[fmt.Sprintf("%s:%d", locator, line)] = true
}

// readIgnoreFile reads the ignore file at the top of the folder, if there is
// one. A problem with it becomes a note, and the check goes on without it.
func (s *scanner) readIgnoreFile() {
	file, err := s.open(IgnoreFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if s.options.NoIgnoreFile {
		if err == nil {
			file.Close()
		}
		s.run.Limitations = append(s.run.Limitations, "The image brings its own "+IgnoreFile+". It was not used, because an image can come from somebody else.")
		return
	}
	if err != nil {
		s.run.Limitations = append(s.run.Limitations, IgnoreFile+" could not be opened, so it was not used.")
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		s.run.Limitations = append(s.run.Limitations, IgnoreFile+" is not a regular file, so it was not used.")
		return
	}
	list, notes := readIgnoreFile(file, s.options.MaxFileBytes, s.options.MaxIgnoreWildcards, s.today)
	s.ignore = list
	s.run.Limitations = append(s.run.Limitations, notes...)
}

func (s *scanner) locator(name string) string {
	return engine.Locator(name, s.options.ShowPaths)
}

func (s *scanner) stop(reason string) {
	if !s.stopped {
		s.run.Skip(engine.WholeTree, engine.InterruptionReason(s.ctx, reason))
	}
	s.stopped = true
}

func (s *scanner) directory(relative string, depth int) {
	if s.work != nil {
		s.work.traversal++
	}
	if s.ctx.Err() != nil {
		s.stop("scan deadline reached")
		return
	}
	if depth > s.options.MaxDepth {
		s.inTurn(func() { s.run.Skip(s.locator(relative), "directory depth budget exceeded") })
		return
	}
	opened, err := s.open(relative)
	if err != nil {
		s.inTurn(func() { s.run.Skip(s.locator(relative), "directory could not be opened within the source root") })
		return
	}
	defer opened.Close()
	info, err := opened.Stat()
	dir, listed := opened.(fs.ReadDirFile)
	if err != nil || !info.IsDir() || !listed {
		s.inTurn(func() { s.run.Skip(s.locator(relative), "directory changed during collection") })
		return
	}

	remaining := s.options.MaxEntries - s.entries
	entries := make([]os.DirEntry, 0)
	if s.listed != nil {
		entries = s.listedEntries(relative)
	}
	for s.listed == nil && len(entries) <= remaining {
		if s.ctx.Err() != nil {
			s.stop("scan deadline reached")
			return
		}
		limit := min(127, remaining-len(entries)) + 1
		batch, err := dir.ReadDir(limit)
		if s.work != nil {
			s.work.traversal += 1 + uint(len(batch))
		}
		entries = append(entries, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			s.inTurn(func() { s.run.Skip(s.locator(relative), "directory listing was incomplete") })
			break
		}
	}
	if len(entries) > remaining {
		s.inTurn(func() {
			s.run.Skip(s.locator(relative), "entry budget is too small to enumerate this directory deterministically")
		})
		return
	}

	sort.Slice(entries, func(i, j int) bool {
		if s.work != nil {
			s.work.traversal++
		}
		return entries[i].Name() < entries[j].Name()
	})
	s.entries += len(entries)
	s.inTurn(func() { s.run.Coverage.Visited += len(entries) })
	for _, entry := range entries {
		if s.work != nil {
			s.work.traversal++
		}
		if s.ctx.Err() != nil {
			s.stop("scan deadline reached")
		}
		if s.stopped {
			return
		}
		name := path.Join(relative, entry.Name())
		switch {
		case entry.Type()&fs.ModeSymlink != 0:
			s.inTurn(func() {
				s.run.Skip(engine.Locator(name, s.options.ShowPaths && s.secret == ""), "symbolic link skipped")
			})
		case entry.IsDir() && (entry.Name() == ".git" || entry.Name() == "node_modules"):
			s.inTurn(func() { s.run.Coverage.Excluded++ })
		case s.sensitive(name, entry):
			if entry.IsDir() && engine.MayHoldCode(name) {
				s.secretFolder(name, depth+1)
				break
			}
			s.inTurn(func() {
				s.run.Coverage.Excluded++
				s.leaveOut(name)
			})
		case entry.IsDir():
			s.directory(name, depth+1)
		default:
			s.next(name, entry)
		}
	}
}

// secretFolder goes through a folder with a sensitive name for its source code.
// One gap stands for everything else in it, however many files that are.
func (s *scanner) secretFolder(name string, depth int) {
	if s.secret != "" {
		s.directory(name, depth)
		return
	}
	s.everyTurn() // The files before it are in no such folder.
	s.secret, s.secretLeft = name, false
	s.directory(name, depth)
	s.everyTurn()
	s.secret = ""
	if s.secretLeft {
		s.leaveOut(name)
	}
}

// leaveOut says in the report that something was not opened because of its name.
func (s *scanner) leaveOut(name string) {
	switch {
	case s.secret != "":
		s.secretLeft = true
	case s.options.System && inSystemFolder(name):
		s.system.secrets++
	default:
		s.run.Skip(s.locator(name), "sensitive input name excluded")
	}
}

// sensitive says if the name of a file or folder keeps it out. In a packed
// file the folders are packages of code, as in com/acme/credentials.
func (s *scanner) sensitive(name string, entry os.DirEntry) bool {
	if end := len(name) - len(".class"); s.options.Programs && end > 0 && strings.EqualFold(name[end:], ".class") {
		name = name[:end] + ".java" // A class such as SecretKey is code like its source.
	}
	if len(s.inside) != 0 {
		return !entry.IsDir() && engine.SensitiveName(path.Base(name)) && !isMetadataInput(entry.Name())
	}
	if entry.IsDir() {
		return engine.SensitiveName(name) || engine.SensitiveName(name+"/") // Also a folder such as secrets.js.
	}
	return engine.SensitiveName(name) && !isMetadataInput(name)
}

func isMetadataInput(name string) bool {
	base := strings.ToLower(path.Base(name))
	return materialKind(name) != "" && !engine.SensitiveName(path.Dir(name)) && !engine.SensitiveName(path.Dir(name)+"/") &&
		!strings.Contains(base, ".env") && !strings.Contains(base, "credential") && !strings.Contains(base, "secret")
}

func (s *scanner) contextParser(parse func(context.Context, []byte, int) ([]engine.Observation, bool, string)) textReader {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		return parse(s.ctx, content, limit)
	}
}

// A laterFile waits until the other files are read.
type laterFile struct {
	name  string
	entry os.DirEntry
}

// readLast says if a file is of a kind that can be large in number and size
// without much cryptography. It is read last, so that it never takes the room
// of the others.
func readLast(name string) bool {
	if terraform, _ := terraformInput(name); terraform {
		return true
	}
	switch sourceLanguage(name) {
	case "c", "php", "ruby", "swift", "solidity", "kubernetes":
		return true
	}
	return false
}

// readerFailed is for a mistake in a reader of this tool.
const readerFailed = "the reader of this file failed, please report it with a small example"

// file reads one file. A mistake in one of the readers costs what comes from
// this file and not the whole report, which lists the file as not read.
func (s *scanner) file(name string, entry os.DirEntry) {
	if !panicsEndScan {
		defer func() {
			if recover() != nil {
				s.run.Skip(s.locator(name), readerFailed)
			}
		}()
	}
	s.oneFile(name, entry)
}

// A textReader finds what is in a text, up to a number of findings. It says if
// there was more, and why the text could not be read.
type textReader = func([]byte, int) ([]engine.Observation, bool, string)

// codeReader is the reader for a file with source code, or nil for another one.
func (s *scanner) codeReader(name string, outside *outsideNames) textReader {
	if sourceLanguage(name) == "ruby" { // Also a Rakefile, which has no ending.
		return rubySource(withRubyFile(withOutside(s.ctx, outside), s.ruby, name))
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs":
		return s.scanScript
	case ".jsx":
		return boundedSource(s.ctx, "javascript")
	case ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte":
		return boundedSource(s.ctx, "typescript")
	case ".py":
		return boundedSource(withPythonFile(s.ctx, s.python, name), "python")
	case ".java", ".kt", ".kts":
		return javaSource(s.ctx) // Kotlin is written as Java first.
	case ".cs":
		return boundedSource(s.ctx, "csharp")
	case ".rs":
		return boundedSource(withRustFile(s.ctx, s.crates, name), "rust")
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm":
		return boundedSource(withCFile(s.ctx, s.includes, name), "c")
	case ".php":
		return boundedSource(withPage(s.ctx, name), "php")
	case ".swift":
		return swiftSource(withOutside(s.ctx, outside))
	case ".sol":
		return boundedSource(s.ctx, "solidity")
	case ".go":
		return s.contextParser(scanGoSource)
	}
	return nil
}

func (s *scanner) oneFile(name string, entry os.DirEntry) {
	if !s.last && s.probe == nil && len(s.inside) == 0 && (readLast(name) || s.options.Programs && !knownInput(name)) {
		s.later = append(s.later, laterFile{name, entry})
		return
	}
	if len(s.inside) == 0 && programFiles[path.Base(name)] {
		if s.shared.programs == nil {
			s.shared.programs = map[string]bool{}
		}
		s.shared.programs[path.Dir(name)] = true
	}
	siteDirectory := s.siteRoot || inSiteSettingsDirectory(name)
	if siteDirectory && excludedSiteSettingsInput(name) {
		s.run.Coverage.Excluded++
		return
	}
	if kind := materialKind(name); kind != "" && isMetadataInput(name) {
		s.metadata(name, entry, kind)
		return
	}
	if s.options.P256 && (name == s.options.CertificateFile || moreCertificates[strings.ToLower(path.Ext(name))]) {
		s.metadata(name, entry, "certificate")
		return
	}
	var scan textReader
	isCode := false // Its first reading can be there already.
	outside := &outsideNames{shared: &s.shared, family: sharedFamily(sourceLanguage(name)), file: name}
	namedSettings := namedServerSettings(name)
	extension := path.Ext(name)
	if s.options.Programs && s.program(name, entry) {
		return
	}
	appManifest := appManifest(entry.Name())
	settings := namedSettings || strings.EqualFold(extension, ".conf") ||
		siteDirectory && (extension == "" || domainSiteSettingsName(entry.Name()))
	terraform, terraformInJSON := terraformInput(name)
	switch {
	case terraformInJSON:
		scan = s.contextParser(scanTerraformJSONContext)
	case terraform:
		scan = s.contextParser(scanTerraformContext)
	case entry.Name() == "package.json":
		scan = scanManifest
	case entry.Name() == "package-lock.json":
		scan = scanLock
	case entry.Name() == "requirements.txt":
		scan = s.contextParser(scanPythonRequirementsContext)
	case entry.Name() == "pyproject.toml":
		scan = s.contextParser(scanPyprojectContext)
	case entry.Name() == "poetry.lock" || entry.Name() == "uv.lock" || entry.Name() == "pdm.lock":
		scan = s.contextParser(scanPythonLockContext)
	case entry.Name() == "Pipfile.lock":
		scan = s.contextParser(scanPipfileLockContext)
	case entry.Name() == "pom.xml":
		scan = s.contextParser(scanMavenContext)
	case entry.Name() == "build.gradle":
		scan = s.contextParser(scanGradleContext)
	case entry.Name() == gradleKotlin: // It names libraries, and is a program too.
		scan = javaSource(s.ctx)
	case entry.Name() == "gradle.lockfile":
		scan = s.contextParser(scanGradleLockContext)
	case nugetProject(entry.Name()):
		scan = s.contextParser(scanNuGetProjectContext)
	case entry.Name() == "packages.config":
		scan = s.contextParser(scanPackagesConfigContext)
	case entry.Name() == "packages.lock.json":
		scan = s.contextParser(scanNuGetLockContext)
	case entry.Name() == "Cargo.toml":
		scan = s.contextParser(scanCargoManifestContext)
	case entry.Name() == "Cargo.lock":
		scan = s.contextParser(scanCargoLockContext)
	case entry.Name() == "composer.json":
		scan = s.contextParser(scanComposerContext)
	case entry.Name() == "composer.lock":
		scan = s.contextParser(scanComposerLockContext)
	case entry.Name() == "vcpkg.json":
		scan = s.contextParser(scanVcpkgContext)
	case appManifest != nil:
		scan = s.contextParser(appManifest)
	case entry.Name() == "go.mod":
		scan = scanGoManifestContext(s.ctx, "go_mod")
	case entry.Name() == "go.sum":
		scan = scanGoManifestContext(s.ctx, "go_sum")
	case entry.Name() == "pnpm-lock.yaml" || entry.Name() == "npm-shrinkwrap.json" || entry.Name() == "bun.lockb":
		s.run.Skip(s.locator(name), "dependency lockfile format is outside npm package-lock scope")
		return
	case settings:
	default:
		if scan = s.codeReader(name, outside); scan != nil {
			isCode = true
			break
		}
		switch strings.ToLower(path.Ext(name)) {
		case ".yaml", ".yml":
			read := s.yamlInput(name, entry)
			if read == nil {
				s.run.Coverage.Excluded++
				return
			}
			scan = s.contextParser(read)
		case ".toml":
			read := scanProxyTOML(name, s.options.P256)
			if s.probe == nil && !s.proxyInput(name, s.fileHead(name, entry), read) {
				s.run.Coverage.Excluded++
				return
			}
			scan = s.contextParser(read)
		case ".zip", ".tar", ".tgz", ".gz", ".7z", ".rar", ".lock":
			s.run.Skip(s.locator(name), "source or archive type is outside the selected parser scope")
		default:
			s.run.Coverage.Excluded++
			s.noteUnread(name)
			s.scriptNames(name, entry)
		}
	}
	settings = settings && scan == nil
	if scan == nil && !settings {
		return
	}
	if s.probe != nil {
		*s.probe = true
		return
	}
	s.run.Coverage.Selected++
	locator := s.locator(name)
	if !entry.Type().IsRegular() {
		s.run.Skip(locator, "selected input is not a regular file")
		return
	}
	if counted, read := s.counted[name]; read {
		s.readBytes -= counted // Read before for its names: it counts once.
	}
	remaining := s.options.MaxTotalBytes - s.readBytes
	if remaining == 0 {
		s.stop(totalBytesGap)
		return
	}
	limit := min(s.options.MaxFileBytes, remaining)
	before := s.readBytes
	ahead := s.takeAhead(name, isCode && !settings, limit)
	var content []byte
	reason := ""
	if ahead != nil {
		content = ahead.content
		s.readBytes += ahead.job.bytes
	} else {
		content, reason = s.readFile(name, limit, settings, siteDirectory)
	}
	if readAhead(name) {
		s.counted[name] = s.readBytes - before
	}
	if s.ctx.Err() != nil {
		s.stop("scan deadline reached")
		return
	}
	if reason == nonTextSiteSettingsScope || reason == unrecognizedSiteSettingsScope {
		s.run.Coverage.Selected--
		s.run.Coverage.Excluded++
		if reason == unrecognizedSiteSettingsScope {
			s.run.Coverage.PartOnly = append(s.run.Coverage.PartOnly, locator)
		}
		return
	}
	if reason != "" && reason != protectedSettingsGap {
		s.run.Skip(locator, reason)
		return
	}

	var first firstReading
	text, language := content, sourceLanguage(name)
	where := s.facts(name)
	outside.test, outside.text = where.context != "", content
	if !settings && outside.family != "" {
		if ahead == nil || !s.shared.join(name, ahead.constants) {
			s.shared.read(s.ctx, name, language, where.context, content)
		}
	}
	if ahead != nil {
		text, language = ahead.text, ahead.language
	} else {
		text, language = asRead(s.ctx, name, language, content, settings)
	}
	findingsLeft := s.room()
	if settings {
		var recognized bool
		first.values = text
		first.observations, first.overflow, recognized = settingsReaderFor(name)(s.ctx, content, findingsLeft, s.options.P256)
		if s.ctx.Err() != nil && reason == "" {
			reason = sourceDeadlineGap
		}
		if (siteDirectory || !namedSettings) && !recognized && reason == "" {
			s.run.Coverage.Selected--
			s.run.Coverage.Excluded++
			return
		}
	} else {
		if ahead != nil {
			first = ahead.first
			s.adds(ahead.job)
		} else {
			first = s.readCode(name, language, content, text, scan, findingsLeft)
		}
		if reason = first.reason; reason == notKubernetes || reason == notProxy {
			s.run.Coverage.Selected--
			s.run.Coverage.Excluded++
			return
		}
	}
	observations, inventory, named, overflow, values := first.observations, first.inventory, first.named, first.overflow, first.values
	if len(observations)+len(inventory)+len(named) != 0 {
		s.comes(locator)
	}
	file := readFile{locator, language, content, text, values, settings, false, where}
	var second *secondReading
	if ahead != nil {
		second = ahead.second
	}
	finish := func() {
		if file.waited {
			s.waitingFound -= len(observations)
		}
		findingsLeft := s.room()
		if second == nil || len(second.observations) >= findingsLeft {
			second = s.readSecond(name, text, language, outside, first, scan, findingsLeft)
		}
		s.chooses, s.moved = second.chooses, second.moved
		observations, inventory, named, overflow := second.observations, second.inventory, second.named, second.overflow
		if overflow = overflow || len(observations) > findingsLeft; len(observations) > findingsLeft {
			observations = observations[:max(0, findingsLeft)]
		}
		s.finish(name, file, ahead, reason, overflow, observations, inventory, named)
	}
	if reason == "" && !overflow && s.ctx.Err() == nil && first.open() && s.waits(name, language, content, text, values) {
		file.waited = true
		s.waitingFound += len(observations)
		waiting := waitingFile{name: name, finish: finish}
		if language == "csharp" {
			waiting.usings = usingsForAll(content)
		}
		if isCode {
			waiting.look = func(s *scanner) {
				outside := &outsideNames{shared: &s.shared, family: outside.family, file: name, test: outside.test, text: outside.text}
				second = s.readSecond(name, text, language, outside, first, s.codeReader(name, outside), s.options.MaxFindings)
			}
		}
		s.waiting = append(s.waiting, waiting)
		return
	}
	finish()
}

// room is how many findings can still be added. Those of the files that wait
// have their place already.
func (s *scanner) room() int {
	return max(0, s.options.MaxFindings-len(s.run.Observations)-s.waitingFound)
}

// A readFile is a source file after its first reading.
type readFile struct {
	locator, language     string
	content, text, values []byte // As it is, as its reader takes it, and with its constants in place.
	settings              bool
	waited                bool // For the other files. It was read in time.
	where                 fileFacts
}

// finish puts what is known of a file into the report.
func (s *scanner) finish(name string, file readFile, ahead *aheadFile, reason string, overflow bool, observations, inventory, named []engine.Observation) {
	locator, language, content, text, values, settings, where := file.locator, file.language, file.content, file.text, file.values, file.settings, file.where
	if s.ctx.Err() != nil && reason == "" && !file.waited {
		reason = sourceDeadlineGap
	}
	switch {
	case reason != "":
		s.run.Skip(locator, engine.InterruptionReason(s.ctx, reason))
	case overflow:
		s.run.Skip(locator, "observation budget reached")
	default:
		s.run.Coverage.Checked++
	}
	if !settings && reason != jsEncodingGap && sourceLanguage(name) == "javascript" && !strings.EqualFold(path.Ext(name), ".jsx") {
		// The supervised reader of JavaScript knows only the built-in rules.
		more := s.options.Rules.scan(s.ctx, "javascript", values, s.room()-len(observations))
		observations = append(observations, more...)
	}
	if language == "rust" {
		if ahead != nil && ahead.brings != nil {
			s.crates.keep(name, ahead.brings)
		} else {
			s.crates.see(name, content, where.context)
		}
		if where.context == "" && len(observations)+len(named)+len(inventory) != 0 {
			s.rustFiles[locator] = name
		}
	}
	where.read(s.ctx, content, settings, slices.Concat(observations, named, inventory, s.moved))
	if language == "java" && !settings && reason == "" {
		s.java.read(s.ctx, text, locator, sourceLanguage(name) == "kotlin", func(lines []int) fileFacts { return where.kept(s.ctx, content, lines) })
	}
	for i := range s.moved {
		s.moved[i].Locator = locator
		where.annotate(&s.moved[i])
	}
	if language == "javascript" || language == "typescript" {
		besideInScript(observations)
	}
	if slices.ContainsFunc(observations, func(item engine.Observation) bool { return item.Reason == classicalWithNew }) {
		joinHybrids(s.ctx, text, language, observations, inventory)
	}
	reported := [3]int{len(s.run.Observations), len(s.names), len(s.inventory)}
	s.report(locator, where, observations, named, inventory)
	s.indexed(name, content, values, where.context, ahead, reported)
	if overflow {
		s.stop("observation budget reached")
	}
	if s.ctx.Err() != nil {
		s.stop("scan deadline reached during parsing")
	}
}

// withChoices reads the file again for the calls that get one of several
// methods. See choices.go.
func (s *scanner) withChoices(name string, text, values []byte, language string, outside *outsideNames, cloud map[calledKey]bool, scan textReader, observations, inventory, named []engine.Observation, findingsLeft int) (found, listed, names []engine.Observation, overflow bool) {
	first := [3][]engine.Observation{slices.Clone(observations), slices.Clone(inventory), slices.Clone(named)}
	if !s.shared.guarded(name, func() {
		found, listed, names = s.chosenIn(name, text, values, language, outside, cloud, scan, observations, inventory, named, findingsLeft)
	}) {
		s.chooses, s.moved = false, nil
		return first[0], first[1], first[2], false
	}
	if len(found) > findingsLeft { // The other files need room too.
		s.shared.leaves(name, choicesFull)
		s.chooses, s.moved = false, nil
		return first[0], first[1], first[2], false
	}
	return found, listed, names, false
}

func (s *scanner) chosenIn(name string, text, values []byte, language string, outside *outsideNames, cloud map[calledKey]bool, scan textReader, observations, inventory, named []engine.Observation, findingsLeft int) (found, listed, names []engine.Observation) {
	choices := readChoices(withOutside(s.ctx, outside), values, language, s.choiceBounds())
	if choices == nil {
		return observations, inventory, named
	}
	s.chooses = len(choices.sites) != 0
	script := sourceLanguage(name) == "javascript" && !strings.EqualFold(path.Ext(name), ".jsx")
	chosen := s.chosenBy(choices, slices.Concat(observations, inventory, named), cloud, !sameText(text, values), func(content []byte) []engine.Observation {
		found, full, gap := scan(content, s.options.MaxFindings)
		if gap != "" || full {
			return nil
		}
		if script {
			found, _ = s.withMoreScript(content, found, s.options.MaxFindings)
		}
		counted, listed, curves := splitInventory(found)
		counted, listed, curves, _ = s.withNames(content, content, language, counted, listed, curves, s.options.MaxFindings)
		return slices.Concat(counted, listed, curves)
	})
	if s.ctx.Err() != nil {
		return observations, inventory, named
	}
	if chosen.gap != noGap {
		s.shared.leaves(name, chosen.gap)
	}
	observations, inventory, named, s.moved = chosen.apply(observations, inventory, named)
	return observations, inventory, named
}

// chosenBy reads the choices. The setting of a cloud service counts where it
// stands, also in a table, so it does not come again with the call. cloud has
// those of the first reading.
func (s *scanner) chosenBy(choices *fileChoices, first []engine.Observation, cloud map[calledKey]bool, constants bool, again func([]byte) []engine.Observation) chosenFindings {
	return choices.read(first, constants, func(content []byte) []engine.Observation {
		defer s.choiceBounds().took(time.Now())
		s.cloud = nil
		return slices.DeleteFunc(again(content), func(item engine.Observation) bool {
			key := methodOnly(item)
			return cloud[key] && s.cloud[key]
		})
	})
}

// withMoreScript adds what the second reader of JavaScript finds.
func (s *scanner) withMoreScript(content []byte, observations []engine.Observation, findingsLeft int) ([]engine.Observation, bool) {
	more, overflow := moreScript(s.ctx, content, findingsLeft-len(observations))
	more = slices.DeleteFunc(more, func(item engine.Observation) bool { // In a file with a mistake, both readers list createHash('sha256').
		return item.Kind == engine.Inventory && item.Algorithm != "" && slices.ContainsFunc(observations, func(other engine.Observation) bool {
			return other.Kind == item.Kind && other.Line == item.Line && other.Algorithm == item.Algorithm
		})
	})
	if observations = append(observations, more...); usesNewAgreement(observations) {
		besideNewMethod(observations) // The two readers see half of the file each.
	}
	return observations, overflow
}

func (s *scanner) scanScript(content []byte, limit int) ([]engine.Observation, bool, string) {
	if s.options.JavaScriptParser != nil {
		return s.options.JavaScriptParser(s.ctx, content, limit)
	}
	return scanJavaScriptContext(s.ctx, content, limit)
}

// withNames adds what the settings for TLS and the names in a source file show.
// In values the constants of the file are in the places that use them.
func (s *scanner) withNames(content, values []byte, language string, observations, inventory, curves []engine.Observation, findingsLeft int) (found, listed, named []engine.Observation, overflow bool) {
	before := slices.Concat(observations, inventory)
	more := tlsSettings(s.ctx, values, language, before, s.options.MaxFindings)
	all, names := namedMethodsAnd(s.ctx, content, values, language, observations, s.options.MaxFindings)
	names, all = withoutListed(names, inventory), withoutListed(all, inventory)
	keys, read := cloudKeys(s.ctx, values, language, slices.Concat(before, more, all), s.options.MaxFindings)
	s.cloud = map[calledKey]bool{}
	for _, item := range keys {
		s.cloud[methodOnly(item)] = true
	}
	settings, listedSettings, namedSettings := splitInventory(append(more, keys...))
	uses, listedNames, _ := splitInventory(all) // The list takes no room from the findings.
	named = append(names, withoutSame(curves, slices.Concat(observations, uses, names))...)
	settings = withoutPurpose(settings, uses)
	named = withoutPurpose(named, settings) // A setting says more than its name.
	read = append(read, keys...)
	named = slices.DeleteFunc(named, func(item engine.Observation) bool {
		return slices.ContainsFunc(read, func(key engine.Observation) bool {
			return key.Line == item.Line && key.Algorithm == item.Algorithm && key.Parameter == item.Parameter
		})
	})
	named = append(named, withoutSame(namedSettings, named)...)
	uses = append(settings, uses...)
	room := findingsLeft - len(observations)
	overflow = len(uses) > room
	observations = append(observations, uses[:min(len(uses), room)]...)
	inventory = slices.Concat(withoutOpen(inventory, all), listedSettings, listedNames)
	sort.SliceStable(observations, func(i, j int) bool { return observations[i].Line < observations[j].Line })
	return observations, inventory, named, overflow
}

// report adds what a file shows. What is only named or listed waits, so that
// it never takes the room of other findings.
func (s *scanner) report(locator string, where fileFacts, observations, named, inventory []engine.Observation) {
	for _, observation := range observations {
		if s.work != nil {
			s.work.findings++
		}
		observation.Locator = locator
		where.annotate(&observation)
		s.run.Add(observation)
	}
	for _, name := range named {
		if len(s.names) >= s.options.MaxFindings {
			s.namesLeft++
			continue
		}
		name.Locator = locator
		where.annotate(&name)
		s.names = append(s.names, name)
	}
	for _, item := range inventory {
		if len(s.inventory) >= s.options.MaxFindings {
			s.inventoryLeft = true
			break
		}
		item.Locator = locator
		where.annotate(&item)
		s.inventory = append(s.inventory, item)
	}
}

// splitInventory takes out what is there for the inventory only, and what is
// only named.
func splitInventory(found []engine.Observation) (counted, inventory, named []engine.Observation) {
	for _, item := range found {
		switch item.Kind {
		case engine.Inventory:
			inventory = append(inventory, item)
		case engine.Named:
			named = append(named, item)
		default:
			counted = append(counted, item)
		}
	}
	return counted, inventory, named
}

// withoutOpen leaves out a call that names no method when another reader found
// the method on the line, as in jwtVerify(token, key, {algorithms: ['ES256']}).
func withoutOpen(inventory, uses []engine.Observation) []engine.Observation {
	type use struct {
		line    int
		purpose string
	}
	seen := map[use]bool{}
	for _, item := range uses {
		if item.Algorithm != "" {
			seen[use{item.Line, item.Purpose}] = true
		}
	}
	return slices.DeleteFunc(inventory, func(item engine.Observation) bool { return item.Algorithm == "" && seen[use{item.Line, item.Purpose}] })
}

// withoutListed leaves out what the list has on the same line already. Findings
// that count stay, and so do the names of old methods such as HMAC-SHA-1,
// because the list is not in every report.
func withoutListed(found, inventory []engine.Observation) []engine.Observation {
	return slices.DeleteFunc(found, func(item engine.Observation) bool {
		old := strings.HasSuffix(item.Algorithm, "SHA-1") || strings.HasSuffix(item.Algorithm, "MD5")
		return (item.Kind == engine.Inventory || item.Kind == engine.Named && !old) && item.Algorithm != "" && slices.ContainsFunc(inventory, func(other engine.Observation) bool {
			return other.Line == item.Line && other.Algorithm == item.Algorithm
		})
	})
}

// withoutSame leaves out a name that a finding on the line says already, or
// that is there twice.
func withoutSame(names, found []engine.Observation) []engine.Observation {
	type method struct {
		line                 int
		algorithm, parameter string
	}
	seen := map[method]bool{}
	for _, item := range found {
		seen[method{item.Line, item.Algorithm, item.Parameter}] = true
	}
	return slices.DeleteFunc(names, func(item engine.Observation) bool {
		key := method{item.Line, item.Algorithm, item.Parameter}
		again := seen[key]
		seen[key] = true
		return again
	})
}

// withoutPurpose leaves out what is on the line already, for the same purpose.
func withoutPurpose(items, found []engine.Observation) []engine.Observation {
	type method struct {
		line                          int
		algorithm, parameter, purpose string
	}
	seen := map[method]bool{}
	for _, item := range found {
		seen[method{item.Line, item.Algorithm, item.Parameter, item.Purpose}] = true
	}
	return slices.DeleteFunc(items, func(item engine.Observation) bool {
		return seen[method{item.Line, item.Algorithm, item.Parameter, item.Purpose}]
	})
}

func (s *scanner) readFile(name string, limit int64, settings, siteDirectory bool) ([]byte, string) {
	file, err := s.open(name)
	if err != nil {
		return nil, "file could not be opened within the source root"
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return nil, "selected input is not a regular file"
	}
	probeSiteSettings := settings && siteDirectory
	if before.Size() > limit && !probeSiteSettings {
		return nil, fileByteBudgetGap
	}
	reader := &io.LimitedReader{R: file, N: limit}
	var content []byte
	var protected bool
	var skip string
	switch {
	case probeSiteSettings:
		content, protected, skip, err = readSiteSettings(s.ctx, reader, before.Size(), s.options.MaxSiteProbeBytes)
	case settings:
		content, protected, err = readSettingsPrefix(s.ctx, reader)
	default:
		content, err = readWhole(reader, min(before.Size(), limit))
	}
	s.readBytes += limit - reader.N
	after, statErr := file.Stat()
	if err != nil || statErr != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) ||
		(!protected && skip == "" && int64(len(content)) != before.Size()) {
		return nil, "file changed or could not be read completely"
	}
	if skip != "" {
		return nil, skip
	}
	if protected {
		return content, protectedSettingsGap
	}
	return pageCode(s.ctx, name, content), ""
}

// readWhole reads a file of a known size in one step. io.ReadAll begins with
// 512 bytes and copies them each time it needs more room.
func readWhole(input io.Reader, size int64) ([]byte, error) {
	content := bytes.NewBuffer(make([]byte, 0, size+bytes.MinRead))
	_, err := content.ReadFrom(input)
	return content.Bytes(), err
}

// readAhead says if a file can be read for another one, before its own turn.
func readAhead(name string) bool {
	return path.Ext(name) == ".rs" || path.Ext(name) == ".py" || path.Ext(name) == ".rb" || cHeaderFile(name)
}

// moduleFile reads a Rust module file that another file names, as in
// use super::ring_like::signature;, or a header of C. It counts in the byte
// budget, and a large file is left out.
func (s *scanner) moduleFile(name string) ([]byte, bool) {
	if s.ignore.match(s.ctx, name).reason != "" {
		return nil, false // A file that the ignore file names is not read for this.
	}
	return s.rustOwner(name)
}

// rustOwner reads such a file also when the ignore file names it, to see which
// modules it has.
func (s *scanner) rustOwner(name string) ([]byte, bool) {
	if !readAhead(name) || engine.SensitiveName(name) || s.ctx.Err() != nil {
		return nil, false
	}
	limit := min(s.options.MaxFileBytes, s.options.MaxTotalBytes-s.readBytes, moduleFileBytes)
	if limit <= 0 {
		return nil, false
	}
	before := s.readBytes
	content, gap := s.readFile(name, limit, false, false)
	if _, read := s.counted[name]; read {
		s.readBytes = before // It was read and counted as a file of the check.
	} else {
		s.counted[name] = s.readBytes - before
		s.modules = append(s.modules, moduleRead{name, s.readBytes - before})
	}
	return content, gap == ""
}

// markRustTests marks what is in Rust files that only tests have. It comes at
// the end, when it is known what each file uses.
func (s *scanner) markRustTests() {
	all := s.listed == nil && s.only == "" // Every file was read.
	for _, found := range [][]engine.Observation{s.run.Observations, s.names, s.inventory} {
		for i := range found {
			name, rust := s.rustFiles[found[i].Locator]
			if !rust || found[i].Context != "" || !s.crates.onlyInTests(name) {
				continue
			}
			if !all {
				if !s.otherRustFiles() {
					return
				}
				all = true
				if !s.crates.onlyInTests(name) {
					continue
				}
			}
			if s.ctx.Err() != nil {
				s.stop("scan deadline reached") // What is left counts.
				return
			}
			found[i].Context = "test"
		}
	}
}

// otherRustFiles reads what the files that are not on the list say about
// others. It says if that is known for all of them.
func (s *scanner) otherRustFiles() bool {
	if s.root == nil {
		return false
	}
	entries := 0
	err := fs.WalkDir(s.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if entries++; err != nil || s.ctx.Err() != nil || entries > s.options.MaxEntries {
			return cmp.Or(err, s.ctx.Err(), fs.ErrInvalid)
		}
		if entry.IsDir() && (entry.Name() == ".git" || entry.Name() == "node_modules") {
			return fs.SkipDir
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".rs") || engine.SensitiveName(name) || s.crates.modules[name] != nil {
			return nil
		}
		content, gap := s.readFile(name, min(s.options.MaxFileBytes, s.options.MaxTotalBytes-s.readBytes), false, false)
		if gap != "" {
			return fs.ErrInvalid
		}
		s.crates.see(name, content, fileContext(name))
		return nil
	})
	s.crates.tests, s.crates.users = map[string]bool{}, map[string]map[string][]string{} // Ask again.
	return err == nil
}

// moduleFileBytes is the most of a module file that is read for its names.
const moduleFileBytes = 1 << 20

// contextReader stops at the deadline of the scan.
type contextReader struct {
	ctx   context.Context
	input io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(data)
}

// moreCertificates are endings that only quantum-check p256 reads.
var moreCertificates = map[string]bool{".cert": true, ".chain": true, ".ca-bundle": true}

func (s *scanner) metadata(name string, entry os.DirEntry, kind string) {
	if s.probe != nil {
		*s.probe = true
		return
	}
	s.run.Coverage.Selected++
	locator := s.locator(name)
	s.comes(locator)
	if !entry.Type().IsRegular() {
		s.run.Skip(locator, "selected metadata input is not a regular file")
		return
	}
	budget := min(s.options.MaxFileBytes, s.options.MaxTotalBytes-s.readBytes)
	if budget <= 0 {
		s.stop(totalBytesGap)
		return
	}
	if s.room() == 0 {
		s.stop("observation budget reached")
		return
	}
	file, err := s.open(name)
	if err != nil {
		s.run.Skip(locator, "metadata file could not be opened within the source root")
		return
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > budget {
		s.run.Skip(locator, "metadata file is unavailable or exceeds the read budget")
		return
	}
	reader := &io.LimitedReader{R: contextReader{s.ctx, file}, N: before.Size()}
	items, gaps := readMaterial(reader, kind, before.Size(), s.room())
	if s.ctx.Err() != nil {
		gaps = append(gaps, blocksLeft)
	}
	s.readBytes += before.Size() - reader.N
	after, err := file.Stat()
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		s.run.Skip(locator, "metadata file changed during collection")
		return
	}
	for _, gap := range gaps {
		s.run.Skip(locator, gap)
	}
	if len(items) == 0 {
		return
	}
	s.run.Coverage.Checked++
	for _, item := range items {
		// A certificate with an old signature takes the place of two.
		if s.room() == 0 {
			s.stop("observation budget reached")
			return
		}
		s.material(name, locator, item)
	}
}

// material adds what one block of a file holds.
func (s *scanner) material(name, locator string, item engine.Observation) {
	if s.options.System && !s.options.TrustStore && s.system.authority(name, item) {
		return
	}
	item.Locator = locator
	if !s.options.P256 {
		item.Certificate = nil
	} else if item.Signature != "" && s.options.ShowPaths && engine.PlainPath(name) {
		item.Locator = name // A certificate is public, also in a file that ends in .pem.
	}
	if item.Signature != "" {
		item.FileExtension = strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))
	}
	if !s.options.CertificateNames {
		item.Subject, item.Issuer = "", ""
	}
	where := s.facts(name)
	where.annotate(&item)
	s.run.Add(item)
	if signature, weak := weakSignature(item); weak {
		if s.room() == 0 {
			s.stop("observation budget reached")
			return
		}
		signature.Locator = locator
		signature.Fingerprint = item.Fingerprint
		where.annotate(&signature)
		signature.Fingerprint = ""
		s.run.Add(signature)
	}
}
