// SPDX-License-Identifier: Apache-2.0

package code

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A check with Options.Programs also looks into software that comes without
// its source code: Java archives and classes, programs for .NET, programs
// written in Go, and other programs for a processor. A packed file counts as a
// folder, so a class in it is shown as app.jar/com/acme/Keys.java.

// DefaultProgramBytes is the largest program that a check reads.
const DefaultProgramBytes = 512 << 20

// ProgramDefaults are the options of a check of software without its source
// code. It is larger than source code and has more files.
func ProgramDefaults() Options {
	options := Defaults()
	options.Programs = true
	options.MaxProgramBytes = DefaultProgramBytes
	options.MaxEntries = 1_000_000
	options.MaxTotalBytes = 8 << 30
	options.MaxDepth = 100
	options.MaxFindings = 100_000
	return options
}

const archiveGap = "packed file could not be opened"

var programLimits = []string{
	"Compiled programs show the calls that they make to known cryptographic libraries: Java and .NET by their instructions, Go by its table of functions, and other programs by the functions that they take from other files.",
	"Not visible in a compiled program: calls by reflection, names that are put together while it runs, code that was scrambled or packed, native code made ahead of time from Java or .NET, Android DEX files and compiled Python. A program that brings its own cryptography shows known tables and version texts only.",
}

// A packedFiles is a packed file whose files are checked like a folder.
type packedFiles struct {
	name  string
	files fs.FS
}

// A programUnit is a part of a compiled program that comes from one source
// file, with its calls written down as source code.
type programUnit struct {
	file     string // Below the program. Empty for the program itself.
	language string
	calls    []programCall
	context  string
}

func packed(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear", ".aar", ".zip", ".whl", ".nupkg":
		return true
	}
	return false
}

// knownInput says if a name has a reader of its own, so it is no program.
func knownInput(name string) bool {
	base := path.Base(name)
	return sourceLanguage(name) != "" || materialKind(name) != "" || namedServerSettings(name) || strings.EqualFold(path.Ext(name), ".conf") ||
		base == "package.json" || base == "package-lock.json" || strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".xml") || strings.HasSuffix(base, ".toml") ||
		appManifest(base) != nil
}

// SizeLimit is the most bytes of a file with this name that a check reads.
func (o Options) SizeLimit(name string) int64 {
	if !o.Programs || knownInput(name) {
		return o.MaxFileBytes
	}
	if o.MaxProgramBytes <= 0 {
		return max(DefaultProgramBytes, o.MaxFileBytes)
	}
	return max(o.MaxProgramBytes, o.MaxFileBytes)
}

// MaybeProgram says if a file that no other reader wants can be a program. Its
// first bytes tell.
func MaybeProgram(name string, options Options) bool {
	return options.Programs && !knownInput(name) && !engine.SensitiveName(path.Dir(name)+"/")
}

// Program says if the first bytes of a file are those of a program.
func Program(head []byte) bool { return programKind(head) != "" }

// onlyFile checks one file in place of a folder. The user named it, so its
// name does not keep it out.
func (s *scanner) onlyFile() {
	info, err := fs.Stat(s.root.FS(), s.only)
	if err != nil {
		s.run.Skip(s.locator(s.only), "file could not be opened within the source root")
		return
	}
	s.run.Coverage.Visited++
	s.file(s.only, fs.FileInfoToDirEntry(info))
}

// program checks a file when it is a compiled program or a packed file. It
// gives false for any other file.
func (s *scanner) program(name string, entry os.DirEntry) bool {
	lower := strings.ToLower(path.Base(name))
	class := strings.HasSuffix(lower, ".class")
	list := strings.HasSuffix(lower, ".deps.json") || lower == "pom.properties"
	switch {
	case packed(name) || class || list:
		if s.probe != nil {
			*s.probe = true
			return true
		}
	case s.probe != nil || knownInput(name) || !entry.Type().IsRegular():
		return false
	}
	if !entry.Type().IsRegular() {
		return false
	}
	file, err := s.open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false
	}
	locator := s.locator(name)
	if packed(name) {
		s.run.Coverage.Selected++
		s.packed(name, locator, file, info.Size())
		return true
	}
	head := make([]byte, 4)
	count, _ := io.ReadFull(file, head)
	kind := programKind(head[:count])
	if !class && !list && kind == "" {
		return false
	}
	s.run.Coverage.Selected++
	data, reason := s.rest(head[:count], file, info.Size())
	if reason == totalBytesGap {
		s.stop(totalBytesGap)
		return true
	}
	if reason != "" {
		s.run.Skip(locator, reason)
		return true
	}
	defer func() {
		// A damaged or hostile program can bring a reader into a state that nobody
		// thought of. The rest of the check goes on.
		if recover() != nil {
			s.run.Skip(locator, "program could not be read, because its content is not as expected")
		}
	}()
	switch {
	case class:
		s.class(name, data)
	case lower == "pom.properties":
		s.jarPackage(name, data)
	case list:
		s.dotnetPackages(name, data)
	default:
		s.native(name, data, kind)
	}
	if s.ctx.Err() != nil {
		s.stop("scan deadline reached during parsing")
	}
	return true
}

// rest reads what follows the first bytes of a file.
func (s *scanner) rest(head []byte, file io.Reader, size int64) ([]byte, string) {
	remaining := s.options.MaxTotalBytes - s.readBytes
	switch {
	case remaining <= 0 || size > remaining && size <= s.options.MaxProgramBytes:
		return nil, totalBytesGap
	case size > s.options.MaxProgramBytes:
		return nil, "program is larger than --max-program-bytes"
	}
	data := make([]byte, 0, size+1)
	data = append(data, head...)
	buffer := bytes.NewBuffer(data)
	count, err := io.Copy(buffer, io.LimitReader(contextReader{s.ctx, file}, size-int64(len(head))+1))
	s.readBytes += count + int64(len(head))
	if s.ctx.Err() != nil {
		return nil, engine.InterruptionReason(s.ctx, "scan deadline reached")
	}
	if err != nil || int64(buffer.Len()) != size {
		return nil, "file changed or could not be read completely"
	}
	return buffer.Bytes(), ""
}

// packed checks the files in a packed file like those of a folder.
func (s *scanner) packed(name, locator string, file fs.File, size int64) {
	source, direct := file.(io.ReaderAt)
	if !direct { // It is in another packed file.
		// The files that it is in stay in memory too, so they share one limit.
		data, reason := []byte(nil), "packed files in each other are larger than --max-program-bytes"
		if s.held+size <= s.options.MaxProgramBytes || s.held == 0 {
			data, reason = s.rest(nil, file, size)
		}
		if reason == totalBytesGap {
			s.stop(totalBytesGap)
			return
		}
		if reason != "" {
			s.run.Skip(locator, reason)
			return
		}
		source = bytes.NewReader(data)
		s.held += size
		defer func() { s.held -= size }()
	}
	files, err := zip.NewReader(source, size)
	if err != nil {
		s.run.Skip(locator, archiveGap)
		return
	}
	s.run.Coverage.Checked++
	for _, gap := range tidy(files) {
		s.run.Skip(locator, gap)
	}
	s.inside = append(s.inside, packedFiles{name, files})
	s.directory(name, strings.Count(name, "/")+1)
	s.inside = s.inside[:len(s.inside)-1]
}

// tidy leaves out what nobody can read, and the second of two files with one
// name, because a folder cannot hold them. It says what was left out.
func tidy(files *zip.Reader) (gaps []string) {
	name := func(file *zip.File) string {
		return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(file.Name, "\\", "/")), "/")
	}
	folders := map[string]bool{}
	for _, file := range files.File {
		if !file.FileInfo().IsDir() {
			for folder := path.Dir(name(file)); folder != "." && !folders[folder]; folder = path.Dir(folder) {
				folders[folder] = true
			}
		}
	}
	locked, double := false, false
	seen := map[string]*zip.File{}
	files.File = slices.DeleteFunc(files.File, func(file *zip.File) bool {
		if file.FileInfo().IsDir() {
			return true // The names of the files say it.
		}
		if file.Flags&1 != 0 {
			locked = true
			return true
		}
		first, known := seen[name(file)]
		if known || folders[name(file)] {
			double = double || !known || first.CRC32 != file.CRC32 || first.UncompressedSize64 != file.UncompressedSize64
			return true
		}
		seen[name(file)] = file
		return false
	})
	if locked {
		gaps = append(gaps, "packed file has files with a password, which were not read")
	}
	if double {
		gaps = append(gaps, "packed file has several files with one name, and only the first was read")
	}
	return gaps
}

// Classes in these places belong to a library that was copied into the archive.
var (
	cryptoClasses = regexp.MustCompile(`(?:^|/)(?:org/bouncycastle|com/google/crypto/tink|org/conscrypt|com/nimbusds|com/sun/crypto|sun/security|java/security|javax/crypto|org/jose4j|io/jsonwebtoken|com/auth0/jwt)/`)
	libraryJars   = regexp.MustCompile(`(?:^|/)(?:BOOT-INF|WEB-INF)/lib/[^/]+\.jar/|(?:^|/)(?:bcprov|bcpkix|bcutil|bctls|bcpg|conscrypt|nimbus-jose-jwt|tink)-[^/]*\.jar/`)
	dotnetSystem  = regexp.MustCompile(`^(?i:System|Microsoft|mscorlib|netstandard|WindowsBase|Newtonsoft\.Json)(?:\.|$)`)
)

func (s *scanner) class(name string, data []byte) {
	more, work := rulesFor(s.ctx, "java"), newProgramWork(s.ctx, s.options.MaxFileBytes)
	class, calls, err := readJavaClass(data, func(name string) bool {
		name = strings.ReplaceAll(name, "$", ".")
		return javaLibrary(name) || more.modules[name] || jwtPackage("java", name)
	}, work)
	if err != nil {
		s.run.Skip(s.locator(name), errClass.Error())
	} else {
		s.run.Coverage.Checked++
	}
	if work.full {
		s.run.Skip(s.locator(name), programTooMany)
	}
	if class == nil || len(calls) == 0 {
		return
	}
	// The source file has the name of the class that is around all others.
	base, _, _ := strings.Cut(strings.TrimSuffix(path.Base(name), path.Ext(name)), "$")
	if class.source != "" {
		base = strings.TrimSuffix(class.source, path.Ext(class.source))
	}
	context := ""
	if cryptoClasses.MatchString(name) || libraryJars.MatchString(name) {
		context = "vendored"
	}
	var lines []programCall
	for _, name := range class.imports {
		lines = append(lines, programCall{text: "import " + name + ";"})
	}
	calls = append(append(append(lines, programCall{text: "class P { void m() {"}), calls...), programCall{text: "}}"})
	s.unit(name, path.Join(path.Dir(name), base+class.extension()), "java_program", programUnit{language: "java", calls: calls, context: context})
}

// jarPackage reads which library an archive is, or has in it.
func (s *scanner) jarPackage(name string, data []byte) {
	s.run.Coverage.Checked++
	facts := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if key, value, found := strings.Cut(strings.TrimSpace(line), "="); found {
			facts[key] = value
		}
	}
	if id := facts["groupId"] + ":" + facts["artifactId"]; javaPackages[id] {
		s.packages(name, "", []engine.Observation{declaredDependency("java_program", id, facts["version"], "included")})
	}
}

// dotnetPackages reads the list of packages that comes with a .NET program.
func (s *scanner) dotnetPackages(name string, data []byte) {
	var list struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(engine.UTF8(data), &list); err != nil {
		s.run.Skip(s.locator(name), "list of .NET packages could not be read")
		return
	}
	s.run.Coverage.Checked++
	var found []engine.Observation
	for id, library := range list.Libraries {
		name, version, _ := strings.Cut(id, "/")
		if name, known := nugetPackage(name); known && library.Type == "package" {
			found = append(found, declaredDependency("dotnet_program", name, version, "included"))
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Package < found[j].Package })
	s.packages(name, "", found)
}

func (s *scanner) packages(name, context string, found []engine.Observation) {
	where := s.facts(name)
	if where.context == "" {
		where.context = context
	}
	s.add(s.locator(name), where, found)
}

// add puts findings into the report as long as there is room.
func (s *scanner) add(locator string, where fileFacts, found []engine.Observation) {
	observations, inventory, named := splitInventory(found)
	if room := max(0, s.options.MaxFindings-len(s.run.Observations)); len(observations) > room {
		s.report(locator, where, observations[:room], named, inventory)
		s.run.Skip(locator, "observation budget reached")
		s.stop("observation budget reached")
		return
	}
	s.report(locator, where, observations, named, inventory)
}

func (s *scanner) native(name string, data []byte, kind string) {
	locator := s.locator(name)
	work := newProgramWork(s.ctx, s.options.MaxFileBytes)
	program := readNative(data, kind, work)
	defer func() {
		if work.full {
			s.run.Skip(locator, programTooMany)
		}
	}()
	if program.broken != "" {
		s.run.Skip(locator, program.broken)
		if program.machine == "" && program.assembly == nil {
			return
		}
	} else {
		s.run.Coverage.Checked++
	}
	if s.ctx.Err() != nil {
		return
	}
	if program.assembly != nil {
		s.dotnet(name, program.assembly, work)
		return
	}
	context := ""
	if _, known := nativeLibrary(name); known != "" {
		context = "vendored" // It is one of the libraries itself.
	}
	s.packages(name, context, append(program.calls(), program.packages(data)...))
	info := goBuild(data)
	if info == nil && goTableIn(data) == nil {
		s.packages(name, context, nativeParts(data))
		return
	}
	var modules []engine.Observation
	origin := goOriginOf(info)
	if info != nil {
		for _, module := range info.Deps {
			used := module
			if module.Replace != nil {
				used = module.Replace
			}
			if goPackages[module.Path] {
				modules = append(modules, declaredDependency("go_program", module.Path, used.Version, "included"))
			}
		}
	}
	s.packages(name, context, modules)
	more := rulesFor(s.ctx, "go")
	units, gap := goProgramCalls(data, program.machine, program.text, origin, func(space string) bool { return goCallPackages[space] || more.modules[space] }, work)
	if gap != "" {
		s.run.Skip(locator, gap)
	}
	for _, unit := range units {
		s.unit(name, name+"/"+unit.file, "go_program", unit)
	}
}

func (s *scanner) dotnet(name string, program *assembly, work *programWork) {
	more := rulesFor(s.ctx, "csharp")
	context := ""
	if _, known := nugetPackage(program.name); known || dotnetSystem.MatchString(program.name) {
		context = "vendored"
	}
	program.calls(func(class string) bool {
		return csharpClassKnown(class) || more.modules[class] || jwtPackage("csharp", class)
	}, work,
		func(class string, calls []programCall, imports []string) {
			if start := strings.IndexByte(class, '<'); start >= 0 { // A class that the compiler made for a method.
				class = strings.TrimSuffix(class[:start], ".")
			}
			if class == "" {
				class = "Program"
			}
			// A class has a file of its own by custom. The program does not say its name.
			lines := []programCall{{text: "using " + dotnet + ";"}}
			for _, name := range imports {
				lines = append(lines, programCall{text: "using " + name[:max(0, strings.LastIndexByte(name, '.'))] + ";"})
			}
			calls = append(lines, calls...)
			s.unit(name, name+"/"+strings.ReplaceAll(class, ".", "/")+".cs", "dotnet_program", programUnit{language: "csharp", calls: calls, context: context})
		})
}

// csharpClassKnown says if the rules for C# have calls of a class.
func csharpClassKnown(class string) bool {
	space, _, _ := strings.Cut(class, ".ECCurve")
	end := strings.LastIndexByte(space, '.')
	return end > 0 && (csharpSpaces[space[:end]] || space[:end] == csharpCertificates || csharpSpaces[space])
}

// unit reads the calls of one source file with the rules for source code. from
// is the file that is read, and name is the source file in it.
func (s *scanner) unit(from, name, source string, unit programUnit) {
	if s.stopped || len(unit.calls) == 0 {
		return
	}
	var text strings.Builder
	for _, call := range unit.calls {
		text.WriteString(call.text)
		text.WriteByte('\n')
	}
	content := []byte(text.String())
	scan := boundedSource(s.ctx, unit.language)
	if unit.language == "go" {
		scan = s.contextParser(scanGoSource)
	}
	if len(s.inside) != 0 && strings.HasPrefix(from, s.inside[0].name+"/") {
		from = s.inside[0].name
	}
	locator := engine.LocatorIn(from, name, s.options.ShowPaths)
	room := max(0, s.options.MaxFindings-len(s.run.Observations))
	found, overflow, gap := scan(content, room)
	found, inventory, curves := splitInventory(found)
	var named []engine.Observation
	if !overflow {
		found, inventory, named, overflow = s.withNames(content, content, unit.language, found, inventory, curves, room)
	}
	if gap != "" {
		s.run.Skip(locator, engine.InterruptionReason(s.ctx, gap))
	}
	where := s.facts(name)
	where.context = s.facts(from).context
	if where.context == "" {
		where.context = unit.context
	}
	where.lines = func(line int) string { return "" }
	var all []engine.Observation
	type same struct {
		kind, algorithm, parameter, purpose, mode, padding, variant, reason string
		line, bits                                                          int
	}
	seen, methods := map[same]bool{}, map[string]bool{}
	for _, item := range slices.Concat(found, named, inventory) {
		call := unit.calls[min(max(item.Line-1, 0), len(unit.calls)-1)]
		item.Source, item.Line = source, call.line
		if item.Bits == 0 && item.Purpose == "key_generation" && slices.Contains([]string{"RSA", "DSA", "DH", "ECC"}, item.Algorithm) {
			item.Bits = call.bits
		}
		if item.Line == 0 { // Without lines, a method is shown once for each class.
			if item.Reason == furtherCall && methods[item.Algorithm+item.Purpose] {
				continue
			}
			methods[item.Algorithm+item.Purpose] = true
		}
		key := same{item.Kind, item.Algorithm, item.Parameter, item.Purpose, item.Mode, item.Padding, item.Variant, item.Reason, item.Line, item.Bits}
		if !seen[key] {
			seen[key] = true
			all = append(all, item)
		}
	}
	s.add(locator, where, all)
	if overflow {
		s.run.Skip(locator, "observation budget reached")
		s.stop("observation budget reached")
	}
}
