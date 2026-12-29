// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// An outsideNames finds what the names of one file have in another one.
type outsideNames struct {
	shared  *sharedConstants
	family  string
	file    string
	test    bool
	text    []byte
	own     *fileImports
	found   map[string]outsideFound // What was looked for already.
	headers map[string]bool         // The headers that a file of C includes, also through others.
	seen    map[string]bool         // What was looked into for the name that is looked for now.
	only    map[string]fileImport   // An import that counts at the place that is looked at.
	by      map[string]*outsideNames
	around  []string // The classes and modules around that place, for a name that can be one of theirs.
}

// with gives the same names, where one of them has this import.
func (o *outsideNames) with(local string, one fileImport) *outsideNames {
	at := local + "\x00" + one.module + "\x00" + one.name
	made := o.by[at]
	if made == nil {
		if o.by == nil {
			o.by = map[string]*outsideNames{}
		}
		made = &outsideNames{shared: o.shared, family: o.family, file: o.file, test: o.test, text: o.text, own: o.imports(), only: map[string]fileImport{local: one}}
		o.by[at] = made
	}
	made.headers, made.seen = o.headers, o.seen
	return made
}

// takes gives the import that a name comes from.
func (o *outsideNames) takes(local string) (fileImport, bool) {
	if one, known := o.only[local]; known {
		return one, true
	}
	imports := o.imports()
	one, known := imports.names[local]
	return one, known && !imports.unclear[local]
}

// eachOf finds a name for each of the imports that it can come from. It is nil
// when there is only one.
func (o *outsideNames) eachOf(local string, find func(o *outsideNames) []outsideConstant) (found []outsideConstant, several bool) {
	imports := o.imports()
	others := imports.others[local]
	if _, known := o.only[local]; known || len(others) == 0 {
		return nil, false
	}
	open := false
	for _, one := range slices.Concat(others, []fileImport{imports.names[local]}) {
		more := find(o.with(local, one))
		open = open || len(more) == 0
		found = append(found, more...)
	}
	for i := range found {
		found[i].open = found[i].open || open
	}
	return found, true
}

type outsideFound struct {
	values []outsideValue
	whole  bool
}

// An outsideValue is a value and where it stands.
type outsideValue struct {
	text, file string
	line       int
	mark       commentMark
}

// A nameUse says how a file uses a name.
type nameUse byte

const (
	usedByName nameUse = iota // Names.SIZE
	usedAsKey                 // config["ALGORITHM"] and config.get("jwt.algorithm")
	usedByCall                // config('jwt.algorithm') in Laravel, where the first part is a file.
)

// libraryName matches names that the readers know themselves. The headers of a
// library give them numbers, which say nothing.
var libraryName = regexp.MustCompile(`^(?:NID|SN|LN|OBJ|EVP|SSL\d?|TLS\d?(?:_\d)?|DTLS\d?(?:_\d)?|GCRY|GNUTLS|MBEDTLS|PSA|CALG|CKM|CKK|NCRYPT|BCRYPT|SEC_OID|WC|OQS|KEM|OSSL|HITLS|CRYPT|OPENSSL|TLSEXT)_`)

// imports gives the names that the file takes from others.
func (o *outsideNames) imports() *fileImports {
	if o.own == nil {
		if o.text != nil && o.shared.scan != nil {
			o.own = importsIn(o.shared.scan.ctx, o.text, o.family)
		} else {
			o.own = o.shared.importsOf(o.file)
		}
	}
	return o.own
}

// of gives the same for another file.
func (o *outsideNames) of(file string) *outsideNames {
	return &outsideNames{shared: o.shared, family: o.family, file: file, test: o.test, own: o.shared.importsOf(file), seen: o.seen}
}

// again says if a file was looked into for this name already. Files that hand
// on all names of each other would be read without end.
func (o *outsideNames) again(file string, way []string, name string) bool {
	at := file + "\x00" + strings.Join(way, ".") + "\x00" + name
	if o.shared.looks++; o.seen[at] || o.shared.looks > o.shared.mostLooks() || o.shared.scan != nil && o.shared.scan.ctx.Err() != nil {
		return true
	}
	if o.seen == nil {
		o.seen = map[string]bool{}
	}
	o.seen[at] = true
	return false
}

// values gives what a name such as KEY_SIZE, Names.SIZE or config.jwt.algorithm
// has in another file. With whole, it can have nothing else.
func (o *outsideNames) values(parts []string, use nameUse) (values []outsideValue, whole bool) {
	if len(parts) == 0 || len(parts) > 8 {
		return nil, false
	}
	name := strings.Join(parts, ".") + string(rune('0'+use)) + strings.Join(o.around, ".")
	known, before := o.found[name]
	if !before {
		if o.found == nil {
			o.found = map[string]outsideFound{}
		}
		known.values, known.whole = o.look(parts, use, 0)
		o.found[name] = known
	}
	return known.values, known.whole
}

func (o *outsideNames) look(parts []string, use nameUse, depth int) (values []outsideValue, whole bool) {
	o.shared.project()
	o.seen = map[string]bool{}
	name, way := parts[len(parts)-1], parts[:len(parts)-1]
	var found []outsideConstant
	switch {
	case use == usedByCall:
		found = o.configFile(way, name)
	case o.family == "python":
		found = o.python(way, name, use)
	case o.family == "script":
		found = o.script(way, name, use)
	case o.family == "rust":
		found = o.rust(way, name)
	case o.family == "go":
		found = o.golang(way, name)
	case o.family == "c":
		if !libraryName.MatchString(name) {
			found = o.header(way, name)
		}
	default:
		found = o.class(way, name)
	}
	if o.shared.looks > o.shared.mostLooks() {
		o.shared.leaves(o.file, choicesOutside)
		return nil, false
	}
	whole = true
	for _, one := range found {
		text, open := one.value, one.open || o.shared.isSettings(o.family, one.owner)
		if text != "" && sharedPath.MatchString(text) && !strings.HasSuffix(text, ")") && !(text[0] >= '0' && text[0] <= '9') {
			text, open = o.beside(one, depth)
		}
		if whole = whole && !open && text != ""; text == "" {
			continue
		}
		if at := slices.IndexFunc(values, func(other outsideValue) bool { return other.text == text }); at >= 0 { // Each of the lines needs a mark.
			values[at].mark = bothMarks(values[at].mark, one.mark)
			continue
		}
		if values = append(values, outsideValue{text, one.file, one.line, one.mark}); len(values) > mostOutside {
			return nil, false
		}
	}
	return values, whole
}

// beside follows one step more: SIZE = LARGE, where that file has LARGE or
// takes it from another one.
func (o *outsideNames) beside(one outsideConstant, depth int) (value string, open bool) {
	parts := strings.FieldsFunc(one.value, func(c rune) bool { return c == '.' || c == ':' })
	name, way := parts[len(parts)-1], parts[:len(parts)-1]
	if o.family == "c" && o.inFile(name) { // #define KEY_BITS BITS, where this file has its own BITS.
		return "", true
	}
	if depth < deepestNames {
		var texts []string
		open, whole := one.open, true
		for _, other := range o.in(one.file, way, name) {
			if other.line == one.line {
				continue
			}
			if text := other.value; text != "" && !sharedPath.MatchString(text) {
				texts = append(texts, text)
			} else {
				whole = false
			}
			open = open || other.open
		}
		if len(texts) == 0 && len(way) == 0 && one.owner != "" {
			for _, other := range o.in(one.file, []string{one.owner}, name) {
				if text := other.value; other.line != one.line && text != "" && !sharedPath.MatchString(text) {
					texts, open = append(texts, text), open || other.open
				}
			}
		}
		if len(texts) == 0 && whole {
			more, all := o.of(one.file).look(parts, usedByName, depth+1)
			for _, other := range more {
				texts = append(texts, other.text)
			}
			open = open || !all && len(more) != 0
		}
		if texts = slices.Compact(slices.Sorted(slices.Values(texts))); len(texts) == 1 {
			return texts[0], open
		} else if len(texts) > 1 {
			return "", false
		}
	}
	if len(way) != 0 || o.family == "c" || o.family == "swift" {
		return one.value, one.open // NID_secp384r1, from a library.
	}
	return "", false
}

// in gives the constants of a file with this name that stand in these classes or
// tables, and what other files put there: keys.SIZE = 1024.
func (o *outsideNames) in(file string, way []string, name string) (found []outsideConstant) {
	if file == o.file || o.shared.open(file) == nil {
		return nil
	}
	for _, one := range o.shared.named[o.family+"\x00"+name] {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() {
			return nil
		}
		if one.test && !o.test {
			continue
		}
		if one.file == file && one.stands(way) {
			found = append(found, one)
		}
	}
	return o.changedLater(found, file, way, name)
}

// put gives what other files give a class of this one: Keys.SIZE = 1024.
func (o *outsideNames) put(way []string, name string) (found []outsideConstant) {
	if len(way) != 1 {
		return nil
	}
	for _, one := range o.shared.changing[o.family+"\x00"+name] {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() {
			return nil
		}
		if one.file == o.file || !o.test && o.shared.files[one.file].test || len(found) > mostOutside {
			continue
		}
		if o.gives(one, o.file, way) {
			one.open = true // It has its own value, too.
			found = append(found, one)
		}
	}
	return found
}

// stands says if a constant is in these classes or tables.
func (one outsideConstant) stands(way []string) bool {
	if len(way) == 0 {
		return one.owner == ""
	}
	return sameOwner(way[len(way)-1], one.owner) && sameOwner(way[0], one.root)
}

// module gives the file that a name of this file stands for as a whole.
func (o *outsideNames) module(name string) string {
	from, known := o.takes(name)
	switch o.family {
	case "python":
		if !known && o.imports().whole[name] {
			return o.pythonFile(name)
		} else if known && from.name == "" {
			return o.pythonFile(from.module)
		} else if known {
			return o.pythonFile(joinModule(from.module, from.name))
		}
	case "script":
		if known && (from.name == wholeModule || from.name == givenByFile) {
			return o.scriptFile(from.module)
		}
	}
	return ""
}

func joinModule(module, name string) string {
	if strings.HasSuffix(module, ".") {
		return module + name
	}
	return module + "." + name
}

func (o *outsideNames) nameOf(at int, found bool) string {
	if !found {
		return ""
	}
	return o.shared.project().files[at].name
}

func (o *outsideNames) pythonFile(module string) string {
	name := o.nameOf(o.shared.project().pythonFile(o.file, module))
	if first, _, _ := strings.Cut(module, "."); name == "" && first != "" && !pythonModules[first] {
		name = o.shared.ending(strings.ReplaceAll(module, ".", "/"), o.family)
	}
	return name
}

func (o *outsideNames) scriptFile(module string) string {
	name := o.nameOf(o.shared.project().scriptFile(o.file, module))
	if name == "" && !strings.HasPrefix(module, ".") && !strings.HasPrefix(module, "@") {
		name = o.shared.ending(scriptPlace(module), o.family)
	}
	return name
}

// python finds KEY_SIZE, sizes.KEY_SIZE and settings.KEY_SIZE.
func (o *outsideNames) python(way []string, name string, use nameUse) []outsideConstant {
	if found := o.pythonNames(way, name, 0); len(found) != 0 {
		return found
	} else if found := o.put(way, name); len(found) != 0 {
		return found
	}
	if len(way) != 0 {
		if from, known := o.takes(way[0]); known && strings.HasPrefix(from.module, "django.conf") {
			return o.loose([]string{"settings"}, name)
		} else if use == usedAsKey && !known {
			return o.loose(way, name)
		}
	}
	return nil
}

func (o *outsideNames) pythonNames(way []string, name string, depth int) []outsideConstant {
	if depth > deepestNames {
		return nil
	}
	first := name
	if len(way) != 0 {
		first = way[0]
	}
	imports := o.imports()
	if found, several := o.eachOf(first, func(o *outsideNames) []outsideConstant { return o.pythonNames(way, name, depth) }); several {
		return found
	}
	if from, known := o.takes(first); known {
		if len(way) == 0 {
			return o.member(o.pythonFile(from.module), nil, from.name, depth)
		}
		if from.name == "" {
			return o.member(o.pythonFile(from.module), way[1:], name, depth)
		}
		if file := o.pythonFile(joinModule(from.module, from.name)); file != "" { // from . import settings
			return o.member(file, way[1:], name, depth)
		}
		return o.member(o.pythonFile(from.module), slices.Concat([]string{from.name}, way[1:]), name, depth)
	}
	for size := len(way); size > 0; size-- {
		if module := strings.Join(way[:size], "."); imports.whole[module] {
			return o.member(o.pythonFile(module), way[size:], name, depth)
		}
	}
	var found []outsideConstant
	for _, one := range slices.Backward(imports.placed) { // The last one counts.
		if one.local != "" || !o.givesAll(one.module, cmp.Or(strings.Join(way[:min(1, len(way))], ""), name)) {
			continue
		}
		if more := o.member(o.pythonFile(one.module), way, name, depth); len(more) != 0 {
			if found = append(found, more...); one.sure {
				break
			}
		}
	}
	return found
}

// givesAll says if from module import * brings a name.
func (o *outsideNames) givesAll(module, name string) bool {
	gives := o.shared.importsOf(o.pythonFile(module)).gives
	if len(gives) == 0 || gives[anyName] != "" {
		return !strings.HasPrefix(name, "_")
	}
	return gives[name] != ""
}

// madeWith gives what an object gets when it is made: Settings(key_size=1024).
// open says that it is not clear what it has.
func (o *outsideNames) madeWith(file string, way []string, name string) (found []outsideConstant, open bool) {
	given := o.shared.importsOf(file).made[way[0]]
	if given == "" || len(way) != 1 {
		return nil, given != ""
	} else if given == "?" {
		return nil, true
	}
	for part := range strings.SplitSeq(given, ",") {
		key, value, named := strings.Cut(strings.Trim(part, " \t\r\n{}"), "=")
		if o.family == "script" {
			key, value, named = strings.Cut(strings.Trim(part, " \t\r\n{}"), ":")
		}
		if open = open || !named || strings.Contains(key, "*"); strings.TrimSpace(key) == name {
			text, more := sharedValue(value, o.family)
			return []outsideConstant{{file: file, owner: way[0], root: way[0], value: text, open: more || text == "", test: o.shared.files[file].test}}, false
		}
	}
	return nil, open
}

// handsOn gives the name that a constant has in a script that hands it on under
// this one: export { legacy as BITS }. Without a name, it is not handed on, or
// has its value where it is handed on.
func (o *outsideNames) handsOn(file, name string) (local string, listed bool) {
	gives := o.shared.importsOf(file).gives
	if o.family != "script" || gives == nil {
		return name, false
	}
	return gives[name], true
}

// member looks into a file, and then where that file has the name from.
func (o *outsideNames) member(file string, way []string, name string, depth int) []outsideConstant {
	if file == "" || file == o.file || o.again(file, way, name) {
		return nil
	}
	if len(way) != 0 && (o.family == "python" || o.family == "script") {
		if local, listed := o.handsOn(file, way[0]); listed && local != "" {
			way = slices.Concat([]string{local}, way[1:])
		}
		if made, open := o.madeWith(file, way, name); len(made) != 0 || open {
			return made
		}
	}
	found := []outsideConstant(nil)
	if local, listed := o.handsOn(file, name); listed && len(way) == 0 {
		if local != "" && local != name {
			found = slices.DeleteFunc(o.in(file, way, local), func(one outsideConstant) bool { return one.handed && !one.put })
		} else {
			found = slices.DeleteFunc(o.in(file, way, name), func(one outsideConstant) bool { return !one.handed && !one.put && local == "" })
		}
	} else {
		found = o.in(file, way, name)
	}
	if len(found) != 0 {
		if o.family == "python" && len(way) == 0 {
			return o.broughtLater(found, file, name)
		}
		return found
	}
	other := o.of(file)
	if len(way) != 0 { // settings = Settings()
		if class := other.own.objects[way[0]]; class != "" {
			if found := o.in(file, slices.Concat([]string{class}, way[1:]), name); len(found) != 0 {
				return o.changedLater(found, file, way, name)
			}
			way = slices.Concat([]string{class}, way[1:])
		} else if class, made := strings.CutPrefix(way[0], "get_"); made { // get_settings()
			if found := o.in(file, slices.Concat([]string{class}, way[1:]), name); len(found) != 0 {
				return found
			}
		}
	}
	if o.family == "python" {
		return other.pythonNames(way, name, depth+1)
	}
	return other.scriptNames(way, name, depth+1)
}

// script finds SIZE, sizes.SIZE and config.jwt.algorithm.
func (o *outsideNames) script(way []string, name string, use nameUse) []outsideConstant {
	if found := o.scriptNames(way, name, 0); len(found) != 0 || len(way) == 0 {
		return found
	} else if found := o.put(way, name); len(found) != 0 || use != usedAsKey {
		return found
	}
	if _, known := o.takes(way[0]); known {
		return nil
	}
	return o.loose(way, name)
}

func (o *outsideNames) scriptNames(way []string, name string, depth int) []outsideConstant {
	if depth > deepestNames {
		return nil
	}
	first := name
	if len(way) != 0 {
		first = way[0]
	}
	imports := o.imports()
	from, known := o.takes(first)
	if !known {
		for _, module := range imports.stars {
			if found := o.member(o.scriptFile(module), way, name, depth); len(found) != 0 {
				return found
			}
		}
		return nil
	}
	file := o.scriptFile(from.module)
	switch {
	case file == "":
		return nil
	case from.name != wholeModule && from.name != givenByFile:
		if len(way) == 0 {
			return o.member(file, nil, from.name, depth)
		}
		return o.member(file, slices.Concat([]string{from.name}, way[1:]), name, depth)
	case len(way) == 0:
		return nil
	}
	if found := o.member(file, way[1:], name, depth); len(found) != 0 {
		return found
	}
	if given := o.shared.importsOf(file).given; given != "" { // module.exports = config
		return o.member(file, slices.Concat([]string{given}, way[1:]), name, depth)
	}
	return nil
}

// golang finds names of the same package, and sizes.Large of another one.
func (o *outsideNames) golang(way []string, name string) (found []outsideConstant) {
	folder := path.Dir(o.file)
	pack := ""
	if len(way) != 0 {
		from, known := o.takes(way[0])
		if !known {
			for _, other := range o.imports().names { // The name of a package can be another one than that of its folder.
				if at := o.goFolder(other.module); other.name != renamedPack && at != "" && o.packIn(at) == way[0] {
					if known {
						return nil // It can be two of them.
					}
					from, known = other, true
				}
			}
		}
		if known {
			if folder = o.goFolder(from.module); folder == "" {
				return nil
			}
			way = way[1:]
		}
	}
	if own := o.shared.files[o.file]; own != nil && folder == path.Dir(o.file) {
		pack = own.pack
	}
	index := o.shared.project()
	for _, at := range index.folders[folder] {
		file := index.files[at].name
		if other := o.shared.open(file); other != nil && (pack == "" || other.pack == pack) {
			found = append(found, o.in(file, way, name)...)
		}
	}
	return found
}

func (o *outsideNames) packIn(folder string) string {
	index := o.shared.project()
	for _, at := range index.folders[folder] {
		if file := o.shared.open(index.files[at].name); file != nil && !file.test && file.pack != "" {
			return file.pack
		}
	}
	return ""
}

// goFolder gives the folder of a package. Without a go.mod around the file, it
// is the one with the longest end that is the same.
func (o *outsideNames) goFolder(module string) string {
	index := o.shared.project()
	if folder, found := index.goFolder(o.file, module); found {
		return folder
	}
	for _, one := range index.modules {
		if one.from == "." || strings.HasPrefix(o.file, one.from+"/") {
			return ""
		}
	}
	for end := module; ; {
		if len(index.folders[end]) != 0 {
			return end
		}
		_, rest, more := strings.Cut(end, "/")
		if !more {
			return ""
		}
		end = rest
	}
}

// header finds a name in the headers that a file of C includes.
func (o *outsideNames) header(way []string, name string) (found []outsideConstant) {
	if o.headers == nil {
		o.headers = map[string]bool{}
		if o.shared.scan != nil {
			o.headers = o.shared.scan.includes.reached(o.file, o.text)
		}
	}
	list := o.shared.named[o.family+"\x00"+name]
	if len(o.headers) == 0 {
		return nil
	}
	if o.shared.listed || len(list) == 0 {
		for _, file := range slices.Sorted(maps.Keys(o.headers)) {
			o.shared.open(file)
		}
		list = o.shared.named[o.family+"\x00"+name]
	}
	for _, one := range list {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() {
			return nil
		}
		if one.file != o.file && o.headers[one.file] && one.stands(way) {
			found = append(found, one)
		}
	}
	if len(found) == 0 {
		return nil
	}
	for _, one := range list { // #define BITS 4096, after #undef BITS or in a branch.
		if one.file == o.file && one.stands(way) {
			if one.sure && slices.ContainsFunc(list, func(other outsideConstant) bool {
				return other.file == o.file && other.gone && other.sure && other.line < one.line
			}) && !o.usedBefore(name, one.line) {
				found = nil
			}
			if one.gone {
				one.open = true
			}
			found = append(found, one)
		}
	}
	return found
}

// usedBefore says if a name stands in the lines above one of this file, apart
// from those of the preprocessor.
func (o *outsideNames) usedBefore(name string, line int) bool {
	for text := range bytes.Lines(o.text) {
		if line--; line <= 0 {
			break
		}
		if first := bytes.TrimLeft(text, " \t"); len(first) != 0 && first[0] != '#' && wordCount(text, name) != 0 {
			return true
		}
	}
	return false
}

// reached gives the headers of the project that a file includes, also through
// other headers.
func (c *cIncludes) reached(file string, content []byte) map[string]bool {
	const most = 4000
	reached := map[string]bool{}
	first := c.header(file)
	if first == nil {
		first = c.included(file, content)
	}
	for list := []*cHeader{first}; len(list) != 0 && len(reached) < most && c.ctx.Err() == nil; list = list[1:] {
		for _, name := range list[0].own {
			if place := c.place(list[0].folder, name); place != "" && !reached[place] {
				reached[place] = true
				if header := c.header(place); header != nil {
					list = append(list, header)
				}
			}
		}
	}
	return reached
}

// rust finds sizes::BITS, crate::config::BITS and names that use brings in.
func (o *outsideNames) rust(way []string, name string) []outsideConstant {
	return o.rustNames(slices.Concat(way, []string{name}), 0)
}

func (o *outsideNames) rustNames(parts []string, depth int) []outsideConstant {
	if depth > deepestNames {
		return nil
	}
	imports := o.imports()
	if imports.unclear[parts[0]] {
		return nil
	}
	if found, several := o.eachOf(parts[0], func(o *outsideNames) []outsideConstant { return o.rustNames(parts, depth) }); several {
		return found
	}
	if from, known := o.takes(parts[0]); known && !(len(parts) == 1 && from.module == parts[0]) {
		parts = slices.Concat(strings.Split(from.module, "::"), parts[1:])
		if len(parts) == 1 {
			return nil
		}
		return o.rustWay(parts, depth)
	}
	if len(parts) > 1 {
		if found := o.rustWay(parts, depth); len(found) != 0 {
			return found
		}
	}
	for _, module := range imports.stars {
		if found := o.rustWay(slices.Concat(strings.Split(module, "::"), parts), depth); len(found) != 0 {
			return found
		}
	}
	return nil
}

// rustWay follows a whole way, such as crate::config::sizes::BITS.
func (o *outsideNames) rustWay(parts []string, depth int) []outsideConstant {
	root, modules := o.rustRoot(o.file)
	name, way := parts[len(parts)-1], parts[:len(parts)-1]
	file, rest := "", []string(nil)
	switch {
	case len(way) == 0:
		return nil
	case way[0] == "crate":
		file, rest = o.rustFile(root, way[1:])
	case way[0] == "self" || way[0] == "super":
		for len(way) != 0 && (way[0] == "self" || way[0] == "super") {
			if way[0] == "super" {
				if len(modules) == 0 {
					return nil
				}
				modules = modules[:len(modules)-1]
			}
			way = way[1:]
		}
		file, rest = o.rustFile(root, slices.Concat(modules, way))
	default:
		for _, before := range [][]string{modules, nil} { // A module of this one, or in old code one of the crate.
			if all := slices.Concat(before, way); file == "" && o.rustHas(root, all[:len(before)+1]) {
				file, rest = o.rustFile(root, all)
			}
		}
		if file == "" { // Another crate of the project.
			for _, other := range o.shared.byStem["lib"] {
				folder := strings.TrimSuffix(path.Dir(path.Dir(other)), "/")
				if path.Base(path.Dir(other)) == "src" && strings.ReplaceAll(path.Base(folder), "-", "_") == way[0] {
					if file != "" {
						return nil
					}
					file, rest = o.rustFile(path.Dir(other), way[1:])
				}
			}
		}
	}
	if file == "" || file == o.file || o.again(file, rest, name) {
		return nil
	}
	if found := o.in(file, rest, name); len(found) != 0 {
		return found
	}
	return o.of(file).rustNames(slices.Concat(rest, []string{name}), depth+1)
}

// rustRoot gives the folder of the crate that a file is in, and its module.
func (o *outsideNames) rustRoot(file string) (root string, modules []string) {
	root = path.Dir(file)
	source := ""
	for folder := root; ; folder = path.Dir(folder) {
		if o.shared.files[path.Join(folder, "lib.rs")] != nil || o.shared.files[path.Join(folder, "main.rs")] != nil {
			source = folder
			break
		}
		if source == "" && path.Base(folder) == "src" {
			source = folder
		}
		if folder == "." || folder == "/" {
			break
		}
	}
	if source != "" {
		root = source
	}
	inside := strings.TrimSuffix(file, ".rs")
	if root != "." {
		inside = strings.TrimPrefix(inside, root+"/")
	}
	modules = strings.Split(inside, "/")
	switch last := modules[len(modules)-1]; {
	case last == "mod", (last == "lib" || last == "main") && len(modules) == 1:
		modules = modules[:len(modules)-1]
	}
	return root, modules
}

func (o *outsideNames) rustHas(root string, modules []string) bool {
	place := path.Join(root, path.Join(modules...))
	return o.shared.files[place+".rs"] != nil || o.shared.files[path.Join(place, "mod.rs")] != nil
}

// rustFile gives the file of a module, and what is left when it stands in a file.
func (o *outsideNames) rustFile(root string, modules []string) (file string, rest []string) {
	for _, name := range []string{"lib.rs", "main.rs", "mod.rs"} {
		if file == "" && o.shared.files[path.Join(root, name)] != nil {
			file = path.Join(root, name)
		}
	}
	for size := 1; size <= len(modules); size++ {
		place := path.Join(root, path.Join(modules[:size]...))
		if file != "" {
			if other := o.shared.importsOf(file).paths[modules[size-1]]; other != "" {
				if other = path.Join(path.Dir(file), other); o.shared.files[other] == nil {
					return "", nil
				}
				file = other
				continue
			}
		}
		switch {
		case o.shared.files[place+".rs"] != nil:
			file = place + ".rs"
		case o.shared.files[path.Join(place, "mod.rs")] != nil:
			file = path.Join(place, "mod.rs")
		default:
			return file, modules[size-1:]
		}
	}
	return file, nil
}

// class finds the constant of a class, or one of the whole project, in languages
// where a file is not named: Names.SIZE and Shop::Config::BITS. The class has to
// be one that the file can see, and with more of them the nearest one counts.
func (o *outsideNames) class(way []string, name string) []outsideConstant {
	own := ""
	if file := o.shared.files[o.file]; file != nil {
		own = file.pack
	}
	imports := o.imports()
	type place struct {
		pack string
		way  []string
	}
	var places []place
	split := func(full string, rest []string) { // a.b.Names is a class in a package.
		parts := strings.Split(full, ".")
		for size := len(parts); size >= 0; size-- {
			places = append(places, place{strings.Join(parts[:size], "."), slices.Concat(parts[size:], rest)})
		}
	}
	packs := o.family == "java" || o.family == "csharp" || o.family == "php"
	if len(way) == 0 && len(o.around) != 0 { // One of the class around the place, or of one that it comes from.
		found := o.nearest(name, func(one outsideConstant) bool {
			if one.owner == "" {
				return false
			}
			if lexical := o.family == "ruby" || o.family == "csharp" && o.shared.files[one.file].pack == own; lexical && slices.Contains(o.around, one.owner) {
				return true
			}
			return slices.ContainsFunc(o.shared.heirsOf(o.family, one.owner), func(heir string) bool { return slices.Contains(o.around, heir) })
		}, false)
		if len(found) != 0 {
			return o.changedClass(found, name)
		}
	}
	if packs {
		first := name
		if len(way) != 0 {
			first = way[0]
		}
		if found, several := o.eachOf(first, func(o *outsideNames) []outsideConstant { return o.class(way, name) }); several {
			return found
		}
		if imports.unclear[first] {
			return nil
		}
		if from, known := o.takes(first); known {
			full := from.module
			if from.name != "" {
				full = strings.TrimPrefix(full+"."+from.name, ".")
			}
			if len(way) == 0 {
				before, last, _ := cutLast(full)
				name = last
				split(before, nil)
			} else {
				split(full, way[1:])
			}
		} else {
			for _, class := range imports.statics {
				if len(way) == 0 {
					split(class, nil)
				}
			}
			for pack := own; ; pack, _, _ = cutLast(pack) { // The namespaces around this one are seen too.
				places = append(places, place{pack, way})
				if pack == "" || o.family != "csharp" {
					break
				}
			}
			for _, pack := range slices.Concat(imports.stars, o.usings()) {
				places = append(places, place{pack, way})
			}
			if len(way) > 1 {
				split(strings.Join(way, "."), nil)
			}
		}
	}
	return o.changedClass(o.nearest(name, func(one outsideConstant) bool {
		if !packs {
			return one.stands(way) || len(way) == 1 && sameOwner(way[0], one.owner)
		}
		file := o.shared.files[one.file]
		return slices.ContainsFunc(places, func(at place) bool {
			switch {
			case file == nil || file.pack != at.pack:
				return false
			case len(at.way) == 0:
				return one.owner == ""
			case len(at.way) == 1 && o.family == "java":
				return one.owner == at.way[0] && (one.root == one.owner)
			case len(at.way) == 1:
				return one.owner == at.way[0]
			}
			return one.owner == at.way[len(at.way)-1] && one.root == at.way[0]
		})
	}, false), name)
}

// usings gives the namespaces that all files of C# see.
func (o *outsideNames) usings() []string {
	if o.family != "csharp" || o.shared.scan == nil {
		return nil
	}
	return o.shared.scan.project.usings
}

// nearest gives the constants that fit and share the most folders with the file.
// When they stand in files of different folders, it is not clear which one it
// is, unless any will do.
func (o *outsideNames) nearest(name string, fits func(outsideConstant) bool, any bool) (found []outsideConstant) {
	best := -1
	var all []outsideConstant
	for _, one := range o.shared.named[o.family+"\x00"+name] {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() {
			return nil
		}
		if one.file == o.file || one.test && !o.test || !fits(one) {
			continue
		}
		all = append(all, one)
		shared := sharedFolders(path.Dir(o.file), path.Dir(one.file))
		if shared > best {
			found, best = nil, shared
		}
		if shared == best {
			found = append(found, one)
		}
	}
	if any {
		return found
	}
	return o.clear(all, found)
}

// loose finds a setting by the name of its object or file only, where the code
// does not say which one it is: current_app.config["ALGORITHM"]. It has to be
// in the same program.
func (o *outsideNames) loose(way []string, name string) []outsideConstant {
	last := way[len(way)-1]
	found := o.withHeirs(o.nearest(name, func(one outsideConstant) bool {
		if !o.sameProgram(one.file) {
			return false
		}
		return sameOwner(last, one.owner) || one.owner == "" && (sameOwner(last, stemOf(one.file)) || sameOwner(last, path.Base(path.Dir(one.file))))
	}, true), name)
	for _, key := range []string{name, anyName} { // app.config["ALGORITHM"] = "RS256"
		for _, one := range o.shared.changing[o.family+"\x00"+key] {
			if o.shared.looks++; o.shared.looks > o.shared.mostLooks() || len(found) == 0 || len(found) > 2*mostOutside {
				break
			}
			if sameOwner(last, one.owner) && (o.test || !o.shared.files[one.file].test) && o.sameProgram(one.file) {
				found = append(found, one)
			}
		}
	}
	if o.family == "python" {
		for _, one := range slices.Clone(found) {
			if one.owner == "" {
				found = o.broughtLater(found, one.file, name)
			}
		}
	}
	return found
}

// configFile finds config('jwt.algo') in config/jwt.php.
func (o *outsideNames) configFile(way []string, name string) []outsideConstant {
	if len(way) == 0 {
		return nil
	}
	return o.nearest(name, func(one outsideConstant) bool {
		return stemOf(one.file) == way[0] && path.Base(path.Dir(one.file)) == "config" && one.stands(way[1:]) && o.sameProgram(one.file)
	}, false)
}

// programFiles say that a folder has a program or a library of its own.
var programFiles = wordSet("package.json composer.json pyproject.toml setup.py setup.cfg requirements.txt Pipfile manage.py go.mod Cargo.toml pom.xml build.gradle build.gradle.kts Gemfile Package.swift Dockerfile")

// sameProgram says if a file is in the program of this one, or in the folders
// above it.
func (o *outsideNames) sameProgram(file string) bool {
	other := o.program(file)
	return other == "." || other == o.program(o.file) || strings.HasPrefix(o.file, other+"/")
}

// program is the folder of the program or the library that a file is in.
func (o *outsideNames) program(name string) string {
	for folder := path.Dir(name); ; folder = path.Dir(folder) {
		if o.shared.programs[folder] || folder == "." || folder == "/" {
			return folder
		}
	}
}

// inFile says if the file has such a constant too, which its reader knows then.
func (o *outsideNames) inFile(name string) bool {
	return slices.ContainsFunc(o.shared.named[o.family+"\x00"+name[strings.LastIndexByte(name, '.')+1:]], func(one outsideConstant) bool { return one.file == o.file })
}

// sameOwner compares names of classes, files and objects: settings is an object
// of Settings, and jwtConfig stands in jwt_config.py.
func sameOwner(one, other string) bool {
	if one == "" || other == "" {
		return false
	}
	return strings.EqualFold(one, other) || strings.EqualFold(strings.NewReplacer("_", "", "-", "").Replace(one), strings.NewReplacer("_", "", "-", "").Replace(other))
}
