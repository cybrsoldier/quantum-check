// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"fmt"
	"math/bits"
	"path"
	"slices"
	"strconv"
	"strings"
)

// A program written in Go keeps a table with the name and the lines of every
// function, also when it is stripped, because the language needs it to print
// an error. This file finds the calls to cryptography with it and writes them
// down again as Go, so that the rules for source code read them too.
//
// The table is described in runtime/symtab.go of Go. This reads the form that
// Go 1.20 and later write.

// goTable is that table.
type goTable struct {
	names, units, files, values, functions []byte
	count, pointer, quantum                int
	tree                                   []byte // Where the lists of inlined calls start, or nil.
}

func at32(data []byte, at int) int {
	if at < 0 || at+4 > len(data) {
		return -1
	}
	return int(binary.LittleEndian.Uint32(data[at:]))
}

// goTableIn finds the table in the bytes of a program.
func goTableIn(data []byte) *goTable {
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0, 0}
	for from := 0; ; {
		found := bytes.Index(data[from:], magic)
		if found < 0 {
			return nil
		}
		from += found
		if table := readGoTable(data[from:]); table != nil {
			return table
		}
		from++
	}
}

func readGoTable(data []byte) *goTable {
	if len(data) < 72 || data[6] != 1 && data[6] != 2 && data[6] != 4 || data[7] != 4 && data[7] != 8 {
		return nil
	}
	t := &goTable{pointer: int(data[7]), quantum: int(data[6])}
	word := func(index int) int {
		value := littleNumber(data[8+index*t.pointer : 8+(index+1)*t.pointer])
		if value > uint64(len(data)) {
			return -1
		}
		return int(value)
	}
	t.count = word(0)
	var places [5]int
	for i := range places {
		places[i] = word(3 + i)
		if places[i] < 0 || i > 0 && places[i] < places[i-1] {
			return nil
		}
	}
	t.names, t.units, t.files, t.values = data[places[0]:places[1]], data[places[1]:places[2]], data[places[2]:places[3]], data[places[3]:places[4]]
	t.functions = data[places[4]:]
	if t.count <= 0 || (t.count+1)*8 > len(t.functions) || len(t.names) < 2 || t.names[0] != 0 && t.text(t.names, 0) == "" {
		return nil
	}
	return t
}

func (t *goTable) text(from []byte, at int) string {
	if at < 0 || at >= len(from) {
		return ""
	}
	part := from[at:min(len(from), at+4096)]
	end := bytes.IndexByte(part, 0)
	if end < 0 {
		return ""
	}
	return string(part[:end])
}

// goFunction is what the table says about one function. Places in the program
// are counted from the start of all functions.
type goFunction struct {
	table      *goTable
	start, end int
	at         int
	name       string
}

const goFunctionHead = 44

func (t *goTable) function(index int) goFunction {
	f := goFunction{table: t, start: at32(t.functions, index*8), at: at32(t.functions, index*8+4), end: at32(t.functions, index*8+8)}
	f.name = t.text(t.names, at32(t.functions, f.at+4))
	return f
}

// value reads a list that gives a number for each part of a function.
func (f goFunction) value(list, place int) int {
	out := -1
	f.table.each(list, func(end, value int) bool {
		out = value
		return f.start+end <= place
	})
	return out
}

// each goes through such a list until next says that it is enough.
func (t *goTable) each(list int, next func(end, value int) bool) {
	if list <= 0 || list >= len(t.values) {
		return
	}
	data, value, end := t.values[list:], -1, 0
	for first := true; ; first = false {
		change, size := binary.Uvarint(data)
		if size <= 0 || change == 0 && !first {
			return
		}
		data = data[size:]
		step, size := binary.Uvarint(data)
		if size <= 0 {
			return
		}
		data = data[size:]
		value += int(int32(uint32(change>>1) ^ -uint32(change&1)))
		end += int(uint32(step)) * t.quantum
		if !next(end, value) {
			return
		}
	}
}

// inlinedAt gives which call was replaced by its body at a place, or -1.
func (f goFunction) inlinedAt(place int) int { return f.value(f.inlineList(), place) }

func (f goFunction) inlineList() int {
	if at32(f.table.functions, f.at+28) <= 2 {
		return 0
	}
	return at32(f.table.functions, f.at+goFunctionHead+2*4)
}

// inlineTree gives where the list of the calls that were replaced starts.
func (f goFunction) inlineTree() int {
	if f.at+goFunctionHead > len(f.table.functions) || f.at < 0 {
		return -1
	}
	if f.table.functions[f.at+goFunctionHead-1] <= 3 {
		return -1
	}
	out := at32(f.table.functions, f.at+goFunctionHead+4*at32(f.table.functions, f.at+28)+3*4)
	if out == 1<<32-1 {
		return -1
	}
	return out
}

func (f goFunction) inlined(index int) (name string, place int, found bool) {
	tree := f.inlineTree()
	if index < 0 || tree < 0 || f.table.tree == nil {
		return "", 0, false
	}
	entry := tree + 16*index
	name = f.table.text(f.table.names, at32(f.table.tree, entry+4))
	place = at32(f.table.tree, entry+8)
	return name, f.start + place, name != "" && place >= 0 && f.start+place < f.end
}

// caller gives the function that a place belongs to in the source.
func (f goFunction) caller(place int) string {
	if name, _, found := f.inlined(f.inlinedAt(place)); found {
		return name
	}
	return f.name
}

func (f goFunction) source(place int) (file string, line int) {
	line = f.value(at32(f.table.functions, f.at+24), place)
	number := f.value(at32(f.table.functions, f.at+20), place)
	unit := at32(f.table.functions, f.at+32)
	if number >= 0 && unit >= 0 {
		file = f.table.text(f.table.files, at32(f.table.units, 4*(unit+number)))
	}
	return file, max(line, 0)
}

// findTree looks for the lists of inlined calls. Nothing in the program says
// where they start, so this is the first place where many of them make sense.
func (t *goTable) findTree(data []byte, work *programWork) {
	var some []goFunction
	for index := 0; index < t.count && len(some) < 64; index++ {
		if f := t.function(index); f.inlineTree() >= 0 && f.inlineList() > 0 {
			some = append(some, f)
		}
	}
	if len(some) == 0 {
		return
	}
	fits := func(base int, f goFunction) bool {
		entry := base + f.inlineTree()
		if entry+16 > len(data) || data[entry+1]|data[entry+2]|data[entry+3] != 0 {
			return false
		}
		name, place := at32(data, entry+4), at32(data, entry+8)
		return name > 0 && name < len(t.names) && t.names[name-1] == 0 && t.names[name] > ' ' && place < f.end-f.start
	}
	for base := 0; base < len(data) && !work.stop(1); base += 4 {
		if !slices.ContainsFunc(some, func(f goFunction) bool { return !fits(base, f) }) {
			t.tree = data[base:]
			return
		}
	}
}

// goCallPlaces gives each call instruction that goes to a wanted place.
func goCallPlaces(machine string, text []byte, found func(from, to int)) {
	switch machine {
	case "amd64", "386":
		for at := 0; at+5 <= len(text); at++ {
			if text[at] == 0xe8 {
				found(at, at+5+int(int32(binary.LittleEndian.Uint32(text[at+1:]))))
			}
		}
	case "arm64":
		for at := 0; at+4 <= len(text); at += 4 {
			if word := binary.LittleEndian.Uint32(text[at:]); word>>26 == 0x25 {
				found(at, at+int(int32(word<<6)>>4))
			}
		}
	}
}

// start gives where the functions of the table start in the instructions. In a
// program that also has C code, that code can come first.
func (t *goTable) start(machine string, text []byte, work *programWork) (int, bool) {
	starts := map[int]bool{}
	for index := range t.count {
		starts[at32(t.functions, index*8)] = true
	}
	var goals []int
	goCallPlaces(machine, text, func(_, to int) {
		if to >= 0 && to < len(text) {
			goals = append(goals, to)
		}
	})
	if len(goals) == 0 {
		return 0, false
	}
	step := max(1, len(goals)/256)
	score := func(from int) (hits, all int) {
		for i := 0; i < len(goals); i += step {
			all++
			if starts[goals[i]-from] {
				hits++
			}
		}
		return hits, all
	}
	if hits, all := score(0); hits*2 >= all {
		return 0, true
	}
	best, most := 0, 0
	for from := 0; from < min(len(text), 64<<20) && !work.stop(16); from += 16 {
		// A few goals are enough to leave out most places.
		quick := 0
		for i := 0; i < 16; i++ {
			if starts[goals[i*(len(goals)-1)/15]-from] {
				quick++
			}
		}
		if quick < 2 {
			continue
		}
		if hits, all := score(from); hits > most {
			best, most = from, hits
			if hits*2 >= all {
				break
			}
		}
	}
	return best, most >= 8
}

// goName splits the name of a function into its package and what is in it. The
// table writes some characters of a path as %2e.
func goName(name string) (space, rest string) {
	name, _, _ = strings.Cut(name, "[") // The types of a generic function.
	end := strings.LastIndexByte(name, '/') + 1
	dot := strings.IndexByte(name[end:], '.')
	if dot < 0 {
		return "", name
	}
	space, rest = name[:end+dot], name[end+dot+1:]
	if strings.Contains(space, "%") {
		for _, code := range []string{"2e", "22", "25", "7e"} {
			letter, _ := strconv.ParseUint(code, 16, 8)
			space = strings.ReplaceAll(space, "%"+code, string(rune(letter)))
		}
	}
	return space, rest
}

// goOrigin says whose code a package is.
type goOrigin struct {
	main string
	deps []string
	read bool
}

func goOriginOf(info *buildinfo.BuildInfo) goOrigin {
	if info == nil {
		return goOrigin{}
	}
	out := goOrigin{main: info.Main.Path, read: true}
	for _, module := range info.Deps {
		out.deps = append(out.deps, module.Path)
	}
	return out
}

func inModule(space, module string) bool {
	return module != "" && (space == module || strings.HasPrefix(space, module+"/"))
}

// of gives the context of a package, and false for the standard library.
func (o goOrigin) of(space string) (string, bool) {
	first, _, _ := strings.Cut(space, "/")
	switch {
	case space == "main", inModule(space, o.main) && !slices.ContainsFunc(o.deps, func(one string) bool { return len(one) > len(o.main) && inModule(space, one) }):
		return "", true
	case slices.ContainsFunc(o.deps, func(one string) bool { return inModule(space, one) }):
		return "vendored", true
	case first == "vendor" || !strings.Contains(first, "."):
		return "", false
	case !o.read:
		return "", true
	}
	return "vendored", true
}

// goSize reads the size that rsa.GenerateKey gets, when the instructions just
// before the call put a plain number in the place of its third argument. from
// and to are the function. Any doubt, such as a jump that leads to a place
// between the number and the call, gives no size.
func goSize(machine string, text []byte, from, call, to int) int {
	from, to = max(0, from), min(len(text), to)
	switch machine {
	case "amd64":
		for at := call - 5; at >= max(from, call-48); at-- {
			if text[at] != 0xb9 || !plainSize(at32(text, at+1)) {
				continue
			}
			next := map[int]bool{}
			for place := at + 5; ; {
				next[place] = true
				if place == call {
					break
				}
				size := simpleSize(text[place:call])
				if size == 0 {
					return 0
				}
				place += size
			}
			for place := from; place < to; place++ {
				short := place+2 <= len(text) && (text[place]&0xf0 == 0x70 || text[place] == 0xeb) && next[place+2+int(int8(text[place+1]))]
				long := place+5 <= len(text) && (text[place]&0xf0 == 0x80 || text[place] == 0xe9) && next[place+5+int(int32(at32(text, place+1)))]
				if short || long {
					return 0
				}
			}
			return at32(text, at+1)
		}
	case "arm64":
		for at := call - 4; at >= max(from, call-48); at -= 4 {
			word := binary.LittleEndian.Uint32(text[at:])
			size := 0
			switch {
			case word&0x7fe0001f == 0x52800002: // MOVZ, with a number of 16 bits.
				size = int(word >> 5 & 0xffff)
			case word&0xffc003ff == 0xb24003e2, word&0xffc003ff == 0x320003e2: // ORR with a run of ones.
				width := 32 + int(word>>31)*32
				ones, turn := uint64(1)<<(word>>10&0x3f+1)-1, int(word>>16&0x3f)
				if width == 64 {
					size = int(bits.RotateLeft64(ones, -turn) & (1<<32 - 1))
				} else {
					size = int(bits.RotateLeft32(uint32(ones), -turn))
				}
			case word&0x1f == 2, word>>26 == 0x25, armJump(word) != 0, word>>25&0x7f == 0x6b: // Something else in this place, or a way out.
				return 0
			}
			if !plainSize(size) {
				if size != 0 {
					return 0
				}
				continue
			}
			for place := from; place+4 <= to; place += 4 {
				if jump := armJump(binary.LittleEndian.Uint32(text[place:])); jump != 0 && place+jump > at && place+jump <= call {
					return 0
				}
			}
			return size
		}
	}
	return 0
}

// armJump gives how far a jump of arm64 leads, or 0 for another instruction.
func armJump(word uint32) int {
	switch {
	case word>>26 == 0x05: // B
		return int(int32(word<<6) >> 4)
	case word>>24 == 0x54, word>>25&0x3f == 0x1a: // B with a condition, CBZ and CBNZ.
		return int(int32(word<<8)>>11) &^ 3
	case word>>25&0x3f == 0x1b: // TBZ and TBNZ
		return int(int32(word<<13)>>16) &^ 3
	}
	return 0
}

// simpleSize gives the bytes of an instruction for amd64 that only gives
// another register its value, or 0 for one that this does not know.
func simpleSize(code []byte) int {
	at, high := 0, false // high: the register is one of the later eight.
	low := byte(0)
	if len(code) > 0 && code[0]&0xf0 == 0x40 {
		low, at = code[0], 1
	}
	if len(code) < at+1 {
		return 0
	}
	op := code[at]
	if op == 0x90 {
		return at + 1
	}
	if op&0xf8 == 0xb8 && low&8 == 0 {
		if high = low&1 != 0; op&7 == 1 && !high {
			return 0
		}
		return at + 5
	}
	if len(code) < at+2 {
		return 0
	}
	form := code[at+1]
	target := form >> 3 & 7
	high = low&4 != 0
	kind := form >> 6
	switch op {
	case 0x8b, 0x8d: // Reads a value or an address into the register.
	case 0x89: // Between registers, or into memory.
		if kind == 3 {
			target, high = form&7, low&1 != 0
		} else {
			target = 0
		}
	case 0x31, 0x33:
		if kind != 3 || form>>3&7 != form&7 {
			return 0
		}
	default:
		return 0
	}
	if target == 1 && !high {
		return 0
	}
	size := at + 2
	if kind != 3 && form&7 == 4 {
		size++
		if len(code) < size || kind == 0 && code[size-1]&7 == 5 {
			return 0
		}
	}
	switch {
	case kind == 1:
		size++
	case kind == 2, kind == 0 && form&7 == 5:
		size += 4
	}
	if size > len(code) {
		return 0
	}
	return size
}

func plainSize(size int) bool { return size >= 512 && size <= 16384 && size%256 == 0 }

// goUsed is one call to cryptography that the program has.
type goUsed struct {
	caller, file, space, name string
	line, size                int
}

// goProgramCalls gives the calls from the code of the program and of its
// libraries. The standard library calls itself a lot, and that is left out.
func goProgramCalls(data []byte, machine string, text []byte, origin goOrigin, wanted func(space string) bool, work *programWork) ([]programUnit, string) {
	table := goTableIn(data)
	if table == nil {
		return nil, goNoTable
	}
	table.findTree(data, work)
	goals := map[int]string{}
	named := map[string]bool{}
	useful := func(name string) bool {
		known, seen := named[name]
		if !seen {
			space, rest := goName(name)
			known = wanted(space) && rest != "init" && !strings.ContainsAny(rest, ".([") && rest[0] >= 'A' && rest[0] <= 'Z'
			named[name] = known
		}
		return known
	}
	functions := make([]goFunction, table.count)
	for index := range functions {
		if work.stop(64) {
			return nil, ""
		}
		functions[index] = table.function(index)
		if useful(functions[index].name) {
			goals[functions[index].start] = functions[index].name
		}
	}
	seen := map[goUsed]bool{}
	add := func(f goFunction, place int, target string, size int) {
		one := goUsed{caller: f.caller(place), size: size}
		space, _ := goName(one.caller)
		if _, counts := origin.of(space); !counts {
			return
		}
		one.space, one.name = goName(target)
		one.file, one.line = f.source(place)
		seen[one] = true
	}
	gap := ""
	from, sure := table.start(machine, text, work)
	switch {
	case machine != "amd64" && machine != "386" && machine != "arm64":
		gap = goOtherMachine
	case !sure:
		gap = goNoTable
	default:
		goCallPlaces(machine, text, func(at, to int) {
			target := goals[to-from]
			if target == "" || work.stop(1<<10) {
				return
			}
			index, exact := slices.BinarySearchFunc(functions, at-from, func(f goFunction, place int) int { return f.start - place })
			if !exact {
				index--
			}
			if index < 0 || at-from >= functions[index].end {
				return
			}
			size := 0
			if target == "crypto/rsa.GenerateKey" {
				size = goSize(machine, text, from+functions[index].start, at, from+functions[index].end)
			}
			add(functions[index], at-from, target, size)
		})
	}
	for _, f := range functions {
		if work.stop(1 << 10) {
			break
		}
		most := -1
		table.each(f.inlineList(), func(_, value int) bool {
			most = max(most, value)
			return true
		})
		for index := range min(most+1, len(table.tree)/16) {
			if work.stop(64) {
				break
			}
			if name, place, found := f.inlined(index); found && useful(name) {
				add(f, place, name, 0)
			}
		}
	}
	return goUnits(seen, origin, work), gap
}

const (
	goNoTable      = "the list of functions of this Go program could not be read, so its calls are unknown"
	goOtherMachine = "calls in Go programs are read for the processors amd64, 386 and arm64 only; calls that the compiler replaced by their body are listed"
)

// goUnits writes the calls down as Go. Calls on one line are put together in
// the way that the rules expect, as in ecdsa.GenerateKey(elliptic.P256(), r).
func goUnits(seen map[goUsed]bool, origin goOrigin, work *programWork) []programUnit {
	files := map[string][]goUsed{}
	for one := range seen {
		space, _ := goName(one.caller)
		if space == "main" && origin.main != "" && origin.main != "command-line-arguments" {
			space = origin.main
		}
		file := path.Base(strings.ReplaceAll(one.file, "\\", "/"))
		if one.file == "" {
			file = "unknown.go"
		}
		files[space+"/"+file] = append(files[space+"/"+file], one)
	}
	var out []programUnit
	for name, calls := range files {
		slices.SortFunc(calls, func(a, b goUsed) int {
			return strings.Compare(fmt.Sprintf("%s\x00%08d%s.%s", a.caller, a.line, a.space, a.name), fmt.Sprintf("%s\x00%08d%s.%s", b.caller, b.line, b.space, b.name))
		})
		space, _ := goName(calls[0].caller)
		context, _ := origin.of(space)
		unit := programUnit{file: name, language: "go", context: context}
		spaces := map[string]string{}
		var body []programCall
		var block goUsed // The function of these calls, and where its block cipher comes from.
		for len(calls) != 0 {
			end := slices.IndexFunc(calls, func(one goUsed) bool { return one.caller != calls[0].caller || one.line != calls[0].line })
			if end < 0 {
				end = len(calls)
			}
			if calls[0].caller != block.caller {
				block = goUsed{caller: calls[0].caller}
				for _, one := range calls {
					if one.caller == block.caller && strings.HasPrefix(one.name, "New") && strings.HasSuffix(one.name, "Cipher") && block.space != one.space {
						block.space += one.space
					}
				}
			}
			for _, text := range goLine(calls[:end], block.space == "crypto/aes", func(space string) string {
				if spaces[space] == "" {
					spaces[space] = "p" + strconv.Itoa(len(spaces))
				}
				return spaces[space]
			}) {
				if work.keeps(text) {
					body = append(body, programCall{text: text, line: calls[0].line})
				}
			}
			calls = calls[end:]
		}
		unit.calls = append(unit.calls, programCall{text: "package p"})
		for space, short := range spaces {
			unit.calls = append(unit.calls, programCall{text: "import " + short + " " + strconv.Quote(space)})
		}
		unit.calls = append(append(append(unit.calls, programCall{text: "func f() {"}), body...), programCall{text: "}"})
		out = append(out, unit)
	}
	slices.SortFunc(out, func(a, b programUnit) int { return strings.Compare(a.file, b.file) })
	return out
}

// goLine writes the calls of one line.
// With aes, the function makes only AES, so a mode such as GCM is for AES.
func goLine(calls []goUsed, aes bool, short func(string) string) []string {
	write := func(one goUsed, arguments ...string) string {
		return short(one.space) + "." + one.name + "(" + strings.Join(arguments, ", ") + ")"
	}
	inner, outer := -1, -1
	for i, one := range calls {
		switch {
		case one.space == "crypto/elliptic" && goInventory[one.space+"."+one.name].result != "", one.space == "crypto/ecdh" && goCalls[one.space+"."+one.name].result != "",
			one.space == "crypto/mldsa" && strings.HasPrefix(one.name, "MLDSA"):
			inner = i
		case (one.space == "crypto/ecdsa" || one.space == "crypto/elliptic" || one.space == "crypto/mldsa") && one.name == "GenerateKey", one.name == "DHKEM":
			outer = i
		}
	}
	var out []string
	for i, one := range calls {
		switch {
		case i == inner && outer >= 0:
		case i == outer && inner >= 0:
			out = append(out, write(one, write(calls[inner]), "r"))
		case aes && one.space == "crypto/aes" && one.name == "NewCipher":
			out = append(out, "b := "+write(one, "r"))
		case aes && one.space == "crypto/cipher":
			out = append(out, write(one, "b"))
		case one.size != 0:
			out = append(out, write(one, "r", strconv.Itoa(one.size)))
		default:
			out = append(out, write(one, "r"))
		}
	}
	return out
}
