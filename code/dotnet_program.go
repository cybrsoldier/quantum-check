// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// A program for .NET has tables that say which method of which class each
// instruction calls (ECMA-335, partition II). This file writes those calls
// down again as lines of C#, so that the rules for source code read them too.

var errAssembly = errors.New("the tables of this .NET program could not be read")

// The tables of ECMA-335, II.22. Each letter is a column: 2 and 4 are numbers,
// s, g and b are places in the heaps, i with a number is a row of that table,
// and a capital letter is a row of one of several tables.
var assemblyTables = [...]string{
	0x00: "2sggg", 0x01: "Rss", 0x02: "4ssTi04i06", 0x03: "i04", 0x04: "2sb", 0x05: "i06", 0x06: "422sbi08", 0x07: "i08", 0x08: "22s",
	0x09: "i02T", 0x0a: "Psb", 0x0b: "2Kb", 0x0c: "HCb", 0x0d: "Mb", 0x0e: "2Db", 0x0f: "24i02", 0x10: "4i04", 0x11: "b", 0x12: "i02i14",
	0x13: "i14", 0x14: "2sT", 0x15: "i02i17", 0x16: "i17", 0x17: "2sb", 0x18: "2i06S", 0x19: "i02OO", 0x1a: "s", 0x1b: "b", 0x1c: "2Fsi1a",
	0x1d: "4i04", 0x1e: "44", 0x1f: "4", 0x20: "42222" + "4bss", 0x21: "4", 0x22: "444", 0x23: "22224bssb", 0x24: "4i23", 0x25: "444i23",
	0x26: "4sb", 0x27: "44ssI", 0x28: "44sI", 0x29: "i02i02", 0x2a: "22Ys", 0x2b: "Ob", 0x2c: "i2aT",
}

// The tables that a column with a capital letter can point to, with the number
// of bits that say which one it is.
var assemblyChoices = map[byte]struct {
	bits   int
	tables []int
}{
	'T': {2, []int{0x02, 0x01, 0x1b}}, 'K': {2, []int{0x04, 0x08, 0x17}}, 'M': {1, []int{0x04, 0x08}}, 'D': {2, []int{0x02, 0x06, 0x20}},
	'P': {3, []int{0x02, 0x01, 0x1a, 0x06, 0x1b}}, 'S': {1, []int{0x14, 0x17}}, 'O': {1, []int{0x06, 0x0a}}, 'F': {1, []int{0x04, 0x06}},
	'I': {2, []int{0x26, 0x23, 0x27}}, 'C': {3, []int{0x06, 0x0a}}, 'R': {2, []int{0x00, 0x1a, 0x23, 0x01}}, 'Y': {1, []int{0x02, 0x06}},
	'H': {5, []int{0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b}},
}

type assembly struct {
	strings, blobs, texts []byte
	rows                  [0x2d]int
	size                  [0x2d]int
	columns               [0x2d][]int // How many bytes each column takes.
	tables                [0x2d][]byte
	image                 *pe.File
	name, version         string
}

// readAssembly reads the tables of a .NET program. It gives nil for a program
// that is none.
func readAssembly(file *pe.File, most int64) (*assembly, error) {
	var directories []pe.DataDirectory
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		directories = header.DataDirectory[:]
	case *pe.OptionalHeader64:
		directories = header.DataDirectory[:]
	}
	if len(directories) < 15 || directories[14].VirtualAddress == 0 {
		return nil, nil
	}
	out := &assembly{image: file}
	header := out.memory(directories[14].VirtualAddress, 72)
	if len(header) < 16 {
		return nil, errAssembly
	}
	size := int64(binary.LittleEndian.Uint32(header[12:]))
	if size > most {
		return nil, errAssembly
	}
	root := out.memory(binary.LittleEndian.Uint32(header[8:]), size)
	if len(root) < 20 || binary.LittleEndian.Uint32(root) != 0x424A5342 {
		return nil, errAssembly
	}
	r := &littleReader{data: root}
	r.take(12)
	r.take(int(r.number(4)))
	r.take(2)
	var tables []byte
	for range r.number(2) {
		from, length := int64(r.number(4)), int64(r.number(4))
		end := bytes.IndexByte(r.data, 0)
		if end < 0 || r.broken || from+length > int64(len(root)) {
			return nil, errAssembly
		}
		name, heap := string(r.data[:end]), root[from:from+length]
		r.take((end + 4) &^ 3)
		switch name {
		case "#~", "#-":
			tables = heap
		case "#Strings":
			out.strings = heap
		case "#Blob":
			out.blobs = heap
		case "#US":
			out.texts = heap
		}
	}
	if err := out.layout(tables); err != nil {
		return nil, err
	}
	if own := out.row(0x20, 1); own != nil {
		out.name, out.version = out.text(own[7]), versionText(own[1:5])
	}
	return out, nil
}

func versionText(parts []int) string {
	return fmt.Sprintf("%d.%d.%d.%d", parts[0], parts[1], parts[2], parts[3])
}

// littleReader reads numbers with the smallest byte first.
type littleReader struct {
	data   []byte
	broken bool
}

func (r *littleReader) take(count int) []byte {
	if count < 0 || count > len(r.data) {
		r.broken, r.data = true, nil
		return nil
	}
	out := r.data[:count]
	r.data = r.data[count:]
	return out
}

func (r *littleReader) number(bytes int) uint64 { return littleNumber(r.take(bytes)) }

func littleNumber(part []byte) uint64 {
	out := uint64(0)
	for i, one := range part {
		out |= uint64(one) << (8 * i)
	}
	return out
}

// memory gives the bytes that the program has at an address when it runs.
func (a *assembly) memory(address uint32, size int64) []byte {
	for _, section := range a.image.Sections {
		if address >= section.VirtualAddress && address < section.VirtualAddress+max(section.VirtualSize, section.Size) {
			from := int64(address - section.VirtualAddress)
			if from >= int64(section.Size) {
				return nil
			}
			out := make([]byte, min(size, int64(section.Size)-from))
			if count, _ := section.ReadAt(out, from); count != len(out) {
				return nil
			}
			return out
		}
	}
	return nil
}

func (a *assembly) layout(data []byte) error {
	r := &littleReader{data: data}
	r.take(6)
	heaps := r.number(1)
	r.take(1)
	valid := r.number(8)
	r.take(8)
	for table := range 64 {
		if valid>>table&1 == 0 {
			continue
		}
		count := r.number(4)
		if table >= len(a.rows) || count > 1<<24 {
			return errAssembly // The tables of a debug file come after those of a program.
		}
		a.rows[table] = int(count)
	}
	if heaps&0x40 != 0 {
		r.take(4)
	}
	wide := func(big bool) int {
		if big {
			return 4
		}
		return 2
	}
	for table, form := range assemblyTables {
		for i := 0; i < len(form); i++ {
			width := 0
			switch kind := form[i]; kind {
			case '2', '4':
				width = int(kind - '0')
			case 's':
				width = wide(heaps&1 != 0)
			case 'g':
				width = wide(heaps&2 != 0)
			case 'b':
				width = wide(heaps&4 != 0)
			case 'i':
				other, _ := strconv.ParseInt(form[i+1:i+3], 16, 32)
				width = wide(a.rows[other] >= 1<<16)
				i += 2
			default:
				most := 0
				for _, other := range assemblyChoices[kind].tables {
					most = max(most, a.rows[other])
				}
				width = wide(bits.Len(uint(most))+assemblyChoices[kind].bits > 16)
			}
			a.columns[table] = append(a.columns[table], width)
			a.size[table] += width
		}
		a.tables[table] = r.take(a.size[table] * a.rows[table])
	}
	if r.broken {
		return errAssembly
	}
	return nil
}

// row gives the columns of a row. The first one is 1.
func (a *assembly) row(table, index int) []int {
	if table >= len(a.rows) || index < 1 || index > a.rows[table] {
		return nil
	}
	r := &littleReader{data: a.tables[table][(index-1)*a.size[table]:]}
	out := make([]int, len(a.columns[table]))
	for i, width := range a.columns[table] {
		out[i] = int(r.number(width))
	}
	return out
}

func (a *assembly) choice(kind byte, value int) (table, index int) {
	choice := assemblyChoices[kind]
	which := value & (1<<choice.bits - 1)
	if which >= len(choice.tables) {
		return -1, 0
	}
	return choice.tables[which], value >> choice.bits
}

func (a *assembly) text(at int) string {
	if at <= 0 || at >= len(a.strings) {
		return ""
	}
	part := a.strings[at:min(len(a.strings), at+longestCall)]
	if end := bytes.IndexByte(part, 0); end >= 0 {
		part = part[:end]
	}
	return string(part)
}

func packedNumber(data []byte) (value, size int) {
	switch {
	case len(data) == 0:
		return 0, 0
	case data[0]&0x80 == 0:
		return int(data[0]), 1
	case data[0]&0x40 == 0 && len(data) > 1:
		return int(data[0]&0x3f)<<8 | int(data[1]), 2
	case len(data) > 3:
		return int(data[0]&0x1f)<<24 | int(data[1])<<16 | int(data[2])<<8 | int(data[3]), 4
	}
	return 0, 0
}

func heapPart(heap []byte, at int) []byte {
	if at <= 0 || at >= len(heap) {
		return nil
	}
	length, size := packedNumber(heap[at:])
	if size == 0 || at+size+length > len(heap) {
		return nil
	}
	return heap[at+size : at+size+length]
}

// typeName gives the whole name of a class, as in
// System.Security.Cryptography.ECCurve.NamedCurves.
func (a *assembly) typeName(table, index int) string {
	name := ""
	for range 8 { // A class can be in another class.
		switch table {
		case 0x01:
			row := a.row(table, index)
			if row == nil {
				return ""
			}
			name = strings.TrimSuffix(cleanName(a.text(row[1]))+"."+name, ".")
			outer, place := a.choice('R', row[0])
			if outer != 0x01 {
				return strings.TrimPrefix(a.text(row[2])+"."+name, ".")
			}
			index = place
		case 0x02:
			row := a.row(table, index)
			if row == nil {
				return ""
			}
			name = strings.TrimSuffix(cleanName(a.text(row[1]))+"."+name, ".")
			outer := a.outer(index)
			if outer == 0 {
				return strings.TrimPrefix(a.text(row[2])+"."+name, ".")
			}
			index = outer
		case 0x1b: // List<T> and other forms of a class.
			row := a.row(table, index)
			if row == nil {
				return ""
			}
			form := heapPart(a.blobs, row[0])
			if len(form) < 3 || form[0] != 0x15 {
				return ""
			}
			token, _ := packedNumber(form[2:])
			table, index = a.choice('T', token)
		default:
			return ""
		}
	}
	return ""
}

// cleanName leaves out what the compiler adds, as in List`1.
func cleanName(name string) string {
	name, _, _ = strings.Cut(name, "`")
	return name
}

// outer gives the class that another one is in. The rows are in order.
func (a *assembly) outer(index int) int {
	low, high := 1, a.rows[0x29]
	for low <= high {
		middle := (low + high) / 2
		row := a.row(0x29, middle)
		switch {
		case row[0] == index:
			return max(0, min(row[1], index-1)) // The outer class comes first, so this ends.
		case row[0] < index:
			low = middle + 1
		default:
			high = middle - 1
		}
	}
	return 0
}

// A calledMethod is what the tables say about the method of an instruction.
type calledMethod struct {
	class, name string
	parameters  int
	object      bool // It is called on an object.
	gives       bool
}

func (a *assembly) method(token int) calledMethod {
	table, index := token>>24, token&0xffffff
	if table == 0x2b { // A method with types of its own, as in Read<T>.
		row := a.row(table, index)
		if row == nil {
			return calledMethod{}
		}
		table, index = a.choice('O', row[0])
	}
	row := a.row(table, index)
	if row == nil {
		return calledMethod{}
	}
	out, form := calledMethod{}, []byte(nil)
	switch table {
	case 0x06:
		out.name, form = a.text(row[3]), heapPart(a.blobs, row[4])
	case 0x0a:
		out.name, form = a.text(row[1]), heapPart(a.blobs, row[2])
		out.class = a.typeName(a.choice('P', row[0]))
	default:
		return out
	}
	if len(form) < 3 {
		return out
	}
	kind := form[0]
	form = form[1:]
	if kind&0x10 != 0 {
		_, size := packedNumber(form)
		form = form[size:]
	}
	count, size := packedNumber(form)
	form = form[size:]
	out.parameters, out.object = count, kind&0x20 != 0
	out.gives = len(form) != 0 && form[0] != 0x01
	return out
}

// field gives a value of a class, such as OpCodes.Add.
func (a *assembly) field(token int) string {
	if token>>24 != 0x0a {
		return ""
	}
	row := a.row(0x0a, token&0xffffff)
	if row == nil {
		return ""
	}
	return a.typeName(a.choice('P', row[0])) + "." + a.text(row[1])
}

func (a *assembly) userText(token int) (string, bool) {
	part := heapPart(a.texts, token&0xffffff)
	if token>>24 != 0x70 || len(part)%2 == 0 {
		return "", false
	}
	units := make([]uint16, len(part)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(part[2*i:])
	}
	return string(utf16.Decode(units)), true
}

// calls gives the calls of each class to what wanted names.
func (a *assembly) calls(wanted func(class string) bool, work *programWork, found func(class string, calls []programCall, imports []string)) {
	useful := false
	for index := 1; index <= a.rows[0x01] && !useful && !work.stop(64); index++ {
		useful = wanted(a.typeName(0x01, index))
	}
	if !useful {
		return
	}
	for class := 1; class <= a.rows[0x02] && !work.stop(64); class++ {
		first, last := a.row(0x02, class)[5], a.rows[0x06]+1
		if class < a.rows[0x02] {
			last = a.row(0x02, class+1)[5]
		}
		code := dotnetCode{assembly: a, wanted: wanted}
		code.work = work
		for index := first; index < last && !work.stop(64); index++ {
			if row := a.row(0x06, index); row != nil && row[0] != 0 {
				code.method(uint32(row[0]))
			}
		}
		if len(code.calls) != 0 {
			outside := class
			for next := class; next != 0; next = a.outer(next) {
				outside = next
			}
			found(a.typeName(0x02, outside), code.calls, slices.Sorted(maps.Keys(code.imports)))
		}
	}
}

// dotnetCode follows the instructions of a method like javaCode does.
type dotnetCode struct {
	assembly *assembly
	wanted   func(string) bool
	shared   map[int]bool      // Local values whose address is given away.
	classes  map[string]string // Of objects that came from somewhere else.
	javaCode                   // Its stack, its names and its calls.
}

func (c *dotnetCode) method(address uint32) {
	head := c.assembly.memory(address, 12)
	if len(head) == 0 {
		return
	}
	size, start := 0, 1
	if head[0]&3 == 2 {
		size = int(head[0] >> 2)
	} else if len(head) == 12 {
		size, start = int(binary.LittleEndian.Uint32(head[4:])), 12
	}
	if size > 16<<20 {
		return
	}
	code := c.assembly.memory(address+uint32(start), int64(size))
	if len(code) != size || c.work.stop(size) {
		return
	}
	targets, stores, shared := map[int]bool{}, map[int]int{}, map[int]bool{}
	for at := 0; at < size; {
		op, operand, next := dotnetOperation(code, at)
		if next == 0 {
			break
		}
		for _, target := range dotnetJumps(op, operand, next) {
			targets[target] = true
		}
		if slot, found := dotnetLocal(op, operand, 0x0a, 0x13, 0x10e); found {
			stores[slot]++
		}
		if op == 0x12 || op == 0x10d { // Somebody else gets its address and can change it.
			shared[int(littleNumber(operand))] = true
		}
		at = next
	}
	c.stack, c.locals, c.stores, c.shared = nil, map[int]stackValue{}, stores, shared
	for at := 0; at < size; {
		if targets[at] {
			c.meet()
		}
		op, operand, next := dotnetOperation(code, at)
		if next == 0 || c.work.stop(next-at) {
			return
		}
		c.step(op, operand)
		at = next
	}
}

// dotnetOperation reads an instruction. The ones that start with 0xfe are here
// 0x100 and what follows.
func dotnetOperation(code []byte, at int) (op int, operand []byte, next int) {
	op = int(code[at])
	at++
	if op == 0xfe {
		if at >= len(code) {
			return 0, nil, 0
		}
		op = 0x100 | int(code[at])
		at++
	}
	size := 0
	switch {
	case op == 0x45: // switch
		if at+4 > len(code) {
			return 0, nil, 0
		}
		count := int(binary.LittleEndian.Uint32(code[at:]))
		if count > len(code) {
			return 0, nil, 0
		}
		size = 4 + 4*count
	case op >= 0x0e && op <= 0x13, op == 0x1f, op >= 0x2b && op <= 0x37, op == 0xde, op == 0x112, op == 0x119:
		size = 1
	case op >= 0x109 && op <= 0x10e:
		size = 2
	case op == 0x21, op == 0x23:
		size = 8
	case op == 0x20, op == 0x22, op == 0x27, op == 0x28, op == 0x29, op >= 0x38 && op <= 0x44, op >= 0x6f && op <= 0x75, op == 0x79,
		op >= 0x7b && op <= 0x81, op == 0x8c, op == 0x8d, op == 0x8f, op >= 0xa3 && op <= 0xa5, op == 0xc2, op == 0xc6, op == 0xd0, op == 0xdd,
		op == 0x106, op == 0x107, op == 0x115, op == 0x116, op == 0x11c:
		size = 4
	}
	if at+size > len(code) {
		return 0, nil, 0
	}
	return op, code[at : at+size], at + size
}

func dotnetJumps(op int, operand []byte, next int) []int {
	switch {
	case op >= 0x2b && op <= 0x37, op == 0xde:
		return []int{next + int(int8(operand[0]))}
	case op >= 0x38 && op <= 0x44, op == 0xdd:
		return []int{next + int(int32(binary.LittleEndian.Uint32(operand)))}
	case op == 0x45:
		var out []int
		for at := 4; at < len(operand); at += 4 {
			out = append(out, next+int(int32(binary.LittleEndian.Uint32(operand[at:]))))
		}
		return out
	}
	return nil
}

// dotnetLocal gives the local value of an instruction that has a short form
// for the first four, one with a byte and one with two.
func dotnetLocal(op int, operand []byte, first, short, long int) (int, bool) {
	switch {
	case op >= first && op < first+4:
		return op - first, true
	case op == short || op == long:
		return int(littleNumber(operand)), true
	}
	return 0, false
}

func (c *dotnetCode) step(op int, operand []byte) {
	if slot, found := dotnetLocal(op, operand, 0x0a, 0x13, 0x10e); found {
		if value := c.pop(); !c.shared[slot] {
			c.set(slot, value)
		}
		return
	}
	if slot, found := dotnetLocal(op, operand, 0x06, 0x11, 0x10c); found {
		if value, known := c.local(slot); known {
			c.push(value)
		} else {
			c.unknown(false)
		}
		return
	}
	number := func(value int) { c.push(stackValue{text: strconv.Itoa(value)}) }
	change := func(takes, gives int) {
		for range takes {
			c.pop()
		}
		for range gives {
			c.unknown(false)
		}
	}
	token := 0
	if len(operand) == 4 {
		token = int(binary.LittleEndian.Uint32(operand))
	}
	switch {
	case op == 0x14:
		c.push(stackValue{text: "null"})
	case op >= 0x15 && op <= 0x1e:
		number(op - 0x16)
	case op == 0x1f:
		number(int(int8(operand[0])))
	case op == 0x20:
		number(int(int32(token)))
	case op == 0x25:
		top := c.pop()
		c.push(top)
		c.push(top)
	case op == 0x26, op == 0x2c, op == 0x2d, op == 0x39, op == 0x3a, op == 0x45, op == 0x10, op == 0x10b, op == 0x7a, op == 0x80, op == 0x115, op == 0x111:
		change(1, 0)
	case op == 0x28, op == 0x6f, op == 0x73:
		c.invoke(op, c.assembly.method(token))
	case op == 0x2a, op == 0xdd, op == 0xde, op == 0xdc, op == 0x27, op == 0x11a:
		c.stack = nil
	case op >= 0x2e && op <= 0x37, op >= 0x3b && op <= 0x44, op >= 0x51 && op <= 0x57, op == 0xdf, op == 0x70, op == 0x7d, op == 0x81:
		change(2, 0)
	case op >= 0x58 && op <= 0x64, op >= 0xd6 && op <= 0xdb, op >= 0x101 && op <= 0x105:
		change(2, 1)
	case op == 0x71, op >= 0x46 && op <= 0x50, op >= 0x65 && op <= 0x6e, op >= 0x74 && op <= 0x76, op == 0x79, op == 0x7b, op == 0x7c,
		op >= 0x82 && op <= 0x8e, op >= 0xb3 && op <= 0xba, op == 0xd1, op == 0xd2, op == 0xd3, op == 0x107, op == 0x10f, op == 0xc2, op == 0xc3, op == 0xc6, op == 0xe0:
		if op != 0x74 && op != 0x75 { // A cast leaves the object as it is.
			change(1, 1)
		}
	case op == 0x72:
		if text, found := c.assembly.userText(token); found {
			c.push(stackValue{text: programText(text, c.name)})
		} else {
			c.unknown(false)
		}
	case op == 0x7e:
		if name := c.assembly.field(token); c.wanted(name[:max(0, strings.LastIndexByte(name, '.'))]) {
			end := max(0, strings.LastIndexByte(name, '.'))
			c.push(stackValue{text: c.place("csharp", name[:end]) + name[end:]})
		} else {
			c.unknown(false)
		}
	case op >= 0x90 && op <= 0x9a, op == 0xa3, op == 0x8f:
		change(2, 1)
	case op >= 0x9b && op <= 0xa2, op == 0xa4, op == 0x117, op == 0x118:
		change(3, 0)
	case op >= 0x02 && op <= 0x05, op == 0x0e, op == 0x0f, op == 0x12, op >= 0x21 && op <= 0x23, op == 0x7f, op == 0xd0, op == 0x100, op == 0x106,
		op == 0x109, op == 0x10a, op == 0x10d, op == 0x11c:
		change(0, 1)
	}
}

func (c *dotnetCode) invoke(op int, called calledMethod) {
	arguments := make([]string, min(called.parameters, 1<<8))
	for i := range slices.Backward(arguments) {
		arguments[i] = c.pop().text
	}
	arguments = arguments[:min(len(arguments), mostArguments)]
	object := stackValue{}
	if called.object && op != 0x73 {
		object = c.pop()
	}
	if op == 0x73 {
		called.gives = true
	}
	list, given := strings.Join(arguments, ", "), stackValue{text: c.name()}
	class := ""
	if c.wanted(called.class) {
		class = c.place("csharp", called.class)
	}
	property, get := strings.CutPrefix(called.name, "get_")
	set, sets := strings.CutPrefix(called.name, "set_")
	text := ""
	switch {
	case class == "":
	case op == 0x73:
		text = fmt.Sprintf("var %s = new %s(%s);", given.text, class, list)
	case called.name == ".ctor":
	case get && !called.object:
		given.text = class + "." + property // As in HashAlgorithmName.SHA256.
	case !called.object:
		text = fmt.Sprintf("%s.%s(%s);", class, called.name, list)
		if called.gives {
			text = "var " + given.text + " = " + text
		}
	case !javaWord(object.text), get:
	case sets && len(arguments) == 1:
		text = fmt.Sprintf("%s.%s = %s;", object.text, set, list)
	default:
		// A cast gives one object several classes, as in key is RSA rsa.
		if short := strings.TrimPrefix(class, dotnet+"."); !c.known[object.text] || c.classes[object.text] != "" && c.classes[object.text] != short {
			if c.classes == nil {
				c.classes = map[string]string{}
			}
			if c.classes[object.text] == "" {
				c.classes[object.text] = short
			} else {
				object.text += strings.ReplaceAll(short, ".", "")
			}
			c.declare(object.text, short, 0)
		}
		text = fmt.Sprintf("%s.%s(%s);", object.text, called.name, list)
	}
	if text != "" && c.write(programCall{text: text}) {
		c.keep(given.text)
	}
	if called.gives {
		c.push(given)
	}
}
