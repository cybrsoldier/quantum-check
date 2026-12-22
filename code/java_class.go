// SPDX-License-Identifier: Apache-2.0

package code

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// A compiled class still says which method of which class it calls, and with
// what text or number. This file writes those calls down again as lines of
// Java, so that the rules for source code read them too.

var errClass = errors.New("compiled class could not be read")

// A classReader reads numbers in the order of the class format. After the end
// it gives zeros and keeps in mind that the file is broken.
type classReader struct {
	data   []byte
	broken bool
}

func (r *classReader) take(count int) []byte {
	if count < 0 || count > len(r.data) {
		r.broken, r.data = true, nil
		return nil
	}
	out := r.data[:count]
	r.data = r.data[count:]
	return out
}

func (r *classReader) u1() int {
	if part := r.take(1); part != nil {
		return int(part[0])
	}
	return 0
}

func (r *classReader) u2() int {
	if part := r.take(2); part != nil {
		return int(binary.BigEndian.Uint16(part))
	}
	return 0
}

func (r *classReader) u4() int {
	if part := r.take(4); part != nil {
		return int(binary.BigEndian.Uint32(part))
	}
	return 0
}

type classConstant struct {
	tag  int
	text string
	a, b int
}

type javaClass struct {
	constants []classConstant
	name      string // As in com.acme.Keys$Inner
	imports   []string
	source    string // The name of its source file, when the class says it.
}

// extension gives the ending of the source file: Kotlin and Scala are
// compiled to the same kind of class.
func (c *javaClass) extension() string {
	if at := strings.LastIndexByte(c.source, '.'); at >= 0 {
		return c.source[at:]
	}
	return ".java"
}

func (c *javaClass) at(index int) classConstant {
	if index <= 0 || index >= len(c.constants) {
		return classConstant{}
	}
	return c.constants[index]
}

func (c *javaClass) utf8(index int) string { return c.at(index).text }

func (c *javaClass) class(index int) string {
	return strings.ReplaceAll(c.utf8(c.at(index).a), "/", ".")
}

// member gives the class, the name and the type of a field or a method.
func (c *javaClass) member(index int) (owner, name, kind string) {
	one := c.at(index)
	both := c.at(one.b)
	return c.class(one.a), c.utf8(both.a), c.utf8(both.b)
}

// A programCall is a call in a compiled program, written as source code.
type programCall struct {
	text string
	line int // In the source file, when the program says it.
	bits int // The size that a later call gives to the key.
}

// readJavaClass gives the calls in a compiled class of what wanted names.
func readJavaClass(data []byte, wanted func(class string) bool, work *programWork) (*javaClass, []programCall, error) {
	r := &classReader{data: data}
	if r.u4() != 0xCAFEBABE {
		return nil, nil, errClass
	}
	r.take(4)
	class := &javaClass{constants: make([]classConstant, 1, 64)}
	for count := r.u2(); len(class.constants) < count && !r.broken; {
		one := classConstant{tag: r.u1()}
		wide := false
		switch one.tag {
		case 1:
			one.text = string(r.take(r.u2()))
		case 3:
			one.a = int(int32(uint32(r.u4())))
		case 4:
			r.take(4)
		case 5, 6:
			r.take(8)
			wide = true
		case 7, 8, 16, 19, 20:
			one.a = r.u2()
		case 9, 10, 11, 12, 17, 18:
			one.a, one.b = r.u2(), r.u2()
		case 15:
			r.take(3)
		default:
			return nil, nil, errClass
		}
		class.constants = append(class.constants, one)
		if wide {
			class.constants = append(class.constants, classConstant{}) // These take two places.
		}
	}
	r.take(2)
	class.name = class.class(r.u2())
	r.take(2)
	r.take(2 * r.u2())
	if r.broken {
		return nil, nil, errClass
	}
	if !slices.ContainsFunc(class.constants, func(one classConstant) bool {
		return one.tag == 7 && !work.stop(len(class.utf8(one.a))) && wanted(strings.ReplaceAll(class.utf8(one.a), "/", "."))
	}) {
		return class, nil, nil // Most classes.
	}
	reader := javaCode{class: class, wanted: wanted, work: work}
	for part := range 2 { // The fields, and then the methods.
		for range r.u2() {
			static, _, kind := r.u2()&8 != 0, r.u2(), class.utf8(r.u2())
			for range r.u2() {
				name, body := class.utf8(r.u2()), &classReader{}
				body.data = r.take(r.u4())
				if part == 1 && name == "Code" {
					slots, _ := javaParameters(kind, true)
					if !static {
						slots++
					}
					reader.method(body, slots)
				}
				if r.broken || work.stop(0) {
					if !r.broken { // No time or no room is left. The scanner says so.
						return class, reader.calls, nil
					}
					return class, reader.calls, errClass
				}
			}
		}
	}
	for range r.u2() {
		name, body := class.utf8(r.u2()), &classReader{}
		body.data = r.take(r.u4())
		if source := class.utf8(body.u2()); name == "SourceFile" && !strings.ContainsAny(source, "/\\") {
			class.source = source
		}
	}
	class.imports = slices.Sorted(maps.Keys(reader.imports))
	return class, reader.calls, nil
}

// A stackValue is what an instruction left for a later one.
type stackValue struct {
	text string // As it would be in the source, or a name for what is not known.
	made string // The class of an object that has no constructor call yet.
	call int    // The call that gave it, counted from 1.
	part int    // Of a local value: where it was set.
	wide bool
}

// javaCode follows the instructions of a method in the order that they have in
// the file. It does not follow jumps: where two ways meet, a value is unknown.
type javaCode struct {
	class   *javaClass
	wanted  func(string) bool
	work    *programWork
	calls   []programCall
	names   int
	imports map[string]bool
	known   map[string]bool // Names that got their value in a call here.

	stack  []stackValue
	locals map[int]stackValue
	stores map[int]int // How often a local value is set.
	part   int         // Counts the places where two ways meet.
}

// meet forgets what the instructions before left. Taking from an empty stack
// gives an unknown value.
func (j *javaCode) meet() {
	j.stack = nil
	j.part++
}

// local gives a local value, unless it can have another one on another way.
func (j *javaCode) local(slot int) (stackValue, bool) {
	value, known := j.locals[slot]
	return value, known && (j.stores[slot] == 1 || value.part == j.part)
}

func (j *javaCode) set(slot int, value stackValue) {
	value.part = j.part
	j.locals[slot] = value
}

func (j *javaCode) write(call programCall) bool {
	if !j.work.keeps(call.text) {
		return false
	}
	j.calls = append(j.calls, call)
	return true
}

func (j *javaCode) name() string {
	j.names++
	return "v" + strconv.Itoa(j.names)
}

func (j *javaCode) push(value stackValue) {
	if len(j.stack) < 1<<16 {
		j.stack = append(j.stack, value)
	}
}

func (j *javaCode) pop() stackValue {
	if len(j.stack) == 0 {
		return stackValue{text: j.name()}
	}
	last := j.stack[len(j.stack)-1]
	j.stack = j.stack[:len(j.stack)-1]
	return last
}

// place writes the name of a class. The rules for JSON web tokens look for a
// short name and an import.
func (j *javaCode) place(language, class string) string {
	class = strings.ReplaceAll(class, "$", ".")
	if !jwtPackage(language, class) {
		return class
	}
	if j.imports == nil {
		j.imports = map[string]bool{}
	}
	j.imports[class] = true
	return class[strings.LastIndexByte(class, '.')+1:]
}

// declare says what class an object has that came from somewhere else, such as
// a field: the call names it. The rules know it from a declaration.
func (j *javaCode) declare(name, class string, line int) {
	if j.known == nil {
		j.known = map[string]bool{}
	}
	if !j.known[name] {
		j.known[name] = true
		j.write(programCall{text: class + " " + name + ";", line: line})
	}
}

// keep says that a call here gave a name its value.
func (j *javaCode) keep(name string) {
	if j.known == nil {
		j.known = map[string]bool{}
	}
	j.known[name] = true
}

func (j *javaCode) unknown(wide bool) { j.push(stackValue{text: j.name(), wide: wide}) }

// method follows one method. The first slots of its local values are its
// parameters, which have a value from outside.
func (j *javaCode) method(r *classReader, slots int) {
	r.take(4)
	code := r.take(r.u4())
	targets, stores := javaTargets(code)
	for slot := range stores {
		if slot < slots {
			stores[slot]++
		}
	}
	for range r.u2() {
		r.take(4)
		targets[r.u2()] = true
		r.take(2)
	}
	var lines [][2]int
	for range r.u2() {
		name, body := j.class.utf8(r.u2()), &classReader{}
		body.data = r.take(r.u4())
		if name == "LineNumberTable" {
			for range body.u2() {
				lines = append(lines, [2]int{body.u2(), body.u2()})
			}
		}
	}
	slices.SortStableFunc(lines, func(a, b [2]int) int { return a[0] - b[0] })
	lineAt := func(at int) int {
		index, _ := slices.BinarySearchFunc(lines, at+1, func(one [2]int, at int) int { return one[0] - at })
		if index == 0 {
			return 0
		}
		return lines[index-1][1]
	}
	j.stack, j.locals, j.stores = nil, map[int]stackValue{}, stores
	for at := 0; at < len(code); {
		if targets[at] {
			j.meet()
		}
		size := javaSize(code, at)
		if size <= 0 || at+size > len(code) || j.work.stop(size) {
			return
		}
		j.step(code[at:at+size], func() int { return lineAt(at) })
		at += size
	}
}

// javaSizes has the bytes that each instruction takes. 0 is one with a size of
// its own, and x is none.
const javaSizes = "1111111111111111" + "2323322222111111" + "1111111111111111" + "1111112222211111" +
	"1111111111111111" + "1111111111111111" + "1111111111111111" + "1111111111111111" +
	"1111311111111111" + "1111111113333333" + "3333333332001111" + "1133333335532311" +
	"3311043355"

func javaSize(code []byte, at int) int {
	op := int(code[at])
	if op >= len(javaSizes) {
		return 0
	}
	if size := int(javaSizes[op] - '0'); size != 0 {
		return size
	}
	number := func(place int) int {
		if place+4 > len(code) {
			return -1
		}
		return int(int32(binary.BigEndian.Uint32(code[place:])))
	}
	start := (at + 4) &^ 3
	switch op {
	case 0xaa: // tableswitch
		low, high := number(start+4), number(start+8)
		if high < low || high-low > len(code) {
			return 0
		}
		return start + 12 + 4*(high-low+1) - at
	case 0xab: // lookupswitch
		pairs := number(start + 4)
		if pairs < 0 || pairs > len(code) {
			return 0
		}
		return start + 8 + 8*pairs - at
	case 0xc4: // wide
		if at+1 < len(code) && code[at+1] == 0x84 {
			return 6
		}
		return 4
	}
	return 0
}

// javaJumps gives where an instruction can go besides the next one.
func javaJumps(code []byte, at int) []int {
	op := code[at]
	short := func(place int) int { return at + int(int16(binary.BigEndian.Uint16(code[place:]))) }
	long := func(place int) int { return at + int(int32(binary.BigEndian.Uint32(code[place:]))) }
	switch {
	case op >= 0x99 && op <= 0xa8, op == 0xc6, op == 0xc7:
		return []int{short(at + 1)}
	case op == 0xc8 || op == 0xc9:
		return []int{long(at + 1)}
	case op == 0xaa || op == 0xab:
		start := (at + 4) &^ 3
		out := []int{long(start)}
		first, step := start+12, 4
		if op == 0xab {
			first, step = start+12, 8
		}
		for place := first; place+4 <= at+javaSize(code, at); place += step {
			out = append(out, long(place))
		}
		return out
	}
	return nil
}

// javaTargets gives where a jump can lead, and how often each local value is set.
func javaTargets(code []byte) (targets map[int]bool, stores map[int]int) {
	targets, stores = map[int]bool{}, map[int]int{}
	for at := 0; at < len(code); {
		size := javaSize(code, at)
		if size <= 0 || at+size > len(code) {
			break
		}
		for _, target := range javaJumps(code, at) {
			targets[target] = true
		}
		if slot, _, found := javaStore(code[at : at+size]); found {
			stores[slot]++
		} else if slot, found := javaAdds(code[at : at+size]); found {
			stores[slot]++
		}
		at += size
	}
	return targets, stores
}

func javaStore(op []byte) (slot int, wide, found bool) {
	switch code := int(op[0]); {
	case code >= 0x36 && code <= 0x3a:
		return int(op[1]), code == 0x37 || code == 0x39, true
	case code >= 0x3b && code <= 0x4e:
		kind := (code - 0x3b) / 4
		return (code - 0x3b) % 4, kind == 1 || kind == 3, true
	case code == 0xc4 && op[1] >= 0x36 && op[1] <= 0x3a:
		return int(op[2])<<8 | int(op[3]), op[1] == 0x37 || op[1] == 0x39, true
	}
	return 0, false, false
}

// javaAdds gives the local value of an instruction such as size += 1024.
func javaAdds(op []byte) (slot int, found bool) {
	switch {
	case op[0] == 0x84:
		return int(op[1]), true
	case op[0] == 0xc4 && op[1] == 0x84:
		return int(op[2])<<8 | int(op[3]), true
	}
	return 0, false
}

func javaLoad(op []byte) (slot int, wide, found bool) {
	switch code := int(op[0]); {
	case code >= 0x15 && code <= 0x19:
		return int(op[1]), code == 0x16 || code == 0x18, true
	case code >= 0x1a && code <= 0x2d:
		kind := (code - 0x1a) / 4
		return (code - 0x1a) % 4, kind == 1 || kind == 3, true
	case code == 0xc4 && op[1] >= 0x15 && op[1] <= 0x19:
		return int(op[2])<<8 | int(op[3]), op[1] == 0x16 || op[1] == 0x18, true
	}
	return 0, false, false
}

// step does what one instruction does to the values, and writes down a call.
func (j *javaCode) step(op []byte, line func() int) {
	if slot, wide, found := javaLoad(op); found {
		if value, known := j.local(slot); known {
			j.push(value)
		} else {
			j.unknown(wide)
		}
		return
	}
	if slot, _, found := javaStore(op); found {
		j.set(slot, j.pop())
		return
	}
	if slot, found := javaAdds(op); found {
		delete(j.locals, slot)
		return
	}
	two := func() int { return int(op[1])<<8 | int(op[2]) }
	number := func(value int) { j.push(stackValue{text: strconv.Itoa(value)}) }
	drop := func(count int) {
		for range count {
			j.pop()
		}
	}
	code := int(op[0])
	switch {
	case code == 0x01:
		j.push(stackValue{text: "null"})
	case code >= 0x02 && code <= 0x08:
		number(code - 3)
	case code == 0x09, code == 0x0a, code == 0x0e, code == 0x0f, code == 0x14:
		j.unknown(true)
	case code >= 0x0b && code <= 0x0d:
		j.unknown(false)
	case code == 0x10:
		number(int(int8(op[1])))
	case code == 0x11:
		number(int(int16(two())))
	case code == 0x12:
		j.constant(int(op[1]))
	case code == 0x13:
		j.constant(two())
	case code >= 0x2e && code <= 0x35: // A value of an array.
		drop(2)
		j.unknown(code == 0x2f || code == 0x31)
	case code >= 0x4f && code <= 0x56:
		drop(3)
	case code == 0x57:
		drop(1)
	case code == 0x58:
		if !j.pop().wide {
			drop(1)
		}
	case code >= 0x59 && code <= 0x5e:
		j.copyTop(code)
	case code == 0x5f:
		a, b := j.pop(), j.pop()
		j.push(a)
		j.push(b)
	case code >= 0x60 && code <= 0x73, code >= 0x78 && code <= 0x83: // Arithmetic with two numbers.
		drop(2)
		kind := code % 4
		if code >= 0x78 {
			kind = code % 2
		}
		j.unknown(kind == 1 || kind == 3)
	case code >= 0x74 && code <= 0x77:
		wide := j.pop().wide
		j.unknown(wide)
	case code >= 0x85 && code <= 0x93:
		drop(1)
		j.unknown(code == 0x85 || code == 0x87 || code == 0x8a || code == 0x8c || code == 0x8d || code == 0x8f)
	case code >= 0x94 && code <= 0x98:
		drop(2)
		j.unknown(false)
	case code >= 0x99 && code <= 0x9e, code == 0xaa, code == 0xab, code == 0xc6, code == 0xc7, code == 0xc2, code == 0xc3, code == 0xbf:
		drop(1)
	case code >= 0x9f && code <= 0xa6:
		drop(2)
	case code >= 0xac && code <= 0xb1:
		j.stack = nil
	case code == 0xb2 || code == 0xb4:
		if code == 0xb4 {
			drop(1)
		}
		owner, name, kind := j.class.member(two())
		if code == 0xb2 && j.wanted(owner) {
			j.push(stackValue{text: j.place("java", owner) + "." + name})
		} else {
			j.unknown(kind == "J" || kind == "D")
		}
	case code == 0xb3:
		drop(1)
	case code == 0xb5:
		drop(2)
	case code >= 0xb6 && code <= 0xba:
		j.invoke(code, two(), line)
	case code == 0xbb:
		j.push(stackValue{text: j.name(), made: j.class.class(two())})
	case code == 0xbc, code == 0xbd, code == 0xbe, code == 0xc1:
		drop(1)
		j.unknown(false)
	case code == 0xc5:
		drop(int(op[3]))
		j.unknown(false)
	}
}

// copyTop does the instructions that double values. A value of type long or
// double is one here and two for the class file.
func (j *javaCode) copyTop(code int) {
	take := func(places int) (out []stackValue) {
		for places > 0 {
			value := j.pop()
			out = append([]stackValue{value}, out...)
			places--
			if value.wide {
				places--
			}
		}
		return out
	}
	top := take(1 + (code-0x59)/3)
	under := take((code - 0x59) % 3)
	for _, list := range [][]stackValue{top, under, top} {
		for _, value := range list {
			j.push(value)
		}
	}
}

func (j *javaCode) constant(index int) {
	switch one := j.class.at(index); one.tag {
	case 8:
		j.push(stackValue{text: programText(j.class.utf8(one.a), j.name)})
	case 3:
		j.push(stackValue{text: strconv.Itoa(one.a)})
	default:
		j.unknown(false)
	}
}

// programText gives a text as it is in source code. One that no rule could know
// becomes a name.
func programText(text string, name func() string) string {
	if len(text) > 200 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' }) {
		return name()
	}
	return `"` + text + `"`
}

// javaParameters counts the values that a method takes, or with places the
// places that they have as local values.
func javaParameters(kind string, places bool) (count int, result string) {
	inner, result, found := strings.Cut(strings.TrimPrefix(kind, "("), ")")
	if !found {
		return 0, "V"
	}
	for inner != "" {
		if places && (inner[0] == 'J' || inner[0] == 'D') {
			count++
		}
		inner = strings.TrimLeft(inner, "[")
		if strings.HasPrefix(inner, "L") {
			_, inner, _ = strings.Cut(inner, ";")
		} else if inner != "" {
			inner = inner[1:]
		}
		count++
	}
	return count, result
}

func (j *javaCode) invoke(code, index int, line func() int) {
	owner, name, kind := j.class.member(index)
	if code == 0xba {
		both := j.class.at(j.class.at(index).b)
		owner, name, kind = "", "", j.class.utf8(both.b)
	}
	count, result := javaParameters(kind, false)
	if j.work.stop(len(kind) + len(j.stack)); count > 255 { // No machine for Java takes more.
		j.stack = nil
		return
	}
	arguments := make([]string, count)
	for i := range slices.Backward(arguments) {
		arguments[i] = j.pop().text
	}
	arguments = arguments[:min(count, mostArguments)]
	var object stackValue
	if code != 0xb8 && code != 0xba {
		object = j.pop()
	}
	place := ""
	if j.wanted(owner) {
		place = j.place("java", owner)
	}
	text, given := "", stackValue{text: j.name(), wide: result == "J" || result == "D"}
	switch {
	case !j.wanted(owner):
	case name == "<init>" && object.made == owner:
		text = fmt.Sprintf("%s %s = new %s(%s);", place, object.text, place, strings.Join(arguments, ", "))
	case name == "<init>": // The call of the class above.
	case code == 0xb8 && result != "V":
		text = fmt.Sprintf("%s %s = %s.%s(%s);", place, given.text, place, name, strings.Join(arguments, ", "))
	case code == 0xb8:
		text = fmt.Sprintf("%s.%s(%s);", place, name, strings.Join(arguments, ", "))
	case javaWord(object.text):
		j.declare(object.text, place, line())
		text = fmt.Sprintf("%s.%s(%s);", object.text, name, strings.Join(arguments, ", "))
		if size, err := strconv.Atoi(strings.Join(arguments[:min(1, count)], "")); err == nil && name == "initialize" && object.call != 0 {
			j.calls[object.call-1].bits = size
		}
	}
	if text != "" && j.write(programCall{text: text, line: line()}) {
		given.call = len(j.calls)
		j.keep(given.text)
		if name == "<init>" {
			j.keep(object.text)
		}
		for i := range j.stack { // The copy of a new object.
			if name == "<init>" && j.stack[i].text == object.text {
				j.stack[i].made, j.stack[i].call = "", len(j.calls)
			}
		}
	}
	if result != "V" {
		j.push(given)
	}
}

func javaWord(text string) bool { return strings.HasPrefix(text, "v") }
