// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This part follows what the names of a file hold, from its start to its end.
//
// A value that a name gets in a branch, such as an if or a case, is what it
// holds in that branch. The else and the next case start with the value from
// before. After the last one the name can hold what each of them gave it, and
// without an else the value from before too, so only what all of these have in
// common stays. After try { } and other blocks that always run, the new value
// stays.

// A heldValue is what a name can hold at one place.
type heldValue struct {
	rule     sourceRule
	known    bool   // The rule is there.
	made     int    // Where the call that made it starts, plus one, or 0.
	fromType bool   // The rule is the one of the type.
	empty    bool   // It holds nothing yet, as after RSA key; or key = null;.
	mixed    bool   // It can also be of another method, or of none that is known.
	of       string // In Go, the struct of this file that it is.
}

// A heldName is a name in the block that has it.
type heldName struct {
	value  heldValue
	width  int
	typed  int       // Where the declaration with a type is, plus one, or 0.
	ofType heldValue // What this type says.
	field  bool      // It belongs to a class, so each method can change it.
	local  bool      // The value of a field is from the method that is read now.
	given  heldValue // What the methods so far gave a field.
	gave   bool      // One of them did.
	covers bool      // It is the name of the block around, as after global key in Python, so that one is not clear afterwards.
	kept   int       // How many blocks are open around the innermost one that keeps its value from before.
}

// A heldBlock is a block that is open.
type heldBlock struct {
	width    int
	class    bool // The body of a class.
	function bool // The body of a function, in Python.
	straight bool // It always runs, as after try.
	branch   bool // It, or a block of the function around it, runs only sometimes.
	waits    bool // Its { comes after the parameters.
	since    int  // Where the innermost block starts that runs only sometimes, or the function.
	names    []string
	before   []heldBefore // The names of the blocks around that it gave another value.
	opener   string       // In Python, the word before it, such as if. In other languages the : of a case.
	choice   *heldChoice  // When it is one of several branches.
	cases    bool         // It is one of the cases of a switch.
	tries    bool         // It is a try, and its handlers come next.
	leaves   bool         // It is a handler that ends with throw or the like.
	more     bool         // Another branch of the choice comes next, when this is known at the start.
}

// A heldChoice is an if with its else, or the cases of a switch.
type heldChoice struct {
	branches int  // How many are over.
	complete bool // One of them runs in every case, as with an else.
	ends     map[*heldName]*heldEnd
	tried    map[*heldName]heldValue // At the end of the try, which goes on in its else.
}

// end notes what a name can hold at the end of a branch.
func (c *heldChoice) end(held *heldName, value heldValue) {
	if end := c.ends[held]; end != nil {
		end.value = held.common(end.value, value)
		end.branches++
		return
	}
	if c.ends == nil {
		c.ends = map[*heldName]*heldEnd{}
	}
	c.ends[held] = &heldEnd{value, 1}
}

// A heldEnd is what a name can hold at the end of the branches that gave it a
// value.
type heldEnd struct {
	value    heldValue
	branches int
}

type heldBefore struct {
	held  *heldName
	value heldValue
	local bool
	kept  int
}

type heldNames struct {
	names   map[string][]*heldName // The last one counts.
	blocks  []heldBlock
	classes bool        // It is known where classes start.
	flat    bool        // A name lasts to the end of its function, wherever it gets a value, as in Python.
	deeper  bool        // This place is in more blocks than are followed.
	choice  *heldChoice // The next block is another branch of it, and starts here.
	starts  int
	last    bool // It is the one without a condition.
}

// followedBlocks is how many blocks in each other are followed one by one. What
// a name gets further in counts as one of the values that it can have.
const followedBlocks = 64

func newHeldNames(flat bool) *heldNames {
	return &heldNames{names: map[string][]*heldName{}, blocks: []heldBlock{{}}, flat: flat}
}

func (h *heldNames) top() *heldBlock { return &h.blocks[len(h.blocks)-1] }

// find gives the name as it counts here, or nil.
func (h *heldNames) find(name string) *heldName {
	list := h.names[name]
	for at := len(list) - 1; at >= 0; at-- {
		if !h.flat || !list[at].field || list[at].width == h.scope().width {
			return list[at]
		}
		// In Python, a method does not see the names of its class.
	}
	return nil
}

// scope is the innermost function or class.
func (h *heldNames) scope() *heldBlock {
	in := len(h.blocks) - 1
	for in > 0 && !h.blocks[in].function && !h.blocks[in].class {
		in--
	}
	return &h.blocks[in]
}

// field gives the field with this name, for this.name. When the classes are
// not known, it is the outermost one.
func (h *heldNames) field(name string) *heldName {
	list := h.names[name]
	for at := len(list) - 1; at >= 0; at-- {
		if list[at].field || at == 0 && !h.classes {
			return list[at]
		}
	}
	return nil
}

func (h *heldNames) enter(block heldBlock, at int) {
	around := h.top()
	var tried map[*heldName]heldValue
	if h.choice != nil && (h.starts == at || h.flat) {
		block.choice, h.choice = h.choice, nil
		block.choice.complete = block.choice.complete || h.last || block.opener == "else"
		h.last = false
		if block.opener == "else" && block.choice.tried != nil {
			tried, block.choice.tried = block.choice.tried, nil
			block.choice.branches--
		}
	}
	switch {
	case around.waits && around.width == block.width:
		around.waits, around.class = false, block.class // The block of these parameters.
		return
	case len(h.blocks) > followedBlocks:
		h.deeper = true
		return
	case block.straight:
		block.branch, block.since = around.branch, around.since
	default:
		block.branch, block.since = !around.class && !block.class && len(h.blocks) > 1, at
	}
	h.blocks = append(h.blocks, block)
	for held, value := range tried { // else: after except goes on after the try.
		h.keep(heldBefore{held: held, value: held.value, local: held.local})
		held.value, held.local = value, true
	}
}

// leave ends the blocks that are further in than this. more says that another
// branch of the same choice comes next.
func (h *heldNames) leave(width int, more bool) {
	for len(h.blocks) > 1 && h.top().width > width {
		h.end(h.top().more || more && h.blocks[len(h.blocks)-2].width <= width)
	}
	h.deeper = h.deeper && width > h.top().width
}

// openedBy gives the block that ends at this width, when it was opened by one
// of these words.
func (h *heldNames) openedBy(width int, words ...string) *heldBlock {
	for i := len(h.blocks) - 1; i > 0; i-- {
		if h.blocks[i-1].width <= width {
			if h.blocks[i].width > width && slices.Contains(words, h.blocks[i].opener) {
				return &h.blocks[i]
			}
			break
		}
	}
	return nil
}

// settle ends a choice. The names get what all its branches have in common.
func (h *heldNames) settle(choice *heldChoice) {
	if choice == nil {
		return
	}
	for held, value := range choice.tried {
		choice.end(held, value)
	}
	for held, end := range choice.ends {
		value := end.value
		if !choice.complete || end.branches < choice.branches {
			value = held.common(held.value, value)
		}
		h.keep(heldBefore{held: held, value: held.value, local: held.local})
		held.value, held.local = value, true
	}
}

func (h *heldNames) end(more bool) {
	block := *h.top()
	h.blocks = h.blocks[:len(h.blocks)-1]
	for _, name := range block.names {
		list := h.names[name]
		covers := list[len(list)-1].covers
		if list = list[:len(list)-1]; covers && len(list) != 0 {
			list[len(list)-1].value = heldValue{}
		}
		h.names[name] = list
	}
	around := h.top()
	if more || block.choice != nil {
		choice := block.choice
		if choice == nil {
			choice = &heldChoice{}
		}
		if !block.leaves {
			choice.branches++
		}
		for _, before := range block.before {
			held := before.held
			if block.leaves {
				held.value, held.local, held.kept = before.value, before.local, before.kept
				continue
			}
			if held.kept = before.kept; block.tries { // A handler can start before or after the new value.
				if choice.tried == nil {
					choice.tried = map[*heldName]heldValue{}
				}
				choice.tried[held] = held.value
				h.keep(before)
				held.value, held.local = held.common(before.value, held.value), true
				continue
			}
			choice.end(held, held.value)
			held.value, held.local = before.value, before.local
		}
		if more {
			h.choice, h.last = choice, false
		} else {
			h.settle(choice)
		}
		return
	}
	if len(around.before) == 0 {
		around.before = block.before[:0] // The same room again. No more is put in than was read.
	}
	for _, before := range block.before {
		held := before.held
		held.kept = before.kept
		switch {
		case held.field && held.typed != 0 && around.class:
			held.gets(held.value)
			held.value, held.local = before.value, before.local
			continue
		case !block.straight:
			held.value = held.common(before.value, held.value)
		}
		h.keep(before)
	}
}

// keep keeps the value from before the block that is read now.
func (h *heldNames) keep(before heldBefore) {
	block, held := h.top(), before.held
	if held.width >= block.width || held.kept == len(h.blocks) {
		return
	}
	before.kept, held.kept = held.kept, len(h.blocks)
	block.before = append(block.before, before)
}

// declare starts a name in the block that is read now.
func (h *heldNames) declare(name string, held heldName) {
	if h.deeper {
		held = heldName{}
	}
	block := h.top()
	held.width, held.field = block.width, block.class && !block.waits
	list := h.names[name]
	if last := len(list) - 1; last >= 0 && list[last].width == block.width {
		held.covers = held.covers || list[last].covers
		list[last] = &held
		return
	}
	h.names[name] = append(list, &held)
	block.names = append(block.names, name)
}

// give gives a name another value.
func (h *heldNames) give(name string, held *heldName, value heldValue) {
	if h.flat {
		if function := h.scope(); held == nil || held.width < function.width {
			held = &heldName{width: function.width, field: function.class, value: heldValue{empty: true}}
			h.names[name] = append(h.names[name], held)
			function.names = append(function.names, name)
		}
		h.change(held, value)
		return
	}
	switch {
	case held == nil:
		if value.known {
			h.declare(name, heldName{value: value})
		}
		return
	case !value.known && !value.empty && value.of == "":
		value = held.ofType
	}
	h.change(held, value)
}

// change is give for a name that keeps its place.
func (h *heldNames) change(held *heldName, value heldValue) {
	if held.field && held.typed != 0 {
		if h.top().class { // private RSA key = RSA.Create(2048);
			held.gets(value)
			return
		}
		if !held.local {
			held.value = held.ofMethods() // Not empty: another method can have given it a value.
		}
	}
	h.keep(heldBefore{held: held, value: held.value, local: held.local})
	if h.deeper {
		value = held.common(held.value, value)
	}
	held.value, held.local = value, true
}

// otherCase starts the next case of a switch. through says that the one before
// can go on into it.
func (h *heldNames) otherCase(at int, through, other bool) {
	block := h.top()
	switch {
	case !block.cases:
		block.cases, block.choice = true, &heldChoice{}
	case through:
		for _, before := range block.before {
			before.held.value = before.held.common(before.value, before.held.value)
		}
	default:
		next := heldBlock{width: block.width, cases: true}
		h.end(true)
		h.starts = at
		h.enter(next, at)
		block = h.top()
	}
	block.choice.complete = block.choice.complete || other
}

// goesOn says if the case before this one can go on into it. block is where
// the last block ended that had a whole case in it.
func (s *boundSource) goesOn(one casePlace, block int) bool {
	at := s.codeBefore(one.start)
	if at == 0 || s.text[at-1] == ':' {
		return true // case 1: case 2:
	}
	if one.arrow != 0 || s.language == "csharp" {
		return false
	}
	if at-1 == block { // case 1: { key = other; break; }
		at = s.codeBefore(at - 1)
	}
	if at == 0 || s.text[at-1] != ';' {
		return true
	}
	_, word := s.before(at - 1)
	return word != "break"
}

// codeBefore is where the code before this place ends.
func (s *boundSource) codeBefore(at int) int {
	for at > 0 && s.blank(at-1, true) {
		at--
	}
	return at
}

// otherBranch says if an else comes here, and where its branch starts, with or
// without a block. last says that it has no condition.
func (s *boundSource) otherBranch(at int) (start int, last, found bool) {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = at, false, 0
	if !look.acceptWord("else") {
		return 0, false, false
	}
	if !look.acceptWord("if") {
		return look.peek().start, true, true
	}
	for depth, steps := 0, 0; steps < longestCondition; steps++ {
		switch token := look.next(); token.kind {
		case '(', '[':
			depth++
		case ')', ']':
			if depth--; depth == 0 && s.language != "rust" {
				return look.peek().start, false, true
			}
		case '{':
			if depth == 0 {
				return token.start, false, true
			}
		case 0:
			return 0, false, false
		}
	}
	return 0, false, false
}

// afterStatement is where the statement ends that goes on here, after its ;.
// This place can be in the arguments of its call.
func (s *boundSource) afterStatement(at int) (int, bool) {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = at, false, 0
	for depth, steps := 0, 0; steps < longestCondition; steps++ {
		switch token := look.next(); token.kind {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; token.kind == '}' && depth < 0 {
				return 0, false
			}
		case ';':
			if depth <= 0 {
				return token.end, true
			}
		case 0:
			return 0, false
		}
	}
	return 0, false
}

// longestCondition is how many words and signs of an else if ( ), or of a
// statement without a block, are read to find what comes after it.
const longestCondition = 256

// gets notes what a method, or the class itself, gives a field. What a method
// does to it is not clear for the next one.
func (held *heldName) gets(value heldValue) {
	if !held.gave {
		held.given, held.gave = value, true
		return
	}
	held.given = held.common(held.given, value)
}

// ofMethods is what a field can hold at the start of a method. The size is one
// that another method can change.
func (held *heldName) ofMethods() heldValue {
	if value := held.given; value.known && held.ofType.rule.algorithm == "" {
		value.rule, value.made = value.rule.common(sourceRule{}), 0
		return value
	}
	return held.ofType
}

// now is what the name holds here. Of an empty one, the type says more.
func (held *heldName) now() heldValue {
	if held.value.empty {
		return held.ofType
	}
	return held.value
}

// common is what a name holds that can have either value. When only one of
// them has a method at risk, that one stays without its size. When each has
// another one, a name with a type keeps the first, and any other has none. When
// one of them is not known, only the type says something.
func (held *heldName) common(one, other heldValue) heldValue {
	switch {
	case one.empty || one == other:
		return other
	case other.empty:
		return one
	case !one.known || !other.known:
		return held.ofType
	}
	if one.rule.algorithm != other.rule.algorithm {
		first, second := one.rule.result == engine.AtRisk, other.rule.result == engine.AtRisk
		if first == second && (!first || held.typed == 0) {
			return held.ofType
		}
		if !first {
			one = other
		}
		return heldValue{rule: one.rule.common(sourceRule{}), known: true, fromType: one.fromType, mixed: true}
	}
	both := heldValue{rule: one.rule.common(other.rule), known: true, fromType: one.fromType && other.fromType, mixed: one.mixed || other.mixed}
	if one.made == other.made {
		both.made = one.made
	}
	return both
}

// common leaves out what the other rule for the same method does not have.
func (r sourceRule) common(other sourceRule) sourceRule {
	if r.bits != other.bits || r.parameter != other.parameter {
		r.bits, r.parameter = 0, ""
	}
	if r.variant != other.variant {
		r.variant = ""
	}
	if r.mode != other.mode {
		r.mode = ""
	}
	if r.padding != other.padding {
		r.padding = ""
	}
	return r
}
