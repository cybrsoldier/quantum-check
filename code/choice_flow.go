// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"slices"
	"strings"
)

// A name can have another value on each way that the code can take to a place:
// through one branch or the other, after break, or when something in a try went
// wrong. This part walks along these ways, for one name at a time, and keeps
// which of the values can still be there.

// A codeJump is a place where the code goes on somewhere else.
type codeJump struct {
	kind   jumpKind
	at     int    // The token after the statement.
	block  int    // The one that it is in.
	target int    // The block that it leaves or starts again. Below zero it is not known.
	label  string // Of goto.
}

type jumpKind byte

const (
	returnJump jumpKind = iota
	stopJump            // throw, or the end of the program.
	breakJump
	againJump // continue
	gotoJump
	labelPlace // Where goto goes on.
)

// A codeGroup is a part between #if and #endif.
type codeGroup struct {
	bounds []int  // The token after each of its lines, from #if to #endif.
	never  []bool // The parts with 0 as their condition.
	whole  bool   // One of the parts is there in every case.
}

// A codeState says which of the values of a name can be there at a place.
type codeState struct {
	live  bool  // The code can get here.
	first bool  // The value from before the function can still be there.
	gives []int // In order. Nobody changes them.
}

// or gives what can be there when the code comes from one of two places.
func (s codeState) or(other codeState) codeState {
	switch {
	case !other.live:
		return s
	case !s.live:
		return other
	}
	out := codeState{live: true, first: s.first || other.first, gives: s.gives}
	switch {
	case len(s.gives) == 0:
		out.gives = other.gives
	case len(other.gives) != 0 && !slices.Equal(s.gives, other.gives):
		both := append(slices.Clone(s.gives), other.gives...)
		slices.Sort(both)
		out.gives = slices.Compact(both)
	}
	return out
}

// A codeName is a name with the places that give it a value. With a key it is
// one part of what the name holds, as in options.bits.
type codeName struct {
	name    string
	base    *codeName // The name itself. Then the lists have only what is new.
	gives   []codeGive
	homes   []int         // The block that each of them has the name from.
	starts  map[int]int   // The blocks that have a name of their own, and from where on.
	in      map[int][]int // The gives of each function, class or file.
	below   map[int][]int // Those of the functions in it.
	seen    map[[3]int]*codeSeen
	touched map[int]bool     // The homes of the places where it gets a value in a way that is not followed.
	byHome  map[int][]int    // The gives with the same home.
	from    map[[2]int][]int // What belowFrom has found.
}

type codeSeen struct {
	at  map[int]codeState
	end codeState
}

// codeWays are the lists that all names need.
type codeWays struct {
	around []int32       // The function, the class or the file that a block is in.
	in, to map[int][]int // The jumps in a block, and those that go to it.
	labels map[int][]int // The jumps with goto of a function, and where they go.
	stops  map[int]int   // The first token of a block that the code never gets to.
	ends   []bool        // The code does not get to the end of the block.
	groups map[int][]int // The parts between #if and #endif in a block.
	uses   map[string][]int
	usesIn map[string]map[int][]int // The uses of a name by what is around them.
	risky  []int32                  // How many calls there are before each token.
	made   map[int]bool             // Where functions and names are made.
	leads  map[string][]string      // For the name of a function, those that call it, also through others.
	places map[string]*callPlaces   // For a name, where it is called.
	runs   map[[2]int]int
	inside map[string]map[int]*nameCalls // For a name, by the function that its uses stand in.
}

// A nameCalls says where the uses of a name stand in a function, a class or a file.
type nameCalls struct {
	first int   // The first one that is not in a function with a name, or -1.
	named []int // The functions with a name that others are in.
}

// blockScoped are the languages where a name can be a new one in each block.
var blockScoped = wordSet("go rust c java csharp typescript")

// runsLater are those where the lines of a file run one after the other.
var runsLater = wordSet("python typescript php")

func (r *choiceReader) codeWays() *codeWays {
	if r.ways != nil {
		return r.ways
	}
	w := &codeWays{around: make([]int32, len(r.blocks)), in: map[int][]int{}, to: map[int][]int{}, labels: map[int][]int{}, stops: map[int]int{},
		ends: make([]bool, len(r.blocks)), groups: map[int][]int{}, uses: map[string][]int{}, risky: make([]int32, len(r.tokens)+2), made: map[int]bool{}, runs: map[[2]int]int{}, inside: map[string]map[int]*nameCalls{}}
	r.ways = w
	for i, one := range r.blocks {
		if w.around[i] = int32(i); i != 0 && one.kind != classBlock && (one.kind != functionBlock || r.runsAtOnce(i)) {
			w.around[i] = w.around[one.parent]
		}
		if one.kind == functionBlock && one.params[0] > 0 {
			w.made[one.params[0]-1] = true
		}
	}
	for _, gives := range r.gives {
		for _, give := range gives {
			w.made[give.at] = true
		}
	}
	for i := range r.tokens {
		w.risky[i+1] = w.risky[i]
		switch kind := r.kind(i); kind {
		case '(', '[':
			w.risky[i+1]++
		case wordToken:
			word := strings.TrimPrefix(r.word(i), "$")
			w.uses[word] = append(w.uses[word], i)
			if word == "throw" || word == "raise" || word == "return" || word == "await" || word == "yield" {
				w.risky[i+1]++
			}
		}
	}
	w.risky[len(r.tokens)+1] = w.risky[len(r.tokens)]
	for i := range r.groups {
		if block := r.groupBlock(&r.groups[i]); block >= 0 {
			w.groups[block] = append(w.groups[block], i)
		} else {
			bounds := r.groups[i].bounds
			r.branched = append(r.branched, [2]int{bounds[0], bounds[len(bounds)-1]})
		}
	}
	for i, jump := range r.jumps {
		w.in[jump.block] = append(w.in[jump.block], i)
		if jump.kind == breakJump || jump.kind == againJump {
			w.to[jump.target] = append(w.to[jump.target], i)
		}
		if jump.kind == gotoJump || jump.kind == labelPlace {
			around := int(w.around[jump.block])
			w.labels[around] = append(w.labels[around], i)
		}
	}
	grouped := func(block, at int) bool {
		return slices.ContainsFunc(w.groups[block], func(i int) bool {
			return at > r.groups[i].bounds[0] && at <= r.groups[i].bounds[len(r.groups[i].bounds)-1]
		})
	}
	stop := func(block, at int) {
		if first, known := w.stops[block]; !known || at < first {
			w.stops[block] = at
		}
		w.ends[block] = w.ends[block] || !grouped(block, at)
	}
	for _, jump := range r.jumps {
		if jump.kind != labelPlace && jump.target >= 0 && !grouped(jump.block, jump.at) && len(w.labels[int(w.around[jump.block])]) == 0 {
			w.ends[jump.block] = true
		}
	}
	left := func(block int) bool { // break goes to its end.
		return slices.ContainsFunc(w.to[block], func(i int) bool { return r.jumps[i].kind == breakJump })
	}
	for i := len(r.blocks) - 1; i > 0; i-- {
		one := &r.blocks[i]
		if len(w.labels[int(w.around[i])]) != 0 {
			continue
		}
		switch {
		case one.kind == loopBlock:
			if one.ever && !left(i) {
				stop(one.parent, one.to)
			}
		case one.kind == fileBlock && one.chain == 0:
			if w.ends[i] && (one.label == "" || !left(i)) {
				stop(one.parent, one.to)
			}
		case one.chain != 0 && r.chains[one.chain].sort == pickChain && r.chains[one.chain].whole:
			members := r.branchesOf(one.chain)
			if members[0] == i && !slices.ContainsFunc(members, func(other int) bool { return !w.ends[other] || left(other) }) {
				stop(one.parent, r.blocks[members[len(members)-1]].to)
			}
		}
	}
	return w
}

// groupBlock finds the block that has all lines of a part between #if and
// #endif. It is below zero when the part does not fit in the blocks.
func (r *choiceReader) groupBlock(group *codeGroup) int {
	first, last := group.bounds[0], group.bounds[len(group.bounds)-1]
	block := int(r.in[min(first, len(r.in)-1)])
	for block > 0 && (r.blocks[block].from > first || r.blocks[block].to < last) {
		block = r.blocks[block].parent
	}
	for _, at := range group.bounds {
		for other := int(r.in[min(at, len(r.in)-1)]); other != block; other = r.blocks[other].parent {
			if r.looks++; other <= 0 {
				return -1
			}
			if one := r.blocks[other]; one.from < at && at < one.to {
				return -1 // In the middle of a block that starts in one of the parts.
			}
		}
	}
	return block
}

// runsAtOnce says if a function is called where it is written, as in
// func() { ... }().
func (r *choiceReader) runsAtOnce(block int) bool {
	one := r.blocks[block]
	if r.language != "go" && r.language != "typescript" && r.language != "c" && r.language != "php" || one.name != "" || one.params[0] < 0 {
		return false
	}
	at := one.to + 1
	if r.kind(one.to) != '}' {
		at = one.to
	}
	if r.kind(at) == ')' && r.language != "go" && r.language != "c" {
		open := r.other(at)
		if start := one.params[0] - 1; open < 0 || start-open > 3 { // (async function (
			return false
		}
		at++
	}
	if r.kind(at) == '.' && (r.word(at+1) == "call" || r.word(at+1) == "apply") {
		at += 2
	}
	if r.kind(at) != '(' || r.language == "typescript" && r.kind(one.to+1) == '(' {
		return false
	}
	before := r.word(one.params[0] - 2)
	return before != "go" && before != "defer"
}

// waits says if a function runs only at the end: defer func() { ... }().
func (r *choiceReader) waits(function int) bool {
	one := r.blocks[function]
	return r.language == "go" && one.kind == functionBlock && one.params[0] > 1 && r.word(one.params[0]-2) == "defer"
}

// aroundToken gives the function, the class or the file that a token is in.
func (r *choiceReader) aroundToken(at int) int { return int(r.codeWays().around[r.in[at]]) }

// codeName gives a name with its values, or a part of what it holds.
func (r *choiceReader) codeName(name, key string) *codeName {
	var entries []codeGive
	if key != "" {
		own := slices.ContainsFunc(r.later[name], func(one laterEntry) bool { return one.same && one.key == key })
		if !own {
			key = "\x00" // All parts that nothing sets by their own name are alike.
		}
		if known := r.tracked[[2]string{name, key}]; known != nil {
			return known
		}
		for _, later := range r.later[name] {
			if own && later.same && later.key == key || !later.same {
				entries = append(entries, codeGive{how: later.how, at: later.at, from: later.from, to: later.to, done: later.to, column: -1, block: later.block, entry: true, guarded: !later.same})
			}
		}
		if len(entries) == 0 {
			key = ""
		}
	}
	id := [2]string{name, key}
	if known := r.tracked[id]; known != nil {
		return known
	}
	w := r.codeWays()
	one := &codeName{name: name, gives: entries, in: map[int][]int{}, below: map[int][]int{}, seen: map[[3]int]*codeSeen{}}
	if key != "" {
		one.base = r.codeName(name, "")
	} else {
		one.starts, one.gives = map[int]int{}, r.gives[name]
		if len(r.branched) != 0 {
			one.gives = slices.Clone(one.gives)
			for i := range one.gives {
				give := &one.gives[i]
				give.guarded = slices.ContainsFunc(r.branched, func(part [2]int) bool { return give.at >= part[0] && give.at < part[1] })
				if r.language == "rust" && give.guarded && give.declares { // One of them has to be there.
					give.guarded = slices.ContainsFunc(one.gives[:i], func(other codeGive) bool { return other.block == give.block })
				}
			}
		}
	}
	for i := range one.gives {
		give := &one.gives[i]
		if !give.declares || !blockScoped[r.language] && (give.how != givesEach || r.blocks[give.block].kind != loopBlock) {
			continue
		}
		block := give.block
		if give.hoisted {
			one.starts[int(w.around[block])] = 0
		} else if at, known := one.starts[block]; !known || give.at < at {
			one.starts[block] = give.at
		}
	}
	first := one.count() - len(one.gives)
	for i := range one.gives {
		around := int(w.around[one.gives[i].block])
		one.in[around] = append(one.in[around], first+i)
		for block := around; block != 0; {
			block = int(w.around[r.blocks[block].parent])
			one.below[block] = append(one.below[block], first+i)
			r.looks++
		}
	}
	if one.base != nil {
		one.starts = one.base.starts
		for _, lists := range [][2]map[int][]int{{one.in, one.base.in}, {one.below, one.base.below}} {
			for block, list := range lists[0] { // The others are those of the name.
				list = append(slices.Clone(lists[1][block]), list...)
				slices.SortStableFunc(list, func(a, b int) int { return one.give(a).at - one.give(b).at })
				lists[0][block] = list
			}
		}
	}
	one.homes, one.byHome = make([]int, len(one.gives)), map[int][]int{}
	for i := range one.gives {
		one.homes[i] = r.homeOf(one, one.gives[i].block, one.gives[i].at)
		if one.base == nil {
			one.byHome[one.homes[i]] = append(one.byHome[one.homes[i]], i)
		}
	}
	if r.tracked == nil {
		r.tracked = map[[2]string]*codeName{}
	}
	r.tracked[id] = one
	return one
}

// count is how many places there are, with those of the name itself first.
func (one *codeName) count() int {
	if one.base != nil {
		return len(one.base.gives) + len(one.gives)
	}
	return len(one.gives)
}

func (one *codeName) give(i int) *codeGive {
	if one.base == nil {
		return &one.gives[i]
	} else if first := len(one.base.gives); i >= first {
		return &one.gives[i-first]
	}
	return &one.base.gives[i]
}

func (one *codeName) home(i int) int {
	if one.base == nil {
		return one.homes[i]
	} else if first := len(one.base.gives); i >= first {
		return one.homes[i-first]
	}
	return one.base.homes[i]
}

// inside gives the places in a function, a class or the file itself, and under
// those of the functions in it.
func (one *codeName) inside(around int) []int {
	if list := one.in[around]; list != nil || one.base == nil {
		return list
	}
	return one.base.in[around]
}

func (one *codeName) under(around int) []int {
	if list := one.below[around]; list != nil || one.base == nil {
		return list
	}
	return one.base.below[around]
}

// belowFrom gives those of under that have the name from the same block. In a
// packed script, one short name has a home in thousands of functions.
func (r *choiceReader) belowFrom(one *codeName, around, home int) []int {
	key := [2]int{around, home}
	if list, known := one.from[key]; known {
		return list
	}
	var list []int
	if all := one.under(around); one.base == nil && len(one.byHome[home]) < len(all)/8 {
		w := r.codeWays()
		for _, i := range one.byHome[home] {
			block := int(w.around[one.gives[i].block])
			for r.looks++; block != 0; r.looks++ {
				if block = int(w.around[r.blocks[block].parent]); block == around {
					list = append(list, i)
					break
				}
			}
		}
	} else {
		for _, i := range all {
			if r.looks++; one.home(i) == home {
				list = append(list, i)
			}
		}
	}
	if one.from == nil {
		one.from = map[[2]int][]int{}
	}
	one.from[key] = list
	return list
}

// homeOf gives the block that a name belongs to at a place. Two places with the
// same one mean the same name.
func (r *choiceReader) homeOf(one *codeName, block, at int) int {
	if one.name == "" || one.name[0] == '.' {
		return 0 // The field of an object.
	}
	w := r.codeWays()
	own := int(w.around[block])
	for ; block > 0; block = r.blocks[block].parent {
		r.looks++
		here := r.blocks[block]
		inClass := here.kind == classBlock && block != own && r.language != "java" && r.language != "csharp" && r.language != "c"
		if from, known := one.starts[block]; known && !inClass && (from <= at || here.kind == classBlock || int(w.around[block]) != own) {
			return block
		}
		if blockScoped[r.language] || int(w.around[block]) != block {
			continue
		}
		if here.kind == classBlock { // Its functions do not see the names of a class.
			if block == own && len(one.inside(block)) != 0 {
				return block
			}
			continue
		}
		mine, outer := false, 0
		for _, i := range one.inside(block) {
			if one.give(i).outer {
				outer = max(1, one.give(i).column)
			} else {
				mine = true
			}
		}
		switch {
		case outer == 1: // global
			return 0
		case outer == 2: // nonlocal
		case mine || r.language == "php" && here.name != "" && strings.HasPrefix(r.word(at), "$"):
			return block
		}
	}
	return 0
}

// A codeFlow walks through one function, or one file, for one name.
type codeFlow struct {
	r      *choiceReader
	w      *codeWays
	one    *codeName
	around int
	seen   *codeSeen
	busy   map[int]bool  // The blocks that say something about the name.
	kids   map[int][]int // The busy ones in each block.
	gives  map[int][]int
	uses   map[int][]int
	items  map[int][]flowItem
	breaks map[int]codeState // What a block has where break leaves it.
	again  map[int]codeState // The same for continue.
	loops  map[int]codeState // What a loop gives itself for its next round.
	labels map[string]codeState
	thrown []*codeState
	last   int // Up to here it is noted what a catch gets.
	quiet  int
}

type flowItem struct {
	at    int
	sort  itemSort
	index int
}

type itemSort byte

// In this order they count when they are at the same token. The first three
// come after a statement that ends there.
const (
	giveItem itemSort = iota
	jumpItem
	stopItem
	groupItem
	unitItem
	useItem
)

// usesIn gives where a name stands in a function, a class or the file, without
// the functions in it.
func (r *choiceReader) usesIn(name string, around int) []int {
	w := r.codeWays()
	in, known := w.usesIn[name]
	if !known {
		in = map[int][]int{}
		for _, at := range w.uses[name] {
			r.looks++
			block := int(w.around[r.in[at]])
			in[block] = append(in[block], at)
		}
		if w.usesIn == nil {
			w.usesIn = map[string]map[int][]int{}
		}
		w.usesIn[name] = in
	}
	return in[around]
}

// statesOf gives what a name can hold at each place of a function that uses it,
// and at one more place.
func (r *choiceReader) statesOf(one *codeName, around, home, more int) *codeSeen {
	key := [3]int{around, home, more}
	if known := one.seen[key]; known != nil {
		return known
	}
	f := &codeFlow{r: r, w: r.codeWays(), one: one, around: around, seen: &codeSeen{at: map[int]codeState{}}, busy: map[int]bool{}, kids: map[int][]int{},
		gives: map[int][]int{}, uses: map[int][]int{}, items: map[int][]flowItem{}, breaks: map[int]codeState{}, again: map[int]codeState{}, loops: map[int]codeState{}, labels: map[string]codeState{}}
	one.seen[key] = f.seen
	given := false
	for _, i := range one.inside(around) {
		if give := one.give(i); one.home(i) == home && !give.outer {
			f.gives[give.block] = append(f.gives[give.block], i)
			f.mark(give.block)
			given = true
		}
	}
	if given {
		for _, block := range f.list() {
			members := []int{block}
			if chain := r.blocks[block].chain; chain != 0 { // break leaves a loop with else.
				members = r.branchesOf(chain)
			}
			for _, member := range members {
				for _, i := range f.w.to[member] {
					f.mark(r.jumps[i].block)
				}
			}
		}
		for _, i := range f.w.labels[around] {
			f.mark(r.jumps[i].block)
		}
	}
	here := r.blocks[around]
	for _, at := range r.usesIn(one.name, around) {
		if r.looks++; at >= here.from && at < here.to {
			block := int(r.in[at])
			f.uses[block] = append(f.uses[block], at)
			f.mark(block)
		}
	}
	if more >= 0 {
		block := int(r.in[more])
		f.uses[block] = append(f.uses[block], more)
		f.mark(block)
	}
	rounds := 1
	if given && len(f.w.labels[around]) != 0 {
		rounds = 3 // goto can go back.
	}
	for range rounds {
		f.breaks[around] = codeState{}
		clear(f.loops)
		end := f.block(around, codeState{live: true, first: true})
		f.seen.end = end.or(f.breaks[around])
	}
	return f.seen
}

// mark notes that a block and those around it say something about the name.
func (f *codeFlow) mark(block int) {
	for block != f.around && !f.busy[block] {
		f.busy[block] = true
		parent := f.r.blocks[block].parent
		f.kids[parent] = append(f.kids[parent], block)
		block = parent
		f.r.looks++
	}
}

func (f *codeFlow) list() []int {
	out := []int{f.around}
	for block := range f.busy {
		out = append(out, block)
	}
	slices.Sort(out)
	return out
}

// startOf is the first token of a block with its head, as far as that runs again
// in each round.
func (f *codeFlow) startOf(block int) int {
	if one := f.r.blocks[block]; one.head > 0 {
		return one.head
	}
	return f.r.blocks[block].from
}

// list gives what a block has for the name, in order.
func (f *codeFlow) itemsOf(block int) []flowItem {
	if known, done := f.items[block]; done {
		return known
	}
	r := f.r
	items := []flowItem{}
	for _, i := range f.gives[block] {
		if give := *f.one.give(i); !f.atStart(give) && !f.inStep(give) {
			items = append(items, flowItem{give.after(), giveItem, i})
		}
	}
	for _, i := range f.w.in[block] {
		items = append(items, flowItem{r.jumps[i].at, jumpItem, i})
	}
	if at, known := f.w.stops[block]; known {
		items = append(items, flowItem{at, stopItem, 0})
	}
	for _, i := range f.w.groups[block] {
		for part, at := range r.groups[i].bounds {
			items = append(items, flowItem{at, groupItem, i<<16 | min(part, 1<<16-1)})
		}
	}
	chains := map[int]bool{}
	for _, kid := range f.kids[block] {
		if chain := r.blocks[kid].chain; chain != 0 {
			if chains[chain] {
				continue
			}
			chains[chain] = true
			kid = r.branchesOf(chain)[0]
		}
		items = append(items, flowItem{f.startOf(kid), unitItem, kid})
	}
	for _, at := range f.uses[block] {
		items = append(items, flowItem{at, useItem, at})
	}
	slices.SortStableFunc(items, func(a, b flowItem) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.sort, b.sort), cmp.Compare(a.index, b.index))
	})
	r.looks += len(items)
	f.items[block] = items
	return items
}

// after is the first token that sees the value.
func (one codeGive) after() int { return max(one.at+1, one.to, one.done) }

// atStart says if a name has its value when the block starts: a parameter, and
// what a loop goes through.
func (f *codeFlow) atStart(give codeGive) bool {
	return give.how == givesEach && f.r.blocks[give.block].kind == loopBlock || give.at < f.r.blocks[give.block].from && !f.inStep(give)
}

// inStep says if a value is from the last part of for (a; b; c).
func (f *codeFlow) inStep(give codeGive) bool {
	step := f.r.blocks[give.block].step
	return give.at >= step[0] && give.at < step[1]
}

func (f *codeFlow) apply(state codeState, i int) codeState {
	switch give := f.one.give(i); {
	case !state.live:
		return state
	case give.guarded:
		return state.or(codeState{live: true, gives: []int{i}})
	}
	return codeState{live: true, gives: []int{i}}
}

// see notes what is there at a place.
func (f *codeFlow) see(at int, state codeState) {
	if f.quiet == 0 {
		f.seen.at[at] = f.seen.at[at].or(state)
	}
}

// risk notes what a catch can get, when a call up to this token goes wrong.
func (f *codeFlow) risk(state codeState, at int) {
	if len(f.thrown) == 0 || at <= f.last {
		return
	}
	if at = min(at, len(f.w.risky)-1); f.w.risky[at] > f.w.risky[max(f.last, 0)] {
		top := f.thrown[len(f.thrown)-1]
		*top = top.or(state)
	}
	f.last = at
}

// block walks through a block, and gives what is there at its end.
func (f *codeFlow) block(block int, state codeState) codeState {
	r := f.r
	if f.last = r.blocks[block].from; r.over() || !r.work.more() {
		return state
	}
	for _, i := range f.gives[block] {
		if f.atStart(*f.one.give(i)) {
			state = f.apply(state, i)
		}
	}
	type open struct{ before, all codeState }
	var groups []open
	items := f.itemsOf(block)
	for i := 0; i < len(items); i++ {
		item := items[i]
		r.looks += 1 + len(state.gives)/8
		switch item.sort {
		case giveItem:
			f.risk(state, item.at)
			state = f.apply(state, item.index)
		case jumpItem:
			f.risk(state, item.at)
			state = f.jump(state, r.jumps[item.index])
		case stopItem:
			f.risk(state, item.at)
			state = codeState{}
		case useItem:
			f.see(item.index, state)
		case groupItem:
			group, part := r.groups[item.index>>16], item.index&(1<<16-1)
			if part == 0 {
				groups = append(groups, open{before: state})
			} else if len(groups) == 0 {
				continue
			}
			top := &groups[len(groups)-1]
			if part != 0 {
				if top.all = top.all.or(state); part == len(group.bounds)-1 {
					if state = top.all; !group.whole {
						state = state.or(top.before)
					}
					groups = groups[:len(groups)-1]
					continue
				}
			}
			if state = top.before; group.never[part] {
				state = codeState{}
			}
		case unitItem:
			f.risk(state, item.at)
			end := i + 1
			to := f.endOf(item.index)
			for end < len(items) && items[end].at < to {
				end++
			}
			state = f.unit(item.index, items[i+1:end], state)
			i = end - 1
		}
	}
	f.risk(state, r.blocks[block].to)
	return state
}

// endOf is the end of a block, with all branches that belong to it.
func (f *codeFlow) endOf(block int) int {
	if chain := f.r.blocks[block].chain; chain != 0 {
		members := f.r.branchesOf(chain)
		block = members[len(members)-1]
	}
	return f.r.blocks[block].to
}

func (f *codeFlow) jump(state codeState, jump codeJump) codeState {
	switch jump.kind {
	case labelPlace:
		return state.or(f.labels[jump.label])
	case gotoJump:
		f.labels[jump.label] = f.labels[jump.label].or(state)
	case returnJump, breakJump:
		f.breaks[jump.target] = f.breaks[jump.target].or(state)
	case againJump:
		f.again[jump.target] = f.again[jump.target].or(state)
	}
	if jump.target < 0 && jump.kind != stopJump && jump.kind != gotoJump {
		return state // It is not clear where that goes.
	}
	return codeState{}
}

// head reads the part of a list that stands in the head of a loop or a branch.
func (f *codeFlow) head(items []flowItem, state codeState) codeState {
	for _, item := range items {
		switch item.sort {
		case giveItem:
			state = f.apply(state, item.index)
		case useItem:
			f.see(item.index, state)
		}
	}
	return state
}

// unit reads a block, or all branches that belong together. The items are those
// that stand between them.
func (f *codeFlow) unit(block int, items []flowItem, state codeState) codeState {
	r, one := f.r, f.r.blocks[block]
	if one.chain == 0 {
		switch {
		case one.kind == loopBlock:
			exit := f.loop(block, items, state)
			return exit.or(f.breaks[block])
		case one.kind == functionBlock: // It is called where it stands.
			f.breaks[block] = codeState{}
			end := f.block(block, state)
			return end.or(f.breaks[block])
		case one.kind == branchBlock:
			return state.or(f.block(block, state))
		case one.label != "":
			f.breaks[block] = codeState{}
			end := f.block(block, state)
			return end.or(f.breaks[block])
		}
		return f.block(block, state)
	}
	members := r.branchesOf(one.chain)
	before := func(member int) (own []flowItem) {
		from := r.blocks[member].from
		for len(items) != 0 && items[0].at < from {
			own, items = append(own, items[0]), items[1:]
		}
		return own
	}
	switch chain := r.chains[one.chain]; chain.sort {
	case tryChain:
		return f.attempt(members, state)
	case loopChain: // for ... else
		exit := f.loop(block, before(block), state)
		left := f.breaks[block]
		for _, other := range members[1:] {
			exit = f.member(other, exit)
		}
		return exit.or(left)
	default:
		var out, fall codeState
		for _, member := range members {
			state = f.head(before(member), state)
			for len(items) != 0 && items[0].at < r.blocks[member].to {
				items = items[1:]
			}
			in := state.or(fall)
			f.breaks[member] = codeState{}
			end := f.member(member, in)
			if r.blocks[member].never {
				continue
			}
			out = out.or(f.breaks[member])
			if !f.busy[member] && slices.ContainsFunc(f.w.to[member], func(i int) bool { return r.jumps[i].kind == breakJump }) {
				out = out.or(in)
			}
			if fall = (codeState{}); r.blocks[member].falls {
				fall = end
			} else {
				out = out.or(end)
			}
		}
		if out = out.or(fall); !chain.whole {
			out = out.or(state)
		}
		return out
	}
}

// member reads one of several branches.
func (f *codeFlow) member(block int, state codeState) codeState {
	if f.busy[block] {
		return f.block(block, state)
	}
	if f.w.ends[block] {
		return codeState{}
	}
	return state
}

// loop reads a loop, and gives what is there when it ends without break.
func (f *codeFlow) loop(block int, items []flowItem, state codeState) codeState {
	r, one := f.r, f.r.blocks[block]
	for i, item := range items {
		if item.at >= one.from {
			items = items[:i]
			break
		}
	}
	round := func(state codeState) (top, end codeState) {
		f.breaks[block], f.again[block] = codeState{}, codeState{}
		top = f.head(items, state)
		end = f.block(block, top)
		end = end.or(f.again[block])
		for _, i := range f.gives[block] {
			if f.inStep(*f.one.give(i)) {
				end = f.apply(end, i)
			}
		}
		return top, end
	}
	if !one.once && state.live {
		next, known := f.loops[block]
		if !known {
			f.quiet++
			_, next = round(codeState{live: true})
			f.quiet--
			f.loops[block] = next
		}
		state = state.or(next)
	}
	r.looks++
	top, end := round(state)
	switch {
	case one.ever:
		return codeState{}
	case one.always || one.once:
		return end
	}
	return top
}

// attempt reads try, with catch, else and finally.
func (f *codeFlow) attempt(members []int, state codeState) codeState {
	blocks := f.r.blocks
	var thrown codeState
	f.thrown = append(f.thrown, &thrown)
	f.last = blocks[members[0]].from
	out := f.member(members[0], state)
	if !f.busy[members[0]] {
		f.risk(state, blocks[members[0]].to)
	}
	f.thrown = f.thrown[:len(f.thrown)-1]
	if !thrown.live {
		thrown = state
	}
	if len(f.thrown) != 0 {
		top := f.thrown[len(f.thrown)-1]
		*top = top.or(thrown)
	}
	var caught codeState
	for _, member := range members[1:] {
		switch blocks[member].part {
		case catchPart:
			caught = caught.or(f.member(member, thrown))
		case elsePart:
			out = f.member(member, out)
		case finallyPart:
			out = out.or(caught)
			caught = codeState{}
			f.member(member, out.or(thrown))
			f.quiet++
			out = f.member(member, out)
			f.quiet--
		}
	}
	return out.or(caught)
}

// reach finds the places that give a name the value it has at a place, and says
// if there are no others.
func (r *choiceReader) reach(name string, at int, variable bool) (found []codeGive, whole bool) {
	if len(r.gives[name]) == 0 && len(r.gives["."+name]) == 0 {
		return nil, false
	}
	return r.reachOf(r.codeName(name, ""), at)
}

func (r *choiceReader) reachOf(one *codeName, at int) (found []codeGive, whole bool) {
	if r.over() {
		return nil, false
	}
	w := r.codeWays()
	around := r.aroundToken(at)
	home := r.homeOf(one, int(r.in[at]), at)
	state, known := r.straight(one, around, home, at)
	if !known {
		state, known = r.statesOf(one, around, home, -1).at[at]
	}
	if !known {
		state = r.statesOf(one, around, home, at).at[at]
	}
	whole = true
	if !state.live { // The code does not get here, as it seems.
		whole = false
		for _, i := range one.inside(around) {
			if one.home(i) == home && one.give(i).at < at && !one.give(i).outer {
				state.gives = append(state.gives, i)
			}
		}
		state.first = len(state.gives) == 0
	}
	// Not when it is one from around the function.
	local := home == around || home != 0 && int(w.around[home]) == around
	list := slices.Clone(state.gives)
	if local && (r.language == "c" || r.language == "php") {
		for _, i := range one.inside(around) { // static int bits = 1024; keeps what it had at the end.
			if one.home(i) == home && r.stays(*one.give(i)) {
				list = append(list, one.inside(around)...)
				list = slices.DeleteFunc(list, func(i int) bool { return one.home(i) != home || one.give(i).how == givesNothing })
				break
			}
		}
	}
	if local && (r.blocks[around].kind == functionBlock || around == 0 && runsLater[r.language]) {
		for _, i := range r.belowFrom(one, around, home) { // A function in this one can change it.
			give := one.give(i)
			function := int(w.around[give.block])
			if r.looks++; one.home(i) == home && !give.outer && (give.at < at || r.blocks[function].name != "") && !r.waits(function) {
				list = append(list, i)
			}
		}
	}
	if state.first && !local || r.language == "php" && state.first && around != 0 && r.blocks[around].name == "" {
		others, all, ok := r.fromAround(one, around, home, at)
		if ok {
			list, whole = append(list, others...), whole && all
		} else if len(list) == 0 {
			return nil, false
		}
	} else if !local && state.live && len(state.gives) != 0 {
		first := r.firstOf(one, state.gives)
		list = append(list, r.fromCalls(one, around, home, first, at)...)
		if one.name[0] != '.' && home != 0 && len(r.gives["."+one.name]) != 0 { // this.bits, for the same field
			for _, i := range r.fromCalls(r.codeName("."+one.name, ""), around, 0, first, at) {
				list = append(list, one.count()+i)
			}
		}
	}
	slices.Sort(list)
	for _, i := range slices.Compact(list) {
		if i < one.count() {
			found = append(found, *one.give(i))
		} else {
			found = append(found, r.gives["."+one.name][i-one.count()])
		}
	}
	return found, whole && len(found) != 0
}

// fromCalls finds the values that a name of the file or of an object gets from
// the functions that are called after the function around a place gave it one:
//
//	self.bits = 3072
//	self.adjust()
//	return make(self.bits)
func (r *choiceReader) fromCalls(one *codeName, around, home, first, at int) (list []int) {
	field := one.name[0] == '.'
	answers := map[int]bool{}
	for _, i := range r.belowFrom(one, 0, home) {
		give := one.give(i)
		function := r.functionOf(give.block)
		if r.looks++; function < 0 || give.outer || give.how == givesParameter || give.how == givesNothing || one.home(i) != home || int(r.codeWays().around[give.block]) == around {
			continue
		}
		answer, known := answers[function]
		if !known {
			answer = (!field || r.classOf(give.block) == r.classOf(around) && !r.isMaker(function)) && r.runsBetween(function, around, first, at, field)
			answers[function] = answer
		}
		if answer {
			list = append(list, i)
		}
	}
	return list
}

// firstOf is the first token that sees one of these values.
func (r *choiceReader) firstOf(one *codeName, given []int) int {
	first := len(r.tokens)
	for _, i := range given {
		first = min(first, one.give(i).after())
	}
	return first
}

// runsBetween says if a function is called in another one between two places of
// it, or in a loop around the second one.
func (r *choiceReader) runsBetween(function, around, first, at int, field bool) bool {
	names, inClass := r.leadsTo(function)
	for _, name := range names {
		if name != "" && r.callsBetween(r.placesOf(name, inClass).in[around], around, first, at, field) {
			return true
		}
	}
	return false
}

// callsBetween says it for the places of the calls.
func (r *choiceReader) callsBetween(uses []int, around, first, at int, field bool) bool {
	for _, use := range uses {
		if r.looks++; field && r.kind(use-1) == '.' && !ownWords[strings.TrimPrefix(r.word(use-2), "$")] && r.kind(use-2) != '>' {
			continue // It is the one of another object.
		}
		if use >= first && use < at {
			return true
		}
		for block := int(r.in[at]); use > at && block > 0 && block != around; block = r.blocks[block].parent {
			if one := r.blocks[block]; one.kind == loopBlock && use < one.to {
				return true
			}
		}
	}
	return false
}

// leadsTo gives the names of a function and of those that call it, also through
// others.
func (r *choiceReader) leadsTo(function int) (names []string, inClass bool) {
	w, name := r.codeWays(), r.blocks[function].name
	inClass = r.classOf(function) != 0
	id := name
	if inClass {
		id = "." + name
	}
	if known, looked := w.leads[id]; looked {
		return known, inClass
	}
	names = []string{name}
	for n := 0; n < len(names) && names[n] != ""; n++ {
		for _, name := range r.placesOf(names[n], inClass).names {
			if r.looks++; len(names) == mostLinks {
				break
			} else if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if w.leads == nil {
		w.leads = map[string][]string{}
	}
	w.leads[id] = names
	return names, inClass
}

// A callPlaces has the places that call a name.
type callPlaces struct {
	in    map[int][]int // By each function that they stand in, up to the first one with a name.
	names []string      // Of those functions.
}

// placesOf looks once for the calls of a name. Those of a method can have an
// object before them.
func (r *choiceReader) placesOf(name string, inClass bool) *callPlaces {
	w, id := r.codeWays(), name
	if inClass {
		id = "." + name
	}
	if known := w.places[id]; known != nil {
		return known
	}
	out, seen := &callPlaces{in: map[int][]int{}}, map[string]bool{}
	if w.places == nil {
		w.places = map[string]*callPlaces{}
	}
	w.places[id] = out
	for _, use := range w.uses[name] {
		if r.looks++; w.made[use] || r.kind(use+1) != '(' || !inClass && r.kind(use-1) == '.' {
			continue
		}
		for block := r.aroundToken(use); block > 0; block = int(w.around[r.blocks[block].parent]) {
			out.in[block] = append(out.in[block], use)
			if r.blocks[block].kind == classBlock {
				break
			} else if name := r.blocks[block].name; name != "" {
				if !seen[name] {
					seen[name], out.names = true, append(out.names, name)
				}
				break
			}
		}
	}
	return out
}

// stays says if a name is made with static in a function.
func (r *choiceReader) stays(give codeGive) bool {
	for at := give.at - 1; give.declares && at >= 0 && at > give.at-5; at-- {
		if r.word(at) == "static" {
			return true
		} else if kind := r.kind(at); kind != wordToken && kind != '*' {
			break
		}
	}
	return !give.declares && r.language == "php" && r.word(give.at-1) == "static"
}

// straight answers for the many places where every way comes through the last
// value before it, so that there is no need to walk.
func (r *choiceReader) straight(one *codeName, around, home, at int) (codeState, bool) {
	w := r.codeWays()
	if len(w.labels[around]) != 0 {
		return codeState{}, false
	}
	list := one.inside(around)
	next, _ := slices.BinarySearchFunc(list, at, func(i, at int) int { return one.give(i).at - at })
	last := next - 1
	for last >= 0 && (one.home(list[last]) != home || one.give(list[last]).outer) {
		last--
		r.looks++
	}
	if last < 0 {
		return codeState{}, false
	}
	give := one.give(list[last])
	step := r.blocks[give.block].step
	if give.guarded || give.after() > at || give.at >= step[0] && give.at < step[1] || give.at < r.blocks[give.block].from && at < r.blocks[give.block].from {
		return codeState{}, false
	}
	for _, i := range w.groups[give.block] {
		if bounds := r.groups[i].bounds; bounds[0] <= at && bounds[len(bounds)-1] > give.at {
			return codeState{}, false
		}
	}
	for block := int(r.in[at]); block != give.block; block = r.blocks[block].parent {
		here := r.blocks[block]
		if r.looks++; block == around || block == 0 {
			return codeState{}, false
		}
		if here.kind == loopBlock && next < len(list) && one.give(list[next]).at < here.to {
			return codeState{}, false
		}
	}
	return codeState{live: true, gives: list[last : last+1]}, true
}

// fromAround finds the values of a name that a function has from around it.
func (r *choiceReader) fromAround(one *codeName, around, home, at int) (list []int, whole, known bool) {
	if around == 0 || r.inherits(one.name, around) {
		return nil, false, false
	}
	w := r.codeWays()
	for scope := around; ; scope = int(w.around[r.blocks[scope].parent]) {
		if scope != around || r.blocks[scope].kind == classBlock {
			if list, whole = r.anywhere(one, scope, home, at); len(list) != 0 {
				return list, whole, true
			}
		}
		if scope == 0 {
			return nil, false, false
		}
	}
}

// anywhere finds the places that give a name of a class, a file or a function
// its value, for a function in it. The fields of a class come after the others.
func (r *choiceReader) anywhere(one *codeName, scope, home, at int) (list []int, whole bool) {
	class := r.blocks[scope].kind == classBlock
	if class && r.language != "java" && r.language != "csharp" && r.language != "c" {
		return nil, false // There a field has self. or this. before it.
	}
	whole = true
	from, now := -1, false
	if !class {
		from, now = r.runsFrom(scope, at)
	}
	gone := class && r.setByMakers(scope, one.name)
	add := func(i int) {
		if give := one.give(i); one.home(i) == home && !give.outer && !(gone && give.block == scope) {
			if class && !give.closed && give.declares {
				whole = false
			}
			list = append(list, i)
		}
	}
	states := r.statesOf(one, scope, home, from)
	state := states.end
	if from >= 0 {
		state = states.at[from]
	}
	starts := state.gives
	if from >= 0 && !now { // It can also be called when all lines have run.
		starts = append(slices.Clone(starts), states.end.gives...)
	}
	first, below := map[int]bool{}, r.belowFrom(one, scope, home)
	for _, i := range below {
		if function := int(r.codeWays().around[one.give(i).block]); !first[function] && r.runsFirst(function) {
			first[function] = true
			if end := r.statesOf(one, function, home, -1).end; end.live && end.first {
				starts = append(slices.Clone(starts), end.gives...)
			} else if end.live {
				starts = end.gives
			}
		}
	}
	for _, i := range starts {
		add(i)
	}
	if from >= 0 && !now {
		for _, i := range one.inside(scope) {
			if one.give(i).at >= from {
				add(i)
			}
		}
	}
	for _, i := range below {
		if r.looks++; first[int(r.codeWays().around[one.give(i).block])] {
			continue
		}
		if give := one.give(i); give.how != givesParameter && (!now || give.at < from || r.blocks[r.codeWays().around[give.block]].name != "") {
			add(i)
		}
	}
	if class {
		for i, give := range r.gives["."+one.name] {
			if r.classOf(give.block) == scope {
				list = append(list, one.count()+i)
			}
		}
	}
	return list, whole
}

// runsFirst says if a function runs before all others: init in Go, and a static
// constructor in C#.
func (r *choiceReader) runsFirst(function int) bool {
	one := r.blocks[function]
	switch {
	case one.kind != functionBlock || one.name == "" || one.params[0] < 1:
		return false
	case r.language == "go":
		return one.name == "init" && one.parent == 0 && r.word(one.params[0]-2) == "func"
	}
	return r.language == "csharp" && r.word(one.params[0]-2) == "static" && one.name == r.blocks[one.parent].name
}

// runsFrom says from where on the function around a place can run, in the file
// or the function that it stands in. Below zero that is at the end. With now it
// runs there and not later.
func (r *choiceReader) runsFrom(scope, at int) (from int, now bool) {
	w := r.codeWays()
	inner := r.aroundToken(at)
	direct := true
	for next := int(w.around[r.blocks[inner].parent]); next != scope; next = int(w.around[r.blocks[inner].parent]) {
		inner, direct = next, false
	}
	one := r.blocks[inner]
	if scope == 0 && !runsLater[r.language] {
		return -1, false
	}
	head := one.from - 1
	switch {
	case head < 0 || r.aroundToken(head) != scope:
		return -1, false
	case r.atOnce[inner], one.kind == classBlock && direct:
		return head, true
	case r.language == "php" && one.kind == functionBlock && one.name == "":
		return head, true // It gets the value that is there now.
	case one.name == "":
		return head, false
	}
	if first, known := w.runs[[2]int{scope, inner}]; known {
		return first, false
	}
	names, first := []string{one.name}, -1
	for n := 0; n < len(names); n++ {
		calls := r.callsOf(names[n])[scope]
		if r.looks++; calls == nil {
			continue
		}
		if calls.first >= 0 && (first < 0 || calls.first < first) {
			first = calls.first
		}
		for _, block := range calls.named {
			if r.looks++; len(names) == mostLinks {
				break
			}
			if name := r.blocks[block].name; block != inner && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	w.runs[[2]int{scope, inner}] = first
	return first, false
}

// callsOf looks once at all uses of a name. In a packed file, one letter is the
// name of many functions and has thousands of them.
func (r *choiceReader) callsOf(name string) map[int]*nameCalls {
	w := r.codeWays()
	if known, looked := w.inside[name]; looked {
		return known
	}
	out, seen := map[int]*nameCalls{}, map[[2]int]bool{}
	w.inside[name] = out
	in := func(scope int) *nameCalls {
		if out[scope] == nil {
			out[scope] = &nameCalls{first: -1}
		}
		return out[scope]
	}
	add := func(scope, use int) {
		if calls := in(scope); calls.first < 0 || use < calls.first {
			calls.first = use
		}
	}
	for _, use := range w.uses[name] {
		if r.looks++; w.made[use] || classLike[r.word(use-1)] {
			continue // Where it is made.
		}
		block := r.aroundToken(use)
		add(block, use)
		for block != 0 {
			scope := int(w.around[r.blocks[block].parent])
			if key := [2]int{scope, block}; seen[key] {
				break // The ones around it are known too.
			} else if seen[key] = true; r.blocks[block].name != "" {
				calls := in(scope)
				calls.named = append(calls.named, block)
			} else if head := r.blocks[block].from - 1; head >= 0 && r.aroundToken(head) == scope {
				add(scope, head)
			}
			block = scope
		}
	}
	return out
}
