// SPDX-License-Identifier: Apache-2.0

package code

// pythonLines reads the statements of Python, where the blanks at the start of
// a line say what it belongs to.
func (r *choiceReader) pythonLines() {
	type open struct{ block, indent int }
	stack := []open{{0, -1}}
	last := map[int]int{} // The chain of the if that came last in a block.
	end := func(at int) {
		top := &r.blocks[stack[len(stack)-1].block]
		top.to = at
		stack = stack[:len(stack)-1]
	}
	indent := 0
	for from := 0; from < len(r.tokens) && r.work.more(); {
		if r.kind(from) == lineToken || r.kind(from) == ';' {
			from++
			continue
		}
		to := r.stop(from, len(r.tokens))
		if from == 0 || r.kind(from-1) != ';' { // Else it is on the line of the one before.
			indent = r.indent(from)
			for len(stack) > 1 && indent <= stack[len(stack)-1].indent {
				end(from)
			}
		}
		block := stack[len(stack)-1].block
		word, first := r.word(from), from
		if word == "async" {
			first++
			word = r.word(first)
		}
		made := codeBlock{kind: branchBlock, parent: block, from: to, to: len(r.tokens)}
		colon := r.colon(first+1, to)
		switch word {
		case "def":
			made.kind, made.name, made.params = functionBlock, r.word(first+1), [2]int{first + 2, r.closing(first+2, to)}
		case "class":
			made.kind, made.name = classBlock, r.word(first+1)
		case "for", "while":
			made.kind, made.chain = loopBlock, r.newChain(loopChain)
			if colon > 0 {
				made.head = first + 1
				made.ever = word == "while" && r.isTrue(first+1, colon)
				if word == "for" {
					made.head, made.always = 0, r.holdsList(first+1, colon)
				}
				last[block] = made.chain
			}
		case "if":
			if made.chain = r.newChain(pickChain); colon > 0 {
				last[block] = made.chain
				made.never = r.isFalse(first+1, colon)
				r.chains[made.chain].whole = r.isTrue(first+1, colon)
			}
		case "elif", "else":
			if made.chain = last[block]; made.chain == 0 {
				break
			}
			if made.part = elsePart; r.chains[made.chain].sort == pickChain {
				made.never = r.chains[made.chain].whole || word == "elif" && r.isFalse(first+1, colon)
				r.chains[made.chain].whole = r.chains[made.chain].whole || word == "else" || r.isTrue(first+1, colon)
			}
		case "match":
			if colon != to-1 {
				colon = -1
				break
			}
			last[len(r.blocks)] = r.newChain(pickChain)
			made.kind = fileBlock
		case "case":
			if made.chain = last[block]; colon < 0 || made.chain == 0 || block == 0 || r.blocks[block].kind != fileBlock {
				colon = -1
				break
			}
			if r.kind(first+1) == wordToken && first+2 == colon && !noValueName[r.word(first+1)] { // case _: and case other:
				r.chains[made.chain].whole = true
			}
		case "try":
			if colon != first+1 {
				colon = -1
				break
			}
			made.kind, made.chain = fileBlock, r.newChain(tryChain)
			last[block] = made.chain
		case "except", "finally":
			if made.chain = last[block]; colon < 0 || r.chains[made.chain].sort != tryChain {
				colon = -1
				break
			}
			if made.kind, made.part = fileBlock, catchPart; word == "finally" {
				made.part = finallyPart
			}
		case "with":
			if !r.has(first+1, colon, "suppress") && !r.has(first+1, colon, "raises") {
				made.kind = fileBlock
			}
		default:
			colon = -1
		}
		if colon < 0 || colon >= to {
			r.simplePython(from, to, block)
			from = to + 1
			continue
		}
		number := r.newBlock(made)
		if word == "if" || word == "elif" {
			if name, least := r.leastIn(first+1, colon); name >= 0 {
				r.checks = append(r.checks, codeCheck{name, least, number, 0})
			}
		}
		r.lambdas(first, colon, block)
		switch made.kind {
		case functionBlock:
			r.functions[made.name] = append(r.functions[made.name], number)
			r.parameters(made.params, number)
		case loopBlock:
			if word == "for" {
				r.eachIn(first+1, colon, number)
			}
		case fileBlock, branchBlock:
			if word == "with" || word == "except" {
				r.boundAs(first+1, colon, number)
			}
		}
		if colon+1 < to { // if strong: size = 4096
			r.blocks[number].from = colon + 1
			r.simplePython(colon+1, to, number)
			r.blocks[number].to = to
			r.fill(colon+1, to, number)
		} else {
			r.blocks[number].from = to
			stack = append(stack, open{number, indent})
		}
		from = to + 1
	}
	for len(stack) > 1 {
		end(len(r.tokens))
	}
	for i := len(r.blocks) - 1; i > 0; i-- { // The inner ones first.
		r.fill(r.blocks[i].from, r.blocks[i].to, i)
	}
}

// indent is how many blanks are before the first word of a line. A tab goes to
// the next of the places that are eight apart, as in Python.
func (r *choiceReader) indent(token int) int {
	at := r.tokens[token].start
	start := at
	for start > 0 && r.text[start-1] != '\n' && r.text[start-1] != '\r' {
		start--
	}
	width := 0
	for ; start < at; start++ {
		switch r.text[start] {
		case ' ':
			width++
		case '\t':
			width += 8 - width%8
		default:
			return width
		}
	}
	return width
}

// colon finds the : at the end of the head of a block.
func (r *choiceReader) colon(from, to int) int {
	lambdas := 0
	for i := from; i < to; i++ {
		switch r.kind(i) {
		case '(', '[', '{':
			i = r.closing(i, to)
		case wordToken:
			if r.word(i) == "lambda" {
				lambdas++
			}
		case ':':
			if lambdas == 0 {
				if r.kind(i+1) == '=' {
					continue
				}
				return i
			}
			lambdas--
		}
	}
	return -1
}

// simplePython reads what is no head of a block.
func (r *choiceReader) simplePython(from, to, block int) {
	r.lambdas(from, to, block)
	for from < to {
		end := from
		for end < to && r.kind(end) != ';' {
			if kind := r.kind(end); kind == '(' || kind == '[' || kind == '{' {
				end = r.closing(end, to)
			}
			end++
		}
		end = min(end, to)
		switch r.word(from) {
		case "return", "yield":
			if function := r.functionOf(block); function >= 0 && end > from+1 {
				r.blocks[function].returns = append(r.blocks[function].returns, [2]int{from + 1, end})
			}
			if r.word(from) == "return" {
				r.jumps = append(r.jumps, codeJump{kind: returnJump, at: end, block: block, target: r.leftBy(block)})
			}
		case "raise":
			r.jumps = append(r.jumps, codeJump{kind: stopJump, at: end, block: block})
		case "import", "from":
			names := from + 1
			for i := from; i < end && r.word(from) == "from"; i++ {
				if r.word(i) == "import" {
					names = i + 1
				}
			}
			for i := names; i < end; i++ {
				if r.kind(i) == wordToken && r.kind(i-1) != '.' {
					r.imported[r.word(i)] = true
					if r.word(i) != "as" && r.word(i+1) != "as" && r.kind(i+1) != '.' {
						r.brings = append(r.brings, codeGive{how: givesImport, at: i, block: block, declares: true})
					}
				}
			}
		case "global", "nonlocal":
			for i := from + 1; i < end; i++ {
				if r.kind(i) == wordToken {
					column := 1
					if r.word(from) == "nonlocal" {
						column = 2
					}
					r.give(r.word(i), codeGive{how: givesUnknown, at: i, block: block, outer: true, column: column})
				}
			}
		case "break", "continue":
			r.skip(from, end, block, r.word(from) == "continue")
		case "del":
			for i := from + 1; i < end; i++ {
				if r.kind(i) == wordToken && r.kind(i+1) == '[' { // del SIZES["old"]
					r.changed[r.word(i)] = true
				}
			}
		case "pass", "assert":
		default:
			r.finish(from, end, block)
			if r.leavingPython(from) {
				r.jumps = append(r.jumps, codeJump{kind: stopJump, at: end, block: block})
			}
		}
		from = end + 1
	}
}

// leavingPython says if a statement ends the program, as sys.exit(1) does.
func (r *choiceReader) leavingPython(from int) bool {
	name := r.word(from)
	if r.kind(from+1) == '.' {
		name += "." + r.word(from+2)
		from += 2
	}
	return r.kind(from+1) == '(' && leavingCall[name]
}

// boundAs reads the names in with open(path) as file.
func (r *choiceReader) boundAs(from, to, block int) {
	for i := from; i < to; i++ {
		if r.word(i) == "as" && r.kind(i+1) == wordToken {
			r.give(r.word(i+1), codeGive{how: givesUnknown, at: i + 1, block: block, declares: true})
		}
	}
}

// lambdas finds the small functions in a statement, and the names that a list
// such as [size for size in SIZES] has of its own.
func (r *choiceReader) lambdas(from, to, block int) {
	for i := from; i < to; i++ {
		switch word := r.word(i); word {
		case "lambda":
			colon := i + 1
			for colon < to && r.kind(colon) != ':' {
				if kind := r.kind(colon); kind == '(' || kind == '[' || kind == '{' {
					colon = r.closing(colon, to)
				}
				colon++
			}
			if colon >= to {
				continue
			}
			end := r.valueEnd(colon+1, to)
			made := r.newBlock(codeBlock{kind: functionBlock, parent: r.within(i, block), from: i, to: end, returns: [][2]int{{colon + 1, end}}})
			if r.kind(i-1) == '=' && r.kind(i-2) == wordToken && r.kind(i-3) != '.' {
				r.blocks[made].name = r.word(i - 2)
				r.functions[r.word(i-2)] = append(r.functions[r.word(i-2)], made)
			}
			r.atOnce[made] = r.kind(i-1) == '(' && atOnceCalls[r.word(i-2)] || r.kind(i-1) == '=' && r.word(i-2) == "key"
			r.parameters([2]int{i, colon}, made)
		case "for":
			open := i - 1
			for open >= from && !(opensBracket(r.kind(open)) && r.closing(open, to) > i) {
				if kind := r.kind(open); (kind == ')' || kind == ']' || kind == '}') && r.other(open) >= 0 {
					open = r.other(open)
				}
				open--
			}
			if open < from {
				continue
			}
			end := r.closing(open, to)
			made := len(r.blocks)
			if last := made - 1; r.blocks[last].kind != loopBlock || r.blocks[last].from != open+1 {
				r.newBlock(codeBlock{kind: loopBlock, parent: r.within(open, block), from: open + 1, to: end})
			} else {
				made = last
			}
			stop := i + 1
			for stop < end && r.word(stop) != "for" && r.word(stop) != "if" {
				if opensBracket(r.kind(stop)) {
					stop = r.closing(stop, end)
				}
				stop++
			}
			before := map[string]int{}
			for at := i + 1; at < min(stop, end) && r.word(at) != "in"; at++ {
				before[r.word(at)] = len(r.gives[r.word(at)])
			}
			r.eachIn(i+1, min(stop, end), made)
			for name, first := range before { // These names are only there in the list, and what stands before for uses them.
				for at := first; at < len(r.gives[name]); at++ {
					r.gives[name][at].declares, r.gives[name][at].at = true, open
				}
			}
		}
	}
}

func opensBracket(kind byte) bool { return kind == '(' || kind == '[' || kind == '{' }

// within is the smallest block made so far that a token is in, below this one.
func (r *choiceReader) within(token, block int) int {
	for at := len(r.blocks) - 1; at > block; at-- {
		if one := r.blocks[at]; token >= one.from && token < one.to && one.to != len(r.tokens) {
			return at
		}
	}
	return block
}
