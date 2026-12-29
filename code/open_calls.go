// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"sort"

	"github.com/cybrsoldier/quantum-check/engine"
)

// callEnd gives where the arguments of a call end, as far as they are read.
func (s *boundSource) callEnd(position int) int {
	c := s.lookahead(position)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; ; {
		switch token := c.next(); token.kind {
		case 0:
			return c.pos
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return token.end
			}
		}
	}
}

// looseCalls keeps what waits for the calls inside it or depends on the call
// around it: calls that name no method, and curves that are only named. The
// calls come in the order of the text.
type looseCalls struct {
	items  []looseCall
	open   []wrapper   // The last calls that a call inside can say more about.
	curves []curveCall // The last calls that work with a curve.
	plain  int         // How many of the items wait for nothing.
	full   bool        // A finding that counts had no room.
}

type looseCall struct {
	rule   sourceRule
	line   int
	at     int
	inside bool // A call inside says it all.
}

type wrapper struct{ item, begin, end int }

// The end is found when a curve comes, and only once.
type curveCall struct{ arguments, end int }

// nearCalls is how many calls around a call are looked at.
const nearCalls = 8

func lastOf[T any](list []T) []T { return list[max(0, len(list)-nearCalls):] }

func (l *looseCalls) add(s *boundSource, call sourceCall, rule sourceRule, line, limit int) {
	near := lastOf(l.items)
	switch {
	case rule.reason == engine.NamedReason:
		// A curve in a call that makes a key is part of that call.
		for i := range l.curves {
			if l.curves[i].end == 0 {
				l.curves[i].end = s.callEnd(l.curves[i].arguments)
			}
			if call.begin < l.curves[i].end {
				return
			}
		}
	case rule.open() && slices.ContainsFunc(near, func(one looseCall) bool {
		return !one.inside && one.line == line && one.rule.reason == rule.reason && one.rule.purpose == rule.purpose && one.rule.mode == rule.mode
	}):
		if !rule.wraps {
			return // Two of one kind on a line are one entry.
		}
	}
	// One more than there is room for shows that some are left out. A call
	// that waits for the ones inside it needs more, because it can go again.
	switch {
	case !rule.wraps:
		if l.plain++; l.plain > limit+1 {
			return
		}
	case len(l.items) > 4*limit+1024:
		l.full = l.full || !rule.listed()
		return
	}
	if rule.reason == engine.OtherNameReason && !rule.wraps {
		l.inside(call, rule) // It says more than the call around it.
	}
	l.items = append(l.items, looseCall{rule: rule, line: line, at: call.begin})
	if rule.wraps {
		l.open = append(slices.Clip(lastOf(l.open)), wrapper{len(l.items) - 1, call.begin, s.callEnd(call.arguments)})
	}
}

// inside notes a call that names its method. Cipher(algorithms.AES(key), mode)
// is one entry, and so is new RsaSecurityKey(RSA.Create(2048)). A hash that a
// key is found with says nothing about the key. It gives where the calls
// around it start.
func (l *looseCalls) inside(call sourceCall, rule sourceRule) (begins []int) {
	for _, around := range l.open {
		of := &l.items[around.item]
		if call.begin < around.end && (of.rule.algorithm == rule.algorithm ||
			of.rule.open() && (rule.purpose == of.rule.purpose || rule.purpose == "mac" && of.rule.purpose == "signature" || rule.purpose == "unknown" && !classicalKeys[rule.algorithm])) {
			of.inside = true
			begins = append(begins, around.begin)
		}
	}
	if rule.algorithm == "ECC" && call.arguments > 0 {
		l.curves = append(slices.Clip(lastOf(l.curves)), curveCall{arguments: call.arguments})
	}
	return begins
}

var classicalKeys = wordSet("RSA ECC DSA DH Ed25519 X25519")

// startsClass matches what comes before the block of a class.
var startsClass = regexp.MustCompile(`(?:^|[\s)])(?:(?:class|interface|object|enum|record|trait)\s+\w[^;{}]*|object\s*(?::[^;{}]*)?)$`)

// functionsAround gives the lines of the function around each of these places,
// or none for a place that is in no function. The places are in order.
func (s *boundSource) functionsAround(held []looseCall, breaks []int) [][2]int {
	line := func(at int) int { return 1 + sort.SearchInts(breaks, at) }
	type block struct {
		begin    int
		function int   // Where the function around it is in the list, or -1 for a class.
		holds    []int // The places in it, when it is a function.
	}
	around, open, next := make([][2]int, len(held)), []block{}, 0
	for at := 0; at < len(s.text) && (next < len(held) || len(open) != 0); at++ {
		for ; next < len(held) && held[next].at <= at; next++ {
			if last := len(open) - 1; last >= 0 && open[last].function >= 0 {
				function := &open[open[last].function]
				function.holds = append(function.holds, next)
			}
		}
		if !s.code[at] {
			continue
		}
		switch s.text[at] {
		case '{':
			before, function := s.text[max(0, at-300):at], len(open)
			if startsClass.Match(before[1+bytes.LastIndexAny(before, ";{}"):]) {
				function = -1
			} else if len(open) != 0 && open[len(open)-1].function >= 0 {
				function = open[len(open)-1].function
			}
			open = append(open, block{begin: at, function: function})
		case '}':
			if len(open) != 0 {
				last := open[len(open)-1]
				for _, i := range last.holds {
					around[i] = [2]int{line(last.begin), line(at)}
				}
				open = open[:len(open)-1]
			}
		}
	}
	return around
}

// lineAt gives where a line is in the text.
func lineAt(breaks []int, line, end int) (int, int) {
	start := 0
	if line >= 2 && line-2 < len(breaks) {
		start = breaks[line-2]
	}
	if line >= 1 && line-1 < len(breaks) {
		end = breaks[line-1]
	}
	return min(start, end), end
}

// keySpec is a key with the name of its method: new RSAPublicKeySpec(n, e).
var keySpec = regexp.MustCompile(`\bnew\s+\w+KeySpec\s*\(`)

// aloneOnly leaves out each held key that comes with its method: on the same
// line, or for the usual two steps in the same function, as in
// spec = new X509EncodedKeySpec(b); KeyFactory.getInstance("RSA").
func (s *boundSource) aloneOnly(held []looseCall, found []engine.Observation, breaks []int) (alone []looseCall) {
	const derives, pairs, others = 0, 1, 2
	same, lines, holds := [3]map[int]bool{{}, {}, {}}, [3][]int{}, map[int]bool{}
	for _, one := range held {
		holds[one.line] = true
	}
	for _, item := range found {
		if item.Algorithm == "" || item.Kind == engine.Named || item.Purpose == "hash" {
			continue
		}
		kind := others
		if item.Purpose == "key_derivation" {
			kind = derives
		} else if classicalKeys[item.Algorithm] || item.Reason == newMethodNamed || item.Reason == draftNamed {
			kind = pairs
		}
		same[kind][item.Line] = true
		start, end := lineAt(breaks, item.Line, len(s.text))
		if holds[item.Line] || item.Algorithm == "TLS" || keySpec.Match(s.text[start:end]) {
			continue // It has a key of its own.
		}
		lines[kind] = append(lines[kind], item.Line)
	}
	for kind := range lines {
		slices.Sort(lines[kind])
	}
	around := s.functionsAround(held, breaks)
	near := func(i, kind int) bool {
		first := sort.SearchInts(lines[kind], around[i][0])
		return same[kind][held[i].line] || around[i][0] != 0 && first < len(lines[kind]) && lines[kind][first] <= around[i][1]
	}
	for i, one := range held {
		switch {
		case one.rule.purpose == "key_derivation":
			if near(i, derives) {
				continue
			}
		case near(i, pairs) || one.rule.holds == holdsAny && near(i, others):
			continue
		}
		alone = append(alone, one)
	}
	return alone
}
