// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"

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
	l.items = append(l.items, looseCall{rule: rule, line: line})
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
			of.rule.open() && (rule.purpose == of.rule.purpose || rule.purpose == "unknown" && !classicalKeys[rule.algorithm])) {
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
