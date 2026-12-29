// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

func methodOnly(item engine.Observation) calledKey {
	return calledKey{algorithm: item.Algorithm, parameter: item.Parameter, bits: item.Bits}
}

// methodIn is methodOnly in one line.
func methodIn(item engine.Observation, line int) calledKey {
	key := methodOnly(item)
	key.line = line
	return key
}

// A chosenFindings is what the choices of a file show.
type chosenFindings struct {
	added   []engine.Observation
	removed map[calledKey]int  // How many calls without a method have one for each value now.
	used    map[calledKey]bool // Names of methods, by line, that a call is known to use.
	cut     bool               // Not everything was looked at.
}

// A comparison finds what the readings of a file with one value each show, and
// what the first one, without them, does not. A finding belongs to the call in
// its line: the same method in another line of the file has nothing to do with it.
type comparison struct {
	first []engine.Observation
	lines map[int][]engine.Observation // The same by line.
	known map[calledKey]int            // How often each finding is there without the values.
	seen  map[calledKey]int            // Where they are in what is added.
	asks  map[int]bool                 // The lines with a call that does not say its method.
	out   chosenFindings
}

func newComparison(first []engine.Observation) *comparison {
	c := &comparison{first: first, lines: map[int][]engine.Observation{}, seen: map[calledKey]int{}, asks: map[int]bool{},
		out: chosenFindings{removed: map[calledKey]int{}, used: map[calledKey]bool{}}}
	c.knows(first)
	for _, item := range first {
		c.lines[item.Line] = append(c.lines[item.Line], item)
		c.asks[item.Line] = c.asks[item.Line] || item.Kind != engine.Named && item.Algorithm == ""
	}
	return c
}

// knows says what the file shows before the values of the next readings.
func (c *comparison) knows(items []engine.Observation) { c.known = timesOf(items) }

func timesOf(items []engine.Observation) map[calledKey]int {
	times := make(map[calledKey]int, len(items))
	for _, item := range items {
		times[keyOf(item)]++
	}
	return times
}

// compare looks at the readings for one choice. from gives the lines where the
// values stand that a call has in a reading. open says if there can be others for
// it that are not known, and others that some of them are no method.
func (c *comparison) compare(readings [][]engine.Observation, from func(turn, line int) []int, open func(line int) (open, others bool)) {
	times := map[calledKey]int{}
	left := map[calledKey]int{}             // How many calls without a method have one in each reading.
	absent := map[calledKey]int{}           // How many of a finding are in none of the readings.
	lines := map[int][]engine.Observation{} // What a line shows in one of the readings only.
	var fresh []engine.Observation
	for turn, items := range readings {
		here := timesOf(items)
		more := map[int][]engine.Observation{} // What a line shows only with the values.
		done := map[calledKey]bool{}
		for _, item := range items {
			key := keyOf(item)
			if done[key] || item.Algorithm == "" || here[key] <= c.known[key] {
				continue
			}
			done[key] = true
			for range here[key] - c.known[key] {
				more[item.Line] = append(more[item.Line], item)
			}
			if item.Kind == engine.Named && !c.asks[item.Line] {
				continue
			}
			counts := c.countsAt(item, from(turn, item.Line))
			if c.known[key] != 0 {
				continue
			}
			if counts { // It is one finding, and the call only shows that it uses the method.
				if !c.asks[item.Line] || item.Kind == engine.Named || item.Kind == engine.Inventory {
					continue
				}
				item = notCounted(item)
				if key = keyOf(item); done[key] {
					continue
				}
				done[key] = true
			}
			if times[key]++; times[key] == 1 {
				fresh = append(fresh, item)
			}
		}
		for line, items := range more {
			lines[line] = append(lines[line], items...)
		}
		for _, item := range c.first {
			key := keyOf(item)
			known := max(0, c.known[key]-here[key])
			if before, looked := absent[key]; looked {
				absent[key] = min(known, before)
			} else {
				absent[key] = known
			}
			if !isOpen(item) || item.ProtocolVersion != "" {
				continue
			}
			shown := 0
			for _, one := range more[item.Line] {
				if keyOf(one) != key && saysMore(one, item) {
					shown++
				}
			}
			known = min(known, shown)
			if before, looked := left[key]; looked {
				known = min(known, before)
			}
			left[key] = known
		}
	}
	for _, item := range fresh {
		key := keyOf(item)
		unknown, others := open(item.Line)
		item.OneOfSeveral = times[key] < len(readings) || unknown || others
		if at, before := c.seen[key]; before {
			c.out.added[at].OneOfSeveral = c.out.added[at].OneOfSeveral && item.OneOfSeveral
			continue
		}
		c.seen[key] = len(c.out.added)
		c.out.added = append(c.out.added, item)
	}
	for _, item := range c.first {
		key := keyOf(item)
		known := left[key]
		// HMAC(old ? EVP_sha1() : EVP_sha256(), key) shows SHA-1 by itself, and
		// with the values as a part of HMAC.
		if known == 0 && absent[key] != 0 && slices.ContainsFunc(lines[item.Line], func(one engine.Observation) bool {
			return keyOf(one) != key && one.Bits == item.Bits && strings.TrimPrefix(one.Algorithm, "HMAC-") == item.Algorithm
		}) {
			known = absent[key]
		}
		if known == 0 {
			continue
		} else if unknown, _ := open(item.Line); !unknown {
			c.out.removed[key] = max(c.out.removed[key], known)
		}
	}
}

// notCounted gives a finding that shows a method and does not count.
func notCounted(item engine.Observation) engine.Observation {
	item.Kind, item.Confidence, item.Result, item.Reason = engine.Named, "POSSIBLE", engine.Unknown, engine.NamedReason
	return item
}

// countsAt says if a method counts already where its value stands, in one of
// these lines. It stays there, and is not there again with the call. A name that
// does not count is used now.
func (c *comparison) countsAt(item engine.Observation, lines []int) (counts bool) {
	for _, line := range lines {
		for _, one := range c.lines[line] {
			switch {
			case methodOnly(one) != methodOnly(item) || one.Purpose != item.Purpose && one.Purpose != "unknown" && item.Purpose != "unknown":
			case one.Kind == engine.Named:
				if line != item.Line || item.Kind != engine.Named {
					c.out.used[methodIn(one, line)] = true
				}
			case line != item.Line && (one.Kind != engine.Inventory || item.Kind == engine.Inventory || item.Kind == engine.Named):
				counts = true
			}
		}
	}
	return counts
}

// saysMore says if a finding can stand for another one that is open.
func saysMore(one, open engine.Observation) bool {
	method := strings.TrimPrefix(one.Algorithm, "legacy ")
	switch open.Algorithm {
	case "", "HMAC": // hmac.new(key, data, "sha1") counts with its hash.
		return true
	case "TLS", "legacy TLS":
		return method == "TLS" && one.ProtocolVersion != ""
	}
	return method == open.Algorithm || strings.HasPrefix(method, open.Algorithm+"-")
}

// isOpen says if a finding does not say which method or size it is.
func isOpen(item engine.Observation) bool {
	return item.Kind != engine.Named && (item.Algorithm == "" || item.Bits == 0 && item.Parameter == "")
}

// apply puts what the choices show into the lists of a file. Names that a call
// uses come last.
func (c chosenFindings) apply(observations, inventory, named []engine.Observation) (_, _, _, moved []engine.Observation) {
	removed := maps.Clone(c.removed)
	gone := func(item engine.Observation) bool {
		key := keyOf(item)
		if removed[key] == 0 {
			return false
		}
		removed[key]--
		return true
	}
	found, listed, names := splitInventory(c.added)
	observations = append(slices.DeleteFunc(observations, gone), found...)
	inventory = append(slices.DeleteFunc(inventory, gone), listed...)
	named = slices.DeleteFunc(named, func(item engine.Observation) bool { // It is used, and not only named.
		used := c.used[methodIn(item, item.Line)]
		if used {
			moved = append(moved, item)
		}
		return used
	})
	named = append(named, names...) // jwt.encode(claims, key, METHODS[name]) with HS256, which does not count.
	byLine := func(a, b engine.Observation) int { return cmp.Compare(a.Line, b.Line) }
	slices.SortStableFunc(observations, byLine)
	slices.SortStableFunc(inventory, byLine)
	slices.SortStableFunc(named, byLine)
	return observations, inventory, named, moved
}
