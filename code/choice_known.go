// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"slices"
)

// Many calls lead to the same place, so its values are kept. What a parameter
// gets from the calls of its function is not looked at again inside of itself.
// The values of a place can depend on that, so they are kept with the
// parameters that were asked for on the way, and are used again only where each
// of them is looked at, or is not, in the same way.

// A pendingAsk is a parameter that was asked for.
type pendingAsk struct {
	at      int  // Where it stands, or -1 for too many of them.
	pending bool // It was looked at already, so it gave nothing.
}

// settledPieces are the values of a place with what they depend on.
type settledPieces struct {
	pieces
	asks []pendingAsk
}

const (
	mostAsks    = 128 // Parameters that the values of one place depend on. With more, they are kept only until another parameter is looked at.
	mostSettled = 8   // Kept values of one place.
)

// knownAt gives the values of a place that was looked at before.
func (r *choiceReader) knownAt(place [3]int) (pieces, bool) {
	if found, known := r.always[place]; known {
		return found, true
	}
	for _, one := range r.settled[place] {
		if !slices.ContainsFunc(one.asks, func(ask pendingAsk) bool { return r.pending[ask.at] != ask.pending }) {
			r.asks = append(r.asks, one.asks...)
			return one.pieces, true
		}
	}
	found, known := r.known[place]
	if known {
		r.asks = append(r.asks, pendingAsk{at: -1})
	}
	return found, known
}

// remember keeps the values of a place. All asks after the first ones are its
// own.
func (r *choiceReader) remember(place [3]int, found pieces, first int) {
	if len(r.asks) == first {
		r.always[place] = found
		return
	}
	own := r.ownAsks(first)
	if len(own) != 0 && own[0].at < 0 || len(r.settled[place]) == mostSettled {
		r.known[place] = found
		r.asks = append(r.asks[:first], pendingAsk{at: -1})
		return
	}
	r.settled[place] = append(r.settled[place], settledPieces{found, slices.Clone(own)})
}

// asksFor notes that a parameter was looked at. What was asked for inside of it
// does not depend on the parameter itself.
func (r *choiceReader) asksFor(at, first int) {
	inner := slices.DeleteFunc(r.asks[first:], func(ask pendingAsk) bool { return ask.at == at })
	r.asks = append(r.asks[:first+len(inner)], pendingAsk{at: at})
	r.ownAsks(first)
}

// ownAsks leaves each of the asks after the first ones there once.
func (r *choiceReader) ownAsks(first int) []pendingAsk {
	own := r.asks[first:]
	if len(own) > 1 {
		slices.SortFunc(own, func(a, b pendingAsk) int { return cmp.Compare(a.at, b.at) })
		own = slices.Compact(own)
	}
	if len(own) > mostAsks || len(own) != 0 && own[0].at < 0 {
		own = append(own[:0], pendingAsk{at: -1})
	}
	r.asks = r.asks[:first+len(own)]
	return own
}
