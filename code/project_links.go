// SPDX-License-Identifier: Apache-2.0

package code

import (
	"math/bits"
	"slices"
)

// reachLinks is what each file of a project can use, for all files at once.
// Most files bring in the same ones, and these the same again, so that to
// follow the ways from each file on its own takes far too long in a large
// project. Files that bring in each other in a circle can use the same, and
// count as one here: a ring. Most rings are one file.
type reachLinks struct {
	ring    []int32   // Of each file.
	files   [][]int32 // Of each ring. What a ring brings in has a lower number.
	brings  [][]int32 // The other rings that a ring brings in.
	near    []fileSet // What the files of a ring bring in, and what is brought in there. Only for rings that others bring in.
	wide    []fileSet // These, and the files with classes that are made from one there.
	scratch [2]fileSet
}

// A fileSet has a bit for each file.
type fileSet []uint64

func (s fileSet) has(at int) bool { return s[at/64]&(1<<(at%64)) != 0 }
func (s fileSet) add(at int)      { s[at/64] |= 1 << (at % 64) }

func (s fileSet) addAll(other fileSet) {
	for i, word := range other {
		s[i] |= word
	}
}

func (s fileSet) len() (count int) {
	for _, word := range s {
		count += bits.OnesCount64(word)
	}
	return count
}

func (s fileSet) each(do func(at int) bool) {
	for i, word := range s {
		for ; word != 0; word &= word - 1 {
			if !do(64*i + bits.TrailingZeros64(word)) {
				return
			}
		}
	}
}

// linkRoom is the memory for these sets. A project that needs more, with some
// ten thousands of files, is followed from each file on its own.
const linkRoom = 96 << 20

// link finds the rings. It gives nil when there is no room or no time for them.
func (r *projectReach) link() *reachLinks {
	if r.linked {
		return r.links
	}
	r.linked = true
	count := len(r.index.files)
	l := &reachLinks{ring: make([]int32, count)}
	// The way of Tarjan to find them, without calling itself.
	type visit struct{ file, next int }
	seen, low, number := make([]int32, count), make([]int32, count), int32(0)
	var way []visit
	var waiting []int32
	for start := range count {
		if seen[start] != 0 || r.index.node(start) != start {
			continue
		}
		way = append(way[:0], visit{file: start})
		for len(way) != 0 {
			top := &way[len(way)-1]
			at := top.file
			if top.next == 0 {
				if number++; number%256 == 0 && !r.more() {
					return nil
				}
				seen[at], low[at] = number, number
				waiting = append(waiting, int32(at))
				l.ring[at] = -1
			}
			if list := r.broughtIn(at); top.next < len(list) {
				other := int(list[top.next])
				top.next++
				if seen[other] == 0 {
					way = append(way, visit{file: other})
				} else if l.ring[other] < 0 { // It waits for its ring.
					low[at] = min(low[at], seen[other])
				}
				continue
			}
			way = way[:len(way)-1]
			if len(way) != 0 {
				before := way[len(way)-1].file
				low[before] = min(low[before], low[at])
			}
			if low[at] != seen[at] {
				continue
			}
			from := len(waiting) - 1
			for waiting[from] != int32(at) {
				from--
			}
			ring := slices.Clone(waiting[from:])
			waiting = waiting[:from]
			for _, one := range ring {
				l.ring[one] = int32(len(l.files))
			}
			l.files = append(l.files, ring)
		}
	}
	l.brings = make([][]int32, len(l.files))
	shared, all := make([]bool, len(l.files)), 0
	for ring, files := range l.files {
		for _, at := range files {
			for _, other := range r.broughtIn(int(at)) {
				if to := l.ring[other]; int(to) != ring {
					l.brings[ring] = append(l.brings[ring], to)
				}
			}
		}
		slices.Sort(l.brings[ring])
		l.brings[ring] = slices.Clip(slices.Compact(l.brings[ring]))
		for _, to := range l.brings[ring] {
			if !shared[to] {
				shared[to] = true
				all++
			}
		}
	}
	size := (count + 63) / 64
	if int64(all)*int64(size)*16 > linkRoom {
		return nil
	}
	l.near, l.wide = make([]fileSet, len(l.files)), make([]fileSet, len(l.files))
	l.scratch = [2]fileSet{make(fileSet, size), make(fileSet, size)}
	for ring := range l.files {
		if shared[ring] {
			set := make(fileSet, size)
			l.fill(set, l.near, ring)
			l.near[ring] = set
		}
	}
	r.links = l
	for ring := range l.files { // Here madeFrom can use the first ones.
		if ring%256 == 0 && !r.more() {
			r.links = nil
			return nil
		}
		if shared[ring] {
			set := make(fileSet, size)
			l.fillWide(set, ring, r.madeFrom)
			l.wide[ring] = set
		}
	}
	return l
}

func (l *reachLinks) fill(set fileSet, of []fileSet, ring int) {
	for _, other := range l.brings[ring] {
		set.addAll(of[other])
	}
	for _, at := range l.files[ring] {
		set.add(int(at))
	}
}

func (l *reachLinks) fillWide(set fileSet, ring int, madeFrom func(at int) []int32) {
	l.fill(set, l.wide, ring)
	next := slices.Clone(l.files[ring])
	for len(next) != 0 {
		at := next[len(next)-1]
		next = next[:len(next)-1]
		for _, other := range madeFrom(int(at)) {
			if !set.has(int(other)) { // What is made from one that is there is there, too.
				set.add(int(other))
				next = append(next, other)
			}
		}
	}
}

// nearOf gives the files that one brings in, and those that are brought in
// there. The set is good until the next one is asked for.
func (l *reachLinks) nearOf(at int) fileSet {
	ring := int(l.ring[at])
	if l.near[ring] != nil {
		return l.near[ring]
	}
	clear(l.scratch[0])
	l.fill(l.scratch[0], l.near, ring)
	return l.scratch[0]
}

func (l *reachLinks) wideOf(at int, madeFrom func(at int) []int32) fileSet {
	ring := int(l.ring[at])
	if l.wide[ring] != nil {
		return l.wide[ring]
	}
	clear(l.scratch[1])
	l.fillWide(l.scratch[1], ring, madeFrom)
	return l.scratch[1]
}
