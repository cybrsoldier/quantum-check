// SPDX-License-Identifier: Apache-2.0

package code

import (
	"container/heap"
	"context"
)

// An openingFile is one that is read. That can happen before its turn, while
// the program looks at another file.
type openingFile struct {
	content  []byte
	file     *projectFile
	plain    bool
	failed   any           // What went wrong in this program.
	finished chan struct{} // Nil for a file that is read when it is needed.
}

// turnOf opens a file whose turn it is, as all files that can call something
// have theirs. That says nothing about how soon it is needed again. It stays
// open until the next one has its turn.
func (f *callFollower) turnOf(at int) *projectFile {
	f.turn = at
	return f.visit(at)
}

func (f *callFollower) visit(at int) *projectFile {
	if file, known := f.open[at]; known {
		return file
	}
	opening := f.ahead[at]
	if opening != nil {
		delete(f.ahead, at)
		<-opening.finished
		if opening.failed != nil {
			panic(opening.failed)
		}
	} else if opening = f.opening(at); opening != nil {
		opening.read(f.s.ctx, f.s.project, f.s.project.files[at])
	} else {
		return nil
	}
	info, file := &f.s.project.files[at], opening.file
	info.plain = opening.plain      // It may be opened again.
	if file != nil && file.broken { // Half written, so that its calls are not known.
		f.open[at] = nil
		return nil
	}
	if file != nil {
		file.at, file.content, file.elsewhere, file.ctx = at, opening.content, f.elsewhere, f.s.ctx
	}
	f.open[at], f.seen[at] = file, true
	f.held += info.weight()
	pinned := false
	for f.held > f.memory && f.order.Len() != 0 {
		first := f.order.next()
		if first == f.turn {
			pinned = true
			continue
		}
		f.held -= f.s.project.files[first].weight()
		delete(f.open, first)
	}
	if pinned {
		f.order.add(f.turn)
	}
	f.order.add(at)
	return file
}

// opening gets the bytes of a file. It is nil when there is no room or no time
// for it.
func (f *callFollower) opening(at int) *openingFile {
	info := &f.s.project.files[at]
	if f.s.ctx.Err() != nil {
		return nil
	}
	if f.tooLarge(at) {
		f.large++
		f.open[at] = nil
		return nil
	}
	left := f.s.options.MaxTotalBytes - f.s.readBytes
	if left <= 0 {
		f.left = true
		return nil
	}
	content, gap := f.s.readFile(info.name, min(f.s.options.MaxFileBytes, left), false, false)
	if gap != "" {
		f.left = true
		f.open[at] = nil
		return nil
	}
	return &openingFile{content: withoutMark(content, info.language), plain: info.plain}
}

func (f *callFollower) tooLarge(at int) bool {
	return int64(f.s.project.files[at].size) > f.s.options.MaxFileBytes/followedPart
}

// read finds what is in the file. It changes nothing else, as many can be read
// at the same time.
func (o *openingFile) read(ctx context.Context, project *projectIndex, info indexedFile) {
	values := o.content
	if !o.plain {
		values = valuesIn(ctx, o.content, sourceLanguage(info.name))
		o.plain = sameText(o.content, values)
	}
	o.file = readProjectFile(ctx, info.name, info.language, values, func(place string) string { return project.goPack(info.name, place) })
}

// readAhead begins with the files that come next. How many does not depend on
// the computer, so that the result is the same on each.
func (f *callFollower) readAhead(next []int) {
	if f.s.work != nil { // A measured scan counts every step in one place.
		return
	}
	held := 0
	for i, at := range next {
		if i == mostAhead || held > f.memory/aheadPart {
			return
		}
		held += f.s.project.files[at].weight()
		if _, known := f.open[at]; known || f.ahead[at] != nil || f.tooLarge(at) {
			continue
		}
		opening := f.opening(at)
		if opening == nil {
			continue
		}
		opening.finished = make(chan struct{})
		f.ahead[at] = opening
		ctx, info := context.WithValue(f.s.ctx, lastMaskKey{}, &lastMask{}), f.s.project.files[at]
		go func() {
			defer close(opening.finished)
			defer func() { opening.failed = recover() }()
			opening.read(ctx, f.s.project, info)
		}()
	}
}

// stopAhead waits for the files that nobody needs any more.
func (f *callFollower) stopAhead() {
	for _, opening := range f.ahead {
		<-opening.finished
	}
}

const (
	mostAhead = 16 // Files that are read at the same time.
	aheadPart = 4  // Of the memory for open files, this part is for them.
)

// An openOrder says which open file is closed next, when there is no more room
// for all of them: the one that others asked for the least, and of those the
// last one that was opened. Files are visited in the same order in each step,
// so that the first ones are needed first again.
type openOrder struct {
	files []openFile
	times map[int]int // How often others asked for a file, also while it was closed.
	least int         // The worth of the last one that was closed. Later ones begin there, so that nothing stays open for what it was once.
	count int
}

type openFile struct{ at, times, worth, opened int }

func (o *openOrder) asked(at int) { o.times[at]++ }

func (o *openOrder) add(at int) {
	o.count++
	heap.Push(o, openFile{at, o.times[at], o.least + o.times[at], o.count})
}

func (o *openOrder) next() int {
	for {
		first := &o.files[0]
		if times := o.times[first.at]; times != first.times { // It was asked for since.
			first.times, first.worth = times, max(first.worth, o.least+times)
			heap.Fix(o, 0)
			continue
		}
		o.least = first.worth
		return heap.Pop(o).(openFile).at
	}
}

func (o *openOrder) Len() int { return len(o.files) }

func (o *openOrder) Less(i, j int) bool {
	a, b := &o.files[i], &o.files[j]
	return a.worth < b.worth || a.worth == b.worth && a.opened > b.opened
}

func (o *openOrder) Swap(i, j int) { o.files[i], o.files[j] = o.files[j], o.files[i] }
func (o *openOrder) Push(file any) { o.files = append(o.files, file.(openFile)) }

func (o *openOrder) Pop() any {
	last := o.files[len(o.files)-1]
	o.files = o.files[:len(o.files)-1]
	return last
}
