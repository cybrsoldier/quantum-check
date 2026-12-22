// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
)

// A programWork keeps the check of one program inside the time and the memory
// that it may take. A small file can ask for far more work than its size says.
type programWork struct {
	ctx   context.Context
	room  int64 // Bytes of calls that can still be written down.
	spent int
	ended bool
	full  bool // There was no more room.
}

const programTooMany = "the calls of this program take more room than --max-file-bytes, so some are left out"

func newProgramWork(ctx context.Context, room int64) *programWork {
	return &programWork{ctx: ctx, room: room}
}

// stop counts work and says if the time is over.
func (w *programWork) stop(cost int) bool {
	if w.spent += 1 + cost; w.spent > 1<<14 {
		w.spent = 0
		w.ended = w.ended || w.ctx.Err() != nil
	}
	return w.ended || w.full
}

// The longest call that is written down. No rule knows a longer one.
const longestCall = 4096

func (w *programWork) keeps(text string) bool {
	if text == "" || len(text) > longestCall {
		return false
	}
	if w.room -= int64(len(text)) + 64; w.room < 0 {
		w.full = true
	}
	return !w.full
}

// The most arguments of a call that are written down. No rule looks further.
const mostArguments = 16

var errNames = errors.New("names in the program take too much room")

// namesFit says if count names out of a table stay in a sensible relation to
// the file. Each name is a copy, and a thousand of them can be one long name.
func namesFit(count int, table []byte, file int) bool {
	longest := 0
	for len(table) != 0 {
		end := bytes.IndexByte(table, 0)
		if end < 0 {
			end = len(table)
		}
		longest = max(longest, end)
		table = table[min(len(table), end+1):]
	}
	return int64(count)*int64(longest) <= 32*int64(file)+1<<28
}

func inside(data []byte, from, size uint64) []byte {
	if from > uint64(len(data)) || size > uint64(len(data))-from {
		return nil
	}
	return data[from : from+size]
}

// elfNamesFit looks at the names of the sections before debug/elf copies them.
func elfNamesFit(data []byte) bool {
	if len(data) < 64 {
		return true // It is refused later.
	}
	var order binary.ByteOrder = binary.LittleEndian
	if data[5] == 2 {
		order = binary.BigEndian
	}
	wide := data[4] == 2
	place, size, count, names := uint64(order.Uint32(data[32:])), uint64(order.Uint16(data[46:])), int(order.Uint16(data[48:])), uint64(order.Uint16(data[50:]))
	if wide {
		place, size, count, names = order.Uint64(data[40:]), uint64(order.Uint16(data[58:])), int(order.Uint16(data[60:])), uint64(order.Uint16(data[62:]))
	}
	section := func(index uint64) (kind, flags, from, bytes, link uint64) {
		head := inside(data, place+index*size, 64)
		if head == nil {
			head = make([]byte, 64)
		}
		if wide {
			return uint64(order.Uint32(head[4:])), order.Uint64(head[8:]), order.Uint64(head[24:]), order.Uint64(head[32:]), uint64(order.Uint32(head[40:]))
		}
		return uint64(order.Uint32(head[4:])), uint64(order.Uint32(head[8:])), uint64(order.Uint32(head[16:])), uint64(order.Uint32(head[20:])), uint64(order.Uint32(head[24:]))
	}
	if place != 0 && count == 0 { // The first section has the real numbers.
		_, _, _, many, link := section(0)
		count = int(min(many, 1<<32))
		if names == 0xffff {
			names = link
		}
	}
	_, flags, from, length, _ := section(names)
	return flags&uint64(elf.SHF_COMPRESSED) == 0 && namesFit(count, inside(data, from, length), len(data))
}

// machoNamesFit does the same for the symbols of a program for macOS.
func machoNamesFit(data []byte) bool {
	if len(data) < 32 {
		return true
	}
	at := 28
	if at32(data, 0) == 0xfeedfacf {
		at = 32
	}
	for range at32(data, 16) {
		size := at32(data, at+4)
		if size < 8 {
			break
		}
		if at32(data, at) == 2 && !namesFit(at32(data, at+12), inside(data, uint64(max(0, at32(data, at+16))), uint64(max(0, at32(data, at+20)))), len(data)) {
			return false
		}
		at += size
	}
	return true
}

// firstOfFat gives the first of the programs in a file for several processors.
func firstOfFat(data []byte) []byte {
	if len(data) < 28 || binary.BigEndian.Uint32(data[4:]) == 0 {
		return nil
	}
	return inside(data, uint64(binary.BigEndian.Uint32(data[16:])), uint64(binary.BigEndian.Uint32(data[20:])))
}
