// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// A relative is the watched program, or one that it started. Its start is part
// of who it is, because a number can be given to another program later.
type relative struct {
	number int
	start  string
}

// familyOf finds a program and all that it started in a list of the running
// programs, with the number, the number of the parent and the start on a line.
func familyOf(number int, list []byte) []relative {
	children, starts := map[int][]int{}, map[int]string{}
	for lines := bufio.NewScanner(bytes.NewReader(list)); lines.Scan(); {
		words := strings.Fields(lines.Text())
		if len(words) < 3 {
			continue
		}
		child, wrong := strconv.Atoi(words[0])
		parent, alsoWrong := strconv.Atoi(words[1])
		if wrong == nil && alsoWrong == nil && child > 1 {
			children[parent] = append(children[parent], child)
			starts[child] = strings.Join(words[2:], " ")
		}
	}
	var out []relative
	reached := map[int]bool{}
	for next := []int{number}; len(next) != 0; next = next[1:] {
		if start := starts[next[0]]; start != "" && !reached[next[0]] {
			reached[next[0]] = true
			out = append(out, relative{next[0], start})
			next = append(next, children[next[0]]...)
		}
	}
	return out
}
