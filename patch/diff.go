// SPDX-License-Identifier: Apache-2.0

package patch

import (
	"fmt"
	"strings"
)

const around = 3 // Lines before and after a change, as other tools show them.

// Unified gives the changes as a unified diff. Names are as they are in the
// folder that was checked, so git apply and patch -p1 work from there.
func (r *Result) Unified() []byte {
	var text strings.Builder
	for _, file := range r.files {
		end := ""
		if strings.ContainsAny(file.name, " \t") {
			end = "\t" // It says where the name ends.
		}
		fmt.Fprintf(&text, "--- a/%s%s\n+++ b/%s%s\n", file.name, end, file.name, end)
		for at := 0; at < len(file.before); {
			if file.before[at] == file.after[at] {
				at++
				continue
			}
			// Changes that are close to each other come together.
			last := at
			for next := at + 1; next < len(file.before) && next <= last+2*around; next++ {
				if file.before[next] != file.after[next] {
					last = next
				}
			}
			from, to := max(0, at-around), min(len(file.before), last+around+1)
			fmt.Fprintf(&text, "@@ -%d,%d +%d,%d @@\n", from+1, to-from, from+1, to-from)
			for i := from; i < to; {
				if file.before[i] == file.after[i] {
					writeLine(&text, ' ', file.before[i])
					i++
					continue
				}
				start := i
				for i < to && file.before[i] != file.after[i] {
					writeLine(&text, '-', file.before[i])
					i++
				}
				for _, line := range file.after[start:i] {
					writeLine(&text, '+', line)
				}
			}
			at = to
		}
	}
	return []byte(text.String())
}

func writeLine(text *strings.Builder, sign byte, line string) {
	text.WriteByte(sign)
	text.WriteString(line)
	if !strings.HasSuffix(line, "\n") {
		text.WriteString("\n\\ No newline at end of file\n")
	}
}
