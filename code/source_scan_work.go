// SPDX-License-Identifier: Apache-2.0

package code

import "context"

// Optional package-local accounting for the public source scan path. Units are
// scanner operations and bytes read or processed per pass. System-call time
// and the Go regexp engine's individual instructions are not measured.
type sourceScanWork struct {
	traversal, fileBytes, buffers, lexer, searches, lines, findings uint

	followed uint // What it took to follow the calls of functions, which comes after the scan of all files.

	regexpLiterals, jsxElements, javaStrings, javaTextBlocks uint
}

type sourceScanWorkKey struct{}

func sourceWork(ctx context.Context) *sourceScanWork {
	work, _ := ctx.Value(sourceScanWorkKey{}).(*sourceScanWork)
	return work
}

// Charge the part of the search window consumed before a match or exhaustion.
func (w *sourceScanWork) search(size int, match []int) {
	if w != nil {
		if match != nil {
			size = match[1]
		}
		w.searches += uint(size)
	}
}

func (w *sourceScanWork) total() uint {
	return w.traversal + w.fileBytes + w.buffers + w.lexer + w.searches + w.lines + w.findings
}
