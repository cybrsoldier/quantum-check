// SPDX-License-Identifier: Apache-2.0

package code

import (
	"testing"
	"time"
)

// quick fails the test when the work takes too long three times in a row. A
// computer that stops for a moment slows down one try. Slow code is slow in
// every try.
func quick(t *testing.T, work func()) {
	t.Helper()
	const limit = timeFactor * 5 * time.Second
	for range 3 {
		started := time.Now()
		work()
		took := time.Since(started)
		if took <= limit {
			return
		}
		t.Logf("took %s", took)
	}
	t.Errorf("each of three tries took more than %s", limit)
}
