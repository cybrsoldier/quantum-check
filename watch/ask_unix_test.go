// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package watch

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// A program can start another one and end before it. Nothing of that may stay,
// also on a computer without ps, as in many small containers.
func TestAskEndsWhatWasStarted(t *testing.T) {
	note := filepath.Join(t.TempDir(), "number")
	asked := question("offer", PortHere, "leaves another", note)
	t.Setenv("PATH", "")
	answer, err := Ask(context.Background(), asked)
	if err != nil || answer.Offer == nil || answer.ExitCode != 7 {
		t.Fatalf("got %+v and %v", answer, err)
	}
	text, err := os.ReadFile(note)
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.Atoi(string(text))
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if syscall.Kill(number, 0) != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(number, syscall.SIGKILL)
	t.Fatal("the other program still runs")
}
