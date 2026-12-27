// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// However somebody ends this check, the program and all that it started end
// too, and the report is still there.
func TestWatchIsEnded(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		script string
		send   []os.Signal
		status int
	}{
		"asked to end":       {"sleep 7781 & echo child $!; wait", []os.Signal{syscall.SIGTERM}, 2},
		"the terminal went":  {"sleep 7782 & echo child $!; wait", []os.Signal{syscall.SIGHUP}, 2},
		"Ctrl C":             {"sleep 7783 & echo child $!; wait", []os.Signal{os.Interrupt}, 2},
		"Ctrl C, two times":  {"(trap '' INT; sleep 7784; sleep 7784) & echo child $!; trap '' INT; wait; wait", []os.Signal{os.Interrupt, os.Interrupt}, -1},
		"does not want to":   {"(trap '' INT; sleep 7785; sleep 7785) & echo child $!; trap '' INT; wait; wait", []os.Signal{syscall.SIGTERM}, 2},
		"ended by something": {"echo child $$; kill -9 $$", nil, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			command := exec.Command(self, testCLIMarker, "watch", "--stop-timeout", "1s", "--", "sh", "-c", test.script)
			var output bytes.Buffer
			command.Stdout = &output
			printed, err := command.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			over := time.AfterFunc(30*time.Second, func() { _ = command.Process.Kill() })
			defer over.Stop()
			lines, child := bufio.NewScanner(printed), 0
			for child == 0 && lines.Scan() {
				if number, found := strings.CutPrefix(lines.Text(), "child "); found {
					child, _ = strconv.Atoi(number)
				}
			}
			for i, one := range test.send {
				time.Sleep(time.Duration(i+1) * 200 * time.Millisecond)
				_ = command.Process.Signal(one)
			}
			for lines.Scan() {
			}
			_ = command.Wait()
			if got := command.ProcessState.ExitCode(); child == 0 || test.status >= 0 && (got != test.status || !strings.Contains(output.String(), "No connection of this program was seen.")) {
				t.Fatalf("got %d, child %d, %q", got, child, output.String())
			}
			for deadline := time.Now().Add(5 * time.Second); syscall.Kill(child, 0) == nil; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d still runs", child)
				}
			}
		})
	}
}
