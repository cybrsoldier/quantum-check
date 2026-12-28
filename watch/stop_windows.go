// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"os"
	"os/exec"
	"strconv"
)

// A stopper ends the watched program with all that it started. Windows has no
// way to ask another program in the same window to end.
type stopper struct {
	process *os.Process
	group   bool
}

// apart does nothing here. taskkill finds what a program has started, but only
// while the program itself still runs.
func apart(*exec.Cmd) {}

func (s *stopper) look() {}

func (s *stopper) ask() { s.kill() }

func (s *stopper) kill() {
	if exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(s.process.Pid)).Run() != nil {
		_ = s.process.Kill()
	}
}

func (s *stopper) left() []relative { return nil }
