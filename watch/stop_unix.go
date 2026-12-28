// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package watch

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"
)

// A stopper ends the watched program with all that it started. A program that
// is told to end does not always tell the others.
type stopper struct {
	process *os.Process
	group   bool // It has a group of its own, so no list of programs is needed.
	lock    sync.Mutex
	family  []relative
}

// apart gives a program a group of its own, before it starts. Only one that
// needs no terminal can have that.
func apart(command *exec.Cmd) { command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func running() []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "ps", "-A", "-o", "pid=,ppid=,lstart=")
	command.Env = append(os.Environ(), "LC_ALL=C")
	list, _ := command.Output() // Without it, only the program itself is told.
	return list
}

// look notes what runs now, and keeps what it knew before.
func (s *stopper) look() {
	if s.group {
		return
	}
	now := familyOf(s.process.Pid, running())
	s.lock.Lock()
	defer s.lock.Unlock()
	for _, one := range now {
		if !slices.Contains(s.family, one) {
			s.family = append(s.family, one)
		}
	}
}

func (s *stopper) ask() { s.signal(syscall.SIGINT) }

func (s *stopper) kill() { s.signal(syscall.SIGKILL) }

func (s *stopper) signal(what syscall.Signal) {
	if s.group {
		_ = syscall.Kill(-s.process.Pid, what)
		return
	}
	_ = s.process.Signal(what)
	for _, one := range s.left() {
		if one.number != s.process.Pid {
			_ = syscall.Kill(one.number, what)
		}
	}
}

// left are those of the family that still run. One that started another
// program since then can be gone while the other one runs.
func (s *stopper) left() []relative {
	if s.group {
		if syscall.Kill(-s.process.Pid, 0) == nil {
			return []relative{{number: s.process.Pid}}
		}
		return nil
	}
	s.lock.Lock()
	family := slices.Clone(s.family)
	s.lock.Unlock()
	if len(family) < 2 {
		return nil
	}
	list := running()
	return slices.DeleteFunc(family, func(one relative) bool {
		found := familyOf(one.number, list)
		return len(found) == 0 || found[0] != one
	})
}
