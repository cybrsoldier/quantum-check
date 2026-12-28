// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// However somebody ends this check, nothing that it started stays, and no
// folder either.
func TestComputerIsEnded(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, send := range map[string][]os.Signal{
		"asked to end":      {syscall.SIGTERM},
		"the terminal went": {syscall.SIGHUP},
		"Ctrl C":            {os.Interrupt},
		"Ctrl C, two times": {os.Interrupt, os.Interrupt},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			temporary, note := filepath.Join(folder, "temporary"), filepath.Join(folder, "note")
			if err := os.Mkdir(temporary, 0o700); err != nil {
				t.Fatal(err)
			}
			script := "#!/bin/sh\ntrap '' INT\n(trap '' INT; sleep 7791; sleep 7791) &\necho $! > " + note + ".new\nmv " + note + ".new " + note + "\nwait\nwait\n"
			if err := os.WriteFile(filepath.Join(folder, "curl"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			command := exec.Command(self, testCLIMarker, "computer", "--allow-unknown")
			command.Env = append(os.Environ(), "PATH="+folder+":/bin:/usr/bin", "HOME="+folder, "TMPDIR="+temporary, "JAVA_HOME=")
			var output bytes.Buffer
			command.Stdout, command.Stderr = &output, &output
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			over := time.AfterFunc(60*time.Second, func() { _ = command.Process.Kill() })
			defer over.Stop()
			child := 0
			for deadline := time.Now().Add(20 * time.Second); child == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				if text, err := os.ReadFile(note); err == nil {
					child, _ = strconv.Atoi(strings.TrimSpace(string(text)))
				}
			}
			for _, one := range send {
				time.Sleep(200 * time.Millisecond)
				_ = command.Process.Signal(one)
			}
			_ = command.Wait()
			if child == 0 {
				t.Fatalf("the program was not started: %q", output.String())
			}
			for deadline := time.Now().Add(5 * time.Second); syscall.Kill(child, 0) == nil; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					_ = syscall.Kill(child, syscall.SIGKILL)
					t.Fatalf("%d still runs", child)
				}
			}
			if left, err := os.ReadDir(temporary); err != nil || len(left) != 0 {
				t.Fatalf("left behind: %v, %v", left, err)
			}
			if len(send) == 1 && !strings.Contains(output.String(), " checked program") {
				t.Fatalf("no report: %q", output.String())
			}
		})
	}
}
