// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestFamilyOf(t *testing.T) {
	list := []byte("  1 0 Mon Dec 28 01:00:00 2026\n 70 1 Mon Dec 28 01:00:01 2026\n 71 70 Mon Dec 28 01:00:02 2026\nnonsense\n 72 71 Mon Dec 28 01:00:03 2026\n 80 1 Mon Dec 28 01:00:04 2026\n")
	var numbers []int
	for _, one := range familyOf(70, list) {
		numbers = append(numbers, one.number)
	}
	if !slices.Equal(numbers, []int{70, 71, 72}) || len(familyOf(99, list)) != 0 || len(familyOf(70, nil)) != 0 {
		t.Fatalf("got %v", numbers)
	}
}

// What the program started ends with it, also when nobody else tells it.
func TestStopWithAllThatItStarted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no sh")
	}
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("there is no ps")
	}
	for name, script := range map[string]string{
		"ends when it is asked": "sleep 7771 & echo $!; wait",
		"does not listen":       "(trap '' INT; sleep 7772; sleep 7772) & echo $!; wait",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			printed := &strings.Builder{}
			program := Program{Command: []string{"sh", "-c", script}, Output: printed, ConnectTimeout: time.Second, StopTimeout: time.Second, For: 500 * time.Millisecond}
			run := engine.NewRun(Mode, "example", "test")
			if err := Start(context.Background(), program, run); err != nil {
				t.Fatal(err)
			}
			child, err := strconv.Atoi(strings.TrimSpace(printed.String()))
			if err != nil {
				t.Fatal(err)
			}
			list, _ := exec.Command("ps", "-A", "-o", "pid=,ppid=,lstart=").Output()
			for deadline := time.Now().Add(5 * time.Second); len(familyOf(child, list)) != 0; list, _ = exec.Command("ps", "-A", "-o", "pid=,ppid=,lstart=").Output() {
				if time.Now().After(deadline) {
					t.Fatalf("%d still runs", child)
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}

func TestProgramThatBreaksOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no sh")
	}
	run := engine.NewRun(Mode, "example", "test")
	if err := Start(context.Background(), Program{Command: []string{"sh", "-c", "kill -9 $$"}, ConnectTimeout: time.Second, StopTimeout: time.Second}, run); err != nil {
		t.Fatal(err)
	}
	if run.Watch.EndedBy != "signal: killed" || run.Watch.ExitCode != nil || run.Watch.Stopped {
		t.Fatalf("got %+v", run.Watch)
	}
}
