//go:build unix

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func workerScenario(t *testing.T) (string, string, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "worker.pid")
	input := t.TempDir()
	for name, body := range map[string]string{
		"a.js": "// test worker marker: " + marker,
		"b.js": "const crypto = require('node:crypto'); crypto.createHash('sha1');",
	} {
		if err := os.WriteFile(filepath.Join(input, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return executable, input, marker
}

func waitForFixture(t *testing.T, description string, condition func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ticks := time.NewTicker(10 * time.Millisecond)
	defer ticks.Stop()
	for !condition() {
		select {
		case <-ctx.Done():
			t.Fatal(description)
		case <-ticks.C:
		}
	}
}

func workerPID(t *testing.T, marker string) int {
	t.Helper()
	pid := 0
	waitForFixture(t, "fixture worker did not start", func() bool {
		if raw, err := os.ReadFile(marker); err == nil {
			pid, _ = strconv.Atoi(string(raw))
		}
		return pid > 0
	})
	return pid
}

func TestCLIJavaScriptLimitLeavesTimeForNextFile(t *testing.T) {
	executable, input, _ := workerScenario(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	help, err := exec.CommandContext(ctx, executable, testCLIMarker, "code", "--help").Output()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{testCLIMarker, "code", "--format", "json", "--max-findings", strconv.Itoa(testScenarioLimit), "--timeout", "2500ms"}
	// Backport this test without the new flag so the old executable completes
	// with the observed bug instead of only rejecting an unknown option.
	if strings.Contains(string(help), "javascript-file-timeout") {
		args = append(args, "--javascript-file-timeout", "500ms")
	}
	command := exec.CommandContext(ctx, executable, append(args, input)...)
	wire, err := command.Output()
	var exit *exec.ExitError
	var report engine.Run
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || json.Unmarshal(wire, &report) != nil {
		t.Fatalf("expected a partial report, got %v", err)
	}
	if report.Coverage.Checked != 1 || len(report.Observations) != 1 || report.Observations[0].Algorithm != "SHA-1" {
		t.Fatalf("worker timeout prevented the next file from being checked: %+v", report.Coverage)
	}
	for _, gap := range report.Coverage.Skipped {
		if strings.Contains(gap.Reason, "per-file time limit") {
			return
		}
	}
	t.Fatalf("missing per-file timeout gap: %+v", report.Coverage)
}

func TestCLIFirstInterruptReportsUserStop(t *testing.T) {
	executable, input, marker := workerScenario(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, testCLIMarker, "code", "--format", "json", "--max-findings", strconv.Itoa(testScenarioLimit), input)
	var wire strings.Builder
	command.Stdout = &wire
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	workerPID(t, marker)
	if err := command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	err := command.Wait()
	var report engine.Run
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || json.Unmarshal([]byte(wire.String()), &report) != nil {
		t.Fatalf("interrupt did not produce a partial report: %v", err)
	}
	found := false
	for _, gap := range report.Coverage.Skipped {
		found = found || gap.Reason == "stopped by the user"
		if strings.Contains(gap.Reason, "deadline reached") {
			t.Errorf("user interrupt was described as a deadline: %q", gap.Reason)
		}
	}
	if !found {
		t.Fatalf("missing user stop in %+v", report.Coverage)
	}
}

func TestCLISecondInterruptForcesExit(t *testing.T) {
	executable, input, marker := workerScenario(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, testCLIMarker, "code", "--format", "json", "--max-findings", strconv.Itoa(testScenarioLimit), input)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if err := writer.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(make([]byte, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("could not fill an intentionally undrained output pipe: %v", err)
	}
	if err := writer.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.SetNonblock(int(writer.Fd()), false); err != nil {
		t.Fatal(err)
	}
	command.Stdout = writer
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	defer command.Process.Kill()
	pid := workerPID(t, marker)
	if err := command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	waitForFixture(t, "first interrupt did not reap the worker", func() bool {
		return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
	})
	if err := command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 130 {
			t.Fatalf("second interrupt did not force the expected exit: %v", err)
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("second interrupt did not force exit with a blocked report")
	}
}

func TestCLISecondInterruptDiscardsTemporaryCBOM(t *testing.T) {
	const targetVariable = "QUANTUM_TEST_CLI_CBOM_TARGET"
	if target := os.Getenv(targetVariable); target != "" {
		var active activeRun
		ctx, stop := interruptContext(&active)
		defer stop()
		go func() {
			<-ctx.Done()
			fmt.Fprintln(os.Stdout, "canceled")
		}()
		t.Fatal(active.publisher.Save(target, waitingCBOMReader{}))
	}
	output := t.TempDir()
	target := filepath.Join(output, "inventory.json")
	if err := os.WriteFile(target, []byte("prior publication"), 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestCLISecondInterruptDiscardsTemporaryCBOM$")
	command.Env = append(os.Environ(), targetVariable+"="+target)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	replies := bufio.NewScanner(stdout)
	wantReply := func(want string) {
		t.Helper()
		if !replies.Scan() || replies.Text() != want {
			t.Fatalf("expected child state %q, got %q (%v)", want, replies.Text(), replies.Err())
		}
	}
	wantReply("writing")
	temporaries, err := filepath.Glob(filepath.Join(output, ".quantum-check-*.tmp"))
	if err != nil || len(temporaries) != 1 {
		t.Fatalf("expected an active temporary CBOM, got %v (%v)", temporaries, err)
	}
	info, err := os.Stat(temporaries[0])
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("temporary CBOM should be owner-only: %v (%v)", info, err)
	}
	if err := command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	wantReply("canceled")
	if _, err := os.Stat(temporaries[0]); err != nil {
		t.Fatalf("first interrupt removed the temporary CBOM: %v", err)
	}
	if err := command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := command.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 130 {
		t.Fatalf("second interrupt did not exit 130: %v", err)
	}
	if _, err := os.Stat(temporaries[0]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("second interrupt left the temporary CBOM: %v", err)
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != "prior publication" {
		t.Errorf("published CBOM changed: %q (%v)", content, err)
	}
}

type waitingCBOMReader struct{}

func (waitingCBOMReader) Read(content []byte) (int, error) {
	if _, err := fmt.Fprintln(os.Stdout, "writing"); err != nil {
		return 0, err
	}
	return os.Stdin.Read(content)
}

func TestTemporaryCBOMCleanupDoesNotWaitForIO(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		var active activeRun
		active.tryRemoveTemporaryCBOM("unused", func(string) error {
			close(started)
			<-release
			return nil
		}, time.After)
		close(returned)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("temporary CBOM removal was not attempted")
	}
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled temporary CBOM removal blocked forced exit")
	}
}
