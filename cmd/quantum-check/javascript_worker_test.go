// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	testCLIMarker       = "__test-cli"
	testWorkerWaitLimit = 212370
	testScenarioLimit   = 212371
	testWorkerStarts    = "test-worker-starts"
	testParentCanary    = "QUANTUM_TEST_PARENT_CANARY"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case testCLIMarker:
			os.Args = append(os.Args[:1], os.Args[2:]...)
			main()
			return
		case code.JavaScriptWorkerCommand:
			if os.Getenv(testParentCanary) != "" || recordTestWorkerStart() != nil {
				os.Exit(9)
			}
			if len(os.Args) == 4 && os.Args[3] == strconv.Itoa(testScenarioLimit) {
				os.Exit(runWorkerScenario())
			}
			if len(os.Args) == 4 && os.Args[3] == strconv.Itoa(testWorkerWaitLimit) {
				// A benign fixture signals that it has started and waits. This
				// tests supervision without relying on parser performance.
				size, sizeErr := strconv.Atoi(os.Args[2])
				var header [16]byte
				_, frameErr := io.ReadFull(os.Stdin, header[:])
				if sizeErr != nil || size < 0 || frameErr != nil || binary.BigEndian.Uint64(header[:8]) != uint64(size) {
					os.Exit(9)
				}
				path := make([]byte, size)
				if _, err := io.ReadFull(os.Stdin, path); err != nil ||
					os.WriteFile(string(path), []byte(strconv.Itoa(os.Getpid())), 0600) != nil {
					os.Exit(9)
				}
				time.Sleep(time.Minute)
				os.Exit(9)
			}
			main()
			return
		}
	}
	os.Exit(m.Run())
}

// A test process holds the designated benign fixture so real timer and
// interrupt handling can be checked without relying on a parser slowdown.
func runWorkerScenario() int {
	var frame [16]byte
	if _, err := io.ReadFull(os.Stdin, frame[:]); err != nil || binary.BigEndian.Uint64(frame[:8]) > 4096 {
		return 9
	}
	body := make([]byte, int(binary.BigEndian.Uint64(frame[:8])))
	if _, err := io.ReadFull(os.Stdin, body); err != nil {
		return 9
	}
	if path, found := bytes.CutPrefix(body, []byte("// test worker marker: ")); found {
		if err := os.WriteFile(string(path), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			return 9
		}
		time.Sleep(time.Minute)
		return 9
	}
	input := io.MultiReader(bytes.NewReader(frame[:]), bytes.NewReader(body), os.Stdin)
	if code.ServeJavaScriptWorker(os.Args[2:], input, os.Stdout) != nil {
		return 9
	}
	return 0
}

func recordTestWorkerStart() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(filepath.Dir(executable), testWorkerStarts), os.O_WRONLY|os.O_APPEND, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString("1")
	return errors.Join(writeErr, file.Close())
}

func TestCLIReusesJavaScriptWorkers(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fixtureCLI := filepath.Join(dir, filepath.Base(executable))
	if err := os.WriteFile(fixtureCLI, contents, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, testWorkerStarts)
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	const statement = "import { generateKeyPairSync } from 'node:crypto';\n"
	names := []string{"first.js", "second.mjs", "third.cjs", "fourth.js"}
	for i := range 20 {
		names = append(names, fmt.Sprintf("more%d.js", i))
	}
	for _, name := range names {
		body := statement + "generateKeyPairSync('rsa', {modulusLength: 3072});\n"
		if name == "first.js" {
			body = statement + "generateKeyPairSync('ec', {namedCurve: 'prime256v1'});\n"
		}
		if err := os.WriteFile(filepath.Join(source, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, fixtureCLI, testCLIMarker, "code", "--format", "json", source)
	output, err := command.Output()
	var report engine.Run
	if err != nil || json.Unmarshal(output, &report) != nil || report.Coverage.Checked != len(names) || len(report.Observations) != len(names) {
		t.Fatalf("fixture scan did not retain the expected evidence: %v %+v", err, report.Coverage)
	}
	counts := map[string]int{}
	for _, observation := range report.Observations {
		counts[observation.Algorithm]++
		if observation.Line != 2 || (observation.Algorithm == "RSA" && observation.Bits != 3072) ||
			(observation.Algorithm == "ECC" && observation.Parameter != "P-256") {
			t.Fatalf("worker reuse changed static evidence: %+v", observation)
		}
	}
	if counts["RSA"] != len(names)-1 || counts["ECC"] != 1 {
		t.Fatalf("worker reuse lost key evidence: %+v", counts)
	}
	starts, err := os.ReadFile(marker)
	if err != nil || len(starts) == 0 || len(starts) > mostJavaScriptWorkers {
		t.Fatalf("worker process starts = %d, want at most %d: %v", len(starts), mostJavaScriptWorkers, err)
	}
}

func TestCLISupervisesJavaScriptWhilePreservingEvidence(t *testing.T) {
	t.Setenv(testParentCanary, "synthetic-parent-only")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	const ordinaryLines = 23000
	text := strings.Repeat("recordFixtureValue(42);\n", ordinaryLines) +
		"import { generateKeyPairSync as makeFixtureKey } from 'node:crypto';\nmakeFixtureKey('rsa', {modulusLength: 3072});\n"
	if err := os.WriteFile(filepath.Join(folder, "input.js"), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, timeout string
		status        int
	}{
		{"complete", "5s", 0},
		{"small budget", "5ms", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, testCLIMarker, "code", "--format", "json", "--timeout", tc.timeout, folder)
			stdout, err := command.Output()
			status := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				status = exit.ExitCode()
			}
			var run engine.Run
			if ctx.Err() != nil || status != tc.status || json.Unmarshal(stdout, &run) != nil {
				t.Fatalf("got incomplete CLI receipt, status %d: %v", status, err)
			}
			if tc.status == 0 {
				if len(run.Observations) != 1 ||
					run.Observations[0].Algorithm != "RSA" || run.Observations[0].Bits != 3072 ||
					run.Observations[0].Line != ordinaryLines+2 {
					t.Fatalf("wrong supervised parser evidence: %+v", run.Observations)
				}
				return
			}
			for _, gap := range run.Coverage.Skipped {
				if strings.Contains(gap.Reason, "deadline") {
					return
				}
			}
			t.Fatalf("the CLI omitted the deadline coverage gap: %+v", run.Coverage)
		})
	}
}

func TestSupervisedParserReapsCanceledWorker(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "worker.pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan string, 1)
	go func() {
		worker := code.NewJavaScriptWorker(ctx, executable, int64(len(path)), testWorkerWaitLimit)
		_, _, gap := worker.Parse(ctx, []byte(path), testWorkerWaitLimit)
		worker.Close()
		done <- gap
	}()
	var pid int
	started := time.NewTimer(5 * time.Second)
	defer started.Stop()
	ticks := time.NewTicker(10 * time.Millisecond)
	defer ticks.Stop()
	for pid == 0 {
		select {
		case gap := <-done:
			t.Fatalf("fixture worker stopped early: %s", gap)
		case <-started.C:
			t.Fatal("fixture worker did not start")
		case <-ticks.C:
			if data, err := os.ReadFile(path); err == nil {
				pid, _ = strconv.Atoi(string(data))
			}
		}
	}
	cancel()
	select {
	case gap := <-done:
		if !strings.Contains(gap, "deadline") {
			t.Fatalf("missing worker cancellation reason: %s", gap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled parser did not return")
	}
	if runtime.GOOS != "windows" {
		process, err := os.FindProcess(pid)
		if err == nil {
			defer process.Release()
			if err := process.Signal(syscall.Signal(0)); !errors.Is(err, os.ErrProcessDone) {
				t.Fatalf("worker PID %d survived cancellation: %v", pid, err)
			}
		}
	}
}
