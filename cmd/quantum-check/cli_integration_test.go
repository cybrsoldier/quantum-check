// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/web"
)

func TestConfiguredCleanupTimer(t *testing.T) {
	var active activeRun
	var output, diagnostics bytes.Buffer
	status := run(context.Background(), []string{"code", "--interrupt-cleanup-timeout", "125ms", fixtureSourceRoot(t)}, &output, &diagnostics, "", &active)
	if status != 0 || diagnostics.Len() != 0 {
		t.Fatalf("CLI returned %d with diagnostics %q", status, diagnostics.String())
	}

	synctest.Test(t, func(t *testing.T) {
		removeStarted := make(chan string, 1)
		releaseRemove := make(chan struct{})
		defer close(releaseRemove)
		fired := make(chan time.Time)
		close(fired)
		const temporary = "synthetic-temporary-cbom"
		active.tryRemoveTemporaryCBOM(temporary, func(path string) error {
			removeStarted <- path
			<-releaseRemove
			return nil
		}, func(timeout time.Duration) <-chan time.Time {
			if timeout != 125*time.Millisecond {
				t.Errorf("cleanup timer requested %v, want 125ms", timeout)
			}
			if path := <-removeStarted; path != temporary {
				t.Errorf("removal used %q, want %q", path, temporary)
			}
			return fired
		})
	})
}

func TestWebsiteFallbackAndTrustStore(t *testing.T) {
	const fixtureHost = "www.example.com" // The synthetic TLS profile tests use this hostname.
	for _, tc := range []struct {
		name     string
		consent  bool
		scanErr  error
		expected int
	}{
		{"consent is still required", false, nil, 5},
		{"budget fallback with consent", true, nil, 2},
		{"trust store refusal", true, fmt.Errorf("synthetic detail: %w", web.ErrTrustStore), 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			var calls int
			args := []string{"web", "--timeout", "fixture-invalid-duration", "--format", "json"}
			if tc.consent {
				args = append(args, "--authorized")
			}
			status := runWithWebsiteScanner(context.Background(), append(args, "https://"+fixtureHost+":443/"), &output, &diagnostics, "", nil,
				func(ctx context.Context, host string, deadline time.Duration, run *engine.Run) error {
					calls++
					if host != fixtureHost || deadline != 15*time.Second {
						t.Errorf("scanner received host %q and budget %v", host, deadline)
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Error("scanner context lacked its overall deadline")
					}
					if tc.scanErr == nil {
						run.Skip("fixture", "synthetic partial TLS result")
					}
					return tc.scanErr
				})
			message := diagnostics.String()
			if status != tc.expected || (calls == 1) != tc.consent || calls > 1 ||
				!strings.Contains(message, "using the default 15s") || strings.Contains(message, "fixture-invalid-duration") {
				t.Fatalf("CLI returned %d after %d scanner calls with diagnostics %q", status, calls, message)
			}
			switch {
			case !tc.consent:
				if output.Len() != 0 || !strings.Contains(message, "--authorized") {
					t.Fatalf("missing consent produced output %q and diagnostics %q", output.String(), message)
				}
			case tc.scanErr != nil:
				if output.Len() != 0 || !strings.Contains(message, "use an intact build") || strings.Contains(message, "synthetic detail") {
					t.Fatalf("trust store error produced output %q and diagnostics %q", output.String(), message)
				}
			default:
				var snapshot engine.Run
				if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil {
					t.Fatal(err)
				}
				if snapshot.Budgets["deadline_ms"] != 15000 || len(snapshot.Coverage.Skipped) != 1 {
					t.Fatalf("unexpected effective budgets or coverage: %+v %+v", snapshot.Budgets, snapshot.Coverage)
				}
			}
		})
	}
}
