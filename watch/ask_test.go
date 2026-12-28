// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func question(kind string, arguments ...string) Question {
	program := helper(kind, arguments...)
	return Question{Command: program.Command, Environment: program.Environment, Patience: 20 * time.Second}
}

func TestAsk(t *testing.T) {
	for how, want := range map[string]struct {
		result string
		knows  bool
	}{
		"new":          {engine.Ready, true},
		"old":          {engine.AtRisk, false},
		"first silent": {engine.Ready, true}, // The first connection says nothing, and the next one counts.
		"stays":        {engine.Ready, true},
	} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			asked := question("offer", PortHere, how)
			asked.Folder = t.TempDir()
			start := time.Now()
			answer, err := Ask(context.Background(), asked)
			if err != nil || answer.Offer == nil || answer.Late {
				t.Fatalf("got %+v and %v", answer, err)
			}
			if answer.Offer.New != want.knows || answer.Offer.Finding.Result != want.result || !slices.Contains(answer.Offer.Names, "X25519") {
				t.Fatalf("got %+v", answer.Offer)
			}
			if how == "stays" && time.Since(start) > 15*time.Second {
				t.Fatalf("a program that stays was stopped after %v", time.Since(start))
			}
			if how == "new" && answer.ExitCode != 7 {
				t.Fatalf("the program ended with %d", answer.ExitCode)
			}
		})
	}
}

func TestAskWithoutAnAnswer(t *testing.T) {
	if _, err := Ask(context.Background(), Question{Command: []string{"quantum-check-no-such-program"}, Patience: time.Second}); !errors.Is(err, ErrStart) {
		t.Fatalf("got %v", err)
	}
	leaves := question("visit") // It ends with code 9, because it gets no proxy.
	if answer, err := Ask(context.Background(), leaves); err != nil || answer.Offer != nil || answer.Late || answer.ExitCode != 9 {
		t.Fatalf("got %+v and %v", answer, err)
	}
	silent := question("wait")
	silent.Patience = 50 * time.Millisecond
	start := time.Now()
	if answer, err := Ask(context.Background(), silent); err != nil || answer.Offer != nil || !answer.Late {
		t.Fatalf("got %+v and %v", answer, err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if answer, err := Ask(stopped, question("wait")); err != nil || !answer.Late {
		t.Fatalf("got %+v and %v", answer, err)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatalf("two silent programs took %v", time.Since(start))
	}
}

func TestSSHOffer(t *testing.T) {
	if _, err := SSHOffer(nil); err == nil {
		t.Fatal("a program that names nothing got an answer")
	}
	for name, want := range map[string]string{
		"mlkem768x25519-sha256":               engine.Ready,
		"sntrup761x25519-sha512@openssh.com":  engine.Ready,
		"curve25519-sha256":                   engine.AtRisk,
		"something-that-nobody-knows@example": engine.Unknown,
	} {
		offer, err := SSHOffer([]string{name, "diffie-hellman-group14-sha256"}[:1])
		if err != nil || offer.Finding.Result != want || offer.New != (want == engine.Ready) {
			t.Errorf("%s: got %+v and %v", name, offer, err)
		}
	}
	late, err := SSHOffer([]string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256"})
	if err != nil || !late.New || late.Finding.Result != engine.AtRisk || late.Finding.Algorithm != "ECC" {
		t.Errorf("got %+v and %v", late, err)
	}
}
