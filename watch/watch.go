// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	Mode                  = "watch"
	DefaultConnectTimeout = 30 * time.Second
	DefaultStopTimeout    = 5 * time.Second
	DefaultPatience       = 10 * time.Second
)

// A Program is started for this check, with the rights of the person who asked.
type Program struct {
	Command        []string
	Environment    []string
	Input          io.Reader
	Output, Errors io.Writer
	ConnectTimeout time.Duration
	StopTimeout    time.Duration // How long it has to end by itself before it is stopped.
	For            time.Duration // Zero until it ends by itself.
	Proxy          func(*http.Request) (*url.URL, error)
	Started        func(kill func()) // Gets what ends the program at once.
}

// ErrStart is a program that could not be started.
var ErrStart = errors.New("the program could not be started")

const (
	noteFirstMessages = "Only the first message of each side was read, which is never encrypted. Nothing was decrypted, and no content was read or kept."
	noteOtherWays     = "The program was told by the settings of its environment to use a way through this check. It can also open connections in another way, and those over QUIC, as in HTTP/3, never come here. So this is no proof that these are all of its connections."
	noteThisRun       = "This is about the servers that the program asked during this run, and what they answered then."
	noteOtherProxy    = "This computer has the setting of a proxy that this check cannot use, so connections went out without that proxy."
	noteVisitors      = "Each result is what a program offers. Which key exchange it gets also depends on the server that it asks."
	noteSameOffer     = "A program with TLS does not say its name when it connects. Programs that offer the same stand on one line, with the number of visits. To tell two browsers apart, start this check once for each of them."
	noteNothing       = "no connection was seen: the program made none, or it does not follow the proxy settings of its environment"
	noteOlderNode     = "; Node.js follows them from versions 22.21 and 24.5 on, and older ones do not"
)

// Start runs the program and watches its connections until it ends.
func Start(ctx context.Context, program Program, run *engine.Run) error {
	run.Watch = &engine.WatchObservation{Program: ProgramName(program.Command[0]), Connections: []engine.WatchedConnection{}}
	run.Budgets["connect_ms"], run.Budgets["stop_ms"], run.Budgets["for_ms"] = program.ConnectTimeout.Milliseconds(), program.StopTimeout.Milliseconds(), program.For.Milliseconds()
	run.Limitations = append(run.Limitations, noteFirstMessages, noteOtherWays, noteThisRun)
	next := program.Proxy
	if next == nil {
		next = func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	for _, scheme := range []string{"https", "http"} {
		if _, usable := proxyFor(next, scheme, "www.example.com"); !usable {
			run.Limitations = append(run.Limitations, noteOtherProxy)
			break
		}
	}
	var seen record
	way, err := newPass(&seen, program.ConnectTimeout, next)
	if err != nil {
		return err
	}
	defer way.close()

	command := exec.Command(program.Command[0], program.Command[1:]...)
	command.Stdin, command.Stdout, command.Stderr = program.Input, program.Output, program.Errors
	command.Env = throughWay(program.Environment, way.link())
	command.WaitDelay = program.StopTimeout // For what it started and left behind.
	if err := command.Start(); err != nil {
		return ErrStart
	}
	stop := &stopper{process: command.Process}
	if program.Started != nil {
		program.Started(func() { stop.look(); stop.kill() })
	}
	ended := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(ended)
	}()
	run.Watch.Stopped = waitFor(ctx, stop, ended, program.For, program.StopTimeout)
	if code := command.ProcessState.ExitCode(); !run.Watch.Stopped {
		if run.Watch.ExitCode = &code; code < 0 {
			run.Watch.ExitCode, run.Watch.EndedBy = nil, command.ProcessState.String()
		}
	}
	way.close()
	seen.result(run, run.Watch)
	if len(run.Watch.Connections) == 0 {
		run.Skip(run.Watch.Program, nothingSeen(run.Watch.Program))
	}
	return nil
}

// nothingSeen says why there can be no connection in the report.
func nothingSeen(program string) string {
	if strings.EqualFold(program, "node") {
		return noteNothing + noteOlderNode
	}
	return noteNothing
}

// waitFor comes back when the program has ended, and says if it was asked to.
func waitFor(ctx context.Context, program *stopper, ended <-chan struct{}, limit, patience time.Duration) bool {
	var over <-chan time.Time
	if limit > 0 {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		over = timer.C
	}
	steps := []func(){program.ask, program.kill}
	select {
	case <-ended:
		return false
	case <-over:
	case <-ctx.Done():
		// After Ctrl+C the terminal has told the program too, and a second time
		// can make it leave its work undone.
		if errors.Is(context.Cause(ctx), engine.ErrStoppedByUser) {
			steps = slices.Insert(steps, 0, func() {})
		}
	}
	program.look()
	for _, step := range steps {
		step()
		if gone(program, ended, patience) {
			return true
		}
	}
	<-ended
	return true
}

// gone waits for the program and for all that it started.
func gone(program *stopper, ended <-chan struct{}, patience time.Duration) bool {
	over := time.After(patience)
	select {
	case <-ended:
	case <-over:
		return false
	}
	for len(program.left()) != 0 {
		select {
		case <-time.After(50 * time.Millisecond):
		case <-over:
			return false
		}
	}
	return true
}

// ProgramName is the name of a program without its folder.
func ProgramName(command string) string {
	name := plainName(filepath.Base(command))
	if runtime.GOOS == "windows" {
		name = strings.TrimSuffix(name, ".exe")
	}
	return name
}

// throughWay is the environment of the program. These are the names that
// programs read a proxy from. NO_PROXY lists servers to reach without it, and
// Node.js looks at all of them only when it is asked to, and older versions
// than 22.21 and 24.5 never do. ALL_PROXY stays as it
// is, because programs use it also for FTP, which no pass of this kind can do.
func throughWay(environment []string, link string) []string {
	set := []string{
		"HTTPS_PROXY=" + link, "https_proxy=" + link, "HTTP_PROXY=" + link, "http_proxy=" + link,
		"NO_PROXY=", "no_proxy=", "NODE_USE_ENV_PROXY=1",
	}
	out := slices.DeleteFunc(slices.Clone(environment), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.ContainsFunc(set, func(one string) bool {
			known, _, _ := strings.Cut(one, "=")
			return strings.EqualFold(known, name)
		})
	})
	return append(out, set...)
}

// Visitors are the settings of an address that says what its visitors offer.
type Visitors struct {
	Port     int  // Zero for any free one.
	Network  bool // Also for other devices in the network.
	For      time.Duration
	Patience time.Duration // For one visitor.
	Open     func(addresses []string)
	Each     func(engine.WatchedConnection)
}

// Listen waits for visitors until it is stopped.
func Listen(ctx context.Context, settings Visitors, run *engine.Run) error {
	run.Watch = &engine.WatchObservation{Connections: []engine.WatchedConnection{}}
	run.Budgets["answer_ms"], run.Budgets["for_ms"] = settings.Patience.Milliseconds(), settings.For.Milliseconds()
	run.Limitations = append(run.Limitations, noteFirstMessages, noteVisitors, noteSameOffer)
	seen := record{each: settings.Each}
	door, err := openDoor(ctx, &seen, settings)
	if err != nil {
		return err
	}
	settings.Open(door.addresses(settings.Network))
	if settings.For > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, settings.For)
		defer stop()
	}
	<-ctx.Done()
	door.close()
	seen.result(run, run.Watch)
	if len(run.Watch.Connections) == 0 {
		run.Skip("visitors", "no program opened the address")
	}
	return nil
}
