// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
	"github.com/cybrsoldier/quantum-check/watch"
)

const watchUsage = `Usage: quantum-check watch [flags] -- <program> [its arguments]
       quantum-check watch [flags]
Start a program of yours and see which key exchange each of its connections
gets, and who has to change when it is an old one: the program or the server.
Without a program, get an address to open on a phone, in a browser or with an
SSH program, and see what it offers.

  quantum-check watch -- curl https://www.example.com
  quantum-check watch --for 1m -- node server.js
  quantum-check watch --network

Only the first message of each side is read, which is never encrypted. What the
program prints goes to standard error, and the report to standard output.
`

// watchConnections starts a program and says what protects its connections, or
// waits for visitors.
func watchConnections(ctx context.Context, args []string, stdout, stderr io.Writer, active *activeRun) int {
	flags := flag.NewFlagSet(watch.Mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var output outputConfig
	flags.StringVar(&output.format, "format", "text", "report format: text or json")
	flags.StringVar(&output.cbomPath, "cbom", "", "save a validated CBOM to a new file")
	flags.BoolVar(&output.failOnRisk, "fail-on-risk", false, "exit 1 when a connection is at risk")
	output.register(flags)
	program := watch.Program{ConnectTimeout: watch.DefaultConnectTimeout, StopTimeout: watch.DefaultStopTimeout}
	visitors := watch.Visitors{Patience: watch.DefaultPatience}
	flags.DurationVar(&program.For, "for", 0, "stop after this time, as in 30s or 5m; without it, watch until the program ends or you press Ctrl+C")
	registerBudget(flags, stderr, "connect-timeout", &program.ConnectTimeout, true, time.ParseDuration, "time to reach a server for the program")
	registerBudget(flags, stderr, "stop-timeout", &program.StopTimeout, true, time.ParseDuration, "time that the program has to end after it was asked to")
	registerBudget(flags, stderr, "answer-timeout", &visitors.Patience, true, time.ParseDuration, "without a program: time for one visitor of the address")
	flags.IntVar(&visitors.Port, "port", 0, "without a program: the port of the address; 0 takes any free one")
	flags.BoolVar(&visitors.Network, "network", false, "without a program: let other devices in your network open the address too, such as a phone")

	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, watchUsage)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil {
		return commandError(stderr, 3, err.Error()+"; use quantum-check watch --help")
	}
	program.Command = flags.Args()
	alone := len(program.Command) == 0
	switch {
	case output.format != "text" && output.format != "json":
		return commandError(stderr, 3, "choose --format text or --format json")
	case program.For < 0:
		return commandError(stderr, 3, "choose a time above zero for --for, as in 30s or 5m")
	case visitors.Port < 0 || visitors.Port > 65535:
		return commandError(stderr, 3, "choose a --port from 1 to 65535, or 0 for any free one")
	case !alone && (visitors.Network || visitors.Port != 0):
		return commandError(stderr, 3, "--network and --port are for quantum-check watch without a program")
	}
	if err := output.readDates(); err != nil {
		return commandError(stderr, 3, err.Error())
	}
	if err := freePack(output.auditFolder, output.cbomPath, output.htmlPath, output.picturePath); err != nil {
		return commandError(stderr, 3, err.Error())
	}

	ctx, stop := untilEnded(ctx)
	defer stop()
	target := "visitors of an address on this computer"
	if !alone {
		target = watch.ProgramName(program.Command[0])
	}
	snapshot := engine.NewRun(watch.Mode, target, version)
	if alone {
		visitors.For = program.For
		visitors.Open = func(addresses []string) { fmt.Fprint(stderr, visitorWords(addresses, visitors.Network)) }
		visitors.Each = func(seen engine.WatchedConnection) { fmt.Fprintln(stderr, "  "+report.VisitorLine(seen)) }
		err = watch.Listen(ctx, visitors, snapshot)
	} else {
		program.Environment, program.Input, program.Proxy = os.Environ(), os.Stdin, ownProxy()
		program.Output, program.Errors = stderr, stderr
		program.Started = func(kill func()) { active.watched.Store(&kill) }
		err = watch.Start(ctx, program, snapshot)
	}
	active.watched.Store(nil)
	stop()
	switch {
	case errors.Is(err, watch.ErrStart):
		return commandError(stderr, 4, fmt.Sprintf("%q could not be started; check its name, and that you can start it here without quantum-check", program.Command[0]))
	case err != nil && alone:
		return commandError(stderr, 4, "the address could not be opened; choose another --port, or leave it out")
	case err != nil:
		return commandError(stderr, 4, "the way for the connections could not be opened on this computer")
	}
	fmt.Fprintln(stderr) // Between what the program printed and the report.
	output.compareDates(snapshot)
	output.compareTasks(snapshot, stderr)
	snapshot.EndedAt = time.Now().UTC()
	return finishSeen(snapshot, &output, stdout, stderr, active)
}

// untilEnded also ends when somebody ends this check or closes the terminal.
// Without this, a program that it started would go on alone. nohup asks to go on
// after that.
func untilEnded(ctx context.Context) (context.Context, context.CancelFunc) {
	ends := []os.Signal{syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		ends = append(ends, syscall.SIGHUP)
	}
	return signal.NotifyContext(ctx, ends...)
}

func finishSeen(snapshot *engine.Run, output *outputConfig, stdout, stderr io.Writer, active *activeRun) int {
	status := 0
	if output.cbomPath != "" {
		data, err := cbom.Build(snapshot)
		if err == nil {
			err = active.publisher.Save(output.cbomPath, bytes.NewReader(data))
		}
		if err != nil {
			status = commandError(stderr, 4, "could not publish CBOM; choose a new file in a writable directory")
		}
	}
	if err := output.save(snapshot, &active.publisher); err != nil {
		status = commandError(stderr, 4, "could not publish the summary; choose a new file in a writable directory")
	}
	if err := output.saveAuditPack(snapshot, &active.publisher, stderr); err != nil {
		status = commandError(stderr, 4, "could not save the audit pack, and nothing of it was left behind; choose a new folder in a writable directory")
	}
	// The result is printed in every case, because nobody can watch the same
	// run of a program twice.
	if err := report.Write(stdout, snapshot, output.format); err != nil {
		return commandError(stderr, 4, "report write failed")
	}
	if status != 0 {
		return status
	}
	return output.status(snapshot, output.failOnRisk)
}

// ownProxy is the proxy that this computer uses already. Go does not look at
// ALL_PROXY, but many programs do.
func ownProxy() func(*http.Request) (*url.URL, error) {
	for _, names := range [][2]string{{"HTTPS_PROXY", "https_proxy"}, {"HTTP_PROXY", "http_proxy"}} {
		all := os.Getenv("ALL_PROXY")
		if all == "" {
			all = os.Getenv("all_proxy")
		}
		if all != "" && os.Getenv(names[0]) == "" && os.Getenv(names[1]) == "" {
			os.Setenv(names[0], all)
		}
	}
	return http.ProxyFromEnvironment
}

func visitorWords(addresses []string, network bool) string {
	var out strings.Builder
	out.WriteString("Open this address in the program that you want to check:\n")
	for _, address := range addresses {
		fmt.Fprintf(&out, "  https://%s\n", address)
	}
	host, port, _ := strings.Cut(addresses[0], ":")
	fmt.Fprintf(&out, "With an SSH program: ssh -p %s %s\n", port, host)
	if network {
		out.WriteString("The last one works only on this computer, and the others from devices in the same network.\n")
	} else {
		out.WriteString("For a phone or another device, add --network.\n")
	}
	out.WriteString("A warning about the certificate is expected, and there is no need to go on past it.\nPress Ctrl+C when you are done.\n")
	return out.String()
}
