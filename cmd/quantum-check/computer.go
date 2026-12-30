// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/cybrsoldier/quantum-check/computer"
	"github.com/cybrsoldier/quantum-check/engine"
)

const computerUsage = `Usage: quantum-check computer [flags]
See how ready this computer is for the time of quantum computers.

  quantum-check computer
  quantum-check computer --no-start
  quantum-check computer --html report.html

It looks for curl, git, OpenSSL, Python, Node.js, PHP, Ruby, Java, .NET and ssh.
It starts each one with a fixed command that connects only to Quantum Check
itself, and reads what the program offers. It also reads the public keys and the
known servers of SSH, and the settings of OpenSSL and of an SSH server. It asks
nobody on the internet, and it opens no private key.
`

// checkComputer says what the programs on this computer offer.
func checkComputer(ctx context.Context, args []string, stdout, stderr io.Writer, active *activeRun) int {
	flags := flag.NewFlagSet(computer.Mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var output outputConfig
	options := computer.Options{Patience: computer.DefaultPatience}
	flags.StringVar(&output.format, "format", "text", "report format: text or json")
	flags.StringVar(&output.cbomPath, "cbom", "", "save a validated CBOM to a new file")
	flags.BoolVar(&output.failOnRisk, "fail-on-risk", false, "exit 1 when something is at risk")
	output.register(flags)
	// An audit pack is made to be given away, so it has the names only when
	// somebody asks for them.
	flags.Lookup("audit-pack").Usage = "save an audit report with its evidence in this new folder"
	flags.BoolVar(&options.OnlyRead, "no-start", false, "start no program, and only read keys and settings")
	flags.BoolVar(&options.ShowNames, "show-paths", false, "show the names of the files with public keys, and of the known servers")
	registerBudget(flags, stderr, "program-timeout", &options.Patience, true, time.ParseDuration, "time for one program to connect")

	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, computerUsage)
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	switch {
	case err != nil:
		return commandError(stderr, 3, err.Error()+"; use quantum-check computer --help")
	case flags.NArg() != 0:
		return commandError(stderr, 3, "quantum-check computer looks at this computer and takes no folder or name; for a folder, use quantum-check code")
	case output.format != "text" && output.format != "json":
		return commandError(stderr, 3, "choose --format text or --format json")
	}
	if err := output.readDates(); err != nil {
		return commandError(stderr, 3, err.Error())
	}
	if err := freePack(output.auditFolder, output.cbomPath, output.htmlPath, output.picturePath); err != nil {
		return commandError(stderr, 3, err.Error())
	}
	snapshot := engine.NewRun(computer.Mode, computer.Target, version)
	ctx, stop := untilEnded(ctx)
	defer stop()
	options.Started = func(kill func()) { active.watched.Store(&kill) }
	computer.Check(ctx, options, snapshot)
	active.watched.Store(nil)
	stop()
	output.compareDates(snapshot)
	output.compareTasks(snapshot, stderr)
	snapshot.EndedAt = time.Now().UTC()
	return finishSeen(snapshot, &output, stdout, stderr, active)
}
