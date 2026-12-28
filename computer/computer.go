// SPDX-License-Identifier: Apache-2.0

// Package computer says how ready one computer is. It starts the known
// programs on it with a fixed command that connects only to an address of this
// check, and reads what they offer. It also reads the public halves of the keys
// for SSH and the settings of OpenSSL and of an SSH server.
package computer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/watch"
)

const (
	Mode   = "computer"
	Target = "this computer"

	// DefaultPatience is the time for one program. A first start can be slow.
	DefaultPatience = 20 * time.Second
)

type Options struct {
	OnlyRead  bool // Start no program.
	ShowNames bool // Of keys and servers.
	Patience  time.Duration

	// Started gets what ends every program at once and removes the folder.
	Started func(kill func())
}

const (
	noteOffers  = "Each result is what a program offers without settings of your own programs. Which key exchange a connection gets also depends on the server."
	noteOthers  = "It looks for curl, git, OpenSSL, Python, Node.js, PHP, Ruby, Java, .NET and ssh in the folders of PATH. Browsers and other programs are not in the list. For those, open the address of quantum-check watch in them."
	notePrivate = "No private key was opened."
	noteAlone   = "The programs that were started connected only to this check, on this computer. Nobody on the internet was asked."
	noteRead    = "No program was started, so this report does not say what the programs on this computer offer."
)

// A machine is the computer to check. The tests make up others.
type machine struct {
	system      string // As Go names it.
	root        string // Where its folders begin. Empty for this one.
	home        string
	environment []string
	ask         func(context.Context, watch.Question) (watch.Answer, error)
	read        func(context.Context, watch.Question) ([]byte, error)
	patience    time.Duration

	lock   sync.Mutex
	kills  []func()
	folder string // For temporary files.
}

// Check looks at this computer.
func Check(ctx context.Context, options Options, run *engine.Run) {
	home, _ := os.UserHomeDir()
	(&machine{system: runtime.GOOS, home: home, environment: os.Environ(), ask: watch.Ask, read: watch.Read}).check(ctx, options, run)
}

func (m *machine) check(ctx context.Context, options Options, run *engine.Run) {
	if options.Patience <= 0 {
		options.Patience = DefaultPatience
	}
	m.patience = options.Patience
	if options.Started != nil {
		options.Started(m.end)
	}
	run.Computer = &engine.ComputerObservation{System: systemName(m.system), NotStarted: options.OnlyRead,
		Programs: []engine.ComputerProgram{}, Keys: []engine.ComputerKeys{}, Settings: []string{}}
	run.Budgets["program_ms"] = options.Patience.Milliseconds()
	run.Limitations = append(run.Limitations, notePrivate)
	var settings []string // The folders of OpenSSL.
	if options.OnlyRead {
		run.Limitations = append(run.Limitations, noteRead)
	} else {
		m.programs(ctx, options, run)
		m.secureShell(ctx, run)
		if len(run.Computer.Programs) != 0 {
			run.Limitations = append(run.Limitations, noteAlone, noteOffers)
		}
		run.Limitations = append(run.Limitations, noteOthers)
		settings = m.settingsOfOpenSSL(ctx)
	}
	m.keys(options, run)
	m.settings(ctx, settings, run)
}

func systemName(system string) string {
	if name := map[string]string{"darwin": "macOS", "linux": "Linux", "windows": "Windows"}[system]; name != "" {
		return name
	}
	return system
}

func (m *machine) variable(name string) string {
	for _, entry := range slices.Backward(m.environment) {
		if known, value, _ := strings.Cut(entry, "="); known == name || m.system == "windows" && strings.EqualFold(known, name) {
			return value
		}
	}
	return ""
}

// shown is a path without the name of the person in it.
func (m *machine) shown(path string) string {
	path = plain(path)
	if m.home != "" && filepath.Dir(m.home) != m.home { // It is / in some containers.
		if rest, err := filepath.Rel(m.home, path); err == nil && filepath.IsLocal(rest) {
			return "~" + string(filepath.Separator) + rest
		}
	}
	if m.root != "" {
		path = strings.TrimPrefix(path, m.root)
	}
	return path
}

// plain leaves out what could change the text around a name in a terminal.
func plain(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, text)
}

// started keeps what ends a program at once.
func (m *machine) started(kill func()) {
	m.lock.Lock()
	defer m.lock.Unlock()
	m.kills = append(m.kills, kill)
}

func (m *machine) end() {
	m.lock.Lock()
	defer m.lock.Unlock()
	for _, kill := range m.kills {
		kill()
	}
	if m.folder != "" {
		remove(m.folder)
	}
}

// output is what a short command prints.
func (m *machine) output(ctx context.Context, command ...string) ([]byte, error) {
	return m.read(ctx, watch.Question{Command: command, Environment: m.environment, Patience: m.patience, Started: m.started})
}
