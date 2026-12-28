// SPDX-License-Identifier: Apache-2.0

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

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/watch"
)

// A known is a program that this check can ask. Its command connects to an
// address of this check and does nothing else.
type known struct {
	name    string
	files   []string // Its names, without .exe.
	command []string // After the program itself.
	guide   string   // For programs in this language.
	silent  string   // Why it can end without a connection.
	more    []string // More of its environment.
}

const (
	here       = "127.0.0.1:" + watch.PortHere
	folderHere = "{folder}" // The place of the empty folder in an environment.
)

const (
	newerProgram = "a newer version that offers X25519MLKEM768 in TLS 1.3"
	newerSSH     = "mlkem768x25519-sha256, which OpenSSH has from version 9.9 on"
)

const (
	silentUsual   = "it made no TLS connection when it was asked, so the part of it for TLS may be missing"
	silentNET     = "it made no TLS connection when it was asked; this check can ask .NET only when its SDK 8 or newer is there"
	silentJava    = "it made no TLS connection when it was asked; this check asks Java through its program keytool"
	silentLate    = "it did not connect in time; give it more with --program-timeout, as in --program-timeout 1m"
	silentLateSSH = "it did not give its settings in time; a line with Match exec in them can be slow; give it more time with --program-timeout"
	silentStart   = "it could not be started"
	silentEnd     = "the check was stopped before it could answer"
	silentFolder  = "no folder for temporary files could be made, so it was not asked"
	silentSSH     = "it did not say which key exchanges it uses"
)

const (
	askPython = `import socket,ssl,sys
ssl.create_default_context().wrap_socket(socket.create_connection(("127.0.0.1",int(sys.argv[1])),5),server_hostname="localhost")`
	askNode = `require("tls").connect({host:"127.0.0.1",port:+process.argv[1],servername:"localhost"},function(){this.end()}).on("error",()=>{})`
	askPHP  = `@stream_socket_client("ssl://127.0.0.1:".$argv[1],$number,$words,5);`
	askRuby = `s=OpenSSL::SSL::SSLSocket.new(TCPSocket.new("127.0.0.1",ARGV[0].to_i)); s.hostname="localhost"; s.connect`
)

// The programs in the order of the report. None of the commands reads a
// password, and the settings that could send one somewhere else are off. curl
// and git do not look at the certificate, because Windows can ask Microsoft
// about one that it does not know.
var knownPrograms = []known{
	{name: "curl", files: []string{"curl"}, silent: silentUsual,
		command: []string{"-q", "--silent", "--insecure", "--noproxy", "*", "--max-time", "10", "https://" + here + "/"}},
	{name: "git", files: []string{"git"}, silent: silentUsual, more: []string{"GIT_TERMINAL_PROMPT=0"},
		// The settings of a person can lead every address somewhere else, as in
		// url.ssh://git@.insteadOf. The longest one wins, and that is this one.
		command: []string{"-c", "url.https://" + here + "/.insteadOf=https://" + here + "/", "-c", "http.proxy=", "-c", "http.sslVerify=false", "-c", "credential.helper=",
			"ls-remote", "https://" + here + "/"}},
	{name: "openssl", files: []string{"openssl"}, silent: silentUsual,
		command: []string{"s_client", "-connect", here, "-servername", "localhost"}},
	{name: "Python", files: []string{"python3", "python"}, silent: silentUsual, guide: "python", command: []string{"-I", "-c", askPython, watch.PortHere}},
	{name: "Node.js", files: []string{"node"}, silent: silentUsual, guide: "node", command: []string{"-e", askNode, watch.PortHere}},
	{name: "PHP", files: []string{"php"}, silent: silentUsual, guide: "php", more: []string{"XDEBUG_MODE=off"}, command: []string{"-r", askPHP, watch.PortHere}},
	{name: "Ruby", files: []string{"ruby"}, silent: silentUsual, guide: "ruby", command: []string{"-rsocket", "-ropenssl", "-e", askRuby, watch.PortHere}},
	{name: "Java", files: []string{"java"}, silent: silentJava, guide: "java", command: []string{"-printcert", "-sslserver", here}},
	{name: ".NET", files: []string{"dotnet"}, silent: silentNET, guide: "csharp",
		command: []string{"package", "search", "quantum-check", "--source", "https://" + here + "/index.json"},
		// The first start of .NET makes a certificate and tells Microsoft, unless
		// these say no.
		more: []string{"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "DOTNET_GENERATE_ASPNET_CERTIFICATE=false",
			"DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=false", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1", "DOTNET_CLI_HOME=" + folderHere,
			"NUGET_PACKAGES=" + folderHere, "NUGET_HTTP_CACHE_PATH=" + folderHere, "NUGET_SCRATCH=" + folderHere, "XDG_DATA_HOME=" + folderHere}},
}

var sshProgram = known{name: "ssh", files: []string{"ssh"}}

// A found is one of them on this computer.
type found struct {
	known
	path  string // Where PATH has it.
	real  string // Without links.
	start string // What to start for it.
	apart bool   // Other programs find it without PATH, through JAVA_HOME.
}

// find looks for a program in the folders of PATH. A folder that depends on
// where somebody stands is left out.
func (m *machine) find(one known) []found {
	var list []found
	folders := filepath.SplitList(m.variable("PATH"))
	inPath := len(folders)
	if home := m.variable("JAVA_HOME"); one.name == "Java" && home != "" {
		folders = append(folders, filepath.Join(home, "bin"))
	}
	for i, folder := range folders {
		if !filepath.IsAbs(folder) {
			continue
		}
		for _, name := range one.files {
			if m.system == "windows" {
				name += ".exe"
			}
			path := filepath.Join(folder, name)
			if !m.canStart(path) {
				continue
			}
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				real = path
			}
			if slices.ContainsFunc(list, func(other found) bool { return other.real == real }) {
				continue
			}
			list = append(list, found{known: one, path: path, real: real, start: path, apart: i >= inPath})
		}
	}
	return list
}

func (m *machine) canStart(path string) bool {
	info, err := os.Stat(path)
	if m.system == "windows" {
		if err != nil && strings.Contains(strings.ToLower(path), `\microsoft\windowsapps\`) { // A program of the Store is a link that only Windows can follow.
			_, err = os.Lstat(path)
			return err == nil
		}
		return err == nil && !info.IsDir()
	}
	return err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0
}

// there gives those that are more than a name.
func (m *machine) there(ctx context.Context, one known) []found {
	var list []found
	for _, each := range m.find(one) {
		if m.notThere(ctx, &each) || slices.ContainsFunc(list, func(other found) bool { return other.real == each.real }) {
			continue
		}
		list = append(list, each)
	}
	return list
}

// notThere finds out about programs that only seem to be there. A Mac has some
// in /usr/bin that open a window and ask to install the real one.
func (m *machine) notThere(ctx context.Context, one *found) bool {
	if m.system == "darwin" && filepath.Dir(one.path) == filepath.Join(m.root, "/usr/bin") {
		switch one.name {
		case "git", "Python":
			_, err := m.output(ctx, "/usr/bin/xcode-select", "-p")
			return err != nil
		case "Java":
			home, err := m.output(ctx, "/usr/libexec/java_home")
			if err != nil {
				return true
			}
			one.real = filepath.Join(strings.TrimSpace(string(home)), "bin", "java")
		}
	}
	if one.name == "Java" {
		tool := "keytool"
		if m.system == "windows" {
			tool += ".exe"
		}
		// Some links lead to one program that stands for all the others, and then
		// the one for keytool is beside this one.
		if one.start = filepath.Join(filepath.Dir(one.path), tool); one.named() {
			one.start = filepath.Join(filepath.Dir(one.real), tool)
		}
	}
	return false
}

// named says if the program behind the links still has its own name, as in
// python3.14. Snap and some version managers link all names to one program.
func (one *found) named() bool {
	name := strings.TrimRight(one.files[len(one.files)-1], "0123456789")
	return strings.HasPrefix(strings.ToLower(filepath.Base(one.real)), name)
}

// place is where the program really is, as far as that says who gives it.
func (one *found) place() string {
	if one.named() {
		return one.real
	}
	return one.path
}

// These say that there is no such program, as a shell does, or as Windows does
// for one that is only an entry of its Store.
func missing(code int) bool { return code == 127 || code == 126 || code == 9009 }

// questionEnvironment is the environment without the settings that would lead a
// program around this check.
func (m *machine) questionEnvironment(folder string, more []string) []string {
	set := []string{"NO_PROXY=*", "no_proxy=*", "TMPDIR=" + folder, "TMP=" + folder, "TEMP=" + folder}
	for _, one := range more {
		set = append(set, strings.ReplaceAll(one, folderHere, folder))
	}
	leave := []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "SSLKEYLOGFILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
		// These load more code, such as one that reports to a service.
		"NODE_OPTIONS", "RUBYOPT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
		"DOTNET_STARTUP_HOOKS", "CORECLR_ENABLE_PROFILING", "COR_ENABLE_PROFILING"}
	for _, entry := range set {
		name, _, _ := strings.Cut(entry, "=")
		leave = append(leave, name)
	}
	out := slices.DeleteFunc(slices.Clone(m.environment), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.ContainsFunc(leave, func(one string) bool { return strings.EqualFold(one, name) })
	})
	return append(out, set...)
}

// programs asks every known program that is there.
func (m *machine) programs(ctx context.Context, options Options, run *engine.Run) {
	var list []found
	for _, one := range knownPrograms {
		list = append(list, m.there(ctx, one)...)
	}
	if len(list) == 0 {
		return
	}
	folder, err := os.MkdirTemp("", "quantum-check-")
	if err != nil {
		for i := range list {
			one := m.describe(&list[i], "tls")
			one.Result, one.Reason = engine.Unknown, silentFolder
			m.add(run, *one, engine.Observation{})
		}
		return
	}
	defer remove(folder)
	m.lock.Lock()
	m.folder = folder
	m.lock.Unlock()

	answers := make([]*engine.ComputerProgram, len(list))
	findings := make([]engine.Observation, len(list))
	room := make(chan struct{}, max(2, runtime.NumCPU()/2))
	var wait sync.WaitGroup
	for i := range list {
		wait.Go(func() {
			room <- struct{}{}
			defer func() { <-room }()
			answers[i], findings[i] = m.question(ctx, &list[i], folder, options)
		})
	}
	wait.Wait()
	first := map[string]bool{}
	for i, one := range answers {
		// python and python3 in one folder are often the same.
		if one == nil || i > 0 && list[i-1].name == list[i].name && filepath.Dir(list[i-1].path) == filepath.Dir(list[i].path) &&
			answers[i-1] != nil && one.OffersNew != nil && slices.Equal(answers[i-1].Offered, one.Offered) && answers[i-1].Result == one.Result {
			continue
		}
		if !list[i].apart {
			name := filepath.Base(list[i].path)
			one.LaterPath, first[name] = first[name], true
		}
		m.add(run, *one, findings[i])
	}
}

// remove tries again for a while, because Windows keeps the files of a program
// for a moment after its end.
func remove(folder string) {
	for range 20 {
		if os.RemoveAll(folder) == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// question asks one program. It gives nothing for one that is not there.
func (m *machine) question(ctx context.Context, one *found, folder string, options Options) (*engine.ComputerProgram, engine.Observation) {
	out := m.describe(one, "tls")
	fail := func(reason string) (*engine.ComputerProgram, engine.Observation) {
		if ctx.Err() != nil {
			reason = engine.InterruptionReason(ctx, silentEnd)
		}
		out.Result, out.Reason = engine.Unknown, reason
		return out, engine.Observation{}
	}
	if ctx.Err() != nil {
		return fail(silentLate)
	}
	// Not where somebody stands, because some languages load files from there.
	own, err := os.MkdirTemp(folder, "")
	if err != nil {
		return fail(silentStart)
	}
	answer, err := m.ask(ctx, watch.Question{Command: append([]string{one.start}, one.command...), Folder: own,
		Environment: m.questionEnvironment(own, one.more), Patience: options.Patience, Started: m.started})
	switch {
	case err != nil && one.name == "Java":
		return fail(silentJava)
	case err != nil:
		return fail(silentStart)
	case answer.Offer != nil:
		return out, fill(out, answer.Offer)
	case answer.Late:
		return fail(silentLate)
	case missing(answer.ExitCode):
		return nil, engine.Observation{}
	}
	return fail(one.silent)
}

func (m *machine) describe(one *found, protocol string) *engine.ComputerProgram {
	return &engine.ComputerProgram{Name: one.name, Path: m.shown(one.path), From: m.from(one), Formula: formula(one.place()), Guide: one.guide, Protocol: protocol}
}

// from says who gives updates for a program.
func (m *machine) from(one *found) string {
	real := one.place()
	path := filepath.ToSlash(strings.TrimPrefix(real, m.root))
	starts := func(folders ...string) bool {
		return slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(path, folder) })
	}
	switch {
	case strings.Contains(path, "/Cellar/"), strings.Contains(path, "/homebrew/"), strings.Contains(path, "/linuxbrew/"):
		return engine.FromHomebrew
	case m.system == "windows":
		windows, real := strings.ReplaceAll(m.variable("SystemRoot"), `\`, "/")+"/", strings.ReplaceAll(real, `\`, "/")
		if windows != "/" && len(real) > len(windows) && strings.EqualFold(real[:len(windows)], windows) {
			return engine.FromSystem
		}
	case starts("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/share/"):
		return engine.FromSystem
	}
	return ""
}

// formula is the name of a program in Homebrew, as in openssl@3.
func formula(real string) string {
	_, rest, found := strings.Cut(filepath.ToSlash(real), "/Cellar/")
	if name, _, more := strings.Cut(rest, "/"); found && more {
		return plain(name)
	}
	return ""
}

func fill(out *engine.ComputerProgram, offer *watch.Offer) engine.Observation {
	finding := offer.Finding
	out.OffersNew, out.Offered, out.Result, out.Reason = &offer.New, offer.Names, finding.Result, finding.Reason
	return finding
}

// add puts a program in the report.
func (m *machine) add(run *engine.Run, one engine.ComputerProgram, finding engine.Observation) {
	run.Computer.Programs = append(run.Computer.Programs, one)
	run.Coverage.Visited++
	run.Coverage.Selected++
	place := one.Name + " · " + one.Path
	if one.OffersNew == nil {
		run.Skip(place, one.Reason)
		return
	}
	run.Coverage.Checked++
	finding.Source, finding.Locator = "program", place
	if finding.Result == engine.AtRisk {
		if finding.ReplaceWith = newerProgram; one.Protocol == "ssh" {
			finding.ReplaceWith = newerSSH
		}
		if !one.LaterPath {
			finding.Fix = one.Guide
		}
	}
	run.Add(finding)
}
