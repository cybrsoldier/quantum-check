// SPDX-License-Identifier: Apache-2.0

package computer

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/watch"
)

// A world is a made-up computer. Its programs are only names, and answer says
// what each one does.
type world struct {
	machine
	t       *testing.T
	folders []string
	answer  func(path string) (watch.Answer, error)
	printed map[string]string // Of short commands. One that is not there fails.

	guard sync.Mutex
	asked []watch.Question
}

func newWorld(t *testing.T, system string) *world {
	if runtime.GOOS == "windows" && system != "windows" {
		t.Skip("a file has no right to start here")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, printed: map[string]string{}}
	w.system, w.root, w.home = system, root, filepath.Join(root, "home", "ann")
	w.ask = func(_ context.Context, question watch.Question) (watch.Answer, error) {
		w.guard.Lock()
		w.asked = append(w.asked, question)
		w.guard.Unlock()
		return w.answer(filepath.ToSlash(strings.TrimPrefix(question.Command[0], root)))
	}
	w.read = func(_ context.Context, question watch.Question) ([]byte, error) {
		line := filepath.ToSlash(strings.ReplaceAll(strings.Join(question.Command, " "), root, ""))
		if strings.HasSuffix(line, "slow/ssh -G 127.0.0.1") {
			return nil, watch.ErrLate
		}
		if text, known := w.printed[line]; known {
			return []byte(text), nil
		}
		return nil, errors.New("not there")
	}
	w.answer = func(string) (watch.Answer, error) { return offers(engine.Ready), nil }
	if err := os.MkdirAll(w.home, 0o755); err != nil {
		t.Fatal(err)
	}
	return w
}

func offers(result string) watch.Answer {
	offer := &watch.Offer{New: result == engine.Ready, Names: []string{"X25519MLKEM768", "X25519"},
		Finding: engine.Observation{Algorithm: "X25519MLKEM768", Purpose: "key_establishment", Kind: "OBSERVED", Confidence: "CONFIRMED", Result: result, Reason: "it offers it"}}
	if result == engine.AtRisk {
		offer.Names, offer.Finding.Algorithm, offer.Finding.Reason = []string{"X25519"}, "X25519", "it does not offer it"
	}
	return watch.Answer{Offer: offer}
}

func (w *world) write(name, text string) string {
	path := filepath.Join(w.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		w.t.Fatal(err)
	}
	return path
}

// program puts a program in a folder of PATH.
func (w *world) program(name string) {
	path := w.write(name, "")
	if folder := filepath.Dir(path); !slices.Contains(w.folders, folder) {
		w.folders = append(w.folders, folder)
	}
}

func (w *world) check(options Options) *engine.Run {
	w.environment = append(w.environment, "PATH="+strings.Join(w.folders, string(os.PathListSeparator)))
	run := engine.NewRun(Mode, Target, "test")
	w.machine.check(context.Background(), options, run)
	return run
}

func summary(run *engine.Run) []string {
	var list []string
	for _, one := range run.Computer.Programs {
		words := one.Name + " " + filepath.ToSlash(one.Path) + " " + one.Result
		if one.From != "" {
			words += " " + one.From
		}
		if one.LaterPath {
			words += " later"
		}
		list = append(list, words)
	}
	return list
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got\n  %s\nand not\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestLinux(t *testing.T) {
	w := newWorld(t, "linux")
	for _, name := range []string{"home/ann/.pyenv/shims/python3", "usr/bin/curl", "usr/bin/python3", "usr/bin/ssh", "opt/java/bin/java", "opt/java/bin/keytool", "usr/bin/node", "usr/bin/ruby", "usr/bin/dotnet"} {
		w.program(name)
	}
	if err := os.Symlink("python3", filepath.Join(w.root, "usr/bin/python")); err != nil {
		t.Fatal(err)
	}
	w.write("usr/bin/php", "")
	if err := os.Chmod(filepath.Join(w.root, "usr/bin/php"), 0o644); err != nil { // It cannot be started.
		t.Fatal(err)
	}
	w.folders = append(w.folders, "relative", "")
	w.environment = []string{"HTTPS_PROXY=http://company", "http_proxy=http://company", "NODE_OPTIONS=--require ./x", "LANG=C"}
	w.printed["/usr/bin/ssh -G 127.0.0.1"] = "user ann\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\nport 22\n"
	w.answer = func(path string) (watch.Answer, error) {
		switch path {
		case "/usr/bin/curl":
			return offers(engine.AtRisk), nil
		case "/usr/bin/node":
			return watch.Answer{Late: true}, nil
		case "/usr/bin/ruby":
			return watch.Answer{ExitCode: 127}, nil
		case "/usr/bin/dotnet":
			return watch.Answer{ExitCode: 1}, nil
		}
		return offers(engine.Ready), nil
	}
	run := w.check(Options{Patience: time.Second})
	expect(t, summary(run),
		"curl /usr/bin/curl at_risk system",
		"Python ~/.pyenv/shims/python3 ready",
		"Python /usr/bin/python3 ready system later",
		"Node.js /usr/bin/node unknown system",
		"Java /opt/java/bin/java ready",
		".NET /usr/bin/dotnet unknown system",
		"ssh /usr/bin/ssh ready system")
	if len(run.Coverage.Skipped) != 2 || run.Coverage.Skipped[0].Reason != silentLate || run.Coverage.Skipped[1].Reason != silentNET || run.Status(false) != 2 {
		t.Fatalf("got %+v", run.Coverage)
	}
	if run.Coverage.Selected != 7 || run.Coverage.Checked != 5 || len(run.Observations) != 5 || run.Observations[0].ReplaceWith != newerProgram {
		t.Fatalf("got %+v and %+v", run.Coverage, run.Observations)
	}
	folders := map[string]bool{}
	for _, question := range w.asked {
		if folders[question.Folder] || question.Folder == "" {
			t.Fatalf("%q got the folder of another program", question.Command)
		}
		folders[question.Folder] = true
		if _, err := os.Stat(question.Folder); err == nil {
			t.Fatalf("%q was left behind", question.Folder)
		}
		joined := strings.Join(question.Environment, "\n")
		if strings.Contains(joined, "company") || strings.Contains(joined, "NODE_OPTIONS") || !strings.Contains(joined, "LANG=C") {
			t.Fatalf("got %q", question.Environment)
		}
		if line := strings.Join(question.Command, " "); strings.Contains(line, "java") && !strings.HasPrefix(line, filepath.Join(w.root, "opt/java/bin/keytool")+" ") {
			t.Fatalf("got %q for Java", line)
		}
		if !strings.Contains(strings.Join(question.Command, " "), watch.PortHere) {
			t.Fatalf("%q does not name the address", question.Command)
		}
	}
}

// A Mac has programs that only ask to install the real ones.
func TestMac(t *testing.T) {
	names := []string{"opt/homebrew/bin/openssl", "usr/bin/git", "usr/bin/python3", "usr/bin/java", "usr/bin/openssl"}
	w := newWorld(t, "darwin")
	for _, name := range names {
		w.program(name)
	}
	expect(t, summary(w.check(Options{})),
		"openssl /opt/homebrew/bin/openssl ready homebrew",
		"openssl /usr/bin/openssl ready system later")

	w = newWorld(t, "darwin")
	for _, name := range append(names, "Library/Java/one/bin/java", "Library/Java/one/bin/keytool") {
		w.program(name)
	}
	w.printed["/usr/bin/xcode-select -p"] = "/Library/Developer\n"
	w.printed["/usr/libexec/java_home"] = filepath.Join(w.root, "Library/Java/one") + "\n"
	expect(t, summary(w.check(Options{})),
		"git /usr/bin/git ready system",
		"openssl /opt/homebrew/bin/openssl ready homebrew",
		"openssl /usr/bin/openssl ready system later",
		"Python /usr/bin/python3 ready system",
		"Java /usr/bin/java ready")
}

func TestWindows(t *testing.T) {
	w := newWorld(t, "windows")
	for _, name := range []string{"Windows/System32/curl.exe", "Users/ann/python.exe", "Git/cmd/git.exe"} {
		w.program(name)
	}
	w.write("Git/cmd/node", "") // Without .exe it cannot be started there.
	w.environment = []string{"systemroot=" + filepath.Join(w.root, "Windows"), "ProgramData=" + filepath.Join(w.root, "ProgramData")}
	w.write("ProgramData/ssh/sshd_config", "Include __PROGRAMDATA__/ssh/more.conf\nKexAlgorithms diffie-hellman-group14-sha1\n")
	w.answer = func(path string) (watch.Answer, error) {
		if strings.HasSuffix(path, "python.exe") {
			return watch.Answer{ExitCode: 9009}, nil // It is only in the Store.
		}
		return offers(engine.AtRisk), nil
	}
	run := w.check(Options{})
	expect(t, summary(run), "curl /Windows/System32/curl.exe at_risk system", "git /Git/cmd/git.exe at_risk")
	if len(run.Computer.Settings) != 1 || run.Observations[len(run.Observations)-1].Source != "server_settings" {
		t.Fatalf("got %+v and %+v", run.Computer, run.Observations)
	}
}

func TestNothingThere(t *testing.T) {
	for _, system := range []string{runtime.GOOS, "windows"} {
		w := newWorld(t, system)
		w.folders = []string{filepath.Join(w.root, "bin")}
		run := w.check(Options{})
		if len(run.Computer.Programs)+len(run.Computer.Keys)+len(run.Observations) != 0 || run.Status(true) != 0 || len(w.asked) != 0 {
			t.Fatalf("got %+v", run)
		}
	}
}

func TestOnlyRead(t *testing.T) {
	w := newWorld(t, "windows")
	w.program("bin/curl.exe")
	w.program("bin/ssh.exe")
	w.read = func(_ context.Context, question watch.Question) ([]byte, error) {
		t.Errorf("%q was started", question.Command)
		return nil, nil
	}
	w.write("home/ann/.ssh/id_new.pub", line("ssh-ed25519", make([]byte, 32)))
	run := w.check(Options{OnlyRead: true})
	if len(w.asked) != 0 || len(run.Computer.Programs) != 0 || !run.Computer.NotStarted || len(run.Computer.Keys) != 1 {
		t.Fatalf("got %+v", run.Computer)
	}
}

// line is a public key as OpenSSH writes it.
func line(kind string, parts ...[]byte) string {
	var blob []byte
	for _, part := range append([][]byte{[]byte(kind)}, parts...) {
		blob = append(binary.BigEndian.AppendUint32(blob, uint32(len(part))), part...)
	}
	return kind + " " + base64.StdEncoding.EncodeToString(blob)
}

func number(bits uint) []byte {
	return append([]byte{0}, new(big.Int).SetBit(big.NewInt(1), int(bits)-1, 1).Bytes()...)
}

func TestKeys(t *testing.T) {
	w := newWorld(t, "windows")
	rsa := func(bits uint) string { return line("ssh-rsa", []byte{1, 0, 1}, number(bits)) }
	w.write("home/ann/.ssh/id_ed25519", "PRIVATE")
	w.write("home/ann/.ssh/id_ed25519.pub", line("ssh-ed25519", make([]byte, 32))+" ann@secret-laptop\n")
	w.write("home/ann/.ssh/old_rsa.pub", rsa(1024))
	w.write("home/ann/.ssh/id_dsa.pub", line("ssh-dss", number(1024), number(160)))
	w.write("home/ann/.ssh/work-cert.pub", line("ssh-rsa-cert-v01@openssh.com", make([]byte, 32), []byte{1, 0, 1}, number(4096)))
	w.write("home/ann/.ssh/id_new.pub", line("ssh-mldsa44-ed25519", make([]byte, 1344)))
	w.write("home/ann/.ssh/alone", "PRIVATE")
	w.write("home/ann/.ssh/config", "Host secret-host")
	w.write("home/ann/.ssh/odd.pub", "this is no key\n\n# nor this\nssh-rsa !!!\n"+line("ssh-future", nil))
	w.write("home/ann/.ssh/authorized_keys", `command="echo ssh-rsa AAAA",no-pty `+line("ecdsa-sha2-nistp384", []byte("nistp384"), make([]byte, 97))+" bob\n")
	w.write("home/ann/.ssh/known_hosts", "secret-server,10.0.0.1 "+line("ssh-ed25519", make([]byte, 32))+"\n"+
		"|1|abc|def "+line("ssh-ed25519", make([]byte, 32))+"\n@revoked secret-old "+rsa(1024)+"\n@cert-authority *.secret "+rsa(3072)+"\n")
	want := []engine.ComputerKeys{
		{Place: engine.KeysOwn, Algorithm: "DSA", Bits: 1024, Count: 1},
		{Place: engine.KeysOwn, Algorithm: "Ed25519", Bits: 256, Count: 1},
		{Place: engine.KeysOwn, Algorithm: "ML-DSA", Parameter: "44", Count: 1},
		{Place: engine.KeysOwn, Count: 1},
		{Place: engine.KeysOwn, Algorithm: "RSA", Bits: 1024, Count: 1},
		{Place: engine.KeysOwn, Algorithm: "RSA", Bits: 4096, Count: 1},
		{Place: engine.KeysAllowed, Algorithm: "ECC", Parameter: "P-384", Bits: 384, Count: 1},
		{Place: engine.KeysServers, Algorithm: "Ed25519", Bits: 256, Count: 2},
		{Place: engine.KeysServers, Algorithm: "RSA", Bits: 3072, Count: 1},
	}
	run := w.check(Options{})
	same := func(a, b engine.ComputerKeys) bool {
		return a.Place == b.Place && a.Algorithm == b.Algorithm && a.Parameter == b.Parameter && a.Bits == b.Bits && a.Count == b.Count
	}
	if !slices.EqualFunc(run.Computer.Keys, want, same) {
		t.Fatalf("got %+v", run.Computer.Keys)
	}
	weak, ends := 0, 0
	for _, item := range run.Observations {
		if slices.Contains(item.Risks, engine.WeakToday) {
			if weak++; item.Reason != reasonWeakKey || item.Fix != "small-keys" {
				t.Errorf("got %+v", item)
			}
		}
		if strings.Contains(item.Locator, ".pub") {
			t.Errorf("the name of a file is in %q", item.Locator)
		}
	}
	for _, note := range run.Limitations {
		if strings.Contains(note, "without its public half beside it: 1.") {
			ends++
		}
	}
	if weak != 2 || ends != 1 || len(run.Observations) != 7 || run.Status(false) != 2 {
		t.Fatalf("got %d weak keys, %d notes and %+v", weak, ends, run.Observations)
	}
	names := []string{"secret-server,10.0.0.1", "a server with a hidden name"}
	if shown := w.check(Options{ShowNames: true}); !slices.Equal(shown.Computer.Keys[7].Names, names) ||
		!slices.ContainsFunc(shown.Observations, func(item engine.Observation) bool { return strings.HasSuffix(item.Locator, " · id_dsa.pub") }) {
		t.Fatalf("got %+v", shown.Computer.Keys)
	}
}

func TestSettings(t *testing.T) {
	w := newWorld(t, "linux")
	w.program("usr/bin/openssl")
	w.program("opt/new/bin/openssl")
	w.printed["/usr/bin/openssl version -d"] = `OPENSSLDIR: "` + filepath.Join(w.root, "etc/ssl") + "\"\n"
	w.printed["/opt/new/bin/openssl version -d"] = `OPENSSLDIR: "` + filepath.Join(w.root, "opt/new") + "\"\n"
	// Each file of OpenSSL has examples with a password.
	w.write("etc/ssl/openssl.cnf", "[default]\nsecret = pass:insta\n-----BEGIN PRIVATE KEY-----\n[tls]\nMinProtocol = TLSv1\nCipherString = DEFAULT\n")
	w.write("opt/new/openssl.cnf", "[pbm]\nsecret = $insta::secret\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\nCurves = DEFAULT\n")
	w.write("etc/ssh/sshd_config", "# KexAlgorithms diffie-hellman-group1-sha1\nInclude /etc/ssh/sshd_config.d/*.conf more.conf # last.conf\nPort 22\n")
	w.write("etc/ssh/sshd_config.d/10-first.conf", "Include /etc/ssh/sshd_config\nMACs hmac-md5\n")
	w.write("etc/ssh/more.conf", "KexAlgorithms diffie-hellman-group14-sha1\n")
	w.write("etc/ssh/last.conf", "KexAlgorithms diffie-hellman-group14-sha1\n")
	run := w.check(Options{})
	expect(t, run.Computer.Settings, "/etc/ssl/openssl.cnf", "/opt/new/openssl.cnf", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-first.conf", "/etc/ssh/more.conf")
	places := map[string]bool{}
	for _, item := range run.Observations {
		if item.Source == "server_settings" {
			places[item.Locator] = true
			if item.Locator == "/etc/ssl/openssl.cnf" && item.Line != 5 {
				t.Errorf("got line %d", item.Line)
			}
		}
	}
	if len(places) != 4 || len(run.Coverage.Skipped) != 0 {
		t.Fatalf("got %v and %+v", places, run.Coverage.Skipped)
	}
}

// These lines keep every version from offering the new key exchange. On Red Hat
// they are in a file that openssl.cnf includes.
func TestSettingsThatTurnItOff(t *testing.T) {
	w := newWorld(t, "linux")
	w.write("etc/pki/tls/openssl.cnf", ".include = /etc/crypto-policies/back-ends/opensslcnf.config\n.include /etc/more\n.include relative.cnf\n.include /etc/pki/tls/openssl.cnf\n")
	w.write("etc/crypto-policies/back-ends/opensslcnf.config", "CipherString = DEFAULT\nGroups = secp256r1:X25519 # as before\n")
	w.write("etc/more/a.cnf", "#Groups = X25519\nMaxProtocol=TLSv1.2\n")
	w.write("etc/more/b.conf", "Curves = P-256\n")
	w.write("etc/more/c.txt", "Curves = P-256\n")
	run := w.check(Options{})
	var got []string
	for _, item := range run.Observations {
		got = append(got, item.Locator+" "+item.Algorithm+" "+item.Reason)
		if item.Line != 2 && item.Algorithm != "ECC" || item.Result != engine.AtRisk || item.ReplaceWith == "" {
			t.Errorf("got %+v", item)
		}
	}
	expect(t, got, "/etc/crypto-policies/back-ends/opensslcnf.config X25519 "+reasonGroups, "/etc/more/a.cnf TLS "+reasonNewest, "/etc/more/b.conf ECC "+reasonGroups)
}

// What only an administrator can read is a note, and a usual system has no
// open question.
func TestUsualSettings(t *testing.T) {
	w := newWorld(t, "linux")
	w.write("etc/ssl/openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=2\n")
	if err := os.Chmod(w.write("etc/ssh/sshd_config", "Port 22\n"), 0); err != nil {
		t.Fatal(err)
	}
	run := w.check(Options{})
	if run.Status(true) != 0 || len(run.Observations) != 0 {
		t.Fatalf("got %+v and %+v", run.Observations, run.Coverage)
	}
	if note := strings.Join(run.Limitations, " "); os.Getuid() != 0 && !strings.Contains(note, "not checked: /etc/ssh/sshd_config.") {
		t.Fatalf("got %q", note)
	}
}

// Two names in one folder, or one that other programs find in another way, are
// not older ones that can wait.
func TestWhichOneComesFirst(t *testing.T) {
	same, name := true, ""
	for _, same = range []bool{true, false} {
		w := newWorld(t, "linux")
		for _, name = range []string{"usr/bin/python3", "usr/bin/python", "bin/java", "bin/keytool", "usr/bin/ssh", "slow/ssh"} {
			w.program(name)
		}
		w.write("jdk/bin/java", "")
		w.write("jdk/bin/keytool", "")
		w.environment = []string{"JAVA_HOME=" + filepath.Join(w.root, "jdk")}
		w.printed["/usr/bin/ssh -G 127.0.0.1"] = "kexalgorithms curve25519-sha256\n"
		w.answer = func(path string) (watch.Answer, error) {
			if path == "/jdk/bin/keytool" || path == "/usr/bin/python" && !same {
				return offers(engine.AtRisk), nil
			}
			return offers(engine.Ready), nil
		}
		want := []string{"Python /usr/bin/python3 ready system", "Python /usr/bin/python at_risk system", "Java /bin/java ready system", "Java /jdk/bin/java at_risk",
			"ssh /usr/bin/ssh at_risk system", "ssh /slow/ssh unknown later"}
		if same {
			want = slices.Delete(want, 1, 2)
		}
		run := w.check(Options{})
		expect(t, summary(run), want...)
		if last := run.Computer.Programs[len(want)-1]; last.Reason != silentLateSSH {
			t.Fatalf("got %+v", last)
		}
	}
}

// Snap and some version managers link every name to one program of their own.
func TestLinksToOneProgram(t *testing.T) {
	w := newWorld(t, "linux")
	w.write("usr/bin/snap", "")
	for _, name := range []string{"java", "keytool", "node"} {
		w.program("snap/bin/" + name)
		path := filepath.Join(w.root, "snap/bin", name)
		if os.Remove(path) != nil || os.Symlink("../../usr/bin/snap", path) != nil {
			t.Fatal("no link")
		}
	}
	w.program("home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.1/bin/openssl")
	run := w.check(Options{})
	expect(t, summary(run), "openssl /home/linuxbrew/.linuxbrew/Cellar/openssl@3/3.5.1/bin/openssl ready homebrew", "Node.js /snap/bin/node ready", "Java /snap/bin/java ready")
	if run.Computer.Programs[0].Formula != "openssl@3" {
		t.Fatalf("got %+v", run.Computer.Programs[0])
	}
	if !slices.ContainsFunc(w.asked, func(one watch.Question) bool {
		return one.Command[0] == filepath.Join(w.root, "snap/bin/keytool")
	}) {
		t.Fatal("Java was asked in another way")
	}
}

func TestNoFolder(t *testing.T) {
	w := newWorld(t, "windows")
	w.program("bin/curl.exe")
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, filepath.Join(w.root, "nothing"))
	}
	run := w.check(Options{})
	expect(t, summary(run), "curl /bin/curl.exe unknown")
	if run.Computer.Programs[0].Reason != silentFolder || run.Status(false) != 2 {
		t.Fatalf("got %+v", run)
	}
}

func TestShown(t *testing.T) {
	home := string(filepath.Separator) + filepath.Join("home", "ann")
	for _, tc := range []struct{ home, path, want string }{
		{home, filepath.Join(home, "bin", "curl"), filepath.Join("~", "bin", "curl")},
		{home, home + "e", home + "e"},
		{string(filepath.Separator), home, home}, // In some containers.
		{"", home, home},
		{home, home + "\x1b[31m", home + "[31m"},
	} {
		if got := (&machine{home: tc.home}).shown(tc.path); got != tc.want {
			t.Errorf("%q in %q: got %q", tc.path, tc.home, got)
		}
	}
}

// The real thing, on the computer of the test. It says nothing about which
// programs are there.
func TestThisComputer(t *testing.T) {
	run := engine.NewRun(Mode, Target, "test")
	Check(context.Background(), Options{OnlyRead: true}, run)
	if run.Computer == nil || run.Computer.System == "" || run.Coverage.Selected < run.Coverage.Checked {
		t.Fatalf("got %+v", run)
	}
}
