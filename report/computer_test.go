// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func computerRun(system string, programs ...engine.ComputerProgram) *engine.Run {
	run := engine.NewRun(computerMode, "this computer", "test")
	run.Computer = &engine.ComputerObservation{System: system, Programs: programs}
	for _, one := range programs {
		place := one.Name + " · " + one.Path
		if one.OffersNew == nil {
			run.Skip(place, one.Reason)
			continue
		}
		run.Add(engine.Observation{Source: "program", Purpose: "key_establishment", Algorithm: "X25519", Locator: place, Result: one.Result, Reason: one.Reason})
	}
	return run
}

func computerProgram(name, path, from, result string) engine.ComputerProgram {
	knows := result == engine.Ready
	one := engine.ComputerProgram{Name: name, Path: path, From: from, Protocol: "tls", OffersNew: &knows, Offered: []string{"X25519"}, Result: result, Reason: "it is " + result}
	if result == engine.Unknown {
		one.OffersNew, one.Offered = nil, nil
	}
	return one
}

func TestComputerSteps(t *testing.T) {
	old := func(name, from string) engine.ComputerProgram {
		return computerProgram(name, "/"+name, from, engine.AtRisk)
	}
	later, brewed := old("openssl", engine.FromSystem), old("Node.js", engine.FromHomebrew)
	later.LaterPath, brewed.Formula = true, "node@20"
	knows := true
	ssh := func(names ...string) engine.ComputerProgram {
		one := old("ssh", engine.FromSystem)
		one.Protocol, one.Offered = "ssh", names
		if slices.ContainsFunc(names, newForSSH) {
			one.OffersNew = &knows
		}
		return one
	}
	late := ssh("ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com")
	jammy := ssh("curve25519-sha256", "ecdh-sha2-nistp256", "sntrup761x25519-sha512@openssh.com") // OpenSSH 8.9 stops at a name that it does not know.
	setting := func(place string) *engine.Run {
		run := computerRun("Linux", old("curl", engine.FromSystem))
		run.Add(engine.Observation{Source: "server_settings", Algorithm: "ECC", Locator: place, Line: 7, Purpose: "key_establishment", Result: engine.AtRisk, Reason: "this list leaves out the new key exchange", ReplaceWith: "no list"})
		return run
	}
	weak := computerRun("Linux")
	weak.Add(engine.Observation{Source: "ssh_key", Algorithm: "RSA", Bits: 1024, Locator: "own key 1", Purpose: "signature", Result: engine.AtRisk})
	for name, tc := range map[string]struct {
		run  *engine.Run
		want []string
		not  []string
	}{
		"Mac": {computerRun("macOS", old("curl", engine.FromSystem), old("Python", engine.FromHomebrew), old(".NET", engine.FromHomebrew), late),
			[]string{"KexAlgorithms ^mlkem768x25519-sha256", "brew upgrade python", "for curl.", "Homebrew", "from version 10 on", "Run this check again"}, []string{"dotnet", "can wait"}},
		"Linux":     {computerRun("Linux", old("curl", engine.FromSystem), old(".NET", "")), []string{"curl and .NET", "OpenSSL 3.5"}, []string{"Homebrew", "On a Mac", "the place where you got"}},
		"Windows":   {computerRun("Windows", old("curl", engine.FromSystem), old("git", "")), []string{"for curl.", "24H2", "you got these: git."}, []string{"Homebrew"}},
		"FreeBSD":   {computerRun("freebsd", old("curl", engine.FromSystem)), []string{"come first in PATH"}, []string{"Homebrew"}},
		"later one": {computerRun("Linux", later), []string{"can wait."}, []string{"Install the updates"}},
		"old ssh":   {computerRun("Linux", jammy), []string{"KexAlgorithms ^sntrup761x25519-sha512@openssh.com"}, []string{"^mlkem"}},
		"two ssh":   {computerRun("Linux", late, jammy), []string{"KexAlgorithms ^sntrup761x25519-sha512@openssh.com"}, []string{"^mlkem"}},
		"apart":     {computerRun("Linux", late, ssh("curve25519-sha256")), []string{"Update the older one", "from version 9.9 on"}, []string{"KexAlgorithms", "OpenSSL"}},
		"Java":      {computerRun("Windows", old("Java", engine.FromSystem), ssh("curve25519-sha256")), []string{"JDK 27", "OpenSSH knows"}, []string{"24H2", "came with it"}},
		"formula":   {computerRun("macOS", brewed), []string{"brew upgrade node@20"}, nil},
		"setting":   {setting("/etc/ssl/openssl.cnf"), []string{"Look at /etc/ssl/openssl.cnf:7."}, []string{"policy", "weak today"}},
		"Red Hat":   {setting("/etc/crypto-policies/back-ends/opensslcnf.config"), []string{"crypto policy of the system. quantum-check fix python"}, nil},
		"weak key":  {weak, []string{"weak today first", "--show-paths"}, nil},
		"all ready": {computerRun("Linux", computerProgram("curl", "/curl", "", engine.Ready)), nil, []string{"Run this check again"}},
	} {
		steps := ""
		for _, one := range computerSteps(tc.run, true) {
			steps += one.words() + "\n"
		}
		for _, words := range tc.want {
			if !strings.Contains(steps, words) {
				t.Errorf("%s: no %q in %q", name, words, steps)
			}
		}
		for _, words := range tc.not {
			if strings.Contains(steps, words) {
				t.Errorf("%s: %q in %q", name, words, steps)
			}
		}
	}
}

func TestComputerReport(t *testing.T) {
	ssh := computerProgram("ssh", "/usr/bin/ssh", engine.FromSystem, engine.AtRisk)
	knows := true
	ssh.Protocol, ssh.OffersNew, ssh.Offered = "ssh", &knows, []string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256", "curve25519-sha256", "one-more"}
	run := computerRun("macOS", computerProgram("curl", "/usr/bin/curl", engine.FromSystem, engine.AtRisk),
		computerProgram("Node.js", "/opt/node", "", engine.Ready), computerProgram("Ruby", "/opt/ruby", "", engine.Unknown), ssh)
	run.Computer.Keys = []engine.ComputerKeys{{Place: engine.KeysOwn, Algorithm: "Ed25519", Bits: 256, Count: 3, Names: []string{"one.pub"}}, {Place: engine.KeysOwn, Count: 1},
		{Place: engine.KeysServers, Algorithm: "ECC", Parameter: "P-256", Bits: 256, Count: 2}}
	run.Computer.Settings = []string{"/etc/ssl/openssl.cnf"}
	run.Skip("/etc/ssh/sshd_config", "it could not be read")
	run.Add(engine.Observation{Source: "ssh_key", Algorithm: "RSA", Bits: 1024, Locator: "own key 4", Purpose: "signature", Result: engine.AtRisk, Reason: "it is small"})
	run.Add(engine.Observation{Source: "server_settings", Algorithm: "legacy TLS", ProtocolVersion: "1.0", Locator: "/etc/ssl/openssl.cnf", Line: 5, Purpose: "protocol_configuration", Result: engine.AtRisk, Reason: "it is allowed"})
	var out bytes.Buffer
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, words := range []string{"1 of 4 checked programs is ready", " selected programs and files with settings or keys · ", "programs · ready\n  Node.js · /opt/node\n", "programs · at risk from quantum\n  curl · /usr/bin/curl\n    It is at_risk\n    It offers: X25519",
		"It offers: ecdh-sha2-nistp256, mlkem768x25519-sha256, and 2 more", "programs · unknown\n  Ruby", "own keys: 3 with Ed25519 · 1 with a kind that this version does not know\n    one.pub", "known servers: 2 with ECC P-256",
		"weak today · own key 4 · RSA, 1024 bits", "Read: /etc/ssl/openssl.cnf\n  /etc/ssl/openssl.cnf:5", "not checked\n  /etc/ssh/sshd_config · it could not be read\n\n", "1. Change what is weak today first"} {
		if !strings.Contains(text, words) {
			t.Errorf("no %q in\n%s", words, text)
		}
	}
	if strings.Contains(text, "Official questions") || strings.Count(text, "/opt/ruby") != 1 {
		t.Errorf("got\n%s", text)
	}
	page, err := HTML(run, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, words := range []string{"Cryptography of this computer", `aria-label="4 programs: 2 to change now, 1 without an answer, 1 ready"`, "programs and files with settings or keys were checked", "It starts the programs that it knows", "Weak today",
		"Change this first: 2 keys or settings are weak today.", "<li>ssh<span>One line in its settings</span></li>", `<code class="line">KexAlgorithms ^mlkem768x25519-sha256</code>`, "1 file was read. What they say", "SSH, known servers"} {
		if !strings.Contains(string(page), words) {
			t.Errorf("no %q in the page", words)
		}
	}
	pack, err := Audit(run, true, "", nil)
	if err != nil || !strings.Contains(string(pack), "It starts the programs that it knows") || strings.Contains(string(pack), "this server") || strings.Contains(string(pack), "this code") {
		t.Errorf("the audit report is wrong: %v", err)
	}
	for _, one := range []struct {
		change func()
		want   string
	}{
		{func() { run.Computer.Programs = run.Computer.Programs[:1] }, "0 of 1 checked program are"},
		{func() { run.Computer.Programs = nil }, "None of the programs"},
		{func() { run.Computer.NotStarted = true }, "No program was started"},
		{func() { run.Computer = nil }, "could not be checked"},
	} {
		if one.change(); !strings.Contains(computerHeadline(run), one.want) {
			t.Errorf("got %q and not %q", computerHeadline(run), one.want)
		}
	}
}

// Each program is one box, and the numbers of the parts add up to the one of
// the headline, on the page, in the audit report and in the picture.
func TestComputerPage(t *testing.T) {
	later, brewed := computerProgram("Python", "/usr/bin/python3", engine.FromSystem, engine.AtRisk), computerProgram("Ruby", "/opt/ruby", engine.FromHomebrew, engine.AtRisk)
	later.LaterPath = true
	run := computerRun("macOS", computerProgram("Python", "/opt/<python3>", "", engine.Ready), later, brewed, computerProgram("curl", "/usr/bin/curl", engine.FromSystem, engine.AtRisk),
		computerProgram(".NET", "/opt/dotnet", engine.FromHomebrew, engine.AtRisk), computerProgram("git", "/usr/bin/git", engine.FromSystem, engine.Unknown))
	run.Computer.Programs[5].Reason = "it did not connect in time; give it more"
	run.Computer.Keys, run.Computer.Settings = []engine.ComputerKeys{{Place: engine.KeysOwn, Algorithm: "Ed25519", Count: 3}}, []string{"/etc/ssl/openssl.cnf", "/etc/ssh/sshd_config"}
	for range 3 {
		run.Add(engine.Observation{Source: "ssh_key", Algorithm: "Ed25519", Locator: "own key 1", Purpose: "signature", Result: engine.AtRisk, Reason: "a key"})
	}
	page, err := HTML(run, true)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := Audit(run, true, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	picture, err := Picture(run, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, one := range map[string]struct {
		text      string
		want, not []string
	}{
		"page": {string(page), []string{"<h1>1 of 6 checked programs is ready", "3 to change now", "1 can wait", "1 without an answer", "1 ready", "Another one is used first", "Update it with Homebrew", "Came with macOS", "Your programs have to ask for it",
			"<li>git<span>It did not connect in time</span></li>", "It did not connect in time; give it more.", "/opt/&lt;python3&gt;", "2 files were read. Nothing in them has to change.", "SSH, own keys", "The keys for SSH prove"}, []string{`class="figures"`, "At risk from quantum computers", "Change this first", "can wait."}},
		"audit report": {string(pack), []string{"3 to change now", "At risk from quantum computers", `id="`}, []string{`class="figures"`, "Each program"}},
		"picture":      {string(picture), []string{">3 to change now</text>", ">1 of 6 checked programs is ready", ">1 can wait</text>"}, []string{"ssh", "Change this first"}},
	} {
		for _, words := range one.want {
			if !strings.Contains(one.text, words) {
				t.Errorf("no %q in the %s", words, name)
			}
		}
		for _, words := range one.not {
			if strings.Contains(one.text, words) {
				t.Errorf("%q in the %s", words, name)
			}
		}
	}
	if boxes := strings.Count(string(picture), `y="124"`); boxes != 6 {
		t.Errorf("%d boxes in the picture", boxes)
	}
	strip, _, _ := strings.Cut(string(page[bytes.Index(page, []byte(`class="strip"`)):]), "</div>")
	if boxes := strings.Count(strip, "<i "); boxes != 6 {
		t.Errorf("%d boxes on the page", boxes)
	}

	run.Computer.Programs, run.Computer.NotStarted, run.Observations = nil, true, run.Observations[len(run.Observations)-1:]
	run.Observations[0].Algorithm, run.Observations[0].Risks = "DSA", []string{engine.WeakToday}
	page, wrong := HTML(run, true)
	picture, err = Picture(run, true)
	if err != nil || wrong != nil || strings.Contains(string(page), `class="strip"`) || !strings.Contains(string(page), "Change this first: 1 key or setting is weak today.") || !strings.Contains(string(page), "DSA") || strings.Contains(string(page), "the programs come first") ||
		strings.Contains(string(picture), `y="124"`) || !strings.Contains(string(picture), "1 key or setting is weak today.") {
		t.Errorf("without programs: %v, %v\n%s", err, wrong, picture)
	}
}
