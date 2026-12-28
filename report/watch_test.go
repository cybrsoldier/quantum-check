// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func watchedRun() *engine.Run {
	yes, no, code := true, false, 0
	run := engine.NewRun(watchMode, "python3", "test")
	run.Watch = &engine.WatchObservation{Program: "python3", ExitCode: &code, Connections: []engine.WatchedConnection{
		{Server: "new.example.com", Count: 3, Protocol: "tls", Version: "TLS 1.3", Group: "X25519MLKEM768", OffersNew: &yes, Result: engine.Ready, Reason: "both agreed"},
		{Server: "old.example.com", Count: 1, Protocol: "tls", Version: "TLS 1.3", Group: "X25519", OffersNew: &yes, Result: engine.AtRisk, Reason: "the server did not take it", Change: engine.ChangeServer},
		{Server: "api.example.com", Count: 1, Protocol: "tls", Version: "TLS 1.2", OffersNew: &no, Offered: []string{"P-256"}, Result: engine.AtRisk, Reason: "the program did not offer it", Change: engine.ChangeProgram},
		{Server: "older.example.com", Count: 1, Protocol: "tls", Version: "TLS 1.0", OffersNew: &no, Result: engine.AtRisk, Reason: "an old version", Change: engine.ChangeBoth},
		{Server: "plain.example.com:80", Count: 1, Protocol: "http", Result: engine.AtRisk, Reason: "nothing is encrypted"},
		{Server: "gone.example.com", Count: 1, Protocol: "other", Result: engine.Unknown, Reason: "no connection could be made"},
	}}
	run.Coverage = engine.Coverage{Selected: 6, Checked: 5, Visited: 8, Skipped: []engine.Skip{{Locator: "gone.example.com", Reason: "no connection could be made"}}}
	return run
}

func TestWatchReport(t *testing.T) {
	var out bytes.Buffer
	if err := Write(&out, watchedRun(), "text"); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, want := range []string{
		"3 of 8 connections of this program used the new key exchange. It ended by itself.",
		"\nready\n  new.example.com · X25519MLKEM768 · TLS 1.3 · 3 times\n    Both agreed\n",
		"\nweak today\n  older.example.com · an older key exchange · TLS 1.0\n    An old version\n    Who has to change: the program and the server\n",
		"  plain.example.com:80 · no encryption\n    Nothing is encrypted\n",
		"\nat risk from quantum\n  old.example.com · X25519 · TLS 1.3\n    The server did not take it\n    Who has to change: the server\n",
		"    Who has to change: the program\n    It offers: P-256\n",
		"\nunknown\n  gone.example.com\n    No connection could be made\n",
		"  1. Use https for plain.example.com:80.",
		"  2. One part of python3 does not offer the new key exchange and another one does.", "see quantum-check fix python.",
		"  3. Ask the people who run old.example.com and older.example.com to turn on TLS 1.3 with X25519MLKEM768.",
		"  4. Run this check again after the change.",
	} {
		at := strings.Index(out.String(), want)
		if at <= last {
			t.Fatalf("%q is at %d, after %d, in\n%s", want, at, last, out.String())
		}
		last = at
	}
	if strings.Count(out.String(), "gone.example.com") != 1 {
		t.Fatalf("a gap is there twice in\n%s", out.String())
	}
}

func TestWatchPage(t *testing.T) {
	page, err := HTML(watchedRun(), true)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, want := range []string{"3 of 8 connections of this program", "1 part could not be checked", "<h2>The connections</h2>", "older.example.com", "old.example.com", "gone.example.com", "new.example.com, 3 times", "5 of 6 selected servers were checked."} {
		at := strings.Index(string(page), want)
		if at <= last {
			t.Fatalf("%q is at %d, after %d, in\n%s", want, at, last, page)
		}
		last = at
	}
	if _, err := Audit(watchedRun(), true, "", nil); err != nil {
		t.Fatal(err)
	}
	if picture, err := Picture(watchedRun(), true); err != nil || !strings.Contains(string(picture), "new.example.com, 3 times") {
		t.Fatalf("%v in %s", err, picture)
	}
}

func TestVisitorReport(t *testing.T) {
	yes, no := true, false
	run := engine.NewRun(watchMode, "visitors of an address on this computer", "test")
	run.Watch = &engine.WatchObservation{Connections: []engine.WatchedConnection{
		{Visitor: "SSH program at this computer", Count: 1, Protocol: "ssh", OffersNew: &yes, Offered: []string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256"}, Result: engine.AtRisk, Reason: "an older one first", Change: engine.ChangeProgram},
		{Visitor: "TLS program at 192.0.2.7", Count: 1, Protocol: "tls", OffersNew: &no, Offered: []string{"X25519"}, Result: engine.AtRisk, Reason: "it does not offer it", Change: engine.ChangeProgram},
	}}
	var out bytes.Buffer
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"0 of 2 visits to the address can get the new key exchange.\n", "It offers: ecdh-sha2-nistp256, mlkem768x25519-sha256\n", "KexAlgorithms ^mlkem768x25519-sha256", "Look for a newer version of the programs that do not offer"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "Who has to change") || strings.Contains(out.String(), "newer version of ,") {
		t.Fatalf("got\n%s", out.String())
	}
	if line := VisitorLine(run.Watch.Connections[1]); line != "TLS program at 192.0.2.7: it does not offer it (X25519)" {
		t.Fatalf("got %q", line)
	}
}

// The program knows the new key exchange here, so a newer one is no help.
func TestOlderKeyFirst(t *testing.T) {
	yes := true
	run := engine.NewRun("watch", "node", "test")
	run.Watch = &engine.WatchObservation{Program: "node", EndedBy: "signal: killed", Connections: []engine.WatchedConnection{
		{Server: "api.example.com", Count: 1, Protocol: "tls", Version: "TLS 1.3", Group: "X25519", OffersNew: &yes, Offered: []string{"X25519", "X25519MLKEM768"}, Change: engine.ChangeProgram, Result: engine.AtRisk, Reason: "a reason"},
		{Server: "again.example.com", Count: 1, Protocol: "tls", Version: "TLS 1.3", OffersNew: &yes, Result: engine.Unknown, Reason: "it went on"},
	}}
	var out bytes.Buffer
	if err := Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"It broke off (signal: killed)", "It offers: X25519, X25519MLKEM768", "X25519MLKEM768 has to be the first in its list of groups", "again.example.com · TLS 1.3\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in %s", want, out.String())
		}
	}
	for _, wrong := range []string{"newer version of node", "KexAlgorithms", "fix nginx"} {
		if strings.Contains(out.String(), wrong) {
			t.Errorf("%q is in %s", wrong, out.String())
		}
	}
}

func TestProgramGuide(t *testing.T) {
	for name, want := range map[string]string{"python3.14": "python", "pip3": "python", "npm.cmd": "node", "dotnet": "csharp", "Node": "node", "ruby3.4": "ruby", "bundle": "ruby", "swift": "swift", "curl": "", "": ""} {
		if got := programGuide(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
