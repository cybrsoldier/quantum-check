// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestNewerBrowsers(t *testing.T) {
	const cause, guide = "The cause can be the server, or a firewall or load balancer on the way.", "quantum-check fix connections"
	for result, test := range map[string]struct {
		words string
		fix   string
	}{
		engine.Works:   {"Newer browsers: fine. It answers them.\n", ""},
		engine.MayFail: {"Newer browsers: may fail. It answers them. " + cause + "\n  How to find the cause and change it: " + guide + "\n", "connections"},
		engine.Unknown: {"Newer browsers: unknown. It answers them.\n", ""},
	} {
		run := engine.NewRun("web", "www.example.com", "test")
		run.Profiles = []string{"hybrid-tls13", "classical-comparison"}
		run.Coverage = engine.Coverage{Selected: 2, Checked: 2, Visited: 2}
		run.TLS = []engine.TLSObservation{{Profile: "hybrid-tls13", PeerStatus: "verified", Result: engine.Ready, Group: "X25519MLKEM768", Reason: "seen"}}
		without := run.Status(true)
		run.Newer = &engine.NewerBrowsers{Result: result, Reason: "it answers them", Fix: test.fix, Attempts: []engine.FirstMessage{}}
		if run.Status(true) != without {
			t.Errorf("%s changes the exit code", result)
		}
		var text bytes.Buffer
		if err := Write(&text, run, "text"); err != nil {
			t.Fatal(err)
		}
		page, err := HTML(run, false)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text.String(), "\n"+test.words) || strings.Contains(text.String(), guide) != (test.fix != "") {
			t.Errorf("%s: got %s", result, text.String())
		}
		if !strings.Contains(string(page), "<dt>Newer browsers</dt><dd>") || strings.Contains(string(page), cause) != (test.fix != "") || strings.Contains(string(page), "fixes/connections.md") != (test.fix != "") {
			t.Errorf("%s: got %s", result, string(page))
		}
	}
}
