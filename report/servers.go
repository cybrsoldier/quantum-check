// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// writeSSH lists what an SSH server offers: the new methods, the ones that a
// quantum computer could break, and what is weak already.
func writeSSH(output *bytes.Buffer, run *engine.Run) {
	if run.SSH == nil {
		return
	}
	fmt.Fprintf(output, "\nSSH server: %s · %s\n", run.SSH.Server, run.SSH.Software)
	fmt.Fprintf(output, "  Key establishment: %s · %s\n", run.SSH.Result, run.SSH.Reason)
	part := func(item engine.Observation) string {
		switch {
		case len(item.Risks) != 0 && item.Risks[0] == engine.WeakToday:
			return "weak today"
		case item.Purpose == "key_establishment":
			return "key exchange"
		}
		return "host keys"
	}
	for _, name := range []string{"key exchange", "host keys", "weak today"} {
		title := false
		for _, item := range run.Observations {
			if item.Source != "ssh_server" || part(item) != name {
				continue
			}
			if !title {
				title = true
				fmt.Fprintf(output, "\n%s\n", name)
			}
			method := strings.TrimSpace(item.Algorithm + " " + item.Parameter)
			if item.Parameter == "" && item.Bits > 0 {
				method += fmt.Sprintf(" %d bits", item.Bits)
			}
			if method != "" {
				method += " · "
			}
			fmt.Fprintf(output, "  %s · %s%s · %s\n", item.Result, method, strings.Join(item.OfferedNames, ", "), item.Reason)
			if item.ReplaceWith != "" {
				fmt.Fprintf(output, "    Suggested replacement: %s\n", item.ReplaceWith)
			}
		}
	}
	if names := guides(run); len(names) != 0 {
		fmt.Fprintf(output, "\n  How to change these, test it and undo it: quantum-check fix %s\n", strings.Join(names, " "))
	}
}

// newerWords say if newer browsers can connect to a website.
func newerWords(newer *engine.NewerBrowsers) string {
	words := map[string]string{engine.Works: "fine", engine.MayFail: "may fail"}[newer.Result]
	if words == "" {
		words = "unknown"
	}
	words += ". " + sentence(newer.Reason) + "."
	if newer.Result == engine.MayFail {
		words += " The cause can be the server, or a firewall or load balancer on the way."
	}
	return words
}

// writeChain lists the certificates of a connection. One that is the same as
// before is not written again.
func writeChain(output *bytes.Buffer, run *engine.Run, entry engine.TLSObservation, seen map[string]bool) {
	chain, title := entry.VerifiedChain, "Certificate chain, up to a trusted root"
	if len(chain) == 0 {
		chain, title = entry.ServedChain, "Certificates from the server, not verified"
	}
	if len(chain) == 0 {
		return
	}
	var key strings.Builder
	key.WriteString(title)
	for _, link := range chain {
		key.WriteString(link.Fingerprint)
	}
	if seen[key.String()] {
		return
	}
	seen[key.String()] = true
	fmt.Fprintf(output, "  %s:\n", title)
	for i, link := range chain {
		kind := "server"
		switch {
		case i != 0 && i == len(chain)-1 && len(entry.VerifiedChain) != 0:
			kind = "root"
		case i != 0:
			kind = "authority"
		}
		method := link.Key
		if link.Parameter != "" {
			method += " " + link.Parameter
		}
		end, _, _ := strings.Cut(link.NotAfter, "T")
		left := "ended on " + end
		if days, known := engine.DaysLeft(link.NotAfter, run.StartedAt); known && days >= 0 {
			left = fmt.Sprintf("%d days left, until %s", days, end)
		}
		fmt.Fprintf(output, "    %d. %s · %s, %d bits · signed with %s · %s\n", i+1, kind, method, link.Bits, link.Signature, left)
		if link.Subject != "" || link.Issuer != "" {
			fmt.Fprintf(output, "       %s · issued by %s\n", link.Subject, link.Issuer)
		}
	}
	if entry.ChainNote != "" {
		fmt.Fprintf(output, "    Note: %s\n", entry.ChainNote)
	}
}

// writePlainMail lists the mail servers that offer no encryption.
func writePlainMail(output *bytes.Buffer, run *engine.Run) {
	for _, item := range run.Observations {
		if item.Source == "mail_server" {
			fmt.Fprintf(output, "\nMail server: %s\n  %s · weak today · %s\n    Suggested replacement: %s\n", item.Locator, item.Result, item.Reason, item.ReplaceWith)
		}
	}
}
