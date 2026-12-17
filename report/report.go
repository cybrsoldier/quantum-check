// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func Write(w io.Writer, run *engine.Run, format string) error {
	if format == "json" {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(run)
	}

	var output bytes.Buffer
	fmt.Fprintf(&output, "Quantum Check %s · %s\n", run.Build, run.Mode)
	fmt.Fprintf(&output, "Scope: %s · %s\n", run.Target, run.StartedAt.Format("2006-01-02 15:04:05 UTC"))
	if run.SourceRevision != "" {
		fmt.Fprintf(&output, "Revision: %s\n", run.SourceRevision)
	}
	fmt.Fprintf(&output, "Coverage: %d checked / %d selected · %d entries visited · %d excluded\n",
		run.Coverage.Checked, run.Coverage.Selected, run.Coverage.Visited, run.Coverage.Excluded)

	for _, entry := range run.TLS {
		fmt.Fprintf(&output, "\nTLS profile: %s\n", entry.Profile)
		fmt.Fprintf(&output, "  Key establishment: %s · %s · %s\n", entry.Result, entry.Group, entry.Reason)
		fmt.Fprintf(&output, "  Peer authentication: %s", entry.PeerStatus)
		if entry.PublicKey != "" {
			fmt.Fprintf(&output, " · %s · %d bits · certificate signature %s", entry.PublicKey, entry.PublicKeyBits, entry.Signature)
		}
		fmt.Fprintln(&output)
		if entry.Expiry != "" {
			fmt.Fprintf(&output, "  Certificate: %s\n", expiryNote(entry.Expiry, entry.NotAfter, run.StartedAt))
		}
		if entry.Version != "" {
			fmt.Fprintf(&output, "  Connection: %s · %s · %s\n", entry.Version, entry.Cipher, entry.AddressFamily)
		}
	}

	if run.Mode == "code" {
		// A new method is unknown in the JSON report too, since code cannot show
		// that it is in use. Here it gets its own part, so it is not taken for a
		// risk. What could not be read follows the last part, which is unknown.
		const newMethod = "new_method"
		part := func(observation engine.Observation) string {
			if engine.NamesNewMethod(observation) {
				return newMethod
			}
			return observation.Result
		}
		verdicts := []string{engine.Ready, engine.AtRisk, engine.Unknown}
		for _, observation := range run.Observations {
			if part(observation) == newMethod {
				verdicts = []string{engine.Ready, engine.AtRisk, newMethod, engine.Unknown}
				break
			}
		}
		for _, verdict := range verdicts {
			fmt.Fprintf(&output, "\n%s\n", verdict)
			for _, observation := range run.Observations {
				if part(observation) == verdict {
					// "at_risk" beside "unknown" reads as a contradiction.
					purpose := observation.Purpose
					if verdict == engine.AtRisk && purpose == engine.Unknown {
						purpose = ""
					}
					line := ""
					if observation.Line > 0 {
						line = fmt.Sprintf(":%d", observation.Line)
					}
					fmt.Fprintf(&output, "  %s%s · %s %s %s %s · %s\n", observation.Locator, line,
						observation.Algorithm, observation.Package, observation.Version, purpose, observation.Reason)
					if observation.Fingerprint != "" {
						fmt.Fprintf(&output, "    SHA-256 %s · %d bits\n", observation.Fingerprint, observation.Bits)
					}
					if observation.NotBefore != "" {
						fmt.Fprintf(&output, "    Valid from %s to %s\n", observation.NotBefore, observation.NotAfter)
					}
					if observation.Expiry != "" {
						fmt.Fprintf(&output, "    %s\n", expiryNote(observation.Expiry, observation.NotAfter, run.StartedAt))
					}
				}
			}
		}
	}
	for _, gap := range run.Coverage.Skipped {
		fmt.Fprintf(&output, "  unknown · %s · %s\n", gap.Locator, gap.Reason)
	}
	if run.Mode == "code" {
		if list := nextSteps(run); len(list) != 0 {
			fmt.Fprintf(&output, "\nnext steps\n")
			for i, step := range list {
				fmt.Fprintf(&output, "  %d. %s\n", i+1, step)
			}
			fmt.Fprintln(&output)
		}
	}
	for _, limitation := range run.Limitations {
		fmt.Fprintf(&output, "  Scope note: %s\n", limitation)
	}
	output.WriteString(questionLine(run.Mode, run.Coverage.Checked < run.Coverage.Selected || len(run.Coverage.Skipped) > 0))
	_, err := output.WriteTo(w)
	return err
}

// expiryNote says in words when a certificate ended or ends.
func expiryNote(expiry, notAfter string, now time.Time) string {
	date, _, _ := strings.Cut(notAfter, "T")
	if expiry == engine.Expired {
		return "Expired on " + date
	}
	switch days, _ := engine.DaysLeft(notAfter, now); days {
	case 0:
		return "Ends in less than a day, on " + date
	case 1:
		return "Ends in 1 day, on " + date
	default:
		return fmt.Sprintf("Ends in %d days, on %s", days, date)
	}
}
