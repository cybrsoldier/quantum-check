// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const watchMode = "watch"

// watchPart gives the part of the report that a connection is in.
func watchPart(seen engine.WatchedConnection) string {
	switch {
	case seen.Result == engine.Ready:
		return engine.Ready
	case seen.Result != engine.AtRisk:
		return engine.Unknown
	case seen.Protocol == "http", strings.HasPrefix(seen.Version, "TLS 1.0"), strings.HasPrefix(seen.Version, "TLS 1.1"), strings.HasPrefix(seen.Version, "SSL"):
		return "weak today"
	}
	return "at risk from quantum"
}

// changeWords say who has to change.
func changeWords(seen engine.WatchedConnection) string {
	switch {
	case seen.Change == "" || seen.Visitor != "":
		return ""
	case seen.Change == engine.ChangeBoth:
		return "Who has to change: the program and the server"
	}
	return "Who has to change: the " + seen.Change
}

// exchangeWords is what protects the key of a connection.
func exchangeWords(seen engine.WatchedConnection) string {
	switch {
	case seen.Protocol == "http":
		return "no encryption"
	case seen.Group != "":
		return seen.Group
	case seen.Version != "" && seen.Version != "TLS 1.3": // There, the reason says why it has no name.
		return "an older key exchange"
	}
	return ""
}

// VisitorLine is one line about a visitor of the address.
func VisitorLine(seen engine.WatchedConnection) string {
	line := seen.Visitor + ": " + seen.Reason
	if len(seen.Offered) != 0 {
		line += " (" + strings.Join(seen.Offered, ", ") + ")"
	}
	return line
}

// endWords say how the watched program ended.
func endWords(seen *engine.WatchObservation) string {
	switch {
	case seen.Stopped:
		return "It was stopped."
	case seen.EndedBy != "":
		return "It broke off (" + seen.EndedBy + "), so it may not have done all of its work."
	case seen.ExitCode != nil && *seen.ExitCode != 0:
		return fmt.Sprintf("It ended with code %d, so it may not have done all of its work.", *seen.ExitCode)
	}
	return "It ended by itself."
}

func watchHeadline(run *engine.Run) string {
	seen, counts, count := run.Watch, map[string]int{}, 0
	if seen == nil {
		return "Nothing could be watched."
	}
	for _, one := range seen.Connections {
		counts[watchPart(one)] += one.Count
		count += one.Count
	}
	if seen.Program == "" {
		if count == 0 {
			return "No program opened the address."
		}
		return fmt.Sprintf("%d of %s to the address can get the new key exchange.", counts[engine.Ready], many(count, "visit", "visits"))
	}
	if count == 0 {
		return "No connection of this program was seen."
	}
	return fmt.Sprintf("%d of %s of this program used the new key exchange.", counts[engine.Ready], many(count, "connection", "connections"))
}

// programGuide is the guide for the language of a program that runs others.
func programGuide(program string) string {
	name, _, _ := strings.Cut(strings.TrimRight(strings.ToLower(program), "0123456789."), ".") // As in python3.14 and npm.cmd.
	switch name {
	case "node", "npm", "npx", "yarn", "pnpm", "bun", "deno":
		return "node"
	case "python", "pip", "uv", "poetry", "pipx":
		return "python"
	case "dotnet":
		return "csharp"
	case "go", "java", "kotlin", "php", "ruby", "swift":
		return name
	case "cargo":
		return "rust"
	case "composer":
		return "php"
	case "rails", "rake", "bundle", "puma", "rspec", "irb":
		return "ruby"
	}
	return ""
}

// watchSteps is what to do about the connections, by who has to do it.
func watchSteps(run *engine.Run) []string {
	if run.Watch == nil {
		return nil
	}
	if len(run.Watch.Connections) == 0 {
		if run.Watch.Program == "" {
			return nil
		}
		return []string{"If this program does open connections, start quantum-check watch without a program and let it open the address that you get. That shows what it offers."}
	}
	var list, servers, plain []string
	program, newer, visitor, order, orderSSH := false, false, false, false, false
	for _, one := range run.Watch.Connections {
		newer = newer || one.OffersNew != nil && *one.OffersNew
		switch {
		case one.Result != engine.AtRisk:
		case one.Protocol == "http":
			plain = addName(plain, one.Server)
		case one.Change == engine.ChangeProgram && one.OffersNew != nil && *one.OffersNew:
			order, orderSSH = order || one.Protocol != "ssh", orderSSH || one.Protocol == "ssh"
		case one.Visitor != "":
			visitor = true
		default:
			if one.Change != engine.ChangeServer {
				program = true
			}
			if one.Change != engine.ChangeProgram {
				servers = addName(servers, one.Server)
			}
		}
	}
	if len(plain) != 0 {
		list = append(list, "Use https for "+listWords(plain)+". Without it, everybody on the way can read the connection today.")
	}
	if program {
		guide := "for your language"
		if name := programGuide(run.Watch.Program); name != "" {
			guide = name
		}
		what := "Look for a newer version of " + run.Watch.Program + ", or of the language or library that it uses for its connections."
		if newer {
			what = "One part of " + run.Watch.Program + " does not offer the new key exchange and another one does. Look for a library with its own TLS settings, or for another program that it starts."
		}
		list = append(list, what+" If the program is your own, see quantum-check fix "+guide+".")
	}
	if visitor {
		list = append(list, "Look for a newer version of the programs that do not offer the new key exchange.")
	}
	if order {
		list = append(list, "One program knows the new key exchange and asks for an older one first. Look at its TLS settings: X25519MLKEM768 has to be the first in its list of groups, or curves. Without a list of its own, a newer version is often enough.")
	}
	if orderSSH {
		list = append(list, "Let the SSH program ask for the new key exchange first. With OpenSSH, write this line at the top of the file .ssh/config in your home folder: KexAlgorithms ^mlkem768x25519-sha256")
	}
	if len(servers) != 0 {
		list = append(list, "Ask the people who run "+listWords(servers)+" to turn on TLS 1.3 with X25519MLKEM768. If the server is yours, see quantum-check fix nginx, or the guide for the software that it runs.")
	}
	if len(list) != 0 {
		list = append(list, "Run this check again after the change.")
	}
	return list
}

// writeWatch lists the connections of a program, or its visitors.
func writeWatch(output *bytes.Buffer, run *engine.Run) {
	seen := run.Watch
	if seen == nil {
		return
	}
	fmt.Fprintf(output, "\n%s", watchHeadline(run))
	if seen.Program != "" {
		fmt.Fprintf(output, " %s", endWords(seen))
	}
	fmt.Fprintln(output)
	for _, part := range []string{engine.Ready, "weak today", "at risk from quantum", engine.Unknown} {
		title := false
		for _, one := range seen.Connections {
			if watchPart(one) != part {
				continue
			}
			if !title {
				title = true
				fmt.Fprintf(output, "\n%s\n", part)
			}
			words := []string{one.Server + one.Visitor}
			for _, more := range []string{exchangeWords(one), one.Version} {
				if more != "" {
					words = append(words, more)
				}
			}
			if one.Count > 1 {
				words = append(words, fmt.Sprintf("%d times", one.Count))
			}
			fmt.Fprintf(output, "  %s\n    %s\n", strings.Join(words, " · "), sentence(one.Reason))
			if change := changeWords(one); change != "" {
				fmt.Fprintf(output, "    %s\n", change)
			}
			if len(one.Offered) != 0 && (one.Visitor != "" || one.Change == engine.ChangeProgram || one.Change == engine.ChangeBoth) {
				fmt.Fprintf(output, "    It offers: %s\n", strings.Join(one.Offered, ", "))
			}
		}
	}
	if len(seen.Connections) == 0 {
		for _, gap := range run.Coverage.Skipped {
			fmt.Fprintf(output, "\n%s\n  %s\n", engine.Unknown, sentence(gap.Reason))
		}
	}
	if list := watchSteps(run); len(list) != 0 {
		fmt.Fprintf(output, "\nnext steps\n")
		for i, step := range list {
			fmt.Fprintf(output, "  %d. %s\n", i+1, step)
		}
	}
	if run.OfficialDates == nil { // They begin with an empty line.
		fmt.Fprintln(output)
	}
}

// watchedConnections are the connections in the words of the report to share.
func watchedConnections(seen *engine.WatchObservation) []connection {
	var list []connection
	// What needs a change comes first.
	urgency := []string{"weak today", "at risk from quantum", engine.Unknown, engine.Ready}
	sorted := slices.Clone(seen.Connections)
	slices.SortStableFunc(sorted, func(a, b engine.WatchedConnection) int {
		return slices.Index(urgency, watchPart(a)) - slices.Index(urgency, watchPart(b))
	})
	for _, one := range sorted {
		entry := connection{Name: one.Server + one.Visitor, Exchange: exchangeWords(one), Result: sentence(one.Reason), Protocol: strings.Trim(one.Version+", "+one.Cipher, ", ")}
		if one.Visitor != "" {
			entry.Exchange = "offers " + strings.Join(one.Offered, ", ")
		}
		if entry.Exchange == "" {
			entry.Exchange = "not seen"
		}
		if change := changeWords(one); change != "" {
			entry.Result += ". " + change
		}
		if one.Count > 1 {
			entry.Name += fmt.Sprintf(", %d times", one.Count)
		}
		list = append(list, entry)
	}
	return list
}
