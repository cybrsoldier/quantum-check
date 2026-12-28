// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const computerMode = "computer"

// computerUnit is what the coverage of this check counts. Its headline is about
// the programs alone, so the two numbers differ.
const computerUnit = "programs and files with settings or keys"

// computerParts are the parts of the report for a computer.
var computerParts = map[string]struct{ name, text string }{
	"weak":    {"Weak today", "These can already be attacked with the computers of today. Change the ones in use soon."},
	"quantum": {"At risk from quantum computers", "A large quantum computer could break these. No such computer is known today, but a connection that is recorded now can be read later. A key that only proves who you are has more time."},
	"new":     {"Ready", "These use a method made for the time of quantum computers. A connection gets the new key exchange when the server knows it too."},
	"unknown": {"Open questions", "This check cannot tell what these mean. Someone who knows the computer has to say."},
}

// computerPart gives the part of the report that a program is in.
func computerPart(one engine.ComputerProgram) string {
	if one.Result == engine.AtRisk {
		return "at risk from quantum"
	}
	return one.Result
}

func computerHeadline(run *engine.Run) string {
	seen := run.Computer
	switch {
	case seen == nil:
		return "This computer could not be checked."
	case seen.NotStarted:
		return "No program was started. This report has only the keys and the settings of this computer."
	case len(seen.Programs) == 0:
		return "None of the programs that this check knows was found on this computer."
	}
	ready := 0
	for _, one := range seen.Programs {
		if one.Result == engine.Ready {
			ready++
		}
	}
	are := "are"
	if ready == 1 {
		are = "is"
	}
	return fmt.Sprintf("%d of %s %s ready for the new key exchange.", ready, many(len(seen.Programs), "checked program", "checked programs"), are)
}

// sshLine is the new key exchange that every SSH program of this computer
// knows, because they share one file with settings, and a name that one of them
// does not know stops it.
func sshLine(seen *engine.ComputerObservation) string {
	var common []string
	for i, one := range slices.DeleteFunc(slices.Clone(seen.Programs), func(one engine.ComputerProgram) bool { return one.Protocol != "ssh" }) {
		if i == 0 {
			common = one.Offered
		}
		common = slices.DeleteFunc(slices.Clone(common), func(name string) bool { return !newForSSH(name) || !slices.Contains(one.Offered, name) })
	}
	if len(common) == 0 {
		return ""
	}
	return common[0]
}

func newForSSH(name string) bool {
	return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
}

// computerSteps is what to do, the most useful first. Without all, it leaves out
// what the page says beside the programs and in its line with guides.
func computerSteps(run *engine.Run, all bool) []step {
	if run.Computer == nil {
		return nil
	}
	const secureShell, java, net = "ssh", "Java", ".NET"
	var list []step
	var system, brew, other, languages, off []string
	order, later, oldNet := false, false, false
	alone := map[string]bool{} // These have a sentence of their own.
	for _, one := range run.Computer.Programs {
		switch {
		case one.Result != engine.AtRisk:
			continue
		case one.Protocol == "ssh" && one.OffersNew != nil && *one.OffersNew:
			order = true
			continue
		case one.LaterPath:
			later = true
			continue
		case one.Name == net && run.Computer.System == "macOS":
			oldNet = true
			continue
		case one.From == engine.FromHomebrew:
			name := one.Formula
			if name == "" {
				name = strings.ToLower(one.Name)
			}
			brew = addName(brew, name)
		case one.Name == secureShell, one.Name == java:
			alone[one.Name] = true
		case one.From == engine.FromSystem, one.Name == net: // .NET has no encryption of its own.
			system = addName(system, one.Name)
		default:
			other = addName(other, one.Name)
		}
		if one.Guide != "" && one.Name != java {
			languages = addName(languages, one.Guide)
		}
	}
	weak, hidden, policy := false, false, false
	for _, item := range run.Observations {
		switch {
		case !run.Counts(item) || item.Source == "program":
		case slices.Contains(item.Risks, engine.WeakToday):
			weak = true
			hidden = hidden || item.Source == "ssh_key" && !strings.Contains(item.Locator, " · ")
		case item.Source == "server_settings" && item.Result == engine.AtRisk && item.ReplaceWith != "" && strings.Contains(item.Reason, "new key exchange"):
			off = addName(off, fmt.Sprintf("%s:%d", item.Locator, item.Line))
			policy = policy || strings.Contains(item.Locator, "/crypto-policies/")
		}
	}

	if weak {
		more := "The list has the place of each one, and what to use for it."
		if hidden {
			more += " Add --show-paths to see the names of the keys."
		}
		list = append(list, step{Text: "Change what is weak today first.", More: more})
	}
	if len(off) != 0 {
		more := "This turns the new key exchange off for the programs that follow it, so an update alone does not help them."
		if policy {
			more += " It belongs to the crypto policy of the system. quantum-check fix python says how to change that policy."
		}
		list = append(list, step{Text: "Look at " + listWords(off) + ".", More: more})
	}
	if order {
		if name := sshLine(run.Computer); name != "" {
			list = append(list, step{Text: "Let ssh ask for the new key exchange first. Put this line at the top of the file .ssh/config in your home folder:", Code: "KexAlgorithms ^" + name})
		} else {
			list = append(list, step{Text: "Update the older one of your ssh programs first.", More: "After that, one line in .ssh/config can let all of them ask for the new key exchange first."})
		}
	}
	if len(brew) != 0 {
		list = append(list, step{Text: "Update what came from Homebrew:", Code: "brew upgrade " + strings.Join(brew, " ")})
	}
	if len(system) != 0 {
		more := "Such programs come with it or take their encryption from it."
		switch run.Computer.System {
		case "macOS":
			more += " If they stay the same after that, install newer ones, for example with Homebrew, and let their folder come first in PATH."
		case "Linux":
			more += " Most of them take the new key exchange from OpenSSL 3.5 or newer, so an older release of your system can need an upgrade as a whole."
		case "Windows":
			more += " On Windows 11 from 24H2 on and Windows Server 2025, the new key exchange is there after that, but turned off: see quantum-check fix csharp for the way to turn it on."
		default:
			more += " If they stay the same after that, install newer ones and let their folder come first in PATH."
		}
		list = append(list, step{Text: "Install the updates of your system, for " + listWords(system) + ".", More: more})
	}
	if alone[secureShell] {
		list = append(list, step{Text: "Update ssh.", More: "OpenSSH knows the new key exchange of today, mlkem768x25519-sha256, from version 9.9 on, and asks for it first from 10.0 on."})
	}
	if alone[java] {
		list = append(list, step{Text: "Move to a newer Java.", More: "JDK 27 offers the new key exchange, and so does JDK 25 from 25.0.5 on: see quantum-check fix java."})
	}
	if len(other) != 0 {
		list = append(list, step{Text: "Get a newer version from the place where you got these: " + listWords(other) + ".", More: "Some of them take their encryption from your system, so install its updates too."})
	}
	if oldNet {
		list = append(list, step{Text: "Let your .NET programs ask for the new key exchange.", More: "On a Mac, .NET offers it only from version 10 on, and only to a program that asks for it: see quantum-check fix csharp."})
	}
	if later && all {
		list = append(list, step{Text: "Some older programs can wait.", More: "They have another one with the same name before them in PATH, so only a program that names their whole path uses them."})
	}
	if len(languages) != 0 && all {
		slices.Sort(languages)
		list = append(list, step{Text: "For programs that you write yourself, see quantum-check fix " + strings.Join(languages, " ") + "."})
	}
	if len(list) != 0 {
		list = append(list, step{Text: "Run this check again after the change."})
	}
	return list
}

// keyWords is one kind of key, as in 3 with Ed25519.
func keyWords(one engine.ComputerKeys) string {
	name := one.Algorithm
	switch {
	case name == "":
		name = "a kind that this version does not know"
	case one.Parameter != "":
		name += " " + one.Parameter
	case one.Bits != 0 && name != "Ed25519":
		name += fmt.Sprintf(", %d bits", one.Bits)
	}
	return fmt.Sprintf("%d with %s", one.Count, name)
}

// offeredWords leaves out what comes after the new method, because in SSH the
// first one that both sides know is taken. The JSON report has all of them.
func offeredWords(one engine.ComputerProgram) string {
	names := one.Offered
	if one.Protocol == "ssh" {
		for i, name := range names {
			if newForSSH(name) {
				if more := len(names) - i - 1; more != 0 {
					names = append(slices.Clone(names[:i+1]), fmt.Sprintf("and %d more", more))
				}
				break
			}
		}
	}
	return strings.Join(names, ", ")
}

const keysNote = "They prove who somebody is. A quantum computer could break them later, but a recorded connection does not help it, so the programs come first."

// A lookedAt is one line about keys or settings.
type lookedAt struct {
	Name, Text string
	Places     []string
}

// keyLines has one line for each place with keys.
func keyLines(seen *engine.ComputerObservation) []lookedAt {
	var list []lookedAt
	for i, one := range seen.Keys {
		if i == 0 || one.Place != seen.Keys[i-1].Place {
			list = append(list, lookedAt{Name: one.Place, Text: keyWords(one)})
		} else {
			list[len(list)-1].Text += " · " + keyWords(one)
		}
		for _, name := range one.Names {
			list[len(list)-1].Places = addName(list[len(list)-1].Places, name)
		}
	}
	return list
}

// writeComputer lists the programs, the keys and the settings of a computer.
func writeComputer(output *bytes.Buffer, run *engine.Run) {
	seen := run.Computer
	if seen == nil {
		return
	}
	fmt.Fprintf(output, "\n%s\n", computerHeadline(run))
	for _, part := range []string{engine.Ready, "at risk from quantum", engine.Unknown} {
		title := false
		for _, one := range seen.Programs {
			if computerPart(one) != part {
				continue
			}
			if !title {
				title = true
				fmt.Fprintf(output, "\nprograms · %s\n", part)
			}
			first := ""
			if one.LaterPath {
				first = " · not the first in PATH"
			}
			fmt.Fprintf(output, "  %s · %s%s\n", one.Name, one.Path, first)
			if part == engine.Ready {
				continue // The headline says what that means.
			}
			fmt.Fprintf(output, "    %s\n", sentence(one.Reason))
			if len(one.Offered) != 0 {
				fmt.Fprintf(output, "    It offers: %s\n", offeredWords(one))
			}
		}
	}

	if len(seen.Keys) != 0 {
		fmt.Fprintf(output, "\nkeys for SSH\n")
	}
	for _, one := range keyLines(seen) {
		fmt.Fprintf(output, "  %s: %s\n", one.Name, one.Text)
		if len(one.Places) != 0 {
			fmt.Fprintf(output, "    %s\n", strings.Join(one.Places, ", "))
		}
	}
	if len(seen.Keys) != 0 {
		fmt.Fprintf(output, "    %s\n", keysNote)
	}
	weak := map[string]bool{}
	for _, item := range run.Observations {
		if item.Source == "ssh_key" && slices.Contains(item.Risks, engine.WeakToday) && !weak[item.Locator+item.Algorithm] {
			weak[item.Locator+item.Algorithm] = true
			fmt.Fprintf(output, "  weak today · %s · %s, %d bits · %s\n", item.Locator, item.Algorithm, item.Bits, item.Reason)
		}
	}

	if len(seen.Settings) != 0 {
		fmt.Fprintf(output, "\nsettings\n  Read: %s\n", strings.Join(seen.Settings, ", "))
	}
	named := false
	for _, item := range run.Observations {
		if item.Source == "server_settings" {
			named = true
			writeFinding(output, run, item)
		}
	}
	if len(seen.Settings) != 0 && !named {
		fmt.Fprintln(output, "  They name no method that this check has to list.")
	}
	if gaps := computerGaps(run); len(gaps) != 0 {
		fmt.Fprintf(output, "\nnot checked\n")
		for _, gap := range gaps {
			fmt.Fprintf(output, "  %s · %s\n", gap.Locator, gap.Reason)
		}
	}
	if list := computerSteps(run, true); len(list) != 0 {
		fmt.Fprintf(output, "\nnext steps\n")
		for i, step := range list {
			fmt.Fprintf(output, "  %d. %s\n", i+1, step.words())
		}
	}
	if run.OfficialDates == nil { // They begin with an empty line.
		fmt.Fprintln(output)
	}
}

// computerGaps are those that are not in the list of programs already.
func computerGaps(run *engine.Run) []engine.Skip {
	return slices.DeleteFunc(slices.Clone(run.Coverage.Skipped), func(gap engine.Skip) bool {
		return slices.ContainsFunc(run.Computer.Programs, func(one engine.ComputerProgram) bool {
			return one.OffersNew == nil && gap.Locator == one.Name+" · "+one.Path
		})
	})
}

// computerPage is what the page and the picture have only for a computer.
type computerPage struct {
	Programs []programPart
	Strip    string // The numbers of the parts, for people who do not see them.
	Urgent   string
	KeysNote string
	Looked   []lookedAt
}

// A programPart has the programs that need the same. Each program is in one of
// them, so their numbers add up to the one of the headline.
type programPart struct {
	Kind, Name string
	Programs   []programLine
}

type programLine struct{ Name, Note, Path, Reason, Offers string }

func computerPageOf(run *engine.Run) computerPage {
	var page computerPage
	seen := run.Computer
	if seen == nil {
		return page
	}
	parts := []programPart{{Kind: "quantum", Name: "to change now"}, {Kind: "later", Name: "can wait"}, {Kind: "silent", Name: "without an answer"}, {Kind: "new", Name: "ready"}}
	for _, one := range seen.Programs {
		at := 0
		switch {
		case one.Result == engine.Ready:
			at = 3
		case one.Result != engine.AtRisk:
			at = 2
		case one.LaterPath:
			at = 1
		}
		parts[at].Programs = append(parts[at].Programs, programLine{Name: one.Name, Note: programNote(seen, one), Path: one.Path, Reason: sentence(one.Reason), Offers: offeredWords(one)})
	}
	var numbers []string
	for _, part := range parts {
		if count := len(part.Programs); count != 0 {
			part.Name = fmt.Sprintf("%d %s", count, part.Name)
			numbers, page.Programs = append(numbers, part.Name), append(page.Programs, part)
		}
	}
	page.Strip = many(len(seen.Programs), "program", "programs") + ": " + strings.Join(numbers, ", ")

	weak, named := 0, false
	for _, item := range run.Observations {
		if run.Counts(item) && item.Source != "program" && slices.Contains(item.Risks, engine.WeakToday) {
			weak++
		}
		named = named || item.Source == "server_settings"
	}
	if weak != 0 {
		page.Urgent = "Change this first: " + many(weak, "key or setting is", "keys or settings are") + " weak today."
	}
	for _, one := range keyLines(seen) {
		one.Name = "SSH, " + one.Name
		page.Looked = append(page.Looked, one)
	}
	if len(seen.Keys) != 0 && weak == 0 { // What is weak today comes before the programs.
		page.KeysNote = "The keys for SSH prove" + strings.TrimPrefix(keysNote, "They prove")
	}
	if count := len(seen.Settings); count != 0 {
		text := many(count, "file was", "files were") + " read. "
		if named {
			text += "What they say is in the list below."
		} else {
			text += "Nothing in them has to change."
		}
		page.Looked = append(page.Looked, lookedAt{Name: "Settings", Text: text, Places: seen.Settings})
	}
	return page
}

// programNote says in a few words what a program needs.
func programNote(seen *engine.ComputerObservation, one engine.ComputerProgram) string {
	system := "your system"
	if seen.System == "macOS" || seen.System == "Windows" {
		system = seen.System
	}
	switch {
	case one.Result == engine.Ready:
		return ""
	case one.Result != engine.AtRisk:
		short, _, _ := strings.Cut(one.Reason, ";") // The list of the programs has all of it.
		return sentence(short)
	case one.LaterPath:
		return "Another one is used first"
	case one.Protocol == "ssh" && one.OffersNew != nil && *one.OffersNew:
		if sshLine(seen) == "" {
			return "After the update of the older one"
		}
		return "One line in its settings"
	case one.Name == ".NET" && seen.System == "macOS":
		return "Your programs have to ask for it"
	case one.From == engine.FromHomebrew:
		return "Update it with Homebrew"
	case one.Name == "ssh", one.Name == "Java":
		return "Needs a newer version"
	case one.From == engine.FromSystem:
		return "Came with " + system
	case one.Name == ".NET":
		return "Takes its encryption from " + system
	}
	return "Needs a newer version"
}

// withoutListed leaves out the programs and the usual keys, because the page
// has a list of them.
func withoutListed(run *engine.Run, sections []section) []section {
	var out []section
	for _, part := range sections {
		part.Groups = slices.DeleteFunc(slices.Clone(part.Groups), func(one group) bool {
			return !slices.ContainsFunc(one.items, func(at int) bool {
				source := run.Observations[at].Source
				return source != "program" && (source != "ssh_key" || part.Kind != "quantum")
			})
		})
		if len(part.Groups) != 0 {
			out = append(out, part)
		}
	}
	return out
}

//go:embed computer.svg
var computerPictureText string

var computerPictureTemplate = template.Must(template.New("computer").Parse(computerPictureText))

// computerPicture draws one box for each program.
func computerPicture(data shared) ([]byte, error) {
	const left, wide, gap = 28, 664, 4
	type box struct {
		Kind     string
		X, Width float64
	}
	type mark struct {
		Kind, Name string
		X          int
	}
	picture := struct {
		shared
		Boxes                   []box
		Marks                   []mark
		Weak, Foot, End, Height int
	}{shared: data}
	if picture.Partial == "" {
		picture.Partial = pictureNote
	}
	count, last := 0, 104
	for i, part := range data.Programs {
		count += len(part.Programs)
		picture.Marks = append(picture.Marks, mark{part.Kind, part.Name, left + i*wide/4})
	}
	for _, part := range data.Programs {
		width := float64(wide+gap) / float64(count)
		for range part.Programs {
			picture.Boxes, last = append(picture.Boxes, box{Kind: part.Kind, X: left + 1 + float64(len(picture.Boxes))*width, Width: width - gap - 2}), 174
		}
	}
	if data.Urgent != "" {
		last += 30
		picture.Weak = last
	}
	picture.Foot = last + 38
	picture.End, picture.Height = picture.Foot+24, picture.Foot+48
	var out bytes.Buffer
	err := computerPictureTemplate.Execute(&out, picture)
	return out.Bytes(), err
}
