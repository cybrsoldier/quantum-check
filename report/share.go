// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/fixes"
)

// The report to share and its picture. Both hold counts and facts and no
// grade, because a check of a part says nothing certain about the whole.
// html/template escapes each value for the place it is in.
//
//go:embed share.html
var shareText string

// The look that this report and the audit report share.
//
//go:embed style.html
var styleText string

// Style is the template "style", for a page of another package that should look
// the same.
func Style() string { return styleText }

// What only the report for a computer has.
//
//go:embed computer.html
var computerText string

//go:embed picture.svg
var pictureText string

var (
	shareTemplate   = template.Must(template.Must(template.New("report").Parse(shareText)).Parse(styleText + computerText))
	pictureTemplate = template.Must(template.New("picture").Parse(pictureText))
)

type shared struct {
	Title, Scope, Date, Tool, Revision string
	Headline, Partial                  string
	Figures                            []figure
	Connections                        []connection
	Newer                              string // If newer browsers can connect to a website.
	NewerGuide                         *guideLink
	Sections                           []section
	Dates                              []endDate
	Official                           *officialPart
	Steps                              []step
	Guides                             []guideLink
	Checked                            []string
	Gaps                               []gap
	Limits                             []string
	NotCounted                         []string
	Progress                           *progressLine
	Credit, Mail, Limited, Pages       bool
	Watched, Computer                  bool
	computerPage
}

// A step can have a line to copy, and more to know about it.
type step struct{ Text, Code, More string }

func (s step) words() string {
	return strings.Join(slices.DeleteFunc([]string{s.Text, s.Code, s.More}, func(part string) bool { return part == "" }), " ")
}

func plainSteps(list []string) []step {
	var out []step
	for _, text := range list {
		out = append(out, step{Text: text})
	}
	return out
}

type figure struct {
	Name, Text, Kind string
	Count, Width     int
	Y                int // In the picture.
}

type section struct {
	Name, Text, Kind string
	Groups           []group
}

type group struct {
	Method, Use, Why, Replace string
	Places                    []string

	// For the audit report: its name there, and the findings in it.
	Ref   string
	items []int
}

type connection struct{ Name, Exchange, Result, Certificate, Ends, Protocol string }

// progressLine is what --since adds to the page.
type progressLine struct{ Count, Rest string }

// officialPart is what --dates adds to the page.
type officialPart struct {
	On, Note, Read string
	Passed         int
	Rules          []officialLine
}

type officialLine struct {
	Name   string
	Link   string
	Words  string
	Places []string
}

type endDate struct{ Where, Who, Until, Note string }

type guideLink struct {
	Name string
	Link template.URL // Built from our own names only.
}

// serverParts are the same parts for what an SSH server offers.
var serverParts = map[string]struct{ name, text string }{
	"weak":    {"Weak today", "The server offers these, and they can already be attacked with the computers of today. Turn them off, unless an old client still needs one."},
	"quantum": {"At risk from quantum computers", "The server offers these, and a large quantum computer could break them. No such computer is known today, but a connection that is recorded now can be read later."},
	"new":     {"New methods offered", "These are methods made for the time of quantum computers. A connection gets one only when the other side knows it too."},
	"unknown": {"Open questions", "This check does not know these methods. Someone who knows the server has to say."},
}

type gap struct {
	Reason string
	Count  int
	Places []string
}

// purposeWords says what a method is used for.
var purposeWords = map[string]string{
	"key_generation": "makes a key", engine.KeyLoading: "loads a key", "key_establishment": "agrees on a key",
	"signature": "signs or checks a signature", "mac": "protects a message", "key_material": "a key or certificate in a file",
	"peer_authentication": "proves who the server is", "protocol_configuration": "a setting", "dependency_inventory": "a library in use",
}

func many(count int, one, more string) string {
	if count == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", count, more)
}

// The parts of the report, the most urgent first.
var sharedParts = []struct{ kind, name, text string }{
	{"weak", "Weak today", "These methods can already be attacked with the computers of today. Change the ones in use soon."},
	{"quantum", "At risk from quantum computers", "A large quantum computer could break these. No such computer is known today, but data that is recorded now can be read later."},
	{"new", "New methods named in the code", "These are methods made for the time of quantum computers. Their name in the code does not prove that they are in use."},
	{"unknown", "Open questions", "The check cannot tell how these are used. Someone who knows the system has to say."},
}

// listsMethods says if a check of a server gives a list of methods, and not
// connections.
func listsMethods(mode string) bool { return mode == "ssh" || mode == loginMode }

func partFor(run *engine.Run, item engine.Observation) string {
	switch {
	case !run.Counts(item):
		return ""
	case engine.NamesNewMethod(item), item.Result == engine.Ready:
		return "new"
	case slices.Contains(item.Risks, engine.WeakToday):
		return "weak"
	case item.Result == engine.AtRisk:
		return "quantum"
	}
	return "unknown"
}

func methodWords(item engine.Observation) string {
	words := item.Algorithm
	if item.Package != "" {
		words = strings.TrimSpace(item.Package + " " + item.Version)
	} else if words == "" {
		words = "Method not named"
	}
	if item.Parameter != "" {
		words += " " + item.Parameter
	}
	if item.Bits != 0 {
		words += fmt.Sprintf(", %d bits", item.Bits)
	}
	return words
}

// sentence starts a reason with a capital letter.
func sentence(text string) string {
	if text == "" {
		return ""
	}
	return strings.ToUpper(text[:1]) + text[1:]
}

// comparisonProfile is the connection with older methods only.
const comparisonProfile = "classical-comparison"

// profileWords says what each kind of connection offered.
var profileWords = map[string]string{
	"hybrid-tls13": "With a post quantum method offered", comparisonProfile: "With older methods only, to compare",
}

func placeWords(item engine.Observation) string {
	if item.Line > 0 {
		return fmt.Sprintf("%s:%d", item.Locator, item.Line)
	}
	return item.Locator
}

func shareOf(run *engine.Run, credit bool) shared {
	website, server := len(run.Profiles) != 0 || run.Watch != nil, listsMethods(run.Mode) // Mail counts as a website: both show connections.
	out := shared{
		Title: "Cryptography in this code", Scope: "A folder of source code", Date: run.StartedAt.UTC().Format("2 January 2006, 15:04 UTC"),
		Tool: "Quantum Check " + run.Build, Revision: run.SourceRevision, Limits: run.Limitations, Credit: credit, Mail: run.Mode == "mail", Pages: run.Mode == loginMode, Watched: run.Watch != nil, Computer: run.Computer != nil,
	}
	if run.Mode == "image" {
		out.Title, out.Scope = "Cryptography in this container image", "The files of a container image"
	} else if run.Mode == "program" {
		out.Title, out.Scope = "Cryptography in this software", "Compiled programs and the files that come with them"
	} else if run.Mode != "code" {
		out.Title, out.Scope = "Cryptography of "+run.Target, run.Target
	}
	if run.Progress != nil {
		out.Progress = &progressLine{}
		out.Progress.Count, out.Progress.Rest = progressSince(run.Progress)
		out.Progress.Count = sentence(out.Progress.Count)
	}
	if dates := run.OfficialDates; dates != nil {
		out.Official = &officialPart{On: longDay(dates.On), Note: datesNote, Read: dates.TextsRead, Passed: dates.Passed}
		for _, rule := range dates.Rules {
			out.Official.Rules = append(out.Official.Rules, officialLine{Name: rule.Publisher + ", " + rule.Name + ", " + rule.Part,
				Link: rule.Link, Words: ruleWords(dates.On, rule), Places: rule.Places})
		}
	}
	counts, groups := map[string]int{}, map[string][]group{}
	index := map[string]int{}
	ignored, contexts, named, inventory, open := 0, 0, 0, 0, 0
	for number, item := range run.Observations {
		switch {
		case item.Ignored:
			ignored++
		case item.Kind == engine.Named && !run.CountNames:
			named++
		case engine.MethodNotNamed(item) && item.Context == "":
			open++
		case item.Kind == engine.Inventory && item.Context == "":
			inventory++
		case !run.Counts(item):
			contexts++
		}
		if run.Counts(item) && item.NotAfter != "" {
			out.Dates = append(out.Dates, endDateOf(placeWords(item), item.Subject, item.NotAfter, item.Expiry, run.StartedAt))
		}
		part := partFor(run, item)
		if part == "" || website && item.Source != "mail_server" {
			continue // Connections have a part of their own.
		}
		counts[part]++
		one := group{Method: methodWords(item), Use: purposeWords[item.Purpose], Why: sentence(item.Reason), Replace: item.ReplaceWith}
		if item.RuleSource != "" {
			one.Why = strings.TrimSuffix(one.Why, ".") + ". " + sentence(ruleNote(item))
		}
		if item.OneOfSeveral { // The size stands in the method.
			one.Why = strings.TrimSuffix(one.Why, ".") + ". " + sentence(oneOfSeveral)
		}
		key := strings.Join([]string{part, one.Method, one.Use, one.Why, one.Replace}, "\x00")
		at, known := index[key]
		if !known {
			at = len(groups[part])
			index[key] = at
			groups[part] = append(groups[part], one)
		}
		places := []string{placeWords(item) + calledWords(item)}
		if server {
			places = item.OfferedNames
		}
		groups[part][at].Places = append(groups[part][at].Places, places...)
		groups[part][at].items = append(groups[part][at].items, number)
	}
	offered := false
	for _, entry := range run.TLS {
		one := connection{Name: entry.Profile, Exchange: entry.Group, Result: sentence(entry.Reason)}
		if words := profileWords[one.Name]; words != "" {
			one.Name = words
		}
		if entry.Server != "" {
			one.Name = entry.Server + ": " + strings.ToLower(one.Name[:1]) + one.Name[1:]
		}
		one.Protocol = strings.Trim(entry.Version+", "+entry.Cipher, ", ")
		if one.Exchange == "" {
			one.Exchange = "not seen"
		}
		offered = offered || entry.Result == engine.Ready
		if entry.PublicKey != "" {
			one.Certificate = fmt.Sprintf("%s, %d bits, signed with %s", entry.PublicKey, entry.PublicKeyBits, entry.Signature)
		}
		if entry.NotAfter != "" {
			one.Ends = endDateOf("", "", entry.NotAfter, entry.Expiry, run.StartedAt).words()
		}
		out.Connections = append(out.Connections, one)
	}
	if run.Watch != nil {
		out.Connections = watchedConnections(run.Watch)
	}
	if run.Newer != nil {
		out.Newer = sentence(newerWords(run.Newer))
		if name := run.Newer.Fix; fixes.Guide(name) != "" {
			out.NewerGuide = &guideLink{name, template.URL(fixes.Page + name + ".md")}
		}
	}
	most := 1
	for _, count := range counts {
		most = max(most, count)
	}
	parts := serverParts
	switch run.Mode {
	case loginMode:
		parts = loginParts
	case computerMode:
		parts = computerParts
	}
	for _, part := range sharedParts {
		if words, known := parts[part.kind]; known && (server || run.Mode == computerMode) {
			part.name, part.text = words.name, words.text
		}
		width := counts[part.kind] * 100 / most
		if counts[part.kind] != 0 {
			width = max(width, 1)
		}
		if !website && run.Computer == nil {
			out.Figures = append(out.Figures, figure{Name: part.name, Text: part.text, Kind: part.kind, Count: counts[part.kind], Width: width})
		}
		if len(groups[part.kind]) != 0 {
			slices.SortStableFunc(groups[part.kind], func(a, b group) int { return len(b.Places) - len(a.Places) })
			out.Sections = append(out.Sections, section{part.name, part.text, part.kind, groups[part.kind]})
		}
	}
	out.Headline = headline(counts)
	switch run.Mode {
	case "web":
		out.Headline = websiteHeadline(run, offered)
	case "mail":
		out.Headline = mailHeadline(run)
	case "ssh":
		out.Headline = sshHeadline(run)
	case loginMode:
		out.Headline, out.Steps = loginHeadline(run), plainSteps(loginSteps(run))
	case watchMode:
		out.Headline, out.Steps = watchHeadline(run), plainSteps(watchSteps(run))
	case computerMode:
		out.Headline, out.Steps, out.computerPage = computerHeadline(run), computerSteps(run, false), computerPageOf(run)
	}
	if !website {
		if !server && run.Mode != computerMode {
			out.Steps = plainSteps(nextSteps(run))
		}
		for _, name := range guides(run) {
			if fixes.Guide(name) != "" {
				out.Guides = append(out.Guides, guideLink{name, template.URL(fixes.Page + name + ".md")})
			}
		}
	}
	coverage := run.Coverage
	unit := "files"
	switch run.Mode {
	case "web":
		unit = "connections"
	case "ssh", "mail":
		unit = "servers"
	case loginMode:
		unit = "pages"
	case computerMode:
		unit = computerUnit
	case watchMode:
		if unit = "servers"; run.Watch != nil && run.Watch.Program == "" {
			unit = "visitors"
		}
	}
	out.Checked = append(out.Checked, fmt.Sprintf("%d of %d selected %s were checked.", coverage.Checked, coverage.Selected, unit))
	if run.Login != nil {
		if words := progressWords(run.Login); words != "" {
			out.Checked = append(out.Checked, words)
		}
		out.Checked = append(append(out.Checked, run.Login.Notes...), "Contacted: "+contactedWords(run.Login)+".")
	}
	if coverage.Excluded != 0 {
		out.Checked = append(out.Checked, many(coverage.Excluded, "entry is", "entries are")+" of a kind that this check does not read, or were left out on purpose.")
	}
	if words := coverage.NotReadWords(); words != "" {
		out.Checked = append(out.Checked, "Among them is source code that this version does not read: "+words+". This report says nothing about it.")
	}
	reasons := map[string]int{}
	for _, skip := range coverage.Skipped {
		at, known := reasons[skip.Reason]
		if !known {
			at = len(out.Gaps)
			reasons[skip.Reason] = at
			out.Gaps = append(out.Gaps, gap{Reason: skip.Reason})
		}
		out.Gaps[at].Count++
		out.Gaps[at].Places = append(out.Gaps[at].Places, skip.Locator)
	}
	stopped := slices.ContainsFunc(coverage.Skipped, func(gap engine.Skip) bool {
		return gap.Locator == engine.WholeTree && gap.Reason != engine.NothingToCheck
	})
	switch {
	case stopped:
		out.Partial = "The check stopped before it saw every file, so this report is not complete."
		out.Checked[0] = many(coverage.Checked, "file was", "files were") + " checked before it stopped. Nobody knows how many are left."
	case len(coverage.Skipped) != 0:
		out.Partial = many(len(coverage.Skipped), "part", "parts") + " could not be checked, so this report is not complete."
	}
	if run.ListedOnly {
		out.Limited = true
		out.Scope = "Only " + many(len(run.Listed), "listed file", "listed files") + " of a folder of source code"
		out.Checked = append(out.Checked, "This check was limited to a list of files. The other files of the folder were not checked.")
	}
	if contexts != 0 {
		out.NotCounted = append(out.NotCounted, many(contexts, "finding is", "findings are")+" in tests, examples or copied libraries.")
	}
	if ignored != 0 {
		out.NotCounted = append(out.NotCounted, many(ignored, "finding is", "findings are")+" marked as accepted by the owners of the code.")
	}
	if named != 0 && run.Mode == loginMode {
		out.NotCounted = append(out.NotCounted, many(named, "kind of key", "kinds of key")+" for ML-DSA, because "+loginNamed+".")
	} else if named != 0 {
		out.NotCounted = append(out.NotCounted, many(named, "method is", "methods are")+" only named, in a list or a setting, and not seen in use.")
	}
	if inventory != 0 {
		out.NotCounted = append(out.NotCounted, many(inventory, "use", "uses")+" of methods such as AES and SHA-256, which the text and JSON reports list for a full inventory.")
	}
	if open != 0 {
		out.NotCounted = append(out.NotCounted, many(open, "call", "calls")+" where the method is not clear from the code. The text and JSON reports list the places, because a person has to look there for a full list.")
	}
	return out
}

func headline(counts map[string]int) string {
	weak, quantum := counts["weak"], counts["quantum"]
	var parts []string
	if weak != 0 {
		parts = append(parts, many(weak, "place uses a method that is", "places use methods that are")+" weak already today")
	}
	if quantum != 0 {
		parts = append(parts, many(quantum, "place uses a method", "places use methods")+" that a large quantum computer could break")
	}
	if len(parts) != 0 {
		return strings.Join(parts, ", and ") + "."
	}
	if counts["unknown"] != 0 {
		return "Nothing at risk was named, but " + many(counts["unknown"], "open question needs", "open questions need") + " a person."
	}
	return "Nothing at risk was found in what was checked."
}

func websiteHeadline(run *engine.Run, offered bool) string {
	switch {
	case offered:
		return "This website agreed on a key with a post quantum method in our connection."
	case run.Coverage.Checked == 0:
		return "The connections to this website could not be checked."
	case len(run.Coverage.Skipped) != 0:
		return "No connection with a post quantum key exchange was seen, and part of the check did not finish."
	}
	return "This website did not agree on a key with a post quantum method in our connection."
}

func sshHeadline(run *engine.Run) string {
	switch {
	case run.SSH == nil:
		return "This SSH server could not be checked."
	case run.SSH.Result == engine.Ready:
		return "This SSH server offers a key exchange with a post quantum method."
	case run.SSH.Result == engine.AtRisk:
		return "This SSH server offers no key exchange with a post quantum method."
	}
	return "This SSH server offers key exchanges that this check cannot judge."
}

func mailHeadline(run *engine.Run) string {
	ready, plain := map[string]bool{}, 0
	for _, entry := range run.TLS {
		if entry.Result == engine.Ready {
			ready[entry.Server] = true
		}
	}
	for _, item := range run.Observations {
		if item.Source == "mail_server" {
			plain++
		}
	}
	checked := run.Coverage.Checked
	if checked == 0 {
		return "No mail server of this domain could be checked."
	}
	text := fmt.Sprintf("%d of %s agreed on a key with a post quantum method in our connection", len(ready), many(checked, "checked mail server", "checked mail servers"))
	if plain != 0 {
		text += ", and " + many(plain, "offers", "offer") + " no encryption"
	}
	return text + "."
}

func endDateOf(where, who, notAfter, expiry string, now time.Time) endDate {
	date, _, _ := strings.Cut(notAfter, "T")
	out := endDate{Where: where, Who: who, Until: date}
	if expiry != "" {
		out.Note = expiryNote(expiry, notAfter, now)
	}
	return out
}

func (d endDate) words() string {
	if d.Note != "" {
		return d.Note
	}
	return "valid until " + d.Until
}

// HTML gives the report as one file for people who do not read code. It loads
// nothing and runs no script.
func HTML(run *engine.Run, credit bool) ([]byte, error) {
	var out bytes.Buffer
	page := shareOf(run, credit)
	if page.Computer {
		page.Sections = withoutListed(run, page.Sections)
	}
	err := shareTemplate.Execute(&out, page)
	return out.Bytes(), err
}

const pictureNote = "Counts of what was checked. No grade and no promise."

// Picture gives the counts as a small SVG picture.
func Picture(run *engine.Run, credit bool) ([]byte, error) {
	data := shareOf(run, credit)
	if data.Computer {
		return computerPicture(data)
	}
	if len(data.Figures) == 0 {
		data.Sections = nil // The picture shows the connections.
		for _, entry := range data.Connections {
			kind := "unknown"
			if strings.Contains(entry.Exchange, "MLKEM") {
				kind = "new"
			}
			data.Figures = append(data.Figures, figure{Name: entry.Exchange, Text: entry.Name, Kind: kind})
		}
	}
	for i := range data.Figures {
		data.Figures[i].Y = 118 + i*42
		data.Figures[i].Width = data.Figures[i].Width * 3
	}
	if data.Partial == "" {
		data.Partial = pictureNote
		if len(data.Connections) != 0 {
			data.Partial = "One connection of each kind. No grade and no promise."
			if data.Watched {
				data.Partial = "What was seen in one run. No grade and no promise."
			}
		}
	}
	var out bytes.Buffer
	err := pictureTemplate.Execute(&out, struct {
		shared
		Height, Foot, End int
	}{data, 118 + len(data.Figures)*42 + 52, 118 + len(data.Figures)*42 + 4, 118 + len(data.Figures)*42 + 28})
	return out.Bytes(), err
}
