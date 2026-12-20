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

//go:embed picture.svg
var pictureText string

var (
	shareTemplate   = template.Must(template.New("report").Parse(shareText))
	pictureTemplate = template.Must(template.New("picture").Parse(pictureText))
)

type shared struct {
	Title, Scope, Date, Tool, Revision string
	Headline, Partial                  string
	Figures                            []figure
	Connections                        []connection
	Sections                           []section
	Dates                              []endDate
	Steps                              []string
	Guides                             []guideLink
	Checked                            []string
	Gaps                               []gap
	Limits                             []string
	NotCounted                         []string
	Credit                             bool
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
}

type connection struct{ Name, Exchange, Result, Certificate, Ends string }

type endDate struct{ Where, Who, Until, Note string }

type guideLink struct {
	Name string
	Link template.URL // Built from our own names only.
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

// profileWords says what each kind of connection offered.
var profileWords = map[string]string{
	"hybrid-tls13": "With a post quantum method offered", "classical-comparison": "With older methods only, to compare",
}

func placeWords(item engine.Observation) string {
	if item.Line > 0 {
		return fmt.Sprintf("%s:%d", item.Locator, item.Line)
	}
	return item.Locator
}

func shareOf(run *engine.Run, credit bool) shared {
	website := len(run.Profiles) != 0
	out := shared{
		Title: "Cryptography in this code", Scope: "A folder of source code", Date: run.StartedAt.UTC().Format("2 January 2006, 15:04 UTC"),
		Tool: "Quantum Check " + run.Build, Revision: run.SourceRevision, Limits: run.Limitations, Credit: credit,
	}
	if run.Mode != "code" {
		out.Title, out.Scope = "Cryptography of "+run.Target, run.Target
	}
	counts, groups := map[string]int{}, map[string][]group{}
	index := map[string]int{}
	ignored, contexts, named := 0, 0, 0
	for _, item := range run.Observations {
		switch {
		case item.Ignored:
			ignored++
		case item.Kind == engine.Named && !run.CountNames:
			named++
		case !run.Counts(item):
			contexts++
		}
		if run.Counts(item) && item.NotAfter != "" {
			out.Dates = append(out.Dates, endDateOf(placeWords(item), item.Subject, item.NotAfter, item.Expiry, run.StartedAt))
		}
		part := partFor(run, item)
		if part == "" || website {
			continue // The connections of a website have a part of their own.
		}
		counts[part]++
		one := group{Method: methodWords(item), Use: purposeWords[item.Purpose], Why: sentence(item.Reason), Replace: item.ReplaceWith}
		key := strings.Join([]string{part, one.Method, one.Use, one.Why, one.Replace}, "\x00")
		at, known := index[key]
		if !known {
			at = len(groups[part])
			index[key] = at
			groups[part] = append(groups[part], one)
		}
		groups[part][at].Places = append(groups[part][at].Places, placeWords(item))
	}
	offered := false
	for _, entry := range run.TLS {
		one := connection{Name: entry.Profile, Exchange: entry.Group, Result: sentence(entry.Reason)}
		if words := profileWords[one.Name]; words != "" {
			one.Name = words
		}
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
	most := 1
	for _, count := range counts {
		most = max(most, count)
	}
	for _, part := range sharedParts {
		if website {
			break
		}
		width := counts[part.kind] * 100 / most
		if counts[part.kind] != 0 {
			width = max(width, 1)
		}
		out.Figures = append(out.Figures, figure{Name: part.name, Text: part.text, Kind: part.kind, Count: counts[part.kind], Width: width})
		if len(groups[part.kind]) != 0 {
			slices.SortStableFunc(groups[part.kind], func(a, b group) int { return len(b.Places) - len(a.Places) })
			out.Sections = append(out.Sections, section{part.name, part.text, part.kind, groups[part.kind]})
		}
	}
	out.Headline = headline(counts)
	if website {
		out.Headline = websiteHeadline(run, offered)
	}
	if !website {
		out.Steps = nextSteps(run)
		for _, name := range guides(run) {
			if fixes.Guide(name) != "" {
				out.Guides = append(out.Guides, guideLink{name, template.URL(fixes.Page + name + ".md")})
			}
		}
	}
	coverage := run.Coverage
	unit := "files"
	if website {
		unit = "connections"
	}
	out.Checked = append(out.Checked, fmt.Sprintf("%d of %d selected %s were checked.", coverage.Checked, coverage.Selected, unit))
	if coverage.Excluded != 0 {
		out.Checked = append(out.Checked, many(coverage.Excluded, "entry is", "entries are")+" of a kind that this check does not read, or were left out on purpose.")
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
	if len(coverage.Skipped) != 0 {
		out.Partial = many(len(coverage.Skipped), "part", "parts") + " could not be checked, so this report is not complete."
	}
	if contexts != 0 {
		out.NotCounted = append(out.NotCounted, many(contexts, "finding is", "findings are")+" in tests, examples or copied libraries.")
	}
	if ignored != 0 {
		out.NotCounted = append(out.NotCounted, many(ignored, "finding is", "findings are")+" marked as accepted by the owners of the code.")
	}
	if named != 0 {
		out.NotCounted = append(out.NotCounted, many(named, "method is", "methods are")+" only named, in a list or a setting, and not seen in use.")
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
	err := shareTemplate.Execute(&out, shareOf(run, credit))
	return out.Bytes(), err
}

// Picture gives the counts as a small SVG picture.
func Picture(run *engine.Run, credit bool) ([]byte, error) {
	data := shareOf(run, credit)
	if len(data.Figures) == 0 {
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
		data.Partial = "Counts of what was checked. No grade and no promise."
		if len(data.Connections) != 0 {
			data.Partial = "One connection of each kind. No grade and no promise."
		}
	}
	var out bytes.Buffer
	err := pictureTemplate.Execute(&out, struct {
		shared
		Height, Foot, End int
	}{data, 118 + len(data.Figures)*42 + 52, 118 + len(data.Figures)*42 + 4, 118 + len(data.Figures)*42 + 28})
	return out.Bytes(), err
}
