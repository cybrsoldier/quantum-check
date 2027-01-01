// SPDX-License-Identifier: Apache-2.0

package compare

import (
	"cmp"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A Change is a finding that both files have and that is not the same.
type Change struct {
	Old  Finding  `json:"old"`
	New  Finding  `json:"new"`
	What []string `json:"what"`
}

// A Result is what is new, changed and gone between two files.
type Result struct {
	SchemaVersion string    `json:"schema_version"`
	Old           Side      `json:"old"`
	New           Side      `json:"new"`
	Added         []Finding `json:"added"`
	Changed       []Change  `json:"changed"`
	Gone          []Finding `json:"gone"`
	NotRechecked  []Finding `json:"could_not_recheck"` // The new check did not read their place, or does not say so.
	Same          int       `json:"same"`
	NewRisks      int       `json:"new_at_risk"`
	Notes         []string  `json:"notes,omitempty"`

	became []Outcome // Of each finding in the old file.
}

// What became of a finding.
const (
	Gone          = "gone"
	NoLongerCount = "no_longer_counted" // It has a mark now, or it is only for the inventory.
	Repaired      = "repaired"          // It is still there, and what was weak about it is not.
	StillThere    = "still_there"
	Moved         = "moved" // Not there any more, and the same is new in another file.
	Differs       = "changed"
	NotRechecked  = "could_not_recheck"
)

// An Outcome is what the new file says about a finding of the old one.
type Outcome struct {
	State string
	What  []string // What is different, when it changed.
}

// Became says what became of the finding with this number in the old file.
func (r *Result) Became(at int) Outcome {
	if at < 0 || at >= len(r.became) || r.became[at].State == "" {
		return Outcome{State: NotRechecked}
	}
	return r.became[at]
}

// weak says if a finding has to change now, because of its method or its last day.
func (f Finding) weak() bool {
	return slices.Contains(f.Risks, engine.WeakToday) || f.poor || f.expiry != ""
}

// repairedBy says if the same place is good now: a larger key, a renewed
// certificate or a connection with a new method.
func (f Finding) repairedBy(now Finding) bool {
	switch {
	case now.weak(), f.Bits != 0 && now.Bits == 0, f.expiry != "" && (now.NotAfter == "" || now.NotAfter == f.NotAfter):
		return false
	}
	return f.weak() || f.Result == engine.AtRisk && now.Result == engine.Ready
}

// canStillHave says if a finding without an old one can be this old one, in
// another line: it is weak in the same place, or nobody knows its size.
func (s *Side) canStillHave(partner []int) func(Finding) bool {
	type spot struct{ place, method, kind string }
	weak, unsized := map[spot]bool{}, map[spot]bool{}
	for i, f := range s.found {
		if partner[i] == 0 {
			at := spot{f.place, f.Method, f.kind}
			weak[at], unsized[at] = weak[at] || f.weak(), unsized[at] || f.Bits == 0
		}
	}
	return func(before Finding) bool {
		at := spot{before.place, before.Method, before.kind}
		return weak[at] || unsized[at] && before.Bits != 0
	}
}

// value is what one line can have in more than one way, and what its key does
// not say: a size that stands in another line, and if the finding has a mark or
// is in a test. Two lines with the same words must not change places.
func (f Finding) value() string {
	return strings.Join([]string{f.Protocol, f.Parameter, strconv.Itoa(f.Bits), f.context, strconv.FormatBool(f.settled)}, "\x00")
}

func (f Finding) atRisk() bool { return f.Counts && f.Result == engine.AtRisk }

// Words are the place and the name of a finding, as the comparison writes them.
func (f Finding) Words() string {
	place := f.Where
	if place == "" {
		place = "no place given"
	}
	if f.Line > 0 {
		place += fmt.Sprintf(":%d", f.Line)
	}
	return place + " · " + f.name()
}

// name is the method or the library, as one text for a person.
func (f Finding) name() string {
	parts := []string{}
	for _, text := range []string{f.Method, f.Protocol, f.Package, f.Parameter} {
		if text != "" {
			parts = append(parts, text)
		}
	}
	if f.Bits != 0 {
		parts = append(parts, strconv.Itoa(f.Bits)+" bits")
	}
	if len(parts) == 0 {
		return "unknown method"
	}
	return strings.Join(parts, " ")
}

// Compare finds each entry of the old file in the new one, with the most
// certain way first: the match key that both reports have, then the place with
// the method, then the place with the purpose.
func Compare(old, fresh *Side) *Result {
	out := &Result{SchemaVersion: "1", Old: *old, New: *fresh, Added: []Finding{}, Changed: []Change{}, Gone: []Finding{}, NotRechecked: []Finding{}, became: make([]Outcome, len(old.found))}
	nameless := 0
	if old.Format != fresh.Format || old.partial || fresh.partial {
		// Not every inventory has an entry for a finding without a method, or
		// for a method that is only named.
		both := []*Side{old, fresh}
		for i, side := range both {
			named := *side
			named.found = slices.DeleteFunc(slices.Clone(side.found), func(f Finding) bool { return f.unlisted })
			nameless, both[i] = max(nameless, len(side.found)-len(named.found)), &named
		}
		old, fresh = both[0], both[1]
	}
	join := func(parts ...string) string { return strings.Join(parts, "\x00") }
	partner := make([]int, len(fresh.found)) // The old finding of each new one, plus one.
	used := make([]bool, len(old.found))
	pair := func(key func(Finding) string) {
		waiting := map[string][]int{}
		for i, item := range old.found {
			if name := key(item); !used[i] && name != "" {
				waiting[name] = append(waiting[name], i)
			}
		}
		for i, item := range fresh.found {
			name := key(item)
			if list := waiting[name]; partner[i] == 0 && name != "" && len(list) != 0 {
				partner[i], used[list[0]], waiting[name] = list[0]+1, true, list[1:]
			}
		}
	}
	ours := old.Format != "other_inventory" && fresh.Format != "other_inventory"
	if old.Format == "report" && fresh.Format == "report" {
		pair(func(f Finding) string {
			if f.key == "" {
				return ""
			}
			return join(f.key, f.value())
		})
		pair(func(f Finding) string { return f.key })
		if plain := !engine.KnowsChoices(old.Rules); old.Rules != fresh.Rules && (plain || !old.called) { // One finding of an older version can be several, one for each value that callers give or the code chooses from.
			type oldLine struct {
				found []int       // As many as there are with the same text.
				taken map[int]int // By the lines of the other check.
				calls engine.KnownCalls
			}
			lines := map[string]*oldLine{}
			for i, item := range old.found {
				if name := join(item.key, item.Method); item.key != "" && item.line == "" {
					if lines[name] == nil {
						lines[name] = &oldLine{taken: map[int]int{}}
					}
					lines[name].found = append(lines[name].found, i)
					lines[name].calls.Before(item.callers, item.more)
				}
			}
			for _, item := range fresh.found {
				if line := lines[join(item.line, item.Method)]; item.line != "" && line != nil {
					line.calls.Now(item.callers)
				}
			}
			for i, item := range fresh.found {
				line := lines[join(item.line, item.Method)]
				if item.line == "" || line == nil {
					continue
				}
				at, taken := line.taken[item.Line]
				if !taken {
					if at = len(line.taken); at >= len(line.found) {
						continue // One more with the same text is new.
					}
					line.taken[item.Line] = at
				}
				if partner[i] == 0 && (!old.called || line.calls.Have(item.callers, item.several)) {
					partner[i], used[line.found[at]] = line.found[at]+1, true
				}
			}
		}
	}
	if old.Format == "report" && fresh.Format == "report" && !engine.NamesRareCurves(old.Rules) {
		nameless := map[string]int{} // An older version has all rare curves of one line as one finding.
		for i, item := range old.found {
			if item.Method == "ECC" && item.Parameter == "" && item.Bits == 0 && item.key != "" {
				nameless[cmp.Or(item.line, item.key)] = i + 1
			}
		}
		for i, item := range fresh.found {
			name, _ := engine.RareCurve(item.Parameter)
			if at := nameless[item.line]; partner[i] == 0 && item.line != "" && name != "" && at != 0 {
				partner[i], used[at-1] = at, true
			}
		}
	}
	kind := func(f Finding) string {
		if ours {
			return f.kind
		}
		return ""
	}
	// The line tells the same method in one file apart before it is left out.
	if ours {
		pair(func(f Finding) string {
			return join("line", f.place, f.Method, f.Package, f.value(), strconv.Itoa(f.Line), f.kind)
		})
		pair(func(f Finding) string { return join("method", f.place, f.Method, f.Package, f.value(), f.kind) })
	}
	pair(func(f Finding) string {
		return join("line", f.place, f.Method, f.Protocol, f.Parameter, f.Package, strconv.Itoa(f.Bits), strconv.Itoa(f.Line), kind(f))
	})
	pair(func(f Finding) string {
		return join("method", f.place, f.Method, f.Protocol, f.Parameter, f.Package, strconv.Itoa(f.Bits), kind(f))
	})
	pair(func(f Finding) string { return join("name", f.place, f.Method, f.Package, kind(f)) })
	if ours {
		// A connection or a certificate of a website is one thing, whatever it uses.
		pair(func(f Finding) string {
			if f.kind != "tls" && f.kind != "tls_certificate" {
				return ""
			}
			return join("connection", f.place, f.kind)
		})
	}

	readBefore, readNow := old.covers(fresh), fresh.covers(old)
	for i, item := range fresh.found { // A size can come from a call in a file that was not read now. Then these are two findings.
		if at := partner[i] - 1; at >= 0 && len(old.found[at].callers) != 0 && old.found[at].repairedBy(item) && !readNow(old.found[at]) {
			partner[i], used[at] = 0, false
		}
	}
	canStillHave := fresh.canStillHave(partner)
	sameRules := ours && old.Rules == fresh.Rules
	described, unread := 0, 0
	for i, item := range fresh.found {
		if partner[i] == 0 {
			if !old.silent && !readBefore(item) {
				unread++
			}
			if item.atRisk() {
				out.NewRisks++
			}
			out.Added = append(out.Added, item)
			continue
		}
		before := old.found[partner[i]-1]
		what := differences(before, item, old.Format == fresh.Format)
		out.became[before.at] = Outcome{State: StillThere}
		if len(what) == 0 {
			if before.Purpose != item.Purpose && ours {
				described++
			}
			out.Same++
			continue
		}
		if item.atRisk() && !before.atRisk() {
			out.NewRisks++
		}
		out.Changed = append(out.Changed, Change{before, item, what})
		out.became[before.at] = Outcome{State: Differs, What: what}
		switch {
		case before.Counts && !item.Counts && ours && old.counts(item): // Only the options of the two checks differ.
			if len(what) == 1 {
				out.became[before.at] = Outcome{State: StillThere}
			}
		case before.Counts && !item.Counts:
			out.became[before.at] = Outcome{State: NoLongerCount}
		case !before.repairedBy(item):
		case before.NotAfter != "" && (old.Format != "report" || fresh.Format != "report"): // An inventory does not say what is wrong with a certificate.
		case canStillHave(before):
		default:
			out.became[before.at] = Outcome{State: Repaired, What: what}
		}
	}
	for i, item := range old.found {
		if used[i] {
			continue
		}
		if !readNow(item) {
			out.NotRechecked = append(out.NotRechecked, item)
			out.became[item.at] = Outcome{State: NotRechecked}
			continue
		}
		out.Gone = append(out.Gone, item)
		out.became[item.at] = Outcome{State: Gone}
	}

	note := func(text string, values ...any) { out.Notes = append(out.Notes, fmt.Sprintf(text, values...)) }
	if !ours {
		note("At least one file is an inventory of another tool, so entries are matched by place and method only. Two tools can name one method in two ways, and then it is listed as new and as missing in the new file.")
	} else if old.Format != "report" || fresh.Format != "report" {
		note("An inventory has no match keys and does not say which findings count, so entries are matched by place and method, and all of them count. Two JSON reports give a more exact comparison.")
	}
	if ours && !sameRules {
		note("The files come from %s and %s. A newer version finds more and names some things more exactly, so part of what is new can be old code. To see only changes in the code, check both versions of it with one version of the tool.", tool(old), tool(fresh))
	}
	if ours && old.Mode != fresh.Mode {
		note("One file is from a check of kind %q and the other one of kind %q, so little in them can match.", old.Mode, fresh.Mode)
	} else if old.Target != fresh.Target && old.Target != "" && fresh.Target != "" {
		note("The files are about two targets: %s and %s.", old.Target, fresh.Target)
	}
	if described != 0 {
		note("%d findings are the same but have another purpose in the new file. They are counted as the same.", described)
	}
	if old.Gaps != 0 || fresh.Gaps != 0 {
		note("Parts that could not be checked: %d in the old file and %d in the new one.", old.Gaps, fresh.Gaps)
	}
	if old.scope.ListedOnly || fresh.scope.ListedOnly {
		note("At least one check looked only at a list of files.")
	}
	if nameless != 0 {
		note("%d findings have no method, or are only a name in a list. Not every inventory has these, so they are not compared.", nameless)
	}
	if unread != 0 {
		note("%d new findings are in files that the old check did not read, so they can be old.", unread)
	}
	if missing := len(out.NotRechecked); missing != 0 && fresh.silent {
		note("%d entries of the old file are not in the new one. They can be gone, but the new file does not say which places were read. Two JSON reports of Quantum Check do, and so does an inventory from version 0.20.0 on.", missing)
	} else if missing != 0 {
		note("Findings of the old file that the new check did not look for again, or had no room for: %d. They are not listed as gone.", missing)
	}
	if fresh.empty && len(out.NotRechecked) != 0 {
		note("The new check found no file that it can read. Look if it checked the right folder.")
	}
	if len(old.found) != 0 && out.Same == 0 && len(out.Changed) == 0 {
		if len(fresh.found) != 0 {
			note("Nothing matches. Check that both files are about the same project and the same folder.")
		} else if len(out.Gone) != 0 {
			note("Nothing of the old file is left. That is right only when both checks read the same folder: the old one read %d files and the new one %d.", old.checked, fresh.checked)
		}
	}
	if ours {
		out.follow(old, fresh)
	}
	return out
}

// follow looks where findings went that are not in their place any more. A
// folder with a new name repairs nothing, and neither does code that is in
// another file now. When the new check read only a folder of the old one, or
// another project, nobody has looked at all of the old places again.
func (r *Result) follow(old, fresh *Side) {
	taken, moved, went := make([]bool, len(r.Added)), 0, map[int]string{}
	reports := old.Format == "report" && fresh.Format == "report"
	for _, where := range []func(f Finding) string{
		func(f Finding) string { return path.Base(f.Where) + ":" + strconv.Itoa(f.Line) },
		func(f Finding) string { return path.Base(f.Where) },
		func(f Finding) string { return strconv.Itoa(f.Line) },
		func(Finding) string { return "" },
	} {
		// What names the same thing, in a file or a line with the same name.
		alike := func(f Finding) string {
			name := []string{where(f), f.Method, f.Protocol, f.Parameter, strconv.Itoa(f.Bits), f.Package, f.kind, f.status, f.Purpose}
			if reports { // An inventory does not say it.
				name = append(name, f.fingerprint)
			}
			return strings.Join(name, "\x00")
		}
		type group struct {
			name   string
			counts bool // A copy in a test does not, unless only the options differ.
		}
		added := map[group][]int{}
		for i, now := range r.Added {
			if !taken[i] && (now.Line != 0 || now.fingerprint != "") {
				to := group{alike(now), now.Counts || old.counts(now)}
				added[to] = append(added[to], i)
			}
		}
		for _, item := range r.Gone {
			if item.Line == 0 && item.fingerprint == "" || r.became[item.at].State != Gone {
				continue
			}
			from := group{alike(item), item.Counts}
			if len(added[from]) == 0 && !item.Counts {
				from.counts = true
			}
			if len(added[from]) == 0 || r.Added[added[from][0]].place == item.place {
				continue
			}
			i := added[from][0]
			now := r.Added[i]
			taken[i], added[from] = true, added[from][1:]
			moved++
			went[item.at] = now.Where
			place := now.Where
			if now.Line != 0 {
				place += ":" + strconv.Itoa(now.Line)
			}
			r.became[item.at] = Outcome{State: Moved, What: []string{"now in " + place}}
		}
	}
	if !reports || r.Same != 0 || len(r.Changed) != 0 {
		return
	}
	// src/a.py is now a.py: the new check read only the folder src.
	inside, other := "", moved == 0 && old.checked >= fresh.checked+manyFiles && old.checked >= 2*fresh.checked
	for _, item := range r.Gone {
		if to, here := went[item.at]; here {
			if folder, cut := strings.CutSuffix(item.Where, "/"+to); cut {
				inside = folder + "/"
			}
			other = other || engine.HiddenLocator(item.Where) || engine.HiddenLocator(to)
		}
	}
	for _, item := range r.Gone {
		if r.became[item.at].State == Gone && (other || inside != "" && !strings.HasPrefix(item.Where, inside)) {
			r.became[item.at] = Outcome{State: NotRechecked}
		}
	}
}

// manyFiles is how many fewer files say that a check read another folder, when
// it read less than half of them. In a small project, some files can go.
const manyFiles = 10

func tool(side *Side) string {
	if side.Tool == "" {
		return "an unnamed version"
	}
	return side.Tool
}

// expiryWords are about the last day of a certificate, on the day of a check.
var expiryWords = map[string]string{"": "still valid", engine.Expired: "has expired", engine.EndsSoon: "ends soon"}

// differences says in words what is not the same. What only one kind of file
// has is left out when the two are of different kinds.
func differences(old, fresh Finding, sameFormat bool) []string {
	var what []string
	say := func(name, before, after string) {
		if before == after {
			return
		}
		if before == "" {
			before = "not stated"
		}
		if after == "" {
			after = "not stated"
		}
		what = append(what, name+": "+before+" to "+after)
	}
	say("method", old.Method, fresh.Method)
	if old.Protocol != "" && fresh.Protocol != "" {
		say("TLS version", old.Protocol, fresh.Protocol)
	}
	if sameFormat || old.Parameter != "" && fresh.Parameter != "" {
		say("parameter", old.Parameter, fresh.Parameter)
	}
	if old.Bits != fresh.Bits {
		size := func(bits int) string {
			if bits == 0 {
				return ""
			}
			return strconv.Itoa(bits) + " bits"
		}
		say("key size", size(old.Bits), size(fresh.Bits))
	}
	say("version", old.Version, fresh.Version)
	if sameFormat || old.Result != "" && fresh.Result != "" {
		say("result", old.Result, fresh.Result)
	}
	if !slices.Equal(old.Risks, fresh.Risks) && old.Result == fresh.Result && old.Result != "" {
		say("risk", strings.Join(old.Risks, " and "), strings.Join(fresh.Risks, " and "))
	}
	say("valid until", old.NotAfter, fresh.NotAfter)
	if sameFormat && old.expiry != fresh.expiry && old.NotAfter == fresh.NotAfter {
		say("certificate", expiryWords[old.expiry], expiryWords[fresh.expiry])
	}
	if sameFormat && old.Counts != fresh.Counts {
		say("counts", strconv.FormatBool(old.Counts), strconv.FormatBool(fresh.Counts))
	}
	return what
}

// Write gives the result as text for a person.
func (r *Result) Write(w io.Writer) error {
	var out strings.Builder
	out.WriteString("Quantum Check · what changed\n")
	side := func(name string, one Side) {
		fmt.Fprintf(&out, "%s: %s", name, tool(&one))
		if !one.Made.IsZero() {
			fmt.Fprintf(&out, " · %s", one.Made.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
		fmt.Fprintf(&out, " · %d entries\n", one.Findings)
	}
	side("Old", r.Old)
	side("New", r.New)
	line := func(item Finding) {
		fmt.Fprintf(&out, "  %s", item.Words())
		if item.Purpose != "" && item.Purpose != engine.Unknown {
			fmt.Fprintf(&out, " · %s", item.Purpose)
		}
		if item.Result != "" {
			fmt.Fprintf(&out, " · %s", item.Result)
		}
		if !item.Counts && item.kind != "tls_certificate" {
			out.WriteString(", not counted")
		}
		out.WriteString("\n")
	}
	fmt.Fprintf(&out, "\nnew: %d\n", len(r.Added))
	for _, item := range r.Added {
		line(item)
	}
	fmt.Fprintf(&out, "\nchanged: %d\n", len(r.Changed))
	for _, item := range r.Changed {
		line(item.New)
		fmt.Fprintf(&out, "    %s\n", strings.Join(item.What, " · "))
	}
	fmt.Fprintf(&out, "\ngone: %d\n", len(r.Gone))
	for _, item := range r.Gone {
		line(item)
	}
	fmt.Fprintf(&out, "\ncould not recheck: %d\n", len(r.NotRechecked))
	for _, item := range r.NotRechecked {
		line(item)
	}
	fmt.Fprintf(&out, "\nthe same: %d\nnew at risk: %d\n", r.Same, r.NewRisks)
	for _, text := range r.Notes {
		fmt.Fprintf(&out, "  Note: %s\n", text)
	}
	_, err := io.WriteString(w, out.String())
	return err
}
