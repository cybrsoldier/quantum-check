// SPDX-License-Identifier: Apache-2.0

package compare

import (
	"fmt"
	"io"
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
	Same          int       `json:"same"`
	NewRisks      int       `json:"new_at_risk"`
	Notes         []string  `json:"notes,omitempty"`
}

func (f Finding) atRisk() bool { return f.Counts && f.Result == engine.AtRisk }

// name is the method or the library, as one text for a person.
func (f Finding) name() string {
	parts := []string{}
	for _, text := range []string{f.Method, f.Package, f.Parameter} {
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
	out := &Result{SchemaVersion: "1", Old: *old, New: *fresh, Added: []Finding{}, Changed: []Change{}, Gone: []Finding{}}
	nameless := 0
	if (old.Format == "report") != (fresh.Format == "report") {
		// An inventory has no entry for a finding without a method, or for a
		// method that is only named.
		both := []*Side{old, fresh}
		for i, side := range both {
			if side.Format == "report" {
				named := *side
				named.found = slices.DeleteFunc(slices.Clone(side.found), func(f Finding) bool { return f.unlisted })
				nameless, both[i] = len(side.found)-len(named.found), &named
			}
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
	kind := func(f Finding) string {
		if ours {
			return f.kind
		}
		return ""
	}
	// The line tells the same method in one file apart before it is left out.
	pair(func(f Finding) string {
		return join("line", f.place, f.Method, f.Parameter, f.Package, strconv.Itoa(f.Bits), strconv.Itoa(f.Line), kind(f))
	})
	pair(func(f Finding) string {
		return join("method", f.place, f.Method, f.Parameter, f.Package, strconv.Itoa(f.Bits), kind(f))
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

	sameRules := ours && old.Rules == fresh.Rules
	described, unread, notRead := 0, 0, 0
	for i, item := range fresh.found {
		if partner[i] == 0 {
			if old.unread(item.Where) || !old.looks(item.Where) {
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
	}
	for i, item := range old.found {
		if used[i] {
			continue
		}
		if fresh.unread(item.Where) || !fresh.looks(item.Where) {
			notRead++
			continue
		}
		out.Gone = append(out.Gone, item)
	}

	note := func(text string, values ...any) { out.Notes = append(out.Notes, fmt.Sprintf(text, values...)) }
	if !ours {
		note("At least one file is an inventory of another tool, so entries are matched by place and method only. Two tools can name one method in two ways, and then it is listed as gone and as new.")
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
	if old.listed || fresh.listed {
		note("At least one check looked only at a list of files.")
	}
	if nameless != 0 {
		note("%d findings of the report have no method, or are only a name in a list. An inventory leaves these out, so they are not compared.", nameless)
	}
	if unread != 0 {
		note("%d new findings are in files that the old check did not read, so they can be old.", unread)
	}
	if notRead != 0 {
		note("%d findings of the old file are in places that the new check did not read. They are not listed as gone.", notRead)
	}
	if len(old.found) != 0 && len(fresh.found) != 0 && out.Same == 0 && len(out.Changed) == 0 {
		note("Nothing matches. Check that both files are about the same project and the same folder.")
	}
	return out
}

func tool(side *Side) string {
	if side.Tool == "" {
		return "an unnamed version"
	}
	return side.Tool
}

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
		place := item.Where
		if place == "" {
			place = "no place given"
		}
		if item.Line > 0 {
			place += fmt.Sprintf(":%d", item.Line)
		}
		fmt.Fprintf(&out, "  %s · %s", place, item.name())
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
	fmt.Fprintf(&out, "\nthe same: %d\nnew at risk: %d\n", r.Same, r.NewRisks)
	for _, text := range r.Notes {
		fmt.Fprintf(&out, "  Note: %s\n", text)
	}
	_, err := io.WriteString(w, out.String())
	return err
}
