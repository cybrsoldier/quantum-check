// SPDX-License-Identifier: Apache-2.0

package suppliers

import (
	"bytes"
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
)

// fromSPDX gives a list in the SPDX format the form of a CycloneDX list.
func fromSPDX(data []byte) ([]byte, error) {
	var list struct {
		Version  string `json:"spdxVersion"`
		Name     string `json:"name"`
		Creation struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages []struct {
			ID         string `json:"SPDXID"`
			Name       string `json:"name"`
			Version    string `json:"versionInfo"`
			References []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("is an SPDX list that could not be read: %w", err)
	}
	var parts []any
	for i, one := range list.Packages {
		part := map[string]any{"type": "library", "bom-ref": fmt.Sprintf("package-%d", i+1), "name": one.Name}
		if one.Version != "" {
			part["version"] = one.Version
		}
		for _, reference := range one.References {
			if reference.Type == "purl" {
				part["purl"] = reference.Locator
			}
		}
		parts = append(parts, part)
	}
	about := map[string]any{"component": map[string]any{"type": "application", "name": list.Name}}
	if list.Name == "" {
		delete(about, "component")
	}
	if list.Creation.Created != "" {
		about["timestamp"] = list.Creation.Created
	}
	for _, one := range list.Creation.Creators {
		if tool, found := strings.CutPrefix(one, "Tool: "); found {
			about["tools"] = map[string]any{"components": []any{map[string]any{"type": "application", "name": tool}}}
			break
		}
	}
	return json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": about, "components": parts})
}

// A Cell says how often one list has a method.
type Cell struct {
	Source  string `json:"source"`
	Entries int    `json:"entries"`
	Places  int    `json:"places"`
}

// A Row is one method over all lists.
type Row struct {
	Name  string   `json:"name"`
	Risk  string   `json:"risk,omitempty"`
	Sizes []string `json:"sizes,omitempty"`
	In    []Cell   `json:"in"`
}

// A Joined is all lists together.
type Joined struct {
	Made    time.Time      `json:"made"`
	Sources []*Source      `json:"sources"`
	Rows    []Row          `json:"methods"`
	Shared  []SharedAmount `json:"crypto_libraries"`
	Notes   []string       `json:"notes,omitempty"`
}

// A SharedAmount is a library with every version and list that has it.
type SharedAmount struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions,omitempty"`
	In       []string `json:"in"`
}

// Join puts the lists together. Two lists with one name get a number.
func Join(sources []*Source, now time.Time) *Joined {
	out := &Joined{Made: now.UTC(), Sources: sources, Rows: []Row{}, Shared: []SharedAmount{}}
	used := map[string]bool{}
	for _, one := range sources {
		name := one.Name
		for i := 2; used[one.Name]; i++ {
			one.Name = fmt.Sprintf("%s (%d)", name, i)
		}
		used[one.Name] = true
	}
	rows, libraries, once := map[string]int{}, map[string]int{}, seen{texts: map[string]bool{}}
	add := func(list *[]string, key, text string) {
		if text != "" && once.add(key, text) {
			*list = append(*list, text)
		}
	}
	for _, one := range sources {
		for _, method := range one.Methods {
			key := method.Risk + "\x00" + method.Name
			at, known := rows[key]
			if !known {
				at = len(out.Rows)
				rows[key] = at
				out.Rows = append(out.Rows, Row{Name: method.Name, Risk: method.Risk})
			}
			row := &out.Rows[at]
			add(&row.Sizes, "size\x00"+key, method.Size)
			if last := len(row.In) - 1; last >= 0 && row.In[last].Source == one.Name {
				row.In[last].Entries += method.Count
				row.In[last].Places += len(method.Places)
			} else {
				row.In = append(row.In, Cell{one.Name, method.Count, len(method.Places)})
			}
		}
		for _, library := range one.Libraries {
			at, known := libraries[library.Name]
			if !known {
				at = len(out.Shared)
				libraries[library.Name] = at
				out.Shared = append(out.Shared, SharedAmount{Name: library.Name})
			}
			add(&out.Shared[at].Versions, "version\x00"+library.Name, library.Version)
			add(&out.Shared[at].In, "in\x00"+library.Name, one.Name)
		}
	}
	slices.SortStableFunc(out.Rows, func(a, b Row) int {
		if a.Risk != b.Risk {
			return riskOrder[a.Risk] - riskOrder[b.Risk]
		}
		if len(a.In) != len(b.In) {
			return len(b.In) - len(a.In)
		}
		return strings.Compare(a.Name, b.Name)
	})
	for i := range out.Rows {
		slices.SortFunc(out.Rows[i].Sizes, sizeOrder)
	}
	for i := range out.Shared {
		slices.Sort(out.Shared[i].Versions)
	}
	slices.SortStableFunc(out.Shared, func(a, b SharedAmount) int {
		if len(a.In) != len(b.In) {
			return len(b.In) - len(a.In)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func sizeOrder(a, b string) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

// groupTitles are the headings of the methods, by their risk.
var groupTitles = []struct{ risk, title, text string }{
	{Weak, "Weak today", "These can be attacked with the computers of today, or are too short."},
	{Quantum, "At risk from quantum computers", "A large quantum computer could break these."},
	{New, "Post quantum methods", "These are made to resist a quantum computer."},
	{"", "Other methods", "Listed for a full picture. A name alone does not say if it is used well."},
}

// Write prints the result for a terminal.
func (j *Joined) Write(w io.Writer) error {
	var out strings.Builder
	fmt.Fprintf(&out, "%s joined. %s.\n", many(len(j.Sources), "list", "lists"), j.Headline())
	for _, one := range j.Sources {
		fmt.Fprintf(&out, "\n%s\n  %s\n", one.Name, strings.Join(one.Facts(), ", "))
	}
	for _, group := range groupTitles {
		title := false
		for _, row := range j.Rows {
			if row.Risk != group.risk {
				continue
			}
			if !title {
				fmt.Fprintf(&out, "\n%s\n", group.title)
				title = true
			}
			fmt.Fprintf(&out, "  %s: %s\n", row.Title(), row.Where())
		}
	}
	if len(j.Shared) != 0 {
		out.WriteString("\nLibraries with cryptography\n")
		for _, one := range j.Shared {
			fmt.Fprintf(&out, "  %s: %s\n", one.Title(), strings.Join(one.In, ", "))
		}
	}
	for i, one := range slices.DeleteFunc(slices.Clone(j.Sources), func(one *Source) bool { return len(one.Ask) == 0 }) {
		if i == 0 {
			out.WriteString("\nWhat to ask your suppliers, and your own team\n")
		}
		fmt.Fprintf(&out, "  %s\n", one.Name)
		for _, question := range one.Ask {
			fmt.Fprintf(&out, "    - %s\n", question)
		}
	}
	for _, note := range j.Notes {
		fmt.Fprintf(&out, "\nNote: %s\n", note)
	}
	out.WriteString("\nThis is what the lists say. Nobody checked here if they are complete or true.\n")
	_, err := io.WriteString(w, out.String())
	return err
}

// Facts says what a list is, for one line.
func (s *Source) Facts() []string {
	out := []string{s.Kind}
	if s.Software != "" && s.Software != s.Name {
		out = append(out, "about "+s.Software)
	}
	if s.Tool != "" && s.Kind != OurReport {
		out = append(out, "made with "+s.Tool)
	}
	if s.Made.IsZero() {
		out = append(out, "no date")
	} else {
		out = append(out, s.Made.UTC().Format("2 January 2006"))
	}
	var names []string
	for _, one := range s.Methods {
		names = addOnce(names, one.Name)
	}
	if out = append(out, many(len(names), "method", "methods")); len(names) == 0 {
		out[len(out)-1] = "no methods named"
	}
	if len(s.Libraries) != 0 {
		out = append(out, many(len(s.Libraries), "library with cryptography", "libraries with cryptography"))
	}
	if len(s.Certificates) != 0 {
		out = append(out, many(len(s.Certificates), "certificate", "certificates"))
	}
	if s.LeftOut != 0 {
		out = append(out, many(s.LeftOut, "entry of test code left out", "entries of test code left out"))
	}
	return out
}

func many(count int, one, more string) string {
	if count == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", count, more)
}

// Title is the method with every size that the lists give.
func (r Row) Title() string {
	if len(r.Sizes) == 0 {
		return r.Name
	}
	return r.Name + " (" + strings.Join(r.Sizes, ", ") + ")"
}

// Where says which lists have the method.
func (r Row) Where() string {
	var parts []string
	for _, one := range r.In {
		parts = append(parts, one.Source+" ("+one.amount()+")")
	}
	return strings.Join(parts, ", ")
}

// Title is the library with its versions.
func (s SharedAmount) Title() string {
	return strings.TrimSpace(s.Name + " " + strings.Join(s.Versions, ", "))
}

// amount says how much a list has of a method. A list without places only has
// entries.
func (c Cell) amount() string {
	if c.Places == 0 {
		return many(c.Entries, "entry", "entries")
	}
	return many(c.Places, "place", "places")
}

// safeCell keeps a spreadsheet from reading a text as a formula.
func safeCell(text string) string {
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) {
		return "'" + text
	}
	return text
}

// CSV gives one row for each method, library and certificate of each list.
func (j *Joined) CSV() ([]byte, error) {
	var out bytes.Buffer
	out.WriteString("\ufeff") // Without it Excel shows some letters wrong.
	table := csv.NewWriter(&out)
	rows := [][]string{{"supplier", "software", "list_made", "kind", "name", "size", "written_as", "version", "weak_today", "quantum_risk", "entries", "places", "valid_until"}}
	yes := map[bool]string{true: "yes", false: "no"}
	for _, one := range j.Sources {
		made := ""
		if !one.Made.IsZero() {
			made = one.Made.UTC().Format("2006-01-02")
		}
		start := []string{one.Name, one.Software, made}
		for _, item := range one.Methods {
			quantum := item.Risk == Quantum || item.Risk == Weak && slices.Contains([]string{"RSA", "DSA", "DH", "ECC"}, item.Name)
			rows = append(rows, slices.Concat(start, []string{"method", item.Name, item.Size, strings.Join(item.Written, "; "), "", yes[item.Risk == Weak], yes[quantum],
				strconv.Itoa(item.Count), strings.Join(item.Places, "; "), ""}))
		}
		for _, item := range one.Libraries {
			rows = append(rows, slices.Concat(start, []string{"library", item.Name, "", "", item.Version, "", "", "", "", ""}))
		}
		for _, item := range one.Certificates {
			rows = append(rows, slices.Concat(start, []string{"certificate", item.Name, "", "", "", "", "", "", "", item.NotAfter}))
		}
	}
	for _, row := range rows {
		for i := range row {
			row[i] = safeCell(row[i])
		}
	}
	if err := table.WriteAll(rows); err != nil {
		return nil, fmt.Errorf("the table could not be written: %w", err)
	}
	return out.Bytes(), nil
}

// The names of fields in CycloneDX that hold the reference of another entry.
var referenceFields = map[string]bool{
	"bom-ref": true, "ref": true, "dependsOn": true, "provides": true, "signatureAlgorithmRef": true, "subjectPublicKeyRef": true, "algorithmRef": true,
	"cryptoRefArray": true, "algorithms": true, "encr": true, "integ": true, "ke": true, "prf": true, "auth": true, "algorithm": true,
}

// apart gives every reference in a list a start of its own, so that two lists
// can both have an entry named observation-000001.
func apart(value any, start, field string, known map[string]bool) any {
	switch item := value.(type) {
	case map[string]any:
		for name, inner := range item {
			item[name] = apart(inner, start, name, known)
		}
	case []any:
		for i := range item {
			item[i] = apart(item[i], start, field, known)
		}
	case string:
		if field == "bom-ref" || referenceFields[field] && known[item] {
			return start + item
		}
	}
	return value
}

// references collects the names of the entries, and with count gives a name to
// those that have none.
func references(list []any, count *int, found map[string]bool) {
	for _, one := range list {
		part, is := one.(map[string]any)
		if !is {
			continue
		}
		name, _ := part["bom-ref"].(string)
		for name == "" && count != nil {
			*count++
			if made := fmt.Sprintf("entry-%d", *count); !found[made] {
				name, part["bom-ref"] = made, made
			}
		}
		if name != "" {
			found[name] = true
		}
		inner, _ := part["components"].([]any)
		references(inner, count, found)
	}
}

// CBOM gives one CycloneDX list with all entries of all lists. Each list is an
// entry of its own that the entries of the list belong to. problems says
// what does not follow the standard; it is in the list as it is.
func (j *Joined) CBOM(build string) (data []byte, problems []string, err error) {
	var id [16]byte
	rand.Read(id[:])
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80 // A random UUID, RFC 9562.
	whole := func(components, dependencies []any) ([]byte, error) {
		doc := map[string]any{
			"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
			"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
			"metadata": map[string]any{"timestamp": j.Made.Format(time.RFC3339),
				"tools": map[string]any{"components": []any{map[string]any{"type": "application", "name": "quantum-check", "version": build}}}},
			"components": components, "dependencies": dependencies,
			"properties": []any{map[string]any{"name": "quantum-check:joinedLists", "value": strconv.Itoa(len(j.Sources))}},
		}
		data, err := json.MarshalIndent(doc, "", "  ")
		return append(data, '\n'), err
	}
	components, dependencies := []any{}, []any{}
	for i, one := range j.Sources {
		start := fmt.Sprintf("source-%d", i+1)
		list, _ := one.doc["components"].([]any)
		links, _ := one.doc["dependencies"].([]any)
		known, count := map[string]bool{}, 0
		references(list, nil, known)
		references(list, &count, known)
		list, _ = apart(list, start+"/", "", known).([]any)
		links, _ = apart(links, start+"/", "", known).([]any)
		owner := map[string]any{"type": "application", "bom-ref": start, "name": one.Name,
			"properties": []any{map[string]any{"name": "quantum-check:listKind", "value": one.Kind}}}
		if one.Software != "" {
			owner["description"] = one.Software
		}
		parts := []any{owner}
		var below []any
		for _, item := range list {
			part, is := item.(map[string]any)
			if !is {
				continue
			}
			below = append(below, part["bom-ref"])
			parts = append(parts, part)
		}
		kept := []any{map[string]any{"ref": start, "dependsOn": append([]any{}, below...)}}
		for _, link := range links {
			if part, is := link.(map[string]any); is && inside(part, start+"/", known) {
				kept = append(kept, part)
			}
		}
		alone, err := whole(parts, kept)
		if err != nil {
			return nil, nil, err
		}
		if cbom.Validate(alone) != nil {
			problems = append(problems, "The list "+one.Name+" does not fully follow the CycloneDX standard, so some tools may refuse the joined file.")
		}
		components, dependencies = append(components, parts...), append(dependencies, kept...)
	}
	data, err = whole(components, dependencies)
	if err == nil && len(problems) == 0 && len(j.Sources) > 1 && cbom.Validate(data) != nil {
		problems = append(problems, "The joined file does not fully follow the CycloneDX standard, so some tools may refuse it.")
	}
	return data, problems, err
}

// inside says if a relation is about an entry that is in the list. Some lists
// have relations of the software itself, which is no entry.
func inside(link map[string]any, start string, known map[string]bool) bool {
	has := func(value any) bool {
		name, _ := value.(string)
		name, found := strings.CutPrefix(name, start)
		return found && known[name]
	}
	if !has(link["ref"]) {
		return false
	}
	for _, field := range []string{"dependsOn", "provides"} {
		if list, is := link[field].([]any); is {
			link[field] = slices.DeleteFunc(list, func(value any) bool { return !has(value) })
		}
	}
	return true
}
