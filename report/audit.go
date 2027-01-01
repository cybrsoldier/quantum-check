// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/csv"
	"fmt"
	"html/template"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The audit report is for somebody who has to show what was checked, what was
// found and what was not checked. It has the parts of the report to share, and
// each statement leads to the entries of findings.csv that it is made from.
//
//go:embed audit.html
var auditText string

var auditTemplate = template.Must(template.Must(template.New("audit").Parse(auditText)).Parse(styleText + computerText))

type auditPage struct {
	shared
	Work       []work
	NoWork     string // Why there is no work.
	OpenNote   string
	Rules      []ruleRow // With something to say. The others are in Unseen.
	Unseen     []ruleRow
	RulesRead  string
	Questions  []questionPage
	Uses       []use
	Fields     string // How many fields of the inventory are filled.
	Open       []openPlaces
	NamedOnly  string
	Accepted   []accepted
	Apart      []string // What does not count, by reason.
	Compared   []string
	Gone       []string
	Facts      []fact
	Files      []PackFile
	ReadsFiles bool
}

// PackFile is one file of the pack, for its list.
type PackFile struct{ Name, Holds string }

type work struct {
	Number           int
	Name, Text, When string
	Count            int
	Methods          string
	Refs             []string
}

type ruleRow struct {
	officialRule
	Found, Open int
	Refs        []string
	ToAdd       string
}

type use struct {
	Method, Use, State string
	Count              int
}

// Part is the place in the rule, as the start of a line.
func (r ruleRow) Part() string { return sentence(r.Where) }

type openPlaces struct {
	Reason string
	Count  int
	Places []string
}

type accepted struct{ Place, Method, Reason, How, Until string }

type fact struct{ Name, Value string }

const nistEnds = "Where the rules of NIST apply, before the end of 2032, and for elliptic curves below 384 bits before the end of 2027"

// whenWords says when each kind of work is due. The dates are those of the
// official rules in the report.
var whenWords = map[string]string{
	"secret": "Today", "old": "Now", "small": "Now", "expiry": "Now where the date has passed. For the others, before their end date",
	"dsa":       "Now",
	"curves":    "Before the end of 2027 where the rules of NIST apply",
	"agreement": "First of the work for quantum computers. Before the end of 2030 where the data is sensitive",
	"key":       "Begin now to find out. The change itself before the end of 2030 where the risk is high, and 2035 for the rest. " + nistEnds,
	"signature": "Before the end of 2030 where the risk is high, and 2035 for the rest. " + nistEnds,
	"contract":  "When the blockchain moves",
	"proof":     "Ask now",
	"unknown":   "Now. The answer can move it to another line",
}

// Audit gives the audit report as one page. The fields line is about the
// inventory file of the pack.
func Audit(run *engine.Run, credit bool, fields string, files []PackFile) ([]byte, error) {
	page := auditPage{shared: shareOf(run, credit), RulesRead: readOn(officialRules), Fields: fields, Files: files, ReadsFiles: readsFiles(run.Mode)}
	page.Title = strings.Replace(page.Title, "Cryptography", "Audit pack: cryptography", 1)
	refs := groupRefs(&page.shared)
	for i := range page.Sections {
		for j := range page.Sections[i].Groups {
			if !listsMethods(run.Mode) {
				page.Sections[i].Groups[j].Places = placesByFile(run, page.Sections[i].Groups[j].items)
			}
		}
	}
	page.Work = workOf(run, refs)
	page.NoWork = "Nothing that was checked needs a change that this tool can name."
	if run.Coverage.Checked == 0 {
		page.NoWork = "Nothing could be checked, so this report cannot say what to change."
	}
	quiet := 0
	for _, item := range run.Observations {
		if readsFiles(run.Mode) && partFor(run, item) == "unknown" && stepFor(item) == "" {
			quiet++
		}
	}
	if quiet != 0 {
		page.OpenNote = "The number of open questions at the top also has " + many(quiet, "entry that needs", "entries that need") + " no answer here, such as a library in use."
	}
	page.Rules, page.Unseen = rulesOf(run, refs)
	facts := evidenceOf(run)
	facts.inventory = slices.ContainsFunc(files, func(file PackFile) bool { return strings.HasSuffix(file.Name, ".cdx.json") })
	var err error
	if page.Questions, err = questionPages(run, facts); err != nil {
		return nil, err
	}
	page.Uses, page.Open, page.NamedOnly = usesOf(run)
	page.exceptions(run)
	page.comparison(run)
	page.Facts = factsOf(run)
	var out bytes.Buffer
	err = auditTemplate.Execute(&out, page)
	return out.Bytes(), err
}

// groupRefs gives each group of findings a name, F1 and on, in the order of
// the report, and says in which group each finding is.
func groupRefs(page *shared) map[int]string {
	refs, count := map[int]string{}, 0
	for i := range page.Sections {
		for j := range page.Sections[i].Groups {
			count++
			one := &page.Sections[i].Groups[j]
			one.Ref = "F" + strconv.Itoa(count)
			for _, item := range one.items {
				refs[item] = one.Ref
			}
		}
	}
	return refs
}

// placesByFile writes each file once, with its lines. A finding with callers
// has a place of its own.
func placesByFile(run *engine.Run, items []int) []string {
	var files, called []string
	lines := map[string][]int{}
	for _, number := range items {
		item := run.Observations[number]
		if words := calledWords(item); words != "" {
			called = append(called, placeWords(item)+words)
			continue
		}
		if _, known := lines[item.Locator]; !known {
			files = append(files, item.Locator)
			lines[item.Locator] = []int{}
		}
		if item.Line > 0 {
			lines[item.Locator] = append(lines[item.Locator], item.Line)
		}
	}
	for i, file := range files {
		var words []string
		slices.Sort(lines[file])
		for _, line := range slices.Compact(lines[file]) {
			words = append(words, strconv.Itoa(line))
		}
		if len(words) != 0 {
			files[i] = file + ":" + strings.Join(words, ", ")
		}
	}
	return append(files, called...)
}

// refList names groups in the order of the report.
func refList(refs map[int]string, items []int) []string {
	var names []string
	for _, item := range items {
		names = addName(names, refs[item])
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) })
	return names
}

// servedCertificate is the source of an entry that the audit pack makes for
// the certificate of a server. The result itself has it with the connection.
const servedCertificate = "served_certificate"

// auditItems are the findings, and after them the certificates of servers.
func auditItems(run *engine.Run) []engine.Observation {
	items := slices.Clone(run.Observations)
	seen := map[string]bool{}
	for _, entry := range run.TLS {
		where := cmp.Or(entry.Server, run.Target)
		if entry.PublicKey == "" || seen[where+entry.Fingerprint] {
			continue
		}
		seen[where+entry.Fingerprint] = true
		one := engine.Observation{ID: fmt.Sprintf("certificate-%06d", len(seen)), Source: servedCertificate, Kind: "OBSERVED", Purpose: "peer_authentication", Locator: where,
			Algorithm: entry.PublicKey, Bits: entry.PublicKeyBits, NotBefore: entry.NotBefore, NotAfter: entry.NotAfter, Expiry: entry.Expiry, Fingerprint: entry.Fingerprint,
			Result: engine.Ready, Reason: "the key of the certificate that the server sent"}
		if one.Algorithm == "ECDSA" {
			one.Algorithm = "ECC"
		}
		if slices.Contains([]string{"RSA", "ECC", "DSA", "Ed25519"}, one.Algorithm) {
			one.Result = engine.AtRisk
		}
		one.Risks = engine.Risks(one)
		items = append(items, one)
		for name, hash := range map[string]string{"SHA1": "SHA-1", "MD5": "MD5"} {
			if strings.Contains(entry.Signature, name) {
				one.ID += "-signature"
				one.Algorithm, one.Bits, one.Expiry, one.Purpose, one.Result, one.Risks = hash, 0, "", "signature", engine.AtRisk, []string{engine.WeakToday}
				one.Reason = "the certificate that the server sent is signed with this hash"
				items = append(items, one)
				break
			}
		}
	}
	return items
}

// comparison says if a finding is from the connection that a check makes with
// older methods only. When the same server agreed on a new method too, it
// shows what an old client gets, and no work to do.
func comparison(run *engine.Run, item engine.Observation) bool {
	server, is := strings.CutSuffix(item.Locator, comparisonProfile)
	if item.Source != "tls" || !is {
		return false
	}
	server = strings.TrimSpace(server)
	return slices.ContainsFunc(run.TLS, func(entry engine.TLSObservation) bool {
		return entry.Server == server && entry.Profile != comparisonProfile && entry.Result == engine.Ready
	})
}

func auditCounts(run *engine.Run, item engine.Observation) bool {
	return run.Counts(item) && !comparison(run, item)
}

// apart says if an entry is in a folder that does not count.
func apart(run *engine.Run, item engine.Observation) bool {
	return item.Context != "" && !slices.Contains(run.Counted, item.Context)
}

// auditSteps knows that a connection is about a key exchange, whatever the
// name of its curve is, and that a certificate of a server is for signatures.
func auditSteps(item engine.Observation) []string {
	switch {
	case item.Source == "tls" && item.Result == engine.AtRisk && endsFirst(item):
		return []string{"agreement", "curves"}
	case item.Source == "tls" && item.Result == engine.AtRisk:
		return []string{"agreement"}
	case item.Source == "tls":
		return nil
	case item.Source == servedCertificate && stepFor(item) == "key":
		item.Purpose = "signature"
	}
	kinds := stepsFor(item)
	if slices.Contains(kinds, "dsa") { // The line for signatures has a later date.
		kinds = slices.DeleteFunc(kinds, func(kind string) bool { return kind == "signature" })
	}
	return kinds
}

func workOf(run *engine.Run, refs map[int]string) []work {
	found := map[string][]int{}
	all := auditItems(run)
	for number, item := range all {
		if auditCounts(run, item) {
			for _, kind := range auditSteps(item) {
				found[kind] = append(found[kind], number)
			}
		}
	}
	var list []work
	for _, step := range steps {
		items := found[step.kind]
		if len(items) == 0 {
			continue
		}
		name, text, _ := strings.Cut(step.text, ": ")
		var methods []string
		for _, number := range items {
			methods = addName(methods, auditWords(all[number]))
		}
		if run.Mode == computerMode {
			text = strings.ReplaceAll(text, "this code", "this computer")
		} else if !readsFiles(run.Mode) {
			text = strings.ReplaceAll(text, "this code", "this server")
		}
		if run.Mode == loginMode && step.kind == "signature" {
			text = "plan the move to ML-DSA with the people who run the login system. Ask them from when your apps can use it, and test each app before that day."
		}
		list = append(list, work{Number: len(list) + 1, Name: name, Text: sentence(text), When: whenWords[step.kind], Count: len(items),
			Methods: listWords(methods), Refs: refList(refs, items)})
	}
	return list
}

func rulesOf(run *engine.Run, refs map[int]string) (list, unseen []ruleRow) {
	for _, rule := range officialRules {
		row := ruleRow{officialRule: rule, ToAdd: rule.needs}
		var items []int
		for number, item := range auditItems(run) {
			if rule.about != nil && auditCounts(run, item) && rule.about(item) {
				items = append(items, number)
			} else if openFor(run, rule, item) {
				row.Open++
			}
		}
		row.Found, row.Refs = len(items), refList(refs, items)
		if row.Found == 0 && row.Open == 0 && row.ToAdd == "" {
			if readsFiles(run.Mode) { // A check of a server does not look for all of them.
				unseen = append(unseen, row)
			}
		} else {
			list = append(list, row)
		}
	}
	return list, unseen
}

// useWords says what a method is used for, as a thing and not as an act.
var useWords = map[string]string{
	"key_generation": "making keys", engine.KeyLoading: "loading keys", "key_establishment": "agreeing on keys", "signature": "signatures",
	"mac": "protecting messages", "key_material": "keys and certificates in files", "peer_authentication": "proving who a server is",
	"protocol_configuration": "settings", "dependency_inventory": "libraries", "encryption": "encryption", "hash": "hashes",
	"key_derivation": "deriving keys", "key_wrap": "wrapping keys",
}

// auditWords also has the version of a protocol, because a list of protocols
// is of little use without it.
func auditWords(item engine.Observation) string {
	words := methodWords(item)
	if item.Bits != 0 { // Without a comma, because these words stand in lists.
		bits := fmt.Sprintf("%d bits", item.Bits)
		words = strings.TrimSuffix(words, ", "+bits) + " (" + bits + ")"
	}
	if strings.HasPrefix(item.ProtocolVersion, "SSL") && strings.HasSuffix(words, "TLS") {
		return item.ProtocolVersion // SSL 3.0 is no version of TLS.
	}
	if item.ProtocolVersion != "" && !strings.Contains(words, item.ProtocolVersion) {
		words += " " + item.ProtocolVersion
	}
	return words
}

// usesOf is the list of everything, by method and use.
func usesOf(run *engine.Run) (uses []use, open []openPlaces, namedOnly string) {
	at, reasons, items := map[use]int{}, map[string]int{}, [][]int{}
	var names []string
	for number, item := range run.Observations {
		switch {
		case item.Ignored || apart(run, item):
		case engine.MethodNotNamed(item):
			index, known := reasons[item.Reason]
			if !known {
				index = len(open)
				reasons[item.Reason] = index
				open, items = append(open, openPlaces{Reason: sentence(item.Reason)}), append(items, nil)
			}
			open[index].Count++
			items[index] = append(items[index], number)
		case item.Kind == engine.Named && !run.CountNames:
			names = addName(names, item.Algorithm)
		default:
			state := "listed only"
			if part := partFor(run, item); part != "" {
				state = stateWords[part]
			}
			if item.Package != "" && item.Result == engine.Unknown {
				state = "library in use"
			}
			key := use{Method: auditWords(item), Use: cmp.Or(useWords[item.Purpose], "not known"), State: state}
			index, known := at[key]
			if !known {
				index = len(uses)
				at[key] = index
				uses = append(uses, key)
			}
			uses[index].Count++
		}
	}
	for i := range open {
		open[i].Places = placesByFile(run, items[i])
	}
	slices.SortStableFunc(uses, func(a, b use) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Method), strings.ToLower(b.Method)), strings.Compare(a.Use, b.Use))
	})
	slices.Sort(names)
	return uses, open, listWords(names)
}

var stateWords = map[string]string{"weak": "weak today", "quantum": "at risk from quantum computers", "new": "new method, named", "unknown": "open question"}

// exceptions lists what the owners of the code took out of the count.
func (p *auditPage) exceptions(run *engine.Run) {
	how := map[string]string{"comment": "a comment at the line", "file": "the ignore file", "code": "the call itself, which says that it is not for security"}
	contexts := map[string]int{}
	for _, item := range run.Observations {
		if item.Ignored {
			p.Accepted = append(p.Accepted, accepted{Place: placeWords(item), Method: methodWords(item), Reason: sentence(item.IgnoreReason),
				How: cmp.Or(how[item.IgnoredBy], item.IgnoredBy), Until: item.IgnoreUntil})
		} else if apart(run, item) {
			contexts[item.Context]++
		}
	}
	for _, context := range []string{"test", "example", "vendored"} {
		if count := contexts[context]; count != 0 {
			p.Apart = append(p.Apart, many(count, "entry", "entries")+" "+contextNote[context]+".")
		}
	}
}

func (p *auditPage) comparison(run *engine.Run) {
	added, known := 0, 0
	for _, item := range run.Observations {
		if item.New == nil || !run.Counts(item) || item.Result != engine.AtRisk {
			continue
		}
		if *item.New {
			added++
		} else {
			known++
		}
	}
	for _, gone := range run.Gone {
		p.Gone = append(p.Gone, strings.TrimSpace(gone.Algorithm+" "+gone.Parameter)+" in "+placeWords(engine.Observation{Locator: gone.Locator, Line: gone.Line}))
	}
	if added+known+len(run.Gone) != 0 {
		p.Compared = []string{many(added, "finding at risk is", "findings at risk are") + " new.", many(known, "was", "were") + " there before.", many(len(run.Gone), "is", "are") + " gone."}
	}
}

func factsOf(run *engine.Run) []fact {
	list := []fact{
		{"Tool", "Quantum Check " + run.Build + ", with the rules " + run.Rules}, {"Name of this run", run.ID},
		{"Started", run.StartedAt.UTC().Format("2 January 2006, 15:04:05 UTC")}, {"Ended", run.EndedAt.UTC().Format("2 January 2006, 15:04:05 UTC")},
	}
	add := func(name, value string) {
		if value != "" {
			list = append(list, fact{name, value})
		}
	}
	add("Version of the code", run.SourceRevision)
	add("Digest of the agreed scope", run.ScopeDigest)
	var also []string
	for _, context := range run.Counted {
		also = append(also, map[string]string{"test": "test code", "example": "examples", "vendored": "copied libraries"}[context])
	}
	if run.CountNames {
		also = append(also, "names in lists and settings")
	}
	add("Counted on request", listWords(also))
	if run.ListedOnly {
		add("Limited to", many(len(run.Listed), "listed file", "listed files"))
	}
	var rules []string
	for _, item := range run.Observations {
		rules = addName(rules, item.RuleSource)
	}
	add("Findings from your own rule files", listWords(rules))
	return list
}

// safeCell keeps a spreadsheet from reading a text as a formula. File names
// and names in certificates come from the checked code.
func safeCell(text string) string {
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) {
		return "'" + text
	}
	return text
}

// longestCell is how much text of callers one cell gets. Excel cuts a cell
// after 32,767 characters.
const longestCell = 32_000

// FindingsCSV gives every entry of the result as a table, with the group, the
// step and the rules that the audit report has for it.
func FindingsCSV(run *engine.Run) ([]byte, error) {
	page := shareOf(run, false)
	refs := groupRefs(&page)
	numbers := map[string]string{}
	for _, one := range steps {
		numbers[one.kind], _, _ = strings.Cut(one.text, ": ")
	}
	var out bytes.Buffer
	out.WriteString("\ufeff") // Without it Excel shows some letters wrong.
	table := csv.NewWriter(&out)
	rows := [][]string{{"id", "finding", "place", "line", "method", "parameter", "key_bits", "mode", "protocol_version", "names", "library", "library_version", "purpose", "result", "weak_today", "quantum_risk",
		"counts", "why_it_does_not_count", "reason", "step", "suggested_replacement", "guide", "official_rules", "valid_until", "accepted_reason", "accepted_until", "new_since_baseline", "match_key", "called_from"}}
	yes := func(value bool) string {
		if value {
			return "yes"
		}
		return "no"
	}
	for number, item := range auditItems(run) {
		why, step, added := "", "", ""
		switch {
		case item.Ignored:
			why = "accepted by the owners of the code"
		case comparison(run, item):
			why = "a connection with older methods only, made to compare"
		case run.Counts(item):
			var names []string
			for _, kind := range auditSteps(item) {
				names = addName(names, numbers[kind])
			}
			step = strings.Join(names, "; ")
		case apart(run, item):
			why = contextNote[item.Context]
		case item.Kind == engine.Named:
			why = "only named, not seen in use"
			if run.Mode == loginMode {
				why = loginNamed
			}
		case engine.MethodNotNamed(item):
			why = "the method is not clear from the code, so a person has to look"
		default:
			why = "for the inventory only"
		}
		if item.New != nil {
			added = yes(*item.New)
		}
		reason := item.Reason
		if chosen := chosenNote(item); chosen != "" {
			reason += "; " + chosen
		}
		var callers []string
		more, room := item.MoreCallers, longestCell
		for i, caller := range item.Callers {
			place := callerPlace(i, caller)
			if room -= len(place) + 1; room < 0 {
				more += len(item.Callers) - i
				break
			}
			callers = append(callers, place)
		}
		if more != 0 {
			callers = append(callers, fmt.Sprintf("and %d more", more))
		}
		row := []string{item.ID, refs[number], item.Locator, positive(item.Line), item.Algorithm, item.Parameter, positive(item.Bits), item.Mode, item.ProtocolVersion, strings.Join(item.OfferedNames, " "),
			item.Package, item.Version, item.Purpose, item.Result, yes(slices.Contains(item.Risks, engine.WeakToday)), yes(slices.Contains(item.Risks, engine.Quantum)),
			yes(auditCounts(run, item)), why, reason, step, item.ReplaceWith, item.Fix, strings.Join(officialCodes(run, item), " "), item.NotAfter, item.IgnoreReason, item.IgnoreUntil, added, item.MatchKey, strings.Join(callers, "\n")}
		for i := range row {
			row[i] = safeCell(row[i])
		}
		rows = append(rows, row)
	}
	if err := table.WriteAll(rows); err != nil {
		return nil, fmt.Errorf("the table could not be written: %w", err)
	}
	return out.Bytes(), nil
}

func positive(number int) string {
	if number <= 0 {
		return ""
	}
	return strconv.Itoa(number)
}
