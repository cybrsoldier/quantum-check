// SPDX-License-Identifier: Apache-2.0

// Package compare says what changed between two reports or inventories.
package compare

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cybrsoldier/quantum-check/engine"
)

// ErrFormat says that a file is neither of the two that can be compared.
var ErrFormat = errors.New("is neither a JSON report of Quantum Check nor a CycloneDX inventory in JSON")

// A Finding is one entry of a report or an inventory.
type Finding struct {
	Where     string   `json:"where"`
	Line      int      `json:"line,omitempty"`
	Method    string   `json:"method"`
	Protocol  string   `json:"protocol_version,omitempty"` // Of TLS.
	Parameter string   `json:"parameter,omitempty"`
	Bits      int      `json:"key_bits,omitempty"`
	Package   string   `json:"package,omitempty"`
	Version   string   `json:"package_version,omitempty"`
	Purpose   string   `json:"purpose,omitempty"`
	Result    string   `json:"result,omitempty"`
	Risks     []string `json:"risks,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	Counts    bool     `json:"counts"`

	at               int // Its number in the file.
	key, place, kind string
	line             string // The key of its line without what the callers of a function give.
	callers          []engine.Caller
	more             int    // Of the callers, not listed.
	several          bool   // The code chooses it.
	unlisted         bool   // An inventory of the same check can have no entry for it.
	status, rules    string // The kind of evidence, and the rule file of the user that found it.
	expiry           string
	poor             bool   // A certificate of a server with a small key or an old signature.
	context          string // Such as a test. What counts there depends on the options of a check.
	settled          bool   // It has a mark, or it is only for the inventory.
	fingerprint      string // Of a certificate or a key in a file.
}

// A Side is one of the two files.
type Side struct {
	Format string    `json:"format"` // report, inventory or other_inventory
	Tool   string    `json:"tool,omitempty"`
	Rules  string    `json:"rules,omitempty"`
	Mode   string    `json:"mode,omitempty"`
	Target string    `json:"target,omitempty"`
	Made   time.Time `json:"made,omitzero"`

	checked  int // How many files were read.
	Findings int `json:"findings"`
	Gaps     int `json:"coverage_gaps"`

	found       []Finding
	scope       engine.Scope
	silent      bool              // It does not say which files it read.
	empty       bool              // It found no file to read.
	called      bool              // It says which calls of functions lead to a finding.
	counted     []string          // The contexts that count, from --include-tests and --include-vendored.
	names       bool              // Methods that are only named count, from --count-names.
	connections map[string]string // The places of certificates in an inventory, by the number of the connection.
	partial     bool              // An inventory of an older version, which only counts the calls without a method.
}

// covers gives a function that says if the check would have seen a finding of
// the other one that is still there. A size that callers or a constant give is
// only seen when their files are read too.
func (s *Side) covers(other *Side) func(Finding) bool {
	reads := s.scope.Covers(other.scope)
	return func(item Finding) bool {
		if s.silent || !reads(item.Where) || !s.scope.LooksFor(item.status, item.rules) {
			return false
		}
		if len(item.callers) != 0 && s.scope.CallsLeft || item.more != 0 && (s.scope.ListedOnly || s.Gaps != 0) || item.several && s.scope.ListedOnly {
			return false
		}
		return !slices.ContainsFunc(item.callers, func(at engine.Caller) bool { return !reads(at.Locator) })
	}
}

// counts says if a finding of another check would count with the options of
// this one.
func (s *Side) counts(item Finding) bool {
	return !item.settled && (item.status != engine.Named || s.names) && (item.context == "" || slices.Contains(s.counted, item.context))
}

// Plain keeps text from a file to characters that cannot change how a report
// looks, and to a length that fits a line.
func Plain(text string) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, text)
	if letters := []rune(text); len(letters) > 300 {
		text = string(letters[:300]) + "..."
	}
	return text
}

func Read(data []byte) (*Side, error) {
	data = engine.UTF8(data)
	var kind struct {
		Format       string          `json:"bomFormat"`
		Observations json.RawMessage `json:"observations"`
	}
	if err := json.Unmarshal(data, &kind); err != nil {
		return nil, ErrFormat
	}
	var side *Side
	var err error
	switch {
	case strings.EqualFold(kind.Format, "CycloneDX"):
		side, err = readInventory(data)
	case len(kind.Observations) != 0 && kind.Observations[0] == '[':
		side, err = readReport(data)
	default:
		return nil, ErrFormat
	}
	if err != nil {
		return nil, err
	}
	side.tidy()
	return side, nil
}

// Of gives the findings of a report as this comparison has them, in the same
// order. More can follow, for the certificates of connections.
func Of(run *engine.Run) *Side {
	side := sideOf(run)
	side.tidy()
	return side
}

// All gives the findings.
func (s *Side) All() []Finding { return s.found }

func (s *Side) tidy() {
	for i := range s.found {
		item := &s.found[i]
		item.at = i
		item.Where, item.Method, item.Parameter, item.Protocol = Plain(item.Where), Plain(item.Method), Plain(item.Parameter), Plain(item.Protocol)
		item.Package, item.Version, item.NotAfter = Plain(item.Package), Plain(item.Version), Plain(item.NotAfter)
		item.Purpose, item.Result, item.Line = Plain(item.Purpose), Plain(item.Result), max(item.Line, 0)
		item.Risks = slices.Clone(item.Risks)
		for at := range item.Risks {
			item.Risks[at] = Plain(item.Risks[at])
		}
	}
	s.Tool, s.Rules, s.Mode, s.Target = Plain(s.Tool), Plain(s.Rules), Plain(s.Mode), Plain(s.Target)
	s.Findings = len(s.found)
}

// placeOf makes one form of a place. One file can hide a name that the other
// one shows, so both become the hidden form.
func placeOf(where string) string {
	if where == "" || engine.HiddenLocator(where) {
		return where
	}
	return engine.Locator(path.Clean(strings.ReplaceAll(where, `\`, "/")), false)
}

func readReport(data []byte) (*Side, error) {
	var run engine.Run
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, ErrFormat
	}
	return sideOf(&run), nil
}

func sideOf(run *engine.Run) *Side {
	side := &Side{
		Format: "report", Tool: "quantum-check " + run.Build, Rules: run.Rules, Mode: run.Mode, Target: run.Target, Made: run.StartedAt,
		checked: run.Coverage.Checked, Gaps: len(run.Coverage.Skipped), scope: run.Scope(), empty: run.FoundNothing(),
		counted: run.Counted, names: run.CountNames,
	}
	for _, item := range run.Observations {
		side.called = side.called || len(item.Callers) != 0
		side.found = append(side.found, Finding{
			Where: item.Locator, Line: item.Line, Method: engine.HMACName(item.Algorithm, item.Purpose), Parameter: item.Parameter, Bits: item.Bits,
			Package: item.Package, Version: item.Version, Purpose: item.Purpose, Result: item.Result, Risks: item.Risks,
			NotAfter: item.NotAfter, Counts: run.Counts(item),
			key: item.MatchKey, line: item.LineKey, callers: item.Callers, more: item.MoreCallers, several: item.OneOfSeveral, place: placeOf(item.Locator), kind: item.Source,
			unlisted: item.Algorithm == "" && item.Package == "" || item.Kind == engine.Named && !run.CountNames,
			status:   item.Kind, rules: item.RuleSource, expiry: item.Expiry,
			context: item.Context, settled: item.Ignored || item.Kind == engine.Inventory,
			fingerprint: item.Fingerprint,
		})
		if tls(item.Algorithm) {
			side.found[len(side.found)-1].Protocol = item.ProtocolVersion
		}
	}
	for i, entry := range run.TLS {
		if entry.Fingerprint != "" {
			one := certificateOf(i+1, entry.PublicKey, entry.PublicKeyBits, entry.NotAfter)
			one.place = placeOfCertificate(entry.Server, entry.Profile)
			one.expiry, one.poor = entry.Expiry, one.poor || strings.Contains(entry.Signature, "SHA1") || strings.Contains(entry.Signature, "MD5")
			side.found = append(side.found, one)
		}
	}
	return side
}

// tls says if the version of a finding belongs to its name.
func tls(method string) bool { return method == "TLS" || method == "legacy TLS" }

const certificateWords = "certificate of connection "

// certificateOf is the certificate that a server showed. It is no finding of
// its own in the report, and so it never counts.
func certificateOf(connection int, key string, bits int, notAfter string) Finding {
	where := certificateWords + strconv.Itoa(connection)
	return Finding{Where: where, Method: key, Bits: bits, Purpose: "peer_authentication", Result: engine.Unknown,
		NotAfter: notAfter, place: placeOf(where), kind: "tls_certificate",
		poor: engine.WeakKey(engine.Observation{Algorithm: key, Bits: bits, Result: engine.AtRisk})}
}

// placeOfCertificate is where a connection got a certificate. Its number is no
// place, because the servers of a mail address can come in any order.
func placeOfCertificate(server, profile string) string {
	return placeOf("certificate " + strings.TrimSpace(server+" "+profile))
}

type document struct {
	Metadata struct {
		Timestamp string          `json:"timestamp"`
		Tools     json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Components []part     `json:"components"`
	Properties []property `json:"properties"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type part struct {
	Type       string     `json:"type"`
	Ref        string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Properties []property `json:"properties"`
	Components []part     `json:"components"`
	Evidence   struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     int    `json:"line"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Crypto *struct {
		Kind      string `json:"assetType"`
		Algorithm struct {
			Primitive string `json:"primitive"`
			Parameter string `json:"parameterSetIdentifier"`
			Curve     string `json:"curve"`
		} `json:"algorithmProperties"`
		Certificate struct {
			NotAfter string `json:"notValidAfter"`
		} `json:"certificateProperties"`
		Material struct {
			Size int `json:"size"`
		} `json:"relatedCryptoMaterialProperties"`
		Protocol struct {
			Version string `json:"version"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
}

const ownPrefix = "quantum-check:"

func own(list []property) map[string]string {
	out := map[string]string{}
	for _, one := range list {
		if name, found := strings.CutPrefix(one.Name, ownPrefix); found {
			out[name] = one.Value
		}
	}
	return out
}

// toolOf reads the name of the first tool, in the old and the new form.
func toolOf(raw json.RawMessage) (name, version string) {
	type tool struct{ Name, Version string }
	var current struct{ Components []tool }
	var old []tool
	if json.Unmarshal(raw, &current) == nil && len(current.Components) != 0 {
		old = current.Components
	} else if json.Unmarshal(raw, &old) != nil || len(old) == 0 {
		return "", ""
	}
	return old[0].Name, old[0].Version
}

// timeOf reads a time. Some tools leave out the zone.
func timeOf(text string) time.Time {
	for _, form := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if made, err := time.Parse(form, text); err == nil {
			return made
		}
	}
	return time.Time{}
}

func readInventory(data []byte) (*Side, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("is a CycloneDX inventory that could not be read: %w", err)
	}
	facts := own(doc.Properties)
	name, version := toolOf(doc.Metadata.Tools)
	side := &Side{Format: "other_inventory", Tool: strings.TrimSpace(name + " " + version), Made: timeOf(doc.Metadata.Timestamp), Mode: facts["mode"], Rules: facts["rules"], silent: true}
	ours := name == "quantum-check" && facts["mode"] != ""
	if ours {
		side.Format = "inventory"
		side.Gaps, _ = strconv.Atoi(facts["coverageGaps"])
		if scope, said := scopeOf(facts); said {
			side.scope, side.silent = scope, false
		}
	}
	side.parts(doc.Components, ours)
	for i, item := range side.found {
		if place := side.connections[strings.TrimPrefix(item.Where, certificateWords)]; item.kind == "tls_certificate" && place != "" {
			side.found[i].place = place
		}
	}
	side.partial = facts["methodNotInCode"] != "" && !slices.ContainsFunc(side.found, func(f Finding) bool { return f.unlisted })
	return side, nil
}

// scopeOf reads what an inventory says about the places that were not read. One
// of an older version says nothing.
func scopeOf(facts map[string]string) (scope engine.Scope, said bool) {
	list := func(name string, into *[]string) bool {
		text, found := facts[name]
		return found && json.Unmarshal([]byte(text), into) == nil
	}
	if !list("notRead", &scope.Files) {
		return scope, false
	}
	_, scope.ListedOnly = facts["onlyTheseFiles"]
	for name, into := range map[string]*[]string{"foldersNotRead": &scope.Folders, "readInPart": &scope.Parts, "onlyTheseFiles": &scope.Listed, "ruleFiles": &scope.Rules} {
		if _, there := facts[name]; there && !list(name, into) {
			return scope, false
		}
	}
	scope.Stopped, scope.CallsLeft, scope.ListsLeft = facts["stoppedEarly"] == "true", facts["callsLeftOut"] == "true", facts["listsLeftOut"] == "true"
	return scope, true
}

// callersOf reads the places of the calls that lead to a finding.
func callersOf(text string) []engine.Caller {
	var out []engine.Caller
	for _, one := range strings.Split(text, ",") {
		if at := strings.LastIndexByte(one, ':'); at > 0 {
			line, _ := strconv.Atoi(one[at+1:])
			out = append(out, engine.Caller{Locator: one[:at], Line: line})
		}
	}
	return out
}

func (s *Side) parts(list []part, ours bool) {
	for _, item := range list {
		if ours {
			s.ownPart(item)
		} else {
			s.otherPart(item)
		}
		s.parts(item.Components, ours) // Parts can hold parts.
	}
}

// ownPart reads an entry that this tool wrote.
func (s *Side) ownPart(item part) {
	facts := own(item.Properties)
	if facts["partOf"] != "" {
		return // It belongs to a certificate and is no finding.
	}
	bits, _ := strconv.Atoi(facts["keyBits"])
	if facts["sha256"] != "" && facts["key"] != "" {
		// The certificates of a website are in the order of its connections.
		connection, _ := strconv.Atoi(strings.TrimPrefix(item.Ref, "certificate-"))
		notAfter := ""
		if item.Crypto != nil {
			notAfter = item.Crypto.Certificate.NotAfter
		}
		s.found = append(s.found, certificateOf(connection, facts["key"], bits, notAfter))
		return
	}
	if facts["source"] == "" { // The connection itself.
		if number, err := strconv.Atoi(strings.TrimPrefix(item.Ref, "protocol-")); err == nil {
			if s.connections == nil {
				s.connections = map[string]string{}
			}
			s.connections[strconv.Itoa(number)] = placeOfCertificate(facts["server"], facts["profile"])
		}
		return
	}
	line, _ := strconv.Atoi(facts["line"])
	out := Finding{Where: facts["locator"], Line: line, Bits: bits, Purpose: facts["purpose"], Result: facts["result"],
		NotAfter: facts["notAfter"], Counts: true, place: placeOf(facts["locator"]), kind: facts["source"]}
	out.callers, out.several = callersOf(facts["callers"]), facts["oneOfSeveral"] == "true"
	out.status, out.rules = facts["kind"], facts["ruleSource"]
	out.more, _ = strconv.Atoi(facts["moreCallers"])
	if facts["risks"] != "" {
		out.Risks = strings.Split(facts["risks"], ",")
	}
	if item.Type == "library" {
		out.Package, out.Version = item.Name, item.Version
		if out.Version == "" {
			out.Version = facts["declaredVersion"]
		}
	} else {
		out.Method = engine.HMACName(item.Name, out.Purpose) // Older versions name only the hash.
		if out.unlisted = facts["methodInCode"] == "false"; out.unlisted {
			out.Method = ""
		}
		if item.Crypto != nil && item.Crypto.Algorithm.Parameter != strconv.Itoa(bits) {
			out.Parameter = item.Crypto.Algorithm.Parameter
		}
		if item.Crypto != nil && tls(out.Method) {
			out.Protocol = item.Crypto.Protocol.Version
		}
	}
	s.found = append(s.found, out)
}

// otherPart reads an entry of another tool: what it names, and where.
func (s *Side) otherPart(item part) {
	if item.Crypto == nil {
		return // Only cryptography is compared, and not every library.
	}
	out := Finding{Method: item.Name, Counts: true, kind: item.Crypto.Kind, Bits: item.Crypto.Material.Size,
		Parameter: item.Crypto.Algorithm.Parameter, NotAfter: item.Crypto.Certificate.NotAfter, Version: item.Crypto.Protocol.Version}
	if out.Parameter == "" {
		out.Parameter = item.Crypto.Algorithm.Curve
	}
	if len(item.Evidence.Occurrences) == 0 {
		s.found = append(s.found, out)
	}
	for _, at := range item.Evidence.Occurrences {
		one := out
		one.Where, one.Line, one.place = at.Location, at.Line, placeOf(at.Location)
		s.found = append(s.found, one)
	}
}
