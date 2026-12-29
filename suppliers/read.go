// SPDX-License-Identifier: Apache-2.0

// Package suppliers joins the lists that come with bought and built software
// into one: inventories of cryptography from any tool, reports of Quantum
// Check and ordinary lists of libraries. It says which method is in which
// software, and what each list leaves out.
package suppliers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/methods"
)

// errCut says that a file has no whole JSON. It may well be a list.
var errCut = errors.New("is not complete JSON, so it may have been cut off")

// ErrFormat says that a file is none of the lists that can be joined.
var ErrFormat = errors.New("is not a JSON report of Quantum Check, a CycloneDX list in JSON or an SPDX list in JSON")

// The kinds of lists, as a person reads them.
const (
	OurReport = "Report of Quantum Check"
	Inventory = "List of cryptography (CycloneDX)"
	Libraries = "List of libraries (CycloneDX)"
	SPDX      = "List of libraries (SPDX)"
)

// A Method is a method of one list, with every place that the list names.
type Method struct {
	Name    string   `json:"name"`           // As in RSA, for all spellings.
	Size    string   `json:"size,omitempty"` // As in 2048, P-256 or 768.
	Written []string `json:"written_as"`     // What the list calls it.
	Risk    string   `json:"risk,omitempty"` // quantum, weak_today, or new for a post quantum method.
	Places  []string `json:"places,omitempty"`
	Count   int      `json:"entries"`
}

// A LibraryEntry is a library with cryptography.
type LibraryEntry struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// A Certificate has an end that somebody has to plan for.
type Certificate struct {
	Name     string `json:"name,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
}

// A Source is one list.
type Source struct {
	Name         string         `json:"name"`
	Software     string         `json:"software,omitempty"` // What the list says that it is about.
	Kind         string         `json:"kind"`
	Tool         string         `json:"tool,omitempty"`
	Made         time.Time      `json:"made,omitzero"`
	Entries      int            `json:"entries"`
	Methods      []Method       `json:"methods"`
	Libraries    []LibraryEntry `json:"crypto_libraries"`
	Certificates []Certificate  `json:"certificates"`
	Gaps         int            `json:"coverage_gaps,omitempty"`
	LeftOut      int            `json:"test_entries_left_out,omitempty"` // Of test code and examples.
	Ask          []string       `json:"ask"`

	doc map[string]any // The list itself, as CycloneDX.
}

type component struct {
	Type       string      `json:"type"`
	Group      string      `json:"group"`
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	Purl       string      `json:"purl"`
	Properties []property  `json:"properties"`
	Components []component `json:"components"`
	Evidence   struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     int    `json:"line"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Crypto *struct {
		Kind      string `json:"assetType"`
		Algorithm struct {
			Parameter string `json:"parameterSetIdentifier"`
			Curve     string `json:"curve"`
			Ellipse   string `json:"ellipticCurve"`
		} `json:"algorithmProperties"`
		Certificate struct {
			Subject  string `json:"subjectName"`
			NotAfter string `json:"notValidAfter"`
		} `json:"certificateProperties"`
		Material struct {
			Size int `json:"size"`
		} `json:"relatedCryptoMaterialProperties"`
		Protocol struct {
			Type    string `json:"type"`
			Version string `json:"version"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type document struct {
	Format   string `json:"bomFormat"`
	Metadata struct {
		Timestamp string          `json:"timestamp"`
		Tools     json.RawMessage `json:"tools"`
		Component component       `json:"component"`
	} `json:"metadata"`
	Components []component `json:"components"`
	Properties []property  `json:"properties"`
}

// Plain keeps text from a list to characters that cannot change how a page or
// a terminal looks, and to a length that fits a line.
func Plain(text string) string { return plain(text) }

func plain(text string) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, text)
	if letters := []rune(text); len(letters) > 300 {
		text = string(letters[:300]) + "..."
	}
	return strings.TrimSpace(text)
}

// Read reads one list. name is what the person calls it.
func Read(name string, data []byte) (*Source, error) {
	data = engine.UTF8(data)
	var kind struct {
		Format       string          `json:"bomFormat"`
		SPDX         string          `json:"spdxVersion"`
		Observations json.RawMessage `json:"observations"`
	}
	if !json.Valid(data) {
		return nil, errCut
	}
	if json.Unmarshal(data, &kind) != nil {
		return nil, ErrFormat
	}
	out := &Source{Name: plain(name), Methods: []Method{}, Libraries: []LibraryEntry{}, Certificates: []Certificate{}, Ask: []string{}}
	switch {
	case strings.EqualFold(kind.Format, "CycloneDX"):
	case len(kind.Observations) != 0 && kind.Observations[0] == '[':
		var run engine.Run
		if err := json.Unmarshal(data, &run); err != nil {
			return nil, ErrFormat
		}
		// Test code and examples are no part of the software that a customer gets.
		all := len(run.Observations)
		run.Observations = slices.DeleteFunc(run.Observations, func(item engine.Observation) bool { return item.Context == "test" || item.Context == "example" })
		out.LeftOut = all - len(run.Observations)
		built, err := cbom.Build(&run)
		if err != nil {
			return nil, fmt.Errorf("is a report whose content could not be used: %w", err)
		}
		data, out.Kind = built, OurReport
		if run.Mode == "web" || run.Mode == "ssh" || run.Mode == "mail" || run.Mode == "login-system" || run.Mode == "watch" || run.Mode == "computer" {
			out.Software = plain(run.Target)
		}
	case kind.SPDX != "":
		converted, err := fromSPDX(data)
		if err != nil {
			return nil, err
		}
		data, out.Kind = converted, SPDX
	default:
		return nil, ErrFormat
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&out.doc); err != nil {
		return nil, ErrFormat
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("is a CycloneDX list that could not be read: %w", err)
	}
	out.Tool, out.Made = plain(toolOf(doc.Metadata.Tools)), timeOf(doc.Metadata.Timestamp)
	if about := doc.Metadata.Component; about.Name != "" {
		out.Software = plain(strings.TrimSpace(about.Name + " " + about.Version))
	}
	for _, one := range doc.Properties {
		if one.Name == "quantum-check:coverageGaps" {
			fmt.Sscan(one.Value, &out.Gaps)
		}
	}
	index := seen{at: map[string]int{}, texts: map[string]bool{}}
	out.parts(doc.Components, index)
	if out.Kind == "" {
		out.Kind = Libraries
		if len(out.Methods) != 0 || len(out.Certificates) != 0 {
			out.Kind = Inventory
		}
	}
	slices.SortStableFunc(out.Methods, compareMethods)
	slices.SortFunc(out.Libraries, func(a, b LibraryEntry) int { return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version) })
	out.Libraries = slices.Compact(out.Libraries)
	out.Ask = append(out.Ask, out.asks()...)
	return out, nil
}

// toolOf reads the name of the first tool, in the old and the new form.
func toolOf(raw json.RawMessage) string {
	type tool struct{ Name, Version string }
	var current struct{ Components, Services []tool }
	var list []tool
	if json.Unmarshal(raw, &current) == nil && len(current.Components)+len(current.Services) != 0 {
		list = append(current.Components, current.Services...)
	} else if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return ""
	}
	return strings.TrimSpace(list[0].Name + " " + list[0].Version)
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

// seen remembers which methods a list had before, and what is known of them. A
// list can have a hundred thousand places.
type seen struct {
	at    map[string]int
	texts map[string]bool
}

func (s seen) add(key, text string) bool {
	if key += "\x00" + text; s.texts[key] {
		return false
	}
	s.texts[key] = true
	return true
}

func (s *Source) parts(list []component, index seen) {
	for _, item := range list {
		s.Entries++
		if item.Crypto != nil {
			s.asset(item, index)
		} else if item.Type != "cryptographic-asset" {
			full := item.Name
			if item.Group != "" {
				full = item.Group + ":" + item.Name
			}
			name, known := code.Library(item.Purl, full)
			if !known && item.Purl == "" {
				name, known = code.Library("", item.Name)
			}
			if known || item.Type == "library" && valueOf(item.Properties, "quantum-check:source") != "" {
				version := item.Version
				if version == "" {
					version = valueOf(item.Properties, "quantum-check:declaredVersion")
				}
				s.Libraries = append(s.Libraries, LibraryEntry{plain(name), plain(version)})
			}
		}
		s.parts(item.Components, index)
	}
}

func valueOf(list []property, name string) string {
	for _, one := range list {
		if one.Name == name {
			return one.Value
		}
	}
	return ""
}

func (s *Source) asset(item component, index seen) {
	crypto := item.Crypto
	parameter := strings.Join([]string{crypto.Algorithm.Parameter, crypto.Algorithm.Curve, crypto.Algorithm.Ellipse}, " ")
	if crypto.Kind == "certificate" {
		name := crypto.Certificate.Subject
		if name == "" {
			name = item.Name
		}
		if valueOf(item.Properties, "quantum-check:partOf") == "" { // Not the authorities above it.
			s.Certificates = append(s.Certificates, Certificate{plain(name), plain(crypto.Certificate.NotAfter)})
		}
		if methods.Of(item.Name) == "" || item.Name == name {
			return // Its name is that of its owner, and no method.
		}
	}
	text := item.Name
	if crypto.Kind == "protocol" {
		text = strings.TrimSpace(item.Name + " " + crypto.Protocol.Type)
	}
	if valueOf(item.Properties, "quantum-check:methodInCode") == "false" {
		return // A place where a person has to look, and no method.
	}
	name := methods.Of(text)
	if name == "" {
		if crypto.Kind == "related-crypto-material" {
			return // A salt, a nonce or a key of a kind that nobody named.
		}
		name = plain(item.Name)
	}
	size := ""
	if crypto.Kind == "protocol" {
		if name, size = protocolOf(name, item.Name, crypto.Protocol.Version); size == "" && strings.Contains(strings.ToLower(item.Name), "legacy") {
			size = "legacy"
		}
	} else {
		for _, from := range []string{parameter, sizeText(crypto.Material.Size), valueOf(item.Properties, "quantum-check:keyBits"), item.Name} {
			if size = methods.Size(name, from); size != "" {
				break
			}
		}
		if name == "HMAC" && size == "" {
			size = oldHashIn(item.Name)
		}
	}
	key := name + "\x00" + size
	at, known := index.at[key]
	if !known {
		at = len(s.Methods)
		index.at[key] = at
		s.Methods = append(s.Methods, Method{Name: name, Size: plain(size), Risk: riskOf(name, size)})
	}
	one := &s.Methods[at]
	one.Count++
	if written := plain(item.Name); index.add(key, "w"+written) {
		one.Written = append(one.Written, written)
	}
	for _, place := range item.Evidence.Occurrences {
		where := plain(place.Location)
		if place.Line > 0 {
			where = fmt.Sprintf("%s:%d", where, place.Line)
		}
		if where != "" && index.add(key, "p"+where) {
			one.Places = append(one.Places, where)
		}
	}
}

// oldHashIn gives the old hash that an HMAC is made with. The other hashes are
// known by their size.
func oldHashIn(name string) string {
	name = strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(name))
	switch {
	case strings.Contains(name, "sha1"):
		return "SHA-1"
	case strings.Contains(name, "md5"):
		return "MD5"
	}
	return ""
}

func sizeText(size int) string {
	if size <= 0 {
		return ""
	}
	return fmt.Sprint(size)
}

// The groups of methods, in the order that a page shows them.
const (
	Weak    = engine.WeakToday
	Quantum = engine.Quantum
	New     = "new"
)

var (
	versionIn = regexp.MustCompile(`(ssl|tls)[ _]*v?([0-9])(?:[._]?([0-9]))?(?:$|[^0-9])`)
	numberIn  = regexp.MustCompile(`[0-9]+`)
)

// protocolOf gives a protocol and its version. SSL is the name that TLS had
// before, and a name such as TLSv1.0 can have the version too.
func protocolOf(name, written, version string) (string, string) {
	version = strings.ToLower(strings.TrimSpace(version))
	if name != "TLS" {
		return name, strings.TrimPrefix(version, "v")
	}
	written = strings.ToLower(written)
	old := strings.Contains(written+version, "ssl") && !strings.Contains(written+version, "tls")
	for _, text := range []string{version, written} {
		if match := versionIn.FindStringSubmatch(text); match != nil {
			old, version = match[1] == "ssl", match[2]+"."+match[3]
			break
		}
	}
	version = strings.TrimSuffix(strings.TrimPrefix(version, "v"), ".")
	if len(version) == 1 && version >= "1" && version <= "3" {
		version += ".0"
	}
	if version == "2.0" || version == "3.0" {
		old = true // No TLS had these.
	}
	if old {
		name = "SSL"
	}
	return name, version
}

// riskOf looks only at the method and its size, so every spelling of a method
// is in one group.
func riskOf(name, size string) string {
	switch name {
	case "MD2", "MD4", "MD5", "SHA-1", "DES", "3DES", "RC4", "RC2", "Blowfish", engine.SecretShown:
		return Weak
	case "HMAC":
		if size == "SHA-1" || size == "MD5" {
			return Weak // As a check of the code has it.
		}
	case "RSA", "DSA", "DH", "ElGamal":
		if size == "512" || size == "768" || size == "1024" || size == "1536" {
			return Weak
		}
		return Quantum
	case "ECC":
		if bits, err := strconv.Atoi(numberIn.FindString(size)); err == nil && bits > 100 && bits < 224 {
			return Weak
		}
		return Quantum
	case "Ed25519", "Ed448", "X25519", "X448", "MQV", "SM2":
		return Quantum
	case "ML-KEM", "ML-DSA", "SLH-DSA", "NTRU Prime", "NTRU", "Falcon", "FrodoKEM", "HQC", "BIKE", "Classic McEliece", "XMSS", "LMS":
		return New
	case "TLS", "SSL":
		if name == "SSL" && size != "" || size == "1.0" || size == "1.1" || size == "legacy" {
			return Weak
		}
	}
	return ""
}

var riskOrder = map[string]int{Weak: 0, Quantum: 1, New: 2, "": 3}

func compareMethods(a, b Method) int {
	if a.Risk != b.Risk {
		return riskOrder[a.Risk] - riskOrder[b.Risk]
	}
	return strings.Compare(a.Name+"\x00"+a.Size, b.Name+"\x00"+b.Size)
}

// asks says what the list leaves out, as questions for the supplier.
func (s *Source) asks() []string {
	var out []string
	inventory := len(s.Methods) != 0 || len(s.Certificates) != 0
	if s.Made.IsZero() {
		out = append(out, "When was this list made, and for which version of the software? The list does not say.")
	} else if s.Software == "" && s.Kind != OurReport {
		out = append(out, "Which software and which version is this list about? The list does not say.")
	}
	if !inventory {
		if len(s.Libraries) != 0 {
			out = append(out, fmt.Sprintf("Which cryptographic methods does the software use? The list only names libraries, and %s known to have cryptography: %s.", isAre(len(s.Libraries)), libraryNames(s.Libraries)))
		} else {
			out = append(out, "Which cryptographic methods does the software use? The list names no method and no library with cryptography that we know.")
		}
		out = append(out, "Can you send a list of cryptography (a CBOM in the CycloneDX format)?")
		return out
	}
	var noSize, quantum, weak []string
	hasNew := false
	for _, one := range s.Methods {
		if one.Name == engine.SecretShown {
			out = append(out, "Has the published secret key been replaced, and does nothing accept the old one any more?")
			continue
		}
		switch one.Name {
		case "RSA", "DSA", "DH", "ECC":
			if one.Size == "" && !slices.ContainsFunc(s.Methods, func(other Method) bool { return other.Name == one.Name && other.Size != "" }) {
				noSize = addOnce(noSize, one.Name)
			}
		}
		switch one.Risk {
		case Quantum:
			quantum = addOnce(quantum, one.Name)
		case Weak:
			weak = addOnce(weak, one.title())
		case New:
			hasNew = true
		}
	}
	if len(weak) != 0 {
		out = append(out, "What are these older methods used for, and when will they be replaced: "+words(weak)+"?")
	}
	if len(quantum) != 0 {
		text := "By when will you replace the methods that a quantum computer could break? The list has " + words(quantum)
		if hasNew {
			text += ", next to new methods, so where are the old ones still used?"
		} else {
			text += " and no post quantum method."
		}
		out = append(out, text)
	}
	if len(noSize) != 0 {
		out = append(out, "Which key sizes or curves are used for "+words(noSize)+"? The list gives none.")
	}
	places := false
	for _, one := range s.Methods {
		places = places || len(one.Places) != 0
	}
	if !places {
		out = append(out, "Which part of the software uses each method? The list names no places.")
	}
	ends := 0
	for _, one := range s.Certificates {
		if one.NotAfter == "" {
			ends++
		}
	}
	if ends != 0 {
		out = append(out, fmt.Sprintf("When do the certificates end? The list gives no end for %d of %d.", ends, len(s.Certificates)))
	}
	if s.Gaps != 0 {
		out = append(out, fmt.Sprintf("What is in the parts that could not be checked? The list says that there are %d.", s.Gaps))
	}
	return out
}

func isAre(count int) string {
	if count == 1 {
		return "one of them is"
	}
	return fmt.Sprintf("%d of them are", count)
}

func libraryNames(list []LibraryEntry) string {
	var names []string // The list is in order and has nothing twice.
	for _, one := range list {
		names = append(names, strings.TrimSpace(one.Name+" "+one.Version))
	}
	if len(names) > 6 {
		names = append(names[:6:6], fmt.Sprintf("%d more", len(names)-6))
	}
	return words(names)
}

func addOnce(list []string, name string) []string {
	if name == "" || slices.Contains(list, name) {
		return list
	}
	return append(list, name)
}

func words(list []string) string {
	if len(list) < 2 {
		return strings.Join(list, "")
	}
	return strings.Join(list[:len(list)-1], ", ") + " and " + list[len(list)-1]
}

func (m Method) title() string { return strings.TrimSpace(m.Name + " " + m.Size) }
