// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/fixes"
)

// A Plan turns the findings of a saved report into tasks. It has no owner and
// no day, because a report does not know them.
type Plan struct {
	SchemaVersion string      `json:"schema_version"`
	Report        PlanSource  `json:"report"`
	Tasks         []*Task     `json:"tasks"`
	Review        []*Task     `json:"needs_review"`
	NotChecked    []PlanGap   `json:"not_checked"`
	LeftOut       []PlanCount `json:"left_out"`

	// Progress is there when an earlier report was given, too.
	Progress *PlanProgress `json:"progress,omitempty"`
}

// A PlanSource is the report that a plan comes from.
type PlanSource struct {
	File     string    `json:"file,omitempty"`
	Tool     string    `json:"tool"`
	Mode     string    `json:"mode"`
	Made     time.Time `json:"made"`
	Checked  int       `json:"checked"`
	Selected int       `json:"selected"`
	Findings int       `json:"findings"`
}

// A Task is one kind of change, with every place that needs it. In the part for
// review it is a question instead.
type Task struct {
	Ref      string        `json:"ref"` // The same for the same change in the same place.
	Title    string        `json:"title"`
	Priority string        `json:"priority,omitempty"` // now, next or later
	Why      string        `json:"why,omitempty"`
	Now      string        `json:"now,omitempty"`
	Later    string        `json:"later,omitempty"`
	Question string        `json:"question,omitempty"`
	IfYes    string        `json:"if_yes,omitempty"`
	IfNo     string        `json:"if_no,omitempty"`
	Replace  string        `json:"suggested_replacement,omitempty"`
	Guides   []PlanGuide   `json:"guides,omitempty"`
	Findings []PlanFinding `json:"findings"`

	kind, subject string // What it is about, such as RSA.
	first         string // Why this one comes before others of its kind.
	small         bool   // One of them is on another curve that NIST ends first.
	about, place  string // The two parts of the title.
	server        bool
	order         int
}

func (t *Task) hasOldTLS() bool {
	return slices.ContainsFunc(t.Findings, func(one PlanFinding) bool { return one.Method == "legacy TLS" && one.Protocol != "" })
}

// A PlanGuide is a guide of quantum-check fix.
type PlanGuide struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Link  string `json:"link"`
}

// A PlanFinding has the words that quantum-check diff uses for it.
type PlanFinding struct {
	compare.Finding
	ID      string   `json:"id,omitempty"`
	Words   string   `json:"in_the_comparison"`
	Replace string   `json:"suggested_replacement,omitempty"`
	Notes   []string `json:"notes,omitempty"`

	at int // Its number in the report.
}

// A PlanGap is something that the check did not read.
type PlanGap struct {
	Reason string   `json:"reason"`
	Places []string `json:"places,omitempty"`
}

// A PlanCount says how many findings are in no task, and why.
type PlanCount struct {
	Count  int    `json:"count"`
	Reason string `json:"reason"`
}

// The priorities of tasks.
const (
	planNow   = "now"
	planNext  = "next"
	planLater = "later"
)

const (
	weakTodayWhy  = "It is weak today, also without a quantum computer."
	recordedWhy   = "Someone can record this data today and open it later, when a large quantum computer exists. So data that must stay private for many years comes first."
	laterWhy      = notBroken + timeToPlan
	notBroken     = "A large quantum computer could break it. Nothing here is broken today"
	timeToPlan    = ", so there is time to plan the change well."
	curveWhy      = " The rules of NIST, which are for federal agencies in the United States and which others often follow, advise against elliptic curves below 384 bits, such as P-256 and Ed25519. They do not allow them for new signatures and keys after 2027."
	whichCurve    = " The check could not see which curve it is, so look at that first. The rules of NIST, which are for federal agencies in the United States and which others often follow, advise against curves below 384 bits, such as P-256. They do not allow them for new signatures and keys after 2027."
	curveLater    = " Where someone cannot read ML-DSA yet, P-384 is a step in between. NIST accepts it without a warning until the end of 2028."
	binaryWhy     = " The rules of NIST, which are for federal agencies in the United States and which others often follow, advise against curves over binary fields, such as sect571r1. NIST plans not to allow them after 2032."
	dsaWhy        = " NIST does not allow DSA for new signatures any more, and agencies of the United States ask to change it at once."
	pairingWhy    = " Agencies of the United States ask to act at once on curves that are made for pairings, such as BN254 and BLS12-381."
	dsaSmall      = "Do not make a new DSA key. Use ML-DSA where everyone who checks the signatures can read it, and an RSA key of 3072 bits or a P-384 key as a step in between. Then take the old key away."
	curveSmall    = "Make new keys on P-384, give the new public key to everyone who needs it, and then take the old one away."
	curveSmallWhy = "An elliptic curve below 224 bits is weak today, also without a quantum computer."
	dsaRenew      = "Do not renew it with a DSA key, because NIST does not allow DSA for new signatures any more. Take an RSA key of 3072 bits or a P-384 key, and ask who issues it from when they offer ML-DSA."
	curveRenew    = "Keep renewing it. The rules of NIST, which are for federal agencies in the United States and which others often follow, do not allow elliptic curves below 384 bits for new signatures after 2027. Where they matter to you, take a P-384 key at the next renewal. Ask who issues it from when they offer ML-DSA, and plan the change then."
	hybridLater   = "Let the post quantum key exchange in too. The guide says how, and which versions it needs."
	noGuideLater  = "Let the post quantum key exchange in too, when the software or the service that reads these settings has it."
)

// The kinds of tasks, in the order to do them in. In a title, %s is what the
// task is about, and the places follow it.
var planKinds = []struct{ kind, priority, title, why, now, later string }{
	{"secret", planNow, "Replace the published secret key", "Anyone who sees it can use it.", "Have a new key made today, and the old one taken away.", ""},
	{"open connection", planNow, "Protect the connection", "Without encryption or a message check, anyone on the way can read or change what is sent. That needs no quantum computer.", "Turn the protection on, with TLS 1.2 or TLS 1.3 or a current SSH method, and turn the open way off. Look first at who still uses it.", ""},
	{"settings", planNow, "Turn off %s", weakTodayWhy, "Change the settings as the guide says. One change can repair every place in this list. Look first at who still needs the old ones.", hybridLater},
	{"renew", planNow, "Renew the certificate", "It is weak today, it has expired, or it ends soon.", "Find out if it is in use. If it is, get a new one with an RSA key of 3072 bits or a P-384 key, signed with SHA-256 or stronger. If not, take it away.", "Ask who issues your certificates from when they offer ML-DSA."},
	{"small", planNow, "Replace small %s keys", "An RSA, DSA or Diffie-Hellman key below 2048 bits is weak today, also without a quantum computer.", "Make new keys of 3072 bits or more, give the new public key to everyone who needs it, and then take the old one away.", "Plan the move to a post quantum method, as for every classical key."},
	{"old signature", planNow, "Replace %s in signatures", weakTodayWhy, "Sign with SHA-256 or stronger. Whoever checks the signatures has to know the new method first.", "Plan the move of the signatures to ML-DSA."},
	{"old", planNow, "Replace %s", weakTodayWhy, "Change it to the suggested replacement. Data that was written the old way may still have to be read, so look at that first.", ""},
	{"new settings", planNext, "Allow TLS 1.3", "The post quantum key exchange needs TLS 1.3. " + recordedWhy, "Allow TLS 1.3 beside TLS 1.2, as the guide says.", hybridLater},
	{"agreement", planNext, "Change the key exchange with %s", recordedWhy, "Find out which data goes this way, and how long it must stay private. For TLS and SSH, newer versions of the server or the library often bring the new key exchange with them.", "Use both together, the older method and ML-KEM. Then the connection stays safe if one of them breaks."},
	{"encryption", planNext, "Change what is encrypted with %s", "Someone can copy the encrypted data today and open it later, when a large quantum computer exists. So data that must stay private for many years comes first.", "Write down what is encrypted this way, how long it must stay private, and who has to open it.", "Encrypt new data with the suggested replacement. For old data that must stay private, encrypt it again."},
	{"key", planLater, "Find out what the %s keys are for", "A large quantum computer could break this kind of key. How soon to change it depends on what it protects.", "Look at what each key does. If it encrypts or agrees on keys, do it first, because that data can be copied today. If it only signs, it can wait until the others are done.", "Change it to the suggested replacement that fits its use."},
	{"signature", planLater, "Plan new signatures for %s", laterWhy, "Write down who makes these signatures, who checks them, and for how long they must be trusted.", "Move to the suggested replacement as soon as everyone who checks them can read it. Begin with what must be trusted for many years, such as signed software."},
	{"certificate", planLater, "Plan new certificates for %s keys", laterWhy, "Write down where these certificates are used, and who issues them.", "Ask who issues them from when they offer ML-DSA. Until then, keep renewing as usual."},
	{"contract", planLater, "Plan for the signatures in smart contracts", "The blockchain decides which signatures it can check.", "Write down which contracts check one, and keep that check in a part that can be replaced.", "Move when the blockchain does."},
	{"proof", planLater, "Ask about the proofs on elliptic curves", "A large quantum computer could break short proofs such as a zk-SNARK. Proofs that use only hashes, such as STARKs, do not have this weakness.", "Ask the makers of the proof system for their plan.", ""},
	{"draft", planLater, "Move from the early draft to the standard", "This is an early draft of a post quantum method. The published standard is a different method, and the two do not work together.", "Find out who else uses the draft with you.", "Move together to the published standard, ML-KEM or ML-DSA."},
}

// The questions about findings that only a person can judge.
var planQuestions = []struct{ kind, title, question, yes, no string }{
	{"hash", "What is %s for", "Does it protect something, such as a password, a signature, or a check against changes that someone makes on purpose?",
		"It is weak today, so change it soon to the suggested replacement.", "It can stay, for example when it only names a file or finds two that are the same."},
	{"cipher", "Is %s still in use", "Does this code still encrypt or open something with it?",
		"It is weak today, so change it soon to the suggested replacement. Look first at data that was written the old way.", "Take the code away, or leave it with a reason."},
	{"certificate question", "Is the %s certificate still needed", "Does a server, a program or a person still show this certificate to someone?",
		"Keep renewing it as usual. Ask who issues it from when they offer ML-DSA, and plan the change then.", "Take it away, or leave it with a reason."},
	{"key question", "What is the %s key for", "Does this key still encrypt, agree on keys or sign?",
		"If it encrypts or agrees on keys, plan its change first, because that data can be copied today. If it signs, plan a move to ML-DSA. If the file holds a private key, look also at who can read it.", "Take the key away, or leave it with a reason."},
	{"tls", "What does the running server offer", "Do your visitors get TLS 1.3 with a post quantum key exchange? For a website, `quantum-check web --authorized <site>` shows it.",
		"Nothing has to change here.", "Change the settings as the guide for your server says. `quantum-check fix` lists the guides."},
	{"together", "Do the older and the new method work together", "Does this file use ML-KEM together with the older method, so that both have to break before the data is open?",
		"That is a good step, and nothing has to change here.", "Use both together, or plan the change of the older one."},
	{"open", "What is used here", "Can a large quantum computer break the method, or is it weak today? The place does not say it clearly, so someone who knows this project has to look.",
		"Plan its change as for the tasks above.", "It can stay."},
}

// noteReason says how an answer is kept, so that it is not asked again.
const noteReason = " Write the reason in a comment beside it, `quantum-check: ignore: your reason`, or in the file `.quantum-check-ignore`. Then the next check does not ask again."

// ReadPlan makes a plan from a saved JSON report. The file is its name.
func ReadPlan(data []byte, file string) (*Plan, error) {
	run, err := ReadRun(data)
	if err != nil {
		return nil, err
	}
	return MakePlan(run, file), nil
}

// ReadRun reads a saved JSON report.
func ReadRun(data []byte) (*engine.Run, error) {
	data = engine.UTF8(data)
	var kind struct {
		Format       string          `json:"bomFormat"`
		Observations json.RawMessage `json:"observations"`
	}
	run := &engine.Run{}
	switch err := json.Unmarshal(data, &kind); {
	case err == nil && kind.Format != "":
		return nil, fmt.Errorf("is an inventory, and a plan needs the report of a check; save one with --format json")
	case err != nil || !strings.HasPrefix(string(kind.Observations), "["):
		return nil, fmt.Errorf("is no JSON report with findings; save one with --format json, such as from quantum-check code")
	}
	if err := json.Unmarshal(data, run); err != nil {
		return nil, errors.New("is a report that could not be read, because one of its parts has another form") // The words of the error can have text of the file in them.
	}
	for i, item := range run.Observations { // Reports before 0.8.0 do not say what a finding is at risk from.
		if len(item.Risks) == 0 {
			run.Observations[i].Risks = engine.Risks(item)
		}
	}
	return run, nil
}

// MakePlan puts the findings that one change repairs into one task.
func MakePlan(run *engine.Run, file string) *Plan {
	side, items := compare.Of(run), run.Observations
	if !readsFiles(run.Mode) {
		items = auditItems(run) // With the certificates of servers.
	}
	plan := &Plan{SchemaVersion: "1", Tasks: []*Task{}, Review: []*Task{}, NotChecked: []PlanGap{}, LeftOut: []PlanCount{},
		Report: PlanSource{File: compare.Plain(file), Tool: side.Tool, Mode: side.Mode, Made: run.StartedAt,
			Checked: run.Coverage.Checked, Selected: run.Coverage.Selected, Findings: len(run.Observations)}}
	tasks := map[string]*Task{}
	bad, old := badCertificates(run, items), map[string]bool{}
	for _, item := range items {
		if kind, _ := planKind(item, bad); kind == "settings" && leftOut(run, item) == "" {
			old[item.Locator] = true
		}
	}
	left := map[string]int{}
	for at, item := range items {
		if at >= len(run.Observations) {
			if at = connectionOf(run, item); at < 0 {
				continue // An entry without a fingerprint is no certificate that a check wrote.
			}
		}
		if why := leftOut(run, item); why != "" {
			left[why]++
			continue
		}
		if readsFiles(run.Mode) {
			item.ReplaceWith = engine.Replacement(item) // The report can be from an older version.
		}
		item.Fix = cmp.Or(item.Fix, engine.FixFor(item))
		kind, review := planKind(item, bad)
		if kind == "new settings" && old[item.Locator] {
			kind = "settings" // One change of the file repairs both.
		}
		subject, where := planSubject(kind, item), ""
		if perPlace[kind] {
			where = engine.Locator(item.Locator, false) // The same when the report hides the name.
			if engine.HiddenLocator(item.Locator) {
				where = item.Locator
			}
		}
		key := strings.Join([]string{kind, subject, sourceName(item.Source), where}, "\x00")
		task := tasks[key]
		if task == nil {
			digest := sha256.Sum256([]byte("quantum-check plan\x00" + key))
			task = &Task{Ref: "QC-" + hex.EncodeToString(digest[:4]), kind: kind, subject: subject, server: !readsFiles(run.Mode)}
			tasks[key] = task
			if review {
				plan.Review = append(plan.Review, task)
			} else {
				plan.Tasks = append(plan.Tasks, task)
			}
		}
		task.add(run, side.All()[at], item, at)
	}
	for _, task := range plan.Tasks {
		task.finish()
	}
	for _, task := range plan.Review {
		task.ask()
	}
	plan.Tasks, plan.Review = inOrder(plan.Tasks), inOrder(plan.Review)
	for _, why := range leftOutReasons {
		if left[why] != 0 {
			plan.LeftOut = append(plan.LeftOut, PlanCount{left[why], why})
		}
	}
	plan.gaps(run)
	return plan
}

// These kinds have one task for each file or server. One change of a setting
// repairs one file, and the files can belong to different servers.
var perPlace = map[string]bool{"settings": true, "new settings": true, "renew": true, "open connection": true}

const (
	inInventory  = "for the inventory only, such as AES and SHA-256"
	inNames      = "only named in a list or a setting, not seen in use"
	inOpenCalls  = "calls whose method is not in the code; the text report lists them, and a person has to look at the keys or the settings"
	inLibraries  = "libraries with cryptography; keep them up to date"
	inNewMethods = "with a new method already, which is a good step"
	inOther      = "in tests, examples or copied libraries"
	inIgnored    = "accepted with a mark or an ignore file"
	inComparison = "what an old client gets from a server that has the new key exchange already"
)

var leftOutReasons = []string{inComparison, inInventory, inOpenCalls, inNames, inLibraries, inNewMethods, inOther, inIgnored}

// leftOut says why a finding is in no task.
func leftOut(run *engine.Run, item engine.Observation) string {
	switch {
	case comparison(run, item) || olderSSH(run, item):
		return inComparison
	case item.Ignored:
		return inIgnored
	case apart(run, item):
		return inOther
	case engine.MethodNotNamed(item):
		return inOpenCalls
	case item.Kind == engine.Inventory:
		return inInventory
	case !run.Counts(item):
		return inNames
	case engine.NamesNewMethod(item) || item.Result == engine.Ready:
		return inNewMethods
	case item.Result != engine.AtRisk && item.Package != "":
		return inLibraries
	}
	return ""
}

// olderSSH says if an SSH server offers this key exchange only for older
// programs, beside the new one.
func olderSSH(run *engine.Run, item engine.Observation) bool {
	return item.Source == "ssh_server" && item.Purpose == "key_establishment" && stepFor(item) == "agreement" &&
		run.SSH != nil && run.SSH.Server == item.Locator && run.SSH.Result == engine.Ready
}

var certificateSource = map[string]bool{"pem_certificate": true, "der_certificate": true, "certificate_signature": true, servedCertificate: true}

// connectionOf gives the number that the comparison has for the certificate of
// a server. It follows the findings, one for each connection with one.
func connectionOf(run *engine.Run, item engine.Observation) int {
	at := len(run.Observations)
	for _, entry := range run.TLS {
		if entry.Fingerprint == "" {
			continue
		}
		if entry.Fingerprint == item.Fingerprint && cmp.Or(entry.Server, run.Target) == item.Locator {
			return at
		}
		at++
	}
	return -1
}

// badCertificates are the places with a certificate that needs renewing now.
func badCertificates(run *engine.Run, items []engine.Observation) map[string]bool {
	bad := map[string]bool{}
	for _, item := range items {
		if certificateSource[item.Source] && run.Counts(item) && (item.Expiry != "" || slices.Contains([]string{"small", "old"}, stepFor(item))) {
			bad[item.Locator] = true
		}
	}
	return bad
}

// planKind gives the kind of a finding, and if it is one for review.
func planKind(item engine.Observation, bad map[string]bool) (kind string, review bool) {
	if certificateSource[item.Source] {
		if bad[item.Locator] {
			return "renew", false
		}
		if item.Result == engine.AtRisk {
			return "certificate", false
		}
		if item.Algorithm != "" && stepFor(item) == "unknown" {
			return "certificate question", true
		}
	}
	if item.Algorithm == engine.NoEncryption || item.Algorithm == engine.NoMessageCheck {
		return "open connection", false
	}
	if item.Source == "tls" && item.Result == engine.AtRisk {
		return "agreement", false // Whatever the name of its curve is.
	}
	setting := item.Purpose == "protocol_configuration" || item.Source == "server_settings" || item.Source == "ssh_server"
	step := stepFor(item)
	switch {
	case setting && step == "old":
		return "settings", false
	case setting && item.Algorithm == "TLS" && step == "agreement":
		return "new settings", false
	case item.Reason == engine.DraftReason:
		return "draft", false
	case item.Result == engine.AtRisk:
		switch {
		case step == "old" && item.Purpose == "signature":
			return "old signature", false
		case step == "key" && engine.Encrypts(item):
			return "encryption", false
		}
		return step, false
	case item.Reason == engine.HybridReason:
		return "together", true
	}
	switch item.Algorithm {
	case "MD2", "MD4", "MD5", "SHA-1", "HMAC-SHA-1", "RIPEMD-160":
		return "hash", true
	case "DES", "DESEDE", "3DES", "RC2", "RC4", "Blowfish":
		return "cipher", true
	case "TLS", "legacy TLS":
		return "tls", true
	case "RSA", "ECC", "DSA", "DH", "Ed25519", "X25519":
		return "key question", true
	}
	return "open", true
}

// planSubject is what a task is about.
func planSubject(kind string, item engine.Observation) string {
	switch kind {
	case "settings", "new settings", "renew", "secret", "contract", "proof", "tls", "together", "open connection":
		return ""
	case "open":
		return item.Reason
	}
	return engine.HMACName(item.Algorithm, item.Purpose)
}

// sourceName is the kind of file, for a title.
func sourceName(source string) string {
	return map[string]string{"go_source": "Go", "java_source": "Java", "kotlin_source": "Kotlin", "javascript": "JavaScript", "javascript_source": "JavaScript",
		"typescript_source": "TypeScript", "python_source": "Python", "csharp_source": "C#", "rust_source": "Rust", "php_source": "PHP", "ruby_source": "Ruby",
		"swift_source": "Swift", "c_source": "C and C++", "solidity_source": "Solidity", "terraform": "Terraform", "kubernetes": "Kubernetes"}[source]
}

func (t *Task) add(run *engine.Run, found compare.Finding, item engine.Observation, at int) {
	words := found.Words()
	switch {
	case item.Source == servedCertificate:
		found.Where = compare.Plain(item.Locator)
	case item.Source == "tls" && !strings.Contains(item.Locator, " "):
		found.Where = compare.Plain(cmp.Or(run.Target, item.Locator)) // The finding has only the name of the connection.
	}
	one := PlanFinding{Finding: found, ID: compare.Plain(item.ID), Words: words, Replace: compare.Plain(item.ReplaceWith), at: at}
	for _, note := range []string{calledFrom(item, callerPlace), through(item), endedNote(item)} {
		if note != "" {
			one.Notes = append(one.Notes, compare.Plain(note))
		}
	}
	if t.kind == "open" || t.kind == "renew" && item.Expiry != "" {
		note := item.Reason
		if item.Expiry != "" {
			date, _, _ := strings.Cut(item.NotAfter, "T")
			note = map[bool]string{true: "expired on ", false: "ends on "}[item.Expiry == engine.Expired] + date
		}
		one.Notes = append(one.Notes, compare.Plain(note))
	}
	t.Findings = append(t.Findings, one)
	bits, curve := engine.CurveBits(item)
	switch {
	case engine.WeakKey(item):
	case item.Algorithm == "DSA" && (item.Result == engine.AtRisk || t.kind == "certificate question"):
		t.first = dsaWhy
	case t.kind == "certificate question" && engine.SmallCurve(item) && t.first == "":
		t.first = curveWhy
	case item.Result != engine.AtRisk || t.first == dsaWhy || t.first == pairingWhy:
	case engine.PairingCurve(item):
		t.first = pairingWhy
	case endsFirst(item):
		t.first = curveWhy
	case engine.BinaryCurve(item) && t.first != curveWhy:
		t.first = binaryWhy
	case curve && bits == 0 && item.Parameter == "" && t.first == "":
		t.first = whichCurve
	}
	t.small = t.small || item.Result == engine.AtRisk && endsFirst(item) && !engine.PairingCurve(item)
	if item.Fix != "" && fixes.Guide(item.Fix) != "" && !slices.ContainsFunc(t.Guides, func(g PlanGuide) bool { return g.Name == item.Fix }) {
		t.Guides = append(t.Guides, PlanGuide{item.Fix, fixes.Title(item.Fix), fixes.Page + item.Fix + ".md"})
	}
}

func through(item engine.Observation) string {
	if item.Through == "" {
		return ""
	}
	return "through the call in " + item.Through
}

// finish gives a task its words, when all its findings are known.
func (t *Task) finish() {
	t.sort()
	for i, one := range planKinds {
		if one.kind != t.kind {
			continue
		}
		t.order, t.Priority, t.Why, t.Now, t.Later = i, one.priority, one.why, one.now, one.later
		subject := compare.Plain(t.subject)
		if t.kind == "settings" {
			subject = t.oldSettings()
		}
		if noGuide := map[string]string{
			"settings":     "Allow only TLS 1.2 and TLS 1.3 there, and take old ciphers out. One change can repair every place in this list. Look first at who still needs the old ones.",
			"new settings": "Allow TLS 1.3 beside TLS 1.2, when the software or the service that reads these settings has it.",
		}[t.kind]; noGuide != "" && len(t.Guides) == 0 {
			t.Now, t.Later = noGuide, noGuideLater
		}
		switch {
		case t.kind == "small" && subject == "DSA":
			t.Now, t.Later = dsaSmall, ""
		case t.kind == "small" && subject == "ECC":
			t.Why, t.Now = curveSmallWhy, curveSmall
		}
		t.sooner()
		if len(t.Findings) == 1 {
			for _, more := range [][2]string{{"Replace small %s keys", "Replace the small %s key"}, {"Find out what the %s keys are for", "Find out what the %s key is for"}} {
				one.title = strings.Replace(one.title, more[0], more[1], 1)
			}
		}
		t.name(titled(one.title, subject))
		return
	}
	t.order = len(planKinds) // A step that has no words here yet.
	t.Priority, t.Why = planLater, stepText(t.kind)
	t.name("Look at " + compare.Plain(t.subject))
}

// sooner moves a task up when an official text ends its method before others.
func (t *Task) sooner() {
	if t.first == "" || !slices.Contains([]string{"agreement", "encryption", "key", "signature", "certificate", "proof"}, t.kind) {
		return
	}
	if t.Priority == planLater {
		t.Priority = planNext
	}
	if t.first == dsaWhy || t.first == pairingWhy {
		t.Priority = planNow
	}
	t.Why = strings.Replace(t.Why, laterWhy, notBroken+".", 1) + t.first
	if t.first == pairingWhy && t.small {
		t.Why += curveWhy
	}
	switch {
	case t.kind == "certificate" && t.first == dsaWhy:
		t.Later = "Ask who issues them from when they offer ML-DSA."
		t.Now += " Take an RSA key of 3072 bits or a P-384 key for the next one."
	case t.small && (t.kind == "signature" || t.kind == "certificate"):
		t.Later += curveLater
	}
}

// ask gives a question its words.
func (t *Task) ask() {
	t.sort()
	for i, one := range planQuestions {
		if one.kind != t.kind {
			continue
		}
		t.order, t.Question, t.IfYes, t.IfNo = i, one.question, one.yes, one.no
		if t.kind != "tls" && t.kind != "together" {
			t.IfNo += noteReason
		}
		switch {
		case t.kind == "open":
			t.Why = compare.Plain(t.subject)
		case t.kind == "certificate question" && t.first == dsaWhy:
			t.IfYes = dsaRenew
		case t.kind == "certificate question" && t.first == curveWhy:
			t.IfYes = curveRenew
		}
		t.name(titled(one.title, compare.Plain(t.subject)))
		t.Title += "?"
	}
}

func titled(title, subject string) string {
	if strings.Contains(title, "%s") {
		return fmt.Sprintf(title, subject)
	}
	return title
}

// oldSettings names what a settings task takes away.
func (t *Task) oldSettings() string {
	var tls, other, ssh bool
	for _, one := range t.Findings {
		switch {
		case one.Method == "TLS":
		case one.Method == "legacy TLS" && one.Protocol != "":
			tls = true
		case slices.ContainsFunc(t.Guides, func(g PlanGuide) bool { return g.Name == "openssh" }):
			ssh = true
		default:
			other = true
		}
	}
	switch {
	case ssh:
		return "old SSH methods"
	case tls && other:
		return "old TLS and old ciphers"
	case tls:
		return "old TLS"
	}
	return "old ciphers"
}

func (t *Task) sort() {
	slices.SortStableFunc(t.Findings, func(a, b PlanFinding) int {
		return cmp.Or(cmp.Compare(a.Where, b.Where), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Words, b.Words))
	})
	slices.SortFunc(t.Guides, func(a, b PlanGuide) int { return cmp.Compare(a.Name, b.Name) })
	count := map[string]int{}
	for _, one := range t.Findings {
		count[one.Replace]++
	}
	if perPlace[t.kind] && len(count) != 1 {
		return // The parts of a setting have suggestions of their own.
	}
	for _, one := range t.Findings { // The one that most places have.
		if count[one.Replace] > count[t.Replace] {
			t.Replace = one.Replace
		}
	}
}

// name makes the title of a task, with its place or how many there are.
func (t *Task) name(about string) {
	var places []string
	for _, one := range t.Findings {
		if !slices.Contains(places, one.Where) {
			places = append(places, one.Where)
		}
	}
	t.about, t.place, t.Title = about, places[0], about
	what, link := "files", " in "
	if t.server {
		what, link = "places", " at "
	}
	if len(places) > 1 {
		t.about += fmt.Sprintf(" in %d %s", len(places), what)
		t.place, t.Title = "", t.about
	} else if t.place != "" {
		t.about += link
		t.Title = t.about + t.place
	}
}

// endsSoon puts what NIST ends first before the rest of its kind.
func endsSoon(task *Task) int {
	if task.first == curveWhy {
		return 0
	}
	return 1
}

// urgent gives the place of a priority. A question has none.
func urgent(task *Task) int {
	return slices.Index([]string{planNow, planNext, planLater}, task.Priority)
}

func inOrder(tasks []*Task) []*Task {
	slices.SortFunc(tasks, func(a, b *Task) int {
		return cmp.Or(cmp.Compare(urgent(a), urgent(b)), cmp.Compare(a.order, b.order), cmp.Compare(endsSoon(a), endsSoon(b)), cmp.Compare(a.subject, b.subject), cmp.Compare(a.Findings[0].Where, b.Findings[0].Where),
			cmp.Compare(a.Findings[0].Line, b.Findings[0].Line), cmp.Compare(a.Ref, b.Ref))
	})
	return tasks
}

// gaps lists what the check did not read, each reason once.
func (p *Plan) gaps(run *engine.Run) {
	add := func(reason, place string) {
		reason = compare.Plain(reason)
		at := slices.IndexFunc(p.NotChecked, func(gap PlanGap) bool { return gap.Reason == reason })
		if at < 0 {
			at = len(p.NotChecked)
			p.NotChecked = append(p.NotChecked, PlanGap{Reason: reason})
		}
		if place = compare.Plain(place); place != "" {
			p.NotChecked[at].Places = append(p.NotChecked[at].Places, place)
		}
	}
	if run.ListedOnly {
		add("the check was limited to a list of files, and the others were not read", "")
	}
	for _, gap := range run.Coverage.Skipped {
		add(gap.Reason, gap.Locator)
	}
	if words := run.Coverage.NotReadWords(); words != "" {
		add("source code of a kind that this version does not read: "+words, "")
	}
	if run.CallsLeft {
		add("some calls of functions of the project were not followed, so a finding can be without the size that a caller gives", "")
	}
	slices.SortStableFunc(p.NotChecked, func(a, b PlanGap) int { return cmp.Compare(a.Reason, b.Reason) })
	for _, gap := range p.NotChecked {
		slices.Sort(gap.Places)
	}
}

// PlanPlaces is how many places the text of a plan shows for one task. The
// JSON form has all of them.
const PlanPlaces = 10

// planText keeps words of a report from being read as Markdown, and names in
// them from calling someone when a plan is pasted into an issue.
var planText = strings.NewReplacer(`\`, `\\`, "@", "@&#8203;", "://", `:\//`, "&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'", "*", `\*`, "[", `\[`, "]", `\]`)

// plainFile is a name that is safe in a command, here or in a folder above.
var plainFile = regexp.MustCompile(`^((?:\.\./)*)([A-Za-z0-9][A-Za-z0-9._-]*)$`)

// PlanFile gives the name of a report for a plan. A folder above shows no name,
// and any other folder is left out.
func PlanFile(place string) string {
	place = filepath.ToSlash(place)
	if plainFile.MatchString(place) {
		return place
	}
	return path.Base(place)
}

// Markdown gives the plan as text for people, with at most this many places for
// each task, or all of them with 0.
func (p *Plan) Markdown(most int) []byte {
	var out strings.Builder
	say := func(format string, values ...any) { fmt.Fprintf(&out, format+"\n", values...) }
	code := func(text string) string { return "`" + strings.ReplaceAll(text, "`", "'") + "`" }
	title := func(task *Task) string {
		text := planText.Replace(task.about)
		if task.place != "" {
			text += code(task.place)
		}
		if task.Question != "" {
			text += "?"
		}
		return text
	}
	places := func(task *Task) {
		shown := task.Findings
		if most > 0 && len(shown) > most {
			shown = shown[:most]
		}
		for _, one := range shown {
			text := code(one.Words)
			if one.Replace != task.Replace && one.Replace != "" {
				text += " · here: " + planText.Replace(one.Replace)
			}
			for _, note := range one.Notes {
				text += " · " + planText.Replace(note)
			}
			say("  - %s", text)
		}
		if more := len(task.Findings) - len(shown); more > 0 {
			say("  - and %d more, which `--max-places 0` and `--format json` show", more)
		}
	}
	advice := func(task *Task) {
		if task.Replace != "" {
			say("- **Suggested replacement:** %s", planText.Replace(task.Replace))
		}
		for _, guide := range task.Guides {
			say("- **Guide:** [%s](%s), or `quantum-check fix %s`", planText.Replace(guide.Title), guide.Link, guide.Name)
		}
		if p.Report.Mode == "code" && task.hasOldTLS() {
			say("- **Patch:** `quantum-check patch` with the same folder prints a patch for the places where the change is simple. It changes no file.")
		}
	}
	from := ""
	if p.Report.File != "" {
		from = code(p.Report.File) + ", "
	}
	say("# Plan: what to change\n")
	say("Made from %s%s · %s · %s. The check read %d of %d.\n", from, planText.Replace(p.Report.Tool), planText.Replace(p.Report.Mode),
		p.Report.Made.UTC().Format("2006-01-02 15:04 UTC"), p.Report.Checked, p.Report.Selected)
	if len(p.Tasks)+len(p.Review) == 0 {
		say("**Nothing to change was found in what the check read.** Look at the part \"Not checked\" before you rely on that.")
	} else {
		say("**%s and %s.** One task is one kind of change, with every place that needs it. Start at the top.\n",
			many(len(p.Tasks), "task", "tasks"), many(len(p.Review), "question for a person", "questions for a person"))
	}
	if p.Progress != nil {
		count, rest := progressSince(&p.Progress.Progress)
		text := "**Progress: " + count + ".**"
		if rest != "" {
			text += " " + strings.ToUpper(rest[:1]) + rest[1:] + "."
		}
		if len(p.Progress.Outcomes) != 0 {
			text += " [What became of each task](#progress)"
		}
		say("%s\n", text)
	}
	switch hidden, shown := p.names(); {
	case hidden && shown:
		say("A name such as `file-258ea1365593d3fd` stands for a file whose name suggests a secret, and every report hides it.\n")
	case hidden:
		say("Names such as `file-258ea1365593d3fd` stand for files, because the report hides their names. For a plan to work with, save the report with `--show-paths`.\n")
	}
	for i, task := range p.Tasks {
		say("- [ ] %d. **%s** · %s · %s", i+1, task.Priority, title(task), task.Ref)
	}
	for i, task := range p.Review {
		say("- [ ] %d. **review** · %s · %s", len(p.Tasks)+i+1, title(task), task.Ref)
	}
	if len(p.Tasks) != 0 {
		say("\n## Tasks")
	}
	for i, task := range p.Tasks {
		say("\n### %d. %s\n\n%s · **%s**\n", i+1, title(task), task.Ref, task.Priority)
		say("- **Why:** %s", task.Why)
		say("- **Now:** %s", task.Now)
		if task.Later != "" {
			say("- **Later:** %s", task.Later)
		}
		advice(task)
		say("- **After the change,** [the comparison](#check-a-change) must say \"gone\", \"repaired\" or \"no longer counted\" for:")
		places(task)
	}
	if len(p.Review) != 0 {
		say("\n## Needs review\n\nThe check cannot answer these. Ask someone who knows this project.")
	}
	for i, task := range p.Review {
		say("\n### %d. %s\n\n%s\n", len(p.Tasks)+i+1, title(task), task.Ref)
		if task.Why != "" {
			say("- **What the check says:** %s", planText.Replace(task.Why))
		}
		say("- **Question:** %s", task.Question)
		say("- **If yes:** %s", task.IfYes)
		advice(task)
		say("- **If no:** %s", task.IfNo)
		say("- **Places:**")
		places(task)
	}
	if p.Progress != nil && len(p.Progress.Outcomes) != 0 {
		p.Progress.markdown(say, most)
	}
	if len(p.Tasks)+len(p.Review) != 0 {
		say("\n## Check a change\n\nMake one change, and run the test in its guide. Then check the same place again, with the same options as the first time, and compare.%s\n", map[bool]string{true: " The words in capital letters stand for what you checked."}[strings.Contains(p.again(), " SAME-")])
		before, after := p.files()
		say("```sh\n%s > %s\nquantum-check diff --tasks %s %s\n```\n", p.again(), after, before, after)
		say("For each task, the comparison says one of these:\n")
		say("- **gone**: the check looked there again, and the finding is not there any more.")
		say("- **repaired**: it is still there, and what was wrong with it is not, such as a key that was too small. A new plan can have another task for it, such as the move to a post quantum method.")
		say("- **no longer counted**: the finding has an ignore mark now, or the setting around it is good now.")
		say("- **still there**: the change did not reach it, or not yet.")
		say("- **changed**: it is still there, and something else about it is different. The comparison says what.")
		say("- **could not recheck**: the second check did not read the place, so nobody knows.")
		say("\nGone means that the code or the setting changed. That everything still works is what the test in the guide is for.")
	}
	say("\n## Not checked\n")
	if len(p.NotChecked) == 0 {
		say("Everything that the check selected was read. The scope notes of the report say what such a check cannot see.")
	} else {
		say("The plan says nothing about these:\n")
	}
	for _, gap := range p.NotChecked {
		text := planText.Replace(gap.Reason)
		shown := gap.Places
		if most > 0 && len(shown) > most {
			shown = shown[:most]
		}
		for i, place := range shown {
			text += map[bool]string{true: ": ", false: ", "}[i == 0] + code(place)
		}
		if more := len(gap.Places) - len(shown); more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		say("- %s", text)
	}
	if len(p.LeftOut) != 0 {
		say("\n## In no task\n")
		for _, one := range p.LeftOut {
			say("- %d %s", one.Count, one.Reason)
		}
	}
	return []byte(out.String())
}

// files are the names of the first report and of the one to make. The second
// one stands beside the first, and never takes its place.
func (p *Plan) files() (before, after string) {
	parts := plainFile.FindStringSubmatch(p.Report.File)
	switch {
	case parts == nil:
		return "before.json", "after.json"
	case strings.EqualFold(parts[2], "after.json"):
		return p.Report.File, parts[1] + "after-2.json"
	}
	return p.Report.File, parts[1] + "after.json"
}

// names says if the report hides names of files, and if it shows some.
func (p *Plan) names() (hidden, shown bool) {
	for _, task := range append(slices.Clone(p.Tasks), p.Review...) {
		for _, one := range task.Findings {
			if engine.HiddenLocator(one.Where) {
				hidden = true
			} else {
				shown = true
			}
		}
	}
	return hidden, shown
}

// again is the command that checks once more.
func (p *Plan) again() string {
	switch {
	case p.Report.Mode == computerMode:
		return "quantum-check computer --format json"
	case p.Report.Mode == watchMode:
		return "quantum-check watch --format json -- SAME-PROGRAM"
	case slices.Contains([]string{"web", "ssh", "mail", loginMode}, p.Report.Mode):
		return "quantum-check " + p.Report.Mode + " --authorized --format json SAME-PLACE"
	case !slices.Contains([]string{"code", "program", "image"}, p.Report.Mode): // Text of a file is no command.
		return "quantum-check SAME-CHECK --format json"
	}
	shown := ""
	if _, names := p.names(); names {
		shown = " --show-paths"
	}
	place := "SAME-FILE"
	if p.Report.Mode == "code" {
		place = "SAME-FOLDER"
	}
	return "quantum-check " + p.Report.Mode + shown + " --format json " + place
}

// A TaskOutcome is what a comparison says about a task of the old report.
type TaskOutcome struct {
	Ref          string   `json:"ref"`
	Title        string   `json:"title"`
	Result       string   `json:"result"` // done, still_there, changed, could_not_recheck or partly_done
	Gone         []string `json:"gone,omitempty"`
	Repaired     []string `json:"repaired,omitempty"`
	NoLonger     []string `json:"no_longer_counted,omitempty"`
	StillThere   []string `json:"still_there,omitempty"`
	Moved        []string `json:"moved,omitempty"` // To another place, so it is still there too.
	Changed      []string `json:"changed,omitempty"`
	NotRechecked []string `json:"could_not_recheck,omitempty"`
}

const taskDone = "done"

// Outcomes says for each task what became of its findings.
func (p *Plan) Outcomes(result *compare.Result) []TaskOutcome {
	list := []TaskOutcome{}
	for _, task := range append(slices.Clone(p.Tasks), p.Review...) {
		out := TaskOutcome{Ref: task.Ref, Title: task.Title}
		for _, one := range task.Findings {
			switch became := result.Became(one.at); became.State {
			case compare.Gone:
				out.Gone = append(out.Gone, one.Words)
			case compare.Repaired:
				out.Repaired = append(out.Repaired, one.Words+" · "+strings.Join(became.What, " · "))
			case compare.NoLongerCount:
				out.NoLonger = append(out.NoLonger, one.Words)
			case compare.StillThere:
				out.StillThere = append(out.StillThere, one.Words)
			case compare.Moved:
				out.Moved = append(out.Moved, one.Words+" · "+strings.Join(became.What, " · "))
			case compare.Differs:
				out.Changed = append(out.Changed, one.Words+" · "+strings.Join(became.What, " · "))
			default:
				out.NotRechecked = append(out.NotRechecked, one.Words)
			}
		}
		done := len(out.Gone) + len(out.Repaired) + len(out.NoLonger)
		switch len(task.Findings) {
		case done:
			out.Result = taskDone
		case len(out.StillThere) + len(out.Moved):
			out.Result = compare.StillThere
		case len(out.Changed):
			out.Result = compare.Differs
		case len(out.NotRechecked):
			out.Result = compare.NotRechecked
		default:
			out.Result = "partly_done"
			if done == 0 {
				out.Result = compare.Differs
			}
		}
		list = append(list, out)
	}
	return list
}

// WriteOutcomes gives the same as text.
func WriteOutcomes(list []TaskOutcome) string {
	var out strings.Builder
	fmt.Fprintf(&out, "\ntasks of the old report: %d\n", len(list))
	for _, one := range list {
		fmt.Fprintf(&out, "  %s · %s · %s\n", one.Ref, one.Title, one.outcomeCounts())
		if one.Result == taskDone || one.Result == compare.StillThere && len(one.Moved) == 0 || one.Result == compare.NotRechecked {
			continue // Every place of the task has the same result.
		}
		for _, part := range []struct {
			name  string
			items []string
		}{{"still there", one.StillThere}, {"moved", one.Moved}, {"changed", one.Changed}, {"could not recheck", one.NotRechecked}} {
			for _, item := range part.items {
				fmt.Fprintf(&out, "    %s: %s\n", part.name, item)
			}
		}
	}
	return out.String()
}
