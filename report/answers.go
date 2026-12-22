// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// topics are the official questions in our own words, by list and in order.
// The guide of ASD, CISA and NSA has the licence CC BY 4.0. The AUSCERT list
// prints no licence, so only the topic of each question is here.
var topics = map[string][]string{
	"asd-2026": {
		"Where in the product is cryptography used?",
		"Is any cryptography fixed in code or hardware, so that it is hard to change?",
		"Do parts from others bring in cryptography?",
		"How does cryptography get updated?",
		"Does the product depend on hardware roots of trust?",
		"How is firmware checked to be genuine?",
		"Can firmware and startup checks move to post quantum signatures?",
		"Which customer data flows depend on classical public key cryptography?",
		"How long does the product assume that its data stays sensitive?",
		"Is there a written assessment of the quantum risk of this product?",
		"Are the risks for signing, encryption and sign in treated separately?",
		"Can customers choose stronger cryptographic settings today?",
		"Which ways to sign in or prove an identity depend on classical public key cryptography?",
		"Which parts need new hardware or a redesign?",
		"Are modes offered that use a post quantum and a classical method together, and when do they end?",
		"How does customer risk decide the order of the work?",
		"Who oversees the move to post quantum cryptography?",
		"Which post quantum methods will be supported, and when?",
		"Are the post quantum methods ready for production?",
		"How are cryptographic libraries checked and kept up to date?",
		"How will key management, certificate sizes and lifetimes change?",
		"How do customers turn post quantum protection on?",
		"Is post quantum protection a part of the base licence?",
		"How are customers told about cryptographic changes?",
		"Do customers get guides for the move?",
		"How will classical cryptography be retired, with any mixed use in between?",
		"Are support and engineering staff trained for post quantum cryptography?",
		"Does the plan follow official guidance and reach post quantum protection by the end of 2030?",
		"Is the work on standards followed, and does it shape the plan?",
	},
	"auscert-1-0": {
		"Governance of the post quantum plan",
		"An inventory of cryptography (CBOM)",
		"A budget for the move",
		"The plan for the new NIST standards",
		"The date for post quantum protection of data in transit",
		"Protection of stored sensitive data",
		"Hardware security modules",
		"Changing a method fast when it fails",
		"Readiness of the main suppliers",
		"Old and weak cryptography that is still in use",
	},
}

// answered is a question that this check has something to say about.
type answered struct{ Code, Topic, Evidence, Add string }

// questionPage is one official list in the audit report.
type questionPage struct {
	Title, Publisher, Published, Link, Terms string
	Answered                                 []answered
	Code, Plan, Yours                        []answered // For a check of the code, for a plan with dates, and for the owner.
}

var listTerms = map[string]string{
	"asd-2026":    "In our words, after the official guide, which has the licence CC BY 4.0.",
	"auscert-1-0": "Only the topic of each question is shown. Read the official questions at the link.",
}

// questionPages matches the official questions with what was found. Mail and
// SSH checks have none, because the lists were not matched to them.
func questionPages(run *engine.Run, facts evidence) ([]questionPage, error) {
	mode := run.Mode
	if readsFiles(mode) {
		mode = "code"
	}
	var file questionList
	if err := json.Unmarshal(questionFile, &file); err != nil || mode != "code" && mode != "web" {
		return nil, err
	}
	var pages []questionPage
	for _, list := range file.Lists {
		page := questionPage{Title: list.Title, Publisher: list.Publisher, Published: list.Published, Link: list.Link, Terms: listTerms[list.Code]}
		for i, question := range list.Questions {
			if i >= len(topics[list.Code]) {
				return nil, fmt.Errorf("question %s %s has no topic", list.Code, question.Code)
			}
			one := answered{Code: fmt.Sprint(i + 1), Topic: topics[list.Code][i]}
			switch {
			case question.Support == "scan" && slices.Contains(question.Modes, mode):
				one.Evidence, one.Add = facts.answer(list.Code+" "+question.Code, mode)
				page.Answered = append(page.Answered, one)
			case question.Support == "scan":
				page.Code = append(page.Code, one)
			case question.Support == "platform":
				page.Plan = append(page.Plan, one)
			default:
				page.Yours = append(page.Yours, one)
			}
		}
		pages = append(pages, page)
	}
	return pages, nil
}

// evidence is what the answers are made from. All counts are of findings that
// count.
type evidence struct {
	totals                               engine.Totals
	methods, weak, libraries             []string // Names, each once.
	calls                                int      // In code, with a method that the code names.
	agreement, signature, other, unclear int      // By what they are for.
	agreementRisk, signatureRisk, weakAt int
	encryptRisk, keysOpen, places        int      // Keys that a person has to look at, and all places of a method.
	weakOpen                             int      // An old method, and nobody knows yet what for.
	exchanges, older, certificates       []string // Of connections. Older is what an old client gets.
	inventory                            bool     // The pack has the inventory file.
}

// keyMethods are the methods with a key pair that a large quantum computer
// could break.
var keyMethods = map[string]bool{"RSA": true, "ECC": true, "DSA": true, "DH": true, "Ed25519": true, "X25519": true}

func addName(list []string, name string) []string {
	if name == "" || slices.Contains(list, name) {
		return list
	}
	return append(list, name)
}

func evidenceOf(run *engine.Run) evidence {
	out := evidence{totals: run.Totals()}
	for _, item := range run.Observations {
		if item.Kind == engine.Inventory && !apart(run, item) && !item.Ignored {
			out.methods = addName(out.methods, item.Algorithm)
			if item.Algorithm != "" {
				out.calls++
				out.places++
			} else if slices.Contains([]string{"signature", "key_establishment", "key_generation", engine.KeyLoading}, item.Purpose) {
				out.keysOpen++
			}
		}
		if !run.Counts(item) {
			continue
		}
		if item.Package != "" {
			out.libraries = addName(out.libraries, item.Package)
			continue
		}
		out.places++
		out.methods = addName(out.methods, item.Algorithm)
		if item.Algorithm != "" && engine.InCode(item) {
			out.calls++
		}
		if slices.Contains(item.Risks, engine.WeakToday) {
			out.weakAt++
			out.weak = addName(out.weak, auditWords(item))
		}
		if item.Result == engine.Unknown && slices.Contains([]string{"MD5", "SHA-1", "HMAC-SHA-1", "DES", "DESEDE", "3DES", "RC4"}, item.Algorithm) {
			out.weakOpen++
		}
		risk := 0
		if slices.Contains(item.Risks, engine.Quantum) {
			risk = 1
		}
		if item.Reason == engine.EncryptionReason {
			out.encryptRisk += risk
		}
		switch step := stepFor(item); {
		case step == "key" || step == "unknown":
			out.unclear++
			if keyMethods[item.Algorithm] && item.Reason != engine.EncryptionReason {
				out.keysOpen++
			}
		case item.Purpose == "key_establishment" || step == "agreement" || slices.Contains([]string{"X25519", "DH", "ML-KEM"}, item.Algorithm):
			out.agreement++
			out.agreementRisk += risk
		case item.Purpose == "signature" || item.Purpose == "peer_authentication" || step == "signature" || slices.Contains([]string{"Ed25519", "DSA", "ML-DSA", "SLH-DSA", "LMS", "XMSS"}, item.Algorithm):
			out.signature++
			out.signatureRisk += risk
		default:
			out.other++
		}
	}
	for _, entry := range run.TLS {
		if entry.Profile == comparisonProfile {
			out.older = addName(out.older, entry.Group)
		} else {
			out.exchanges = addName(out.exchanges, entry.Group)
		}
		out.certificates = addName(out.certificates, entry.PublicKey)
	}
	slices.Sort(out.methods)
	slices.Sort(out.libraries)
	return out
}

func listWords(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// answer says what the check found for one question, and what a person has to
// add. The first is a draft and never the whole answer.
func (e evidence) answer(question, mode string) (found, add string) {
	if mode == "web" {
		exchange := "No key exchange with a post quantum method was seen."
		if len(e.exchanges) != 0 {
			exchange = "The connection to the website agreed on a key with " + listWords(e.exchanges) + "."
		}
		if len(e.older) != 0 {
			exchange += " With a client that knows older methods only, it agreed with " + listWords(e.older) + "."
		}
		certificate := "No certificate was seen."
		if len(e.certificates) != 0 {
			certificate = "The server proved its name with a certificate for this kind of key: " + listWords(e.certificates) + "."
		}
		switch question {
		case "asd-2026 q08":
			return exchange, "Name the customer data that goes over this website, and the connections between your own systems."
		case "asd-2026 q11":
			return exchange + " " + certificate + " The report treats the two apart.", "Say how your own risk work treats them."
		case "asd-2026 q13":
			return certificate, "Name how people and other systems sign in."
		}
		return "", ""
	}
	seen := "No cryptography was seen in the files that were checked."
	if e.places+len(e.libraries)+e.totals.Open+e.totals.Named != 0 {
		var parts []string
		if e.places != 0 {
			parts = append(parts, "Cryptography was seen in "+many(e.places, "place", "places")+".")
		}
		if len(e.methods) != 0 {
			parts = append(parts, "Methods: "+listWords(e.methods)+".")
		}
		if e.totals.Open != 0 {
			parts = append(parts, many(e.totals.Open, "more call uses", "more calls use")+" a method that is not clear from the code.")
		}
		if len(e.libraries) != 0 {
			parts = append(parts, many(len(e.libraries), "library with cryptography is", "libraries with cryptography are")+" in the dependency files.")
		}
		if e.totals.Named != 0 {
			parts = append(parts, many(e.totals.Named, "place only names a method", "places only name a method")+", in a list or a setting.")
		}
		seen = strings.Join(parts, " ")
	}
	look := ""
	if e.keysOpen != 0 {
		look = " A person has to look at " + many(e.keysOpen, "more place with a key", "more places with keys") + ", because the code does not say what the key is for or which kind it is."
	}
	risky := func(count int, none, one, more, rest string) string {
		if count == 0 {
			return "No place was seen that surely " + none + " with a method that a large quantum computer could break." + look
		}
		return many(count, "place "+one, "places "+more) + " with a method that a large quantum computer could break." + rest + look
	}
	unread := "Add what this check does not read, such as compiled programs, hardware and the services that you call."
	if mode == "program" {
		unread = "Add what this check does not see, such as names that the program puts together while it runs, hardware and the services that it calls."
	}
	switch question {
	case "asd-2026 q01":
		return seen + " The file findings.csv has every entry with its place.", unread
	case "asd-2026 q02":
		if e.calls == 0 {
			return "No call was seen that names its method in the code.", "Say if hardware or firmware has a fixed method."
		}
		return many(e.calls, "call names its method", "calls name their method") + " directly in the code.", "Say which of them can change without a new release, and if hardware or firmware has a fixed method."
	case "asd-2026 q03":
		if len(e.libraries) == 0 {
			return "No library with cryptography was seen in the dependency files that this check knows.", "Add parts from others that no dependency file lists."
		}
		return many(len(e.libraries), "library", "libraries") + " with cryptography: " + listWords(e.libraries) + ".", "Add parts from others that no dependency file lists."
	case "asd-2026 q08":
		return risky(e.agreementRisk+e.encryptRisk, "agrees on a key or encrypts", "agrees on a key or encrypts", "agree on a key or encrypt", ""), "Say which customer data they protect, and which connections this check could not see."
	case "asd-2026 q11":
		return fmt.Sprintf("The report has them apart: %d for signatures, %d for agreeing on keys, %d for other uses, and %d where a person has to say what it is for.",
			e.signature, e.agreement, e.other, e.unclear), "Say how your own risk work treats them."
	case "asd-2026 q13":
		return risky(e.signatureRisk, "signs or checks a signature", "signs or checks a signature", "sign or check a signature", " Not each of them is for signing in."), "Say how people and systems prove who they are, and which of these places belong to it."
	case "auscert-1-0 q02":
		if !e.inventory {
			return "The inventory file could not be made in this run. " + seen, unread
		}
		return "This pack has one, in the open format CycloneDX. " + seen, unread
	case "auscert-1-0 q10":
		open := ""
		if e.weakOpen != 0 {
			open = " A person has to look at " + many(e.weakOpen, "more use", "more uses") + " of old methods such as MD5 and SHA-1, which are weak only if they protect something."
		}
		if e.weakAt == 0 {
			return "Nothing was seen that is surely weak today, in the files that were checked. That does not prove that there is nothing." + open, unread
		}
		return fmt.Sprintf("Yes, in %s: %s.", many(e.weakAt, "place", "places"), listWords(e.weak)) + open, "Give the date by which each one is gone. " + unread
	}
	return "", ""
}
