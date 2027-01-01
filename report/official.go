// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// officialRule is what a public body says about a method, in our words. Every
// text was read at its source, on the day in officialRead or on the one that the
// rule names. A text that we could not read is not in this list, however well
// known it is.
//
// The report says what a check found about a rule. It never says that a rule
// is met: files alone cannot show that.
type officialRule struct {
	Code, Who, Name, Where string // Who wrote it, what it is called, and the part of it.
	Link                   string
	Says, When             string
	about                  func(engine.Observation) bool // Nothing for a rule about the whole list.
	maybe                  func(engine.Observation) bool // At risk, and it could belong here: something about it is not known.
	needs                  string                        // For such a rule: what this pack gives for it.
	steps                  []officialStep                // The dates in When, the earliest first, for --dates.
	read                   string                        // The day we read it, when it is not officialRead.
}

const officialRead = "22 December 2026"

// NIST moved its dates forward on 30 December 2026. The page replaces the dates
// and the words for them in SP 800-131A and IR 8547. What it calls disallowed
// is "not allowed" here. An old method can stay as one part of a hybrid.
const (
	nistRead = "1 January 2027"
	nistPage = "https://csrc.nist.gov/projects/crypto-transitions/timelines"
	nistName = "Cryptographic Algorithm Transitions"
)

const (
	usRead  = "30 December 2026"
	usOrder = "https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/"
)

func breakable(item engine.Observation) bool { return slices.Contains(item.Risks, engine.Quantum) }

// onlySigns and onlyHidesKeys say what a finding is for, when that is known. A
// key of RSA or of an elliptic curve can be for both, so it is neither.
func onlySigns(item engine.Observation) bool {
	return slices.Contains([]string{"signature", "peer_authentication", "certificate"}, item.Purpose) ||
		slices.Contains([]string{"DSA", "Ed25519", "Ed448"}, item.Algorithm)
}

func onlyHidesKeys(item engine.Observation) bool {
	return slices.Contains([]string{"key_establishment", "encryption", "key_wrap", "protocol_configuration"}, item.Purpose) ||
		slices.Contains([]string{"DH", "X25519", "X448"}, item.Algorithm)
}

// unknownCurve is for a key or a call that does not say which curve it uses.
func unknownCurve(item engine.Observation) bool {
	bits, curve := engine.CurveBits(item)
	return curve && bits == 0 && breakable(item)
}

// oldTransport is RSA with the padding of PKCS #1 v1.5, which hides a key.
func oldTransport(item engine.Observation) bool {
	return item.Algorithm == "RSA" && item.Padding == "pkcs1v15" && !engine.WeakKey(item) && breakable(item) &&
		(item.Purpose == "key_wrap" || item.Purpose == "key_establishment")
}

func withoutTLS13(item engine.Observation) bool {
	return strings.HasPrefix(item.Reason, engine.NoTLS13)
}

// readOn says when we read the texts of these rules.
func readOn(rules []officialRule) string {
	var days []string
	for _, rule := range rules {
		days = addName(days, cmp.Or(rule.read, officialRead))
	}
	slices.SortFunc(days, func(a, b string) int {
		first, _ := time.Parse("2 January 2006", a)
		second, _ := time.Parse("2 January 2006", b)
		return first.Compare(second)
	})
	return listWords(days)
}

func named(names ...string) func(engine.Observation) bool {
	return func(item engine.Observation) bool {
		return item.Result == engine.AtRisk && slices.Contains(names, item.Algorithm)
	}
}

var officialRules = []officialRule{
	{Code: "small-keys", Who: "NIST", Name: nistName, Where: "digital signatures and key establishment", Link: nistPage, read: nistRead,
		Says:  "RSA, DSA and Diffie-Hellman keys below 2048 bits, and elliptic curves below 224 bits, are not allowed for new signatures and for agreeing on keys. Checking old signatures is still allowed for some smaller sizes, such as RSA from 1024 bits.",
		steps: []officialStep{{After: "", State: "not allowed for new signatures and for agreeing on keys"}},
		When:  "Now", about: func(item engine.Observation) bool { return item.Result == engine.AtRisk && engine.WeakKey(item) }},
	{Code: "dsa", Who: "NIST", Name: nistName, Where: "digital signatures", Link: nistPage, read: nistRead,
		Says:  "DSA is not allowed for new signatures, whatever the size of the key. Checking old ones is still allowed.",
		steps: []officialStep{{After: "", State: "not allowed for new signatures"}},
		When:  "Now", about: named("DSA")},
	{Code: "old-groups", Who: "NIST", Name: nistName, Where: "key establishment", Link: nistPage, read: nistRead,
		Says:  "Diffie-Hellman with parameters of the older kind, such as the groups of RFC 5114, is not allowed for agreeing on new keys. IKE has these as its groups 22 to 24.",
		steps: []officialStep{{After: "", State: "not allowed for agreeing on keys"}},
		When:  "Now", about: func(item engine.Observation) bool {
			return breakable(item) && !engine.WeakKey(item) && item.Reason == engine.OldGroupReason
		}},
	{Code: "rsa-transport", Who: "NIST", Name: nistName, Where: "key establishment", Link: nistPage, read: nistRead,
		Says:  "RSA with the padding of PKCS #1 v1.5 is not allowed for sending new keys. Where the check cannot see what the padding is for, look at whether it sends a key. For signatures it is still allowed.",
		steps: []officialStep{{After: "", State: "not allowed for sending keys"}},
		When:  "Now", about: oldTransport,
		maybe: func(item engine.Observation) bool {
			return item.Algorithm == "RSA" && item.Padding == "pkcs1v15" && !engine.WeakKey(item) && breakable(item) && !engine.Signs(item) && !oldTransport(item)
		}},
	{Code: "triple-des", Who: "NIST", Name: nistName, Where: "encryption", Link: nistPage, read: nistRead,
		Says:  "Triple DES is not allowed for encryption. Its end was the last day of 2023, as SP 800-131A Revision 2 says. Reading old data with it is still allowed.",
		steps: []officialStep{{After: "2023-12-31", State: "not allowed for encryption"}},
		When:  "Since the end of 2023", about: named("3DES", "DESEDE")},
	{Code: "des", Who: "NIST", Name: "FIPS 46-3", Where: "status of the standard", Link: "https://csrc.nist.gov/pubs/fips/46-3/final",
		Says:  "The standard for DES was withdrawn.",
		steps: []officialStep{{After: "2005-05-18", State: "withdrawn"}},
		When:  "Since 19 May 2005", about: named("DES")},
	{Code: "sha1-signatures", Who: "NIST", Name: nistName, Where: "hash functions", Link: nistPage, read: nistRead,
		Says:  "SHA-1 is not allowed for new signatures. Checking old ones is still allowed.",
		steps: []officialStep{{After: "", State: "not allowed for new signatures"}},
		When:  "Now", about: func(item engine.Observation) bool {
			return named("SHA-1")(item) && (item.Purpose == "signature" || item.Source == "certificate_signature")
		}},
	{Code: "sha1", Who: "NIST", Name: nistName, Where: "hash functions and message authentication", Link: nistPage, read: nistRead,
		Says:  "SHA-1 is deprecated for every use that protects something, HMAC included, and then not allowed. Checking and reading what was protected before is still allowed.",
		steps: []officialStep{{After: "", State: "deprecated"}, {After: "2030-12-31", State: "not allowed"}},
		When:  "Deprecated now, not allowed after 2030", about: named("SHA-1", "HMAC-SHA-1")},
	{Code: "md5", Who: "IETF", Name: "RFC 6151", Where: "section 2", Link: "https://www.rfc-editor.org/rfc/rfc6151",
		Says:  "MD5 is no longer acceptable where two texts must not give the same result, such as in signatures. As a plain check for transfer errors it can stay.",
		steps: []officialStep{{After: "", State: "no longer acceptable in signatures"}},
		When:  "Now", about: func(item engine.Observation) bool {
			return named("MD5")(item) && item.Purpose != "mac" && item.Source != "server_settings" && item.Source != "ssh_server"
		}},
	{Code: "rc4", Who: "IETF", Name: "RFC 7465", Where: "section 2", Link: "https://www.rfc-editor.org/rfc/rfc7465",
		Says:  "TLS connections must not use RC4. This text is about TLS only.",
		steps: []officialStep{{After: "", State: "not allowed in TLS"}},
		When:  "Now", about: func(item engine.Observation) bool { return named("RC4")(item) && item.Source == "server_settings" }},
	{Code: "old-ssl", Who: "IETF", Name: "RFC 7568", Where: "section 3", Link: "https://www.rfc-editor.org/rfc/rfc7568",
		Says:  "SSL 3.0 must not be used.",
		steps: []officialStep{{After: "", State: "not allowed"}},
		When:  "Now", about: func(item engine.Observation) bool {
			return named("legacy TLS")(item) && item.ProtocolVersion == "SSL 3.0"
		}},
	{Code: "old-tls", Who: "IETF", Name: "RFC 8996", Where: "sections 4 and 5", Link: "https://www.rfc-editor.org/rfc/rfc8996",
		Says:  "TLS 1.0 and TLS 1.1 must not be used.",
		steps: []officialStep{{After: "", State: "not allowed"}},
		When:  "Now", about: func(item engine.Observation) bool {
			return named("legacy TLS")(item) && (strings.HasSuffix(item.ProtocolVersion, "1.0") || strings.HasSuffix(item.ProtocolVersion, "1.1"))
		}},
	{Code: "nist-curves", Who: "NIST", Name: nistName, Where: "elliptic curves below 384 bits", Link: nistPage, read: nistRead,
		Says:  "Elliptic curves below 384 bits, such as P-256 and Ed25519, are deprecated, and then not allowed for new signatures and for agreeing on keys. Checking old signatures is still allowed. The tables do not name X25519, secp256k1 and some others. They are here because of their size.",
		steps: []officialStep{{After: "", State: "deprecated"}, {After: "2027-12-31", State: "not allowed for new signatures and for agreeing on keys"}},
		When:  "Deprecated now, not allowed after 2027",
		about: func(item engine.Observation) bool {
			return breakable(item) && !engine.WeakKey(item) && engine.SmallCurve(item)
		},
		maybe: unknownCurve},
	{Code: "nist-binary-curves", Who: "NIST", Name: nistName, Where: "elliptic curves over binary fields", Link: nistPage, read: nistRead,
		Says:  "Elliptic curves over binary fields, such as K-409 and B-571, are deprecated whatever their size. After 2032 NIST plans not to allow them for new signatures and for agreeing on keys.",
		steps: []officialStep{{After: "", State: "deprecated"}, {After: "2032-12-31", State: "not allowed"}},
		When:  "Deprecated now, not allowed after 2032, as NIST plans it", about: func(item engine.Observation) bool {
			return breakable(item) && !engine.WeakKey(item) && !engine.SmallCurve(item) && engine.BinaryCurve(item)
		}},
	{Code: "quantum-nist", Who: "NIST", Name: nistName, Where: "RSA, larger elliptic curves and Diffie-Hellman", Link: nistPage, read: nistRead,
		Says:  "RSA and Diffie-Hellman from 2048 bits and elliptic curves from 384 bits are deprecated first. After 2032 NIST plans not to allow them for new signatures and for agreeing on keys. Deprecated means that there is some risk, and that the owner of the data has to decide about it.",
		steps: []officialStep{{After: "2028-12-31", State: "deprecated"}, {After: "2032-12-31", State: "not allowed"}},
		When:  "Deprecated after 2028, not allowed after 2032, as NIST plans it", about: func(item engine.Observation) bool {
			ownRule := item.Algorithm == "DSA" || item.Reason == engine.OldGroupReason || oldTransport(item) || engine.BinaryCurve(item)
			return breakable(item) && !engine.WeakKey(item) && !engine.SmallCurve(item) && !ownRule
		}},
	{Code: "us-keys", Who: "White House, United States", Name: "Executive Order 14412", Where: "section 4(b)(ii)", Link: usOrder, read: usRead,
		Says:  "For federal agencies: their high value assets and high impact systems agree on keys with post quantum methods by the end of 2030. National security systems are not part of it.",
		steps: []officialStep{{After: "2030-12-31", State: "the most important systems of federal agencies agree on keys with new methods", Goal: true}},
		When:  "End of 2030", about: func(item engine.Observation) bool { return breakable(item) && !onlySigns(item) }},
	{Code: "us-signatures", Who: "White House, United States", Name: "Executive Order 14412", Where: "section 4(b)(iii)", Link: usOrder, read: usRead,
		Says:  "For federal agencies: the same systems sign with post quantum methods by the end of 2031.",
		steps: []officialStep{{After: "2031-12-31", State: "the most important systems of federal agencies sign with new methods", Goal: true}},
		When:  "End of 2031", about: func(item engine.Observation) bool { return breakable(item) && !onlyHidesKeys(item) }},
	{Code: "us-tls13", Who: "White House, United States", Name: "OMB memorandum M-26-15", Where: "appendix A, part 4", Link: "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf", read: usRead,
		Says:  "Federal agencies support TLS 1.3 or a later version by 2 January 2030.",
		steps: []officialStep{{After: "2030-01-02", State: "federal agencies support TLS 1.3", Goal: true}},
		When:  "2 January 2030", about: func(item engine.Observation) bool { return item.Result == engine.AtRisk && withoutTLS13(item) }},
	{Code: "quantum-eu", Who: "European Union", Name: "Coordinated Implementation Roadmap, version 1.1", Where: "timeline", Link: "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
		Says:  "A recommendation to the member states: begin by the end of 2026, move the uses with a high risk by the end of 2030, and those with a medium risk by the end of 2035.",
		steps: []officialStep{{After: "2030-12-31", State: "uses with a high risk have moved", Goal: true}, {After: "2035-12-31", State: "uses with a medium risk have moved", Goal: true}},
		When:  "2026, 2030 and 2035", about: breakable},
	{Code: "quantum-uk", Who: "NCSC, United Kingdom", Name: "Timelines for migration to post-quantum cryptography", Where: "key milestones", Link: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
		Says:  "Find what you use and make a first plan by 2028, make the most important changes by 2031, and finish by 2035.",
		steps: []officialStep{{After: "2031-12-31", State: "the most important changes are made", Goal: true}, {After: "2035-12-31", State: "the move is finished", Goal: true}},
		When:  "2028, 2031 and 2035", about: breakable},
	{Code: "pci-inventory", Who: "PCI Security Standards Council", Name: "PCI DSS version 4", Where: "requirement 12.3.3, as quoted in a talk that the council published", Link: "https://www.pcisecuritystandards.org/day-1_t2_7_pci-dss-v4-0_final/",
		Says:  "For systems with card data: keep a list of the cryptographic cipher suites and protocols in use, with their purpose and place, and review it.",
		When:  "At least once every 12 months",
		needs: "This pack can be a part of that list. Add what runs on your servers and what your suppliers use."},
}

// officialCodes names the rules that a finding which counts is about.
func officialCodes(run *engine.Run, item engine.Observation) []string {
	var codes []string
	if !auditCounts(run, item) {
		return nil
	}
	for _, rule := range officialRules {
		if rule.about != nil && rule.about(item) {
			codes = append(codes, rule.Code)
		}
	}
	return codes
}

// openFor says if a finding with an open question would be about a rule, once
// somebody finds out what it is for or which curve it uses.
func openFor(run *engine.Run, rule officialRule, item engine.Observation) bool {
	if rule.maybe != nil && auditCounts(run, item) && rule.maybe(item) {
		return true
	}
	if rule.about == nil || item.Result != engine.Unknown || !run.Counts(item) || item.Package != "" || engine.NamesNewMethod(item) || item.Reason == engine.DraftReason ||
		!slices.Contains([]string{"RSA", "ECC", "DSA", "DH", "Ed25519", "X25519", "MD5", "SHA-1", "HMAC-SHA-1", "DES", "DESEDE", "3DES", "RC4", "legacy TLS"}, item.Algorithm) && !withoutTLS13(item) {
		return false
	}
	if withoutTLS13(item) && rule.Code != "us-tls13" {
		return false // The others are about a method, and this names none.
	}
	item.Result = engine.AtRisk
	item.Risks = engine.Risks(item)
	return rule.about(item) || rule.maybe != nil && rule.maybe(item)
}
