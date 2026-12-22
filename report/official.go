// SPDX-License-Identifier: Apache-2.0

package report

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// officialRule is what a public body says about a method, in our words. Every
// text was read at its source on the day in officialRead. A text that we could
// not read is not in this list, however well known it is.
//
// The report says what a check found about a rule. It never says that a rule
// is met: files alone cannot show that.
type officialRule struct {
	Code, Who, Name, Where string // Who wrote it, what it is called, and the part of it.
	Link                   string
	Says, When             string
	about                  func(engine.Observation) bool // Nothing for a rule about the whole list.
	needs                  string                        // For such a rule: what this pack gives for it.
}

const officialRead = "22 December 2026"

func breakable(item engine.Observation) bool { return slices.Contains(item.Risks, engine.Quantum) }

func named(names ...string) func(engine.Observation) bool {
	return func(item engine.Observation) bool {
		return item.Result == engine.AtRisk && slices.Contains(names, item.Algorithm)
	}
}

var officialRules = []officialRule{
	{Code: "small-keys", Who: "NIST", Name: "SP 800-131A Revision 2", Where: "tables 2, 4 and 5", Link: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
		Says: "RSA, DSA and Diffie-Hellman keys below 2048 bits, and elliptic curves below 224 bits, are not allowed for new signatures and for agreeing on keys. Checking old signatures is still allowed for some smaller sizes, such as RSA from 1024 bits.",
		When: "Now", about: func(item engine.Observation) bool { return item.Result == engine.AtRisk && engine.WeakKey(item) }},
	{Code: "triple-des", Who: "NIST", Name: "SP 800-131A Revision 2", Where: "table 1", Link: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
		Says: "Triple DES is not allowed for encryption. Reading old data with it is still allowed.",
		When: "Since the end of 2023", about: named("3DES", "DESEDE")},
	{Code: "des", Who: "NIST", Name: "FIPS 46-3", Where: "status of the standard", Link: "https://csrc.nist.gov/pubs/fips/46-3/final",
		Says: "The standard for DES was withdrawn.",
		When: "Since 19 May 2005", about: named("DES")},
	{Code: "sha1-signatures", Who: "NIST", Name: "SP 800-131A Revision 2", Where: "table 8", Link: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
		Says: "SHA-1 is not allowed for new signatures, except where NIST guidance for a protocol allows it.",
		When: "Now", about: func(item engine.Observation) bool {
			return named("SHA-1")(item) && (item.Purpose == "signature" || item.Source == "certificate_signature")
		}},
	{Code: "sha1", Who: "NIST", Name: "IR 8547", Where: "table 8, note 4", Link: "https://csrc.nist.gov/pubs/ir/8547/final",
		Says: "SHA-1 is on its way out for every use that is left. Cryptographic modules that NIST validates may not use it after the end date.",
		When: "End of 2030", about: named("SHA-1", "HMAC-SHA-1")},
	{Code: "md5", Who: "IETF", Name: "RFC 6151", Where: "section 2", Link: "https://www.rfc-editor.org/rfc/rfc6151",
		Says: "MD5 is no longer acceptable where two texts must not give the same result, such as in signatures. As a plain check for transfer errors it can stay.",
		When: "Now", about: func(item engine.Observation) bool {
			return named("MD5")(item) && item.Purpose != "mac" && item.Source != "server_settings" && item.Source != "ssh_server"
		}},
	{Code: "rc4", Who: "IETF", Name: "RFC 7465", Where: "section 2", Link: "https://www.rfc-editor.org/rfc/rfc7465",
		Says: "TLS connections must not use RC4. This text is about TLS only.",
		When: "Now", about: func(item engine.Observation) bool { return named("RC4")(item) && item.Source == "server_settings" }},
	{Code: "old-tls", Who: "IETF", Name: "RFC 8996", Where: "sections 4 and 5", Link: "https://www.rfc-editor.org/rfc/rfc8996",
		Says: "TLS 1.0 and TLS 1.1 must not be used.",
		When: "Now", about: func(item engine.Observation) bool {
			return named("legacy TLS")(item) && (strings.HasSuffix(item.ProtocolVersion, "1.0") || strings.HasSuffix(item.ProtocolVersion, "1.1"))
		}},
	{Code: "quantum-nist", Who: "NIST", Name: "IR 8547", Where: "tables 2 and 4", Link: "https://csrc.nist.gov/pubs/ir/8547/final",
		Says: "RSA, elliptic curves and Diffie-Hellman are deprecated first and then not allowed, for signatures and for agreeing on keys. Deprecated means that the owner of the data has to decide if the risk is acceptable.",
		When: "Deprecated after 2030, not allowed after 2035", about: func(item engine.Observation) bool {
			return breakable(item) && !engine.WeakKey(item) && item.Algorithm != "DSA" // Those tables do not have DSA.
		}},
	{Code: "quantum-eu", Who: "European Union", Name: "Coordinated Implementation Roadmap, version 1.1", Where: "timeline", Link: "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
		Says: "A recommendation to the member states: begin by the end of 2026, move the uses with a high risk by the end of 2030, and those with a medium risk by the end of 2035.",
		When: "2026, 2030 and 2035", about: breakable},
	{Code: "quantum-uk", Who: "NCSC, United Kingdom", Name: "Timelines for migration to post-quantum cryptography", Where: "key milestones", Link: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
		Says: "Find what you use and make a first plan by 2028, make the most important changes by 2031, and finish by 2035.",
		When: "2028, 2031 and 2035", about: breakable},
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
// somebody finds out what it is for.
func openFor(run *engine.Run, rule officialRule, item engine.Observation) bool {
	if rule.about == nil || item.Result != engine.Unknown || !run.Counts(item) || item.Package != "" || engine.NamesNewMethod(item) || item.Reason == engine.DraftReason ||
		!slices.Contains([]string{"RSA", "ECC", "DSA", "DH", "Ed25519", "X25519", "MD5", "SHA-1", "HMAC-SHA-1", "DES", "DESEDE", "3DES", "RC4", "legacy TLS"}, item.Algorithm) {
		return false
	}
	item.Result = engine.AtRisk
	item.Risks = engine.Risks(item)
	return rule.about(item)
}
