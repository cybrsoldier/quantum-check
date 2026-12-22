// SPDX-License-Identifier: Apache-2.0

// Package p256 answers one question about finished checks: does the end of
// trust in P-256 authorities on 15 March 2027 touch these files and sites? It
// also lists where else P-256 is used. The guide fixes/p256.md names the
// sources.
package p256

import (
	"context"
	"crypto/x509"
	"slices"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/web"
)

// Day is the first day on which the browsers refuse such chains. Chrome names
// the start of the day in UTC.
var Day = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// What the answer about the browsers can be.
const (
	Affected       = "affected"
	Check          = "check"           // Something could not be decided.
	NotFound       = "not_found"       // Certificates were read, and none is affected.
	NoCertificates = "no_certificates" // There was none to look at.
)

// Item is one place, or several in one file with the same reason.
type Item struct {
	Target      string `json:"target"`
	Place       string `json:"place"`
	Line        int    `json:"line,omitempty"`
	Kind        string `json:"kind"`
	Count       int    `json:"count,omitempty"` // Only when it stands for more than one.
	NotAfter    string `json:"not_after,omitempty"`
	Fingerprint string `json:"fingerprint_sha256,omitempty"`
	Reason      string `json:"reason"`
}

// Target is one folder, file or site that was checked.
type Target struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // folder, file or website
	// Hybrid says if a website agreed a post quantum key exchange.
	Hybrid *bool `json:"post_quantum_key_exchange,omitempty"`
}

// Answer is the whole result.
type Answer struct {
	SchemaVersion string    `json:"schema_version"`
	Build         string    `json:"build"`
	CheckedAt     time.Time `json:"checked_at"`
	Targets       []Target  `json:"targets"`

	// Browsers is about the rule of 15 March 2027 only.
	Browsers struct {
		From         string `json:"from"`
		Answer       string `json:"answer"`
		Certificates int    `json:"certificates_checked"`
		Affected     []Item `json:"affected"`
		Check        []Item `json:"check"`
		// These are not affected, and the numbers say why.
		Ended   int `json:"ended"`
		Private int `json:"private_or_self_signed"`
		Lists   int `json:"p256_roots_in_trust_lists"`
	} `json:"browsers"`

	// Uses are the other places with P-256. No browser rule is about them.
	Uses       []Item `json:"other_uses"`
	NotCounted int    `json:"other_uses_not_counted"`
	Gaps       []Item `json:"not_checked"`

	// PathsShown says that names of files were asked for.
	PathsShown bool `json:"-"`
}

// New starts an answer.
func New(build string, now time.Time) *Answer {
	a := &Answer{SchemaVersion: "1", Build: build, CheckedAt: now.UTC(), Targets: []Target{}, Uses: []Item{}, Gaps: []Item{}}
	a.Browsers.From = Day.Format(time.DateOnly)
	a.Browsers.Affected, a.Browsers.Check = []Item{}, []Item{}
	a.Browsers.Answer = NoCertificates
	return a
}

// Unclear says if something was not checked or could not be decided.
func (a *Answer) Unclear() bool { return len(a.Browsers.Check)+len(a.Gaps) != 0 }

func (a *Answer) decide() {
	b := &a.Browsers
	switch {
	case len(b.Affected) != 0:
		b.Answer = Affected
	case len(b.Check) != 0:
		b.Answer = Check
	case b.Certificates != 0:
		b.Answer = NotFound
	}
}

// add puts an item in a list. One with the same place, kind and reason is counted
// there, unless it has a line or a last day of its own.
func add(list *[]Item, item Item) {
	if item.Line == 0 && item.NotAfter == "" {
		for i := range *list {
			known := &(*list)[i]
			if known.Line == 0 && known.NotAfter == "" && known.Target == item.Target && known.Place == item.Place && known.Kind == item.Kind && known.Reason == item.Reason {
				known.Count = max(known.Count, 1) + 1
				known.Fingerprint = ""
				return
			}
		}
	}
	*list = append(*list, item)
}

// affectedReason tells how long an affected certificate would still have been good for.
func affectedReason(notAfter time.Time) string {
	if notAfter.Before(Day) {
		return "it ends before 15 March 2027, so make sure that the next one comes from another chain"
	}
	return "it is still valid on 15 March 2027, but browsers refuse it from that day on; replace it before"
}

// AddSite adds the result of a check of a website.
func (a *Answer) AddSite(run *engine.Run) {
	target := Target{Name: run.Target, Kind: "website"}
	reached := false
	var seen []string
	for _, entry := range run.TLS {
		if entry.PeerStatus != "verified" || len(entry.VerifiedChain) == 0 {
			continue
		}
		reached = true
		if entry.Group == "CurveP256" {
			add(&a.Uses, Item{Target: run.Target, Place: run.Target, Kind: "key exchange", Reason: "a visitor without the post quantum method gets a key exchange with P-256"})
		}
		leaf := entry.VerifiedChain[0]
		if slices.Contains(seen, leaf.Fingerprint) {
			continue // Both connections got the same certificate.
		}
		seen = append(seen, leaf.Fingerprint)
		a.Browsers.Certificates++
		if web.HasP256Authority(entry.VerifiedChain) {
			end, _ := time.Parse(engine.CertificateTime, leaf.NotAfter)
			add(&a.Browsers.Affected, Item{Target: run.Target, Place: run.Target, Kind: "website certificate", NotAfter: leaf.NotAfter, Fingerprint: leaf.Fingerprint, Reason: affectedReason(end)})
		}
		if leaf.Parameter == "P-256" {
			add(&a.Uses, Item{Target: run.Target, Place: run.Target, Kind: "certificate", NotAfter: leaf.NotAfter, Fingerprint: leaf.Fingerprint, Reason: "the website's own key is P-256"})
		}
	}
	if reached {
		hybrid := slices.ContainsFunc(run.TLS, func(entry engine.TLSObservation) bool { return entry.Result == engine.Ready })
		target.Hybrid = &hybrid
	}
	// A site without the new key exchange refuses one connection. When the other
	// one showed the certificate, nothing is missing.
	if !reached {
		reason := "no certificate could be read"
		if len(run.Coverage.Skipped) != 0 {
			reason = run.Coverage.Skipped[len(run.Coverage.Skipped)-1].Reason
		}
		add(&a.Browsers.Check, Item{Target: run.Target, Place: run.Target, Kind: "website", Reason: "the site could not be checked: " + reason})
	}
	a.Targets = append(a.Targets, target)
	a.decide()
}

// Files is the result of a check of a folder or a file, made with the P256
// option.
type Files struct {
	Target Target
	Run    *engine.Run
}

// AddFiles adds what was found in all folders and files. Their certificates are
// put together, so an authority in one completes a chain in another. The roots
// are the public authorities.
func (a *Answer) AddFiles(ctx context.Context, all []Files, roots *x509.CertPool) {
	for _, files := range all {
		a.Targets = append(a.Targets, files.Target)
	}
	public := a.certificates(ctx, newShelf(ctx, all, roots, a.CheckedAt))
	if ctx.Err() != nil {
		for _, files := range all {
			add(&a.Gaps, Item{Target: files.Target.Name, Place: files.Target.Name, Kind: "gap", Reason: outOfTime})
		}
	}
	for _, files := range all {
		a.uses(files, public)
	}
	a.decide()
}

func (a *Answer) uses(files Files, public map[string]bool) {
	target, run := files.Target.Name, files.Run
	for _, item := range run.Observations {
		kind, reason := use(item)
		if kind == "" || public[item.Fingerprint] {
			continue
		}
		if !run.Counts(item) {
			if reason != "" {
				a.NotCounted++
			}
			continue
		}
		if reason == "" {
			add(&a.Gaps, Item{Target: target, Place: item.Locator, Line: item.Line, Kind: kind, Reason: unnamed[kind]})
			continue
		}
		add(&a.Uses, Item{Target: target, Place: item.Locator, Line: item.Line, Kind: kind, NotAfter: item.NotAfter, Fingerprint: item.Fingerprint, Reason: reason})
	}
	for _, gap := range run.Coverage.Skipped {
		add(&a.Gaps, Item{Target: target, Place: gap.Locator, Kind: "gap", Reason: gap.Reason})
	}
}

// unnamed says what is not known about a key without a curve.
var unnamed = map[string]string{
	"key store":   "a PKCS#12 file; it was not opened, so its certificates are not known",
	"private key": "a private key; only its first line was read, so its curve is not known",
	"code":        "an elliptic curve is used here, and the code does not say which one in a way this check can read",
}

// use says where P-256 is used and what for. Without a reason, an elliptic
// curve is used that has no name here. Without a kind it is something else.
func use(item engine.Observation) (kind, reason string) {
	switch item.Source {
	case "pem_header", "der_header":
		if item.Algorithm == "RSA" || item.Algorithm == "DSA" {
			return "", ""
		}
		return "private key", ""
	case "pkcs12_header":
		return "key store", ""
	case "pem_certificate", "der_certificate":
		if !ownP256(item) {
			return "", ""
		}
		if item.Authority {
			return "certificate", "an authority with a P-256 key"
		}
		return "certificate", "its own key is P-256"
	case "pem_public_key":
		if ownP256(item) {
			return "key", "a P-256 public key"
		}
		return "", ""
	case "openssh_public":
		if ownP256(item) {
			return "key", "a P-256 key for SSH"
		}
		return "", ""
	}
	if item.Algorithm != "ECC" {
		return "", ""
	}
	kind = "code"
	if item.Source == "server_settings" || item.Source == "terraform" || item.Source == "kubernetes" {
		kind = "settings"
	}
	if item.Parameter == "" {
		if kind == "code" && item.Kind != engine.Named {
			return kind, ""
		}
		return "", ""
	}
	if item.Parameter != "P-256" {
		return "", ""
	}
	switch {
	case item.Purpose == "key_establishment":
		return kind, "key exchange with P-256"
	case item.Purpose == "key_generation":
		return kind, "makes a P-256 key"
	case engine.Signs(item):
		return kind, "signature with P-256"
	}
	return kind, "uses P-256"
}

// ownP256 reads the size, because these findings do not name the curve. The
// certificate library reads only the curves of NIST, and one of them has 256 bits.
func ownP256(item engine.Observation) bool { return item.Algorithm == "ECC" && item.Bits == 256 }
