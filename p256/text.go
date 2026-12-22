// SPDX-License-Identifier: Apache-2.0

package p256

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Write prints the answer as text or JSON.
func (a *Answer) Write(w io.Writer, format string) error {
	if format == "json" {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(a)
	}
	var out bytes.Buffer
	b := &a.Browsers
	fmt.Fprintf(&out, "Quantum Check %s · P-256\n", a.Build)
	for _, target := range a.Targets {
		fmt.Fprintf(&out, "Checked: %s · %s\n", target.Name, target.Kind)
	}

	fmt.Fprintf(&out, "\nwill browsers refuse a certificate from 15 March 2027 on?\n")
	switch b.Answer {
	case Affected:
		fmt.Fprintf(&out, "  YES, %s: a public authority above it has a P-256 key.\n", number(different(b.Affected), "certificate"))
	case Check:
		fmt.Fprintf(&out, "  NOT SURE: what could be read is not enough to decide.\n")
	case NotFound:
		fmt.Fprintf(&out, "  NOT FOUND: no certificate here is known to come from a public authority with a P-256 key.\n")
	default:
		fmt.Fprintf(&out, "  NOTHING TO LOOK AT: no certificate of a site was found. Check the site itself: quantum-check p256 --authorized www.example.com\n")
	}
	a.list(&out, "affected", b.Affected)
	a.list(&out, "look at these", b.Check)
	if b.Private != 0 {
		fmt.Fprintf(&out, "  Private or self signed: %d. Chrome says that it does not block authorities that only you trust. The other browsers say less about them.\n", b.Private)
	}
	if b.Ended != 0 {
		fmt.Fprintf(&out, "  Already ended: %d. Nothing depends on the new rule there.\n", b.Ended)
	}
	if b.Lists != 0 {
		fmt.Fprintf(&out, "  Public roots with a P-256 key in lists of trusted authorities: %d. The makers of the lists take care of them.\n", b.Lists)
	}

	fmt.Fprintf(&out, "\nwhere else is P-256 used?\n")
	if len(a.Uses) == 0 {
		fmt.Fprintf(&out, "  None found in what was checked.\n")
	} else {
		fmt.Fprintf(&out, "  %s. The browser rule is not about these. Put them on your list for the move to post quantum methods.\n", number(len(a.Uses), "place"))
		for _, kind := range []string{"key exchange", "certificate", "key", "settings", "code"} {
			a.list(&out, title[kind], ofKind(a.Uses, kind))
		}
	}
	if a.NotCounted != 0 {
		fmt.Fprintf(&out, "  Not counted: %d more in tests, examples, copied libraries, marks of yours, or only named.\n", a.NotCounted)
	}
	for _, target := range a.Targets {
		if target.Hybrid != nil {
			answer := "no. The guides that quantum-check fix lists show how to turn it on"
			if *target.Hybrid {
				answer = "yes"
			}
			fmt.Fprintf(&out, "  Post quantum key exchange at %s: %s\n", target.Name, answer)
		}
	}

	if len(a.Gaps) != 0 {
		fmt.Fprintf(&out, "\nwhat was not checked\n")
		a.list(&out, "", a.Gaps)
	}

	fmt.Fprintf(&out, "\nnext steps\n")
	step := 0
	next := func(text string) {
		step++
		fmt.Fprintf(&out, "  %d. %s\n", step, text)
	}
	if len(b.Affected) != 0 {
		next("Affected: ask for a new certificate from a chain without P-256 authorities, and install it before 15 March 2027.")
	}
	if len(b.Check) != 0 {
		next("Look at these: check the live site that uses the certificate, or name the files with the certificates of its authorities too and run this again.")
	}
	if len(a.Uses) != 0 {
		next("Other places: write down what each one protects. Key exchange comes first, because it can be recorded today.")
	}
	guide := "How to do each step, test it and undo it: quantum-check fix p256"
	if step == 0 {
		guide = "Nothing to do for now. What the change is about: quantum-check fix p256"
		if b.Answer == NoCertificates {
			guide = "Check your live site as well. What the change is about: quantum-check fix p256"
		}
	}
	next(guide)
	switch {
	case a.hidden() && a.PathsShown:
		fmt.Fprintf(&out, "\n  Names that start with file- stand for files whose own name suggests a secret. No certificate was read there.\n")
	case a.hidden():
		fmt.Fprintf(&out, "\n  File names are hidden. --show-paths shows them.\n")
	}
	fmt.Fprintf(&out, "\n  An empty list does not prove that P-256 is not used: this check knows common patterns only.\n")
	_, err := out.WriteTo(w)
	return err
}

var title = map[string]string{"key exchange": "websites", "certificate": "certificates", "key": "keys", "settings": "settings", "code": "code"}

func ofKind(items []Item, kind string) []Item {
	var list []Item
	for _, item := range items {
		if item.Kind == kind {
			list = append(list, item)
		}
	}
	return list
}

// different counts a certificate once, also when several files have it.
func different(items []Item) int {
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.Fingerprint] = true
	}
	return len(seen)
}

func number(count int, word string) string {
	if count == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", count, word)
}

func (a *Answer) list(out *bytes.Buffer, name string, items []Item) {
	if len(items) == 0 {
		return
	}
	if name != "" {
		fmt.Fprintf(out, "  %s:\n", name)
	}
	for _, item := range items {
		place := item.Place
		if len(a.Targets) > 1 && item.Place != item.Target {
			place = item.Target + " · " + place
		}
		if item.Line > 0 {
			place += fmt.Sprintf(":%d", item.Line)
		}
		if item.Count > 1 {
			place += fmt.Sprintf(" · %d times", item.Count)
		}
		fmt.Fprintf(out, "    %s · %s\n", place, item.Reason)
		if item.NotAfter != "" {
			fmt.Fprintf(out, "      %s · SHA-256 %s\n", a.until(item.NotAfter), item.Fingerprint)
		}
	}
}

func (a *Answer) until(notAfter string) string {
	day, _, _ := strings.Cut(notAfter, "T")
	if end, err := time.Parse(engine.CertificateTime, notAfter); err == nil && end.Before(a.CheckedAt) {
		return "ended on " + day
	}
	return "ends on " + day
}

func (a *Answer) hidden() bool {
	for _, list := range [][]Item{a.Browsers.Affected, a.Browsers.Check, a.Uses, a.Gaps} {
		for _, item := range list {
			if engine.HiddenLocator(item.Place) {
				return true
			}
		}
	}
	return false
}
