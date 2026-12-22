// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	loginMode   = "login-system"
	loginSource = "login_system"
)

// progressWords say how far a login system is with the new signature.
func progressWords(seen *engine.LoginObservation) string {
	switch {
	case seen.NewMethod == engine.LoginOffered:
		return "It already offers ML-DSA, the new signature for login tokens."
	case seen.NewMethod == engine.LoginStarted && !seen.KeysRead:
		return "It lists ML-DSA, the new signature for login tokens. Whether it has a key for it could not be read."
	case seen.NewMethod == engine.LoginStarted:
		return "It has started with ML-DSA, the new signature for login tokens, and nothing shows yet that apps can get it."
	case seen.NewMethod == engine.LoginNotOffered && !seen.KeysRead:
		return "It does not list ML-DSA, the new signature for login tokens."
	case seen.NewMethod == engine.LoginNotOffered:
		return "It does not offer ML-DSA yet, the new signature for login tokens."
	}
	return ""
}

// loginParts are the parts of a report to share for a login system.
var loginParts = map[string]struct{ name, text string }{
	"weak":    {"Weak today", "The login system shows these keys, and they can already be attacked with the computers of today. Have them replaced now."},
	"quantum": {"At risk from quantum computers", "A large quantum computer could break these signing keys, and then make login tokens for anyone. No such computer is known today, and a signature cannot be broken before there is one. But every app has to learn the new signature first, and that takes long."},
	"new":     {"New methods offered", "These are signatures made for the time of quantum computers. An app gets one only when it knows it too."},
	"unknown": {"Open questions", "This check cannot judge these keys. Someone who knows the login system has to say."},
}

func loginHeadline(run *engine.Run) string {
	if run.Login == nil || run.Login.Standard == "" {
		return "This login system could not be checked."
	}
	return "This login system " + strings.TrimPrefix(run.Login.Reason, "it ") + "."
}

// loginSteps is what to do about a login system. Most companies cannot change
// it, so it begins with what to ask.
func loginSteps(run *engine.Run) []string {
	seen := run.Login
	if seen == nil || seen.Standard == "" {
		return nil
	}
	var list []string
	secret, small, older, strange := false, false, false, false
	for _, item := range run.Observations {
		switch {
		case item.Algorithm == engine.SecretShown:
			secret = true
		case item.Result == engine.AtRisk:
			older, small = true, small || engine.WeakKey(item)
		case item.Algorithm == "":
			strange = true
		}
	}
	if secret {
		list = append(list, "Tell the people who run the login system today: its page of public keys also shows what looks like a secret part. If it is one, they need a new key, and have to take the old one off the page.")
	}
	if small {
		list = append(list, "Ask the people who run the login system to replace the small keys now. A larger key of the same kind is enough for today, and apps that read the page of keys find it by themselves.")
	}
	if strange {
		list = append(list, "Ask the people who run the login system what the keys are that this check cannot judge, and whether apps use them.")
	}
	switch {
	case seen.Result == engine.Ready:
		list = append(list, "Ask the people who own each app whether it still accepts older signatures, and have them turned off there.")
	case seen.NewMethod == engine.LoginOffered && !older:
	case seen.NewMethod == engine.LoginOffered:
		list = append(list,
			"Move your apps to ML-DSA. Test each one first, and move one app at a time if your login system allows it.",
			"When no app needs the older keys, have them removed. Until then, an app that accepts them can still be fooled.")
	case seen.NewMethod == engine.LoginStarted:
		list = append(list,
			"Ask your login provider, or the maker of your login software: from when can our apps use ML-DSA, and can we move one app at a time?")
	default:
		list = append(list,
			"Ask your login provider, or the maker of your login software: when can ID tokens and access tokens be signed with ML-DSA (RFC 9964), and can we move one app at a time?")
	}
	if seen.Result != engine.Ready && seen.NewMethod != engine.LoginOffered {
		list = append(list, "Test your apps before that day. Some login libraries stop working when a key of a new kind appears on the page, even if they do not use it.")
	}
	if server, _, _ := strings.Cut(strings.TrimPrefix(seen.Address, "https://"), "/"); !secret && !small && !strings.Contains(server, ":") {
		list = append(list, "The connections to it matter more today, because they can be recorded now and read later. To check them: quantum-check web --authorized "+server)
	}
	return list
}

// contactedWords names every server that was contacted, and for which pages.
func contactedWords(seen *engine.LoginObservation) string {
	var servers []string
	pages := map[string][]string{}
	for _, one := range seen.Contacted {
		server := one.Server + " at " + one.Address
		if one.Address == "" {
			server = one.Server + ", without a connection"
		}
		servers = addName(servers, server)
		pages[server] = addName(pages[server], one.Page)
	}
	for i, server := range servers {
		servers[i] = server + " (" + strings.Join(pages[server], " and ") + ")"
	}
	return strings.Join(servers, "; ")
}

// writeLogin lists the keys of a login system, what else is on its pages, and
// what to do.
func writeLogin(output *bytes.Buffer, run *engine.Run) {
	seen := run.Login
	if seen == nil {
		return
	}
	fmt.Fprintf(output, "\nLogin system: %s\n", seen.Address)
	if seen.Standard != "" {
		fmt.Fprintf(output, "  Signatures: %s · %s\n", seen.Result, seen.Reason)
		if words := progressWords(seen); words != "" {
			fmt.Fprintf(output, "  %s\n", words)
		}
		if seen.Result == engine.AtRisk && seen.NewMethod != engine.LoginOffered {
			common := "This is common today. "
			if slices.ContainsFunc(run.Observations, func(item engine.Observation) bool { return slices.Contains(item.Risks, engine.WeakToday) }) {
				common = ""
			}
			fmt.Fprintf(output, "  %sIf a provider runs your login system, only they can change it.\n", common)
		}
	}
	title := false
	for _, item := range run.Observations {
		if !title {
			title = true
			name := "keys"
			if !seen.KeysRead {
				name = "signatures in the list"
			}
			fmt.Fprintf(output, "\n%s\n", name)
		}
		method := strings.TrimSpace(item.Algorithm + " " + item.Parameter)
		if item.Parameter == "" && item.Bits > 0 {
			method += fmt.Sprintf(" %d bits", item.Bits)
		}
		for _, more := range []string{keyCount(seen, item), strings.Join(item.OfferedNames, ", ")} {
			if more != "" {
				method += " · " + more
			}
		}
		weak := ""
		if len(item.Risks) != 0 && item.Risks[0] == engine.WeakToday {
			weak = " · weak today"
		}
		fmt.Fprintf(output, "  %s%s · %s · %s\n", item.Result, weak, strings.TrimPrefix(method, " · "), item.Reason)
		if item.ReplaceWith != "" {
			fmt.Fprintf(output, "    Suggested replacement: %s\n", item.ReplaceWith)
		}
	}
	if len(seen.Notes) != 0 {
		fmt.Fprintf(output, "\nalso on these pages\n  These do not change the result or the exit code.\n")
		for _, note := range seen.Notes {
			fmt.Fprintf(output, "  %s\n", note)
		}
	}
	if list := loginSteps(run); len(list) != 0 {
		fmt.Fprintf(output, "\nnext steps\n")
		for i, step := range list {
			fmt.Fprintf(output, "  %d. %s\n", i+1, step)
		}
	}
	if words := contactedWords(seen); words != "" {
		fmt.Fprintf(output, "\nContacted: %s\n", words)
	}
}

// explainLogin explains a finding about a login system, which is about
// signatures only and not about code.
func explainLogin(item engine.Observation, place, words string) Explanation {
	out := Explanation{Finding: place + ": " + strings.TrimLeft(words+", "+strings.ReplaceAll(item.Result, "_", " "), ", ")}
	switch {
	case item.Algorithm == engine.SecretShown:
		out.Why = append(out.Why, "If it is the secret part of a key, anyone who reads the page can use that key today, without a quantum computer.")
	case slices.Contains(item.Risks, engine.WeakToday):
		out.Why = append(out.Why, "It is weak already today, without a quantum computer.")
	}
	if slices.Contains(item.Risks, engine.Quantum) {
		out.Why = append(out.Why, "A large quantum computer could break it, and then make login tokens for anyone. Nothing that is recorded today can be used for that later, but every app has to learn the new signature first, and that takes long.")
	}
	switch {
	case item.Result == engine.Ready:
		out.Why = append(out.Why, "The login system offers a signature made to resist quantum computers. Whether an app gets it depends on that app.")
	case item.Result == engine.Unknown && item.Algorithm != "":
		out.Why = append(out.Why, "The key is there, and nothing shows that apps can get its signature yet. The people who run the login system know from when they can.")
	case item.Result == engine.Unknown:
		out.Why = append(out.Why, "Someone who knows the login system has to say what it is and whether apps use it.")
	}
	out.Why = append(out.Why, "How it was found: "+period(item.Reason))
	if item.ReplaceWith != "" {
		out.NextSteps = append(out.NextSteps, "Suggested replacement: "+period(item.ReplaceWith))
	}
	if item.Result == engine.AtRisk && item.Algorithm != engine.SecretShown {
		out.NextSteps = append(out.NextSteps, "If a provider runs the login system, only they can change it. Ask when your apps can use ML-DSA, and test each app before that day.")
	}
	return out
}

// loginNamed says why a key for ML-DSA does not count.
const loginNamed = "nothing shows that apps can get its signature yet"

// keyCount says how many keys of one kind there are.
func keyCount(seen *engine.LoginObservation, item engine.Observation) string {
	count, known := 0, map[string]bool{}
	for _, one := range seen.Keys {
		if one.Thumbprint != "" && known[one.Thumbprint] { // One key can be there for two methods.
			continue
		}
		known[one.Thumbprint] = true
		if one.Use == "signature" && one.Algorithm == item.Algorithm && one.Parameter == item.Parameter && one.Bits == item.Bits {
			count += max(one.Count, 1)
		}
	}
	if count == 0 || item.Algorithm == "" {
		return ""
	}
	return many(count, "key", "keys")
}
