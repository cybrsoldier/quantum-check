// SPDX-License-Identifier: Apache-2.0

package login

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	olderKey  = "signing key that a large quantum computer could break; an app that accepts it could then be fooled"
	olderName = "in the list for login tokens, and a large quantum computer could break it; the keys could not be read"
	newKey    = "post quantum signature that the login system offers, with a key for it; an app gets it only when it knows it too"
	newAlone  = "post quantum signing key that is published, and nothing shows that apps can get its signature: "
	secretKey = "the page of public keys also shows what looks like the secret part of a key, which anyone could use: "

	replaceLater  = "ML-DSA (RFC 9964), as soon as the login system offers it"
	replaceNow    = "ML-DSA, which this login system already offers; move the apps first, and then have this key removed"
	replaceSmall  = "a larger key now, and then ML-DSA (RFC 9964)"
	replaceSecret = "a new key today, and take the old one off the page"
)

// judge turns the pages into findings. The keys decide, because a method can
// be used only with a key for it. The list alone cannot: OpenID Connect asks
// every login system to keep RS256 in it.
func judge(run *engine.Run, seen *engine.LoginObservation, address Address, found settings, keys []key, otherIssuer bool) {
	var signing, secrets []key
	older, unknown := 0, 0
	newSizes := map[string]bool{}
	for _, one := range keys {
		seen.Keys = append(seen.Keys, one.LoginKey)
		if one.SecretShown {
			secrets = append(secrets, one)
			if one.problem == sharedKey { // That it is shown is all there is to say.
				continue
			}
		}
		switch {
		case !one.signs():
			continue
		case one.problem != "":
			unknown++
		case one.isNew():
			newSizes[one.parameter] = true
		default:
			older++
		}
		signing = append(signing, one)
	}
	// Without a list, ML-DSA counts as offered only when an app can get nothing
	// else: a new key can be on the page long before it is used.
	alone := !found.listed && older+unknown == 0
	listed, offered := false, false // Is ML-DSA in the list, and is there a key for it?
	for _, size := range []string{"44", "65", "87"} {
		inList := found.lists(kind{algorithm: mlDSA, parameter: size})
		listed = listed || inList
		offered = offered || newSizes[size] && (inList || alone)
	}
	olderListed := slices.ContainsFunc(found.known, func(name string) bool { return !methods[name][0].isNew() })
	switch {
	case offered:
		seen.NewMethod = engine.LoginOffered
	case listed || len(newSizes) != 0:
		seen.NewMethod = engine.LoginStarted
	case seen.KeysRead || found.listed && !found.broken:
		seen.NewMethod = engine.LoginNotOffered
	}

	switch {
	case len(secrets) != 0:
		seen.Result, seen.Reason = engine.AtRisk, "it shows what looks like the secret part of a key to everyone"
	case older != 0:
		seen.Result, seen.Reason = engine.AtRisk, "it publishes signing keys that a large quantum computer could break"
	case !seen.KeysRead && olderListed && !listed:
		seen.Result, seen.Reason = engine.AtRisk, "it lists signatures that a large quantum computer could break and no ML-DSA, and its keys could not be read"
	case !seen.KeysRead:
		seen.Reason = "it has keys that could not be read, and the list alone does not say enough"
	case unknown != 0:
		seen.Reason = "it publishes signing keys that this check cannot judge"
	case offered:
		seen.Result, seen.Reason = engine.Ready, "it publishes only ML-DSA signing keys at this address"
	case len(newSizes) != 0 && found.broken:
		seen.Reason = "it publishes ML-DSA keys, and its list of methods for login tokens could not be read"
	case len(newSizes) != 0:
		seen.Reason = "it publishes ML-DSA keys, and its list for login tokens has no method for them"
	default:
		seen.Reason = "it publishes no signing key, so this check cannot say how it signs"
		run.Skip(seen.Address, seen.Reason)
	}

	if len(secrets) != 0 {
		var words []string
		written := map[string]bool{}
		for _, one := range secrets {
			text := describe(one.LoginKey)
			if one.problem == sharedKey {
				text = "a secret that an app and the login system share"
			}
			if one.Thumbprint != "" {
				text += " with the thumbprint " + one.Thumbprint
			}
			if !written[text] { // One key can be there for two methods.
				written[text] = true
				words = append(words, text)
			}
		}
		run.Add(engine.Observation{Source: Source, Kind: "OBSERVED", Confidence: "INFERRED", Purpose: "protocol_configuration", Locator: seen.Address,
			Algorithm: engine.SecretShown, Result: engine.AtRisk, Reason: secretKey + joined(words), ReplaceWith: replaceSecret})
	}
	rows := group(signing, found, alone)
	if !seen.KeysRead && seen.Result == engine.AtRisk {
		rows = fromList(found)
	}
	for _, item := range rows {
		item.Source, item.Confidence, item.Purpose, item.Locator = Source, "CONFIRMED", signature, seen.Address
		if item.Kind == "" || item.Kind == engine.Named && seen.Result == engine.Unknown && !offered {
			item.Kind = "OBSERVED" // Without another key, the result is about this one.
		}
		if item.Result == engine.AtRisk {
			switch {
			case engine.WeakKey(item):
				item.ReplaceWith = replaceSmall
			case offered:
				item.ReplaceWith = replaceNow
			default:
				item.ReplaceWith = replaceLater
			}
		}
		run.Add(item)
	}
	seen.Notes = notes(seen, address, found, signing, otherIssuer)
}

// group makes one finding for each kind of key, however many there are.
func group(keys []key, found settings, alone bool) []engine.Observation {
	var out []engine.Observation
	at := map[string]int{}
	for _, one := range keys {
		item := engine.Observation{Algorithm: one.algorithm, Parameter: one.parameter, Bits: one.bits, Result: engine.AtRisk, Reason: olderKey}
		switch {
		case one.problem != "":
			item.Result, item.Reason = engine.Unknown, one.problem
		case one.isNew() && (alone || found.lists(one.kind)):
			item.Result, item.Reason = engine.Ready, newKey
		case one.isNew():
			why := "its method is not in the list for login tokens"
			if found.broken {
				why = "the list of methods could not be read"
			} else if !found.listed {
				why = "the settings have no list of methods"
			}
			item.Result, item.Reason, item.Kind = engine.Unknown, newAlone+why, engine.Named
		}
		id := fmt.Sprint(item.Algorithm, "/", item.Parameter, "/", item.Bits, "/", item.Reason)
		index, known := at[id]
		if !known {
			index = len(out)
			at[id] = index
			out = append(out, item)
		}
		names := []string{one.Method, one.curve}
		if one.Method == "" && one.problem == "" { // The list says what it can be used for.
			names = []string{one.curve}
			for _, name := range found.known {
				if slices.ContainsFunc(methods[name], one.same) {
					names = append(names, name)
				}
			}
		}
		for _, name := range names {
			if name != "" && !slices.Contains(out[index].OfferedNames, name) && len(out[index].OfferedNames) < shownNames {
				out[index].OfferedNames = append(out[index].OfferedNames, name)
			}
		}
	}
	return out
}

// fromList is for keys that could not be read: one finding for each kind of
// method in the list.
func fromList(found settings) []engine.Observation {
	var out []engine.Observation
	for _, name := range found.known {
		one := methods[name][0]
		index := slices.IndexFunc(out, func(item engine.Observation) bool {
			return one.same(kind{algorithm: item.Algorithm, parameter: item.Parameter})
		})
		if index < 0 {
			index = len(out)
			out = append(out, engine.Observation{Algorithm: one.algorithm, Parameter: one.parameter, Bits: one.bits, Result: engine.AtRisk, Reason: olderName})
		}
		out[index].OfferedNames = append(out[index].OfferedNames, name)
	}
	return out
}

// shownNames is how many names of one kind the report writes out. All of them
// are in the JSON report.
const shownNames = 12

// describe says what a key is, for a person to read.
func describe(one engine.LoginKey) string {
	words := strings.TrimSpace(one.Algorithm + " " + one.Parameter)
	if words == "" {
		words = "a key of another kind"
	}
	if one.Bits != 0 {
		words += fmt.Sprintf(" (%d bits)", one.Bits)
	}
	return words
}

func joined(names []string) string {
	if more := len(names) - shownNames; more > 0 {
		return strings.Join(names[:shownNames], ", ") + fmt.Sprintf(" and %d more", more)
	}
	return strings.Join(names, ", ")
}

// notes says what else is on the pages. None of it changes the result.
func notes(seen *engine.LoginObservation, address Address, found settings, signing []key, otherIssuer bool) []string {
	var out, idle, shared, strange []string
	none := false
	for _, name := range found.methods {
		kinds := methods[name]
		switch {
		case name == "none":
			none = true
		case sharedSecret(name):
			shared = append(shared, name)
		case len(kinds) == 0:
			strange = append(strange, Clean(name))
		case seen.KeysRead && !kinds[0].isNew() && !slices.ContainsFunc(signing, func(one key) bool { return slices.ContainsFunc(kinds, one.same) }):
			idle = append(idle, name)
		}
	}
	add := func(names []string, text string) {
		if len(names) != 0 {
			out = append(out, joined(names)+": "+text)
		}
	}
	idleText := "in the list, without a signing key for it."
	if slices.Contains(idle, "RS256") {
		idleText += " The standard asks every login system to keep RS256 in the list."
	}
	add(idle, idleText)
	add(shared, "signs with a secret that the app and the login system share, and not with a published key. This check does not judge it.")
	add(strange, "in the list, and this check does not know it.")
	if none {
		out = append(out, "none: the list allows login tokens without a signature. The standard allows this in one case only, so ask which app uses it.")
	}
	var encrypting []string
	written := map[string]bool{}
	for _, one := range seen.Keys {
		if words := describe(one); one.Use == encryption && !written[words] {
			written[words] = true
			encrypting = append(encrypting, words)
		}
	}
	add(encrypting, "a key for encryption and not for signatures. Ask whether any app uses it. If one does, what it protects could be recorded today and read later.")
	switch {
	case found.broken:
		out = append(out, "The list of methods for login tokens is empty or could not be read.")
	case !found.listed:
		out = append(out, "The settings have no list of methods for login tokens, so only the keys count.")
	}
	switch {
	case found.issuer == "":
		out = append(out, "The settings do not name an issuer, which the standard asks for.")
	case otherIssuer && seen.Issuer == "":
		out = append(out, "The settings name an issuer that is not a plain https address. Check that you have the right address.")
	case seen.Issuer != "":
		out = append(out, "The settings name another issuer: "+seen.Issuer+". This is normal for an address that a provider shares between its customers. Otherwise, check that you have the right address.")
	}
	if address.query != "" {
		out = append(out, "The address has a part after the question mark. It was used, and it is not in this report.")
	}
	return out
}
