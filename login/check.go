// SPDX-License-Identifier: Apache-2.0

package login

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Source is the source of the findings of this check.
const Source = "login_system"

const (
	openID = "openid"
	oauth  = "oauth"
)

// Page is the answer to one request.
type Page struct {
	Status   int
	Body     []byte
	Location string // Where a redirect leads.
	Type     string // The kind of content that the server names.
}

// Fetch gets one page and follows no redirect. page is settings or keys. The
// text of an error is shown to the person.
type Fetch func(ctx context.Context, page string, address *url.URL) (Page, error)

// Stop is an error of the server and not of one page, such as a certificate
// that is not valid. Another page there would have it too.
type Stop string

func (s Stop) Error() string { return string(s) }

type settings struct {
	standard string
	issuer   string
	keys     string
	methods  []string
	known    []string // Those that this check knows. A page can have a very long list.
	listed   bool     // There is a list of methods.
	broken   bool     // There is one that could not be read.
}

// lists says if the list has a method that a key of this kind can sign with.
func (s settings) lists(k kind) bool {
	return slices.ContainsFunc(s.known, func(name string) bool { return slices.ContainsFunc(methods[name], k.same) })
}

// Check reads the settings and the keys of a login system, and adds what it
// found to run.
func Check(ctx context.Context, address Address, fetch Fetch, run *engine.Run) {
	seen := &engine.LoginObservation{Address: address.String(), NewMethod: engine.Unknown, Result: engine.Unknown, Reason: "it could not be checked"}
	run.Login = seen
	run.Coverage.Selected = 2
	run.Limitations = append(run.Limitations,
		"Only public pages were read: the settings of the login system and its keys. Nobody signed in.",
		"They do not show which signature each app gets or still accepts, or how access tokens are signed. That is often done with the same keys.",
		"A key can be published and not in use. Some providers give an app keys of its own at another address, and people may have another way to sign in, such as SAML.")

	run.Coverage.Visited++
	found, reason := readSettings(ctx, address, fetch)
	if reason != "" {
		run.Skip(seen.Address, engine.InterruptionReason(ctx, reason))
		return
	}
	run.Coverage.Checked++
	seen.Standard, seen.Methods = found.standard, make([]string, 0, len(found.methods))
	for _, name := range found.methods {
		seen.Methods = append(seen.Methods, Clean(name))
	}
	// Only the plain part is shown: the page can repeat what the request had
	// after the question mark.
	issuer, err := pageURL(found.issuer)
	otherIssuer := err != nil || strings.TrimSuffix(shown(issuer), "/") != Clean(seen.Address)
	if otherIssuer && err == nil {
		seen.Issuer = shown(issuer)
	}

	run.Coverage.Visited++
	keys, reason := fetchKeys(ctx, found.keys, fetch)
	if reason != "" {
		run.Skip(seen.Address, engine.InterruptionReason(ctx, reason))
	} else {
		run.Coverage.Checked++
		seen.KeysRead = true
	}
	judge(run, seen, address, found, keys, otherIssuer)
}

// readSettings tries the page of OpenID Connect and then the one of OAuth.
func readSettings(ctx context.Context, address Address, fetch Fetch) (settings, string) {
	const failed = "its settings could not be read: "
	first, last := "", error(nil)
	for _, form := range []string{openID, oauth} {
		page := address.page(form)
		answer, err := fetch(ctx, "settings", page)
		reason := ""
		var out settings
		if err != nil {
			reason = err.Error()
		} else if reason = unusable(answer, page); reason == "" {
			var valid bool
			if out, valid = parseSettings(answer.Body); valid {
				out.standard = form
				return out, ""
			}
			reason = notJSON(answer)
		}
		if first == "" {
			first = failed + reason
		}
		if last = err; stopped(ctx, err) {
			break
		}
	}
	if !stopped(ctx, last) {
		first += "; use the address that your apps are set up with, with its path if it has one"
	}
	return settings{}, first
}

// stopped says if another page of the same server is not worth a try.
func stopped(ctx context.Context, err error) bool {
	var stop Stop
	return errors.As(err, &stop) || ctx.Err() != nil
}

func unusable(answer Page, page *url.URL) string {
	if answer.Status >= 300 && answer.Status < 400 {
		if to, err := page.Parse(answer.Location); err == nil && answer.Location != "" {
			if to, err = pageURL(to.String()); err == nil {
				return "it leads to " + strings.TrimSuffix(shown(to), openIDPage) + ", and this check follows no redirect; check that address if your apps use it too"
			}
		}
		return "it leads to another address, and this check follows no redirect"
	}
	if answer.Status != http.StatusOK {
		return "the server answered with the code " + strconv.Itoa(answer.Status)
	}
	return ""
}

func notJSON(answer Page) string {
	if kind, _, _ := mime.ParseMediaType(answer.Type); kind == "text/html" {
		return "the server answered with a web page"
	}
	return "the answer is not what the standard describes"
}

func parseSettings(body []byte) (settings, bool) {
	var page fields
	if json.Unmarshal(body, &page) != nil {
		return settings{}, false
	}
	out := settings{issuer: page.text("issuer"), keys: page.text("jwks_uri")}
	if out.issuer == "" && out.keys == "" {
		return settings{}, false
	}
	if list, found := page["id_token_signing_alg_values_supported"]; found {
		out.listed = true
		out.broken = json.Unmarshal(list, &out.methods) != nil || len(out.methods) == 0
		known := map[string]bool{}
		out.methods = slices.DeleteFunc(out.methods, func(name string) bool {
			seen := known[name]
			known[name] = true
			return seen || name == ""
		})
		for _, name := range out.methods {
			if len(methods[name]) != 0 {
				out.known = append(out.known, name)
			}
		}
	}
	return out, true
}

func fetchKeys(ctx context.Context, where string, fetch Fetch) ([]key, string) {
	const failed = "its keys could not be read: "
	if where == "" {
		return nil, failed + "the settings name no address for them"
	}
	address, err := pageURL(where)
	if err != nil {
		return nil, failed + "the settings name an address that this check does not use, because it is not a plain https address"
	}
	answer, err := fetch(ctx, "keys", address)
	if err != nil {
		return nil, failed + err.Error()
	}
	if reason := unusable(answer, address); reason != "" {
		return nil, failed + reason
	}
	keys, valid := readKeys(answer.Body)
	if !valid {
		return nil, failed + notJSON(answer)
	}
	return keys, ""
}
