// SPDX-License-Identifier: Apache-2.0

// Package login reads which signatures a login system offers, from the pages
// that it publishes for apps (OpenID Connect and OAuth). It never signs in. It
// makes no connection of its own either: the caller fetches each page, and
// decides where it may go.
package login

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// The places of the settings page: OpenID Connect Discovery 1.0, section 4,
// and RFC 8414, section 3.
const (
	openIDPage = "/.well-known/openid-configuration"
	oauthPage  = "/.well-known/oauth-authorization-server"
)

// Address is the address of one login system.
type Address struct {
	host  string // with the port, when there is one
	path  string // escaped, without a slash at the end
	query string // some providers need one, and it can name a customer
}

var errAddress = errors.New("enter the https address of one login system, such as https://login.example.com, without a user name or a part after #")

// Parse reads the address that apps are set up with. The full address of the
// settings page works too.
func Parse(input string) (Address, error) {
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := pageURL(input)
	if err != nil {
		return Address{}, errAddress
	}
	path := u.EscapedPath()
	if before, found := strings.CutSuffix(path, openIDPage); found {
		path = before
	} else if after, found := strings.CutPrefix(path, oauthPage); found && (after == "" || after[0] == '/') {
		path = after
	}
	return Address{host: u.Host, path: strings.TrimSuffix(path, "/"), query: u.RawQuery}, nil
}

// pageURL reads an address that a page may be fetched from.
func pageURL(text string) (*url.URL, error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || strings.Contains(text, "#") {
		return nil, errAddress
	}
	host, port := strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), u.Port()
	if u.Host = host; port != "" && port != "443" {
		u.Host = net.JoinHostPort(host, port)
	}
	return u, nil
}

// String is the address as it is shown, without the part after the question
// mark.
func (a Address) String() string { return "https://" + a.host + a.path }

// URL is the address with everything that was given.
func (a Address) URL() *url.URL { return a.at(a.path) }

func (a Address) page(form string) *url.URL {
	if form == oauth {
		return a.at(oauthPage + a.path)
	}
	return a.at(a.path + openIDPage)
}

func (a Address) at(path string) *url.URL {
	u, err := url.Parse("https://" + a.host + path)
	if err != nil { // Its parts were read before.
		return &url.URL{Scheme: "https", Host: a.host}
	}
	u.RawQuery = a.query
	return u
}

// shown is an address from a page, for a person to read. It is empty when
// there is nothing to show.
func shown(u *url.URL) string { return Clean("https://" + u.Host + u.EscapedPath()) }

// longestName is how much of a text from a page is kept.
const longestName = 200

// Clean makes a text from a page safe to show, also to an AI coding tool: the
// characters of an address or a name only, so no spaces, and not too long.
func Clean(text string) string {
	var out strings.Builder
	for _, r := range text {
		if out.Len() == longestName {
			break
		}
		if r <= ' ' || r > '~' {
			r = '?'
		}
		out.WriteByte(byte(r))
	}
	return out.String()
}
