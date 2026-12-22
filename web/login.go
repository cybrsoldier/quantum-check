// SPDX-License-Identifier: Apache-2.0

package web

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/login"
)

// DefaultPageBytes is the largest page of a login system that is read.
const DefaultPageBytes = 5 << 20

// LoginOptions are the settings of a check of a login system. A zero selects
// the default.
type LoginOptions struct {
	ConnectTimeout, AnswerTimeout time.Duration
	MaxPageBytes                  int64
}

// ParseLoginSystem reads the address of a login system on a public server.
func ParseLoginSystem(input string) (login.Address, error) {
	address, err := login.Parse(input)
	if err != nil {
		return login.Address{}, err
	}
	if _, _, err := serverOf(address.URL()); err != nil {
		return login.Address{}, errors.New("enter the address of a login system with its public name, such as https://login.example.com")
	}
	return address, nil
}

// serverOf gives the name and the port of the server of a page. The name has
// to be a public one, as in the other checks.
func serverOf(address *url.URL) (string, int, error) {
	host, err := ParseHost(address.Hostname())
	if err != nil || host != address.Hostname() {
		return "", 0, ErrTarget
	}
	port := 443
	if address.Port() != "" {
		if port, err = strconv.Atoi(address.Port()); err != nil || port < 1 || port > 65535 {
			return "", 0, ErrTarget
		}
	}
	return host, port, nil
}

// ScanLogin reads which signatures a login system offers. It reads the
// settings and the keys that the login system publishes, in up to three
// requests, and signs in nowhere.
func ScanLogin(ctx context.Context, address login.Address, options LoginOptions, run *engine.Run) error {
	roots, err := PublicRoots()
	if err != nil {
		return err
	}
	transport := publicNetwork()
	transport.roots = roots
	return scanLogin(ctx, address, options, run, transport)
}

func scanLogin(ctx context.Context, address login.Address, options LoginOptions, run *engine.Run, transport network) error {
	if _, _, err := serverOf(address.URL()); err != nil {
		return ErrTarget
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = DefaultConnectTimeout
	}
	if options.AnswerTimeout <= 0 {
		options.AnswerTimeout = DefaultAnswerTimeout
	}
	if options.MaxPageBytes <= 0 {
		options.MaxPageBytes = DefaultPageBytes
	}
	run.Budgets["connect_ms"], run.Budgets["answer_ms"] = options.ConnectTimeout.Milliseconds(), options.AnswerTimeout.Milliseconds()
	run.Budgets["page_bytes"] = options.MaxPageBytes
	var contacted []engine.LoginContact
	var refused error
	login.Check(ctx, address, func(ctx context.Context, page string, address *url.URL) (login.Page, error) {
		contact := engine.LoginContact{Page: page, Server: login.Clean(address.Host)}
		answer, err := transport.page(ctx, address, options, &contact)
		contacted = append(contacted, contact)
		if errors.Is(err, ErrScope) {
			if page == "settings" {
				refused = ErrScope // The address that the person gave.
			}
			err = login.Stop(address.Host + " has an address that is not public, so no connection was made")
		}
		return answer, err
	}, run)
	run.Login.Contacted = contacted
	return refused
}

// page gets one page over a connection of its own. It looks the name up once,
// and connects only to an address that it has checked. It sends nothing about
// the person: no cookie, no name and no token.
func (n network) page(ctx context.Context, address *url.URL, options LoginOptions, contact *engine.LoginContact) (login.Page, error) {
	host, port, err := serverOf(address)
	if err != nil {
		return login.Page{}, login.Stop("the address does not name a public server")
	}
	if ctx.Err() != nil {
		return login.Page{}, login.Stop("the check had ended before this page")
	}
	addresses, err := n.publicAddresses(ctx, host)
	if errors.Is(err, ErrScope) {
		return login.Page{}, ErrScope
	} else if err != nil {
		return login.Page{}, login.Stop(address.Host + ": " + err.Error())
	}
	conn, used, err := n.connect(ctx, addresses, port, options.ConnectTimeout)
	if err != nil {
		return login.Page{}, login.Stop("no connection could be made to " + address.Host)
	}
	defer conn.Close()
	contact.Address = used.String()

	ctx, cancel := context.WithTimeout(ctx, options.AnswerTimeout)
	defer cancel()
	late := func(reason string) error {
		if ctx.Err() != nil {
			reason = address.Host + " did not answer in time"
		}
		return login.Stop(reason)
	}
	var taken atomic.Bool
	client := &http.Transport{
		// No proxy, no second connection, and no unpacking without a limit.
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if taken.Swap(true) {
				return nil, errors.New("one connection only")
			}
			return conn, nil
		},
		TLSClientConfig:    &tls.Config{ServerName: host, RootCAs: n.roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return login.Page{}, login.Stop("the address could not be used")
	}
	request.Header.Set("User-Agent", "quantum-check")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	answer, err := client.RoundTrip(request) // It follows no redirect.
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return login.Page{}, login.Stop("the connection to " + address.Host + " is not safe: " + peerReason(verification))
	} else if err != nil {
		return login.Page{}, late("no safe connection could be made to " + address.Host + ", or it did not answer as a website")
	}
	defer answer.Body.Close()
	out := login.Page{Status: answer.StatusCode, Location: answer.Header.Get("Location"), Type: answer.Header.Get("Content-Type")}
	if out.Status != http.StatusOK {
		return out, nil // Only a page that was found is read.
	}
	unread := "the answer of " + address.Host + " could not be read to its end"
	body := io.Reader(answer.Body)
	switch packed := strings.ToLower(answer.Header.Get("Content-Encoding")); packed {
	case "", "identity":
	case "gzip", "x-gzip": // It was not asked for. The limit below is for the page after it is unpacked.
		if body, err = gzip.NewReader(answer.Body); err != nil {
			return login.Page{}, late(unread)
		}
	default:
		return login.Page{}, errors.New("the answer was packed in a way that this check does not read, although it asks for a plain one")
	}
	limited := &io.LimitedReader{R: body, N: options.MaxPageBytes}
	// A server can end its page at the moment when the time is up, so half a
	// page can look like a whole one. The time decides, not the end of the page.
	if out.Body, err = io.ReadAll(limited); err != nil || ctx.Err() != nil {
		return login.Page{}, late(unread)
	}
	if limited.N == 0 {
		if more, _ := io.ReadFull(body, make([]byte, 1)); more != 0 {
			return login.Page{}, fmt.Errorf("the page has more than %d bytes; raise --max-page-bytes to read it", options.MaxPageBytes)
		}
	}
	if ctx.Err() != nil {
		// A server can end its page properly when this side ends the connection,
		// so half a page would look whole.
		return login.Page{}, late(unread)
	}
	return out, nil
}
