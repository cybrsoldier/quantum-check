// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The first message of newer browsers has a key for the new key exchange, so
// it is longer than one packet and often comes in two pieces. Some servers,
// firewalls and load balancers read only the first piece. A website then fails
// for these browsers alone, which is hard to find.

// newerBrowser offers what these browsers offer.
var newerBrowser = profile{"newer-browser", tls.VersionTLS12, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}}

// mostNewerConnections is for a way that fails now and then: two failures and
// a success with the message in one piece, and three failures with two. After
// each failure the server has to answer as before, and after the last one two
// times in a row, because a server that limits its visitors does not.
const mostNewerConnections = 5 + 7

// failuresNeeded keeps bad luck and a server that limits its visitors out of
// the report.
const failuresNeeded = 3

// A pace is how long this test waits.
type pace struct {
	start  time.Duration // Before the others begin, when the first connection still waits.
	gap    time.Duration // Between two pieces, so that the server reads the first one alone.
	again  time.Duration // Before the next try.
	silent time.Duration // At least, before no answer counts as silence.
}

var usualPace = pace{start: 5 * time.Second, gap: 500 * time.Millisecond, again: time.Second, silent: 2500 * time.Millisecond}

const (
	newerFine    = "it answers the longer first message of these browsers, also when that comes in two pieces"
	newerTime    = "there was not enough time for this test; give the check more with --timeout, as in --timeout 1m"
	newerStopped = "the server stopped answering during this test, also in the way that worked before, so try again later"
	newerOther   = "the server takes only key exchanges that few browsers offer, so this test cannot tell if the length of the message is a problem"
)

// How a connection ended. These words are in the JSON report.
const (
	endAnswered   = "answered"
	endSilent     = "silent"
	endClosed     = "closed"
	endRefused    = "refused"
	endBroken     = "broken"        // The server answered, and the connection failed after that.
	endUnfinished = "unfinished"    // The time was over too soon to say anything.
	endNone       = "not_connected" // There was no connection to send a message on.
)

// A look is the result of one profile.
type look struct {
	engine.TLSObservation
	started bool
	took    time.Duration
}

// answered says if the server did. A certificate that nobody trusts is an
// answer too.
func (l look) answered() bool { return l.started && l.PeerStatus != "unknown" }

// lookAndTry looks at all profiles, and tries a newer browser. The first
// profile has a long first message too. A server can stay silent then, so the
// others do not wait for it without end.
func (n network) lookAndTry(ctx context.Context, host string, address netip.Addr, seen []look, at func(int)) *engine.NewerBrowsers {
	if n.pace == (pace{}) {
		n.pace = usualPace
	}
	start := n.pace.start
	if end, limited := ctx.Deadline(); limited {
		start = min(start, time.Until(end)/3)
	}
	first := make(chan struct{})
	go func() {
		defer close(first)
		at(0)
	}()
	waits := false
	timer := time.NewTimer(start)
	defer timer.Stop()
	select {
	case <-first:
	case <-timer.C:
		waits = true
	}
	at(1)
	if !seen[1].answered() {
		<-first
		if !seen[0].answered() {
			return nil // There is nothing to compare with.
		}
		return n.tryNewerBrowser(ctx, host, address, hybrid, seen[0], failuresNeeded)
	}
	if !waits {
		before := seen[1]
		if seen[0].answered() {
			before.took = max(before.took, seen[0].took)
		}
		return n.tryNewerBrowser(ctx, host, address, classical, before, failuresNeeded)
	}
	// The first connection counts as a failure, as long as it gets no answer.
	out := n.tryNewerBrowser(ctx, host, address, classical, seen[1], failuresNeeded-1)
	if <-first; seen[0].answered() && out.Result == engine.MayFail {
		out.Result, out.Reason, out.Fix = engine.Unknown, newerTime, ""
	}
	return out
}

// tryNewerBrowser finds out if a website answers a newer browser. It compares
// with before, a profile that this server has answered already.
func (n network) tryNewerBrowser(ctx context.Context, host string, address netip.Addr, before profile, answer look, needed int) *engine.NewerBrowsers {
	out := &engine.NewerBrowsers{Result: engine.Unknown, Attempts: []engine.FirstMessage{}}
	common := true // The server and a newer browser know the same key exchange.
	try := func(p profile, pieces int) string {
		if ctx.Err() != nil {
			return endUnfinished
		}
		limit := max(n.pace.silent, 4*answer.took) + time.Duration(pieces-1)*n.pace.gap
		one, group := n.sendFirstMessage(ctx, host, address, p, pieces, limit)
		common = group == 0 || slices.Contains(newerBrowser.groups, group)
		if ctx.Err() != nil && one.Outcome != endAnswered {
			one.Outcome = endUnfinished
		}
		out.Attempts = append(out.Attempts, one)
		return one.Outcome
	}
	unknown := func(ended string) *engine.NewerBrowsers {
		if out.Reason = newerStopped; ended == endUnfinished {
			out.Reason = engine.InterruptionReason(ctx, newerTime)
		}
		return out
	}
	for pieces := 1; pieces <= 2; pieces++ {
		for failures := 1; ; failures++ {
			ended := try(newerBrowser, pieces)
			if ended == endAnswered {
				break
			}
			if ended == endUnfinished || ended == endNone {
				return unknown(ended)
			}
			if still := try(before, 1); still != endAnswered {
				return unknown(still)
			}
			if !common {
				out.Reason = newerOther
				return out
			}
			if failures >= needed {
				if still := try(before, 1); still != endAnswered {
					return unknown(still)
				}
				out.Result, out.Reason, out.Fix = engine.MayFail, newerReason(before, pieces, ended), "connections"
				return out
			}
			rest(ctx, n.pace.again)
		}
		needed = failuresNeeded // The server has answered a long message now.
	}
	out.Result, out.Reason = engine.Works, newerFine
	return out
}

func newerReason(before profile, pieces int, ended string) string {
	what := map[string]string{
		endSilent: "stays silent", endClosed: "closes the connection", endRefused: "refuses the connection", endBroken: "the connection fails",
	}[ended]
	if pieces == 2 {
		return "it answers the longer first message of these browsers in one piece, and " + what + " when that comes in two, as it often does on the way"
	}
	other := "a short first message"
	if before.name != classical.name {
		other = "another first message"
	}
	return "it answers " + other + ", and " + what + " after the longer one of these browsers"
}

// sendFirstMessage opens a connection and says how the server took the first
// message. A certificate that nobody trusts is an answer too.
func (n network) sendFirstMessage(ctx context.Context, host string, address netip.Addr, p profile, pieces int, limit time.Duration) (engine.FirstMessage, tls.CurveID) {
	outer := ctx
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out := engine.FirstMessage{Profile: p.name, Pieces: pieces, Outcome: endNone}
	raw, err := n.dial(ctx, "tcp", netip.AddrPortFrom(address, 443).String())
	if err != nil {
		return out, 0
	}
	defer raw.Close()
	conn := &firstWrite{Conn: raw}
	if pieces == 2 {
		conn.between = func() { rest(ctx, n.pace.gap) }
	}
	client := tls.Client(conn, p.config(host, n.roots))
	err = client.HandshakeContext(ctx)
	out.Bytes = conn.size
	var verification *tls.CertificateVerificationError
	var network *net.OpError
	switch {
	case err == nil, errors.As(err, &verification):
		out.Outcome = endAnswered
	case errors.As(err, &network) && network.Op == "remote error": // An alert of TLS.
		out.Outcome = endRefused
	case ctx.Err() != nil && (conn.heard || outer.Err() != nil): // It was only slow, or somebody stopped the check.
		out.Outcome = endUnfinished
	case conn.heard:
		out.Outcome = endBroken
	case ctx.Err() != nil:
		out.Outcome = endSilent
	default:
		out.Outcome = endClosed
	}
	return out, client.ConnectionState().CurveID
}

// firstWrite can send the first message of a connection in two pieces. A
// connection of Go sends each write at once.
type firstWrite struct {
	net.Conn
	between func()
	size    int
	heard   bool // The server has said something.
}

func (f *firstWrite) Write(p []byte) (int, error) {
	if f.size != 0 {
		return f.Conn.Write(p)
	}
	if f.size = len(p); f.between == nil {
		return f.Conn.Write(p)
	}
	first, err := f.Conn.Write(p[:len(p)/2])
	if err != nil {
		return first, err
	}
	f.between()
	second, err := f.Conn.Write(p[first:])
	return first + second, err
}

func (f *firstWrite) Read(p []byte) (int, error) {
	count, err := f.Conn.Read(p)
	f.heard = f.heard || count != 0
	return count, err
}

// rest waits, unless ctx ends before.
func rest(ctx context.Context, length time.Duration) {
	timer := time.NewTimer(length)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}
