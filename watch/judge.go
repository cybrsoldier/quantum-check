// SPDX-License-Identifier: Apache-2.0

// Package watch says which key exchange the programs on this computer use. It
// passes their connections on and reads only the first message of each side,
// which is never encrypted. It decrypts nothing and changes nothing.
package watch

import (
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	protocolTLS   = "tls"
	protocolHTTP  = "http"
	protocolSSH   = "ssh"
	protocolOther = "other"
)

const (
	reasonReady         = "the program and the server agreed on the new key exchange"
	reasonServer        = "the program offered the new key exchange, and the server did not take it"
	reasonProgram       = "the program did not offer the new key exchange, so the server could not take it"
	reasonOldServer     = "the program offered TLS 1.3, and the server took an older version that has no new key exchange"
	reasonOldProgram    = "the program did not offer TLS 1.3, which the new key exchange needs"
	reasonOldFirst      = "the program knows the new key exchange and sent a key only for an older one, so the server took that"
	reasonBoth          = "the server took an older version than TLS 1.3, and the program does not offer the new key exchange either"
	reasonDraft         = "an early draft of the new key exchange was used; move to the published standard"
	reasonContinued     = "the connection went on from an earlier one, without a new key exchange"
	reasonOtherGroup    = "the server took a key exchange that this version does not know"
	reasonPlain         = "nothing is encrypted, so everybody on the way can read it today"
	reasonPlainHere     = "nothing is encrypted, and the connection does not leave this computer"
	reasonProxyEncrypts = "the program left the encryption to the proxy, as some older ones do, so this check cannot say what it offers without one"
	reasonNotPassed     = "this check cannot pass a connection of this kind on, so it failed"
	reasonNoTLS         = "the program did not start with TLS, so this check cannot say what protects the connection"
	reasonAgain         = "the server asked the program to begin again, and this check read only the first answer"
	reasonNotTLS        = "the server did not answer with TLS"
	reasonNoAnswer      = "the connection ended before the server answered the first message"
	reasonRefused       = "the server refused the first message"
	reasonUnreachable   = "no connection to the server could be made"
	reasonVisitorNew    = "it offers the new key exchange, and a server that knows it too can take it"
	reasonVisitorLate   = "it knows the new key exchange and asks for an older one first, so it gets the older one from most servers"
	reasonVisitorKey    = "it knows the new key exchange and sends a key only for an older one, so many servers take the older one"
	reasonVisitorOld    = "it does not offer the new key exchange"
	reasonVisitorOdd    = "it offers only key exchanges that this version does not know, or early drafts"
)

// A seen is one connection.
type seen struct {
	connection engine.WatchedConnection
	algorithm  string // For the list of findings.
	parameter  string
	bits       int
	incomplete bool // It says nothing about the key exchange.
	apart      bool // Only listed: neither a finding nor a gap.
}

func boolean(value bool) *bool { return &value }

func groupName(group uint16) string {
	if name := groupNames[group]; name != "" {
		return name
	}
	return fmt.Sprintf("number %d", group)
}

// names lists the offered groups.
func (o offer) names() []string {
	var list []string
	for _, group := range o.groups {
		list = append(list, groupName(group))
	}
	return shorten(list, func(name string) bool { return !strings.HasPrefix(name, "number ") })
}

// shorten keeps a visitor from filling the report with names that nobody
// knows. Each known name is there once, with the first few others.
func shorten(list []string, known func(string) bool) []string {
	const others = 8
	var out []string
	more, shown := 0, map[string]bool{}
	for _, name := range list {
		switch {
		case shown[name]:
			continue
		case known(name), len(shown) < others:
			out = append(out, name)
		default:
			more++
			continue
		}
		shown[name] = true
	}
	if more != 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return out
}

// judge says what the first messages of a connection mean.
func judge(server string, offered offer, helloSize int, answered choice) seen {
	out := seen{connection: engine.WatchedConnection{Server: server, Protocol: protocolTLS, Version: tls.VersionName(answered.version),
		Cipher: tls.CipherSuiteName(answered.cipher), OffersNew: boolean(offered.offersNew()), Offered: offered.names(), HelloSize: helloSize}}
	c := &out.connection
	set := func(result, reason, change string) { c.Result, c.Reason, c.Change = result, reason, change }
	if answered.version < tls.VersionTLS13 {
		c.Version = strings.Replace(c.Version, "SSLv3", "SSL 3.0", 1)
		out.algorithm = exchangeOf(c.Cipher)
		if answered.version < tls.VersionTLS12 {
			out.algorithm = "legacy TLS"
		}
		switch {
		case !slices.Contains(offered.versions, tls.VersionTLS13):
			set(engine.AtRisk, reasonOldProgram, engine.ChangeProgram)
		case offered.offersNew():
			set(engine.AtRisk, reasonOldServer, engine.ChangeServer)
		default:
			set(engine.AtRisk, reasonBoth, engine.ChangeBoth)
		}
		return out
	}
	if answered.group == 0 {
		out.incomplete = true
		set(engine.Unknown, reasonContinued, "")
		if answered.again { // It asks to begin again, and names no group for it.
			c.Reason = reasonAgain
		}
		return out
	}
	c.Group = groupName(answered.group)
	out.algorithm, out.parameter, out.bits = methodOf(answered.group)
	switch {
	case newGroup(answered.group):
		set(engine.Ready, reasonReady, "")
	case draftGroup(answered.group):
		if set(engine.Unknown, reasonDraft, engine.ChangeProgram); offered.offersNew() {
			c.Change = engine.ChangeServer
		}
	case out.algorithm == "":
		set(engine.Unknown, reasonOtherGroup, "")
	case !answered.again && offered.asksOldFirst():
		set(engine.AtRisk, reasonOldFirst, engine.ChangeProgram)
	case offered.offersNew():
		set(engine.AtRisk, reasonServer, engine.ChangeServer)
	default:
		set(engine.AtRisk, reasonProgram, engine.ChangeProgram)
	}
	return out
}

// methodOf gives the method of a group in the words of the other checks, and
// nothing for one that this version does not know.
func methodOf(group uint16) (algorithm, parameter string, bits int) {
	name := groupNames[group]
	switch {
	case draftGroup(group):
		return "Kyber", "", 0
	case strings.HasPrefix(name, "MLKEM"):
		return "ML-KEM", strings.TrimPrefix(name, "MLKEM"), 0
	case newGroup(group), name == "X25519", name == "":
		return name, "", 0
	case group < 23, group > 25 && group < 42 && name != "X25519" && name != "X448":
		return "ECC", name, 0
	case name == "X448":
		return "ECC", "x448", 0
	case strings.HasPrefix(name, "P-"):
		fmt.Sscan(name[2:], &bits)
		return "ECC", name, bits
	}
	fmt.Sscan(name[len("ffdhe"):], &bits)
	return "DH", "", bits
}

// exchangeOf says how the key is agreed before TLS 1.3, where the name of the
// cipher suite tells it.
func exchangeOf(cipher string) string {
	switch {
	case strings.HasPrefix(cipher, "TLS_ECDHE_"):
		return "ECC"
	case strings.HasPrefix(cipher, "TLS_RSA_"):
		return "RSA"
	}
	return "TLS" // Go does not name the older ones, such as those with DH.
}

func unknown(server, protocol, reason string) seen {
	return seen{incomplete: true, connection: engine.WatchedConnection{Server: server, Protocol: protocol, Result: engine.Unknown, Reason: reason}}
}

func plain(server string) seen {
	out := seen{algorithm: engine.NoEncryption, connection: engine.WatchedConnection{Server: server, Protocol: protocolHTTP,
		Result: engine.AtRisk, Reason: reasonPlain}}
	host, _, _ := net.SplitHostPort(server)
	if address := net.ParseIP(host); address != nil && address.IsLoopback() || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		out.apart = true
		out.connection.Result, out.connection.Reason = engine.Unknown, reasonPlainHere
	}
	return out
}

// A record keeps what was seen. Connections that look the same are one entry
// with a count, so a program can make as many as it likes.
type record struct {
	lock    sync.Mutex
	entries map[string]*seen
	order   []string
	total   int
	each    func(engine.WatchedConnection) // Called for each connection.
}

func (r *record) add(one seen) {
	c := one.connection
	key := strings.Join([]string{c.Server, c.Visitor, c.Protocol, c.Version, c.Group, c.Cipher, c.Reason, strings.Join(c.Offered, ",")}, "\x00")
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.entries == nil {
		r.entries = make(map[string]*seen)
	}
	r.total++
	if known := r.entries[key]; known != nil {
		known.connection.Count++
	} else {
		one.connection.Count = 1
		r.entries[key] = &one
		r.order = append(r.order, key)
	}
	if r.each != nil {
		r.each(c)
	}
}

// result puts everything in the report. A connection that was cut off says
// nothing new when another one to the same server was whole: programs often
// open more than one and drop some.
func (r *record) result(run *engine.Run, into *engine.WatchObservation) {
	r.lock.Lock()
	defer r.lock.Unlock()
	complete, places := map[string]bool{}, map[string]bool{}
	for _, one := range r.entries {
		place := one.connection.Server + one.connection.Visitor
		places[place] = true
		complete[place] = complete[place] || !one.incomplete
	}
	into.Connections = []engine.WatchedConnection{}
	for _, key := range r.order {
		one := r.entries[key]
		c := one.connection
		into.Connections = append(into.Connections, c)
		place := c.Server + c.Visitor
		if one.apart {
			continue
		}
		if one.incomplete {
			if !complete[place] {
				run.Skip(place, c.Reason)
			}
			continue
		}
		run.Add(one.finding(place))
	}
	run.Coverage.Visited, run.Coverage.Selected = r.total, len(places)
	for _, whole := range complete {
		if whole {
			run.Coverage.Checked++
		}
	}
}

// finding is a connection in the words of the other checks.
func (s *seen) finding(place string) engine.Observation {
	c := s.connection
	purpose, version := "key_establishment", ""
	if s.algorithm == engine.NoEncryption || s.algorithm == "legacy TLS" || s.algorithm == "TLS" {
		purpose, version = "protocol_configuration", strings.TrimPrefix(c.Version, "TLS ")
	}
	item := engine.Observation{Source: "watched_connection", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: purpose,
		Algorithm: s.algorithm, Parameter: s.parameter, Bits: s.bits, ProtocolVersion: version,
		Locator: place, Result: c.Result, Reason: c.Reason}
	if item.ReplaceWith = engine.Replacement(item); s.algorithm == engine.NoEncryption {
		item.ReplaceWith = "HTTPS with TLS 1.3"
	}
	return item
}

// plainName leaves out what could change the text around a name in a terminal.
func plainName(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, text)
	if runes := []rune(text); len(runes) > 255 { // The longest name in DNS is shorter (RFC 1035).
		text = string(runes[:255])
	}
	return text
}

// serverName is the name and port that a program asked for. When it asked for
// an address, the name in its first message says more.
func serverName(asked string, named string) string {
	asked = plainName(asked)
	host, port, err := net.SplitHostPort(asked)
	if err != nil {
		return asked
	}
	if named != "" && net.ParseIP(host) != nil {
		host = named
	}
	if port == "443" {
		return host
	}
	return net.JoinHostPort(host, port)
}
