// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/web"
)

// An SSH program can wait until the server says who it is. A program with TLS
// always speaks first.
const quietBeforeSSH = 2 * time.Second

// visitorsAtOnce are answered at the same time. More of them wait a moment.
const visitorsAtOnce = 64

// A door is an address on this computer. It says what a visitor offers, such as
// a browser on a phone, and has nothing else to give.
type door struct {
	seen     *record
	listener net.Listener
	patience time.Duration
	identity tls.Certificate
	room     chan struct{}
}

func openDoor(ctx context.Context, seen *record, settings Visitors) (*door, error) {
	identity, err := ownCertificate(time.Now())
	if err != nil {
		return nil, err
	}
	host := "127.0.0.1"
	if settings.Network {
		host = ""
	}
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(settings.Port)))
	if err != nil {
		return nil, err
	}
	d := &door{seen: seen, listener: listener, patience: settings.Patience, identity: identity, room: make(chan struct{}, visitorsAtOnce)}
	go d.serve()
	return d, nil
}

// ownCertificate is new for every start, and nobody trusts it. A program says
// what it offers before it looks at the certificate.
func ownCertificate(now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "quantum-check watch"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, err
}

func (d *door) serve() {
	for {
		conn, err := d.listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(50 * time.Millisecond) // Such as too many open files for a moment.
			continue
		}
		d.room <- struct{}{}
		go func() {
			defer func() { conn.Close(); <-d.room }()
			d.answer(conn)
		}()
	}
}

func (d *door) close() { d.listener.Close() }

func (d *door) answer(conn net.Conn) {
	from := visitorPlace(conn)
	_ = conn.SetDeadline(time.Now().Add(d.patience))
	reader := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(min(quietBeforeSSH, d.patience)))
	begin, err := reader.Peek(1)
	_ = conn.SetDeadline(time.Now().Add(d.patience))
	var quiet net.Error
	switch {
	case errors.As(err, &quiet) && quiet.Timeout():
		d.ssh(conn, reader, from)
	case err != nil: // It went away again, as programs do that look for open ports.
	case begin[0] == 'S':
		d.ssh(conn, reader, from)
	case begin[0] == recordHandshake:
		d.tls(conn, reader, from)
	default:
		d.redirect(conn, reader)
	}
}

func visitorPlace(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return "an unknown place"
	}
	if address := net.ParseIP(host); address != nil && address.IsLoopback() {
		return "this computer"
	}
	return host
}

func (d *door) tls(conn net.Conn, reader *bufio.Reader, from string) {
	var first firstMessage
	var read bytes.Buffer
	buffer := make([]byte, 4096)
	for {
		count, err := reader.Read(buffer)
		read.Write(buffer[:count])
		if first.add(buffer[:count]) || err != nil {
			break
		}
	}
	offered, readable := offer{}, false
	if first.kind == isHello {
		offered, readable = readOffer(first.message)
	}
	if !readable {
		return // Not the start of a connection.
	}
	visit := tlsVisitor(from, offered, first.size)
	d.seen.add(visit)
	d.page(&replayed{Conn: conn, from: io.MultiReader(&read, reader)}, visit.connection)
}

// tlsVisitor says what a program offers. The finding names the method that it
// asks for first.
func tlsVisitor(from string, offered offer, size int) seen {
	out := seen{connection: engine.WatchedConnection{Visitor: "TLS program at " + from, Protocol: protocolTLS,
		OffersNew: boolean(offered.offersNew()), Offered: offered.names(), HelloSize: size}}
	late, named := offered.asksOldFirst(), offered.groups
	switch {
	case late:
		named = offered.keys
	case offered.offersNew():
		named = named[slices.IndexFunc(named, newGroup):]
	case len(named) == 0:
		out.algorithm = "TLS"
	}
	for _, group := range named {
		if draftGroup(group) || newGroup(group) && !offered.offersNew() { // Such as a new one without TLS 1.3.
			continue
		}
		if algorithm, parameter, bits := methodOf(group); algorithm != "" {
			out.algorithm, out.parameter, out.bits = algorithm, parameter, bits
			break
		}
	}
	return out.visited(late, reasonVisitorKey)
}

// sshVisitor says what an SSH program offers. There its own order decides: the
// first of its methods that the server has too is taken (RFC 4253, section 7.1).
func sshVisitor(from, software string, offered []string) seen {
	known := func(name string) bool { return web.SSHExchange(name).Algorithm != "" }
	out := seen{connection: engine.WatchedConnection{Visitor: fmt.Sprintf("SSH program at %s, %s", from, plainName(software)), Protocol: protocolSSH,
		OffersNew: boolean(false), Offered: shorten(offered, known)}}
	for _, name := range offered {
		item := web.SSHExchange(name)
		draft := item.Algorithm == "Kyber" || item.Algorithm == "NTRU Prime" && item.Parameter != ""
		if item.Algorithm == "" || draft { // Hardly any server has the drafts.
			continue
		}
		first := out.algorithm == ""
		if first {
			out.algorithm, out.parameter, out.bits = item.Algorithm, item.Parameter, item.Bits
		}
		if item.Algorithm == "ML-KEM" || item.Algorithm == "NTRU Prime" {
			out.connection.OffersNew = boolean(true)
			return out.visited(!first, reasonVisitorLate)
		}
	}
	return out.visited(false, "")
}

// visited says what the offer of a visitor means. Late is one that knows the
// new key exchange and still asks for an older one first.
func (s seen) visited(late bool, why string) seen {
	c := &s.connection
	switch {
	case late:
		c.Result, c.Reason, c.Change = engine.AtRisk, why, engine.ChangeProgram
	case *c.OffersNew:
		c.Result, c.Reason = engine.Ready, reasonVisitorNew
	case s.algorithm == "":
		c.Result, c.Reason = engine.Unknown, reasonVisitorOdd
	default:
		c.Result, c.Reason, c.Change = engine.AtRisk, reasonVisitorOld, engine.ChangeProgram
	}
	return s
}

// page gives a visitor who goes on after the warning of the browser the answer.
func (d *door) page(conn net.Conn, visit engine.WatchedConnection) {
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{d.identity}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if secure.Handshake() != nil {
		return
	}
	request, err := http.ReadRequest(bufio.NewReader(io.LimitReader(secure, 64<<10)))
	if err != nil {
		return
	}
	words := "This program does not offer the new key exchange. Look for a newer version of it."
	switch {
	case visit.Result == engine.Ready:
		words = "This program offers the new key exchange, and a server that knows it too can take it."
	case *visit.OffersNew:
		words = "This program knows the new key exchange and asks for an older one first, so many servers take the older one."
	}
	writePage(secure, request, http.StatusOK, words, nil)
	_ = secure.CloseWrite()
	// Some programs take it as an error when the connection ends before they
	// have read the page.
	_ = conn.SetDeadline(time.Now().Add(min(quietBeforeSSH, d.patience)))
	_, _ = io.Copy(io.Discard, conn)
}

// redirect helps a visitor who left out https.
func (d *door) redirect(conn net.Conn, reader *bufio.Reader) {
	request, err := http.ReadRequest(bufio.NewReader(io.LimitReader(reader, 64<<10)))
	if err != nil || request.Host == "" {
		return
	}
	writePage(conn, request, http.StatusTemporaryRedirect, "Open this address with https.", http.Header{"Location": {"https://" + request.Host + "/"}})
}

func writePage(conn io.Writer, request *http.Request, status int, words string, header http.Header) {
	if header == nil {
		header = make(http.Header)
	}
	body := `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Quantum Check</title>` +
		`<body style="font:20px/1.5 system-ui,sans-serif;max-width:32em;margin:15vh auto;padding:0 1em"><h1 style="font-size:1.4em">Quantum Check</h1><p>` +
		html.EscapeString(words) + `</p><p>You can close this page.</p>`
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("Connection", "close")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	response := http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Request: request, Header: header, ContentLength: int64(len(body)),
		Body: io.NopCloser(bytes.NewBufferString(body)), Close: true}
	_ = response.Write(conn)
}

func (d *door) ssh(conn net.Conn, reader *bufio.Reader, from string) {
	if _, err := io.WriteString(conn, "SSH-2.0-QuantumCheck\r\n"); err != nil {
		return
	}
	if begin, err := reader.Peek(1); err == nil && begin[0] == recordHandshake { // It was only slow.
		d.tls(conn, reader, from)
		return
	}
	// Its own greeting is sent already, so the one of the reader goes nowhere.
	software, exchanges, err := web.ReadSSHClient(struct {
		io.Reader
		io.Writer
	}{reader, io.Discard})
	if err != nil {
		return
	}
	d.seen.add(sshVisitor(from, software, exchanges))
}

// replayed is a connection whose first bytes were read already.
type replayed struct {
	net.Conn
	from io.Reader
}

func (r *replayed) Read(p []byte) (int, error) { return r.from.Read(p) }

// addresses are where a visitor finds the door.
func (d *door) addresses(everywhere bool) []string {
	bound := d.listener.Addr().(*net.TCPAddr)
	port := strconv.Itoa(bound.Port)
	if !everywhere {
		return []string{net.JoinHostPort("127.0.0.1", port)}
	}
	var list []string
	own, _ := net.InterfaceAddrs()
	for _, one := range own {
		network, ok := one.(*net.IPNet)
		if !ok || network.IP.To4() == nil || !network.IP.IsGlobalUnicast() {
			continue
		}
		list = append(list, net.JoinHostPort(network.IP.String(), port))
	}
	return append(list, net.JoinHostPort("127.0.0.1", port))
}
