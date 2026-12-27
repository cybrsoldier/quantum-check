// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Most programs look into a few settings of their environment to find a proxy,
// a server that passes their connections on. A pass is such a proxy, only for
// the watched program: it listens on this computer alone, asks for a password
// that only the program gets, and ends with it. It changes nothing on the way
// but the parts of a request that are meant for a proxy.
type pass struct {
	seen     *record
	timeout  time.Duration
	next     func(*http.Request) (*url.URL, error) // The proxy that this computer uses already, if any.
	password string
	listener net.Listener
	ctx      context.Context // Ends with the pass, and with it every try to reach a server.
	cancel   context.CancelFunc

	lock  sync.Mutex
	open  map[net.Conn]bool
	busy  sync.WaitGroup
	ended bool
}

const passUser = "quantum-check"

func newPass(seen *record, connectTimeout time.Duration, next func(*http.Request) (*url.URL, error)) (*pass, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var secret [16]byte
	rand.Read(secret[:])
	p := &pass{seen: seen, timeout: connectTimeout, next: next, password: hex.EncodeToString(secret[:]), listener: listener, open: make(map[net.Conn]bool)}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	go func() {
		for {
			program, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond) // Such as too many open files for a moment.
				continue
			}
			if p.keep(program, true) {
				go func() {
					defer p.busy.Done()
					defer p.drop(program)
					p.serve(program)
				}()
			}
		}
	}()
	return p, nil
}

// link is the address with the password, as a program finds it in its environment.
func (p *pass) link() string {
	return "http://" + passUser + ":" + p.password + "@" + p.listener.Addr().String()
}

// keep notes an open connection, so that close can end it. A connection that
// comes too late is closed at once.
func (p *pass) keep(conn net.Conn, waitFor bool) bool {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.ended {
		conn.Close()
		return false
	}
	p.open[conn] = true
	if waitFor {
		p.busy.Add(1)
	}
	return true
}

func (p *pass) drop(conn net.Conn) {
	p.lock.Lock()
	delete(p.open, conn)
	p.lock.Unlock()
	conn.Close()
}

// close ends every connection, and comes back when all of them are in the record.
func (p *pass) close() {
	p.listener.Close()
	p.cancel()
	p.lock.Lock()
	p.ended = true
	for conn := range p.open {
		conn.Close()
	}
	p.lock.Unlock()
	p.busy.Wait()
}

// serve answers the requests that a program sends on one connection.
func (p *pass) serve(program net.Conn) {
	in := bufio.NewReaderSize(program, 32<<10)
	var up *upstream
	defer func() {
		if up != nil {
			up.leave()
		}
	}()
	for {
		ask, err := readRequest(in)
		if err != nil {
			if up != nil && errors.Is(err, io.EOF) { // It can still wait for an answer.
				closeWrite(up.server)
				<-up.finished
			}
			return
		}
		if up != nil && up.over() {
			return // The server has ended the connection, and the program was told.
		}
		// refuse answers in place of the server, and says if the program can go on.
		refuse := func(status int, words string) bool {
			more := ""
			if status == http.StatusProxyAuthRequired {
				more = "Proxy-Authenticate: Basic realm=\"quantum-check\"\r\n"
			}
			// Nobody knows if content follows when the program waits for a word first.
			last := ask.version == "HTTP/1.0" || len(ask.values("Expect")) != 0
			if last {
				more += "Connection: close\r\n"
			}
			_, err := fmt.Fprintf(program, "HTTP/1.1 %d %s\r\n%sContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), more, len(words), words)
			return err == nil && !last && ask.copyBody(io.Discard, in) == nil
		}
		if !p.allowed(ask) {
			if refuse(http.StatusProxyAuthRequired, "This address is only for the program that quantum-check watches.\n") {
				continue
			}
			return
		}
		if ask.method == http.MethodConnect {
			p.tunnel(program, in, ask.target)
			return
		}
		scheme, host, path := ask.place()
		switch {
		case host == "":
			refuse(http.StatusBadRequest, "This address passes the connections of a program on. It has no pages.\n")
			return
		case scheme != "http" && scheme != "https": // Such as ftp.
			p.seen.add(unknown(plainName(host), protocolOther, reasonNotPassed))
			refuse(http.StatusBadGateway, "Quantum Check cannot pass this kind of connection on.\n")
			return
		}
		if up == nil || up.scheme != scheme || up.host != host {
			if up != nil {
				up.leave() // A program sends the next request only when it has the whole answer to the last one.
			}
			if up = p.reach(program, scheme, host); up == nil {
				if refuse(http.StatusBadGateway, "Quantum Check could not reach this server.\n") {
					continue
				}
				return
			}
		}
		if !up.send(in, ask, path) {
			// The server wants no more, but it can have answered. The rest of the
			// request is read, because the program could miss the answer otherwise.
			closeWrite(up.server)
			<-up.finished
			_, _ = io.Copy(io.Discard, in)
			return
		}
		if len(ask.values("Upgrade")) != 0 {
			if _, err := in.Peek(1); err == nil && up.switched() {
				pipe(up.server, in, nil) // Such as a WebSocket. It is no web request any more.
				<-up.finished
				return
			}
		}
	}
}

func (p *pass) allowed(ask *request) bool {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(passUser+":"+p.password))
	for _, got := range ask.values("Proxy-Authorization") {
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

// tunnel passes one connection on, and reads the first message of each side on
// the way.
func (p *pass) tunnel(program net.Conn, in *bufio.Reader, target string) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		io.WriteString(program, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	server, err := p.dial("https", target)
	if err != nil {
		p.seen.add(unknown(serverName(target, ""), protocolOther, reasonUnreachable))
		io.WriteString(program, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if !p.keep(server, false) {
		return
	}
	defer p.drop(server)
	if _, err := io.WriteString(program, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	listen := &conversation{target: target, seen: p.seen}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(server, in, listen.fromProgram)
	}()
	pipe(program, server, listen.fromServer)
	listen.end()
	<-done
}

// An upstream is a connection to a server for requests that are not in a tunnel.
type upstream struct {
	scheme, host string
	server       net.Conn
	direct       bool // Not through a proxy that wants the whole address.
	credentials  string
	pass         *pass
	finished     chan struct{}

	lock    sync.Mutex
	leaving bool
	status  []byte // The first bytes since the last request.
}

func (p *pass) reach(program net.Conn, scheme, host string) *upstream {
	target := withPort(host, map[string]string{"http": "80", "https": "443"}[scheme])
	up := &upstream{scheme: scheme, host: host, direct: true, pass: p, finished: make(chan struct{})}
	var server net.Conn
	var err error
	if next, _ := proxyFor(p.next, scheme, target); scheme == "http" && next != nil && strings.HasPrefix(next.Scheme, "http") {
		up.direct, up.credentials = false, credentials(next)
		server, err = p.dialProxy(next)
	} else {
		server, err = p.dial(scheme, target)
	}
	if err == nil && scheme == "https" {
		// The program leaves the encryption to the proxy, as some older ones do.
		// So nobody can say here what it would offer by itself.
		name, _, _ := net.SplitHostPort(target)
		secure := tls.Client(server, &tls.Config{ServerName: name})
		ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
		if err = secure.HandshakeContext(ctx); err != nil {
			server.Close()
		}
		cancel()
		server = secure
	}
	if err != nil {
		p.seen.add(unknown(serverName(target, ""), protocolOther, reasonUnreachable))
		return nil
	}
	if !p.keep(server, false) {
		return nil
	}
	if up.server = server; scheme == "https" {
		p.seen.add(unknown(serverName(target, ""), protocolOther, reasonProxyEncrypts))
	} else {
		p.seen.add(plain(serverName(target, "")))
	}
	go func() {
		defer close(up.finished)
		copyAll(program, server, up.look)
		up.lock.Lock()
		defer up.lock.Unlock()
		if !up.leaving {
			closeWrite(program)
		}
	}()
	return up
}

func (u *upstream) look(data []byte) {
	u.lock.Lock()
	defer u.lock.Unlock()
	const line = len("HTTP/1.1 101")
	if missing := line - len(u.status); missing > 0 {
		u.status = append(u.status, data[:min(missing, len(data))]...)
	}
}

func (u *upstream) switched() bool {
	u.lock.Lock()
	defer u.lock.Unlock()
	return bytes.HasPrefix(u.status, []byte("HTTP/1.")) && bytes.HasSuffix(u.status, []byte(" 101"))
}

func (u *upstream) over() bool {
	select {
	case <-u.finished:
		return true
	default:
		return false
	}
}

// leave ends the connection to the server, and leaves the one of the program open.
func (u *upstream) leave() {
	u.lock.Lock()
	u.leaving = true
	u.lock.Unlock()
	u.pass.drop(u.server)
	<-u.finished
}

// send passes one request on, and says if the server took all of it.
func (u *upstream) send(in *bufio.Reader, ask *request, path string) bool {
	u.lock.Lock()
	u.status = nil
	u.lock.Unlock()
	target := path
	if !u.direct {
		target = ask.target
	}
	if _, err := u.server.Write(ask.head(target, u.credentials)); err != nil {
		return false
	}
	return ask.copyBody(u.server, in) == nil
}

func withPort(host, port string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(strings.TrimSuffix(host, ":"), "[]"), port)
}

// copyAll copies until one side ends. look sees the bytes before they are sent,
// so that the order of the two sides is certain.
func copyAll(to io.Writer, from io.Reader, look func([]byte)) {
	buffer := make([]byte, 32<<10)
	for {
		count, err := from.Read(buffer)
		if count > 0 {
			if look != nil {
				look(buffer[:count])
			}
			if _, failed := to.Write(buffer[:count]); failed != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// pipe copies until one side ends, and tells the other side.
func pipe(to net.Conn, from io.Reader, look func([]byte)) {
	copyAll(to, from, look)
	closeWrite(to)
}

func closeWrite(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
		return
	}
	conn.Close()
}

// A conversation puts the first messages of both sides together.
type conversation struct {
	lock          sync.Mutex
	target        string
	asked, answer firstMessage
	seen          *record
	said          bool
}

func (c *conversation) fromProgram(data []byte) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.said || !c.asked.add(data) || c.asked.kind == isHello {
		return
	}
	if plainRequest(c.asked.begin) {
		c.say(plain(serverName(c.target, "")))
		return
	}
	c.say(unknown(serverName(c.target, ""), protocolOther, reasonNoTLS))
}

// plainRequest says if a program sends a web request without encryption. Some
// programs do not ask for that in the usual way.
func plainRequest(begin []byte) bool {
	method, _, found := bytes.Cut(begin, []byte(" "))
	switch string(method) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PRI":
		return found
	}
	return false
}

func (c *conversation) fromServer(data []byte) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if !c.said && c.answer.add(data) {
		c.finish()
	}
}

// end is called when the server or the program ended the connection.
func (c *conversation) end() {
	c.lock.Lock()
	defer c.lock.Unlock()
	if !c.said {
		c.finish()
	}
}

func (c *conversation) finish() {
	offered, readable := offer{}, false
	if c.asked.kind == isHello {
		offered, readable = readOffer(c.asked.message)
	}
	name := serverName(c.target, offered.server)
	if !readable {
		// A server that speaks first, as many mail servers do, uses no TLS here.
		if c.asked.kind != needMore || c.answer.kind == isOther {
			c.say(unknown(name, protocolOther, reasonNoTLS))
		} else {
			c.say(unknown(name, protocolOther, reasonNoAnswer))
		}
		return
	}
	reason := reasonNoAnswer
	switch c.answer.kind {
	case isHello:
		if answered, ok := readChoice(c.answer.message); ok {
			c.say(judge(name, offered, c.asked.size, answered))
			return
		}
		reason = reasonNotTLS
	case isAlert:
		reason = reasonRefused
	case isOther:
		reason = reasonNotTLS
	}
	one := unknown(name, protocolTLS, reason)
	one.connection.OffersNew, one.connection.Offered, one.connection.HelloSize = boolean(offered.offersNew()), offered.names(), c.asked.size
	c.say(one)
}

func (c *conversation) say(one seen) {
	c.said = true
	c.seen.add(one)
}
