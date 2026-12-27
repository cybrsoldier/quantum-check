// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Some computers reach the internet only through a proxy of their company. The
// connections of the program go on through it, as they would without this check.

// knownProxy says if connections can be passed to a proxy of this kind.
func knownProxy(next *url.URL) bool {
	switch next.Scheme {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

// proxyFor gives the proxy for a server, if this computer uses one. With one
// that this check cannot use, the connections go out without it, and the
// report says so.
func proxyFor(next func(*http.Request) (*url.URL, error), scheme, target string) (proxy *url.URL, usable bool) {
	proxy, err := next(&http.Request{URL: &url.URL{Scheme: scheme, Host: target}})
	if err != nil || proxy != nil && !knownProxy(proxy) {
		return nil, false
	}
	return proxy, true
}

// dial opens a connection to a server for any kind of content.
func (p *pass) dial(scheme, target string) (net.Conn, error) {
	next, _ := proxyFor(p.next, scheme, target)
	if next == nil {
		ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
		defer cancel()
		return new(net.Dialer).DialContext(ctx, "tcp", target)
	}
	conn, err := p.dialProxy(next)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(p.ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(p.timeout))
	if next.Scheme == "http" || next.Scheme == "https" {
		conn, err = askConnect(conn, next, target)
	} else {
		err = askSOCKS(conn, next.User, target)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialProxy opens a connection to the proxy itself.
func (p *pass) dialProxy(next *url.URL) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
	defer cancel()
	port := next.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[next.Scheme]
	}
	if port == "" {
		port = "1080"
	}
	address := net.JoinHostPort(next.Hostname(), port)
	if next.Scheme == "https" {
		return (&tls.Dialer{}).DialContext(ctx, "tcp", address)
	}
	return new(net.Dialer).DialContext(ctx, "tcp", address)
}

func credentials(next *url.URL) string {
	if next.User == nil {
		return ""
	}
	password, _ := next.User.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(next.User.Username()+":"+password))
}

func askConnect(conn net.Conn, next *url.URL, target string) (net.Conn, error) {
	ask := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if user := credentials(next); user != "" {
		ask += "Proxy-Authorization: " + user + "\r\n"
	}
	if _, err := io.WriteString(conn, ask+"\r\n"); err != nil {
		return conn, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return conn, err
	}
	if response.StatusCode != http.StatusOK {
		return conn, fmt.Errorf("the proxy of this computer answered %s", response.Status)
	}
	if reader.Buffered() == 0 {
		return conn, nil
	}
	return &readFirst{Conn: conn, first: reader}, nil // The server spoke at once.
}

// readFirst is a connection of which some bytes were read already.
type readFirst struct {
	net.Conn
	first *bufio.Reader
}

func (r *readFirst) Read(p []byte) (int, error) { return r.first.Read(p) }

// CloseWrite tells the server that the program has no more to say.
func (r *readFirst) CloseWrite() error {
	closeWrite(r.Conn)
	return nil
}

var errSOCKS = errors.New("the SOCKS proxy of this computer did not open the connection")

// askSOCKS asks a proxy with SOCKS 5 for a connection (RFC 1928, and RFC 1929
// for a name and a password). It leaves looking up the server to the proxy.
func askSOCKS(conn net.Conn, user *url.Userinfo, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return err
	}
	hello := []byte{5, 1, 0}
	if user != nil {
		hello = []byte{5, 2, 0, 2}
	}
	answer := make([]byte, 256+2)
	talk := func(message []byte, count int) error {
		if _, err := conn.Write(message); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, answer[:count])
		return err
	}
	if err := talk(hello, 2); err != nil {
		return err
	}
	switch {
	case answer[0] != 5:
		return errSOCKS
	case answer[1] == 2 && user != nil:
		password, _ := user.Password()
		if len(user.Username()) > 255 || len(password) > 255 {
			return errSOCKS
		}
		message := append([]byte{1, byte(len(user.Username()))}, user.Username()...)
		message = append(append(message, byte(len(password))), password...)
		if err := talk(message, 2); err != nil {
			return err
		}
		if answer[1] != 0 {
			return errSOCKS
		}
	case answer[1] != 0:
		return errSOCKS
	}
	message := []byte{5, 1, 0}
	switch address := net.ParseIP(host); {
	case address != nil && address.To4() != nil:
		message = append(append(message, 1), address.To4()...)
	case address != nil:
		message = append(append(message, 4), address...)
	case len(host) > 255:
		return errSOCKS
	default:
		message = append(append(message, 3, byte(len(host))), host...)
	}
	if err := talk(binary.BigEndian.AppendUint16(message, uint16(port)), 4); err != nil {
		return err
	}
	if answer[1] != 0 {
		return errSOCKS
	}
	rest := 0 // The address that the proxy uses, and its port.
	switch answer[3] {
	case 1:
		rest = 4 + 2
	case 4:
		rest = 16 + 2
	case 3:
		if _, err := io.ReadFull(conn, answer[:1]); err != nil {
			return err
		}
		rest = int(answer[0]) + 2
	default:
		return errSOCKS
	}
	_, err = io.ReadFull(conn, answer[:rest])
	return err
}
