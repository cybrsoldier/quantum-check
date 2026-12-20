// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// The time to reach one address of an SSH or mail server, and the time for what
// it then says. A server that does not answer leaves time for the others. Some
// mail servers wait several seconds before they greet, to find senders of spam.
const (
	DefaultConnectTimeout = 5 * time.Second
	DefaultAnswerTimeout  = 15 * time.Second
)

// ParseHost reads the plain name of a public server.
func ParseHost(input string) (string, error) {
	invalid := errors.New("enter the public DNS name of one server, such as example.com, without a scheme, port or path")
	if strings.ContainsAny(input, "/:@") {
		return "", invalid
	}
	host, err := ParseTarget(input)
	if err != nil {
		return "", invalid
	}
	return host, nil
}

func publicNetwork() network {
	return network{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
		},
		mail: func(ctx context.Context, domain string) ([]*net.MX, error) {
			return net.DefaultResolver.LookupMX(ctx, domain+".")
		},
		dial: new(net.Dialer).DialContext,
	}
}

var errLookup = errors.New("DNS lookup was incomplete or returned no addresses")

// publicAddresses gives the addresses of a name when all of them are public:
// the first one, and the first of the other kind (IPv4 or IPv6), which a
// computer without a route to the first one needs.
func (n network) publicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	found, err := n.lookup(ctx, host)
	if err != nil || len(found) == 0 {
		return nil, errLookup
	}
	var chosen []netip.Addr
	for _, address := range found {
		if !publicAddress(address) {
			return nil, ErrScope
		}
		address = address.Unmap()
		if len(chosen) == 0 || len(chosen) == 1 && chosen[0].Is4() != address.Is4() {
			chosen = append(chosen, address)
		}
	}
	return chosen, nil
}

// connect opens a connection to the first address that answers.
func (n network) connect(ctx context.Context, addresses []netip.Addr, port int, limit time.Duration) (net.Conn, netip.Addr, error) {
	var last error
	for _, address := range addresses {
		dialCtx, cancel := context.WithTimeout(ctx, limit)
		conn, err := n.dial(dialCtx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(port)))
		cancel()
		if err == nil {
			return conn, address, nil
		}
		last = err
	}
	return nil, netip.Addr{}, last
}

// interruptible ends every read and write on a connection when ctx is done.
func interruptible(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
}
