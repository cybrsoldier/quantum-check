// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// These tests run on a clock of their own, with the usual waiting times. No
// time passes while something is computed, so a slow computer changes nothing.

const newerHost = "www.example.com"

// A frontDoor is what stands before a made-up server and sees each connection
// first. It gives the connection for the server, or nothing.
type frontDoor func(number int, conn net.Conn) net.Conn

// begun is a connection with bytes that were read before.
type begun struct {
	net.Conn
	first io.Reader
}

func (b begun) Read(p []byte) (int, error) { return b.first.Read(p) }

// An end is one side of a made-up connection. As on a real network, a write does
// not wait for the reader, and each write stays a piece of its own.
type end struct {
	net.Conn // For the methods that nobody uses here.
	in, out  chan []byte
	left     []byte
	closed   func()
	gone     chan struct{} // This side is closed.
	away     chan struct{} // The other side is.
}

func newWire() (net.Conn, net.Conn) {
	one, two, oneGone, twoGone := make(chan []byte, 100), make(chan []byte, 100), make(chan struct{}), make(chan struct{})
	return &end{in: one, out: two, gone: oneGone, away: twoGone, closed: sync.OnceFunc(func() { close(oneGone) })},
		&end{in: two, out: one, gone: twoGone, away: oneGone, closed: sync.OnceFunc(func() { close(twoGone) })}
}

func (e *end) Read(p []byte) (int, error) {
	if len(e.left) == 0 {
		select {
		case e.left = <-e.in:
		case <-e.gone:
			return 0, net.ErrClosed
		case <-e.away:
			select {
			case e.left = <-e.in: // It came before the end.
			default:
				return 0, io.EOF
			}
		}
	}
	count := copy(p, e.left)
	e.left = e.left[count:]
	return count, nil
}

func (e *end) Write(p []byte) (int, error) {
	select {
	case <-e.gone:
		return 0, net.ErrClosed
	case <-e.away:
		return 0, io.ErrClosedPipe
	case e.out <- bytes.Clone(p):
		return len(p), nil
	}
}

func (e *end) Close() error {
	e.closed()
	return nil
}

// readOnce has the known mistake: it takes what comes first for the whole message.
func readOnce(longest int, wrong func(net.Conn)) frontDoor {
	return func(_ int, conn net.Conn) net.Conn {
		data := make([]byte, 64<<10)
		count, _ := conn.Read(data)
		if data = data[:count]; count < 5 || count < 5+int(data[3])<<8+int(data[4]) || count > longest {
			wrong(conn)
			return nil
		}
		return begun{conn, io.MultiReader(bytes.NewReader(data), conn)}
	}
}

// some lets in some of the connections, and closes the others.
func some(taken func(int) bool) frontDoor {
	return func(number int, conn net.Conn) net.Conn {
		if taken(number) {
			return conn
		}
		return nil
	}
}

func hangUp(net.Conn) {}

func sayNothing(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }

func sayAlert(conn net.Conn) {
	_, _ = conn.Write([]byte{21, 3, 3, 0, 2, 2, 80}) // internal_error
	sayNothing(conn)
}

func sayWebsite(conn net.Conn) {
	_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
	sayNothing(conn)
}

// A newerSite is a made-up website. Its connections count from 1.
type newerSite struct {
	config *tls.Config // The key exchanges it knows, for example.
	door   frontDoor
	ended  bool // Its certificate is too old.
	count  atomic.Int64
}

func (s *newerSite) serve(number int, conn net.Conn, cert tls.Certificate) {
	defer conn.Close()
	server := conn
	if s.door != nil {
		if server = s.door(number, conn); server == nil {
			return
		}
	}
	config := new(tls.Config)
	if s.config != nil {
		config = s.config.Clone()
	}
	config.Certificates = []tls.Certificate{cert}
	_ = tls.Server(server, config).Handshake()
	sayNothing(conn)
}

func (s *newerSite) network(t *testing.T) network {
	lasts := time.Hour
	if s.ended {
		lasts = -time.Second
	}
	cert, roots := fixtureCertificateUntil(t, newerHost, time.Now().Add(lasts))
	return network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dial: func(_ context.Context, _, address string) (net.Conn, error) {
			if address != "93.184.216.34:443" {
				t.Errorf("connected to %s", address)
			}
			number := int(s.count.Add(1))
			here, there := newWire()
			go s.serve(number, there, cert)
			return here, nil
		},
		roots: roots,
	}
}

// checkNewer runs a check with the usual time, or with another one.
func checkNewer(t *testing.T, ctx context.Context, timeout time.Duration, transport network) *engine.Run {
	t.Helper()
	run := engine.NewRun("web", newerHost, "test")
	run.TryNewer = true
	began := time.Now()
	if err := scan(ctx, newerHost, timeout, run, transport); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > timeout {
		t.Errorf("took %s", took)
	}
	if len(run.TLS) != 2 || run.Coverage.Selected != 2 || len(run.Observations) != run.Coverage.Checked {
		t.Errorf("the test changed the other results: %+v", run)
	}
	return run
}

func outcomes(run *engine.Run) string {
	var all []string
	if run.Newer != nil {
		for _, one := range run.Newer.Attempts {
			all = append(all, one.Outcome)
		}
	}
	return strings.Join(all, " ")
}

const usualTime = 15 * time.Second

func TestNewerBrowsers(t *testing.T) {
	with := func(groups ...tls.CurveID) *tls.Config { return &tls.Config{CurvePreferences: groups} }
	both, old, only := with(tls.X25519MLKEM768, tls.X25519), with(tls.X25519), with(tls.X25519MLKEM768)
	const thrice = "closed answered closed answered closed answered answered"
	for name, test := range map[string]struct {
		config      *tls.Config
		door        frontDoor
		result      string
		reason      string
		connections int
		outcomes    string
	}{
		"new and good":          {both, nil, engine.Works, newerFine, 4, "answered answered"},
		"old and good":          {old, nil, engine.Works, newerFine, 4, "answered answered"},
		"new only":              {only, nil, engine.Works, newerFine, 4, "answered answered"},
		"asks again":            {with(tls.CurveP256), nil, engine.Works, newerFine, 4, "answered answered"},
		"TLS 1.2":               {&tls.Config{MaxVersion: tls.VersionTLS12}, nil, engine.Works, newerFine, 4, "answered answered"},
		"reads once":            {both, readOnce(9999, hangUp), engine.MayFail, "in one piece, and closes the connection when that comes in two", 10, "answered " + thrice},
		"reads once, new only":  {only, readOnce(9999, hangUp), engine.MayFail, "in one piece, and closes the connection when that comes in two", 10, "answered " + thrice},
		"reads once, silent":    {old, readOnce(9999, sayNothing), engine.MayFail, "in one piece, and stays silent when that comes in two", 10, "answered " + strings.ReplaceAll(thrice, "closed", "silent")},
		"short only":            {both, readOnce(1000, hangUp), engine.MayFail, "it answers a short first message, and closes the connection after the longer one", 9, thrice},
		"short only, silent":    {both, readOnce(1000, sayNothing), engine.MayFail, "it answers a short first message, and stays silent after the longer one", 7, "silent answered silent answered answered"},
		"short only, refuses":   {both, readOnce(1000, sayAlert), engine.MayFail, "it answers a short first message, and refuses the connection after the longer one", 9, strings.ReplaceAll(thrice, "closed", "refused")},
		"short only, odd words": {both, readOnce(1000, sayWebsite), engine.MayFail, "it answers a short first message, and the connection fails after the longer one", 9, strings.ReplaceAll(thrice, "closed", "broken")},
		"one bad moment":        {both, some(func(number int) bool { return number != 3 }), engine.Works, newerFine, 6, "closed answered answered answered"},
		"two bad moments":       {both, some(func(number int) bool { return number != 3 && number != 5 }), engine.Works, newerFine, 8, "closed answered closed answered answered answered"},
		"the most of all": {both, some(func(number int) bool {
			return number < 8 && number%2 == 0 || number == 7 || number > 7 && number%2 == 1 || number < 3 || number == 14
		}), engine.MayFail, "comes in two", 14, "closed answered closed answered answered " + thrice},
		"stops answering":  {both, some(func(number int) bool { return number < 3 }), engine.Unknown, newerStopped, 4, "closed closed"},
		"larger keys only": {with(tls.SecP256r1MLKEM768), nil, engine.Unknown, newerOther, 4, "refused answered"},
		"P-521 only":       {with(tls.CurveP521), nil, engine.Unknown, newerOther, 4, "refused answered"},
		"never answers":    {both, some(func(int) bool { return false }), "", "", 2, ""},
	} {
		for _, ended := range []bool{false, true} { // The dates of a certificate are another question.
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					site := &newerSite{config: test.config, door: test.door, ended: ended}
					run := checkNewer(t, context.Background(), usualTime, site.network(t))
					if int(site.count.Load()) != test.connections || run.Budgets["connections"] != 14 {
						t.Errorf("%d connections, and a budget of %d", site.count.Load(), run.Budgets["connections"])
					}
					if got := outcomes(run); got != test.outcomes {
						t.Errorf("got %s", got)
					}
					if test.result == "" {
						if run.Newer != nil {
							t.Errorf("got %+v", run.Newer)
						}
						return
					}
					if got := run.Newer; got == nil || got.Result != test.result || !strings.Contains(got.Reason, test.reason) || (got.Fix == "connections") != (test.result == engine.MayFail) {
						t.Fatalf("got %+v", got)
					}
					for _, one := range run.Newer.Attempts {
						if one.Bytes == 0 || one.Profile == newerBrowser.name && one.Bytes < 1400 {
							t.Errorf("sent %+v", one)
						}
					}
				})
			})
		}
	}
}

// Other programs that use this check make no more connections than before, and
// what they learn is the same.
func TestNewerBrowsersOnlyWhenAsked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		site := new(newerSite)
		run := engine.NewRun("web", newerHost, "test")
		if err := scan(context.Background(), newerHost, usualTime, run, site.network(t)); err != nil {
			t.Fatal(err)
		}
		if site.count.Load() != 2 || run.Newer != nil || run.Budgets["connections"] != 2 {
			t.Fatalf("%d connections, %+v", site.count.Load(), run)
		}
	})
}

// A server that is only slow is never reported, and the first two connections
// have the same result as without this test.
func TestNewerBrowsersOnASlowWay(t *testing.T) {
	each := func(wait time.Duration) frontDoor {
		return func(_ int, conn net.Conn) net.Conn {
			time.Sleep(wait)
			return conn
		}
	}
	for name, test := range map[string]struct {
		door    frontDoor
		timeout time.Duration
		result  string
	}{
		"each a little":   {each(400 * time.Millisecond), usualTime, engine.Works},
		"each a lot":      {each(3 * time.Second), usualTime, engine.Works},
		"not enough time": {each(3 * time.Second), 8 * time.Second, engine.Unknown},
		"the first one a lot": {func(number int, conn net.Conn) net.Conn {
			return each(time.Duration(8*(2-min(number, 2)))*time.Second)(number, conn)
		}, usualTime, engine.Works},
		"long messages take 3": {longMessagesTake(3 * time.Second), 30 * time.Second, engine.Works},
		"long messages take 8": {longMessagesTake(8 * time.Second), usualTime, engine.Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(time.Minute) // Until the slow server has ended too.
				run := checkNewer(t, context.Background(), test.timeout, (&newerSite{door: test.door}).network(t))
				if run.Newer == nil || run.Newer.Result != test.result || test.result == engine.Unknown && run.Newer.Reason != newerTime || run.Coverage.Checked != 2 {
					t.Fatalf("got %+v, %d checked", run.Newer, run.Coverage.Checked)
				}
			})
		})
	}
}

func longMessagesTake(wait time.Duration) frontDoor {
	return func(_ int, conn net.Conn) net.Conn {
		data := make([]byte, 64<<10)
		count, _ := conn.Read(data)
		if count > 700 {
			time.Sleep(wait)
		}
		return begun{conn, io.MultiReader(bytes.NewReader(data[:count]), conn)}
	}
}

// A good server that lets in only so many visitors is never reported.
func TestNewerBrowsersWithALimitOfVisitors(t *testing.T) {
	for first := 2; first <= 5; first++ {
		for _, wrong := range []func(net.Conn){hangUp, sayNothing} {
			for every := 200 * time.Millisecond; every <= 8*time.Second; every += 200 * time.Millisecond {
				synctest.Test(t, func(t *testing.T) {
					began, used := time.Now(), 0
					var one sync.Mutex
					run := checkNewer(t, context.Background(), usualTime, (&newerSite{door: func(_ int, conn net.Conn) net.Conn {
						one.Lock()
						free := used < first+int(time.Since(began)/every)
						if free {
							used++
						}
						one.Unlock()
						if free {
							return conn
						}
						wrong(conn)
						return nil
					}}).network(t))
					if run.Newer == nil || run.Newer.Result == engine.MayFail {
						t.Errorf("%d visitors, and one more every %s: got %+v", first, every, run.Newer)
					}
				})
			}
		}
	}
}

// Without a connection nobody has seen the long message.
func TestNewerBrowsersWithoutAConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport, dials := (&newerSite{}).network(t), 0
		dial := transport.dial
		transport.dial = func(ctx context.Context, kind, address string) (net.Conn, error) {
			if dials++; dials == 3 {
				return nil, errors.New("no way there")
			}
			return dial(ctx, kind, address)
		}
		if run := checkNewer(t, context.Background(), usualTime, transport); run.Newer.Result != engine.Unknown || run.Newer.Reason != newerStopped || outcomes(run) != "not_connected" {
			t.Fatalf("got %+v", run.Newer)
		}
	})
}

// When a person stops the check, the test says that and nothing about the server.
func TestNewerBrowsersStopped(t *testing.T) {
	for wait := 100 * time.Millisecond; wait < 14*time.Second; wait += 700 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			ctx, stop := context.WithCancelCause(context.Background())
			defer stop(nil)
			defer time.Sleep(time.Minute) // Until the person is gone too.
			began := time.Now()
			go func() {
				time.Sleep(wait)
				stop(engine.ErrStoppedByUser)
			}()
			run := checkNewer(t, ctx, usualTime, (&newerSite{door: func(number int, conn net.Conn) net.Conn {
				if number < 3 {
					return conn
				}
				sayNothing(conn)
				return nil
			}}).network(t))
			if took := time.Since(began); took > wait {
				t.Errorf("stopped after %s, and it took %s", wait, took)
			}
			if run.Newer != nil && (run.Newer.Result != engine.Unknown || wait < 5*time.Second && run.Newer.Reason != engine.ErrStoppedByUser.Error()) {
				t.Errorf("stopped after %s: got %+v", wait, run.Newer)
			}
		})
	}
}

// The same with real connections, where two pieces have to stay two.
func TestNewerBrowsersOnARealNetwork(t *testing.T) {
	for name, test := range map[string]struct {
		door    frontDoor
		result  string
		outcome string
	}{
		"good":       {nil, engine.Works, "answered"},
		"reads once": {readOnce(9999, hangUp), engine.MayFail, "closed"},
		"refuses":    {readOnce(9999, sayAlert), engine.MayFail, "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			site := &newerSite{door: test.door}
			transport := site.network(t)
			cert, roots := fixtureCertificate(t, newerHost)
			go func() {
				for number := 1; ; number++ {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go site.serve(number, conn, cert)
				}
			}()
			transport.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
			}
			transport.roots = roots
			run := checkNewer(t, context.Background(), time.Minute, transport)
			if run.Newer == nil || run.Newer.Result != test.result || run.Newer.Attempts[0].Outcome != endAnswered || run.Newer.Attempts[1].Outcome != test.outcome {
				t.Fatalf("got %+v", run.Newer)
			}
		})
	}
}
