// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The test program is also the program that the tests watch.
func TestMain(m *testing.M) {
	switch os.Getenv("QUANTUM_CHECK_TEST_PROGRAM") {
	case "":
		os.Exit(m.Run())
	case "visit":
		way, err := url.Parse(os.Getenv("HTTPS_PROXY"))
		if err != nil || way.Host == "" || os.Getenv("NO_PROXY") != "" || os.Getenv("NODE_USE_ENV_PROXY") != "1" {
			os.Exit(9)
		}
		for _, address := range os.Args[1:] {
			answer, err := clientThrough(way, nil).Get(address)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(8)
			}
			fmt.Println(answer.StatusCode)
			answer.Body.Close()
		}
		code, _ := strconv.Atoi(os.Getenv("QUANTUM_CHECK_TEST_CODE"))
		os.Exit(code)
	case "wait":
		time.Sleep(time.Minute)
	case "offer": // For Ask: the port, and what to do.
		address, how := "127.0.0.1:"+os.Args[1], os.Args[2]
		if how == "first silent" {
			if empty, err := net.Dial("tcp", address); err == nil {
				empty.Close()
			}
		}
		config := &tls.Config{InsecureSkipVerify: true}
		if how == "old" {
			config.CurvePreferences = classical
		}
		if conn, err := tls.Dial("tcp", address, config); err == nil && how != "stays" {
			conn.Close()
		}
		if how == "leaves another" {
			self, _ := os.Executable()
			other := exec.Command(self)
			other.Env = append(os.Environ(), "QUANTUM_CHECK_TEST_PROGRAM=wait")
			if other.Start() == nil {
				_ = os.WriteFile(os.Args[3], []byte(strconv.Itoa(other.Process.Pid)), 0o600)
			}
		}
		if how == "stays" {
			time.Sleep(time.Minute)
		}
		os.Exit(7)
	}
}

var classical = []tls.CurveID{tls.X25519, tls.CurveP256}

func clientThrough(way *url.URL, change func(*tls.Config)) *http.Client {
	config := &tls.Config{InsecureSkipVerify: true} // The servers of the tests have certificates that nobody knows.
	if change != nil {
		change(config)
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(way), TLSClientConfig: config},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func server(t *testing.T, change func(*tls.Config)) *httptest.Server {
	t.Helper()
	out := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "hello %s %s %d", r.Host, r.Header.Get("X-Example"), len(body))
	}))
	out.TLS = &tls.Config{}
	if change != nil {
		change(out.TLS)
	}
	out.Config.ErrorLog = nil
	out.StartTLS()
	t.Cleanup(out.Close)
	return out
}

func way(t *testing.T, next func(*http.Request) (*url.URL, error)) (*pass, *record, *url.URL) {
	t.Helper()
	if next == nil {
		next = func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	seen := &record{}
	p, err := newPass(seen, 5*time.Second, next)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	link, err := url.Parse(p.link())
	if err != nil {
		t.Fatal(err)
	}
	return p, seen, link
}

func only(t *testing.T, seen *record) engine.WatchedConnection {
	t.Helper()
	seen.lock.Lock()
	defer seen.lock.Unlock()
	if len(seen.order) != 1 {
		t.Fatalf("saw %d kinds of connections, not one: %q", len(seen.order), seen.order)
	}
	return seen.entries[seen.order[0]].connection
}

func TestWhoHasToChange(t *testing.T) {
	oldGroups := func(c *tls.Config) { c.CurvePreferences = classical }
	oldVersion := func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	oldBoth := func(c *tls.Config) { oldGroups(c); oldVersion(c) }
	for name, test := range map[string]struct {
		program, server               func(*tls.Config)
		result, change, group, reason string
	}{
		"both new":                     {nil, nil, engine.Ready, "", "X25519MLKEM768", reasonReady},
		"old server":                   {nil, oldGroups, engine.AtRisk, engine.ChangeServer, "X25519", reasonServer},
		"old program":                  {oldGroups, nil, engine.AtRisk, engine.ChangeProgram, "X25519", reasonProgram},
		"server asks to begin again":   {func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP384} }, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }, engine.AtRisk, engine.ChangeProgram, "P-384", reasonProgram},
		"server with TLS 1.2":          {nil, oldVersion, engine.AtRisk, engine.ChangeServer, "", reasonOldServer},
		"program with TLS 1.2":         {oldVersion, nil, engine.AtRisk, engine.ChangeProgram, "", reasonOldProgram},
		"old groups, server with 1.2":  {oldGroups, oldVersion, engine.AtRisk, engine.ChangeBoth, "", reasonBoth},
		"program old in both, new one": {oldBoth, nil, engine.AtRisk, engine.ChangeProgram, "", reasonOldProgram},
	} {
		t.Run(name, func(t *testing.T) {
			target := server(t, test.server)
			p, seen, link := way(t, nil)
			answer, err := clientThrough(link, test.program).Post(target.URL, "text/plain", strings.NewReader("some text"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(answer.Body)
			answer.Body.Close()
			if !strings.HasSuffix(string(body), " 9") {
				t.Fatalf("the answer came changed: %q", body)
			}
			p.close()
			got := only(t, seen)
			if got.Result != test.result || got.Change != test.change || got.Group != test.group || got.Reason != test.reason {
				t.Fatalf("got %+v", got)
			}
			if got.Server != strings.TrimPrefix(target.URL, "https://") || got.HelloSize < 100 || len(got.Offered) == 0 {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestPlainRequestsArePassedOn(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(name, "Proxy") || strings.HasPrefix(name, "X-Forwarded") {
				t.Errorf("the server got the header %s", name)
			}
		}
		fmt.Fprintf(w, "%s %s", r.Host, r.URL)
	}))
	defer target.Close()
	p, seen, link := way(t, nil)
	answer, err := clientThrough(link, nil).Get(target.URL + "/a%2Fb?c=d")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(answer.Body)
	answer.Body.Close()
	host := strings.TrimPrefix(target.URL, "http://")
	if string(body) != host+" /a%2Fb?c=d" {
		t.Fatalf("the request came changed: %q", body)
	}
	p.close()
	// It never leaves this computer, so it is listed and no finding.
	run := engine.NewRun(Mode, "example", "test")
	seen.result(run, &engine.WatchObservation{})
	if got := only(t, seen); got.Reason != reasonPlainHere || len(run.Observations) != 0 || len(run.Coverage.Skipped) != 0 {
		t.Fatalf("got %+v and %+v", got, run)
	}
	if got := plain("www.example.com:80"); got.connection.Result != engine.AtRisk || got.algorithm != engine.NoEncryption {
		t.Fatalf("got %+v", got)
	}
}

// Some programs ask for a way to the server also when nothing is encrypted.
func TestPlainRequestInATunnel(t *testing.T) {
	target := httptest.NewServer(http.NotFoundHandler())
	defer target.Close()
	p, seen, link := way(t, nil)
	conn := tunnel(t, link, strings.TrimPrefix(target.URL, "http://"))
	fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
	if answer, _ := io.ReadAll(conn); !bytes.HasPrefix(answer, []byte("HTTP/1.1 404")) {
		t.Fatalf("got %q", answer)
	}
	p.close()
	if got := only(t, seen); got.Reason != reasonPlainHere {
		t.Fatalf("got %+v", got)
	}
}

func tunnel(t *testing.T, link *url.URL, target string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", link.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	open, err := askConnect(conn, link, target)
	if err != nil {
		t.Fatal(err)
	}
	return open
}

func TestOtherProtocols(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(conn, "220 mail.example.com\r\n")
			conn.Close()
		}
	}()
	p, seen, link := way(t, nil)
	conn := tunnel(t, link, listener.Addr().String())
	if greeting, _ := io.ReadAll(conn); string(greeting) != "220 mail.example.com\r\n" {
		t.Fatalf("got %q", greeting)
	}
	conn.Close()
	p.close()
	if got := only(t, seen); got.Reason != reasonNoTLS || got.Result != engine.Unknown {
		t.Fatalf("got %+v", got)
	}
}

func TestOnlyTheProgramGetsThrough(t *testing.T) {
	target := server(t, nil)
	p, seen, link := way(t, nil)
	for _, user := range []*url.Userinfo{nil, url.UserPassword(passUser, "guess")} {
		other := *link
		other.User = user
		if _, err := clientThrough(&other, nil).Get(target.URL); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Fatalf("got %v", err)
		}
		answer, err := clientThrough(&other, nil).Get("http://www.example.com/")
		if err != nil || answer.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("got %v, %v", answer, err)
		}
		answer.Body.Close()
	}
	if len(seen.order) != 0 {
		t.Fatalf("saw %q", seen.order)
	}
	if host, _, _ := net.SplitHostPort(p.listener.Addr().String()); host != "127.0.0.1" {
		t.Fatalf("the way is open at %s", host)
	}
}

func TestServerThatCannotBeReached(t *testing.T) {
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	p, seen, link := way(t, nil)
	if _, err := clientThrough(link, nil).Get("https://" + gone.Addr().String()); err == nil {
		t.Fatal("no error")
	}
	p.close()
	if got := only(t, seen); got.Reason != reasonUnreachable {
		t.Fatalf("got %+v", got)
	}
}

// A company can have a proxy of its own. Then everything has to go through it.
func TestThroughAnotherProxy(t *testing.T) {
	target := server(t, nil)
	plainTarget := httptest.NewServer(http.NotFoundHandler())
	defer plainTarget.Close()
	_, company, companyLink := way(t, nil)
	p, seen, link := way(t, http.ProxyURL(companyLink))
	for _, address := range []string{target.URL, plainTarget.URL} {
		answer, err := clientThrough(link, nil).Get(address)
		if err != nil {
			t.Fatal(err)
		}
		answer.Body.Close()
	}
	p.close()
	if company.total != 2 || seen.total != 2 {
		t.Fatalf("the proxy saw %d connections, and we saw %d", company.total, seen.total)
	}
}

func helper(kind string, arguments ...string) Program {
	name, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return Program{Command: append([]string{name}, arguments...), Environment: append(os.Environ(), "QUANTUM_CHECK_TEST_PROGRAM="+kind, "https_proxy=http://127.0.0.1:1", "NO_PROXY=*"),
		ConnectTimeout: 5 * time.Second, StopTimeout: 10 * time.Second, Output: io.Discard, Errors: io.Discard}
}

func TestStart(t *testing.T) {
	first, second := server(t, nil), server(t, func(c *tls.Config) { c.CurvePreferences = classical })
	run, printed := engine.NewRun(Mode, "example", "test"), &bytes.Buffer{}
	program := helper("visit", first.URL, first.URL, second.URL)
	program.Output, program.Environment = printed, append(program.Environment, "QUANTUM_CHECK_TEST_CODE=3")
	if err := Start(context.Background(), program, run); err != nil {
		t.Fatal(err)
	}
	if printed.String() != "200\n200\n200\n" {
		t.Fatalf("the program printed %q", printed)
	}
	if run.Watch.ExitCode == nil || *run.Watch.ExitCode != 3 || run.Watch.Stopped {
		t.Fatalf("got %+v", run.Watch)
	}
	if len(run.Watch.Connections) != 2 || run.Watch.Connections[0].Count != 2 || len(run.Observations) != 2 || run.Coverage.Checked != 2 || run.Coverage.Visited != 3 {
		t.Fatalf("got %+v and %+v", run.Watch, run.Coverage)
	}
	if !run.AtRisk() || run.Status(false) != 0 || run.Observations[1].ReplaceWith == "" {
		t.Fatalf("got %+v", run.Observations)
	}
}

func TestProgramWithoutConnections(t *testing.T) {
	run := engine.NewRun(Mode, "example", "test")
	if err := Start(context.Background(), helper("visit"), run); err != nil {
		t.Fatal(err)
	}
	if run.Status(false) != 2 || !strings.Contains(run.Coverage.Skipped[0].Reason, "no connection was seen") {
		t.Fatalf("got %+v", run.Coverage)
	}
}

func TestNothingSeen(t *testing.T) {
	if got := nothingSeen("node"); !strings.Contains(got, "Node.js follows them from versions 22.21 and 24.5 on") {
		t.Errorf("got %q", got)
	}
	if got := nothingSeen("curl"); strings.Contains(got, "Node.js") {
		t.Errorf("got %q", got)
	}
}

func TestStop(t *testing.T) {
	for name, stop := range map[string]func(*Program) context.Context{
		"after a time": func(p *Program) context.Context { p.For = 300 * time.Millisecond; return context.Background() },
		"by the user": func(p *Program) context.Context {
			p.StopTimeout = 300 * time.Millisecond // Here no terminal tells the program.
			ctx, cancel := context.WithCancelCause(context.Background())
			time.AfterFunc(300*time.Millisecond, func() { cancel(engine.ErrStoppedByUser) })
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			run, program := engine.NewRun(Mode, "example", "test"), helper("wait")
			ctx := stop(&program)
			began := time.Now()
			if err := Start(ctx, program, run); err != nil {
				t.Fatal(err)
			}
			if !run.Watch.Stopped || run.Watch.ExitCode != nil || time.Since(began) > 30*time.Second {
				t.Fatalf("got %+v after %v", run.Watch, time.Since(began))
			}
		})
	}
}

func TestProgramThatIsNotThere(t *testing.T) {
	program := helper("visit")
	program.Command = []string{"quantum-check-no-such-program"}
	if err := Start(context.Background(), program, engine.NewRun(Mode, "example", "test")); err != ErrStart {
		t.Fatalf("got %v", err)
	}
}

// Nobody has to go without the check because of a proxy that it does not know.
func TestProxyOfAnotherKind(t *testing.T) {
	target, run := server(t, nil), engine.NewRun(Mode, "example", "test")
	program := helper("visit", target.URL)
	program.Proxy = http.ProxyURL(&url.URL{Scheme: "socks4", Host: "127.0.0.1:1"})
	if err := Start(context.Background(), program, run); err != nil {
		t.Fatal(err)
	}
	if run.Observations[0].Result != engine.Ready || !slices.Contains(run.Limitations, noteOtherProxy) {
		t.Fatalf("got %+v", run)
	}
}

// A connection that was cut off says nothing new beside a whole one.
func TestGaps(t *testing.T) {
	seen := record{}
	good := judge("www.example.com", offer{versions: []uint16{tls.VersionTLS13}, groups: []uint16{uint16(tls.X25519MLKEM768)}}, 1500, choice{version: tls.VersionTLS13, group: uint16(tls.X25519MLKEM768)})
	seen.add(unknown("www.example.com", protocolTLS, reasonNoAnswer))
	seen.add(good)
	seen.add(unknown("api.example.com", protocolTLS, reasonNoAnswer))
	run := engine.NewRun(Mode, "example", "test")
	seen.result(run, &engine.WatchObservation{})
	if len(run.Coverage.Skipped) != 1 || run.Coverage.Skipped[0].Locator != "api.example.com" || run.Coverage.Checked != 1 || run.Coverage.Selected != 2 {
		t.Fatalf("got %+v", run.Coverage)
	}
}

func visit(t *testing.T, talk func(address string)) *engine.Run {
	t.Helper()
	run := engine.NewRun(Mode, "example", "test")
	ctx, cancel := context.WithCancel(context.Background())
	settings := Visitors{Patience: 5 * time.Second, Open: func(addresses []string) {
		go func() { talk(addresses[0]); cancel() }()
	}}
	if err := Listen(ctx, settings, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func TestVisitors(t *testing.T) {
	var pages []string
	run := visit(t, func(address string) {
		for _, change := range []func(*tls.Config){nil, func(c *tls.Config) { c.CurvePreferences = classical }} {
			answer, err := clientThrough(nil, change).Get("https://" + address)
			if err != nil {
				t.Error(err)
				return
			}
			body, _ := io.ReadAll(answer.Body)
			answer.Body.Close()
			pages = append(pages, string(body))
		}
		answer, err := clientThrough(nil, nil).Get("http://" + address)
		if err != nil || answer.Header.Get("Location") != "https://"+address+"/" {
			t.Errorf("got %v, %v", answer, err)
		}
		if conn, err := net.Dial("tcp", address); err == nil { // Only looks if the port is open.
			conn.Close()
		}
	})
	if len(pages) != 2 || !strings.Contains(pages[0], "offers the new") || !strings.Contains(pages[1], "does not offer") {
		t.Fatalf("got %q", pages)
	}
	if got := run.Watch.Connections; len(got) != 2 || got[0].Result != engine.Ready || got[1].Result != engine.AtRisk || got[0].Visitor != "TLS program at this computer" {
		t.Fatalf("got %+v", got)
	}
	if !slices.Contains(run.Limitations, noteSameOffer) {
		t.Errorf("got %q", run.Limitations)
	}
	if run.Observations[0].Algorithm != "X25519MLKEM768" || run.Observations[1].Algorithm != "X25519" {
		t.Fatalf("got %+v", run.Observations)
	}
}

func TestNoVisitors(t *testing.T) {
	if run := visit(t, func(string) {}); run.Status(false) != 2 {
		t.Fatalf("got %+v", run.Coverage)
	}
}

// kexInit is the first message of an SSH program with these key exchanges.
func kexInit(names string) []byte {
	message := append([]byte{20}, make([]byte, 16)...)
	for i := range 10 {
		list := "none"
		if i == 0 {
			list = names
		}
		message = binary.BigEndian.AppendUint32(message, uint32(len(list)))
		message = append(message, list...)
	}
	message = append(message, 0, 0, 0, 0, 0)
	padding := 8 - (len(message)+5)%8 + 8
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(message)+padding))
	return append(append(append(packet, byte(padding)), message...), make([]byte, padding)...)
}

func TestSSHVisitors(t *testing.T) {
	for names, want := range map[string]string{
		"mlkem768x25519-sha256,curve25519-sha256,ext-info-c":           reasonVisitorNew,
		"sntrup761x25519-sha512,curve25519-sha256":                     reasonVisitorNew,
		"ecdh-sha2-nistp256,mlkem768x25519-sha256":                     reasonVisitorLate,
		"curve25519-sha256,ecdh-sha2-nistp256":                         reasonVisitorOld,
		"something-new@example.com,kex-strict-c-v00@openssh.com":       reasonVisitorOdd,
		"sntrup4591761x25519-sha512@tinyssh.org,mlkem768x25519-sha256": reasonVisitorNew,
		"sntrup4591761x25519-sha512@tinyssh.org,curve25519-sha256":     reasonVisitorOld,
		"sntrup4591761x25519-sha512@tinyssh.org":                       reasonVisitorOdd,
	} {
		run := visit(t, func(address string) {
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.Write(append([]byte("SSH-2.0-Example_1.0\r\n"), kexInit(names)...))
			io.Copy(io.Discard, conn)
		})
		if got := run.Watch.Connections; len(got) != 1 || got[0].Reason != want || got[0].Visitor != "SSH program at this computer, SSH-2.0-Example_1.0" {
			t.Fatalf("%s: got %+v", names, got)
		}
	}
}

func TestAddresses(t *testing.T) {
	d, err := openDoor(context.Background(), &record{}, Visitors{Network: true, Patience: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	list := d.addresses(true)
	if len(list) == 0 || !strings.HasPrefix(list[len(list)-1], "127.0.0.1:") || slices.Contains(list[:len(list)-1], list[len(list)-1]) {
		t.Fatalf("got %q", list)
	}
}
