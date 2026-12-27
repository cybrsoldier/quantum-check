// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rawServer gives what comes on its first connection, and lets a test answer.
func rawServer(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				serve(conn)
			}()
		}
	}()
	return listener.Addr().String()
}

func readAsked(conn net.Conn) string {
	var out bytes.Buffer
	for in := bufio.NewReader(conn); !strings.HasSuffix(out.String(), "\r\n\r\n"); {
		line, err := in.ReadString('\n')
		if out.WriteString(line); err != nil {
			break
		}
	}
	return out.String()
}

func dialWay(t *testing.T, link *url.URL) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", link.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn
}

func TestPlainRequestsStayAsTheyAre(t *testing.T) {
	asked := make(chan string, 1)
	place := rawServer(t, func(conn net.Conn) {
		asked <- readAsked(conn)
		io.WriteString(conn, "HTTP/1.1 204 Whatever\r\nx-odd:  value\r\n\r\n")
	})
	for target, want := range map[string]string{
		"/?a=1;b=2&c=3": "/?a=1;b=2&c=3", "/?q=100%&x=1": "/?q=100%&x=1", "/a|b/{c}/100%": "/a|b/{c}/100%", "": "/", "?x=http://y/z": "/?x=http://y/z", "/a//b/../c": "/a//b/../c",
	} {
		p, _, link := way(t, nil)
		conn := dialWay(t, link)
		fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nhost: %s\r\nx-Two:  a \r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: %s\r\nX-two: b\r\n\r\n", place, target, place, credentials(link))
		if got, want := <-asked, "GET "+want+" HTTP/1.1\r\nhost: "+place+"\r\nx-Two:  a \r\nX-two: b\r\n\r\n"; got != want {
			t.Errorf("the server got %q, not %q", got, want)
		}
		if answer, _ := io.ReadAll(conn); string(answer) != "HTTP/1.1 204 Whatever\r\nx-odd:  value\r\n\r\n" {
			t.Errorf("the program got %q", answer)
		}
		conn.Close()
		p.close()
	}
}

func TestManyRequestsOnOneConnection(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "first %s %q", body, r.Trailer.Get("X-Sum"))
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "second") }))
	defer second.Close()
	p, seen, link := way(t, nil)
	client := clientThrough(link, nil)
	for i := range 30 {
		request, _ := http.NewRequest("POST", first.URL, io.MultiReader(strings.NewReader("some "), strings.NewReader("text"))) // Without a length, so in chunks.
		request.Trailer = http.Header{"X-Sum": {"7"}}
		want := `first some text "7"`
		if i >= 20 {
			request, _ = http.NewRequest("GET", second.URL, nil)
			want = "second"
		}
		answer, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(answer.Body)
		answer.Body.Close()
		if string(body) != want {
			t.Fatalf("got %q, not %q", body, want)
		}
	}
	p.close()
	if seen.total != 2 {
		t.Fatalf("counted %d connections, not 2", seen.total)
	}
}

// A server can answer before it has the whole request, and both sides can
// talk at the same time.
func TestBackAndForth(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		in := bufio.NewReader(r.Body)
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			io.WriteString(w, "heard "+line)
			_ = http.NewResponseController(w).Flush()
		}
	}))
	defer target.Close()
	_, _, link := way(t, nil)
	body, talk := io.Pipe()
	go func() { io.WriteString(talk, "one\n") }()
	answer, err := clientThrough(link, nil).Post(target.URL, "text/plain", body)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	in := bufio.NewReader(answer.Body)
	for _, word := range []string{"one", "two", "three"} {
		if word != "one" {
			io.WriteString(talk, word+"\n")
		}
		if line, err := in.ReadString('\n'); line != "heard "+word+"\n" {
			t.Fatalf("got %q, %v", line, err)
		}
	}
	talk.Close()
}

func TestAnswerBeforeTheWholeRequest(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789abcdef"), 256<<10)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.WriteHeader(http.StatusAccepted)
		_ = http.NewResponseController(w).Flush()
		got, err := io.ReadAll(r.Body)
		fmt.Fprint(w, bytes.Equal(got, content), err)
	}))
	defer target.Close()
	_, _, link := way(t, nil)
	for range 4 {
		answer, err := clientThrough(link, nil).Post(target.URL, "text/plain", io.MultiReader(bytes.NewReader(content[:9]), bytes.NewReader(content[9:])))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(answer.Body)
		answer.Body.Close()
		if answer.StatusCode != http.StatusAccepted || string(body) != "true <nil>" {
			t.Fatalf("got %d %q", answer.StatusCode, body)
		}
	}
}

// The server decides if it wants the content. This check says nothing in its place.
func TestServerThatWantsNoContent(t *testing.T) {
	place := rawServer(t, func(conn net.Conn) {
		readAsked(conn)
		io.WriteString(conn, "HTTP/1.1 417 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	_, _, link := way(t, nil)
	conn := dialWay(t, link)
	fmt.Fprintf(conn, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nExpect: 100-continue\r\nContent-Length: 5\r\nProxy-Authorization: %s\r\n\r\n", place, place, credentials(link))
	if answer, _ := io.ReadAll(conn); !bytes.HasPrefix(answer, []byte("HTTP/1.1 417 No\r\n")) {
		t.Fatalf("got %q", answer)
	}
}

// A connection that became something else has to end with the watched program too.
func TestSwitchedConnection(t *testing.T) {
	place := rawServer(t, func(conn net.Conn) {
		readAsked(conn)
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
		buffer := make([]byte, 5)
		for { // It never ends by itself, and does not look at the end of the other side.
			if _, err := io.ReadFull(conn, buffer); err == nil {
				conn.Write(buffer)
			} else if _, err := conn.Write(nil); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	p, _, link := way(t, nil)
	conn := dialWay(t, link)
	fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: echo\r\nProxy-Authorization: %s\r\n\r\n", place, place, credentials(link))
	readAnswer := bufio.NewReader(conn)
	for {
		if line, err := readAnswer.ReadString('\n'); err != nil {
			t.Fatal(err)
		} else if line == "\r\n" {
			break
		}
	}
	for _, word := range []string{"GET /", "\x00\x01\r\n\r"} {
		io.WriteString(conn, word)
		got := make([]byte, 5)
		if _, err := io.ReadFull(readAnswer, got); err != nil || string(got) != word {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	conn.(*net.TCPConn).CloseWrite()
	done := make(chan struct{})
	go func() { p.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the way did not close")
	}
}

func TestPlainServerThatIsNotThere(t *testing.T) {
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	p, seen, link := way(t, nil)
	answer, err := clientThrough(link, nil).Get("http://" + gone.Addr().String())
	if err != nil || answer.StatusCode != http.StatusBadGateway {
		t.Fatalf("got %v, %v", answer, err)
	}
	answer.Body.Close()
	p.close()
	if got := only(t, seen); got.Reason != reasonUnreachable {
		t.Fatalf("got %+v", got)
	}
}

func TestRequestsThatAreNoOrdinaryOnes(t *testing.T) {
	_, seen, link := way(t, nil)
	for ask, want := range map[string]string{
		"GET / HTTP/1.1\r\n": "HTTP/1.1 400", "GET ftp://www.example.com/a HTTP/1.1\r\n": "HTTP/1.1 502", "CONNECT www.example.com HTTP/1.1\r\n": "HTTP/1.1 400", "nonsense\r\n": "",
	} {
		conn := dialWay(t, link)
		fmt.Fprintf(conn, "%sProxy-Authorization: %s\r\n\r\n", ask, credentials(link))
		conn.(*net.TCPConn).CloseWrite()
		if answer, _ := io.ReadAll(conn); !strings.HasPrefix(string(answer), want) || want == "" && len(answer) != 0 {
			t.Errorf("%q: got %q", ask, answer)
		}
	}
	if got := only(t, seen); got.Reason != reasonNotPassed {
		t.Fatalf("got %+v", got)
	}
}

// Some programs send the password only when they are asked for it.
func TestPasswordOnlyWhenAsked(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%d %v", len(body), r.Header["Proxy-Authorization"])
	}))
	defer target.Close()
	_, _, link := way(t, nil)
	conn := dialWay(t, link)
	in, content := bufio.NewReader(conn), strings.Repeat("x", 300<<10)
	for _, password := range []string{"", "Proxy-Authorization: " + credentials(link) + "\r\n"} {
		go fmt.Fprintf(conn, "POST %s/ HTTP/1.1\r\nHost: a\r\n%sContent-Length: %d\r\n\r\n%s", target.URL, password, len(content), content)
		answer, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(answer.Body)
		if password == "" && answer.StatusCode != http.StatusProxyAuthRequired || password != "" && string(body) != "307200 []" {
			t.Fatalf("got %d %q", answer.StatusCode, body)
		}
		time.Sleep(100 * time.Millisecond) // The rest of the first request comes before the second one.
	}
	fmt.Fprintf(conn, "POST %s/ HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n", target.URL)
	if answer, err := http.ReadResponse(in, nil); err != nil || answer.StatusCode != http.StatusProxyAuthRequired || !answer.Close {
		t.Fatalf("got %v, %v", answer, err)
	}
}

func TestServerWithoutTLS(t *testing.T) {
	target := httptest.NewServer(http.NotFoundHandler())
	defer target.Close()
	p, seen, link := way(t, nil)
	if _, err := clientThrough(link, nil).Get("https://" + strings.TrimPrefix(target.URL, "http://")); err == nil {
		t.Fatal("no error")
	}
	p.close()
	if got := only(t, seen); got.Reason != reasonNotTLS || got.OffersNew == nil || !*got.OffersNew {
		t.Fatalf("got %+v", got)
	}
}

// socksServer is a proxy with SOCKS 5 that wants a name and a password.
func socksServer(t *testing.T, name, password string) string {
	return rawServer(t, func(conn net.Conn) {
		in := bufio.NewReader(conn)
		take := func(count int) []byte {
			out := make([]byte, count)
			io.ReadFull(in, out)
			return out
		}
		methods := take(int(take(2)[1]))
		if !bytes.Contains(methods, []byte{2}) {
			conn.Write([]byte{5, 255})
			return
		}
		conn.Write([]byte{5, 2})
		take(1)
		user := string(take(int(take(1)[0])))
		if word := string(take(int(take(1)[0]))); user != name || word != password {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
		host := ""
		switch take(4)[3] {
		case 1:
			host = net.IP(take(4)).String()
		case 3:
			host = string(take(int(take(1)[0])))
		}
		port := binary.BigEndian.Uint16(take(2))
		server, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer server.Close()
		conn.Write([]byte{5, 0, 0, 3, 4, 'h', 'e', 'r', 'e', 0, 9})
		go func() { io.Copy(server, in); server.(*net.TCPConn).CloseWrite() }()
		io.Copy(conn, server)
	})
}

func TestThroughSOCKS(t *testing.T) {
	secure, plainTarget := server(t, nil), httptest.NewServer(http.NotFoundHandler())
	defer plainTarget.Close()
	place := socksServer(t, "someone", "word")
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(secure.URL, "https://"))
	for user, works := range map[*url.Userinfo]bool{url.UserPassword("someone", "word"): true, url.UserPassword("someone", "guess"): false, nil: false} {
		p, seen, link := way(t, http.ProxyURL(&url.URL{Scheme: "socks5", Host: place, User: user}))
		for _, address := range []string{secure.URL, "https://localhost:" + port, plainTarget.URL} {
			answer, err := clientThrough(link, nil).Get(address)
			if err == nil {
				answer.Body.Close()
			}
			if (err == nil && answer.StatusCode != http.StatusBadGateway) != works {
				t.Fatalf("%v, %s: got %v, %v", user, address, answer, err)
			}
		}
		p.close()
		if first := seen.entries[seen.order[0]].connection; (first.Result == engine.Ready) != works {
			t.Fatalf("%v: got %+v", user, first)
		}
	}
}

// Some mail servers speak at once, also through another proxy.
func TestFirstWordsThroughAnotherProxy(t *testing.T) {
	place := rawServer(t, func(conn net.Conn) { // Its answer and the words of the server come together.
		readAsked(conn)
		io.WriteString(conn, "HTTP/1.1 200 Fine\r\n\r\n220 mail.example.com\r\n")
	})
	_, _, link := way(t, http.ProxyURL(&url.URL{Scheme: "http", Host: place}))
	conn := tunnel(t, link, "mail.example.com:465")
	if words, _ := io.ReadAll(conn); string(words) != "220 mail.example.com\r\n" {
		t.Fatalf("got %q", words)
	}
}
