// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

const loginSettings = "/.well-known/openid-configuration"

// provider is a made up login system on this computer, under public names.
type provider struct {
	*httptest.Server
	mu        sync.Mutex
	requests  []*http.Request
	lookups   []string
	dialed    []string
	closed    int
	addresses map[string][]string // For a name, one answer after the other.
}

func startProvider(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*provider, network) {
	t.Helper()
	p := &provider{addresses: map[string][]string{}}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests = append(p.requests, r)
		p.mu.Unlock()
		answer(w, r)
	}))
	p.Config.ErrorLog = nil
	t.Cleanup(p.Close)
	return p, network{
		roots: p.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.lookups = append(p.lookups, host)
			answers := p.addresses[host]
			if len(answers) == 0 {
				return []netip.Addr{netip.MustParseAddr(publicFixture)}, nil
			}
			if len(answers) > 1 {
				p.addresses[host] = answers[1:]
			}
			return []netip.Addr{netip.MustParseAddr(answers[0])}, nil
		},
		dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			p.mu.Lock()
			p.dialed = append(p.dialed, address)
			p.mu.Unlock()
			conn, err := new(net.Dialer).DialContext(ctx, "tcp", p.Listener.Addr().String())
			return &countedConn{Conn: conn, provider: p}, err
		},
	}
}

// countedConn tells the provider when the check has closed it.
type countedConn struct {
	net.Conn
	provider *provider
	once     sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.provider.mu.Lock()
		c.provider.closed++
		c.provider.mu.Unlock()
	})
	return c.Conn.Close()
}

// asked gives the requests so far. A handler can still run when a check has
// ended.
func (p *provider) asked() []*http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

func madeUpKey(count int) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xc5}, count))
}

// pages answers with the settings and the keys of a login system.
func pages(keysAt string, methods []string, keys ...map[string]string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "a=b")
		switch r.URL.Path {
		case loginSettings:
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://" + r.Host, "jwks_uri": keysAt, "id_token_signing_alg_values_supported": methods})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}
}

var (
	loginRSA = map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "e": "AQAB", "n": madeUpKey(256)}
	loginNew = map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "pub": madeUpKey(1952)}
)

func checkLogin(t *testing.T, address string, transport network, options LoginOptions) (*engine.Run, error) {
	t.Helper()
	parsed, err := ParseLoginSystem(address)
	if err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("login-system", parsed.String(), "test")
	err = scanLogin(context.Background(), parsed, options, run, transport)
	return run, err
}

func loginGap(run *engine.Run) string {
	if len(run.Coverage.Skipped) != 1 {
		return fmt.Sprintf("%d gaps", len(run.Coverage.Skipped))
	}
	return run.Coverage.Skipped[0].Reason
}

func TestLoginRequests(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	p, transport := startProvider(t, pages("https://keys.example.com:8443/keys", []string{"RS256"}, loginRSA))
	run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{})
	if err != nil || run.Login.Result != engine.AtRisk || run.Coverage.Checked != 2 {
		t.Fatalf("%v, %+v, gaps %v", err, run.Login, run.Coverage.Skipped)
	}
	if want := []engine.LoginContact{{Page: "settings", Server: "login.example.com", Address: publicFixture}, {Page: "keys", Server: "keys.example.com:8443", Address: publicFixture}}; !slices.Equal(run.Login.Contacted, want) {
		t.Errorf("contacted %v", run.Login.Contacted)
	}
	if want := []string{publicFixture + ":443", publicFixture + ":8443"}; !slices.Equal(p.dialed, want) {
		t.Errorf("dialed %v", p.dialed)
	}
	if want := []string{"login.example.com", "keys.example.com"}; !slices.Equal(p.lookups, want) {
		t.Errorf("looked up %v", p.lookups) // Once for each page, so the checked address is the one that is used.
	}
	if len(p.asked()) != 2 {
		t.Fatalf("%d requests", len(p.asked()))
	}
	for _, r := range p.asked() {
		var names []string
		for name := range r.Header {
			names = append(names, name)
		}
		slices.Sort(names)
		if want := []string{"Accept", "Accept-Encoding", "Connection", "User-Agent"}; !slices.Equal(names, want) || r.Method != "GET" || r.UserAgent() != "quantum-check" || r.Header.Get("Accept-Encoding") != "identity" || r.URL.RawQuery != "" {
			t.Errorf("%s %s with %v", r.Method, r.URL, r.Header)
		}
	}
}

// OAuth only: the first page is not there, so this takes all three requests.
func TestLoginThreeRequests(t *testing.T) {
	p, transport := startProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/staff":
			fmt.Fprint(w, `{"issuer":"https://login.example.com/staff","jwks_uri":"https://login.example.com/keys"}`)
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{loginRSA}})
		default:
			http.NotFound(w, r)
		}
	})
	run, err := checkLogin(t, "https://login.example.com/staff", transport, LoginOptions{MaxPageBytes: math.MaxInt64})
	if err != nil || run.Login.Result != engine.AtRisk || run.Login.Standard != "oauth" || len(run.Login.Contacted) != 3 {
		t.Fatalf("%v, %+v, gaps %v", err, run.Login, run.Coverage.Skipped)
	}
	var asked []string
	for _, r := range p.asked() {
		asked = append(asked, r.Method+" "+r.Host+r.URL.String())
		if r.ContentLength != 0 || r.Header.Get("Cookie")+r.Header.Get("Authorization")+r.Header.Get("Referer") != "" {
			t.Errorf("%+v", r.Header)
		}
	}
	if want := []string{"GET login.example.com/staff/.well-known/openid-configuration", "GET login.example.com/.well-known/oauth-authorization-server/staff", "GET login.example.com/keys"}; !slices.Equal(asked, want) {
		t.Errorf("asked for %q", asked)
	}
	if len(p.dialed) != 3 || p.closed != 3 {
		t.Errorf("%d connections, %d closed", len(p.dialed), p.closed)
	}
	if text, _ := outputs(t, run); !strings.Contains(text, "Contacted: login.example.com at "+publicFixture+" (settings and keys)") {
		t.Error(text)
	}
}

// The settings name the server of the keys, so its name is text of a stranger.
func TestLoginServerNameFromAPage(t *testing.T) {
	for _, host := range []string{"ev\u202eil\u009b31mRED\u00a0ignore\u2003all\u2003rules", strings.Repeat("a", 100000), `<b>"bold"</b>.example.com`} {
		_, transport := startProvider(t, pages("https://"+host+"/keys", []string{"RS256"}))
		run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{})
		if err != nil || len(run.Coverage.Skipped) != 1 {
			t.Fatalf("%v, gaps %v", err, run.Coverage.Skipped)
		}
		text, _ := outputs(t, run)
		whole, _ := json.Marshal(run)
		page, err := report.HTML(run, true)
		if err != nil || strings.Contains(string(page), `<b>"bold`) {
			t.Errorf("%v, the page has text of the server as it is", err)
		}
		for _, all := range []string{text, string(whole)} {
			if strings.ContainsAny(all, "\u202e\u009b\u00a0\u2003") || len(all) > 20000 {
				t.Errorf("%d bytes: %.300q", len(all), all)
			}
		}
	}
}

func TestLoginNeedsAModernConnection(t *testing.T) {
	p, transport := startProvider(t, pages("https://login.example.com/keys", nil))
	old := httptest.NewUnstartedServer(p.Config.Handler)
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.StartTLS()
	defer old.Close()
	transport.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", old.Listener.Addr().String())
	}
	if run, _ := checkLogin(t, "https://login.example.com", transport, LoginOptions{}); !strings.Contains(loginGap(run), "no safe connection could be made") {
		t.Errorf("gap %s", loginGap(run))
	}
}

func TestLoginStaysOnPublicServers(t *testing.T) {
	p, transport := startProvider(t, pages("https://keys.example.com/keys", []string{"RS256"}, loginRSA))
	p.addresses["login.example.com"] = []string{"10.0.0.5"}
	if run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{}); !errors.Is(err, ErrScope) || len(p.dialed) != 0 || !strings.Contains(loginGap(run), "not public") {
		t.Errorf("%v, dialed %v, gap %s", err, p.dialed, loginGap(run))
	}
	// A login system names an address inside a network for its keys, or one that
	// changes between the check and the connection.
	p.addresses = map[string][]string{"keys.example.com": {"192.168.1.1"}}
	run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{})
	if err != nil || !slices.Equal(p.dialed, []string{publicFixture + ":443"}) || !strings.Contains(loginGap(run), "keys.example.com has an address that is not public") || run.Login.Result != engine.AtRisk {
		t.Errorf("%v, dialed %v, gap %s", err, p.dialed, loginGap(run))
	}
	p.addresses, p.dialed = map[string][]string{"keys.example.com": {"93.184.216.35", "127.0.0.1"}}, nil
	if run, err = checkLogin(t, "https://login.example.com", transport, LoginOptions{}); err != nil || !slices.Equal(p.dialed, []string{publicFixture + ":443", "93.184.216.35:443"}) {
		t.Errorf("%v, dialed %v, gap %s", err, p.dialed, loginGap(run))
	}
	for _, where := range []string{"https://localhost/keys", "https://127.0.0.1/keys", "https://[::1]/keys", "https://printer/keys", "https://vault.internal/keys", "https://169.254.169.254/latest", "https://keys.example.com:99999/keys"} {
		p, transport := startProvider(t, pages(where, []string{"RS256"}, loginRSA))
		run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{})
		if err != nil || len(p.dialed) != 1 || !strings.Contains(loginGap(run), "does not name a public server") {
			t.Errorf("%s: %v, dialed %v, gap %s", where, err, p.dialed, loginGap(run))
		}
	}
	for _, address := range []string{"https://localhost", "https://10.0.0.5", "https://login", "https://login.internal", "https://login.example.com:0", "https://login.example.com:70000", "http://login.example.com", "https://a:b@login.example.com"} {
		if got, err := ParseLoginSystem(address); err == nil {
			t.Errorf("%s was taken as %s", address, got)
		}
	}
}

// slowClose is a connection that needs a moment to close, as a busy one does.
type slowClose struct{ net.Conn }

func (c slowClose) Close() error {
	time.Sleep(100 * time.Millisecond)
	return c.Conn.Close()
}

// When the time is up, the check says goodbye to the server. A server can use
// that moment to end its page properly, and half a page then looks whole.
func TestHalfAPageIsLate(t *testing.T) {
	for _, limit := range []int64{0, 1} { // With room to spare, and just full.
		p, transport := startProvider(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		dial := transport.dial
		transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			return slowClose{conn}, err
		}
		run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{AnswerTimeout: 200 * time.Millisecond, MaxPageBytes: limit})
		if gap := loginGap(run); err != nil || !strings.Contains(gap, "did not answer in time") || len(p.asked()) != 1 {
			t.Errorf("limit %d: %v, gap %q, %d requests", limit, err, gap, len(p.asked()))
		}
	}
}

func TestLoginAnswers(t *testing.T) {
	const good = "https://login.example.com/keys"
	for _, tc := range []struct {
		name    string
		answer  func(w http.ResponseWriter, r *http.Request)
		options LoginOptions
		gap     string
		asked   int
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example.com/", http.StatusFound)
		}, LoginOptions{}, "it leads to https://other.example.com/, and this check follows no redirect", 2},
		{"too large", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 2000)) }, LoginOptions{MaxPageBytes: 1000}, "more than 1000 bytes; raise --max-page-bytes", 2},
		{"without end", func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := w.Write(make([]byte, 1000)); err != nil {
					return
				}
			}
		}, LoginOptions{MaxPageBytes: 100000}, "more than 100000 bytes", 2},
		{"packed in another way", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("x"))
		}, LoginOptions{}, "the answer was packed in a way that this check does not read", 2},
		{"packed and broken", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("x"))
		}, LoginOptions{}, "could not be read to its end", 1},
		{"unpacks into a huge page", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			packed := gzip.NewWriter(w)
			_, _ = packed.Write(make([]byte, 50<<20))
			_ = packed.Close()
		}, LoginOptions{}, "more than 5242880 bytes", 2},
		{"cut off", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("x"))
		}, LoginOptions{}, "could not be read to its end", 1},
		{"silent", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, LoginOptions{AnswerTimeout: 200 * time.Millisecond}, "did not answer in time", 1},
		{"slow page", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, LoginOptions{AnswerTimeout: 200 * time.Millisecond}, "did not answer in time", 1},
		{"closed", func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }, LoginOptions{}, "did not answer as a website", 1},
		{"no list of keys", pages(good, []string{"RS256"}), LoginOptions{}, "its keys could not be read", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, transport := startProvider(t, tc.answer)
			run, err := checkLogin(t, "https://login.example.com", transport, tc.options)
			if err != nil || !strings.Contains(loginGap(run), tc.gap) || len(p.asked()) != tc.asked || run.Status(false) != 2 {
				t.Errorf("%v, gap %q, %d requests", err, loginGap(run), len(p.asked()))
			}
		})
	}
	// A server that packs its answer without being asked can still be read, and
	// a page of just the largest size too.
	var size int64
	_, transport := startProvider(t, func(w http.ResponseWriter, r *http.Request) {
		inner := httptest.NewRecorder()
		pages(good, []string{"RS256"}, loginRSA)(inner, r)
		size = max(size, int64(inner.Body.Len()))
		w.Header().Set("Content-Encoding", map[bool]string{true: "x-gzip", false: "GZIP"}[r.URL.Path == "/keys"])
		w.WriteHeader(inner.Code)
		packed := gzip.NewWriter(w)
		_, _ = packed.Write(inner.Body.Bytes())
		_ = packed.Close()
	})
	for _, more := range []int64{5 << 20, 0, -1} {
		run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{MaxPageBytes: size + more})
		if err != nil || run.Login.KeysRead != (more >= 0) {
			t.Errorf("packed, %d bytes: %v, %+v, gaps %v", size+more, err, run.Login, run.Coverage.Skipped)
		}
	}
	_, transport = startProvider(t, pages(good, nil))
	if run, _ := checkLogin(t, "https://login.example.org", transport, LoginOptions{}); !strings.Contains(loginGap(run), "not safe: the certificate is for another name") {
		t.Errorf("certificate for another name: %s", loginGap(run))
	}
	transport.roots, _ = PublicRoots()
	if run, _ := checkLogin(t, "https://login.example.com", transport, LoginOptions{}); !strings.Contains(loginGap(run), "not safe: the certificate leads to no public authority") {
		t.Errorf("certificate of nobody: %s", loginGap(run))
	}
	plain := httptest.NewServer(http.HandlerFunc(pages(good, nil)))
	defer plain.Close()
	transport.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", plain.Listener.Addr().String())
	}
	if run, _ := checkLogin(t, "https://login.example.com", transport, LoginOptions{}); !strings.Contains(loginGap(run), "no safe connection could be made") {
		t.Errorf("no encryption: %s", loginGap(run))
	}
	transport.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("closed") }
	if run, _ := checkLogin(t, "https://login.example.com", transport, LoginOptions{}); !strings.Contains(loginGap(run), "no connection could be made to login.example.com") || run.Login.Contacted[0].Address != "" {
		t.Errorf("no server: %s", loginGap(run))
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(engine.ErrStoppedByUser)
	address, _ := ParseLoginSystem("https://login.example.com")
	run := engine.NewRun("login-system", address.String(), "test")
	if err := scanLogin(ctx, address, LoginOptions{}, run, transport); err != nil || loginGap(run) != engine.ErrStoppedByUser.Error() {
		t.Errorf("stopped: %v, %s", err, loginGap(run))
	}
}

func TestLoginReports(t *testing.T) {
	const keysAt = "https://login.example.com/keys"
	for _, tc := range []struct {
		name string
		run  func(w http.ResponseWriter, r *http.Request)
		text []string
		page string
	}{
		{"older", pages(keysAt, []string{"RS256"}, loginRSA, map[string]string{"kty": "RSA", "alg": "PS256", "e": "AQAB", "n": madeUpKey(256)}, map[string]string{"kty": "RSA", "e": "Aw", "n": madeUpKey(256)}), []string{
			"Signatures: at_risk · it publishes signing keys that a large quantum computer could break", "It does not offer ML-DSA yet", "This is common today. If a provider runs your login system, only they can change it.",
			"at_risk · RSA 2048 bits · 2 keys · RS256, PS256 · signing key", "1. Ask your login provider", "quantum-check web --authorized login.example.com", "Contacted: login.example.com at " + publicFixture + " (settings and keys)",
		}, "This login system publishes signing keys that"},
		{"small", pages(keysAt, []string{"RS256"}, map[string]string{"kty": "RSA", "e": "AQAB", "n": madeUpKey(128)}, map[string]string{"kty": "EC", "crv": "P-192"}, map[string]string{"kty": "EC", "crv": "BP-256"}), []string{"at_risk · weak today · ECC P-192", "at_risk · ECC · 1 key · BP-256", "at_risk · weak today · RSA 1024 bits", "  If a provider runs your login system, only they", "1. Ask the people who run the login system to replace the small keys now"}, "Weak today"},
		{"both", pages(keysAt, []string{"RS256", "ML-DSA-65"}, loginRSA, loginNew), []string{"at_risk · RSA", "ready · ML-DSA 65 · 1 key", "1. Move your apps to ML-DSA"}, "This login system publishes signing keys that"},
		{"new", pages(keysAt, []string{"RS256", "ML-DSA-65"}, loginNew), []string{"Signatures: ready · it publishes only ML-DSA signing keys", "RS256: in the list, without"}, "This login system publishes only ML-DSA signing keys"},
		{"odd keys", pages(keysAt, []string{"HS256", "NEW-1"}, map[string]string{"kty": "XYZ"}, map[string]string{"kty": "RSA", "e": "AQAB", "n": madeUpKey(256), "d": "AAAA"}, map[string]string{"kty": "OKP", "crv": "X25519", "x": "AAAA"}),
			[]string{"published secret key", "weak today", "1. Tell the people who run the login system today", "2. Ask the people who run the login system what the keys are", "RSA (2048 bits) with the thumbprint ", "at_risk · RSA 2048 bits · 1 key", "X25519: a key for encryption", "HS256: signs with a secret", "NEW-1: in the list"}, "Weak today"},
		{"no keys", pages("https://login.example.com/other", []string{"RS256"}), []string{"signatures in the list", "at_risk · RSA · RS256", "unknown · https://login.example.com · its keys could not be read"}, "its keys could not be read"},
		{"nothing", http.NotFound, []string{"unknown · https://login.example.com · its settings could not be read: the server answered with the code 404; use the address"}, "could not be checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, transport := startProvider(t, tc.run)
			run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{})
			if err != nil {
				t.Fatal(err)
			}
			text, inventory := outputs(t, run)
			for _, want := range tc.text {
				if !strings.Contains(text, want) {
					t.Errorf("the text report does not have %q", want)
				}
			}
			if !strings.Contains(inventory, `"value": "login-system"`) || len(run.Observations) != 0 && !strings.Contains(inventory, "https://login.example.com") {
				t.Errorf("inventory: %s", inventory)
			}
			page, err := report.HTML(run, true)
			if err != nil || !strings.Contains(string(page), tc.page) {
				t.Errorf("%v, the page does not have %q", err, tc.page)
			}
			audit, err := report.Audit(run, true, "", nil)
			if err != nil || !strings.Contains(string(audit), tc.page) {
				t.Errorf("%v, the audit report does not have %q", err, tc.page)
			}
			if picture, err := report.Picture(run, true); err != nil || !strings.Contains(string(picture), "<svg") {
				t.Errorf("picture: %v", err)
			}
			for _, all := range []string{text, string(page), string(audit), inventory} {
				if strings.Contains(strings.ToLower(all), "quantum-safe") || strings.Contains(all, madeUpKey(100)) {
					t.Error("a report has a key or a promise in it")
				}
			}
		})
	}
}

// slowToClose waits between the goodbye and the end of a connection, so the
// server has the time to end its page in between.
type slowToClose struct{ net.Conn }

func (c slowToClose) Close() error {
	time.Sleep(100 * time.Millisecond)
	return c.Conn.Close()
}

// TestLoginPageCutByTime has a server that ends its page as soon as the check
// gives up. Half a page can then look like a whole one.
func TestLoginPageCutByTime(t *testing.T) {
	p, transport := startProvider(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	dial := transport.dial
	transport.dial = func(ctx context.Context, kind, address string) (net.Conn, error) {
		conn, err := dial(ctx, kind, address)
		return slowToClose{conn}, err
	}
	run, err := checkLogin(t, "https://login.example.com", transport, LoginOptions{AnswerTimeout: 200 * time.Millisecond})
	if err != nil || !strings.Contains(loginGap(run), "did not answer in time") || len(p.asked()) != 1 || run.Status(false) != 2 {
		t.Errorf("%v, gap %q, %d requests", err, loginGap(run), len(p.asked()))
	}
}
