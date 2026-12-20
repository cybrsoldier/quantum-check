// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

const publicFixture = "93.184.216.34"

// fakeServer answers each connection on this computer with serve, and gives a
// network that reaches it under a public address.
func fakeServer(t *testing.T, port int, serve func(net.Conn)) network {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			serve(conn)
			conn.Close()
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(publicFixture)}, nil
		},
		mail: func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.com."}}, nil },
		dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			if want := net.JoinHostPort(publicFixture, fmt.Sprint(port)); address != want {
				t.Errorf("dialed %s, expected %s", address, want)
			}
			return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		},
	}
}

func sshPacket(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	out = append(out, byte(padding))
	return append(append(out, payload...), make([]byte, padding)...)
}

func kexInit(exchanges, keys, ciphers, macs string) []byte {
	out := append([]byte{sshKexInit}, make([]byte, 16)...)
	for _, list := range []string{exchanges, keys, ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(list)))
		out = append(out, list...)
	}
	return append(out, 0, 0, 0, 0, 0)
}

func checkSSH(t *testing.T, transport network, answer time.Duration) *engine.Run {
	t.Helper()
	run := engine.NewRun("ssh", "ssh.example.com", "test")
	if err := scanSSH(context.Background(), run.Target, SSHOptions{AnswerTimeout: answer}, run, transport); err != nil {
		t.Fatal(err)
	}
	return run
}

func outputs(t *testing.T, run *engine.Run) (text, inventory string) {
	t.Helper()
	run.MarkExpiry(30)
	var out bytes.Buffer
	if err := report.Write(&out, run, "text"); err != nil {
		t.Fatal(err)
	}
	data, err := cbom.Build(run) // It also checks the file against the schema of CycloneDX 1.7.
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), string(data)
}

func TestSSHOffer(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		exchanges, keys, ciphers, macs string
		result                         string
		status                         int
		want                           []string // result algorithm parameter bits names
	}{
		{"new server", "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ext-info-s,kex-strict-s-v00@openssh.com",
			"rsa-sha2-512,rsa-sha2-256,ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256", engine.Ready, 1, []string{
				"ready ML-KEM 768 0 mlkem768x25519-sha256", "ready NTRU Prime  0 sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
				"at_risk X25519  0 curve25519-sha256,curve25519-sha256@libssh.org", "at_risk ECC P-256 256 ecdh-sha2-nistp256",
				"at_risk RSA  0 rsa-sha2-512,rsa-sha2-256", "at_risk Ed25519  0 ssh-ed25519"}},
		{"old server", "diffie-hellman-group1-sha1,diffie-hellman-group14-sha256", "ssh-rsa,ssh-dss,ecdsa-sha2-nistp384", "3des-cbc,arcfour128,none", "hmac-sha1,hmac-md5", engine.AtRisk, 1, []string{
			"at_risk DH  1024 diffie-hellman-group1-sha1", "at_risk SHA-1  0 diffie-hellman-group1-sha1", "at_risk DH  2048 diffie-hellman-group14-sha256",
			"at_risk RSA  0 ssh-rsa", "at_risk SHA-1  0 ssh-rsa,ssh-dss", "at_risk DSA  0 ssh-dss", "at_risk ECC P-384 0 ecdsa-sha2-nistp384",
			"at_risk 3DES  0 3des-cbc", "at_risk RC4  0 arcfour128", "at_risk no encryption  0 none", "at_risk HMAC-SHA-1  0 hmac-sha1", "at_risk MD5  0 hmac-md5"}},
		{"unknown names", "made-up@example.com", "own-key", "", "", engine.Unknown, 2, []string{"unknown   0 made-up@example.com", "unknown   0 own-key"}},
		{"draft", "x25519-kyber-512r3-sha256-d00@amazon.com", "mldsa44-ed25519@openssh.com", "", "", engine.Unknown, 2,
			[]string{"unknown Kyber  0 x25519-kyber-512r3-sha256-d00@amazon.com", "ready ML-DSA 44 0 mldsa44-ed25519@openssh.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := checkSSH(t, fakeServer(t, 22, func(conn net.Conn) {
				fmt.Fprint(conn, "Welcome\r\nSSH-2.0-Fixture_1.0 test\r\n")
				conn.Write(sshPacket([]byte{sshIgnore, 0, 0, 0, 0}))
				conn.Write(sshPacket(kexInit(tc.exchanges, tc.keys, tc.ciphers, tc.macs)))
				if sent, _ := io.ReadAll(conn); string(sent) != "SSH-2.0-QuantumCheck\r\n" {
					t.Errorf("the check sent %q", sent)
				}
			}), 0)
			if run.SSH == nil || run.SSH.Result != tc.result || run.Coverage.Checked != 1 || run.Status(true) != tc.status {
				t.Fatalf("ssh=%+v coverage=%+v status=%d", run.SSH, run.Coverage, run.Status(true))
			}
			var got []string
			for _, item := range run.Observations {
				got = append(got, fmt.Sprintf("%s %s %s %d %s", item.Result, item.Algorithm, item.Parameter, item.Bits, strings.Join(item.OfferedNames, ",")))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q", got)
			}
			text, inventory := outputs(t, run)
			if !strings.Contains(text, "SSH server: ssh.example.com:22 · SSH-2.0-Fixture_1.0 test") || !strings.Contains(text, "Offered is not used") ||
				strings.Contains(text, "Official questions") || strings.Contains(text, "X25519MLKEM768") {
				t.Error(text)
			}
			if !strings.Contains(inventory, `"type": "ssh"`) {
				t.Error(inventory)
			}
		})
	}
}

func TestHostileSSHServer(t *testing.T) {
	version := "SSH-2.0-x\r\n"
	list := kexInit("curve25519-sha256", "ssh-ed25519", "", "")
	long := bytes.Clone(list)
	binary.BigEndian.PutUint32(long[17:], 1<<31)
	for name, sent := range map[string]string{
		"another service":      "HTTP/1.1 400 Bad Request\r\n\r\n",
		"nothing":              "",
		"endless line":         strings.Repeat("a", 1<<20),
		"endless greeting":     strings.Repeat("hello\r\n", 10000),
		"old protocol":         "SSH-1.5-x\r\n",
		"control characters":   "SSH-2.0-\x1b[2J\r\n",
		"no list":              version,
		"huge packet":          version + "\xff\xff\xff\xff\x04",
		"tiny packet":          version + "\x00\x00\x00\x01\x04",
		"padding too long":     version + "\x00\x00\x00\x0c\xff" + strings.Repeat("\x00", 32),
		"cut packet":           version + string(sshPacket(list)[:40]),
		"list beyond the end":  version + string(sshPacket(long)),
		"no methods":           version + string(sshPacket(kexInit("", "", "", ""))),
		"empty name":           version + string(sshPacket(kexInit("a,,b", "", "", ""))),
		"line end in a name":   version + string(sshPacket(kexInit("a\r\nb", "", "", ""))),
		"name too long":        version + string(sshPacket(kexInit(strings.Repeat("a", 65), "", "", ""))),
		"more after the lists": version + string(sshPacket(append(bytes.Clone(list), 1))),
		"another message":      version + string(sshPacket([]byte{1, 0, 0, 0, 2})),
		"only early messages":  version + strings.Repeat(string(sshPacket([]byte{sshDebug, 0})), 1000),
	} {
		t.Run(name, func(t *testing.T) {
			run := checkSSH(t, fakeServer(t, 22, func(conn net.Conn) { io.WriteString(conn, sent) }), 0)
			if run.SSH != nil || len(run.Observations) != 0 || len(run.Coverage.Skipped) != 1 || run.Status(false) != 2 {
				t.Fatalf("%+v %+v", run.SSH, run.Coverage)
			}
			if text, _ := outputs(t, run); strings.Contains(text, "\x1b") {
				t.Errorf("%q", text)
			}
		})
	}
	t.Run("silent", func(t *testing.T) {
		started := time.Now()
		run := checkSSH(t, fakeServer(t, 22, func(conn net.Conn) { io.Copy(io.Discard, conn) }), 50*time.Millisecond)
		if time.Since(started) > 2*time.Second || len(run.Coverage.Skipped) != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, "in time") {
			t.Fatalf("%v %+v", time.Since(started), run.Coverage)
		}
	})
}

func FuzzSSHOffer(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n" + string(sshPacket(kexInit("curve25519-sha256", "ssh-ed25519", "none", "none")))))
	f.Fuzz(func(t *testing.T, data []byte) {
		software, offer, err := readSSHOffer(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(data), io.Discard})
		if err == nil && (software == "" || len(offer.exchanges) == 0 && !bytes.Contains(data, []byte("ext-info-")) && !bytes.Contains(data, []byte("kex-strict-"))) {
			t.Fatalf("%q %+v", software, offer)
		}
	})
}

func TestServerScope(t *testing.T) {
	for _, raw := range []string{"https://example.com", "example.com:22", "root@example.com", "10.0.0.1", "localhost", "db.internal", "example.com/x", ""} {
		if _, err := ParseHost(raw); err == nil {
			t.Errorf("%q passed", raw)
		}
	}
	private := network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(publicFixture), netip.MustParseAddr("10.0.0.1")}, nil
		},
		mail: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.example.com."}, {Host: "10.0.0.1."}, {Host: "mail.internal."}}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("a connection was made")
			return nil, net.ErrClosed
		},
	}
	run := engine.NewRun("ssh", "ssh.example.com", "test")
	if err := scanSSH(context.Background(), run.Target, SSHOptions{}, run, private); !errors.Is(err, ErrScope) {
		t.Error(err)
	}
	run = engine.NewRun("mail", "example.com", "test")
	if err := scanMail(context.Background(), run.Target, MailOptions{}, run, private); err != nil || len(run.Coverage.Skipped) != 3 || run.Status(false) != 2 {
		t.Errorf("%v %+v", err, run.Coverage)
	}
	if err := scanMail(context.Background(), run.Target, MailOptions{Name: "a\r\nMAIL FROM:<x>"}, run, private); !errors.Is(err, ErrTarget) {
		t.Error(err)
	}
}

// smtpServer speaks as a mail server up to STARTTLS and answers with ready.
func smtpServer(t *testing.T, config *tls.Config, ehlo, ready string) func(net.Conn) {
	return func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		fmt.Fprint(conn, "220-mx.example.com\r\n220 ready\r\n")
		if line, _ := reader.ReadString('\n'); line != "EHLO "+DefaultMailName+"\r\n" {
			t.Errorf("greeting %q", line)
		}
		fmt.Fprint(conn, ehlo)
		if line, _ := reader.ReadString('\n'); line != "STARTTLS\r\n" {
			if line != "QUIT\r\n" && line != "" {
				t.Errorf("sent %q", line)
			}
			return
		}
		fmt.Fprint(conn, ready)
		if config == nil {
			return
		}
		client := tls.Server(conn, config)
		if client.Handshake() != nil {
			return
		}
		if rest, _ := io.ReadAll(client); string(rest) != "QUIT\r\n" {
			t.Errorf("sent %q after encryption started", rest)
		}
	}
}

const (
	ehloTLS   = "250-mx.example.com\r\n250-SIZE 1000\r\n250-StartTLS\r\n250 HELP\r\n"
	ehloPlain = "250-mx.example.com\r\n250 STARTTLSX\r\n"
	goAhead   = "220 go ahead\r\n"
)

func checkMail(t *testing.T, transport network, options MailOptions) *engine.Run {
	t.Helper()
	run := engine.NewRun("mail", "example.com", "test")
	if err := scanMail(context.Background(), run.Target, options, run, transport); err != nil {
		t.Fatal(err)
	}
	return run
}

func TestMailServer(t *testing.T) {
	cert, roots := fixtureCertificate(t, "mx.example.com")
	other, otherRoots := fixtureCertificate(t, "other.example.com")
	both := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	for _, tc := range []struct {
		name         string
		cert         tls.Certificate
		roots        *x509.CertPool
		groups       []tls.CurveID
		results      []string
		peer, reason string
		gaps, status int
	}{
		{"post quantum", cert, roots, both, []string{engine.Ready, engine.AtRisk}, "verified", "", 0, 0},
		{"unknown authority", cert, x509.NewCertPool(), both, []string{engine.Ready, engine.AtRisk}, "unverified", "no public authority", 0, 0},
		{"another name", other, otherRoots, both, []string{engine.Ready, engine.AtRisk}, "unverified", "another name", 0, 0},
		{"classical", cert, roots, []tls.CurveID{tls.X25519}, []string{engine.Unknown, engine.AtRisk}, "verified", "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := fakeServer(t, 25, smtpServer(t, &tls.Config{Certificates: []tls.Certificate{tc.cert}, CurvePreferences: tc.groups}, ehloTLS, goAhead))
			transport.roots = tc.roots
			run := checkMail(t, transport, MailOptions{})
			if len(run.TLS) != 2 || run.TLS[0].Result != tc.results[0] || run.TLS[1].Result != tc.results[1] ||
				run.TLS[1].PeerStatus != tc.peer || !strings.Contains(run.TLS[1].PeerReason, tc.reason) || run.TLS[1].Server != "mx.example.com" ||
				(len(run.TLS[1].VerifiedChain) != 0) != (tc.peer == "verified") || len(run.TLS[1].ServedChain) != 1 || run.TLS[1].ChainNote != "" {
				t.Fatalf("%+v", run.TLS)
			}
			if len(run.Coverage.Skipped) != tc.gaps || run.Status(false) != tc.status || run.Coverage.Checked != 1 {
				t.Errorf("%+v %d", run.Coverage, run.Status(false))
			}
			text, inventory := outputs(t, run)
			if !strings.Contains(text, "Mail server: mx.example.com") || !strings.Contains(text, "Peer authentication: "+tc.peer) {
				t.Error(text)
			}
			if !strings.Contains(inventory, `"quantum-check:server"`) || !strings.Contains(inventory, `"quantum-check:peer"`) {
				t.Error(inventory)
			}
		})
	}
}

func TestMailWithoutEncryption(t *testing.T) {
	for name, ehlo := range map[string]string{"not offered": ehloPlain, "old server": "502 what\r\n"} {
		run := checkMail(t, fakeServer(t, 25, smtpServer(t, nil, ehlo, "")), MailOptions{})
		if len(run.Observations) != 1 || run.Observations[0].Algorithm != engine.NoEncryption || run.Status(true) != 1 ||
			!slices.Equal(run.Observations[0].Risks, []string{engine.WeakToday}) {
			t.Fatalf("%s: %+v %+v", name, run.Observations, run.Coverage)
		}
		if text, _ := outputs(t, run); !strings.Contains(text, "offers no encryption") {
			t.Error(text)
		}
	}
}

func TestHostileMailServer(t *testing.T) {
	for name, serve := range map[string]func(net.Conn){
		"text after STARTTLS": smtpServer(t, nil, ehloTLS, goAhead+"250 injected\r\n"),
		"STARTTLS refused":    smtpServer(t, nil, ehloTLS, "454 not now\r\n"),
		"refused":             func(conn net.Conn) { fmt.Fprint(conn, "554 no\r\n") },
		"endless line":        func(conn net.Conn) { fmt.Fprint(conn, strings.Repeat("2", 1<<20)) },
		"endless reply":       func(conn net.Conn) { fmt.Fprint(conn, strings.Repeat("220-x\r\n", 100000)) },
		"mixed codes":         func(conn net.Conn) { fmt.Fprint(conn, "220-x\r\n250 x\r\n") },
		"no mail server":      func(conn net.Conn) { fmt.Fprint(conn, "SSH-2.0-x\r\n") },
		"closed":              func(net.Conn) {},
	} {
		t.Run(name, func(t *testing.T) {
			run := checkMail(t, fakeServer(t, 25, serve), MailOptions{})
			if len(run.TLS) != 0 || len(run.Observations) != 0 || len(run.Coverage.Skipped) != 1 || run.Status(false) != 2 {
				t.Fatalf("%+v %+v", run.Observations, run.Coverage)
			}
			outputs(t, run)
		})
	}
	run := checkMail(t, fakeServer(t, 25, func(conn net.Conn) { io.Copy(io.Discard, conn) }), MailOptions{AnswerTimeout: 50 * time.Millisecond})
	if len(run.Coverage.Skipped) != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, "in time") {
		t.Errorf("%+v", run.Coverage)
	}
}

func TestMailServers(t *testing.T) {
	notFound := &net.DNSError{IsNotFound: true}
	for _, tc := range []struct {
		name    string
		records []*net.MX
		err     error
		servers string
		reason  string
	}{
		{"in order and once", []*net.MX{{Host: "b.example.com.", Pref: 20}, {Host: "A.example.com.", Pref: 10}, {Host: "b.example.com.", Pref: 30}}, nil, "a.example.com b.example.com", ""},
		{"the domain itself", nil, notFound, "example.com", ""},
		{"no mail", []*net.MX{{Host: "."}}, nil, "", "receives no mail"},
		{"one that cannot be read", []*net.MX{{Host: "a.example.com."}}, &net.DNSError{Err: "invalid names"}, "a.example.com", ""},
		{"broken DNS", nil, &net.DNSError{IsTimeout: true}, "", "not complete"},
	} {
		n := network{mail: func(context.Context, string) ([]*net.MX, error) { return tc.records, tc.err }}
		servers, partly, reason := n.mailServers(context.Background(), "example.com")
		if partly != (len(servers) != 0 && tc.err != nil && tc.err != error(notFound)) {
			t.Errorf("%s: partly is %v", tc.name, partly)
		}
		if strings.Join(servers, " ") != tc.servers || !strings.Contains(reason, tc.reason) || (reason == "") != (tc.reason == "") {
			t.Errorf("%s: %q %q", tc.name, servers, reason)
		}
	}

	// A blocked port is a gap for each server, and only as many as asked for.
	dials := 0
	blocked := network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(publicFixture), netip.MustParseAddr("2606:2800:21f::1")}, nil
		},
		mail: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "a.example.com."}, {Host: "b.example.com."}, {Host: "c.example.com."}}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) { dials++; return nil, net.ErrClosed },
	}
	run := checkMail(t, blocked, MailOptions{MaxServers: 2})
	if dials != 4 || len(run.Coverage.Skipped) != 3 || !strings.Contains(run.Coverage.Skipped[0].Reason, "1 more mail servers") ||
		!strings.Contains(run.Coverage.Skipped[1].Reason, "block this port") {
		t.Errorf("%d %+v", dials, run.Coverage)
	}
}

// fixtureChain makes a root, an authority between and a server certificate.
func fixtureChain(t *testing.T, host string, authority elliptic.Curve) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	middleKey, _ := ecdsa.GenerateKey(authority, rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(1000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	root, middle := ca(1, "Fixture root"), ca(2, "Fixture authority")
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "fixture leaf"}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(100 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	sign := func(template, parent *x509.Certificate, public, key any) []byte {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	rootDER := sign(root, root, rootKey.Public(), rootKey)
	parsed, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{sign(leaf, middle, leafKey.Public(), middleKey), sign(middle, root, middleKey.Public(), rootKey)}, PrivateKey: leafKey}, pool
}

func TestCertificateChain(t *testing.T) {
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		shown bool
		note  bool
	}{{"authority with P-256", elliptic.P256(), false, true}, {"authority with P-384 and names", elliptic.P384(), true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			cert, roots := fixtureChain(t, "www.example.com", tc.curve)
			transport := fakeServer(t, 443, func(conn net.Conn) {
				_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
			})
			transport.roots = roots
			run := engine.NewRun("web", "www.example.com", "test")
			run.CertificateNames = tc.shown
			if err := scan(context.Background(), run.Target, 2*time.Second, run, transport); err != nil {
				t.Fatal(err)
			}
			entry := run.TLS[0]
			if len(entry.ServedChain) != 2 || len(entry.VerifiedChain) != 3 {
				t.Fatalf("%+v", entry)
			}
			middle, root := entry.VerifiedChain[1], entry.VerifiedChain[2]
			if entry.VerifiedChain[0].Authority || !middle.Authority || middle.Parameter != tc.curve.Params().Name || middle.Signature != "SHA256-RSA" ||
				root.Key != "RSA" || root.Bits != 2048 || middle.NotAfter == "" || entry.ServedChain[0].Fingerprint != entry.Fingerprint {
				t.Errorf("%+v", entry.VerifiedChain)
			}
			if (entry.ChainNote != "") != tc.note || (middle.Subject == "CN=Fixture authority") != tc.shown || (entry.ServedChain[0].Issuer != "") != tc.shown {
				t.Errorf("note %q, names %+v", entry.ChainNote, middle)
			}
			if run.Status(false) != 0 {
				t.Error("a note changed the result")
			}
			text, inventory := outputs(t, run)
			if strings.Count(text, "Certificate chain, up to a trusted root") != 1 || !strings.Contains(text, "3. root · RSA, 2048 bits") || !strings.Contains(text, "41 days left") ||
				strings.Contains(text, "15 March 2027") != tc.note || strings.Contains(text, "Fixture authority") != tc.shown {
				t.Error(text)
			}
			if strings.Count(inventory, `"name": "TLS authority certificate"`) != 2 || strings.Contains(inventory, "Fixture root") != tc.shown {
				t.Error(inventory)
			}
		})
	}
}

// Methods that are new or early in one part are not called classical.
func TestSSHNamesOfEarlyMethods(t *testing.T) {
	seen := &engine.SSHObservation{Server: "example.com",
		KeyExchanges: []string{"ecdh-nistp256-frodokem-640-aes-sha256@openquantumsafe.org", "x25519-hqc-128-sha256", "sntrup4591761x25519-sha512@tinyssh.org"},
		HostKeys:     []string{"ssh-rsa3072-falcon512", "ssh-ecdsa-nistp256-sphincssha2128fsimple"}, MACs: []string{"none"}}
	run := engine.NewRun("ssh", "example.com", "test")
	judgeSSH(run, seen)
	for _, item := range run.Observations {
		if item.Result != engine.Unknown && item.Algorithm != engine.NoMessageCheck {
			t.Errorf("%+v", item)
		}
	}
	if len(run.Observations) != 4 {
		t.Errorf("%d findings", len(run.Observations))
	}
}
