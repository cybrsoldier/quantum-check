// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestTargetsAndBlockedAddresses(t *testing.T) {
	for _, raw := range []string{"http://www.example.com", "https://auth@www.example.com", "https://www.example.com/path", "https://www.example.com:444", "https://www.example.com?", "localhost", "127.0.0.1", "https://[::1]", "foo.local", "https://www.example.com/#"} {
		if _, err := ParseTarget(raw); err == nil {
			t.Errorf("%q passed scope parsing", raw)
		}
	}
	if got, err := ParseTarget("https://WWW.EXAMPLE.COM.:443/"); err != nil || got != "www.example.com" {
		t.Fatalf("public name = %q, %v", got, err)
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "198.18.1.2", "::1", "::ffff:10.0.0.1", "fc00::1", "64:ff9b::a00:1", "2002::1"} {
		if publicAddress(netip.MustParseAddr(raw)) {
			t.Errorf("publicAddress(%s) accepted prohibited address", raw)
		}
	}

	forbidden := network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dial occurred for mixed-scope name")
			return nil, nil
		},
	}
	run := engine.NewRun("web", "www.example.com", "fixture")
	if err := scan(context.Background(), run.Target, time.Second, run, forbidden); !errors.Is(err, ErrScope) {
		t.Fatalf("err=%v", err)
	}
}

func TestTLSProfiles(t *testing.T) {
	const host = "www.example.com"
	cert, roots := fixtureCertificate(t, host)
	old, oldRoots := fixtureCertificateUntil(t, host, time.Now().Add(-time.Second))
	tests := []struct {
		name    string
		groups  []tls.CurveID
		roots   *x509.CertPool
		target  string
		hybrid  string
		compare string
	}{
		{"hybrid and classical", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, roots, host, engine.Ready, engine.AtRisk},
		{"classical server", []tls.CurveID{tls.X25519}, roots, host, engine.Unknown, engine.AtRisk},
		{"hybrid-only server", []tls.CurveID{tls.X25519MLKEM768}, roots, host, engine.Ready, engine.Unknown},
		{"wrong trust root", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, x509.NewCertPool(), host, engine.Unknown, engine.Unknown},
		{"wrong hostname", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, roots, "other.example.com", engine.Unknown, engine.Unknown},
		{"expired certificate", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, oldRoots, host, engine.Unknown, engine.Unknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert, expired := cert, tc.roots == oldRoots
			if expired {
				cert = old
			}
			address := netip.MustParseAddr("93.184.216.34")
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					raw, err := listener.Accept()
					if err != nil {
						return
					}
					_ = raw.SetDeadline(time.Now().Add(time.Second))
					conn := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
						CurvePreferences: tc.groups, SessionTicketsDisabled: true})
					_ = conn.Handshake()
					raw.Close()
				}
			}()
			defer func() {
				listener.Close()
				<-done
			}()
			tr := network{
				lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address}, nil },
				dial: func(ctx context.Context, protocol, address string) (net.Conn, error) {
					if protocol != "tcp" || address != "93.184.216.34:443" {
						t.Fatalf("unexpected network scope %s %s", protocol, address)
					}
					return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
				},
				roots: tc.roots,
			}
			run := engine.NewRun("web", tc.target, "test")
			if err := scan(context.Background(), tc.target, 2*time.Second, run, tr); err != nil {
				t.Fatal(err)
			}
			if len(run.TLS) != 2 {
				t.Fatalf("expected two profile receipts: %+v", run.TLS)
			}
			if run.TLS[0].Result != tc.hybrid || run.TLS[1].Result != tc.compare {
				t.Fatalf("observations=%+v expected %s / %s", run.TLS, tc.hybrid, tc.compare)
			}
			run.MarkExpiry(30)
			for _, entry := range run.TLS {
				verified := entry.PeerStatus == "verified"
				if want := map[bool]string{expired: engine.Expired, verified: engine.EndsSoon}[true]; entry.Expiry != want ||
					(entry.Reason == "the certificate has expired") != expired {
					t.Fatalf("wrong certificate dates: %+v", entry)
				}
			}
			if tc.hybrid == engine.Ready && (run.TLS[0].Group != "X25519MLKEM768" || run.TLS[0].PublicKey != "ECDSA" ||
				run.TLS[0].PeerStatus != "verified" || len(run.TLS[0].Fingerprint) != 64 || len(run.TLS[0].KeyPrint) != 64 || run.TLS[0].KeyPrint == run.TLS[0].Fingerprint) {
				t.Fatalf("expected separate hybrid and certificate observations: %+v", run.TLS[0])
			}
		})
	}
}

func fixtureCertificate(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return fixtureCertificateUntil(t, host, time.Now().Add(time.Hour))
}

func fixtureCertificateUntil(t *testing.T, host string, end time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Minute), NotAfter: end,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func TestValidatedAddressIsUsedWithoutAnotherLookup(t *testing.T) {
	lookups, dials := 0, 0
	netFixture := network{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			lookups++
			if lookups == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(_ context.Context, protocol, address string) (net.Conn, error) {
			dials++
			if protocol != "tcp" || address != "93.184.216.34:443" {
				t.Fatalf("redispatched to %s %s", protocol, address)
			}
			return nil, net.ErrClosed
		},
	}
	run := engine.NewRun("web", "www.example.com", "fixture")
	if err := scan(context.Background(), run.Target, time.Second, run, netFixture); err != nil {
		t.Fatal(err)
	}
	if lookups != 1 || dials != 2 {
		t.Fatalf("resolver called %d times for %d handshakes", lookups, dials)
	}
}

func TestAddressAdmissionCannotOverridePublicScopeOrChangePinnedAddress(t *testing.T) {
	refused := errors.New("fixture target denied")
	for _, tc := range []struct {
		name      string
		addresses []netip.Addr
		callback  error
		want      error
		admitted  int
		dials     int
	}{
		{"mixed answers", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("::ffff:127.0.0.1")}, nil, ErrScope, 0, 0},
		{"blocked", []netip.Addr{netip.MustParseAddr("::ffff:93.184.216.34")}, refused, refused, 1, 0},
		{"admitted", []netip.Addr{netip.MustParseAddr("::ffff:93.184.216.34")}, nil, nil, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups, admissions, dials := 0, 0, 0
			fixture := network{
				lookup: func(context.Context, string) ([]netip.Addr, error) {
					lookups++
					return tc.addresses, nil
				},
				admit: func(address netip.Addr) error {
					admissions++
					if address != netip.MustParseAddr("93.184.216.34") {
						t.Fatal("admission did not receive the normalized selected address")
					}
					return tc.callback
				},
				dial: func(_ context.Context, _, address string) (net.Conn, error) {
					dials++
					if address != "93.184.216.34:443" {
						t.Fatal("address policy changed the dial target")
					}
					return nil, net.ErrClosed
				},
			}
			run := engine.NewRun("web", "www.example.com", "fixture")
			if err := scan(context.Background(), run.Target, time.Second, run, fixture); !errors.Is(err, tc.want) {
				t.Fatalf("unexpected outcome: %v", err)
			}
			if lookups != 1 || admissions != tc.admitted || dials != tc.dials {
				t.Fatalf("got %d lookups, %d admission checks and %d dials", lookups, admissions, dials)
			}
		})
	}
}
