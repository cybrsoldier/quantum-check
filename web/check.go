// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/breml/rootcerts/embedded"
	"github.com/cybrsoldier/quantum-check/engine"
)

var ErrScope = errors.New("the name did not resolve exclusively to public addresses, and this check connects to no other")
var ErrTarget = errors.New("invalid public TLS scope")
var ErrTrustStore = errors.New("the embedded certificate trust store could not be loaded")
var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var hostnameFinalLabel = regexp.MustCompile(`[a-z]`)

func ParseTarget(input string) (string, error) {
	invalid := errors.New("enter a public DNS hostname or HTTPS origin on port 443 without credentials, path, query or fragment")
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery ||
		strings.ContainsAny(input, "#%") || (u.Port() != "" && u.Port() != "443") {
		return "", invalid
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 || !hostnameFinalLabel.MatchString(labels[len(labels)-1]) {
		return "", invalid
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return "", invalid
		}
	}
	switch labels[len(labels)-1] {
	case "local", "localhost", "internal", "onion", "invalid", "arpa", "test":
		return "", invalid
	}
	return host, nil
}

type network struct {
	lookup func(context.Context, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  *x509.CertPool
	mail   func(context.Context, string) ([]*net.MX, error)
	admit  func(netip.Addr) error
	pace   pace // Zero for the usual one.
}

var specialAddresses = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicAddress(address netip.Addr) bool {
	address = address.Unmap()
	if address.Zone() != "" || !address.IsGlobalUnicast() || address.IsPrivate() ||
		(address.Is6() && !globalIPv6.Contains(address)) {
		return false
	}
	for _, special := range specialAddresses {
		if special.Contains(address) {
			return false
		}
	}
	return true
}

type profile struct {
	name       string
	minVersion uint16
	groups     []tls.CurveID
}

var (
	hybrid    = profile{"hybrid-tls13", tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}}
	classical = profile{"classical-comparison", tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	profiles  = []profile{hybrid, classical}
)

func (p profile) config(host string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName: host, RootCAs: roots, MinVersion: p.minVersion, MaxVersion: tls.VersionTLS13,
		CurvePreferences: p.groups, SessionTicketsDisabled: true, NextProtos: []string{"h2", "http/1.1"},
	}
}

// PublicRoots gives the public authorities that this program trusts, from the
// list of Mozilla.
func PublicRoots() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(embedded.MozillaCACertificatesPEM())) {
		return nil, ErrTrustStore
	}
	return roots, nil
}

// Scan performs the local public check after the caller obtains explicit authorization.
func Scan(ctx context.Context, host string, timeout time.Duration, run *engine.Run) error {
	return ScanWithAddressPolicy(ctx, host, timeout, run, nil)
}

// ScanWithAddressPolicy lets an authorized caller refuse the actual pinned
// address after all DNS answers pass the engine's public-address policy. The
// callback cannot change where the engine connects or override that policy.
func ScanWithAddressPolicy(ctx context.Context, host string, timeout time.Duration, run *engine.Run, admit func(netip.Addr) error) error {
	if canonical, err := ParseTarget(host); err != nil || canonical != host || timeout <= 0 {
		return ErrTarget
	}
	roots, err := PublicRoots()
	if err != nil {
		return err
	}
	dialer := new(net.Dialer)
	transport := network{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
		},
		dial:  dialer.DialContext,
		roots: roots,
		admit: admit,
	}
	return scan(ctx, host, timeout, run, transport)
}

func scan(ctx context.Context, host string, timeout time.Duration, run *engine.Run, transport network) error {
	run.Budgets["lookup_and_handshakes_ms"] = timeout.Milliseconds()
	run.Budgets["connections"] = int64(len(profiles))
	if run.TryNewer {
		run.Budgets["connections"] += mostNewerConnections
	}
	run.Limitations = append(run.Limitations,
		"Full TLS handshakes at one resolved address and local vantage. No HTTP, redirects, credentials, resumption, or QUIC.",
		"Certificate chain and hostname are checked against embedded public roots; revocation is outside this observation.",
		"A classical or failed result describes the attempted profile only. Authentication and key establishment are separate dimensions.")
	for _, p := range profiles {
		run.Profiles = append(run.Profiles, p.name)
	}
	run.Coverage.Selected = len(profiles)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, err := transport.lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		run.Skip(host, engine.InterruptionReason(ctx, "DNS lookup was incomplete or returned no addresses"))
		return nil
	}
	for _, address := range addresses {
		if !publicAddress(address) {
			run.Skip(host, "public scope assurance failed for at least one resolved address")
			return ErrScope
		}
	}
	address := addresses[0].Unmap()
	if transport.admit != nil {
		if err := transport.admit(address); err != nil {
			return err
		}
	}
	seen := make([]look, len(profiles))
	at := func(i int) {
		if ctx.Err() != nil {
			return
		}
		began := time.Now()
		one := observe(ctx, transport, host, address, profiles[i])
		if one.PeerStatus != "verified" {
			one.Reason = engine.InterruptionReason(ctx, one.Reason)
		}
		seen[i] = look{one, true, time.Since(began)}
	}
	if run.TryNewer {
		run.Newer = transport.lookAndTry(ctx, host, address, seen, at)
	} else {
		for i := range profiles {
			at(i)
		}
	}
	for i, p := range profiles {
		if !seen[i].started {
			run.Skip(p.name, engine.InterruptionReason(ctx, "TLS check deadline reached"))
			continue
		}
		run.Coverage.Visited++
		observation := seen[i].TLSObservation
		hideNames(run, &observation)
		if everyChainHasP256(observation) {
			observation.ChainNote = p256Note
		}
		run.TLS = append(run.TLS, observation)
		if observation.PeerStatus != "verified" {
			run.Skip(p.name, observation.Reason)
			continue
		}
		run.Coverage.Checked++
		run.Add(engine.Observation{
			Source: "tls", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "key_establishment",
			Algorithm: observation.Group, Locator: p.name, Result: observation.Result, Reason: observation.Reason,
		})
	}
	return nil
}

func observe(ctx context.Context, transport network, host string, address netip.Addr, p profile) engine.TLSObservation {
	family := "IPv6"
	if address.Is4() {
		family = "IPv4"
	}
	out := engine.TLSObservation{
		Profile: p.name, PeerStatus: "unknown", Result: engine.Unknown,
		AddressFamily: family, Address: address.String(),
	}
	raw, err := transport.dial(ctx, "tcp", netip.AddrPortFrom(address, 443).String())
	if err != nil {
		out.Reason = "connection could not be established within the profile budget"
		return out
	}
	defer raw.Close()
	handshake(ctx, tls.Client(raw, p.config(host, transport.roots)), &out)
	return out
}

// handshake completes a TLS connection and reads what it shows.
func handshake(ctx context.Context, client *tls.Conn, out *engine.TLSObservation) {
	if err := client.HandshakeContext(ctx); err != nil {
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			out.PeerStatus = "rejected"
			out.Reason = "certificate trust or hostname validation failed"
			var invalid x509.CertificateInvalidError
			if errors.As(err, &invalid) && invalid.Reason == x509.Expired && invalid.Cert != nil && time.Now().After(invalid.Cert.NotAfter) {
				out.Reason = "the certificate has expired"
				out.NotAfter = invalid.Cert.NotAfter.UTC().Format(engine.CertificateTime)
			}
		} else {
			out.Reason = "TLS handshake did not yield an authenticated observation for this profile"
		}
		return
	}

	state := client.ConnectionState()
	out.PeerStatus = "verified"
	out.Version = tls.VersionName(state.Version)
	out.Cipher = tls.CipherSuiteName(state.CipherSuite)
	out.ALPN = state.NegotiatedProtocol
	out.NamedGroup = uint16(state.CurveID)
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		out.Group = state.CurveID.String()
		out.Result = engine.Ready
		out.Reason = "hybrid key establishment observed for this connection"
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		out.Group = state.CurveID.String()
		out.Result = engine.AtRisk
		out.Reason = "classical key establishment observed for this comparison connection"
	default:
		out.Reason = "negotiated group unavailable or outside the classified profile"
	}
	if len(state.PeerCertificates) != 0 {
		leaf := state.PeerCertificates[0]
		out.PublicKey = leaf.PublicKeyAlgorithm.String()
		out.Signature = leaf.SignatureAlgorithm.String()
		out.NotBefore = leaf.NotBefore.UTC().Format(engine.CertificateTime)
		out.NotAfter = leaf.NotAfter.UTC().Format(engine.CertificateTime)
		digest := sha256.Sum256(leaf.Raw)
		out.Fingerprint = hex.EncodeToString(digest[:])
		digest = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		out.KeyPrint = hex.EncodeToString(digest[:])
		switch public := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			out.PublicKeyBits = public.N.BitLen()
		case *ecdsa.PublicKey:
			out.PublicKeyBits = public.Params().BitSize
		case ed25519.PublicKey:
			out.PublicKeyBits = len(public) * 8
		}
	}
	addChains(out, state.PeerCertificates, state.VerifiedChains)
}
