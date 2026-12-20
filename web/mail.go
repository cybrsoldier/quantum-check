// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/breml/rootcerts/embedded"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	mailPort = 25

	// DefaultMailServers is how many servers of one domain are checked.
	DefaultMailServers = 10

	// DefaultMailName is how the check names itself. It says nothing about the
	// computer it runs on, and the ending .invalid belongs to nobody (RFC 2606).
	DefaultMailName = "quantum-check.invalid"

	// RFC 5321 gives a reply line 512 bytes (section 4.5.3.1.5). Some servers
	// write more.
	mailLongestLine = 4096
	mailReplyLines  = 100
)

// MailOptions are the settings of a mail check. A zero selects the default.
type MailOptions struct {
	ConnectTimeout, AnswerTimeout time.Duration
	MaxServers                    int
	Name                          string // How the check names itself to the servers.
}

// ScanMail looks at the servers that receive mail for a domain. It asks each
// one for an encrypted connection, reads what was agreed, and says goodbye. It
// signs in nowhere and sends no mail.
func ScanMail(ctx context.Context, domain string, options MailOptions, run *engine.Run) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(embedded.MozillaCACertificatesPEM())) {
		return ErrTrustStore
	}
	transport := publicNetwork()
	transport.roots = roots
	return scanMail(ctx, domain, options, run, transport)
}

func scanMail(ctx context.Context, domain string, options MailOptions, run *engine.Run, transport network) error {
	if canonical, err := ParseHost(domain); err != nil || canonical != domain {
		return ErrTarget
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = DefaultConnectTimeout
	}
	if options.AnswerTimeout <= 0 {
		options.AnswerTimeout = DefaultAnswerTimeout
	}
	if options.MaxServers <= 0 {
		options.MaxServers = DefaultMailServers
	}
	if options.Name == "" {
		options.Name = DefaultMailName
	}
	if !mailName(options.Name) {
		return ErrTarget
	}
	run.Budgets["connect_ms"], run.Budgets["answer_ms"] = options.ConnectTimeout.Milliseconds(), options.AnswerTimeout.Milliseconds()
	run.Budgets["mail_servers"] = int64(options.MaxServers)
	run.Limitations = append(run.Limitations,
		"The servers that receive mail were asked for an encrypted connection on port 25. Nobody signed in and no mail was sent.",
		"Each result is for one connection to one address. What another mail server gets also depends on that server.",
		"The names of the mail servers come from DNS, and this check does not verify DNSSEC, DANE or MTA-STS.",
		"Many mail servers use encryption without a certificate that others can verify. The key exchange is reported then too, and the certificate as unverified.")
	for _, p := range profiles {
		run.Profiles = append(run.Profiles, p.name)
	}

	servers, partly, reason := transport.mailServers(ctx, domain)
	if reason != "" {
		run.Coverage.Selected = 1
		run.Skip(domain, engine.InterruptionReason(ctx, reason))
		return nil
	}
	if left := len(servers) - options.MaxServers; left > 0 {
		run.Skip(domain, fmt.Sprintf("%d more mail servers were not checked; raise --max-mail-servers to check them", left))
		servers = servers[:options.MaxServers]
	}
	run.Coverage.Selected = len(servers)
	if partly {
		run.Skip(domain, engine.InterruptionReason(ctx, "some of its mail servers in DNS could not be read, so only the others were checked"))
	}
	for i, server := range servers {
		if ctx.Err() != nil {
			run.Skip(server, engine.InterruptionReason(ctx, "mail check deadline reached"))
			continue
		}
		run.Coverage.Visited++
		if host, err := ParseHost(server); err != nil || host != server {
			run.Skip(fmt.Sprintf("%s, mail server %d", domain, i+1), "its name in DNS is not the name of a public server")
			continue
		}
		if transport.mailServer(ctx, server, options, run) {
			run.Coverage.Checked++
		}
	}
	return nil
}

// mailServers gives the servers of a domain in the order to try them: its MX
// records, or the domain itself when it has none (RFC 5321, section 5.1). A
// domain can also say that it takes no mail (RFC 7505). It says too if some records
// could not be read.
func (n network) mailServers(ctx context.Context, domain string) (servers []string, partly bool, reason string) {
	records, err := n.mail(ctx, domain)
	var missing *net.DNSError
	if err != nil && len(records) == 0 && !(errors.As(err, &missing) && missing.IsNotFound) {
		return nil, false, "DNS lookup of the mail servers was not complete"
	}
	slices.SortStableFunc(records, func(a, b *net.MX) int { return int(a.Pref) - int(b.Pref) })
	null := false
	for _, record := range records {
		if record.Host == "." || record.Host == "" {
			null = true
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(record.Host, "."))
		if !slices.Contains(servers, name) {
			servers = append(servers, name)
		}
	}
	switch {
	case len(servers) != 0:
		return servers, err != nil, ""
	case null:
		return nil, false, "this domain says in DNS that it receives no mail, so there is no server to check"
	}
	return []string{domain}, false, ""
}

// mailServer checks one server and says if anything could be read.
func (n network) mailServer(ctx context.Context, host string, options MailOptions, run *engine.Run) bool {
	addresses, err := n.publicAddresses(ctx, host)
	if err != nil {
		reason := err.Error()
		if errors.Is(err, ErrScope) {
			reason = "it has an address that is not public, so no connection was made"
		}
		run.Skip(host, engine.InterruptionReason(ctx, reason))
		return false
	}
	checked := false
	for _, p := range profiles {
		entry, outcome := n.observeMail(ctx, host, addresses, p, options)
		hideNames(run, &entry)
		switch outcome {
		case mailPlain:
			run.Add(engine.Observation{Source: "mail_server", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "protocol_configuration",
				Algorithm: engine.NoEncryption, Locator: host, Result: engine.AtRisk, Reason: entry.Reason,
				ReplaceWith: "STARTTLS with TLS 1.3 and TLS 1.2"})
			return true // The other profile cannot show more.
		case mailUnreachable:
			run.Skip(host, engine.InterruptionReason(ctx, entry.Reason))
			return checked
		}
		run.TLS = append(run.TLS, entry)
		if outcome == mailNoTLS {
			run.Skip(host+" "+p.name, engine.InterruptionReason(ctx, entry.Reason))
			continue
		}
		checked = true
		run.Add(engine.Observation{Source: "tls", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "key_establishment",
			Algorithm: entry.Group, Locator: host + " " + p.name, Result: entry.Result, Reason: entry.Reason})
		addresses = []netip.Addr{netip.MustParseAddr(entry.Address)} // Both profiles look at the same server.
	}
	return checked
}

type mailOutcome int

const (
	mailObserved    mailOutcome = iota
	mailNoTLS                   // It offers encryption, and this profile was not agreed.
	mailPlain                   // It offers no encryption.
	mailUnreachable             // It could not be asked.
)

const portBlocked = "no connection could be made to port 25; many home and office networks block this port, so try from a server that may send mail"

func (n network) observeMail(ctx context.Context, host string, addresses []netip.Addr, p profile, options MailOptions) (engine.TLSObservation, mailOutcome) {
	out := engine.TLSObservation{Profile: p.name, Server: host, PeerStatus: "unknown", Result: engine.Unknown}
	conn, address, err := n.connect(ctx, addresses, mailPort, options.ConnectTimeout)
	if err != nil {
		if out.Reason = portBlocked; ctx.Err() != nil {
			out.Reason = "mail check deadline reached"
		}
		return out, mailUnreachable
	}
	defer conn.Close()
	out.Address, out.AddressFamily = address.String(), "IPv6"
	if address.Is4() {
		out.AddressFamily = "IPv4"
	}
	ctx, cancel := context.WithTimeout(ctx, options.AnswerTimeout)
	defer cancel()
	stop := interruptible(ctx, conn)
	defer stop()

	offered, err := startTLS(conn, options.Name)
	if err != nil {
		if out.Reason = err.Error(); ctx.Err() != nil {
			out.Reason = "the mail server did not answer in time"
		}
		return out, mailUnreachable
	}
	if !offered {
		out.Reason = "the mail server offers no encryption (STARTTLS) on this connection, so mail can be read on the way"
		return out, mailPlain
	}

	// A mail server sends even when the certificate cannot be verified, so this
	// check looks at the connection in the same way. What the certificate shows
	// is worked out apart and said.
	verified := error(nil)
	var chains [][]*x509.Certificate
	client := tls.Client(conn, &tls.Config{
		ServerName: host, MinVersion: p.minVersion, MaxVersion: tls.VersionTLS13, CurvePreferences: p.groups,
		SessionTicketsDisabled: true, InsecureSkipVerify: true, //nolint:gosec // See above.
		VerifyConnection: func(state tls.ConnectionState) error {
			pool := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[min(1, len(state.PeerCertificates)):] {
				pool.AddCert(cert)
			}
			if len(state.PeerCertificates) == 0 {
				verified = errors.New("no certificate")
				return nil
			}
			chains, verified = state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: n.roots, Intermediates: pool})
			return nil
		},
	})
	handshake(ctx, client, &out)
	if out.PeerStatus != "verified" { // Here it only says that the handshake ended.
		out.Reason = "the mail server offers encryption, but this kind of connection was not agreed"
		return out, mailNoTLS
	}
	out.VerifiedChain = nil
	if verified != nil {
		out.PeerStatus, out.PeerReason = "unverified", peerReason(verified)
	} else {
		addChains(&out, client.ConnectionState().PeerCertificates, chains)
	}
	_, _ = io.WriteString(client, "QUIT\r\n")
	_ = client.Close()
	return out, mailObserved
}

func peerReason(err error) string {
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &name):
		return "the certificate is for another name"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "the certificate is outside its dates"
	case errors.As(err, &unknown):
		return "the certificate leads to no public authority"
	}
	return "the certificate could not be verified"
}

// startTLS speaks SMTP up to the point where encryption starts. It says false
// when the server offers none, after a goodbye.
func startTLS(conn io.ReadWriter, name string) (bool, error) {
	reader := bufio.NewReaderSize(conn, mailLongestLine)
	refused := errors.New("the mail server answered but refused this connection, as many do for home networks")
	say := func(line string) error {
		_, err := io.WriteString(conn, line+"\r\n")
		return err
	}
	if code, _, err := mailReply(reader); err != nil {
		return false, err
	} else if code != "220" {
		return false, refused
	}
	if err := say("EHLO " + name); err != nil {
		return false, errMailClosed
	}
	code, lines, err := mailReply(reader)
	if err != nil {
		return false, err
	}
	if code != "250" {
		if code == "500" || code == "502" { // It knows only the greeting from before extensions.
			_ = say("QUIT")
			return false, nil
		}
		return false, refused
	}
	if !slices.ContainsFunc(lines[1:], func(line string) bool { return strings.EqualFold(strings.TrimSpace(line), "STARTTLS") }) {
		_ = say("QUIT")
		return false, nil
	}
	if err := say("STARTTLS"); err != nil {
		return false, errMailClosed
	}
	if code, _, err = mailReply(reader); err != nil {
		return false, err
	}
	if code != "220" {
		return false, errors.New("the mail server offers encryption but did not start it")
	}
	if reader.Buffered() != 0 {
		// Anybody on the way can add text before encryption starts. It must
		// never be taken for something that came after.
		return false, errors.New("the mail server sent more text after it agreed to start encryption, so the check stopped")
	}
	return true, nil
}

var (
	errMailClosed = errors.New("the mail server closed the connection")
	errMailReply  = errors.New("the server on port 25 did not answer as a mail server")
)

// mailReply reads one reply of one or more lines (RFC 5321, section 4.2).
func mailReply(reader *bufio.Reader) (code string, lines []string, err error) {
	for range mailReplyLines {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", nil, errMailReply
		} else if err != nil {
			return "", nil, errMailClosed
		}
		text := strings.TrimRight(string(line), "\r\n")
		if len(text) < 3 || strings.Trim(text[:3], "0123456789") != "" || code != "" && text[:3] != code ||
			len(text) > 3 && text[3] != ' ' && text[3] != '-' {
			return "", nil, errMailReply
		}
		code = text[:3]
		if len(text) == 3 || text[3] == ' ' {
			return code, append(lines, strings.TrimSpace(text[3:])), nil
		}
		lines = append(lines, text[4:])
	}
	return "", nil, errMailReply
}

// mailName says if a name can stand in EHLO. It is a DNS name, so it cannot
// hold a second command.
func mailName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.ToLower(name), ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// MailName checks a name from a setting.
func MailName(name string) error {
	if !mailName(name) {
		return errors.New("--mail-name must be a DNS name, such as mail.example.com")
	}
	return nil
}
