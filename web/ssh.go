// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// DefaultSSHPort is where an SSH server listens unless it is told otherwise.
const DefaultSSHPort = 22

// SSHOptions are the settings of an SSH check. A zero selects the default.
type SSHOptions struct {
	Port                          int
	ConnectTimeout, AnswerTimeout time.Duration
}

// The bounds of RFC 4253: a version line has up to 255 characters (section
// 4.2) and a packet up to 35,000 bytes (section 6.1). Lines before the version
// and messages before the list have no bound there, so these are ours.
const (
	sshLongestLine   = 255
	sshGreetingLines = 64
	sshLongestPacket = 35000
	sshEarlyMessages = 8
	sshLongestName   = 64 // RFC 4251, section 6.
)

const (
	sshIgnore  = 2
	sshDebug   = 4
	sshKexInit = 20
)

var (
	errNotSSH       = errors.New("the server did not answer as an SSH server")
	errSSHMalformed = errors.New("the server sent a list of methods that could not be read")
)

// ScanSSH reads which methods an SSH server offers. A server sends this list
// before anything is encrypted. The check ends there: no key is agreed and
// nobody signs in.
func ScanSSH(ctx context.Context, host string, options SSHOptions, run *engine.Run) error {
	return scanSSH(ctx, host, options, run, publicNetwork())
}

func scanSSH(ctx context.Context, host string, options SSHOptions, run *engine.Run, transport network) error {
	if options.Port == 0 {
		options.Port = DefaultSSHPort
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = DefaultConnectTimeout
	}
	if options.AnswerTimeout <= 0 {
		options.AnswerTimeout = DefaultAnswerTimeout
	}
	port := options.Port
	if canonical, err := ParseHost(host); err != nil || canonical != host || port < 1 || port > 65535 {
		return ErrTarget
	}
	run.Budgets["connect_ms"], run.Budgets["answer_ms"] = options.ConnectTimeout.Milliseconds(), options.AnswerTimeout.Milliseconds()
	run.Limitations = append(run.Limitations,
		"The SSH server was asked which methods it offers. No key was agreed and nobody signed in.",
		"Offered is not used: which method a connection gets also depends on the client.",
		"The identity of the server was not checked, and the sizes of its host keys are not in this list.")
	server := net.JoinHostPort(host, strconv.Itoa(port))
	run.Coverage.Selected, run.Coverage.Visited = 1, 1
	addresses, err := transport.publicAddresses(ctx, host)
	if errors.Is(err, ErrScope) {
		run.Skip(server, "public scope assurance failed for at least one resolved address")
		return ErrScope
	}
	if err != nil {
		run.Skip(server, engine.InterruptionReason(ctx, err.Error()))
		return nil
	}
	conn, address, err := transport.connect(ctx, addresses, port, options.ConnectTimeout)
	if err != nil {
		run.Skip(server, engine.InterruptionReason(ctx, "no connection could be made to port "+strconv.Itoa(port)))
		return nil
	}
	defer conn.Close()
	readCtx, cancel := context.WithTimeout(ctx, options.AnswerTimeout)
	defer cancel()
	defer interruptible(readCtx, conn)()
	software, offer, err := readSSHOffer(conn)
	if err != nil {
		reason := err.Error()
		if readCtx.Err() != nil {
			reason = "the server did not send its list of methods in time"
		}
		run.Skip(server, engine.InterruptionReason(ctx, reason))
		return nil
	}
	seen := &engine.SSHObservation{Server: server, Address: address.String(), Software: software, KeyExchanges: offer.exchanges,
		HostKeys: offer.hostKeys, Ciphers: offer.ciphers, MACs: offer.macs}
	run.SSH = seen
	run.Coverage.Checked = 1
	judgeSSH(run, seen)
	return nil
}

type sshOffer struct{ exchanges, hostKeys, ciphers, macs []string }

// readSSHOffer exchanges version lines (RFC 4253, section 4.2) and reads the
// first list of methods of the server (section 7.1).
func readSSHOffer(conn io.ReadWriter) (string, sshOffer, error) {
	reader := bufio.NewReaderSize(conn, sshLongestLine+1)
	software := ""
	for lines := 0; software == ""; lines++ {
		line, err := reader.ReadSlice('\n')
		if err != nil || lines == sshGreetingLines {
			return "", sshOffer{}, errNotSSH
		}
		text := strings.TrimRight(string(line), "\r\n")
		switch {
		case strings.HasPrefix(text, "SSH-2.0-"), strings.HasPrefix(text, "SSH-1.99-"):
			if software = shownName(text); len(software) != len(text) {
				return "", sshOffer{}, errNotSSH
			}
		case strings.HasPrefix(text, "SSH-"):
			return "", sshOffer{}, errors.New("the server offers only the old protocol SSH 1, which nobody should use")
		}
	}
	if _, err := io.WriteString(conn, "SSH-2.0-QuantumCheck\r\n"); err != nil {
		return "", sshOffer{}, errNotSSH
	}
	for range sshEarlyMessages {
		message, err := readSSHPacket(reader)
		if err != nil {
			return "", sshOffer{}, err
		}
		switch message[0] {
		case sshIgnore, sshDebug:
			continue
		case sshKexInit:
			offer, err := parseKexInit(message)
			return software, offer, err
		}
		return "", sshOffer{}, errors.New("the server ended the connection before it sent its list of methods")
	}
	return "", sshOffer{}, errSSHMalformed
}

// ReadSSHClient reads which key exchanges an SSH program offers, in its order.
// A program sends this list before anything is encrypted (RFC 4253, section
// 7.1). The connection cannot be used for anything else after it.
func ReadSSHClient(conn io.ReadWriter) (software string, exchanges []string, err error) {
	software, offer, err := readSSHOffer(conn)
	return software, offer.exchanges, err
}

// SSHExchange says what the name of a key exchange means.
func SSHExchange(name string) engine.Observation { return sshExchange(name) }

// SSHKey is the same for the kind of a key.
func SSHKey(name string) engine.Observation { return sshKey(name) }

// readSSHPacket gives the payload of one packet without encryption, which has
// at least one byte.
func readSSHPacket(reader io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(reader, head[:]); err != nil {
		return nil, errors.New("the server closed the connection before it sent its list of methods")
	}
	length, padding := binary.BigEndian.Uint32(head[:4]), uint32(head[4])
	if length > sshLongestPacket-4 || length < 12 || padding < 4 || padding+2 > length {
		return nil, errSSHMalformed
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(reader, body); err != nil {
		return nil, errSSHMalformed
	}
	return body[:length-1-padding], nil
}

func parseKexInit(message []byte) (sshOffer, error) {
	const cookie = 16
	if len(message) < 1+cookie {
		return sshOffer{}, errSSHMalformed
	}
	rest := message[1+cookie:]
	var lists [10][]string
	for i := range lists {
		if len(rest) < 4 {
			return sshOffer{}, errSSHMalformed
		}
		size := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(size) > uint64(len(rest)) {
			return sshOffer{}, errSSHMalformed
		}
		list, valid := nameList(string(rest[:size]))
		if !valid {
			return sshOffer{}, errSSHMalformed
		}
		lists[i], rest = list, rest[size:]
	}
	if len(rest) != 5 || len(lists[0]) == 0 { // A flag and a reserved number.
		return sshOffer{}, errSSHMalformed
	}
	both := func(a, b []string) []string { // To the server and from it.
		for _, name := range b {
			if !slices.Contains(a, name) {
				a = append(a, name)
			}
		}
		return a
	}
	exchanges := slices.DeleteFunc(lists[0], func(name string) bool {
		// These say what a server can do, and are no method.
		return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-") || strings.HasPrefix(name, "kexguess2@")
	})
	return sshOffer{exchanges, lists[1], both(lists[2], lists[3]), both(lists[4], lists[5])}, nil
}

func nameList(text string) ([]string, bool) {
	list := []string{}
	if text == "" {
		return list, true
	}
	for name := range strings.SplitSeq(text, ",") {
		if name == "" || len(name) > sshLongestName || strings.IndexFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return nil, false
		}
		list = append(list, name)
	}
	return list, true
}

const (
	sshOffered   = "post quantum key exchange offered by the server; a client gets it only when it knows it too"
	sshClassical = "classical key exchange offered by the server"
	sshOlder     = "classical key exchange still offered for clients that do not know a post quantum one"
	sshUnknown   = "key exchange offered by the server that this check does not know"
	sshHostKey   = "classical signature that proves the identity of the server; it cannot be recorded today and broken later, so key exchange comes first"
	sshOldHash   = "method with SHA-1 offered by the server, which is weak today"
	sshDraft     = "early version of a post quantum key exchange offered by the server; later versions of the method replaced it"
)

// sshModern is in the guide for OpenSSH, with its source.
const sshModern = "use mlkem768x25519-sha256, which OpenSSH has from version 9.9 on"

// sshExchange is what the name of a key exchange says: RFC 4253, 5656, 8268,
// 8731 and 9142, the list of IANA for SSH, and the names of OpenSSH and Open
// Quantum Safe. A sign at the start of the name is enough for the methods of
// GSS-API, which add a hash of the login method (RFC 8732).
func sshExchange(name string) engine.Observation {
	name = strings.TrimPrefix(strings.ToLower(name), "gss-")
	item := engine.Observation{}
	has := func(part string) bool { return strings.Contains(name, part) }
	starts := func(part string) bool { return strings.HasPrefix(name, part) }
	switch {
	case has("mlkem"), has("ml-kem"):
		item.Algorithm = "ML-KEM"
		for _, size := range []string{"1024", "768", "512"} {
			if has("mlkem"+size) || has("ml-kem-"+size) {
				item.Parameter = size
				break
			}
		}
	case has("sntrup4591761"):
		item.Algorithm, item.Parameter = "NTRU Prime", "4591761" // Before sntrup761.
	case has("sntrup"):
		item.Algorithm = "NTRU Prime"
	case has("kyber"):
		item.Algorithm = "Kyber"
	case has("frodokem"), has("bike"), has("hqc"), has("mceliece"):
		// Often together with a classical method, so the rest of the name is not
		// all that protects the connection.
	case starts("curve25519-"):
		item.Algorithm = "X25519"
	case starts("curve448-"):
		item.Algorithm, item.Parameter = "ECC", "x448"
	case starts("ecdh-sha2-nistp"), starts("nistp"):
		item.Algorithm = "ECC"
		for _, size := range []string{"256", "384", "521"} {
			if has("nistp" + size) {
				item.Parameter = "P-" + size
				item.Bits, _ = strconv.Atoi(size)
			}
		}
	case starts("ecdh-"), starts("ecmqv-"):
		item.Algorithm = "ECC"
	case starts("diffie-hellman-"), starts("group"), starts("gex-"):
		item.Algorithm = "DH"
		_, group, _ := strings.Cut(name, "group")
		number, _, _ := strings.Cut(group, "-")
		item.Bits = map[string]int{"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}[number]
	case starts("rsa1024-"):
		item.Algorithm, item.Bits = "RSA", 1024
	case starts("rsa2048-"):
		item.Algorithm, item.Bits = "RSA", 2048
	}
	return item
}

// sshKey is what the name of a host key method says. The curve is in the name
// of ECDSA. The size of an RSA or DSA key is not.
func sshKey(name string) engine.Observation {
	name = strings.ToLower(name)
	has := func(part string) bool { return strings.Contains(name, part) }
	switch {
	case has("mldsa"), has("ml-dsa"):
		item := engine.Observation{Algorithm: "ML-DSA"}
		for _, size := range []string{"44", "65", "87"} {
			if has("mldsa"+size) || has("mldsa-"+size) || has("ml-dsa-"+size) {
				item.Parameter = size
			}
		}
		return item
	case has("slhdsa"), has("slh-dsa"):
		return engine.Observation{Algorithm: "SLH-DSA"}
	case has("falcon"), has("sphincs"), has("dilithium"), has("mayo"):
		return engine.Observation{} // Also with a classical one, as in rsa3072-falcon512.
	case has("rsa"):
		return engine.Observation{Algorithm: "RSA"}
	case has("ecdsa"):
		for _, size := range []string{"256", "384", "521"} {
			if has("nistp" + size) {
				return engine.Observation{Algorithm: "ECC", Parameter: "P-" + size}
			}
		}
		return engine.Observation{Algorithm: "ECC"}
	case has("ed25519"):
		return engine.Observation{Algorithm: "Ed25519"}
	case has("ed448"):
		return engine.Observation{Algorithm: "ECC", Parameter: "ed448"}
	case has("ssh-dss"):
		return engine.Observation{Algorithm: "DSA"}
	}
	return engine.Observation{}
}

// oldSSHHash says if a key exchange or a host key method uses SHA-1.
func oldSSHHash(name string) bool {
	name = strings.ToLower(name)
	if strings.Contains(name, "-sha1") {
		return true
	}
	name = strings.TrimPrefix(name, "x509v3-sign-")
	for _, old := range []string{"ssh-rsa", "ssh-dss", "x509v3-ssh-rsa", "x509v3-ssh-dss"} {
		if name == old || strings.HasPrefix(name, old+"-cert-") {
			return true
		}
	}
	return false
}

// judgeSSH turns the lists into findings. Names for the same method are one
// finding, such as the two of X25519.
func judgeSSH(run *engine.Run, seen *engine.SSHObservation) {
	var found []engine.Observation
	add := func(item engine.Observation, name string) {
		for i := range found {
			same := &found[i]
			if same.Algorithm == item.Algorithm && same.Parameter == item.Parameter && same.Bits == item.Bits && same.Purpose == item.Purpose && same.Reason == item.Reason {
				if !slices.Contains(same.OfferedNames, name) {
					same.OfferedNames = append(same.OfferedNames, name)
				}
				return
			}
		}
		item.OfferedNames = []string{name}
		found = append(found, item)
	}
	old := func(purpose, algorithm, reason, name string) {
		add(engine.Observation{Purpose: purpose, Algorithm: algorithm, Result: engine.AtRisk, Reason: reason}, name)
	}

	isNew := func(item engine.Observation) bool {
		return item.Algorithm == "ML-KEM" || item.Algorithm == "NTRU Prime" && item.Parameter == ""
	}
	isEarly := func(item engine.Observation) bool {
		return item.Algorithm == "Kyber" || item.Algorithm == "NTRU Prime" && item.Parameter != ""
	}
	modern, draft := "", ""
	for _, name := range seen.KeyExchanges {
		switch item := sshExchange(name); {
		case isNew(item) && modern == "":
			modern = name
		case isEarly(item) && draft == "":
			draft = name
		}
	}
	for _, name := range seen.KeyExchanges {
		item := sshExchange(name)
		item.Purpose = "key_establishment"
		switch {
		case isNew(item):
			item.Result, item.Reason = engine.Ready, sshOffered
		case isEarly(item):
			item.Result, item.Reason = engine.Unknown, sshDraft
		case item.Algorithm == "":
			item.Result, item.Reason = engine.Unknown, sshUnknown
		case modern != "":
			item.Result, item.Reason = engine.AtRisk, sshOlder
		default:
			item.Result, item.Reason, item.Fix = engine.AtRisk, sshClassical, "openssh"
			item.ReplaceWith = sshModern
		}
		add(item, name)
		if oldSSHHash(name) {
			old("key_establishment", "SHA-1", sshOldHash, name)
		}
	}
	for _, name := range seen.HostKeys {
		item := sshKey(name)
		item.Purpose = "signature"
		switch {
		case engine.NewMethod(item.Algorithm):
			item.Result, item.Reason = engine.Ready, "post quantum signature for the identity of the server, offered by the server"
		case item.Algorithm == "":
			item.Result, item.Reason = engine.Unknown, "host key method offered by the server that this check does not know"
		default:
			item.Result, item.Reason = engine.AtRisk, sshHostKey
		}
		add(item, name)
		if oldSSHHash(name) {
			old("signature", "SHA-1", sshOldHash, name)
		}
	}
	for _, name := range seen.Ciphers {
		switch lower := strings.ToLower(name); {
		case lower == "none":
			old("unknown", engine.NoEncryption, "the server offers a connection without encryption", name)
		case strings.HasPrefix(lower, "3des"):
			old("unknown", "3DES", "old cipher offered by the server", name)
		case strings.HasPrefix(lower, "des-"):
			old("unknown", "DES", "old cipher offered by the server", name)
		case strings.HasPrefix(lower, "arcfour"):
			old("unknown", "RC4", "old cipher offered by the server", name)
		}
	}
	for _, name := range seen.MACs {
		switch lower := strings.ToLower(name); {
		case lower == "none":
			old("mac", engine.NoMessageCheck, "the server offers a connection without a message check", name)
		case strings.HasPrefix(lower, "hmac-sha1"):
			old("mac", "HMAC-SHA-1", "old message check offered by the server", name)
		case strings.HasPrefix(lower, "hmac-md5"):
			old("mac", "MD5", "old message check offered by the server", name)
		}
	}

	seen.Result, seen.Reason = engine.Unknown, sshUnknown
	for _, item := range found {
		item.Source, item.Kind, item.Confidence, item.Locator = "ssh_server", "OBSERVED", "CONFIRMED", seen.Server
		if item.Purpose == "key_establishment" && item.Result == engine.AtRisk && seen.Result == engine.Unknown {
			seen.Result, seen.Reason = engine.AtRisk, sshClassical
		}
		switch {
		case item.Algorithm == "SHA-1", item.Purpose == "mac":
			item.ReplaceWith, item.Fix = engine.Replacement(item), "openssh"
		case item.Purpose == "unknown": // A cipher.
			item.ReplaceWith, item.Fix = "remove it, and use AES-GCM or ChaCha20-Poly1305", "openssh"
		case engine.WeakKey(item):
			item.ReplaceWith, item.Fix = "remove it, because it is too small today; "+sshModern, "openssh"
		}
		run.Add(item)
	}
	switch {
	case modern != "":
		seen.Result, seen.Reason = engine.Ready, sshOffered
	case draft != "":
		seen.Result, seen.Reason = engine.Unknown, sshDraft
	}
}
