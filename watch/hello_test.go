// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"slices"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// helloOf gives the first message that a TLS program of Go sends.
func helloOf(t testing.TB, config *tls.Config) []byte {
	t.Helper()
	ours, theirs := net.Pipe()
	go func() { _ = tls.Client(theirs, config).Handshake() }()
	defer theirs.Close()
	defer ours.Close()
	var first firstMessage
	var out []byte
	buffer := make([]byte, 700)
	for {
		count, err := ours.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, buffer[:count]...)
		if first.add(buffer[:count]) {
			return out
		}
	}
}

func TestReadOffer(t *testing.T) {
	hello := helloOf(t, &tls.Config{ServerName: "www.example.com", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}})
	check := func(name string, first *firstMessage) {
		t.Helper()
		got, ok := readOffer(first.message)
		if first.kind != isHello || !ok || got.server != "www.example.com" || !got.offersNew() || !slices.Contains(got.versions, tls.VersionTLS13) {
			t.Fatalf("%s: got %+v, %v", name, got, ok)
		}
	}
	for cut := range hello {
		var first firstMessage
		if first.add(hello[:cut]) {
			t.Fatalf("done after %d of %d bytes", cut, len(hello))
		}
		if !first.add(hello[cut:]) {
			t.Fatalf("not done after all bytes, cut at %d", cut)
		}
		check("two pieces", &first)
		if first.size != len(hello) {
			t.Fatalf("size %d, not %d", first.size, len(hello))
		}
	}
	// One message in several records.
	var parts []byte
	for rest := hello[5:]; len(rest) != 0; {
		part := rest[:min(300, len(rest))]
		rest = rest[len(part):]
		parts = append(binary.BigEndian.AppendUint16(append(parts, recordHandshake, 3, 1), uint16(len(part))), part...)
	}
	var first firstMessage
	for i := range parts {
		first.add(parts[i : i+1])
	}
	check("several records", &first)
}

// message builds one with these extensions.
func message(kind byte, body []byte, extensions ...[]byte) []byte {
	all := bytes.Join(extensions, nil)
	body = append(binary.BigEndian.AppendUint16(slices.Clone(body), uint16(len(all))), all...)
	return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func extension(number uint16, content ...byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, number)
	return append(binary.BigEndian.AppendUint16(out, uint16(len(content))), content...)
}

func TestMadeUpNumbersAreLeftOut(t *testing.T) {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	got, ok := readOffer(message(clientHello, body,
		extension(0x1a1a), extension(extensionGroups, 0, 6, 0x4a, 0x4a, 0x63, 0x99, 0, 29), extension(extensionVersions, 6, 0xaa, 0xaa, 3, 4, 3, 3)))
	if !ok || !slices.Equal(got.names(), []string{"X25519Kyber768Draft00", "X25519"}) || !slices.Equal(got.versions, []uint16{0x0304, 0x0303}) || got.offersNew() {
		t.Fatalf("got %+v, %v", got, ok)
	}
}

func TestReadChoice(t *testing.T) {
	answer := func(random []byte, extensions ...[]byte) []byte {
		body := append([]byte{3, 3}, random...)
		return message(serverHello, append(body, 0, 0x13, 1, 0), extensions...)
	}
	version, ordinary := extension(extensionVersions, 3, 4), make([]byte, 32)
	offered := offer{versions: []uint16{tls.VersionTLS13}, groups: []uint16{uint16(tls.X25519MLKEM768), 29}}
	for name, test := range map[string]struct {
		message                   []byte
		result, reason, algorithm string
	}{
		"ordinary":              {answer(ordinary, version, extension(extensionKeyShare, 0x11, 0xec, 0, 1, 9)), engine.Ready, reasonReady, "X25519MLKEM768"},
		"asks to begin again":   {answer(askAgain[:], version, extension(extensionKeyShare, 0x11, 0xec)), engine.Ready, reasonReady, "X25519MLKEM768"},
		"again without a group": {answer(askAgain[:], version), engine.Unknown, reasonAgain, ""},
		"with SM2":              {answer(ordinary, version, extension(extensionKeyShare, 0x11, 0xee, 0, 1, 9)), engine.Ready, reasonReady, "curveSM2MLKEM768"},
		"Brainpool":             {answer(ordinary, version, extension(extensionKeyShare, 0, 31, 0, 1, 9)), engine.AtRisk, reasonServer, "ECC"},
		"goes on":               {answer(ordinary, version), engine.Unknown, reasonContinued, ""},
		"alone":                 {answer(ordinary, version, extension(extensionKeyShare, 2, 1, 0, 1, 9)), engine.Ready, reasonReady, "ML-KEM"},
		"draft":                 {answer(ordinary, version, extension(extensionKeyShare, 0x63, 0x99, 0, 1, 9)), engine.Unknown, reasonDraft, "Kyber"},
		"finite field":          {answer(ordinary, version, extension(extensionKeyShare, 1, 1, 0, 1, 9)), engine.AtRisk, reasonServer, "DH"},
		"not known":             {answer(ordinary, version, extension(extensionKeyShare, 0x7f, 1, 0, 1, 9)), engine.Unknown, reasonOtherGroup, ""},
		"before TLS 1.2":        {append([]byte{serverHello, 0, 0, 38, 3, 1}, append(ordinary, 0, 0, 0x2f, 0)...), engine.AtRisk, reasonOldServer, "legacy TLS"},
	} {
		got, ok := readChoice(test.message)
		if !ok {
			t.Fatalf("%s could not be read", name)
		}
		if out := judge("www.example.com", offered, 1500, got); out.connection.Result != test.result || out.connection.Reason != test.reason || out.algorithm != test.algorithm {
			t.Fatalf("%s: got %+v", name, out)
		}
	}
}

func TestOtherFirstBytes(t *testing.T) {
	for text, want := range map[string]kindOf{
		"GET / HTTP/1.1\r\n": isOther, "SSH-2.0-Example\r\n": isOther, "\x16\x03\x01\xff\xff": isOther, "\x16\x03\x01\x00\x00": isOther,
		"\x15\x03\x03\x00\x02\x02\x28": isAlert, "\x16\x03\x01\x00\x04\x01\xff\xff\xff": isOther, "\x16\x03": needMore, "": needMore,
		"\x15\x03\x03\x00\x02\x01\x70": needMore, "\x15\x03\x03\x00\x02\x01\x00": isAlert,
	} {
		var first firstMessage
		if first.add([]byte(text)); first.kind != want {
			t.Errorf("%q: got %v, not %v", text, first.kind, want)
		}
	}
}

// A server can take the key that is there, so the order of the program counts.
func TestKeyOnlyForAnOlderOne(t *testing.T) {
	late := offer{versions: []uint16{tls.VersionTLS13}, groups: []uint16{29, uint16(tls.X25519MLKEM768)}, keys: []uint16{29}}
	if got := judge("www.example.com", late, 500, choice{version: tls.VersionTLS13, group: 29}); got.connection.Reason != reasonOldFirst || got.connection.Change != engine.ChangeProgram {
		t.Fatalf("got %+v", got)
	}
	// Here the server did not want the key, and asked for another old one.
	if got := judge("www.example.com", late, 500, choice{version: tls.VersionTLS13, group: 24, again: true}); got.connection.Reason != reasonServer || got.connection.Change != engine.ChangeServer {
		t.Fatalf("got %+v", got)
	}
	late.keys = append(late.keys, uint16(tls.X25519MLKEM768))
	if got := judge("www.example.com", late, 500, choice{version: tls.VersionTLS13, group: 29}); got.connection.Reason != reasonServer {
		t.Fatalf("got %+v", got)
	}
}

func TestTLSVisitorRules(t *testing.T) {
	now, before := []uint16{tls.VersionTLS13, tls.VersionTLS12}, []uint16{tls.VersionTLS12}
	modern := uint16(tls.X25519MLKEM768)
	for name, test := range map[string]struct {
		offer             offer
		reason, algorithm string
	}{
		"new first":            {offer{versions: now, groups: []uint16{29, modern}, keys: []uint16{modern}}, reasonVisitorNew, "X25519MLKEM768"},
		"new without a key":    {offer{versions: now, groups: []uint16{29, modern}, keys: []uint16{29}}, reasonVisitorKey, "X25519"},
		"new without TLS 1.3":  {offer{versions: before, groups: []uint16{modern, 29}}, reasonVisitorOld, "X25519"},
		"very old":             {offer{versions: before, groups: []uint16{14, 13, 23}}, reasonVisitorOld, "ECC"},
		"no groups":            {offer{versions: before}, reasonVisitorOld, "TLS"},
		"draft, then an older": {offer{versions: now, groups: []uint16{0x6399, 29}, keys: []uint16{0x6399, 29}}, reasonVisitorOld, "X25519"},
		"not known":            {offer{versions: now, groups: []uint16{0x7f01}}, reasonVisitorOdd, ""},
	} {
		if got := tlsVisitor("this computer", test.offer, 500); got.connection.Reason != test.reason || got.algorithm != test.algorithm {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// A visitor cannot fill the report with numbers that nobody knows.
func TestManyNumbers(t *testing.T) {
	var many []uint16
	for number := range 30000 {
		many = append(many, uint16(number+0x7000))
	}
	got := offer{groups: append(many, 29, 29)}.names()
	if len(got) != 10 || got[0] != "number 28672" || got[8] != "X25519" || got[9] != "and 29992 more" {
		t.Fatalf("got %q", got)
	}
}

func TestNames(t *testing.T) {
	for _, test := range [][3]string{
		{"www.example.com:443", "", "www.example.com"}, {"www.example.com:8443", "", "www.example.com:8443"},
		{"192.0.2.7:443", "www.example.com", "www.example.com"}, {"[2001:db8::7]:443", "", "2001:db8::7"},
		{"www.example.com:443", "front.example.com", "www.example.com"}, {"\x1b[31mwww.example.com:443", "", "[31mwww.example.com:443"},
	} {
		if got := serverName(test[0], test[1]); got != test[2] {
			t.Errorf("%q: got %q", test[0], got)
		}
	}
}

func FuzzFirstMessage(f *testing.F) {
	f.Add(helloOf(f, &tls.Config{ServerName: "www.example.com"}), 5)
	f.Add([]byte("\x15\x03\x03\x00\x02\x02\x28"), 1)
	f.Fuzz(func(t *testing.T, data []byte, cut int) {
		cut = min(max(cut, 0), len(data))
		var first firstMessage
		first.add(data[:cut])
		first.add(data[cut:])
		readOffer(first.message)
		readChoice(first.message)
		readOffer(data)
		readChoice(data)
	})
}
