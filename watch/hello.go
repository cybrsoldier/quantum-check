// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"slices"
)

// The first message of each side of a TLS connection is sent before anything
// is encrypted (RFC 8446, section 4.1). It says which key exchanges a program
// offers, and which one the server took. Nothing after it is read.

const (
	recordAlert     = 21
	recordHandshake = 22

	clientHello = 1
	serverHello = 2

	warning     = 1 // The level of an alert before TLS 1.3.
	closeNotify = 0

	extensionServerName = 0
	extensionGroups     = 10
	extensionVersions   = 43
	extensionKeyShare   = 51

	// A record holds up to 16 KiB and a little more for the version before TLS
	// 1.3 (RFC 8446, section 5.1). A first message can be longer than one
	// record. The largest one known, with every new method, has about 5 KB, so
	// this is no limit that a real program reaches.
	longestRecord = 1<<14 + 256
	longestHello  = 1 << 17
)

// kindOf says what the bytes read so far are.
type kindOf int

const (
	needMore kindOf = iota
	isHello
	isAlert
	isOther // No TLS, or nothing that can be read.
)

// A firstMessage collects the bytes of one side until its first handshake
// message is whole. One message can come in several records, and one record in
// several pieces.
type firstMessage struct {
	raw     []byte // Records that are not whole yet.
	message []byte // What the records hold.
	size    int    // All bytes up to the end of the message, as they were sent.
	kind    kindOf
	begin   []byte // The first bytes of something else.
}

// add takes the next bytes, and says if the collecting is over.
func (f *firstMessage) add(data []byte) bool {
	if f.kind != needMore {
		return true
	}
	f.raw = append(f.raw, data...)
	for f.kind == needMore {
		if len(f.raw) != 0 && f.raw[0] != recordHandshake && f.raw[0] != recordAlert || len(f.raw) > 1 && f.raw[1] != 3 {
			f.kind = isOther
			break
		}
		if len(f.raw) < 5 {
			return false
		}
		length := int(binary.BigEndian.Uint16(f.raw[3:]))
		if length == 0 || length > longestRecord {
			f.kind = isOther
			break
		}
		if len(f.raw) < 5+length {
			return false
		}
		if f.raw[0] == recordAlert {
			if length == 2 && f.raw[5] == warning && f.raw[6] != closeNotify {
				f.raw = f.raw[5+length:] // The connection goes on after it.
				continue
			}
			f.kind = isAlert
			break
		}
		f.message = append(f.message, f.raw[5:5+length]...)
		f.size += 5 + length
		f.raw = f.raw[5+length:]
		if len(f.message) < 4 {
			continue
		}
		whole := 4 + int(f.message[1])<<16 + int(f.message[2])<<8 + int(f.message[3])
		switch {
		case whole > longestHello:
			f.kind = isOther
		case len(f.message) >= whole:
			f.message, f.kind = f.message[:whole], isHello
		}
	}
	if f.kind == isOther {
		f.begin = f.raw
	}
	f.raw = nil
	return true
}

// A reader takes fields from the start of a message. After a field that is not
// whole, failed stays true and every further field is empty.
type reader struct {
	rest   []byte
	failed bool
}

func (r *reader) take(count int) []byte {
	if r.failed || count > len(r.rest) {
		r.failed, r.rest = true, nil
		return nil
	}
	field := r.rest[:count]
	r.rest = r.rest[count:]
	return field
}

func (r *reader) number(size int) int {
	value := 0
	for _, one := range r.take(size) {
		value = value<<8 | int(one)
	}
	return value
}

// field takes a field with its length in front.
func (r *reader) field(lengthBytes int) []byte { return r.take(r.number(lengthBytes)) }

func (r *reader) numbers() []uint16 {
	var list []uint16
	for len(r.rest) >= 2 {
		list = append(list, uint16(r.number(2)))
	}
	return list
}

// extensions calls each with the number and the content of every extension.
func (r *reader) extensions(each func(number int, content *reader)) {
	if len(r.rest) == 0 {
		return // Before TLS 1.2 a hello can end without them.
	}
	list := reader{rest: r.field(2)}
	for len(list.rest) != 0 && !list.failed {
		number := list.number(2)
		content := list.field(2)
		if !list.failed {
			each(number, &reader{rest: content})
		}
	}
	r.failed = r.failed || list.failed
}

// An offer is what a program says it can do.
type offer struct {
	server   string // The name of the server, when it is there.
	versions []uint16
	groups   []uint16
	keys     []uint16 // The groups that it sends a key for at once.
}

// readOffer reads a ClientHello.
func readOffer(message []byte) (offer, bool) {
	out := offer{}
	r := reader{rest: message}
	if r.number(1) != clientHello {
		return out, false
	}
	r.number(3)
	oldest := uint16(r.number(2))
	r.take(32)
	r.field(1) // An identifier of an earlier connection.
	r.field(2) // The cipher suites.
	r.field(1) // The compression methods.
	r.extensions(func(number int, content *reader) {
		switch number {
		case extensionServerName:
			names := reader{rest: content.field(2)}
			if names.number(1) == 0 {
				out.server = plainName(string(names.field(2)))
			}
		case extensionGroups:
			out.groups = (&reader{rest: content.field(2)}).numbers()
		case extensionVersions:
			out.versions = (&reader{rest: content.field(1)}).numbers()
		case extensionKeyShare:
			for keys := (reader{rest: content.field(2)}); len(keys.rest) != 0; {
				group := uint16(keys.number(2))
				if keys.field(2); !keys.failed {
					out.keys = append(out.keys, group)
				}
			}
		}
	})
	if r.failed {
		return offer{}, false
	}
	// Browsers put in made up numbers, so that servers learn to skip what they
	// do not know (RFC 8701).
	out.groups = slices.DeleteFunc(out.groups, madeUp)
	out.versions, out.keys = slices.DeleteFunc(out.versions, madeUp), slices.DeleteFunc(out.keys, madeUp)
	if len(out.versions) == 0 {
		out.versions = []uint16{oldest}
	}
	return out, true
}

func madeUp(number uint16) bool { return number&0x0f0f == 0x0a0a && number>>8 == number&0xff }

// offersNew says if the program knows a post quantum key exchange. All of them
// need TLS 1.3.
func (o offer) offersNew() bool {
	return slices.ContainsFunc(o.groups, newGroup) && slices.Contains(o.versions, tls.VersionTLS13)
}

// asksOldFirst says if the program knows a new key exchange and sends a key
// only for older ones. A server that knows both can take the key that is there,
// because that saves a round trip (RFC 8446, section 4.2.8).
func (o offer) asksOldFirst() bool {
	return o.offersNew() && len(o.keys) != 0 && !slices.ContainsFunc(o.keys, newGroup)
}

// A choice is what the server took.
type choice struct {
	version uint16
	group   uint16 // Only TLS 1.3 says it here.
	cipher  uint16
	again   bool // The server asks the program to begin again.
}

// The content of a random field that asks for it (RFC 8446, section 4.1.3).
var askAgain = sha256.Sum256([]byte("HelloRetryRequest"))

// readChoice reads a ServerHello. A server that asks the program to begin
// again names its group in the same place (RFC 8446, section 4.2.8), and then
// has to stay with it.
func readChoice(message []byte) (choice, bool) {
	r := reader{rest: message}
	if r.number(1) != serverHello {
		return choice{}, false
	}
	r.number(3)
	out := choice{version: uint16(r.number(2))}
	out.again = bytes.Equal(r.take(32), askAgain[:])
	r.field(1)
	out.cipher = uint16(r.number(2))
	r.number(1)
	r.extensions(func(number int, content *reader) {
		switch number {
		case extensionVersions:
			out.version = uint16(content.number(2))
		case extensionKeyShare:
			out.group = uint16(content.number(2))
		}
	})
	return out, !r.failed
}

// newGroup says if a key exchange is a published post quantum one: ML-KEM
// together with an elliptic curve, or alone. The numbers are those of IANA.
func newGroup(group uint16) bool {
	switch group {
	case 512, 513, 514, uint16(tls.SecP256r1MLKEM768), uint16(tls.X25519MLKEM768), uint16(tls.SecP384r1MLKEM1024), 4590:
		return true
	}
	return false
}

// draftGroup says if it is one with the early draft of ML-KEM.
func draftGroup(group uint16) bool { return group == 0x6399 || group == 0x639a }

var groupNames = map[uint16]string{
	1: "sect163k1", 2: "sect163r1", 3: "sect163r2", 4: "sect193r1", 5: "sect193r2", 6: "sect233k1", 7: "sect233r1", 8: "sect239k1",
	9: "sect283k1", 10: "sect283r1", 11: "sect409k1", 12: "sect409r1", 13: "sect571k1", 14: "sect571r1", 15: "secp160k1", 16: "secp160r1",
	17: "secp160r2", 18: "secp192k1", 19: "secp192r1", 20: "secp224k1", 21: "secp224r1", 22: "secp256k1",
	26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1",
	31: "brainpoolP256r1tls13", 32: "brainpoolP384r1tls13", 33: "brainpoolP512r1tls13", 41: "curveSM2",
	23: "P-256", 24: "P-384", 25: "P-521", 29: "X25519", 30: "X448",
	256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
	512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
	uint16(tls.SecP256r1MLKEM768): "SecP256r1MLKEM768", uint16(tls.X25519MLKEM768): "X25519MLKEM768", uint16(tls.SecP384r1MLKEM1024): "SecP384r1MLKEM1024",
	4590:   "curveSM2MLKEM768",
	0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
}
