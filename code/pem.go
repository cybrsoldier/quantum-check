// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	pemBegin      = "-----BEGIN "
	pemEnd        = "no more PEM blocks" // Never shown: the file ends here.
	noPEMBlock    = "unrecognized PEM header"
	pemParameters = "only parameters of a key, without the key"
	pemOther      = "PEM format is outside public metadata scope"
	pemUnknown    = "unknown PEM format; its contents and what comes after it were not inspected"
	pemUnclear    = "a private key or a block in an unusual place; what comes after it was not inspected"
	pemInvalid    = "invalid public PEM block"
	invalidKey    = "invalid public key"
	invalidCert   = "invalid X.509 certificate"
	afterKey      = "what can come after the private key was not inspected"
	blocksLeft    = "not every block in the file was inspected"
)

var privatePEM = map[string]string{
	"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECC", "DSA PRIVATE KEY": "DSA",
	"PRIVATE KEY": "PKCS#8", "ENCRYPTED PRIVATE KEY": "encrypted PKCS#8", "OPENSSH PRIVATE KEY": "OpenSSH",
}

// What these blocks hold is public, so the file can be read on after them.
var publicPEM = map[string]string{
	"EC PARAMETERS": pemParameters, "DSA PARAMETERS": pemParameters,
	"DH PARAMETERS": pemOther, "X9.42 DH PARAMETERS": pemOther, "CERTIFICATE REQUEST": pemOther, "NEW CERTIFICATE REQUEST": pemOther,
	"X509 CRL": pemOther, "X509 CERTIFICATE": pemOther, "TRUSTED CERTIFICATE": pemOther, "ATTRIBUTE CERTIFICATE": pemOther,
	"PGP PUBLIC KEY BLOCK": pemOther,
}

// readMaterial lists what a key or certificate file holds, and why a part of it
// was not inspected. A file with certificates can have many of them, with text
// in between. There is room for this many findings.
func readMaterial(input io.Reader, kind string, size int64, room int) ([]engine.Observation, []string) {
	blocks := &pemReader{input: input}
	var items []engine.Observation
	var gaps []string
	said := map[string]bool{"": true}
	note := func(gap string) {
		if !said[gap] {
			gaps, said[gap] = append(gaps, gap), true
		}
	}
	item, gap := scanMaterial(blocks, kind, size)
	for first := true; ; first = false {
		if len(items) >= room {
			note(blocksLeft)
			break
		}
		note(gap)
		if item.Source != "" {
			items = append(items, item)
		}
		if item.Source == "pem_header" && !first {
			note(afterKey)
		}
		if !anotherPEM(item, gap) {
			break
		}
		if item, gap = scanPEM(blocks, kind != "key"); gap == pemEnd {
			break
		}
	}
	if len(items) == 1 && items[0].Source == "pem_header" && len(gaps) == 2 && gaps[0] == pemParameters && gaps[1] == afterKey {
		gaps = nil // The usual file of an elliptic curve key: the curve and then the key.
	}
	return items, gaps
}

// anotherPEM says if the next block of a file may be looked for. After a
// private key, or a block whose contents are not known to be public, the rest
// could be a key body.
func anotherPEM(item engine.Observation, gap string) bool {
	switch gap {
	case "":
		return item.Source == "pem_certificate" || item.Source == "pem_public_key"
	case pemParameters, pemOther, pemInvalid, invalidKey, invalidCert:
		return true
	}
	return false
}

// pemReader reads text in small pieces. No piece is as long as the shortest
// first line of a block, and from a dash on it reads byte by byte up to the end
// of the next line without one. So nothing after such a first line is read
// before it is recognized. The first line of a file is read byte by byte too.
type pemReader struct {
	input  io.Reader
	buffer [len("-----BEGIN X-----") - 1]byte
	ahead  []byte
	secret bool // The file can hold a bare secret, so no byte too many is read.
	quick  bool // No dash is near.
	dash   bool // This line has one.
}

// Read is for other formats. It reads no more than it is asked for.
func (p *pemReader) Read(data []byte) (int, error) {
	if len(p.ahead) == 0 {
		return p.input.Read(data)
	}
	n := copy(data, p.ahead)
	p.ahead = p.ahead[n:]
	return n, nil
}

func (p *pemReader) next() (byte, error) {
	if len(p.ahead) == 0 {
		size := 1
		if p.quick && !p.secret {
			size = len(p.buffer)
		}
		n, err := io.ReadAtLeast(p.input, p.buffer[:size], 1)
		if err != nil {
			return 0, err
		}
		p.ahead = p.buffer[:n]
		p.quick = p.quick && bytes.IndexByte(p.ahead, '-') < 0
	}
	c := p.ahead[0]
	p.ahead = p.ahead[1:]
	p.dash = p.dash || c == '-'
	if c == '\n' {
		p.quick, p.dash = !p.dash && bytes.IndexByte(p.ahead, '-') < 0, false
	}
	return c, nil
}

// A pemLine is a line as far as it was read.
type pemLine struct {
	text   []byte
	filled bool // It has more than blanks.
	begins bool // It has a dash and the word BEGIN.
}

// add takes the next character and says if the line starts a private key now,
// in any spelling, or any block that is not at the start of the line.
func (l *pemLine) add(c byte) bool {
	l.text = append(l.text, c)
	l.filled = l.filled || strings.IndexByte(" \t\r\xef\xbb\xbf", c) < 0 // Or a byte order mark.
	switch c {
	case ' ':
		return len(l.text) > len(pemBegin) && bytes.HasSuffix(l.text, []byte(pemBegin))
	case 'N', 'n':
		l.begins = l.begins || endsWithWord(l.text, "-BEGIN") || endsWithWord(l.text, "- BEGIN")
	case 'E', 'e':
		return l.begins && endsWithWord(l.text, "PRIVATE")
	case 'T', 't':
		return l.begins && endsWithWord(l.text, "SECRET")
	}
	return false
}

func endsWithWord(text []byte, word string) bool {
	return len(text) >= len(word) && strings.EqualFold(string(text[len(text)-len(word):]), word)
}

// blockStart reads up to the first line of a block and gives its name. Text can
// come before it, such as a license or the name of a certificate, but not in a
// file made for a key: that can hold a bare secret, so reading stops at the
// first character that does not belong to a first line.
func (p *pemReader) blockStart(text bool) (string, string) {
	var line pemLine
	p.secret = !text
	for {
		c, err := p.next()
		if err != nil {
			if err == io.EOF && !line.begins && (text || !line.filled) {
				return "", pemEnd
			}
			return "", noPEMBlock
		}
		if c == '\n' {
			if line.begins && bytes.Contains(line.text, []byte(pemBegin)) {
				return "", pemUnclear
			}
			line = pemLine{text: line.text[:0]}
			continue
		}
		if c < ' ' && c != '\t' && c != '\r' {
			return "", noPEMBlock // It is not text.
		}
		blank := !line.filled
		private := line.add(c)
		start := string(line.text[:min(len(line.text), 100)])
		name, inBlock := strings.CutPrefix(start, pemBegin)
		switch {
		case inBlock && len(name) > len("-----") && strings.HasSuffix(name, "-----"):
			return strings.TrimSuffix(name, "-----"), ""
		case inBlock && len(name) > 64:
			return "", noPEMBlock
		case private && !inBlock, blank && c == '{', start == "PuTTY-User-Key-File":
			return "", pemUnclear // Keys of other programs, such as a JSON Web Key, or one that is moved in.
		case !text && !inBlock && line.filled && (len(line.text) > len(pemBegin) || !strings.HasPrefix(pemBegin, string(line.text))):
			return "", noPEMBlock
		}
	}
}

func scanPEM(input *pemReader, text bool) (engine.Observation, string) {
	// A private block terminates inspection at the marker, before any encoded
	// key body is read.
	kind, gap := input.blockStart(text)
	if gap != "" {
		return engine.Observation{}, gap
	}
	if m, found := privatePEM[kind]; found {
		_, _ = input.next() // The end of the line.
		return privateMarker("pem_header", m), ""
	}
	gap, skipped := publicPEM[kind]
	if !skipped && kind != "CERTIFICATE" && kind != "PUBLIC KEY" && kind != "RSA PUBLIC KEY" {
		return engine.Observation{}, pemUnknown
	}
	body := []byte(pemBegin + kind + "-----\n")
	for {
		line, err := input.bodyLine()
		if err == errNextBlock {
			return engine.Observation{}, "public PEM block did not close"
		}
		if string(bytes.TrimRight(line, " \t\r")) == "-----END "+kind+"-----" {
			if skipped {
				return engine.Observation{}, gap
			}
			return publicBlock(kind, append(body, bytes.TrimRight(line, " \t\r")...))
		}
		if err != nil {
			return engine.Observation{}, "public PEM block was incomplete"
		}
		body = append(append(body, line...), '\n')
	}
}

var errNextBlock = errors.New("another block starts")

// bodyLine reads a line of a public block. It stops where another block starts.
func (p *pemReader) bodyLine() ([]byte, error) {
	var line pemLine
	for {
		c, err := p.next()
		if err != nil || c == '\n' {
			return line.text, err
		}
		if line.add(c) || len(line.text) == len(pemBegin) && string(line.text) == pemBegin {
			return nil, errNextBlock
		}
	}
}

func publicBlock(kind string, text []byte) (engine.Observation, string) {
	block, _ := pem.Decode(text)
	if block == nil || block.Type != kind {
		return engine.Observation{}, pemInvalid
	}
	if kind == "CERTIFICATE" {
		return certificateObservation(block.Bytes, "pem_certificate")
	}
	var key any
	var err error
	if kind == "RSA PUBLIC KEY" {
		key, err = x509.ParsePKCS1PublicKey(block.Bytes)
	} else {
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
	}
	item := publicObservation("pem_public_key", key, block.Bytes)
	if kind == "PUBLIC KEY" && nameNewKey(&item, block.Bytes) {
		return item, ""
	}
	if err != nil {
		return engine.Observation{}, invalidKey
	}
	return item, ""
}
