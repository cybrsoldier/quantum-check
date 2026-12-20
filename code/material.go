// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"path"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

func materialKind(name string) string {
	base := strings.ToLower(path.Base(name))
	switch path.Ext(base) {
	case ".pem", ".key":
		return "pem"
	case ".crt", ".cer":
		return "certificate"
	case ".der":
		return "der"
	case ".p12", ".pfx":
		return "pkcs12"
	case ".pub":
		return "ssh"
	}
	switch base {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
		return "pem"
	default:
		return ""
	}
}

func readHeaderLine(input io.Reader, limit int) ([]byte, error) {
	var line []byte
	var item [1]byte
	for len(line) < limit {
		_, err := io.ReadFull(input, item[:])
		if err != nil {
			return line, err
		}
		if item[0] == '\n' {
			return line, nil
		}
		line = append(line, item[0])
	}
	return nil, io.ErrShortBuffer
}

var privatePEM = map[string]string{
	"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECC", "DSA PRIVATE KEY": "DSA",
	"PRIVATE KEY": "PKCS#8", "ENCRYPTED PRIVATE KEY": "encrypted PKCS#8", "OPENSSH PRIVATE KEY": "OpenSSH",
}

func privateMarker(source, keyType string) engine.Observation {
	return engine.Observation{Source: source, Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "key_material",
		Algorithm: keyType, Result: engine.Unknown, Reason: "private key present; only the format marker was inspected"}
}

func scanMaterial(input io.Reader, kind string, size int64) (engine.Observation, string) {
	if kind == "certificate" {
		var marker [1]byte
		if _, err := io.ReadFull(input, marker[:]); err != nil {
			return engine.Observation{}, "empty certificate input"
		}
		input = io.MultiReader(bytes.NewReader(marker[:]), input)
		if marker[0] == 0x30 {
			kind = "der"
		} else {
			kind = "pem"
		}
	}
	switch kind {
	case "pem":
		return scanPEM(input, size)
	case "ssh":
		return scanSSH(input, size)
	case "pkcs12", "der":
		outer, err := readDERHeader(input)
		if err != nil || outer.tag != 0x30 || outer.length != size-int64(len(outer.raw)) {
			return engine.Observation{}, "unrecognized DER or PKCS#12 container"
		}
		first, err := readDERHeader(input)
		if err != nil || first.length > outer.length-int64(len(first.raw)) {
			return engine.Observation{}, "invalid DER container header"
		}
		if kind == "pkcs12" {
			var version [1]byte
			if first.tag != 2 || first.length != 1 {
				return engine.Observation{}, "unsupported PKCS#12 header"
			}
			if _, err := io.ReadFull(input, version[:]); err != nil || version[0] != 3 {
				return engine.Observation{}, "unsupported PKCS#12 version"
			}
			return engine.Observation{Source: "pkcs12_header", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "key_material",
				Algorithm: "PKCS#12", Result: engine.Unknown, Reason: "version 3 container; encrypted contents and keys were not opened"}, ""
		}
		if first.tag == 2 {
			var version [1]byte
			if first.length != 1 {
				return engine.Observation{}, "DER key identity is unknown; payload was not opened"
			}
			if _, err := io.ReadFull(input, version[:]); err != nil || version[0] > 1 {
				return engine.Observation{}, "DER key identity is unknown; payload was not opened"
			}
			next, err := readDERHeader(input)
			if err != nil {
				return engine.Observation{}, "DER private key format was incomplete"
			}
			switch next.tag {
			case 2:
				return privateMarker("der_header", "DER private key"), ""
			case 4:
				return privateMarker("der_header", "ECC"), ""
			case 0x30:
				return privateMarker("der_header", "PKCS#8"), ""
			default:
				return engine.Observation{}, "DER key identity is unknown; payload was not opened"
			}
		}
		if first.tag != 0x30 {
			return engine.Observation{}, "DER is outside certificate scope"
		}
		inner, err := readDERHeader(input)
		if err != nil || inner.length > first.length-int64(len(inner.raw)) {
			return engine.Observation{}, "invalid DER certificate header"
		}
		if inner.tag == 6 { // AlgorithmIdentifier can be a public or encrypted private key.
			return engine.Observation{}, "DER key identity is unknown; payload was not opened"
		}
		if inner.tag != 0xa0 && inner.tag != 2 {
			return engine.Observation{}, "DER is outside certificate scope"
		}
		body, err := io.ReadAll(input)
		all := append(outer.raw, first.raw...)
		all = append(all, inner.raw...)
		all = append(all, body...)
		if err != nil || int64(len(all)) != size {
			return engine.Observation{}, "DER certificate was incomplete"
		}
		return certificateObservation(all, "der_certificate")
	}
	return engine.Observation{}, "public key format is outside current scope"
}

type derHeader struct {
	tag    byte
	length int64
	raw    []byte
}

func readDERHeader(reader io.Reader) (derHeader, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return derHeader{}, err
	}
	length := int64(header[1])
	if header[1]&0x80 != 0 {
		count := int(header[1] & 0x7f)
		if count < 1 || count > 4 {
			return derHeader{}, io.ErrUnexpectedEOF
		}
		extended := make([]byte, count)
		if _, err := io.ReadFull(reader, extended); err != nil {
			return derHeader{}, err
		}
		length = 0
		for _, v := range extended {
			length = (length << 8) | int64(v)
		}
		header = append(header, extended...)
	}
	return derHeader{header[0], length, header}, nil
}

func scanPEM(input io.Reader, size int64) (engine.Observation, string) {
	// Read one line without a buffered prefetch. A private block terminates
	// inspection at the marker, before any encoded key body is read.
	header, err := readHeaderLine(input, int(min(size, 64)))
	if err != nil {
		return engine.Observation{}, "unrecognized PEM header"
	}
	kind, ok := strings.CutPrefix(strings.TrimSuffix(string(header), "\r"), "-----BEGIN ")
	kind, ended := strings.CutSuffix(kind, "-----")
	if !ok || !ended {
		return engine.Observation{}, "unrecognized PEM header"
	}
	if m, found := privatePEM[kind]; found {
		return privateMarker("pem_header", m), ""
	}
	if kind != "CERTIFICATE" && kind != "PUBLIC KEY" && kind != "RSA PUBLIC KEY" {
		return engine.Observation{}, "PEM format is outside public metadata scope"
	}
	closeMarker := "-----END " + kind + "-----"
	buffer := append(append([]byte(nil), header...), '\n')
	for int64(len(buffer)) < size {
		line, err := readHeaderLine(input, int(size-int64(len(buffer))+1))
		if bytes.HasPrefix(line, []byte("-----BEGIN ")) {
			return engine.Observation{}, "public PEM block did not close"
		}
		buffer = append(append(buffer, line...), '\n')
		if strings.TrimSuffix(string(line), "\r") == closeMarker {
			block, _ := pem.Decode(buffer)
			if block == nil || block.Type != kind {
				return engine.Observation{}, "invalid public PEM block"
			}
			if kind == "CERTIFICATE" {
				return certificateObservation(block.Bytes, "pem_certificate")
			}
			var key any
			if kind == "RSA PUBLIC KEY" {
				key, err = x509.ParsePKCS1PublicKey(block.Bytes)
			} else {
				key, err = x509.ParsePKIXPublicKey(block.Bytes)
			}
			if err != nil {
				return engine.Observation{}, "invalid public key"
			}
			return publicObservation("pem_public_key", key, block.Bytes), ""
		}
		if err != nil {
			break
		}
	}
	return engine.Observation{}, "public PEM block was incomplete"
}

func certificateObservation(der []byte, source string) (engine.Observation, string) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return engine.Observation{}, "invalid X.509 certificate"
	}
	item := publicObservation(source, cert.PublicKey, cert.Raw)
	item.NotBefore = cert.NotBefore.UTC().Format(engine.CertificateTime)
	item.NotAfter = cert.NotAfter.UTC().Format(engine.CertificateTime)
	item.Purpose = "peer_authentication"
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	item.KeyFingerprint = hex.EncodeToString(key[:])
	item.Subject, item.Issuer = distinguishedName(cert.Subject), distinguishedName(cert.Issuer)
	item.Signature, item.SelfSigned = cert.SignatureAlgorithm.String(), bytes.Equal(cert.RawIssuer, cert.RawSubject)
	return item, ""
}

// A longer name is cut. It is read from a file that anybody can have written.
const longestDistinguishedName = 1000

func distinguishedName(name pkix.Name) string {
	return printable(name.String(), longestDistinguishedName)
}

// weakSignature finds a certificate that somebody else signed with MD5 or
// SHA-1. Nobody relies on the signature of a self-signed one.
func weakSignature(item engine.Observation) (engine.Observation, bool) {
	algorithm := ""
	switch {
	case strings.Contains(item.Signature, "SHA1"):
		algorithm = "SHA-1"
	case strings.Contains(item.Signature, "MD5"):
		algorithm = "MD5"
	}
	return engine.Observation{Source: "certificate_signature", Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "signature",
		Algorithm: algorithm, Result: engine.AtRisk,
		Reason: "this certificate is signed with " + algorithm + ", which is weak today; replace it if it is in use"}, algorithm != "" && !item.SelfSigned
}

func publicObservation(source string, key any, encoded []byte) engine.Observation {
	fingerprint := sha256.Sum256(encoded)
	item := engine.Observation{Source: source, Kind: "OBSERVED", Confidence: "CONFIRMED", Purpose: "key_material",
		Algorithm: "unknown public key algorithm", Fingerprint: hex.EncodeToString(fingerprint[:]),
		Result: engine.Unknown, Reason: "public metadata only; installation, trust and runtime use are unobserved"}
	switch k := key.(type) {
	case *rsa.PublicKey:
		item.Algorithm, item.Bits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		item.Algorithm, item.Bits = "ECC", k.Params().BitSize
	case ed25519.PublicKey:
		item.Algorithm, item.Bits = "Ed25519", len(k)*8
	}
	if engine.SmallKey(item) {
		item.Result, item.Reason = engine.AtRisk, fmt.Sprintf("an RSA key of %d bits is weak today; replace it if it is in use", item.Bits)
	}
	return item
}

func sshString(raw []byte) ([]byte, []byte) {
	if len(raw) < 4 {
		return nil, nil
	}
	length := uint64(binary.BigEndian.Uint32(raw[:4]))
	if length > uint64(len(raw)-4) {
		return nil, nil
	}
	return raw[4 : 4+int(length)], raw[4+int(length):]
}

func scanSSH(input io.Reader, size int64) (engine.Observation, string) {
	// Read and validate the type before consuming the rest of a public line.
	var label []byte
	var one [1]byte
	for len(label) < 64 {
		if _, err := io.ReadFull(input, one[:]); err != nil {
			return engine.Observation{}, "missing OpenSSH public key"
		}
		if one[0] == ' ' || one[0] == '\t' {
			break
		}
		label = append(label, one[0])
	}
	kind := string(label)
	if kind != "ssh-rsa" && kind != "ssh-ed25519" && kind != "ecdsa-sha2-nistp256" &&
		kind != "ecdsa-sha2-nistp384" && kind != "ecdsa-sha2-nistp521" {
		return engine.Observation{}, "OpenSSH public key algorithm is outside the supported formats"
	}
	line, _ := readHeaderLine(input, int(size-int64(len(label))))
	fields := bytes.Fields(line)
	if len(fields) == 0 {
		return engine.Observation{}, "OpenSSH key body is missing"
	}
	data, err := base64.StdEncoding.DecodeString(string(fields[0]))
	if err != nil {
		return engine.Observation{}, "invalid OpenSSH public key encoding"
	}
	tag, rest := sshString(data)
	if string(tag) != kind {
		return engine.Observation{}, "OpenSSH key labels differ"
	}
	part, tail := sshString(rest)
	if kind == "ssh-ed25519" && len(part) == ed25519.PublicKeySize && len(tail) == 0 {
		return publicObservation("openssh_public", ed25519.PublicKey(part), data), ""
	}
	if kind == "ssh-rsa" && len(part) > 0 {
		n, remainder := sshString(tail)
		if len(n) > 0 && n[0]&0x80 == 0 && len(remainder) == 0 {
			key := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
			return publicObservation("openssh_public", key, data), ""
		}
	}
	if strings.HasPrefix(kind, "ecdsa-sha2-") && string(part) == strings.TrimPrefix(kind, "ecdsa-sha2-") {
		curve := map[string]elliptic.Curve{"nistp256": elliptic.P256(), "nistp384": elliptic.P384(), "nistp521": elliptic.P521()}[string(part)]
		point, remainder := sshString(tail)
		if curve != nil && len(remainder) == 0 {
			x, y := elliptic.Unmarshal(curve, point)
			if x != nil && y != nil {
				return publicObservation("openssh_public", &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, data), ""
			}
		}
	}
	return engine.Observation{}, "invalid OpenSSH public key body"
}
