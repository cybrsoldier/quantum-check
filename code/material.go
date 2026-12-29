// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"path"
	"regexp"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

func materialKind(name string) string {
	base := strings.ToLower(path.Base(name))
	switch path.Ext(base) {
	case ".pem":
		return "pem"
	case ".key":
		return "key"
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
		return "key"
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
		if blocks, ok := input.(*pemReader); ok {
			blocks.ahead = marker[:]
		} else {
			input = io.MultiReader(bytes.NewReader(marker[:]), input)
		}
		if marker[0] == 0x30 {
			kind = "der"
		} else {
			kind = "pem"
		}
	}
	switch kind {
	case "pem", "key":
		blocks, ok := input.(*pemReader)
		if !ok {
			blocks = &pemReader{input: input}
		}
		item, gap := scanPEM(blocks, kind == "pem")
		if gap == pemEnd {
			gap = noPEMBlock
		}
		return item, gap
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

func certificateObservation(der []byte, source string) (engine.Observation, string) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return engine.Observation{}, invalidCert
	}
	item := publicObservation(source, cert.PublicKey, cert.Raw)
	nameNewKey(&item, cert.RawSubjectPublicKeyInfo)
	item.NotBefore = cert.NotBefore.UTC().Format(engine.CertificateTime)
	item.NotAfter = cert.NotAfter.UTC().Format(engine.CertificateTime)
	item.Purpose = certificatePurpose(cert)
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	item.KeyFingerprint = hex.EncodeToString(key[:])
	item.Subject, item.Issuer = distinguishedName(cert.Subject), distinguishedName(cert.Issuer)
	item.Authority = cert.IsCA
	item.Certificate = cert.Raw
	item.Signature, item.SelfSigned = cert.SignatureAlgorithm.String(), bytes.Equal(cert.RawIssuer, cert.RawSubject)
	return item, ""
}

// hostName matches a common name such as localhost or *.example.com.
var hostName = regexp.MustCompile(`^(?:localhost|[\w*-]{1,63}(?:\.[\w-]{1,63})+)$`)

// certificatePurpose says what the key of a certificate does. That of an
// authority, or of one for code or mail, signs. The others prove who a server
// or a client is. Tools often mark a certificate that a server made for itself
// as an authority, so a name of a host comes first.
func certificatePurpose(cert *x509.Certificate) string {
	const proves, signs = "peer_authentication", "signature"
	if len(cert.DNSNames)+len(cert.IPAddresses) != 0 || hostName.MatchString(cert.Subject.CommonName) {
		return proves
	}
	if cert.IsCA {
		return signs
	}
	for _, use := range cert.ExtKeyUsage {
		if use == x509.ExtKeyUsageServerAuth || use == x509.ExtKeyUsageClientAuth || use == x509.ExtKeyUsageAny {
			return proves
		}
	}
	if len(cert.ExtKeyUsage) != 0 {
		return signs
	}
	return proves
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
	case *dsa.PublicKey:
		item.Algorithm, item.Bits = "DSA", k.P.BitLen()
	case *ecdh.PublicKey:
		item.Algorithm, item.Bits = "X25519", len(k.Bytes())*8 // The only one that a certificate library gives in this form.
	}
	if engine.SmallKey(item) {
		item.Result, item.Reason = engine.AtRisk, fmt.Sprintf("an RSA key of %d bits is weak today; replace it if it is in use", item.Bits)
	}
	return item
}

// The last numbers of the identifiers that NIST gave to the new signature
// methods, in 2.16.840.1.101.3.4.3, and to ML-KEM, in 2.16.840.1.101.3.4.4.
var (
	newSignatureKeys = map[int]string{17: "ML-DSA-44", 18: "ML-DSA-65", 19: "ML-DSA-87",
		20: "SLH-DSA-SHA2-128s", 21: "SLH-DSA-SHA2-128f", 22: "SLH-DSA-SHA2-192s", 23: "SLH-DSA-SHA2-192f", 24: "SLH-DSA-SHA2-256s", 25: "SLH-DSA-SHA2-256f",
		26: "SLH-DSA-SHAKE-128s", 27: "SLH-DSA-SHAKE-128f", 28: "SLH-DSA-SHAKE-192s", 29: "SLH-DSA-SHAKE-192f", 30: "SLH-DSA-SHAKE-256s", 31: "SLH-DSA-SHAKE-256f"}
	newAgreementKeys = map[int]string{1: "ML-KEM-512", 2: "ML-KEM-768", 3: "ML-KEM-1024"}
)

// nameNewKey names a post quantum key by the identifier in its public part.
// Most certificate libraries do not know these keys yet.
func nameNewKey(item *engine.Observation, public []byte) bool {
	var key struct {
		Method pkix.AlgorithmIdentifier
		Key    asn1.BitString
	}
	if rest, err := asn1.Unmarshal(public, &key); err != nil || len(rest) != 0 {
		return false
	}
	id := key.Method.Algorithm
	name := ""
	switch {
	case id.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}): // RFC 9708 and RFC 9802.
		name = "HSS"
	case id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 34}): // RFC 9802.
		name = "XMSS"
	case id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 35}):
		name = "XMSSMT"
	case len(id) != 9:
		return false
	case id[:8].Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}):
		name = newSignatureKeys[id[8]]
	case id[:8].Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4}):
		name = newAgreementKeys[id[8]]
	}
	rule, known := postQuantumMethod(name)
	known = known && len(key.Method.Parameters.FullBytes) == 0 && key.Key.BitLength%8 == 0 && newKeyFits(rule, key.Key.BitLength/8)
	if known {
		item.Algorithm, item.Parameter, item.Bits, item.Result, item.Reason = rule.algorithm, rule.parameter, 0, rule.result, rule.reason
	}
	return known
}

// newKeyFits says if a public key of a new method can have this many bytes:
// FIPS 203 table 3, FIPS 204 table 2 and FIPS 205 table 2. A key of HSS is the
// number of levels, two types, 16 bytes and a hash (RFC 8554, sections 5.3 and
// 6.1), and one of XMSS is a type and two hashes (RFC 8391, section 4.1.7).
func newKeyFits(rule sourceRule, length int) bool {
	switch rule.algorithm {
	case "LMS":
		return length == 28+24 || length == 28+32
	case "XMSS":
		return length == 4+2*24 || length == 4+2*32 || length == 4+2*64
	}
	return length == fixedKeyLength(rule)
}

func fixedKeyLength(rule sourceRule) int {
	switch rule.algorithm + " " + rule.parameter {
	case "ML-KEM 512":
		return 800
	case "ML-KEM 768":
		return 1184
	case "ML-KEM 1024":
		return 1568
	case "ML-DSA 44":
		return 1312
	case "ML-DSA 65":
		return 1952
	case "ML-DSA 87":
		return 2592
	}
	switch {
	case rule.algorithm != "SLH-DSA":
		return 0
	case strings.Contains(rule.parameter, "128"):
		return 32
	case strings.Contains(rule.parameter, "192"):
		return 48
	}
	return 64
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
