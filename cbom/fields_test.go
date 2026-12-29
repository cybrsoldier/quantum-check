// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

const synthetic = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func buildOne(t *testing.T, items ...engine.Observation) bom {
	t.Helper()
	run := engine.NewRun("code", "synthetic", "test")
	for _, item := range items {
		run.Add(item)
	}
	data, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, entry := range doc.Components {
		seen := map[string]bool{}
		for _, one := range entry.Properties {
			if seen[one.Name] {
				t.Errorf("%s is twice in %s", one.Name, entry.Ref)
			}
			seen[one.Name] = true
		}
	}
	return doc
}

func TestMethodTables(t *testing.T) {
	number := regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*)){3,}$`)
	owner := map[string]string{}
	for name, oid := range methodOIDs {
		if !number.MatchString(oid) {
			t.Errorf("%s has %q", name, oid)
		}
		// One curve has two names in the findings. Nothing else shares one.
		if before := owner[oid]; before != "" && !strings.EqualFold(strings.TrimPrefix(name, "ECC "), strings.TrimPrefix(before, "ECC ")) {
			t.Errorf("%s and %s are both %s", name, before, oid)
		}
		owner[oid] = name
	}
	for name, method := range signatureMethods {
		// Go gives the name SHA1-RSA to two identifiers, so that one has none.
		if (number.MatchString(method.oid) == (name == "SHA1-RSA")) || method.algorithm == "" {
			t.Errorf("%s: %+v", name, method)
		}
	}
	for name, value := range methodStrengths {
		if value.classical != notStated && (value.classical < 80 || value.classical > 256) || value.quantum < notStated || value.quantum > 5 ||
			value == (strength{notStated, notStated}) {
			t.Errorf("%s: %+v", name, value)
		}
	}
}

func TestAlgorithmFields(t *testing.T) {
	for _, tc := range []struct {
		item engine.Observation
		want string // primitive, functions, level, category, OID
	}{
		{engine.Observation{Algorithm: "RSA", Bits: 2048, Purpose: "key_generation", Result: engine.AtRisk}, "unknown keygen 112 0 1.2.840.113549.1.1.1"},
		{engine.Observation{Algorithm: "RSA", Purpose: "key_generation", Result: engine.AtRisk}, "unknown keygen - 0 1.2.840.113549.1.1.1"},
		{engine.Observation{Algorithm: "RSA", Bits: 2049, Purpose: "key_generation"}, "unknown keygen - 0 1.2.840.113549.1.1.1"},
		{engine.Observation{Algorithm: "RSA", Purpose: "signature", Padding: "pkcs1v15"}, "signature keygen,sign,verify - 0 -"}, // The hash is not known.
		{engine.Observation{Algorithm: "RSA", Purpose: "signature", Padding: "other"}, "signature keygen,sign,verify - 0 1.2.840.113549.1.1.10"},
		{engine.Observation{Algorithm: "RSA", Parameter: "rsa-pss", Purpose: "key_generation"}, "signature keygen,sign,verify - 0 1.2.840.113549.1.1.10"},
		{engine.Observation{Algorithm: "RSA", Purpose: "unknown", Padding: "oaep", Reason: engine.EncryptionReason}, "pke keygen,encrypt,decrypt - 0 1.2.840.113549.1.1.7"},
		{engine.Observation{Algorithm: "RSA", Purpose: "unknown", Padding: "pkcs1v15", Reason: engine.EncryptionReason}, "pke keygen,encrypt,decrypt - 0 1.2.840.113549.1.1.1"},
		{engine.Observation{Algorithm: "RSA", Purpose: "unknown"}, "unknown - - 0 -"}, // A signature or encryption.
		{engine.Observation{Algorithm: "ECC", Parameter: "P-256", Bits: 256, Purpose: "key_establishment"}, "key-agree keygen,keyderive 128 0 1.2.840.10045.3.1.7"},
		{engine.Observation{Algorithm: "ECC", Parameter: "P-521", Bits: 521, Purpose: "key_generation"}, "unknown keygen 256 0 1.3.132.0.35"},
		{engine.Observation{Algorithm: "ECC", Purpose: "signature"}, "signature keygen,sign,verify - 0 -"},
		{engine.Observation{Algorithm: "ECC", Parameter: "x448", Purpose: "key_generation"}, "key-agree keygen,keyderive 224 0 1.3.101.111"},
		{engine.Observation{Algorithm: "Ed25519", Purpose: "signature"}, "signature keygen,sign,verify 128 0 1.3.101.112"},
		{engine.Observation{Algorithm: "X25519", Purpose: "key_generation"}, "key-agree keygen,keyderive 128 0 1.3.101.110"},
		{engine.Observation{Algorithm: "DH", Bits: 1024, Purpose: "key_establishment"}, "key-agree keygen,keyderive 80 0 -"},
		{engine.Observation{Algorithm: "DSA", Purpose: "signature"}, "signature keygen,sign,verify - 0 -"},
		{engine.Observation{Algorithm: "ML-KEM", Parameter: "768", Purpose: "key_establishment"}, "kem keygen,encapsulate,decapsulate 192 3 2.16.840.1.101.3.4.4.2"},
		{engine.Observation{Algorithm: "ML-KEM", Purpose: "key_establishment"}, "kem keygen,encapsulate,decapsulate - - -"},
		{engine.Observation{Algorithm: "ML-DSA", Parameter: "44", Purpose: "signature"}, "signature keygen,sign,verify 128 2 2.16.840.1.101.3.4.3.17"},
		{engine.Observation{Algorithm: "ML-DSA", Parameter: "44", Variant: "pre-hash", Purpose: "signature"}, "signature keygen,sign,verify - - -"},
		{engine.Observation{Algorithm: "SLH-DSA", Parameter: "SHAKE-256f", Purpose: "signature"}, "signature keygen,sign,verify 256 5 2.16.840.1.101.3.4.3.31"},
		{engine.Observation{Algorithm: "LMS", Purpose: "signature"}, "signature keygen,sign,verify - - 1.2.840.113549.1.9.16.3.17"},
		{engine.Observation{Algorithm: "XMSS", Purpose: "key_generation"}, "signature keygen,sign,verify - - 1.3.6.1.5.5.7.6.34"},
		{engine.Observation{Algorithm: "XMSS", Parameter: "MT", Purpose: "signature"}, "signature keygen,sign,verify - - 1.3.6.1.5.5.7.6.35"},
		{engine.Observation{Algorithm: "XMSS", Variant: "pre-hash", Purpose: "signature"}, "signature keygen,sign,verify - - -"},
		{engine.Observation{Algorithm: "Kyber", Parameter: "768", Purpose: "key_establishment"}, "kem keygen,encapsulate,decapsulate - - -"},
		{engine.Observation{Algorithm: "X25519MLKEM768", Purpose: "key_establishment"}, "combiner keygen,keyderive - - -"},
		{engine.Observation{Algorithm: "SHA-256", Purpose: "unknown"}, "hash digest 128 2 2.16.840.1.101.3.4.2.1"},
		{engine.Observation{Algorithm: "SHA-512", Variant: "SHA-384", Purpose: "unknown"}, "hash digest 192 4 2.16.840.1.101.3.4.2.2"},
		{engine.Observation{Algorithm: "SHA-1", Purpose: "signature", Result: engine.AtRisk}, "hash digest - 0 1.3.14.3.2.26"},
		{engine.Observation{Algorithm: "SHA-1", Purpose: "mac", Result: engine.AtRisk}, "mac tag - - -"},
		{engine.Observation{Algorithm: "HMAC-SHA-1", Purpose: "mac"}, "mac tag - - -"}, // Two RFCs have one each.
		{engine.Observation{Algorithm: "HMAC-SHA-256", Purpose: "mac"}, "mac tag - - 1.2.840.113549.2.9"},
		{engine.Observation{Algorithm: "MD5", Purpose: "unknown"}, "hash digest - - 1.2.840.113549.2.5"},
		{engine.Observation{Algorithm: "SHA-512", Purpose: "unknown"}, "hash digest 256 5 2.16.840.1.101.3.4.2.3"},
		{engine.Observation{Algorithm: "SHA-512", Variant: "SHA-512/256", Purpose: "unknown"}, "hash digest 128 2 2.16.840.1.101.3.4.2.6"},
		{engine.Observation{Algorithm: "SHA-256", Variant: "SHA-224", Purpose: "unknown"}, "hash digest 112 0 2.16.840.1.101.3.4.2.4"},
		{engine.Observation{Algorithm: "DSA", Bits: 3072, Purpose: "key_generation"}, "signature keygen,sign,verify 128 0 1.2.840.10040.4.1"},
		{engine.Observation{Algorithm: "DSA", Bits: 4096, Purpose: "key_generation"}, "signature keygen,sign,verify - 0 1.2.840.10040.4.1"},
		{engine.Observation{Algorithm: "DH", Bits: 4096, Purpose: "key_establishment"}, "key-agree keygen,keyderive 152 0 -"},
		{engine.Observation{Algorithm: "AES", Purpose: "unknown"}, "block-cipher keygen,encrypt,decrypt - - -"},
		{engine.Observation{Algorithm: "AES", Variant: "SIV", Purpose: "encryption"}, "ae keygen,encrypt,decrypt,tag - - -"},
		{engine.Observation{Algorithm: "AES", Mode: "gcm", Purpose: "unknown"}, "ae keygen,encrypt,decrypt,tag - - -"},
		{engine.Observation{Algorithm: "AES", Mode: "cbc", Padding: "pkcs5", Purpose: "unknown"}, "block-cipher keygen,encrypt,decrypt - - -"},
		{engine.Observation{Algorithm: "TLS PRF", Purpose: "key_derivation"}, "kdf keyderive - - -"},
		{engine.Observation{Algorithm: "MDC-2", Purpose: "hash"}, "hash digest - - -"},
		{engine.Observation{Algorithm: "KangarooTwelve", Purpose: "hash"}, "xof digest - - -"},
		{engine.Observation{Algorithm: "CMAC", Purpose: "unknown"}, "mac tag - - -"},
		{engine.Observation{Algorithm: "asymmetric key", Purpose: "unknown"}, "unknown - - - -"},
	} {
		tc.item.Source, tc.item.Locator, tc.item.Line = "go_source", "a.go", 7
		entry := buildOne(t, tc.item).Components[0]
		have := entry.Crypto.Algorithm
		number := func(value *int) string {
			if value == nil {
				return "-"
			}
			data, _ := json.Marshal(*value)
			return string(data)
		}
		text := func(value string) string {
			if value == "" {
				return "-"
			}
			return value
		}
		got := strings.Join([]string{have.Primitive, text(strings.Join(have.Functions, ",")), number(have.Classical), number(have.Quantum), text(entry.Crypto.OID)}, " ")
		if got != tc.want || have.Mode != tc.item.Mode || have.Padding != tc.item.Padding {
			t.Errorf("%s %s %s:\n got %s\nwant %s", tc.item.Algorithm, tc.item.Parameter, tc.item.Purpose, got, tc.want)
		}
		if place := entry.Evidence.Occurrences; len(place) != 1 || place[0] != (occurrence{"a.go", 7}) {
			t.Errorf("%+v", place)
		}
	}
}

func TestProtocolEntries(t *testing.T) {
	for _, tc := range []struct{ name, version string }{
		{"TLS", "1.2"}, {"TLS", "1.3"}, {"legacy TLS", "1.0"}, {"legacy TLS", "SSL 3.0"}, {"legacy TLS", ""}, {"TLS", ""},
	} {
		entry := buildOne(t, engine.Observation{Source: "server_settings", Locator: "a.conf", Line: 2, Algorithm: tc.name, ProtocolVersion: tc.version,
			Purpose: "protocol_configuration"}).Components[0]
		if entry.Name != tc.name || entry.Crypto.AssetType != "protocol" || entry.Crypto.Algorithm != nil ||
			entry.Crypto.Protocol.Type != "tls" || entry.Crypto.Protocol.Version != tc.version {
			t.Errorf("%+v %+v", tc, entry.Crypto)
		}
	}
}

func TestCertificateFields(t *testing.T) {
	key := strings.Repeat("ab", 32)
	certificate := engine.Observation{Source: "pem_certificate", Locator: "a.crt", Algorithm: "RSA", Bits: 1024, Fingerprint: synthetic, KeyFingerprint: key,
		NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z", Signature: "SHA256-RSA", FileExtension: "crt", Result: engine.AtRisk}
	named := certificate
	named.Subject, named.Issuer, named.Algorithm, named.Bits = "CN=www.example.test", "CN=ca.example.test", "ECC", 256
	named.Result = engine.Unknown
	odd := certificate
	odd.Signature, odd.KeyFingerprint = "unknown", ""
	doc := buildOne(t, certificate, named, odd)
	if len(doc.Components) != 6 { // Three certificates, one signature method and two keys.
		t.Fatalf("%d entries", len(doc.Components))
	}
	entries := map[string]component{}
	for _, entry := range doc.Components {
		entries[entry.Ref] = entry
	}
	first := doc.Components[0]
	have := first.Crypto.Certificate
	if first.Crypto.AssetType != "certificate" || have.Subject != "" || have.Issuer != "" || have.NotBefore != certificate.NotBefore || have.NotAfter != certificate.NotAfter ||
		have.Format != "X.509" || have.Extension != "crt" || len(first.Hashes) != 1 || first.Hashes[0] != (hash{"SHA-256", synthetic}) {
		t.Errorf("%+v %+v", first, have)
	}
	if want := []related{{relatedAlgorithm, "signature-sha256-rsa"}, {relatedPublicKey, first.Ref + "-key"}}; !slices.Equal(have.Related, want) {
		t.Errorf("%+v", have.Related)
	}
	second := doc.Components[1].Crypto.Certificate
	if second.Subject != named.Subject || second.Issuer != named.Issuer || second.Related[0] != have.Related[0] {
		t.Errorf("%+v", second)
	}
	if rest := doc.Components[2].Crypto.Certificate.Related; len(rest) != 0 {
		t.Errorf("a method that nobody knows has no entry: %+v", rest)
	}
	method, public := entries["signature-sha256-rsa"], entries[first.Ref+"-key"]
	if method.Name != "RSA" || method.Crypto.OID != "1.2.840.113549.1.1.11" || method.Crypto.Algorithm.Primitive != "signature" ||
		!slices.Contains(method.Properties, detail("partOf", "certificate")) {
		t.Errorf("%+v", method)
	}
	if material := public.Crypto.Material; material.Type != "public-key" || material.ID != key || material.Size != 1024 || *material.Fingerprint != (hash{"SHA-256", key}) ||
		!slices.Contains(public.Properties, detail("risks", "weak_today,quantum")) || !slices.Contains(public.Properties, detail("partOf", "certificate")) {
		t.Errorf("%+v", public)
	}
}

// A certificate that is signed with ML-DSA.
func TestNewSignatureMethod(t *testing.T) {
	doc := buildOne(t, engine.Observation{Source: "pem_certificate", Locator: "a.crt", Algorithm: "ECC", Bits: 256, Fingerprint: synthetic, Signature: "ML-DSA-65"},
		engine.Observation{Source: "pem_certificate", Locator: "b.crt", Algorithm: "RSA", Bits: 2048, Fingerprint: synthetic, Signature: "SHA1-RSA"})
	method := doc.Components[2]
	if have := method.Crypto.Algorithm; method.Ref != "signature-ml-dsa-65" || method.Name != "ML-DSA" || have.Parameter != "65" || *have.Classical != 192 ||
		*have.Quantum != 3 || method.Crypto.OID != "2.16.840.1.101.3.4.3.18" {
		t.Errorf("%+v %+v", method, have)
	}
	if method = doc.Components[3]; method.Crypto.OID != "" || method.Crypto.Algorithm.Padding != "pkcs1v15" || *method.Crypto.Algorithm.Quantum != 0 {
		t.Errorf("%+v", method)
	}
}

func TestKeyFields(t *testing.T) {
	for _, tc := range []struct{ source, kind, format string }{
		{"pem_header", "private-key", "PEM"}, {"der_header", "private-key", "DER"}, {"pem_public_key", "public-key", "PEM"},
		{"openssh_public", "public-key", "OpenSSH"}, {"pkcs12_header", "other", "PKCS#12"},
	} {
		item := engine.Observation{Source: tc.source, Locator: "a", Algorithm: "RSA", Purpose: "key_material"}
		if tc.kind == "public-key" {
			item.Bits, item.Fingerprint = 2048, synthetic
		}
		have := buildOne(t, item).Components[0].Crypto
		if have.AssetType != "related-crypto-material" || have.Material.Type != tc.kind || have.Material.Format != tc.format ||
			have.Material.Size != item.Bits || have.Material.ID != item.Fingerprint || (have.Material.Fingerprint != nil) != (tc.kind == "public-key") {
			t.Errorf("%s: %+v", tc.source, have.Material)
		}
	}
}

func TestDocumentHead(t *testing.T) {
	doc := buildOne(t)
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(doc.Serial) {
		t.Error(doc.Serial)
	}
	if doc.Metadata.Timestamp == "" || len(doc.Metadata.Tools.Components) != 1 || doc.Metadata.Tools.Components[0].Version != "test" {
		t.Errorf("%+v", doc.Metadata)
	}
	if other := buildOne(t); other.Serial == doc.Serial {
		t.Error("two checks have the same serial number")
	}
	if got := serialNumber("short"); got != "" {
		t.Error(got)
	}
}

func TestWebsiteInventory(t *testing.T) {
	run := engine.NewRun("web", "www.example.com", "test")
	run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519MLKEM768", Locator: "hybrid", Result: engine.Ready})
	run.TLS = []engine.TLSObservation{{Profile: "hybrid", PeerStatus: "verified", Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768",
		PublicKey: "ECDSA", PublicKeyBits: 256, Signature: "ECDSA-SHA256", Fingerprint: synthetic, KeyPrint: strings.Repeat("cd", 32),
		NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"}}
	data, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"version": "1.3"`, `"name": "TLS_AES_128_GCM_SHA256"`, `"certificateFormat": "X.509"`, `"ref": "signature-ecdsa-sha256"`,
		`"ref": "certificate-000001-key"`, `"notValidBefore": "2026-01-01T00:00:00Z"`, `"oid": "1.2.840.10045.4.3.2"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s is missing:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), `"location": "hybrid"`) {
		t.Error("a profile is not a place")
	}
}

func TestCountFields(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	empty, _ := Build(run)
	if fields, err := CountFields(empty); err != nil || fields.Line() != "" {
		t.Fatal(fields, err)
	}
	for _, item := range []engine.Observation{
		{Source: "npm_manifest", Package: "jose", Locator: "package.json"},                                                                                  // Not in the list.
		{Source: "go_source", Algorithm: "ML-KEM", Parameter: "768", Locator: "a.go", Purpose: "key_establishment"},                                         // All 6, no mode.
		{Source: "java_source", Algorithm: "AES", Mode: "gcm", Locator: "A.java", Purpose: "unknown"},                                                       // 5 of 7.
		{Source: "server_settings", Algorithm: "TLS", ProtocolVersion: "1.2", Locator: "a.conf", Purpose: "protocol_configuration"},                         // 3 of 5.
		{Source: "pem_public_key", Algorithm: "RSA", Bits: 2048, Fingerprint: synthetic, Locator: "a.pem", Purpose: "key_material"},                         // 4 of 7.
		{Source: "pem_certificate", Algorithm: "Ed25519", Bits: 256, Locator: "a.crt", NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"}, // 5 of 10.
	} {
		run.Add(item)
	}
	data, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := CountFields(data)
	want := "Inventory file: 23 of the 35 fields that CERT-In lists for these entries are filled (guidelines version 2.0, table 9). " +
		"Files cannot show these of a key: state, creation date, activation date. The OID of a protocol is left empty, because we know of no standard one. Names in certificates are left out; --certificate-names adds them."
	if err != nil || fields.Line() != want {
		t.Errorf("%v\n got %s\nwant %s", err, fields.Line(), want)
	}
	for _, kind := range []string{"algorithm", "related-crypto-material", "protocol", "certificate"} {
		if len(listedFields[kind]) == 0 {
			t.Errorf("no fields for %s", kind)
		}
	}
	if _, err := CountFields([]byte("{")); err == nil {
		t.Error("broken file was read")
	}
}

// A mode that is not in the list of CycloneDX would make the file invalid.
func TestModesInTheList(t *testing.T) {
	for mode, want := range map[string]string{"gcm": "gcm", "": "", "kwp": "other", "xts": "other"} {
		doc := buildOne(t, engine.Observation{Source: "python_source", Algorithm: "AES", Mode: mode, Locator: "a.py", Line: 1, Purpose: "key_generation", Result: engine.Unknown})
		found := false
		for _, entry := range doc.Components {
			if entry.Crypto != nil && entry.Crypto.Algorithm != nil {
				found = true
				if entry.Crypto.Algorithm.Mode != want {
					t.Errorf("%q is %q, want %q", mode, entry.Crypto.Algorithm.Mode, want)
				}
			}
		}
		if !found {
			t.Errorf("%q has no method", mode)
		}
	}
}

func TestNameOfAnHMAC(t *testing.T) {
	doc := buildOne(t, engine.Observation{Source: "python_source", Kind: "INFERRED", Algorithm: "SHA-1", Purpose: "mac", Locator: "My App/a.py", Line: 2, Result: engine.AtRisk},
		engine.Observation{Source: "python_source", Kind: "INFERRED", Algorithm: "SHA-1", Purpose: "signature", Locator: "a.py", Line: 3, Result: engine.AtRisk})
	if len(doc.Components) != 2 || doc.Components[0].Name != "HMAC-SHA-1" || doc.Components[1].Name != "SHA-1" {
		t.Errorf("%+v", doc.Components)
	}
}

// A call that does not say its method is in the list too, with its place and
// what to look at there.
func TestCallsWithoutAMethod(t *testing.T) {
	call := func(purpose, reason string) engine.Observation {
		return engine.Observation{Source: "go_source", Kind: engine.Inventory, Purpose: purpose, Locator: "a.go", Line: 7, Result: engine.Unknown, Reason: reason}
	}
	for _, tc := range []struct {
		item             engine.Observation
		name, kind, more string
	}{
		{call(engine.KeyLoading, engine.KeyReason), unknownKey, "related-crypto-material", "unknown"},
		{call("signature", engine.KeyReason), unknownMethod, "algorithm", "signature keygen,sign,verify"},
		{call("hash", engine.ChosenReason), unknownMethod, "algorithm", "hash digest"},
		{call("mac", engine.ChosenReason), unknownMethod, "algorithm", "mac tag"},
		{call("key_derivation", engine.ChosenReason), unknownMethod, "algorithm", "kdf keyderive"},
		{call("encryption", engine.OtherNameReason), unknownMethod, "algorithm", "unknown "},
	} {
		doc := buildOne(t, tc.item)
		if len(doc.Components) != 1 {
			t.Fatalf("%s: %d entries", tc.item.Purpose, len(doc.Components))
		}
		entry := doc.Components[0]
		more := ""
		if entry.Crypto.Material != nil {
			more = entry.Crypto.Material.Type
		} else {
			more = entry.Crypto.Algorithm.Primitive + " " + strings.Join(entry.Crypto.Algorithm.Functions, ",")
		}
		if entry.Name != tc.name || entry.Crypto.AssetType != tc.kind || more != tc.more {
			t.Errorf("%s: %s, %s, %s", tc.item.Purpose, entry.Name, entry.Crypto.AssetType, more)
		}
		if place := entry.Evidence.Occurrences; len(place) != 1 || place[0] != (occurrence{"a.go", 7}) {
			t.Errorf("%+v", place)
		}
		if !slices.Contains(entry.Properties, detail("reason", tc.item.Reason)) || !slices.Contains(doc.Properties, detail("methodNotInCode", "1")) {
			t.Errorf("%+v %+v", entry.Properties, doc.Properties)
		}
	}
	// A finding that no version explained is still left out.
	if doc := buildOne(t, engine.Observation{Source: "c_source", Kind: "INFERRED", Purpose: "signature", Locator: "b.c", Line: 4, Result: engine.Unknown}); len(doc.Components) != 0 {
		t.Errorf("%+v", doc.Components)
	}
}
