// SPDX-License-Identifier: Apache-2.0

package code

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The identifier in a public key says which new method it is, also when no
// library here can read the key.
func TestNewPublicKeysHaveNames(t *testing.T) {
	for _, test := range []struct {
		id                   asn1.ObjectIdentifier
		algorithm, parameter string
		length               int
	}{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "ML-DSA", "65", 1952},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, "SLH-DSA", "SHA2-128s", 32},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, "SLH-DSA", "SHAKE-256f", 64},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, "ML-KEM", "768", 1184},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}, "LMS", "", 60},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}, "LMS", "", 52},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}, "", "", 61},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 34}, "XMSS", "", 68},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 35}, "XMSS", "MT", 132},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36}, "", "", 68},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32}, "", "", 32}, // A pre-hash form, which is another method.
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4}, "", "", 32},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "", "", 32}, // Too short to be a key.
		{asn1.ObjectIdentifier{1, 2, 3}, "", "", 32},
	} {
		public, err := asn1.Marshal(struct {
			Method pkix.AlgorithmIdentifier
			Key    asn1.BitString
		}{pkix.AlgorithmIdentifier{Algorithm: test.id}, asn1.BitString{Bytes: make([]byte, test.length), BitLength: 8 * test.length}})
		if err != nil {
			t.Fatal(err)
		}
		item, _ := publicBlock("PUBLIC KEY", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))
		if test.algorithm == "" {
			if engine.NewMethod(item.Algorithm) {
				t.Errorf("%v is named %s", test.id, item.Algorithm)
			}
			continue
		}
		if item.Algorithm != test.algorithm || item.Parameter != test.parameter || !engine.NamesNewMethod(item) || item.Fingerprint == "" {
			t.Errorf("%v: %+v", test.id, item)
		}
	}
	var item engine.Observation
	for _, broken := range []string{"", "0", "\x30\x00", strings.Repeat("\x30", 40)} {
		if nameNewKey(&item, []byte(broken)) {
			t.Errorf("%q is a key", broken)
		}
	}
}

func TestTripleDESInGo(t *testing.T) {
	const source = "package a\nimport \"crypto/des\"\nvar a, _ = des.NewTripleDESCipher(k)\nvar b, _ = des.NewCipher(k)\n"
	items, _, _ := scanGoSource(t.Context(), []byte(source), 10)
	if len(items) != 2 || items[0].Algorithm != "3DES" || items[1].Algorithm != "DES" {
		t.Errorf("%+v", items)
	}
}
