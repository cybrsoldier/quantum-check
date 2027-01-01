// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Curves that code seldom names have a name and a size too, because NIST ends
// them on different days.
func TestRareCurves(t *testing.T) {
	checkBound(t, "input.py", []boundCase{{"Python", "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECT163K1())\nec.generate_private_key(ec.SECT571R1())\nec.generate_private_key(ec.BrainpoolP256R1())\n",
		[]string{"2 ECC sect163k1 key_generation at_risk", "3 ECC sect571r1 key_generation at_risk", "4 ECC brainpoolP256r1 key_generation at_risk"}}})
	checkBound(t, "input.js", []boundCase{{"Node.js", "const crypto = require('crypto');\ncrypto.generateKeyPairSync('ec', { namedCurve: 'sect283k1' });\ncrypto.generateKeyPairSync('ec', { namedCurve: 'B-409' });\ncrypto.generateKeyPairSync('ec', { namedCurve: 'nonsense1' });\n",
		[]string{"2 ECC sect283k1 key_generation at_risk", "3 ECC B-409 key_generation at_risk", "4 ECC key_generation at_risk"}}})
	for name, want := range map[string]int{"sect571k1": 571, "K-163": 163, "brainpoolP320r1": 320, "secp160r1": 160, "secp256r1": 0, "": 0, "sect": 0} {
		if _, bits := engine.RareCurve(name); bits != want {
			t.Errorf("%q has %d bits", name, bits)
		}
	}
}

// Groups of RFC 5114 are not allowed, and the usual ones still are.
func TestOldGroupsForDiffieHellman(t *testing.T) {
	run := scanTree(t, map[string]string{
		"a.c":  "#include <openssl/dh.h>\n#include <openssl/evp.h>\nvoid f(EVP_PKEY_CTX *c) {\n  DH_get_2048_256();\n  EVP_PKEY_CTX_set_dh_rfc5114(c, 3);\n  EVP_PKEY_CTX_set_dh_nid(c, NID_ffdhe2048);\n}\n",
		"b.rs": "use openssl::dh::Dh;\nfn f() {\n    Dh::get_2048_256();\n    Dh::generate_params(3072, 2);\n}\n",
	}, Defaults())
	var old []int
	for _, item := range run.Observations {
		if item.Reason == engine.OldGroupReason {
			old = append(old, item.Line)
		}
	}
	if !slices.Equal(old, []int{3, 4, 5}) || len(run.Observations) != 5 {
		t.Errorf("lines %v of %+v", old, run.Observations)
	}
}
