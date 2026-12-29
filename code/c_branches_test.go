// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Each mechanism that a variable can have at the call counts, and one that
// another one always replaces does not.
func TestMechanismsInBranches(t *testing.T) {
	const head = "#include \"pkcs11.h\"\nvoid f(int new, int kind) {\n\tCK_MECHANISM m = { CKM_SHA256_RSA_PKCS, NULL, 0 };\n"
	const rsa, new, ecc = "RSA signature at_risk", "ML-DSA signature unknown", "ECC signature at_risk"
	for _, one := range []struct {
		name, source string
		want         []string
	}{
		{"an if", "if (new) m.mechanism = CKM_ML_DSA;", []string{rsa, new}},
		{"an if with a block", "if (new) { log(); m.mechanism = CKM_ML_DSA; }", []string{rsa, new}},
		{"an if in an if", "if (a) { if (new) { m.mechanism = CKM_ML_DSA; } }", []string{rsa, new}},
		{"a loop", "for (i = 0; i < n; i++) m.mechanism = CKM_ML_DSA;", []string{rsa, new}},
		{"a macro with a block", "EACH(kind) { m.mechanism = CKM_ML_DSA; }", []string{rsa, new}},
		{"an if and an else if", "if (a) m.mechanism = CKM_ML_DSA; else if (b) { m.mechanism = CKM_ECDSA; }", []string{rsa, new, ecc}},
		{"a switch", "switch (kind) { case 1: m.mechanism = CKM_ML_DSA; break; case 2: log(); }", []string{rsa, new}},
		{"a label", "if (a) goto on; m.mechanism = CKM_ML_DSA; on: log();", []string{rsa, new}},
		{"always", "m.mechanism = CKM_ML_DSA;", []string{new}},
		{"always, in a block", "{ m.mechanism = CKM_ML_DSA; }", []string{new}},
		{"always, after a do", "do { m.mechanism = CKM_ML_DSA; } while (0);", []string{new}},
		{"in both branches", "if (a) m.mechanism = CKM_ML_DSA; else { m.mechanism = CKM_ECDSA; }", []string{new, ecc}},
		{"in all of three branches", "if (a) { m.mechanism = CKM_ML_DSA; } else if (b) { m.mechanism = CKM_ECDSA; } else { m.mechanism = CKM_ML_DSA; }", []string{new, ecc}},
		{"in all branches of a switch", "switch (kind) { case 1: m.mechanism = CKM_ML_DSA; break; default: m.mechanism = CKM_ECDSA; }", []string{new, ecc}},
		{"replaced after an if", "if (a) m.mechanism = CKM_ECDSA; m.mechanism = CKM_ML_DSA;", []string{new}},
		{"the other branch returns", "if (!new) { sign(m); return; } m.mechanism = CKM_ML_DSA;", []string{new}},
		{"the branch returns", "if (a) { m.mechanism = CKM_ECDSA; return; }", []string{rsa}},
		{"another variable", "if (new) other.mechanism = CKM_ML_DSA;", []string{rsa}},
	} {
		source := head + "\t" + one.source + "\n\tC_SignInit(s, &m, k);\n}\n"
		got := []string{}
		for _, item := range found(t, "input.c", source) {
			got = append(got, strings.TrimPrefix(item, "5 "))
		}
		if slices.Sort(got); !slices.Equal(got, slices.Sorted(slices.Values(one.want))) {
			t.Errorf("%s: got %q, want %q", one.name, got, one.want)
		}
	}
	inBranch := "#include \"pkcs11.h\"\nvoid f(int new) {\n\tCK_MECHANISM m;\n\tif (new) {\n\t\tm.mechanism = CKM_ML_DSA;\n\t} else {\n\t\tm.mechanism = CKM_ECDSA;\n\t\tC_SignInit(s, &m, k);\n\t}\n}\n"
	if got := found(t, "input.c", inBranch); !slices.Equal(got, []string{"8 " + ecc}) {
		t.Errorf("a call in a branch: got %q", got)
	}
}

func TestMechanismsHostileInput(t *testing.T) {
	const head, call = "#include \"pkcs11.h\"\nvoid f(void) {\nCK_MECHANISM m;\n", "C_SignInit(s, &m, k);\n"
	for name, source := range map[string]string{
		"many calls":        strings.Repeat("if (a) m.mechanism = CKM_ECDSA;\n"+call, 5000),
		"many blocks":       strings.Repeat("if (a) {", 30000) + "m.mechanism = CKM_ECDSA;" + call,
		"many switches":     strings.Repeat("switch (a) { case 1: ", 10000) + "m.mechanism = CKM_ECDSA;" + call,
		"many labels":       strings.Repeat("a: m.mechanism = CKM_ECDSA;", 5000) + call,
		"nothing is closed": strings.Repeat("if (", 40000) + call,
		"too many closed":   strings.Repeat("}", 40000) + call,
	} {
		start := time.Now()
		found(t, "input.c", head+source)
		if took := time.Since(start); took > timeFactor*20*time.Second {
			t.Errorf("%s: %s", name, took)
		} else {
			t.Log(name, took)
		}
	}
}
