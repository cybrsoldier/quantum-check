// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestLibrariesOfASoftwareList(t *testing.T) {
	for _, one := range []struct {
		purl, name, want string
		known            bool
	}{
		{"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar", "", "org.bouncycastle:bcprov-jdk18on", true},
		{"pkg:npm/%40noble/curves@1.2.0", "", "@noble/curves", true},
		{"pkg:pypi/PyNaCl@1.5.0", "", "pynacl", true},
		{"pkg:golang/golang.org/x/crypto@v0.31.0#ssh", "", "golang.org/x/crypto", true},
		{"pkg:cargo/ring@0.17.8", "", "ring", true},
		{"pkg:deb/ubuntu/libssl3t64@3.0.13?arch=arm64", "", "libssl3t64", true},
		{"pkg:apk/alpine/openssl@3.5.0", "", "openssl", true},
		{"pkg:generic/openssl@3.4.0", "", "openssl", true},
		{"pkg:npm/left-pad@1.0.0", "openssl", "left-pad", false},
		{"", "openssl", "openssl", true},
		{"", "org.bouncycastle:bcprov-jdk18on", "org.bouncycastle:bcprov-jdk18on", true},
		{"", "left-pad", "left-pad", false},
		{"pkg:", "x", "x", false},
	} {
		if name, known := Library(one.purl, one.name); name != one.want || known != one.known {
			t.Errorf("%s %s: %q %v", one.purl, one.name, name, known)
		}
	}
}
