// SPDX-License-Identifier: Apache-2.0

package code

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// systemLibrary has the names that systems and other lists use for libraries
// written in C.
var systemLibrary = regexp.MustCompile(`^(?:openssl(?:-libs|@?[0-9.]+)?|libssl[0-9.]*(?:t64)?|libcrypto[0-9.]*|boringssl|libressl|libgcrypt[0-9]*|(?:lib)?gnutls[0-9]*(?:t64)?|nss|libnss3|` +
	`(?:lib)?sodium[0-9]*|(?:lib)?mbed-?(?:tls|crypto|x509)[0-9.]*(?:t64)?|(?:lib)?wolfssl[0-9.]*(?:t64)?|liboqs[0-9.]*(?:t64)?|botan[0-9]*|(?:lib)?cryptopp|nettle|libnettle[0-9]*)$`)

// Library says if a library of a software list has cryptography, and gives its
// name. purl is its package URL, as in pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78,
// and name is used when there is none.
func Library(purl, name string) (string, bool) {
	kind, rest, found := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	if !found || !strings.HasPrefix(purl, "pkg:") {
		return anyLibrary(name)
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	if at := strings.LastIndexByte(rest, '@'); at > 0 {
		rest = rest[:at]
	}
	if plain, err := url.PathUnescape(rest); err == nil {
		rest = plain
	}
	last := rest[strings.LastIndexByte(rest, '/')+1:]
	switch strings.ToLower(kind) {
	case "maven":
		name = strings.Replace(rest, "/", ":", 1)
		return name, javaPackages[name]
	case "npm":
		return rest, slices.Contains(cryptoPackages, rest)
	case "pypi":
		name = pythonName(rest)
		return name, pythonCrypto[name]
	case "golang":
		return rest, goPackages[rest]
	case "cargo":
		name = cargoPackages[strings.ReplaceAll(rest, "_", "-")]
		return rest, name != ""
	case "nuget":
		return nugetPackage(rest)
	case "composer":
		return rest, slices.Contains(composerPackages, rest)
	}
	return last, systemLibrary.MatchString(strings.ToLower(last))
}

func anyLibrary(name string) (string, bool) {
	small := strings.ToLower(strings.TrimSpace(name))
	_, nuget := nugetPackage(small)
	return name, systemLibrary.MatchString(small) || javaPackages[name] || goPackages[name] || nuget ||
		slices.Contains(cryptoPackages, small) || slices.Contains([]string{"cryptography", "pycryptodome", "pyopenssl", "pynacl", "pyjwt", "bcprov-jdk18on", "bcprov-jdk15on", "bcpkix-jdk18on", "nimbus-jose-jwt"}, small)
}
