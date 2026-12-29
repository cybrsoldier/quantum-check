// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A file with very long names, or with very many, must cost no more than its
// size. Memory tells this better than time, which differs between machines.
func TestLongNamesStayQuick(t *testing.T) {
	const size = 500_000
	const most = 250 // Bytes of memory for each byte of the file.
	many := func(size int, form string) string {
		var text strings.Builder
		for i := 0; text.Len() < size; i++ {
			fmt.Fprintf(&text, form, i)
		}
		return text.String()
	}
	repeat := func(text string, size int) string { return strings.Repeat(text, size/len(text)) }
	var modules strings.Builder
	for module := range rustModules {
		modules.WriteString("use " + strings.ReplaceAll(module, ".", "::") + "::*;\n")
	}
	for name, tc := range map[string][2]string{
		"Rust modules":                  {"rust", many(size/2, "use rsa::a%d::*;\n") + repeat("new();\n", size/2)},
		"Rust modules in the rules":     {"rust", modules.String() + repeat("new();\n", size)},
		"Rust path":                     {"rust", "use rsa" + repeat("::a", size) + ";\n"},
		"Rust path with many names":     {"rust", "use rsa" + repeat("::a", size/2) + "::{" + many(size/2, "b%d,") + "};\n"},
		"Rust word with many names":     {"rust", "use rsa::" + repeat("a", size/2) + "::{" + repeat("b,", size/2) + "};\n"},
		"Rust word with another name":   {"rust", "use rsa::" + repeat("a", size/2) + " as X;\n" + repeat("X::new();", size/2)},
		"Rust call":                     {"rust", repeat("a::", size) + "new();\n"},
		"Rust types":                    {"rust", repeat("Hmac::<"+strings.Repeat("a::", 300), size)},
		"Python module with many names": {"python", "from a" + repeat(".a", size/2) + " import " + repeat("b,", size/2) + "c\n"},
		"script module with many names": {"typescript", "import {" + repeat("a,", size/2) + "b} from '" + repeat("m", size/2) + "';\n"},
		"script module with many calls": {"typescript", "import * as k from '@noble/post-quantum/" + repeat("m", size/2) + "';\n" + repeat("k.sign();", size/2)},
		"C names":                       {"c", "#include <openssl/rsa.h>\n" + repeat("a::", size/2) + "RSA_sign();" + repeat("b", size/2)},
		"C many calls":                  {"c", "#include <openssl/rsa.h>\n" + repeat("RSA_sign(1);", size)},
		"C many includes":               {"c", many(size, "#include <openssl/a%d.h>\n")},
		"C one long define":             {"c", repeat("#define "+strings.Repeat("a", 5000)+"\n", size)},
		"PHP names":                     {"php", "<?php " + repeat("a\\", size/2) + "md5(1);" + repeat("B", size/2) + "(1);"},
		"PHP uses":                      {"php", "<?php " + many(size, "use phpseclib3\\A%d;\n")},
		"PHP use with many names":       {"php", "<?php use phpseclib3" + repeat("\\a", size/2) + "\\{" + many(size/2, "b%d,") + "};"},
		"PHP many calls":                {"php", "<?php " + repeat("md5($x);", size)},
		"Solidity names":                {"solidity", "using a" + repeat(".a", size/4) + " for x; a" + repeat(".a", size/4) + ".recover(s);" + repeat("b", size/4) + ".recover(s); library " + repeat("c", size/4) + " {}"},
		"Solidity imports":              {"solidity", "import {" + many(size/2, "b%d,") + "c} from \"" + repeat("a/", size/2) + "ECDSA.sol\";"},
		"Solidity many calls":           {"solidity", repeat("ecrecover(h);", size)},
		"Solidity many recovers":        {"solidity", "import \"a/ECDSA.sol\"; using ECDSA for bytes32;" + repeat("h.recover(s);", size)},
		"C# namespaces":                 {"csharp", many(size/2, "using Org.BouncyCastle.A%d;\n") + repeat("new RSACng();\n", size/2)},
		"Java packages":                 {"java", many(size/2, "import java.security.a%d.*;\n") + repeat("a.getInstance(b);\n", size/2)},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
		content := []byte(tc[1])
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _, gap := boundedSource(ctx, tc[0])(content, 1000)
		runtime.ReadMemStats(&after)
		cancel()
		if gap != "" {
			t.Errorf("%s: %s", name, gap)
		}
		if used := (after.TotalAlloc - before.TotalAlloc) / uint64(len(content)); used > most {
			t.Errorf("%s: %d bytes of memory for each byte of the file", name, used)
		}
	}
}

func TestLongestName(t *testing.T) {
	check := func(name string) {
		if len(name) >= longestName {
			t.Errorf("%s is as long as a name that is cut", name)
		}
	}
	for name := range rustCalls {
		check(name)
	}
	for name := range pythonCalls {
		check(name)
	}
	for name := range pythonModules {
		check(name)
	}
	for name := range csharpCalls {
		check(name)
	}
	for name := range javaClasses {
		check(name + ".getInstance")
	}
	long := strings.Repeat("a", 2*longestName)
	if got := within("rsa", long); got != "rsa."+long {
		t.Error("a short module keeps the whole name")
	}
	if got := within(long, "b"); len(got) != longestName {
		t.Errorf("%d characters", len(got))
	}
}

// The end of a long path does not make it one that the rules know, and a name
// that also comes from a long path has two meanings.
func TestLongPathsInRust(t *testing.T) {
	long := strings.Repeat("a::", longestName)
	for source, want := range map[string]string{
		"use rsa::" + long + "RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, 2048); }":                              "unknown",
		"use rsa::RsaPrivateKey;\nuse rsa::" + long + "{RsaPrivateKey};\nfn f() { RsaPrivateKey::new(&mut rng, 2048); }":   "unknown",
		"use rsa::RsaPrivateKey;\nuse rsa::" + long + "{Other, self};\nfn f() { RsaPrivateKey::new(&mut rng, 2048); }":     "at_risk",
		"use rsa::{pkcs1v15::{self, SigningKey}, RsaPrivateKey};\nfn f() { pkcs1v15::SigningKey::<Sha256>::new(key); }":    "at_risk",
		"use openssl::rsa::*;\nuse rsa::nothing::*;\nfn f() { Rsa::generate(2048); }":                                      "at_risk",
		"use ring::signature::{self as s, KeyPair};\nfn f() { s::Ed25519KeyPair::generate_pkcs8(&rng); }":                  "at_risk",
		"use rsa::" + strings.Repeat("a", 2*longestName) + "::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, 1); }": "unknown",
	} {
		found, _, gap := boundedSource(context.Background(), "rust")([]byte(source), 10)
		if gap != "" || len(found) != 1 || found[0].Result != want {
			t.Errorf("%.60s: %+v %s, want %s", source, found, gap, want)
		}
	}
}
