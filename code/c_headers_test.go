// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// shownIn gives what a scan of these files lists, as file:line method purpose result.
func shownIn(t *testing.T, files map[string]string) []string {
	t.Helper()
	options := Defaults()
	options.ShowPaths = true
	run := scanFiles(t, files, options)
	got := []string{}
	for _, item := range run.Observations {
		size := item.Parameter
		if item.Bits != 0 {
			size = fmt.Sprint(item.Bits)
		}
		got = append(got, strings.Join(strings.Fields(fmt.Sprintf("%s:%d %s %s %s %s", item.Locator, item.Line, item.Algorithm, size, item.Purpose, item.Result)), " "))
	}
	slices.Sort(got)
	return got
}

func TestLibraryFromAHeaderOfTheProject(t *testing.T) {
	const call = "int f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n"
	const made, cue = "2 RSA 2048 key_generation at_risk", "2 RSA unknown unknown"
	for _, one := range []struct {
		name, file, include string
		others              map[string]string
		want                string
	}{
		{"beside it", "src/a.c", "common.h", map[string]string{"src/common.h": "#pragma once\n  #  include <openssl/rsa.h>\n"}, made},
		{"in a folder above", "src/net/tls/a.cpp", "net/common.hpp", map[string]string{"src/net/common.hpp": "#include <openssl/rsa.h>\n"}, made},
		{"in the folder include", "src/a.c", "app/common.h", map[string]string{"include/app/common.h": "#include <openssl/rsa.h>\n"}, made},
		{"through another header", "src/a.c", "common.h", map[string]string{"src/common.h": "#include \"base/all.h\"\n", "src/base/all.h": "#include \"../ssl.h\"\n", "src/ssl.h": "#include <openssl/rsa.h>\n"}, made},
		{"headers that include each other", "a.c", "one.h", map[string]string{"one.h": "#include \"two.h\"\n", "two.h": "#include \"one.h\"\n"}, cue},
		{"another library", "a.c", "common.h", map[string]string{"common.h": "#include <gcrypt.h>\n"}, cue},
		{"in a comment", "a.c", "common.h", map[string]string{"common.h": "// #include <openssl/rsa.h>\n"}, cue},
		{"a helper that is not here", "a.c", "base/openssl_help.h", nil, made},
		{"outside of the folder", "a.c", "../common.h", nil, cue},
	} {
		files := map[string]string{one.file: "#include \"" + one.include + "\"\n" + call}
		for name, text := range one.others {
			files[name] = text
		}
		if got := shownIn(t, files); !slices.Equal(got, []string{one.file + ":" + one.want}) {
			t.Errorf("%s gives %q", one.name, got)
		}
	}
	// A name with < and > can be a header of the project too.
	if got := shownIn(t, map[string]string{"src/a.c": "#include <app/common.h>\n" + call, "include/app/common.h": "#include <openssl/rsa.h>\n"}); !slices.Equal(got, []string{"src/a.c:" + made}) {
		t.Errorf("with < and > %q", got)
	}
	// The project has a function of this name itself.
	if got := shownIn(t, map[string]string{"a.c": "#include \"md5.h\"\nvoid f(void) { MD5_Init(&c); }\n", "md5.h": "void MD5_Init(MD5_CTX *c);\n"}); len(got) != 0 {
		t.Errorf("its own function %q", got)
	}
}

// Each header is read once, and it counts once in the budget.
func TestHeadersAreCountedOnce(t *testing.T) {
	header := "#include <openssl/rsa.h>\n" + strings.Repeat("// text\n", 100)
	files := map[string]string{"a.h": header}
	for i := range 20 {
		files[fmt.Sprintf("b%d.c", i)] = "#include \"a.h\"\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n"
	}
	options, total := Defaults(), 0
	for _, text := range files {
		total += len(text)
	}
	options.MaxTotalBytes = int64(total)
	run := scanFiles(t, files, options)
	if len(run.Coverage.Skipped) != 0 || run.Coverage.Checked != len(files) || len(run.Observations) != 20 {
		t.Errorf("%d findings, %+v", len(run.Observations), run.Coverage)
	}
}

func TestNamesInANamespaceWithoutAName(t *testing.T) {
	for text, want := range map[string]string{
		"namespace {\nconstexpr auto kName = \"ARGON2ID\";\n}\nvoid f() { EVP_KDF_fetch(nullptr, kName, nullptr); }\n":                      "a.cc:5 Argon2id key_derivation unknown",
		"namespace app {\nnamespace {\nconst char *const kName = \"SCRYPT\";\n}\nvoid f() { EVP_KDF_fetch(nullptr, kName, nullptr); }\n}\n": "a.cc:6 scrypt key_derivation unknown",
		"extern \"C\" {\nstatic const char kName[] = \"HKDF\";\n}\nvoid f() { EVP_KDF_fetch(nullptr, kName, nullptr); }\n":                  "a.cc:5 HKDF key_derivation unknown",
		"void g() { const char *kName = \"HKDF\"; }\nvoid f() { EVP_KDF_fetch(nullptr, kName, nullptr); }\n":                                "",
		"namespace { const char *const kName = \"HKDF\"; }\nvoid f(const char *kName) { EVP_KDF_fetch(nullptr, kName, nullptr); }\n":        "",
		"namespace a { const char *const kName = \"HKDF\"; }\nnamespace b { void f() { EVP_KDF_fetch(nullptr, kName, nullptr); } }\n":       "",
	} {
		if got := strings.Join(shownIn(t, map[string]string{"a.cc": "#include <openssl/kdf.h>\n" + text}), "|"); got != want {
			t.Errorf("%s gives %q", text, got)
		}
	}
}

func TestQt(t *testing.T) {
	const hash, mac = "#include <QCryptographicHash>\n", "#include <QtCore/QMessageAuthenticationCode>\n"
	checkBound(t, "input.cpp", []boundCase{
		{"at once", hash + "void f() {\n  auto a = QCryptographicHash::hash(\n    data,\n    QCryptographicHash::Sha1).toBase64();\n}\n", []string{"3 SHA-1 unknown unknown"}},
		{"objects", hash + "void f() {\n  QCryptographicHash a(QCryptographicHash::Md5);\n  QCryptographicHash b{QCryptographicHash::Sha256};\n  auto c = new QCryptographicHash(QCryptographicHash::Sha3_512);\n}\n",
			[]string{"3 MD5 unknown unknown", "4 SHA-256 hash unknown", "5 SHA3-512 hash unknown"}},
		{"in the list of a constructor", hash + "A::A() : hash_(QCryptographicHash::Blake2b_512) {}\n", []string{"2 BLAKE2b hash unknown"}},
		{"a MAC", mac + "void f() {\n  QMessageAuthenticationCode::hash(m, k, QCryptographicHash::Sha256);\n  QMessageAuthenticationCode a(QCryptographicHash::Sha1, k);\n}\n",
			[]string{"4 SHA-1 mac at_risk", "3 HMAC-SHA-256 mac unknown"}},
		{"a key from a password", "#include <QPasswordDigestor>\nvoid f() { QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha1, p, s, 1000, 32); }\n", []string{"2 PBKDF2 key_derivation unknown"}},
		{"keys", "#include <QSslKey>\nvoid f() {\n  QSslKey a(pem, QSsl::Rsa);\n  QSslKey b(&file, QSsl::Ec, QSsl::Pem);\n}\n", []string{"3 RSA key_loading at_risk", "4 ECC key_loading at_risk"}},
		{"TLS", "#include <QtNetwork/QSslSocket>\nvoid f() {\n  socket->connectToHostEncrypted(host, 443);\n  s.startServerEncryption();\n}\n", []string{"3 TLS key_establishment unknown", "4 TLS key_establishment unknown"}},
		{"only a name", hash + "int f(QCryptographicHash::Algorithm a) {\n  if (a == QCryptographicHash::Sha1) return 1;\n  switch (a) { case QCryptographicHash::Md5: return 2; }\n  return QCryptographicHash::hashLength(QCryptographicHash::Sha1);\n}\n", nil},
		{"without its header", "#include <string>\nvoid f() { QCryptographicHash::hash(d, QCryptographicHash::Sha1); socket->connectToHostEncrypted(h, 1); }\n", nil},
	})
}

func TestTLSInC(t *testing.T) {
	const want = "a.c:2 TLS key_establishment unknown"
	for header, call := range map[string]string{
		"openssl/ssl.h": "SSL_CTX_new(TLS_client_method())", "wolfssl/ssl.h": "wolfSSL_CTX_new(m)", "mbedtls/ssl.h": "mbedtls_ssl_setup(&s, &c)", "gnutls/gnutls.h": "gnutls_init(&s, GNUTLS_CLIENT)",
	} {
		if got := shownIn(t, map[string]string{"a.c": "#include <" + header + ">\nvoid f(void) { x = " + call + "; }\n"}); !slices.Equal(got, []string{want}) {
			t.Errorf("%s gives %q", call, got)
		}
		if got := shownIn(t, map[string]string{"a.c": "#include <stdio.h>\nvoid f(void) { x = " + call + "; }\n"}); len(got) != 0 && !strings.HasPrefix(call, "mbedtls_") {
			t.Errorf("%s without its header gives %q", call, got)
		}
	}
	run := scanFiles(t, map[string]string{"a.c": "#include <openssl/ssl.h>\nvoid f(void) { SSL_CTX_new(m); }\n"}, Defaults())
	if len(run.Observations) != 1 || run.Observations[0].Kind != engine.Inventory {
		t.Errorf("it counts: %+v", run.Observations)
	}
}
