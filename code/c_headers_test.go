// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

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
		{"in a longer comment", "a.c", "common.h", map[string]string{"common.h": "/*\n#include <openssl/rsa.h>\n*/\n"}, cue},
		{"switched off", "a.c", "common.h", map[string]string{"common.h": "#if 0\n#include <openssl/rsa.h>\n#else\n#include <stdio.h>\n#endif\n"}, cue},
		{"not switched off", "a.c", "common.h", map[string]string{"common.h": "#if 0\n#include <stdio.h>\n#else\n  #include <openssl/rsa.h> // for keys\n#endif\n"}, made},
		{"in a circle", "a.c", "one.h", map[string]string{"one.h": "#include \"two.h\"\n", "two.h": "#include \"three.h\"\n#include \"one.h\"\n", "three.h": "#include \"one.h\"\n#include \"four.h\"\n", "four.h": "#include <openssl/rsa.h>\n"}, made},
		{"a helper that is not here", "a.c", "base/openssl_help.h", nil, made},
		{"outside of the folder", "a.c", "../common.h", nil, cue},
		{"in another folder", "src/event/a.c", "core.h", map[string]string{"src/core/core.h": "#include <event_tls.h>\n", "src/event/event_tls.h": "#include <openssl/rsa.h>\n"}, made},
		{"in another folder, with its own", "src/a.c", "net/core.h", map[string]string{"lib/net/core.h": "#include <openssl/rsa.h>\n", "lib/other/core.h": "#include <gcrypt.h>\n"}, made},
		{"in two other folders", "src/a.c", "core.h", map[string]string{"one/core.h": "#include <openssl/rsa.h>\n", "two/core.h": "#include <openssl/rsa.h>\n"}, cue},
		{"the one that is nearer", "app/src/a.c", "core.h", map[string]string{"app/lib/core.h": "#include <openssl/rsa.h>\n", "other/lib/core.h": "#include <gcrypt.h>\n"}, made},
		{"in capitals", "src/a.c", "core.h", map[string]string{"lib/Core.h": "#include <openssl/rsa.h>\n"}, cue},
		{"in a folder of packages", "src/a.c", "core.h", map[string]string{"node_modules/x/core.h": "#include <openssl/rsa.h>\n"}, cue},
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

// Every header of a circle brings the same, whichever file asks first.
func TestHeadersInACircle(t *testing.T) {
	files := map[string]string{"one.h": "#include \"two.h\"\n", "two.h": "#include \"three.h\"\n#include <openssl/rsa.h>\n", "three.h": "#include \"one.h\"\n#include \"last.h\"\n", "last.h": "#include <stdio.h>\n"}
	want := []string{}
	for i, header := range []string{"three", "one", "two"} {
		files[fmt.Sprintf("%d.c", i)] = "#include \"" + header + ".h\"\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n"
		want = append(want, fmt.Sprintf("%d.c:2 RSA 2048 key_generation at_risk", i))
	}
	files["9.c"] = "#include \"last.h\"\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n"
	if got := shownIn(t, files); !slices.Equal(got, append(want, "9.c:2 RSA unknown unknown")) {
		t.Errorf("%q", got)
	}
}

// Headers are followed however many there are, and those that are not in the
// project cost next to nothing.
func TestManyHeaders(t *testing.T) {
	const call = "int f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n"
	files := map[string]string{"a.c": "#include \"h0.h\"\n" + call, "h1000.h": "#include <openssl/rsa.h>\n"}
	for i := range 1000 {
		files[fmt.Sprintf("h%d.h", i)] = fmt.Sprintf("#include \"h%d.h\"\n", i+1)
	}
	if got := shownIn(t, files); !slices.Equal(got, []string{"a.c:2 RSA 2048 key_generation at_risk"}) {
		t.Errorf("a long way: %q", got)
	}

	var missing strings.Builder
	for i := range 60 {
		fmt.Fprintf(&missing, "#include \"lib/x%d.h\"\n", i)
	}
	files = map[string]string{}
	for i := range 300 {
		files[fmt.Sprintf("src/mod%d/part%d/a/b/c/d/e/x.cpp", i, i)] = missing.String() + call
	}
	started := time.Now()
	run := scanFiles(t, files, Defaults())
	if took := time.Since(started); len(run.Observations) != 300 || took > timeFactor*20*time.Second { // It took minutes when each path was tried.
		t.Errorf("%d findings in %v", len(run.Observations), took)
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
		{"the long name", hash + "auto a = QCryptographicHash::hash(d, QCryptographicHash::Algorithm::Md5);\n", []string{"2 MD5 unknown unknown"}},
		{"only shown", hash + "void f() {\n  box->addItem(\"SHA-256\", QCryptographicHash::Sha256);\n  socket.write(QCryptographicHash::Sha256);\n}\n", nil},
		{"a MAC", mac + "void f() {\n  QMessageAuthenticationCode::hash(m, k, QCryptographicHash::Sha256);\n  QMessageAuthenticationCode a(QCryptographicHash::Sha1, k);\n}\n",
			[]string{"4 SHA-1 mac at_risk", "3 HMAC-SHA-256 mac unknown"}},
		{"a key from a password", "#include <QPasswordDigestor>\nvoid f() { QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha1, p, s, 1000, 32); }\n", []string{"2 PBKDF2 key_derivation unknown"}},
		{"keys", "#include <QSslKey>\nvoid f() {\n  QSslKey a(pem, QSsl::Rsa);\n  QSslKey b(&file, QSsl::Ec, QSsl::Pem);\n}\n", []string{"3 RSA key_loading at_risk", "4 ECC key_loading at_risk"}},
		{"TLS", "#include <QtNetwork/QSslSocket>\nvoid f() {\n  socket->connectToHostEncrypted(host, 443);\n  s.startServerEncryption();\n}\n", []string{"3 TLS key_establishment unknown", "4 TLS key_establishment unknown"}},
		{"a function of the project", "#include <QtNetwork/QSslSocket>\nvoid Client::connectToHostEncrypted(const QString &host) { open(host); }\nvoid f() { if (a.connectToHostEncrypted(host)) { b(); } }\n", []string{"3 TLS key_establishment unknown"}},
		{"only a name", hash + "int f(QCryptographicHash::Algorithm a) {\n  if (a == QCryptographicHash::Sha1) return 1;\n  switch (a) { case QCryptographicHash::Md5: return 2; }\n  return QCryptographicHash::hashLength(QCryptographicHash::Sha1);\n}\n", nil},
		{"without its header", "#include <string>\nvoid f() { QCryptographicHash::hash(d, QCryptographicHash::Sha1); socket->connectToHostEncrypted(h, 1); }\n", nil},
	})
}

// A hash that is an argument of any other function is only a name.
func TestNamesInQt(t *testing.T) {
	run := scanFiles(t, map[string]string{"a.cpp": "#include <QCryptographicHash>\nvoid f(QComboBox *box) { box->addItem(\"MD5\", QCryptographicHash::Md5); }\nvoid g() { QCOMPARE(file.algorithm(), QCryptographicHash::Sha1); }\n"}, Defaults())
	if len(run.Observations) != 2 {
		t.Fatalf("%+v", run.Observations)
	}
	for _, item := range run.Observations {
		if item.Kind != engine.Named || item.Result != engine.Unknown {
			t.Errorf("%+v", item)
		}
	}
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
