// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// settingsOfSource gives what the reader finds, one short text for each.
func settingsOfSource(t *testing.T, language, source string) []string {
	t.Helper()
	found := []string{}
	for _, item := range tlsSettings(context.Background(), []byte(source), language, nil, 100) {
		text := fmt.Sprintf("%d %s", item.Line, item.Algorithm)
		for _, more := range []string{item.Parameter, item.ProtocolVersion, item.Mode} {
			if more != "" {
				text += " " + more
			}
		}
		if item.Bits != 0 && !strings.Contains(item.Parameter, fmt.Sprint(item.Bits)) {
			text += fmt.Sprint(" ", item.Bits)
		}
		switch {
		case item.Kind == engine.Inventory:
			text += " listed"
		case item.Kind == engine.Named:
			text += " named"
		case engine.NamesNewMethod(item):
			text += " new"
		default:
			text += " " + item.Result
		}
		if want := language + "_source"; item.Source != want {
			t.Errorf("the source is %s and not %s", item.Source, want)
		}
		found = append(found, text)
	}
	return found
}

func TestTLSSettingsInCode(t *testing.T) {
	for _, test := range []struct {
		name, language, source string
		want                   []string
	}{
		{"Go, old version", "go", "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n}", []string{"2 legacy TLS 1.0 at_risk"}},
		{"Go, assigned", "go", "cfg.MinVersion = tls.VersionTLS12\ncfg.MaxVersion = tls.VersionTLS12\n", []string{"1 TLS 1.2 listed", "2 TLS 1.2 at_risk"}},
		{"Go, only older groups", "go", "tls.Config{CurvePreferences: []tls.CurveID{\n\ttls.CurveP256,\n\ttls.X25519,\n}}", []string{"2 ECC P-256 at_risk", "3 X25519 at_risk"}},
		{"Go, older groups beside a new one", "go", "tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}", []string{"1 X25519MLKEM768 new", "1 ECC P-256 named"}},
		{"Go, a group added to a list", "go", "c := tls.Config{CurvePreferences: append(base, tls.CurveP256)}", []string{"1 ECC P-256 named"}},
		{"Go, cipher suites", "go", "c.CipherSuites = []uint16{\n\ttls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\ttls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,\n}",
			[]string{"2 3DES at_risk", "2 RSA at_risk", "3 AES gcm 128 listed", "3 SHA-256 listed"}},
		{"Go, switched off", "go", "//go:debug tlsmlkem=0\npackage main // tls\n", []string{"1 TLS at_risk"}},

		{"Node.js, options", "javascript", "https.createServer({ minVersion: 'TLSv1', maxVersion: 'TLSv1.2' })", []string{"1 legacy TLS 1.0 at_risk", "1 TLS 1.2 at_risk"}},
		{"Node.js, a default", "typescript", "tls.DEFAULT_MIN_VERSION = 'TLSv1.1'\nconst server = 'TLSv1'", []string{"1 legacy TLS 1.1 at_risk"}},
		{"Node.js, one version", "javascript", "tls.connect({ secureProtocol: 'TLSv1_2_method' })", []string{"1 TLS 1.2 at_risk"}},
		{"Node.js, groups", "javascript", "https.request({ ecdhCurve: 'P-384:P-256' })", []string{"1 ECC P-384 at_risk", "1 ECC P-256 at_risk"}},
		{"Node.js, a fallback", "typescript", "tls.connect({ minVersion: options.min || 'TLSv1' })", []string{"1 legacy TLS 1.0 at_risk"}},
		{"Node.js, ciphers", "javascript", "tls.createServer({ ciphers: 'ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:RC4-SHA:!MD5' })",
			[]string{"1 AES gcm 256 listed", "1 SHA-384 listed", "1 RSA at_risk", "1 AES 128 listed", "1 RC4 at_risk"}},
		{"Node.js, option", "javascript", "tls.createServer({ secureOptions: constants.SSL_OP_NO_TLSv1_3 })", []string{"1 TLS 1.2 at_risk"}},

		{"Node.js, options together", "typescript", "tls.createServer({ secureOptions: c.SSL_OP_NO_SSLv3 | c.SSL_OP_NO_TLSv1_3 })", []string{"1 TLS 1.2 at_risk"}},
		{"Node.js, a choice", "typescript", "tls.connect({ minVersion: old ? 'TLSv1' : 'TLSv1.2' })", []string{"1 legacy TLS 1.0 at_risk", "1 TLS 1.2 listed"}},

		{"Python, context", "python", "context.minimum_version = ssl.TLSVersion.TLSv1\ncontext.maximum_version = ssl.TLSVersion.TLSv1_2\n", []string{"1 legacy TLS 1.0 at_risk", "2 TLS 1.2 at_risk"}},
		{"Python, one version", "python", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n", []string{"1 TLS 1.2 at_risk"}},
		{"Python, keyword", "python", "ssl.wrap_socket(s, ssl_version=ssl.PROTOCOL_SSLv3)\n", []string{"1 legacy TLS SSL 3.0 at_risk"}},
		{"Python, one curve", "python", "context.set_ecdh_curve(\"prime256v1\")  # ssl\n", []string{"1 ECC P-256 at_risk"}},
		{"Python, option", "python", "context.options |= ssl.OP_NO_TLSv1_3\n", []string{"1 TLS 1.2 at_risk"}},
		{"Python, pyOpenSSL", "python", "ctx = SSL.Context(SSL.TLSv1_METHOD)\nctx.set_min_proto_version(SSL.TLS1_2_VERSION)\n", []string{"1 legacy TLS 1.0 at_risk", "2 TLS 1.2 listed"}},

		{"Python, ciphers added", "python", "urllib3.util.ssl_.DEFAULT_CIPHERS += \":RC4-SHA\"\n", []string{"1 RC4 at_risk", "1 RSA at_risk"}},
		{"Python, Twisted", "python", "CertificateOptions(insecurelyLowerMinimumTo=TLSVersion.TLSv1_0, lowerMaximumSecurityTo=TLSVersion.TLSv1_2)\n", []string{"1 legacy TLS 1.0 at_risk", "1 TLS 1.2 at_risk"}},

		{"Java, protocols", "java", "socket.setEnabledProtocols(new String[] {\"TLSv1\", \"TLSv1.2\"});", []string{"1 legacy TLS 1.0 at_risk", "1 TLS 1.2 at_risk"}},
		{"Java, with the new version", "java", "p.setProtocols(new String[] {\"TLSv1.2\", \"TLSv1.3\"});", []string{"1 TLS 1.2 listed", "1 TLS 1.3 listed"}},
		{"Java, context", "java", "SSLContext.getInstance(\"TLSv1.2\");\nSSLContext.getInstance(\"TLSv1.3\");", []string{"1 TLS 1.2 at_risk", "2 TLS 1.3 listed"}},
		{"Java, imported SSLContext", "java", "import javax.net.ssl.SSLContext;\nclass A { void f() throws Exception { SSLContext.getInstance(\"TLSv1.1\"); } }", []string{"2 legacy TLS 1.1 at_risk"}},
		{"Java, wildcard SSLContext", "java", "import javax.net.ssl.*;\nclass A { void f() throws Exception { SSLContext.getInstance(\"TLSv1.1\"); } }", []string{"2 legacy TLS 1.1 at_risk"}},
		{"Java, qualified javax SSLContext beside own import", "java", "import com.example.SSLContext;\nclass A { void f() throws Exception { javax.net.ssl.SSLContext.getInstance(\"TLSv1.1\"); } }", []string{"2 legacy TLS 1.1 at_risk"}},
		{"Java, groups", "java", "sslParameters.setNamedGroups(new String[] {\"x25519\", \"secp384r1\"});", []string{"1 X25519 at_risk", "1 ECC P-384 at_risk"}},
		{"Java, OkHttp", "java", "new Builder(MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_1).build();", []string{"1 TLS 1.2 at_risk", "1 legacy TLS 1.1 at_risk"}},
		{"Java, properties", "java", "System.setProperty(\"jdk.tls.client.protocols\", \"TLSv1.1,TLSv1.2\");\nSystem.setProperty(\"jdk.tls.namedGroups\", \"secp256r1\");",
			[]string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.2 at_risk", "2 ECC P-256 at_risk"}},

		{"Java, Apache", "java", "new SSLConnectionSocketFactory(context, new String[] {\"TLSv1.2\"}, null, verifier);", []string{"1 TLS 1.2 at_risk"}},
		{"Java, Netty", "java", "SslContextBuilder.forClient().protocols(\"TLSv1.3\").ciphers(List.of(\"TLS_AES_128_GCM_SHA256\")).build();", []string{"1 TLS 1.3 listed", "1 AES gcm 128 listed", "1 SHA-256 listed"}},

		{"C#, a number", "csharp", "ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;", []string{"1 TLS 1.2 at_risk"}},
		{"C#, numbers", "csharp", "ServicePointManager.SecurityProtocol = (SecurityProtocolType)768 | (SecurityProtocolType)12288;", []string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.3 listed"}},
		{"C#, the old default", "csharp", "stream.AuthenticateAsServer(certificate, false, SslProtocols.Default, false);", []string{"1 legacy TLS 1.0 at_risk"}},
		{"C#, one version", "csharp", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;", []string{"1 TLS 1.2 at_risk"}},
		{"C#, added", "csharp", "ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;", []string{"1 TLS 1.2 listed"}},
		{"C#, added in full", "csharp", "ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol | SecurityProtocolType.Tls12;", []string{"1 TLS 1.2 listed"}},
		{"C#, added to the same", "csharp", "options.SslProtocols = options.SslProtocols | SslProtocols.Tls12;", []string{"1 TLS 1.2 listed"}},
		{"C#, old and new", "csharp", "handler.SslProtocols = SslProtocols.Tls | SslProtocols.Tls12 | SslProtocols.Tls13;", []string{"1 legacy TLS 1.0 at_risk", "1 TLS 1.2 listed", "1 TLS 1.3 listed"}},
		{"C#, argument", "csharp", "await stream.AuthenticateAsClientAsync(host, certificates, SslProtocols.Tls12, false);", []string{"1 TLS 1.2 at_risk"}},
		{"C#, suites", "csharp", "new CipherSuitesPolicy([TlsCipherSuite.TLS_AES_256_GCM_SHA384])", []string{"1 AES gcm 256 listed", "1 SHA-384 listed"}},

		{"Rust, rustls", "rust", "ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])", []string{"1 TLS 1.2 at_risk"}},
		{"Rust, groups", "rust", "CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768, kx_group::SECP384R1], ..tls }", []string{"1 X25519MLKEM768 new", "1 ECC P-384 named"}},
		{"Rust, native-tls", "rust", "TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).build()", []string{"1 legacy TLS 1.0 at_risk"}},
		{"Rust, openssl", "rust", "ctx.set_groups_list(\"X25519:P-256\")?; // ssl", []string{"1 X25519 at_risk", "1 ECC P-256 at_risk"}},

		{"C, versions", "c", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);\nSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);", []string{"1 legacy TLS 1.0 at_risk", "2 TLS 1.2 at_risk"}},
		{"C, one version", "c", "ctx = SSL_CTX_new(TLSv1_2_client_method());", []string{"1 TLS 1.2 at_risk"}},
		{"C, groups", "c", "SSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519\");", []string{"1 X25519MLKEM768 new", "1 X25519 named"}},
		{"C, mbed TLS", "c", "mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);", []string{"1 legacy TLS 1.0 at_risk"}},
		{"C, curl", "c", "curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1 | CURL_SSLVERSION_MAX_TLSv1_2);", []string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.2 at_risk"}},
		{"C, wolfSSL", "c", "wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_1);", []string{"1 legacy TLS 1.1 at_risk"}},

		{"C++, Boost", "c", "boost::asio::ssl::context ctx{boost::asio::ssl::context::tlsv12_client};\nssl::context any(ssl::context::tls);", []string{"1 TLS 1.2 at_risk"}},

		{"PHP, a number", "php", "<?php curl_setopt($c, CURLOPT_SSLVERSION, 3); curl_setopt($c, CURLOPT_TIMEOUT, 4);", []string{"1 legacy TLS SSL 3.0 at_risk"}},
		{"PHP, Guzzle", "php", "<?php use GuzzleHttp\\Client; $c = new Client(['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]);", []string{"1 TLS 1.2 listed"}},
		{"PHP, crypto on a stream", "php", "<?php stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT);", []string{"1 legacy TLS 1.1 at_risk"}},
		{"PHP, stream", "php", "<?php $o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT, 'ciphers' => 'DES-CBC3-SHA']];",
			[]string{"1 TLS 1.2 at_risk", "1 3DES at_risk", "1 RSA at_risk"}},
		{"PHP, curl", "php", "<?php curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);\n$o = [CURLOPT_SSL_EC_CURVES => 'X25519'];", []string{"1 legacy TLS 1.0 at_risk", "2 X25519 at_risk"}},
	} {
		if got := settingsOfSource(t, test.language, test.source); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

// What is no setting, or does not say what is set, gives nothing.
func TestNoTLSSettingsInCode(t *testing.T) {
	for _, test := range []struct{ name, language, source string }{
		{"Go, nothing is set", "go", "server := &http.Server{TLSConfig: &tls.Config{}}"},
		{"Go, a variable", "go", "tls.Config{MinVersion: oldest, CurvePreferences: groups, CipherSuites: suites}"},
		{"Go, compared", "go", "if state.Version == tls.VersionTLS10 || cfg.MinVersion == tls.VersionTLS10 {\n}"},
		{"Go, a switch", "go", "switch name {\ncase \"MinVersion\", \"MaxVersion\":\n\tf.Set(uint16(tls.VersionTLS12))\n}"},
		{"Go, comment", "go", "// tls.Config{MinVersion: tls.VersionTLS10}\n"},
		{"Go, the new exchange stays on", "go", "//go:debug tlsmlkem=1\npackage main\n"},
		{"Go, a debug line in a text", "go", "/*\n//go:debug tlsmlkem=0\n*/\npackage main\n\nconst help = `\n//go:debug tlsmlkem=0\n` // tls\n"},
		{"Node.js, a type", "typescript", "interface TlsOptions { minVersion: 'TLSv1' | 'TLSv1.1' | 'TLSv1.2'; }"},
		{"Node.js, a choice", "javascript", "const v = secure ? minVersion : 'TLSv1' // tls"},
		{"Node.js, another minVersion", "javascript", "{ minVersion: '1.0', maxVersion: '2.4.1' } // tls"},
		{"Node.js, compared", "javascript", "if (tls.minVersion === 'TLSv1') warn()"},
		{"Node.js, all versions", "javascript", "tls.connect({ secureProtocol: 'SSLv23_method' }); tls.connect({ secureProtocol: 'TLS_method', ecdhCurve: 'auto' })"},
		{"Python, all versions", "python", "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nssl.create_default_context()\n"},
		{"Python, compared", "python", "if context.minimum_version < ssl.TLSVersion.TLSv1_2: pass\nassert ctx.minimum_version == ssl.TLSVersion.TLSv1\n"},
		{"Python, a list", "python", "options = [\n    ssl.OP_NO_TLSv1_2,\n    ssl.OP_NO_TLSv1_3,\n]\n"},
		{"Python, taken back", "python", "context.options &= ~ssl.OP_NO_TLSv1_3\n"},
		{"Java, any version", "java", "SSLContext.getInstance(\"TLS\"); Cipher.getInstance(\"TLSv1\"); client.protocols(List.of(Protocol.HTTP_1_1));"},
		{"Java, own imported SSLContext", "java", "import com.example.SSLContext;\nclass Connection {\n    void open() throws Exception {\n        SSLContext.getInstance(\"TLSv1.1\");\n    }\n}\n"},
		{"Java, own imported SSLContext shadows wildcard", "java", "import javax.net.ssl.*;\nimport com.example.SSLContext;\nclass Connection { void open() { SSLContext.getInstance(\"TLSv1.1\"); } }\n"},
		{"Java, own declared SSLContext", "java", "import javax.net.ssl.*;\nclass Connection {\n    void open() { SSLContext.getInstance(\"TLSv1.1\"); }\n    static class SSLContext { static void getInstance(String p) {} }\n}\n"},
		{"Java, qualified own SSLContext", "java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() { com.example.SSLContext.getInstance(\"TLSv1.1\"); } }\n"},
		{"Java, same-package SSLContext without javax import", "java", "package com.example;\nclass Connection { void open() { SSLContext.getInstance(\"TLSv1.1\"); } }\n"},
		{"Java, another property", "java", "System.setProperty(\"app.tls\", \"TLSv1\");"},
		{"C#, the system decides", "csharp", "handler.SslProtocols = SslProtocols.None;"},
		{"C#, compared", "csharp", "if (options.SslProtocols == SslProtocols.Tls || x.SslProtocols.HasFlag(SslProtocols.Tls)) { }"},
		{"C, all versions", "c", "SSL_CTX *ctx = SSL_CTX_new(TLS_client_method()); SSL_CTX_set_min_proto_version(ctx, 0); SSLv23_method();"},
		{"C, declared", "c", "const SSL_METHOD *TLSv1_method(void);"},
		{"C, a number", "c", "curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L); curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_DEFAULT);"},
		{"PHP, any version", "php", "<?php $o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLS_CLIENT]];"},
	} {
		if got := settingsOfSource(t, test.language, test.source); len(got) != 0 {
			t.Errorf("%s: got %q", test.name, got)
		}
	}
}

// A normal setting is listed and changes no exit code. An old one says what to do.
func TestTLSSettingsCount(t *testing.T) {
	run := scanned(t, "server.go", "package a\n\nimport \"crypto/tls\"\n\nvar a = tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n", Defaults())
	if run.Status(true) != 0 {
		t.Errorf("a normal setting changes the exit code: %+v", run.Observations)
	}
	hybrids := 0
	for _, item := range run.Observations {
		if item.Algorithm == "X25519MLKEM768" {
			hybrids++
		}
	}
	if hybrids != 1 {
		t.Errorf("the new key exchange is there %d times", hybrids)
	}
	run = scanned(t, "server.go", "package a\n\nimport \"crypto/tls\"\n\nvar a = tls.Config{\n\tMinVersion: tls.VersionTLS11,\n\tMaxVersion: tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{tls.CurveP256},\n\tCipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA},\n}\n", Defaults())
	if run.Status(true) != 1 || run.Status(false) != 0 {
		t.Errorf("the exit codes are %d and %d", run.Status(true), run.Status(false))
	}
	want := map[string]string{"legacy TLS": engine.WeakToday, "TLS": engine.Quantum, "ECC": engine.Quantum, "RC4": engine.WeakToday}
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			if !slices.Equal(item.Risks, []string{want[item.Algorithm]}) {
				t.Errorf("%s has the risks %v", item.Algorithm, item.Risks)
			}
			if engine.Replacement(item) == "" {
				t.Errorf("%s has no replacement", item.Algorithm)
			}
			delete(want, item.Algorithm)
		}
	}
	if len(want) != 0 {
		t.Errorf("not found: %v", want)
	}
}

func TestJavaOwnSSLContextScan(t *testing.T) {
	ownJava := "import com.example.SSLContext;\n\nclass Connection {\n    void open() throws Exception {\n        SSLContext.getInstance(\"TLSv1.1\");\n    }\n}\n"
	if run := scanned(t, "Connection.java", ownJava, Defaults()); len(run.Observations) != 0 {
		t.Errorf("own Java SSLContext gave findings: %+v", run.Observations)
	}
	ownKotlin := "import com.example.SSLContext\n\nclass Connection {\n    fun open() {\n        SSLContext.getInstance(\"TLSv1.1\")\n    }\n}\n"
	if run := scanned(t, "Connection.kt", ownKotlin, Defaults()); len(run.Observations) != 0 {
		t.Errorf("own Kotlin SSLContext gave findings: %+v", run.Observations)
	}
	jdkJava := "import javax.net.ssl.SSLContext;\n\nclass Connection {\n    void open() throws Exception {\n        SSLContext.getInstance(\"TLSv1.1\");\n    }\n}\n"
	run := scanned(t, "Connection.java", jdkJava, Defaults())
	if len(run.Observations) != 1 || run.Observations[0].Algorithm != "legacy TLS" || run.Observations[0].Result != engine.AtRisk {
		t.Errorf("javax.net.ssl.SSLContext gave unexpected findings: %+v", run.Observations)
	}
}

// The class of Java stays found when the file has another class of this name,
// or does not show where the name comes from.
func TestJavaSSLContextStaysFound(t *testing.T) {
	const body = "class A { Object f() throws Exception { return SSLContext.getInstance(\"TLSv1.1\"); } }\n"
	for name, one := range map[string]struct{ file, source string }{
		"own class with another name": {"A.kt", "import javax.net.ssl.SSLContext\nimport com.example.SSLContext as OwnContext\nfun f() = SSLContext.getInstance(\"TLSv1.1\")\n"},
		"nested in another class":     {"A.java", "package a;\nimport javax.net.ssl.SSLContext;\n" + body + "class B { static class SSLContext { } }\n"},
		"import of a module":          {"A.java", "package a;\nimport module java.base;\n" + body},
		"part of a file":              {"A.java", "import java.security.SecureRandom;\nSSLContext c = SSLContext.getInstance(\"TLSv1.1\");\n"},
	} {
		run := scanned(t, one.file, one.source, Defaults())
		if len(run.Observations) != 1 || run.Observations[0].Algorithm != "legacy TLS" || run.Observations[0].Result != engine.AtRisk {
			t.Errorf("%s: got %+v", name, run.Observations)
		}
	}
	other := "import com.example.*;\n" + body
	if run := scanned(t, "A.java", other, Defaults()); len(run.Observations) != 0 {
		t.Errorf("a class of another package gave findings: %+v", run.Observations)
	}
}

func TestJavaAndKotlinTLSv1OnlyOnce(t *testing.T) {
	for _, tc := range []struct {
		file, source string
		wantAlg      string
		wantVersion  string
		wantResult   string
	}{
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"TLSv1\"); } }\n", "legacy TLS", "1.0", engine.AtRisk},
		{"Connection.kt", "import javax.net.ssl.SSLContext\nclass Connection { fun open() { SSLContext.getInstance(\"TLSv1\") } }\n", "legacy TLS", "1.0", engine.AtRisk},
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"TLS\"); } }\n", "TLS", "", engine.Unknown},
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"SSLv3\"); } }\n", "legacy TLS", "SSL 3.0", engine.AtRisk},
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"TLSv1.1\"); } }\n", "legacy TLS", "1.1", engine.AtRisk},
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"TLSv1.2\"); } }\n", "TLS", "1.2", engine.AtRisk},
		{"Connection.java", "import javax.net.ssl.SSLContext;\nclass Connection { void open() throws Exception { SSLContext.getInstance(\"TLSv1.3\"); } }\n", "TLS", "1.3", engine.Unknown},
	} {
		run := scanned(t, tc.file, tc.source, Defaults())
		if len(run.Observations) != 1 || run.Observations[0].Algorithm != tc.wantAlg || run.Observations[0].ProtocolVersion != tc.wantVersion || run.Observations[0].Result != tc.wantResult {
			t.Errorf("%s %q: got %+v, want 1 %s %s %s", tc.file, tc.source, run.Observations, tc.wantAlg, tc.wantVersion, tc.wantResult)
		}
	}
}

// Very long and broken input ends soon.
func TestTLSSettingsHostileInput(t *testing.T) {
	const size = 1 << 20
	for name, part := range map[string]string{
		"keys": "minVersion:", "keys in brackets": "{minVersion:(", "calls": "setProperty(", "values": "'TLSv1',", "groups": "ecdhCurve:'P-256:X25519',",
		"open brackets": "[", "ciphers": "ciphers:'RC4-SHA:!RC4:AES128-SHA',", "words": "tls ",
	} {
		source := "tls {ciphers:[" + strings.Repeat(part, size/len(part))
		for _, language := range []string{"javascript", "java", "python", "c", "go"} {
			start := time.Now()
			tlsSettings(context.Background(), []byte(source), language, nil, 10000)
			if took := time.Since(start); took > timeFactor*20*time.Second {
				t.Errorf("%s in %s took %v", name, language, took)
			}
		}
	}
}
