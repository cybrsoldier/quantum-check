// SPDX-License-Identifier: Apache-2.0

package patch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

// make1 makes the patch for a folder with these files.
func make1(t *testing.T, files map[string]string) (*Result, string) {
	t.Helper()
	folder := t.TempDir()
	for name, text := range files {
		place := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(place), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options := code.Defaults()
	options.ShowPaths = true
	run := engine.NewRun("code", "local source tree", "test")
	if err := code.Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	result, err := Make(context.Background(), folder, options, run)
	if err != nil {
		t.Fatal(err)
	}
	return result, folder
}

func TestSimpleChanges(t *testing.T) {
	for _, tc := range []struct{ name, file, before, line, after string }{
		{"nginx", "nginx.conf", "http {\n%s\n}\n", "  ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # TLSv1 for old tills", "  ssl_protocols TLSv1.2 TLSv1.3; # TLSv1 for old tills"},
		{"nginx, other order", "nginx.conf", "http {\n%s\n}\n", "  ssl_protocols TLSv1.3 TLSv1.2 TLSv1.1 TLSv1;", "  ssl_protocols TLSv1.3 TLSv1.2;"},
		{"nginx, in the middle", "nginx.conf", "http {\n%s\n}\n", "  ssl_protocols TLSv1.3 TLSv1 TLSv1.2;", "  ssl_protocols TLSv1.3 TLSv1.2;"},
		{"Apache, all", "httpd.conf", "%s\n", "SSLProtocol all -SSLv3", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"},
		{"Apache, one is left out already", "httpd.conf", "%s\n", "SSLProtocol All -SSLv2 -SSLv3 -TLSv1", "SSLProtocol All -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"},
		{"Apache, added", "httpd.conf", "%s\n", "SSLProtocol -all +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
		{"HAProxy", "haproxy.cfg", "global\n%s\n", "  ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets", "  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets"},
		{"Dovecot", "dovecot.conf", "%s\n", "ssl_min_protocol = TLSv1", "ssl_min_protocol = TLSv1.2"},
		{"PostgreSQL", "postgresql.conf", "%s\n", "ssl_min_protocol_version = 'TLSv1.1'", "ssl_min_protocol_version = 'TLSv1.2'"},
		{"MySQL", "my.cnf", "[mysqld]\n%s\n", "tls_version = TLSv1,TLSv1.1,TLSv1.2", "tls_version = TLSv1.2"},
		{"Go", "a.go", "package a\nimport \"crypto/tls\"\n%s\n", "var c = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13}", "var c = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}"},
		{"Python", "a.py", "import ssl\nc = ssl.create_default_context()\n%s\n", "c.minimum_version = ssl.TLSVersion.TLSv1_1", "c.minimum_version = ssl.TLSVersion.TLSv1_2"},
		{"Python, 1.0", "a.py", "import ssl\nc = ssl.create_default_context()\n%s\n", "c.minimum_version = ssl.TLSVersion.TLSv1  # TLSv1", "c.minimum_version = ssl.TLSVersion.TLSv1_2  # TLSv1"},
		{"Node.js", "a.js", "const https = require('https');\n%s\n", "https.createServer({ minVersion: 'TLSv1', key, cert });", "https.createServer({ minVersion: 'TLSv1.2', key, cert });"},
		{"Java", "A.java", "class A { void f(javax.net.ssl.SSLSocket s) {\n%s\n} }\n", `s.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"});`, `s.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});`},
		{"C#", "a.cs", "using System.Net;\nclass A { void F() {\n%s\n} }\n", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;"},
		{"Ruby", "a.rb", "require 'net/http'\nhttp = Net::HTTP.new('a', 443)\n%s\n", "http.min_version = OpenSSL::SSL::TLS1_VERSION", "http.min_version = OpenSSL::SSL::TLS1_2_VERSION"},
		{"C", "a.c", "#include <openssl/ssl.h>\n%s\n", "void f(SSL_CTX *c) { SSL_CTX_set_min_proto_version(c, TLS1_1_VERSION); }", "void f(SSL_CTX *c) { SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION); }"},
		{"Rust", "a.rs", "use openssl::ssl::{SslVersion, SslContextBuilder};\n%s\n", "fn f(b: &mut SslContextBuilder) { b.set_min_proto_version(Some(SslVersion::TLS1)).unwrap(); }", "fn f(b: &mut SslContextBuilder) { b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap(); }"},
		{"Swift", "a.swift", "import Foundation\nlet c = URLSessionConfiguration.default\n%s\n", "c.tlsMinimumSupportedProtocolVersion = .TLSv11", "c.tlsMinimumSupportedProtocolVersion = .TLSv12"},
		{"PHP", "a.php", "<?php\n%s\n", "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);", "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);"},
		{"Terraform", "a.tf", "resource \"azurerm_storage_account\" \"a\" {\n%s\n}\n", `  min_tls_version = "TLS1_0"`, `  min_tls_version = "TLS1_2"`},
		{"Terraform, a number", "a.tf", "resource \"azurerm_mssql_server\" \"a\" {\n%s\n}\n", `  minimum_tls_version = "1.0"`, `  minimum_tls_version = "1.2"`},
		{"CloudFront", "a.tf", "resource \"aws_cloudfront_distribution\" \"a\" {\n  viewer_certificate {\n%s\n  }\n}\n", `    minimum_protocol_version = "TLSv1.1_2016"`, `    minimum_protocol_version = "TLSv1.2_2021"`},
		{"Istio", "a.yaml", "apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - tls:\n      mode: SIMPLE\n%s\n", "      minProtocolVersion: TLSV1_0", "      minProtocolVersion: TLSV1_2"},
		{"Envoy", "a.yaml", "tls_params:\n%s\n", "  tls_minimum_protocol_version: TLSv1_0", "  tls_minimum_protocol_version: TLSv1_2"},
		{"Azure, no line between the digits", "a.tf", "resource \"azurerm_cosmosdb_account\" \"a\" {\n%s\n}\n", `  minimal_tls_version = "Tls11"`, `  minimal_tls_version = "Tls12"`},
		{"wolfSSL", "a.c", "#include <wolfssl/ssl.h>\n%s\n", "void f(WOLFSSL_CTX *c) { wolfSSL_CTX_SetMinVersion(c, WOLFSSL_TLSV1); }", "void f(WOLFSSL_CTX *c) { wolfSSL_CTX_SetMinVersion(c, WOLFSSL_TLSV1_2); }"},
		{"Rust, native-tls", "a.rs", "use native_tls::{Protocol, TlsConnector};\n%s\n", "fn f() { TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).build(); }", "fn f() { TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv12)).build(); }"},
		{"libcurl, lowest and newest", "a.php", "<?php\n%s\n", "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_TLSv1_2);", "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);"},
		{"Terraform, a list", "a.tf", "resource \"aws_cloudfront_distribution\" \"a\" {\n  origin {\n    custom_origin_config {\n%s\n    }\n  }\n}\n", `      origin_ssl_protocols = ["TLSv1", "TLSv1.2"]`, `      origin_ssl_protocols = ["TLSv1.2"]`},
		{"Kotlin", "a.kt", "import okhttp3.*\n%s\n", "val c = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_0, TlsVersion.TLS_1_2).build()", "val c = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2).build()"},
		{"other line ends", "nginx.conf", "http {\r\n%s\n}\r\n", "  ssl_protocols TLSv1.1 TLSv1.2;\r", "  ssl_protocols TLSv1.2;\r"},
		{"no line end", "dovecot.conf", "ssl = required\n%s", "ssl_min_protocol = TLSv1", "ssl_min_protocol = TLSv1.2"},
	} {
		source := strings.Replace(tc.before, "%s", tc.line, 1)
		result, folder := make1(t, map[string]string{tc.file: source})
		if len(result.Changes) != 1 || len(result.Left) != 0 || result.Changes[0].After != strings.TrimSuffix(tc.after, "\r") {
			t.Errorf("%s: %+v %+v", tc.name, result.Changes, result.Left)
			continue
		}
		if now, _ := os.ReadFile(filepath.Join(folder, tc.file)); string(now) != source {
			t.Errorf("%s: the file was changed", tc.name)
		}
		applied(t, tc.name, folder, tc.file, result.Unified(), strings.Replace(tc.before, "%s", tc.after, 1))
	}
}

// applied puts the patch in with git, and compares the file.
func applied(t *testing.T, name, folder, file string, patch []byte, want string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Log("git is not here, so the patch was not tried")
		return
	}
	run := func(more ...string) {
		command := exec.Command(git, append([]string{"-c", "core.autocrlf=false", "apply", "--whitespace=nowarn"}, more...)...)
		command.Dir, command.Stdin = folder, strings.NewReader(string(patch))
		command.Env = append(os.Environ(), "GIT_CEILING_DIRECTORIES="+filepath.Dir(folder))
		if out, err := command.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s\n%s", name, err, out, patch)
		}
	}
	before, _ := os.ReadFile(filepath.Join(folder, file))
	run()
	if now, _ := os.ReadFile(filepath.Join(folder, file)); string(now) != want {
		t.Errorf("%s: %q, want %q", name, now, want)
	}
	run("-R")
	if now, _ := os.ReadFile(filepath.Join(folder, file)); string(now) != string(before) {
		t.Errorf("%s: it cannot be undone", name)
	}
}

func TestLeftToAPerson(t *testing.T) {
	for _, tc := range []struct{ name, file, source, reason string }{
		{"only old versions", "nginx.conf", "http {\n  ssl_protocols SSLv3 TLSv1;\n}\n", noSimpleChange},
		{"no TLS 1.2 in the list", "nginx.conf", "http {\n  ssl_protocols TLSv1.1 TLSv1.3;\n}\n", noSimpleChange},
		{"mail between servers", "main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3\n", betweenServers},
		{"the only version", "a.py", "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", noSimpleChange},
		{"a method of its own", "a.js", "require('tls').connect({ secureProtocol: 'TLSv1_method' });\n", noSimpleChange},
		{"the version of a context", "A.java", "class A { void f() throws Exception { javax.net.ssl.SSLContext.getInstance(\"TLSv1\"); } }\n", noSimpleChange},
		{"the newest version", "a.go", "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{MaxVersion: tls.VersionTLS11}\n", noSimpleChange},
		{"a policy", "a.tf", "resource \"aws_lb_listener\" \"a\" {\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n", noSimpleChange},
		{"a choice in C", "a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *c, int old) { SSL_CTX_set_min_proto_version(c, old ? TLS1_VERSION : TLS1_2_VERSION); }\n", noSimpleChange},
		{"a choice without spaces", "a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *c, int old) { SSL_CTX_set_min_proto_version(c, old?TLS1_VERSION:TLS1_2_VERSION); }\n", noSimpleChange},
		{"one of two in Python", "a.py", "import ssl\nc = ssl.create_default_context()\nc.minimum_version = (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2)[new]\n", noSimpleChange},
		{"it goes on in the next line", "httpd.conf", "SSLProtocol all \\\n  -SSLv3\n", noSimpleChange},
		{"a name nobody has", "a.py", "import ssl\nc = ssl.create_default_context()\nc.minimum_version = ssl.TLSVersion.SSLv3\n", noSimpleChange},
		{"a name nobody has, PHP", "a.php", "<?php\ncurl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_SSLv3);\n", noSimpleChange},
		{"CloudFront with its own addresses", "a.tf", "resource \"aws_cloudfront_distribution\" \"a\" {\n  viewer_certificate {\n    ssl_support_method = \"vip\"\n    minimum_protocol_version = \"TLSv1\"\n  }\n}\n", ownAddresses},
		{"signs that turn the text around", "nginx.conf", "http {\n  # \u202e old\n  ssl_protocols TLSv1.1 TLSv1.2;\n}\n", oddSigns},
		{"another control sign", "nginx.conf", "http {\n  # \u009b31m\n  ssl_protocols TLSv1.1 TLSv1.2;\n}\n", oddSigns},
		{"a list from which one is taken", "a.js", "const tls = require('tls');\nconst v = ['TLSv1', 'TLSv1.2'];\ntls.createServer({ minVersion: v[0] });\n", noSimpleChange},
		{"control signs", "nginx.conf", "http {\n  # \x1b[31m\n  ssl_protocols TLSv1.1 TLSv1.2;\n}\n", oddSigns},
	} {
		result, _ := make1(t, map[string]string{tc.file: tc.source})
		if len(result.Changes) != 0 || len(result.Unified()) != 0 || len(result.Left) != 1 || result.Left[0].Reason != tc.reason {
			t.Errorf("%s: %+v %+v", tc.name, result.Changes, result.Left)
		}
	}
}

// Two settings that belong together do not change one without the other.
func TestSettingsThatBelongTogether(t *testing.T) {
	for _, tc := range []struct{ name, file, source, reason string }{
		{"lowest and newest", "a.go", "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tMaxVersion: tls.VersionTLS11,\n}\n", newestIsOld},
		{"lowest and newest of a server", "openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1\nMaxProtocol = TLSv1.1\n", newestIsOld},
		{"lowest and newest with a mark", "a.go", "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tMaxVersion: tls.VersionTLS11, // quantum-check: ignore: old tills\n}\n", newestIsOld},
		{"lowest and the only one", "a.rb", "require 'net/http'\nhttp = Net::HTTP.new('a', 443)\nhttp.min_version = OpenSSL::SSL::TLS1_VERSION\nhttp.ssl_version = :TLSv1\n", lookTogether},
	} {
		result, _ := make1(t, map[string]string{tc.file: tc.source})
		left := 2
		if strings.Contains(tc.source, "ignore:") {
			left = 1
		}
		if len(result.Changes) != 0 || len(result.Left) != left || result.Left[0].Reason != tc.reason {
			t.Errorf("%s: %+v %+v", tc.name, result.Changes, result.Left)
		}
	}
	// A list on another line stands on its own.
	result, _ := make1(t, map[string]string{"nginx.conf": "http {\n  ssl_protocols TLSv1.1 TLSv1.2;\n  server { ssl_protocols TLSv1; }\n}\n"})
	if len(result.Changes) != 1 || result.Changes[0].Line != 2 || len(result.Left) != 1 {
		t.Errorf("%+v", result)
	}
}

// Keys, signatures and ciphers stay as they are.
func TestNothingElseChanges(t *testing.T) {
	result, _ := make1(t, map[string]string{
		"a.py":         "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 1024)\n",
		"a.go":         "package a\nimport \"crypto/md5\"\nvar h = md5.New()\n",
		"nginx.conf":   "http {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers RC4-SHA:DES-CBC3-SHA;\n  ssl_ecdh_curve prime256v1;\n}\n",
		"sshd_config":  "KexAlgorithms diffie-hellman-group1-sha1\n",
		"test/a.go":    "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS10}\n",
		"vendor/b.go":  "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS10}\n",
		"docs/text.md": "ssl_protocols TLSv1 TLSv1.2;\n",
	})
	if len(result.Changes) != 0 || len(result.Left) != 0 || len(result.Unified()) != 0 {
		t.Errorf("%+v", result)
	}
}

func TestPatchOfSeveralPlaces(t *testing.T) {
	far := strings.Repeat("# a line\n", 20)
	result, folder := make1(t, map[string]string{"my conf/nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\nssl_protocols TLSv1.1 TLSv1.2;\n# 1\n# 2\n# 3\n# 4\nssl_protocols SSLv3 TLSv1.2;\n" + far + "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;"})
	text := string(result.Unified())
	if len(result.Changes) != 4 || strings.Count(text, "@@ -") != 2 || !strings.HasPrefix(text, "--- a/my conf/nginx.conf\t\n+++ b/my conf/nginx.conf\t\n@@ -1,10 +1,10 @@\n") {
		t.Errorf("%+v\n%s", result.Changes, text)
	}
	applied(t, "several places", folder, "my conf/nginx.conf", result.Unified(), "ssl_protocols TLSv1.2;\nssl_protocols TLSv1.2;\n# 1\n# 2\n# 3\n# 4\nssl_protocols TLSv1.2;\n"+far+"ssl_protocols TLSv1.2 TLSv1.3;")
}

// Two arguments of a function are no list, and neither is a list with a fixed
// length. The check does not know all of these, so this is about the line alone.
func TestListsThatStayAsTheyAre(t *testing.T) {
	for _, line := range []string{
		"set_range(ctx, TLS1_VERSION, TLS1_2_VERSION);",
		`setRange("TLSv1", "TLSv1.2")`,
		`x = ("TLSv1", "TLSv1.2")`,
		`const char *v[2] = {"TLSv1", "TLSv1.2"};`,
		`let v: [&str; 2] = ["TLSv1", "TLSv1.2"];`,
		`set(new[] {"TLSv1", "TLSv1.2"}, 2);`,
		`v = ["TLSv1", "TLSv1.2"][0]`,
		`v = List.of("TLSv1", "TLSv1.2").get(0);`,
		`v = "TLSv1,TLSv1.2".split(",")[1];`,
		`p &= ~(SslProtocols.Tls | SslProtocols.Tls12);`,
		`versions = {"TLSv1": "TLSv1.2"}`,
		`v = strict ? "TLSv1.2" : "TLSv1";`,
		`  "TLSv1", "TLSv1.2",`,
		"  bind :443 ssl-min-ver TLSv1.0 force-tlsv11",
	} {
		for _, newerToo := range []bool{true, false} {
			if text, _, found := newer(line, newerToo); found {
				t.Errorf("%s became %s", line, text)
			}
		}
	}
}

// One line that cannot change must not make a file with many lines slow.
func TestManyLinesWithOneBadOne(t *testing.T) {
	list, one := "http {\n"+strings.Repeat("  server { ssl_protocols TLSv1 TLSv1.2; }\n", 1500), "  server { ssl_protocols TLSv1; }\n"
	start := time.Now()
	result, _ := make1(t, map[string]string{"nginx.conf": list + one + "}\n", "a.go": "package a\nimport \"crypto/tls\"\n" + strings.Repeat("var _ = &tls.Config{MinVersion: tls.VersionTLS10}\n", 700) + "var _ = []uint16{tls.VersionTLS10, tls.VersionTLS12}\n"})
	if len(result.Changes) < 2200 || time.Since(start) > 40*time.Second {
		t.Errorf("%d changes, %d left, in %s", len(result.Changes), len(result.Left), time.Since(start))
	}
}

// Lines of all kinds must not stop it.
func FuzzNewer(f *testing.F) {
	for _, line := range []string{"", "ssl_protocols TLSv1 TLSv1.2;\r\n", "SSLProtocol all", "a = \"1.0\"", ":TLSv1, :TLSv1_2", "'", "\\", "Tls", "SslProtocols.Tls | SslProtocols.Tls12", "minimum_protocol_version = SSLv3"} {
		f.Add(line, true)
		f.Add(line, false)
	}
	f.Fuzz(func(t *testing.T, line string, newerToo bool) {
		text, _, found := newer(line, newerToo)
		if found && line[len(withoutEnd(line)):] != text[len(withoutEnd(text)):] {
			t.Errorf("%q became %q", line, text)
		}
	})
}
