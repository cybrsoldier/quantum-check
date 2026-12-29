// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
	"time"
)

// A setting that takes TLS 1.3 out counts as a risk only when the code always
// makes it.
func TestTLSSettingsUnderACondition(t *testing.T) {
	const c = "SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);\n"
	const depends, risk = "listed", "at_risk"
	for _, test := range []struct{ name, language, source, want string }{
		{"C, without brackets", "c", "if (!(protocols & PROTO_TLSv1_3))\n    " + c, depends},
		{"C, in a block", "c", "if (config.max_version < 13) {\n    log(ctx);\n    " + c + "}\n", depends},
		{"C, in the other branch", "c", "if (proto & TLS1_3) {\n    a();\n} else {\n    " + c + "}\n", depends},
		{"C, the other branch without brackets", "c", "if (tls13) { a(); }\nelse\n    " + c, depends},
		{"C, two blocks up", "c", "if (disable_tls13) {\n    if (ctx != NULL) {\n        " + c + "    }\n}\n", depends},
		{"C, after a block", "c", "if (!tls13_mode) {\n    if (x) { a(); }\n    " + c + "}\n", depends},
		{"C, always", "c", "void f(void) {\n    " + c + "}\n", risk},
		{"C, only when there is one", "c", "if (ctx != NULL)\n    " + c, risk},
		{"C, only when there is one, in a block", "c", "if (ctx) {\n    " + c + "}\n", risk},
		{"C, the condition is over", "c", "if (max_version < 13) { a(); }\n" + c, risk},
		{"C, the condition is over, without brackets", "c", "if (max_version < 13) a();\n" + c, risk},
		{"C, another function", "c", "void g(void) {\n    if (max_version) { a(); }\n}\nvoid f(void) {\n    " + c + "}\n", risk},
		{"C, in a comment", "c", "/* if (max_version < 13) */\n" + c, risk},
		{"C, the lowest version", "c", "if (config->ssl_min_ver) {\n    " + c + "}\n", depends},
		{"C, TLS is on", "c", "if (config->ssl_enabled) {\n    " + c + "}\n", risk},
		{"C, TLS is on, without brackets", "c", "if (allow_tls)\n    " + c, risk},
		{"C, many connections", "c", "if (c->max_retries > 3 || !allow_io()) {\n    " + c + "}\n", risk},
		{"C, a server", "c", "if (is_tls_server && protocol == HTTPS) {\n    " + c + "}\n", risk},
		{"C, the version of the library", "c", "if (OPENSSL_VERSION_NUMBER >= 0x10101000L) {\n    " + c + "}\n", risk},
		{"Python, the library has it", "python", "if hasattr(ssl, 'OP_NO_TLSv1_3'):\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, the version of the library", "python", "if ssl.OPENSSL_VERSION_INFO >= (1, 1, 1):\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, TLS is on", "python", "if config.ssl_enabled:\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Go, TLS is on", "go", "if cfg.EnableTLS {\n\tcfg.MaxVersion = tls.VersionTLS12\n}\n", risk},
		{"Go, when nothing is set", "go", "if cfg.MaxVersion == 0 {\n\tcfg.MaxVersion = tls.VersionTLS12\n}\n", risk},
		{"Go, a value", "go", "if version == tls.VersionTLS12 {\n\tcfg.MaxVersion = tls.VersionTLS12\n}\n", depends},
		{"Node.js, a method with the name of a condition", "javascript", "const host = url.match(protocolVersion)\ntls.connect({ maxVersion: 'TLSv1.2' })\n", risk},
		{"Node.js, a function with such a name", "javascript", "match(maxVersion)\ntls.connect({ maxVersion: 'TLSv1.2' })\n", risk},
		{"Node.js, the condition is over", "javascript", "if (maxVersion < 13) log('old')\ntls.connect({ maxVersion: 'TLSv1.2' })\n", risk},
		{"Node.js, on the next line", "javascript", "if (!tls13)\n  tls.connect({ maxVersion: 'TLSv1.2' })\n", depends},
		{"Go, a condition", "go", "if opts.DisableTLS13 {\n\tcfg.MaxVersion = tls.VersionTLS12\n}\n", depends},
		{"Go, always", "go", "cfg.MaxVersion = tls.VersionTLS12\n", risk},
		{"Go, an error before", "go", "if err != nil {\n\treturn err\n}\ncfg.MaxVersion = tls.VersionTLS12\n", risk},
		{"Python, a condition", "python", "if not self.tls13:\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", depends},
		{"Python, in the other branch", "python", "if version == '1.3':\n    pass\nelse:\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", depends},
		{"Python, always", "python", "def f(ctx):\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, the condition is over", "python", "if version:\n    a()\nctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, another function", "python", "if version:\n    def f(ctx):\n        ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Node.js, a condition", "javascript", "if (options.maxVersion < 13) {\n  tls.connect({ maxVersion: 'TLSv1.2' })\n}\n", depends},
		{"Node.js, always", "javascript", "tls.connect({ maxVersion: 'TLSv1.2' })\n", risk},
	} {
		found := settingsOfSource(t, test.language, test.source)
		if len(found) != 1 || !strings.HasSuffix(found[0], test.want) {
			t.Errorf("%s: got %q, want %s", test.name, found, test.want)
		}
	}
}

// Ruby and Swift have readers of their own.
func TestConditionsInRubyAndSwift(t *testing.T) {
	const depends, risk = "TLS protocol_configuration unknown", "TLS protocol_configuration at_risk"
	const setting = "ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION"
	checkBound(t, "input.rb", []boundCase{
		{"a condition", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\nif options[:max_version] == '1.2'\n  " + setting + "\nend\n", []string{"4 " + depends, "2 TLS key_establishment unknown"}},
		{"a condition after it", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\n" + setting + " unless tls13\n", []string{"3 " + depends, "2 TLS key_establishment unknown"}},
		{"always", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\nif version\n  a\nend\n" + setting + "\n", []string{"6 " + risk, "2 TLS key_establishment unknown"}},
	})
	checkBound(t, "input.swift", []boundCase{
		{"a condition", "import Foundation\nlet c = URLSessionConfiguration.default\nif disableTLS13 {\n    a()\n    c.tlsMaximumSupportedProtocolVersion = .TLSv12\n}\n", []string{"5 " + depends}},
		{"always", "import Foundation\nlet c = URLSessionConfiguration.default\nc.tlsMaximumSupportedProtocolVersion = .TLSv12\n", []string{"3 " + risk}},
	})
}

// Many settings, brackets and lines do not make it slow.
func TestTLSConditionsHostileInput(t *testing.T) {
	const line = "SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);\n"
	for name, source := range map[string]string{
		"many settings":    strings.Repeat(line, 4000),
		"many blocks":      strings.Repeat("if (a) {", 20000) + line,
		"closed blocks":    strings.Repeat("{}", 40000) + line + strings.Repeat("} else {", 4000) + line,
		"nothing is ended": strings.Repeat("if (", 40000) + line,
		"many questions":   strings.Repeat("a ? ", 40000) + line,
	} {
		start := time.Now()
		settingsOfSource(t, "c", source)
		settingsOfSource(t, "python", source)
		if took := time.Since(start); took > timeFactor*20*time.Second {
			t.Errorf("%s: %s", name, took)
		}
	}
}

// One line or one function can have two settings.
func TestTLSSettingsBesideEachOther(t *testing.T) {
	for _, test := range []struct{ language, source, want string }{
		{"c", "if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {\n    return 0;\n} else if (!SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)) {\n    return 0;\n}\n", "1 TLS 1.2 listed, 3 TLS 1.2 at_risk"},
		{"c", "if (opts->max_version < 13) {\n    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n}\n", "2 TLS 1.2 listed, 3 TLS 1.2 listed"},
		{"javascript", "tls.connect({ maxVersion: tls13 ? 'TLSv1.3' : 'TLSv1.2' })\n", "1 TLS 1.3 listed, 1 TLS 1.2 listed"},
	} {
		if got := strings.Join(settingsOfSource(t, test.language, test.source), ", "); got != test.want {
			t.Errorf("%s: got %q, want %q", test.source, got, test.want)
		}
	}
}
