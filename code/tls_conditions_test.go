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
		{"C, after a block", "c", "if (legacy_mode) {\n    if (x) { a(); }\n    " + c + "}\n", depends},
		{"C, always", "c", "void f(void) {\n    " + c + "}\n", risk},
		{"C, only when there is one", "c", "if (ctx != NULL)\n    " + c, risk},
		{"C, only when there is one, in a block", "c", "if (ctx) {\n    " + c + "}\n", risk},
		{"C, the condition is over", "c", "if (max_version < 13) { a(); }\n" + c, risk},
		{"C, the condition is over, without brackets", "c", "if (max_version < 13) a();\n" + c, risk},
		{"C, another function", "c", "void g(void) {\n    if (max_version) { a(); }\n}\nvoid f(void) {\n    " + c + "}\n", risk},
		{"C, in a comment", "c", "/* if (max_version < 13) */\n" + c, risk},
		{"Go, a condition", "go", "if opts.DisableTLS13 {\n\tcfg.MaxVersion = tls.VersionTLS12\n}\n", depends},
		{"Go, always", "go", "cfg.MaxVersion = tls.VersionTLS12\n", risk},
		{"Go, an error before", "go", "if err != nil {\n\treturn err\n}\ncfg.MaxVersion = tls.VersionTLS12\n", risk},
		{"Python, a condition", "python", "if not self.tls13:\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", depends},
		{"Python, in the other branch", "python", "if version == '1.3':\n    pass\nelse:\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", depends},
		{"Python, always", "python", "def f(ctx):\n    ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, the condition is over", "python", "if version:\n    a()\nctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Python, another function", "python", "if version:\n    def f(ctx):\n        ctx.options |= ssl.OP_NO_TLSv1_3\n", risk},
		{"Node.js, a condition", "javascript", "if (options.legacyTLS) {\n  tls.connect({ maxVersion: 'TLSv1.2' })\n}\n", depends},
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
		{"a condition", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\nif options[:legacy]\n  " + setting + "\nend\n", []string{"4 " + depends, "2 TLS key_establishment unknown"}},
		{"a condition after it", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\n" + setting + " if legacy\n", []string{"3 " + depends, "2 TLS key_establishment unknown"}},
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
