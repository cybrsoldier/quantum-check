// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Code that takes old methods out, chooses between many or only talks about
// them allows nothing old.
func TestTLSSettingsThatAllowNothingOld(t *testing.T) {
	for _, test := range []struct{ name, language, source string }{
		{"Java, filtered", "java", `s.setEnabledProtocols(Arrays.stream(s.getEnabledProtocols()).filter(p -> !p.equals("SSLv3")).toArray(String[]::new));`},
		{"Java, filtered list", "java", `s.setEnabledProtocols(Arrays.stream(new String[] {"SSLv3", "TLSv1.2"}).filter(p -> !p.equals("SSLv3")).toArray(String[]::new));`},
		{"Java, own function", "java", `s.setEnabledProtocols(without(s.getSupportedProtocols(), "SSLv3", "TLSv1"));`},
		{"Java, filtered suites", "java", `s.setEnabledCipherSuites(all.stream().filter(c -> !c.contains("RC4") && !c.contains("_DES_") && !c.contains("NULL")).toArray(String[]::new));`},
		{"Java, a constant", "java", `socket.setEnabledCipherSuites(SUITES_WITHOUT_3DES); other.setEnabledCipherSuites(DEFAULT_NO_NULL_CIPHERS);`},
		{"Node.js, filtered", "javascript", `tls.connect({ ciphers: tls.getCiphers().filter(c => !c.includes('RC4')).join(':') })`},
		{"Node.js, replaced", "javascript", `tls.connect({ ciphers: tls.DEFAULT_CIPHERS.replace('RC4-SHA', '') })`},
		{"Node.js, replaced in a text", "javascript", `tls.connect({ ciphers: 'RC4-SHA:HIGH'.replace('RC4-SHA:', '') })`},
		{"Node.js, compared", "javascript", `tls.connect({ ciphers: list.filter(c => c !== 'DES-CBC3-SHA') })`},
		{"Node.js, French", "javascript", `const texts = { ssl: { ciphers: 'Liste des suites de chiffrement' } }`},
		{"Node.js, English", "javascript", `const tls = { ciphers: 'Null means the default list of OpenSSL', minVersion: 'Oldest version, TLSv1 or newer', ecdhCurve: 'P-256 is the default' }`},
		{"Node.js, a schema", "javascript", `const tls = { minVersion: { type: 'string', enum: ['TLSv1', 'TLSv1.1', 'TLSv1.2'], default: 'TLSv1.2' } }`},
		{"Node.js, Joi", "javascript", `const tls = { minVersion: Joi.string().valid('TLSv1.1', 'TLSv1.2'), maxVersion: z.enum(['TLSv1.2', 'TLSv1.3']) }`},
		{"Node.js, other ciphers", "javascript", `const https = require('https'); const ciphers = ['aes-128-cbc', 'des-ede3-cbc', 'rc4'];`},
		{"Node.js, asked", "javascript", `if (tls.version & constants.SSL_OP_NO_TLSv1_3) {}; const secureOptions = flags & constants.SSL_OP_NO_TLSv1_3`},
		{"Python, replaced", "python", `ctx.set_ciphers(DEFAULT.replace("RC4-SHA", ""))  # ssl`},
		{"Python, a constant", "python", `ctx.set_ciphers(CIPHERS_NO_RC4)  # ssl`},
		{"Python, a sentence", "python", `help = {"ssl": "", "ciphers": "RC4 and DES are not allowed here"}`},
		{"Python, taken out", "python", "ctx.options = ctx.options & ~ssl.OP_NO_TLSv1_3\nctx.options = ctx.options & ~(ssl.OP_NO_TLSv1_3 | ssl.OP_NO_TLSv1_2)\n"},
		{"Python, tables", "python", "tls_versions = {\"1.0\": ssl.TLSVersion.TLSv1}\ntls_versions = [\"TLSv1\", \"TLSv1.1\"]\nssl_version = {\"1\": ssl.PROTOCOL_TLSv1}[name]\n"},
		{"Python, SSH", "python", `transport.get_security_options().ciphers = ("aes256-ctr", "3des-cbc")  # not ssl`},
		{"C, a constant", "c", `SSL_CTX_set_cipher_list(ctx, CIPHERS_NO_RC4);`},
		{"C, taken out", "c", `SSL_CTX_set_options(ctx, options & ~(SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TLSv1_2));`},
		{"C, compared", "c", `SSL_CTX_set_min_proto_version(ctx, old >= TLS1_1_VERSION ? old : 0); SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION > old ? old : 0); if (method == TLSv1_1_method()) { }`},
		{"C++, defined", "c", "const SSL_METHOD *TLSv1_method() {\n  return TLSv1_method();\n}"},
		{"C++, Boost, a case", "c", `switch (m) { case ssl::context::tlsv1: break; } if (method == boost::asio::ssl::context::tlsv11) { }`},
		{"C#, taken out", "csharp", `ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol & ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls);`},
		{"C#, turned around", "csharp", `ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol ^ SecurityProtocolType.Ssl3;`},
		{"C#, chosen", "csharp", `options.SslProtocols = version switch { "1.0" => SslProtocols.Tls, _ => SslProtocols.None };`},
		{"Rust, chosen", "rust", `builder.min_tls_version(match v { "1.0" => Version::TLS_1_0, _ => Version::TLS_1_2 })`},
		{"Go, a function", "go", "cfg := tls.Config{MinVersion: func() uint16 { return tls.VersionTLS10 }()}"},
		{"C++, Boost, allowed again", "c", `ctx.clear_options(ssl::context::no_tlsv1_3); ctx.set_options(o & ~(ssl::context::no_tlsv1_2 | (ssl::context::no_tlsv1_3))); if (o & ssl::context::no_tlsv1_3) { }`},
		{"C++, Boost, a table", "c", `std::map<std::string, int> versions = {{"tlsv1", ssl::context::tlsv1}, {"tlsv11", ssl::context::tlsv11}};`},
		{"Node.js, a list of choices", "javascript", `const tls = { minVersion: ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'] }`},
		{"Python, minus", "python", `ctx.options = ctx.options - ssl.OP_NO_TLSv1_3`},
		{"TypeScript, a type", "typescript", `interface Options { minVersion: tls.SecureVersion | 'TLSv1' }`},
		{"C, taken out alone", "c", `SSL_CTX_set_options(ctx, ~SSL_OP_NO_TLSv1_3);`},
		{"Node.js, a sentence with a group", "javascript", `const tls = { ecdhCurve: 'P-256, the default one' }`},
		{"Python, a variable", "python", `ctx.set_ciphers(RC4)  # ssl`},
		{"Go, debug behind a comment", "go", "/* a */ //go:debug tlsmlkem=0\npackage main // tls\n"},
		{"Go, a variable", "go", "cfg := tls.Config{CipherSuites: suites_no_rc4}"},
	} {
		if got := settingsOfSource(t, test.language, test.source); len(got) != 0 {
			t.Errorf("%s: got %q", test.name, got)
		}
	}
}

func TestMoreTLSSettings(t *testing.T) {
	for _, test := range []struct {
		name, language, source string
		want                   []string
	}{
		{"C#, options in a call", "csharp", `await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host, EnabledSslProtocols = SslProtocols.Tls12 });`, []string{"1 TLS 1.2 at_risk"}},
		{"C#, a named argument", "csharp", `ssl.AuthenticateAsClient(host, null, enabledSslProtocols: SslProtocols.Tls12, checkCertificateRevocation: true);`, []string{"1 TLS 1.2 at_risk"}},
		{"C#, one more on the next line", "csharp", "S.SecurityProtocol = SecurityProtocolType.Tls12;\nS.SecurityProtocol |= SecurityProtocolType.Tls13;", []string{"1 TLS 1.2 listed", "2 TLS 1.3 listed"}},
		{"C#, an old one on the next line", "csharp", "S.SecurityProtocol = SecurityProtocolType.Tls12;\nS.SecurityProtocol |= SecurityProtocolType.Tls11;", []string{"1 TLS 1.2 at_risk", "2 legacy TLS 1.1 at_risk"}},
		{"C#, hexadecimal", "csharp", `ServicePointManager.SecurityProtocol = (SecurityProtocolType)0x300 | (SecurityProtocolType)0xC00;`, []string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.2 at_risk"}},
		{"Node.js, twice the same", "javascript", `https.createServer({ minVersion: 'TLSv1', maxVersion: 'TLSv1' })`, []string{"1 legacy TLS 1.0 at_risk"}},
		{"Node.js, lowest and highest", "javascript", `https.createServer({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' })`, []string{"1 TLS 1.2 at_risk"}},
		{"Node.js, a condition", "javascript", `tls.connect({ minVersion: allowed.includes('TLSv1') ? 'TLSv1.1' : 'TLSv1.2' })`, []string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.2 listed"}},
		{"Node.js, a joined list", "javascript", `tls.connect({ ciphers: ['ECDHE-RSA-AES128-GCM-SHA256', 'DES-CBC3-SHA'].join(':') })`, []string{"1 AES gcm 128 listed", "1 SHA-256 listed", "1 3DES at_risk", "1 RSA at_risk"}},
		{"Python, a joined list", "python", `ctx.set_ciphers(":".join(["ECDHE+AESGCM", "RC4-SHA"]))  # ssl`, []string{"1 AES gcm listed", "1 RC4 at_risk", "1 RSA at_risk"}},
		{"Python, options in a list of keys", "python", `options = {"ssl_version": ssl.PROTOCOL_TLSv1, "x": 1}`, []string{"1 legacy TLS 1.0 at_risk"}},
		{"Python, paho", "python", `client.tls_set(ca, tls_version=ssl.PROTOCOL_TLSv1_1)`, []string{"1 legacy TLS 1.1 at_risk"}},
		{"Python, a call in a call", "python", `context = Context(ssl.SSLContext(ssl.PROTOCOL_TLSv1))`, []string{"1 legacy TLS 1.0 at_risk"}},
		{"Ciphers taken out again", "javascript", `tls.connect({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:DES-CBC3-SHA:!RC4:!3DES' })`, []string{"1 AES gcm 128 listed", "1 SHA-256 listed"}},
		{"A suite taken out again", "javascript", `tls.connect({ ciphers: 'RC4-SHA:CAMELLIA128-SHA:!CAMELLIA128-SHA:!RC4-SHA:HIGH' })`, []string{}},
		{"A group taken out", "c", `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:-X25519");`, []string{"1 X25519MLKEM768 new"}},
		{"A compared version", "javascript", `tls.connect({ minVersion: wanted === 'TLSv1' ? undefined : 'TLSv1.2' })`, []string{"1 TLS 1.2 listed"}},
		{"Java, no sign in", "java", `s.setEnabledCipherSuites(new String[] {"SSL_DH_anon_WITH_RC4_128_MD5", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"});`, []string{"1 RC4 at_risk", "1 MD5 at_risk", "1 legacy TLS at_risk", "1 AES cbc 128 listed"}},
		{"C#, no sign in", "csharp", `new CipherSuitesPolicy(new[] { TlsCipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA })`, []string{"1 legacy TLS at_risk", "1 AES cbc 128 listed"}},
		{"The lowest level", "python", "ctx.set_ciphers(\"RC4-SHA:HIGH@SECLEVEL=0\")  # ssl\nctx.set_ciphers(\"DES-CBC3-SHA@SECLEVEL=0\")\n", []string{"1 RC4 at_risk", "1 RSA at_risk", "2 3DES at_risk", "2 RSA at_risk"}},
		{"Selectors of long ago, and unknown ones", "javascript", `tls.connect({ ciphers: 'HIGH:RC4-SHA:!KRB5:!aNULL:!kNewOne:FUTURE-1' })`, []string{"1 RC4 at_risk", "1 RSA at_risk"}},
		{"Names that are no suites", "java", `System.setProperty("https.cipherSuites", "SSL_RSA_WITH_RC4_128_SHA,TLS_EMPTY_RENEGOTIATION_INFO_SCSV");`, []string{"1 RC4 at_risk", "1 RSA at_risk"}},
		{"BoringSSL", "c", `SSL_CTX_set_cipher_list(ctx, "[ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-ECDSA-CHACHA20-POLY1305]:DES-CBC3-SHA");`, []string{"1 AES gcm 128 listed", "1 SHA-256 listed", "1 ChaCha20-Poly1305 listed", "1 3DES at_risk", "1 RSA at_risk"}},
		{"A text that ends with a sign", "c", "SSL_CTX_set_cipher_list(ctx, \"HIGH:!aNULL:!\"\n  \"RC4-SHA\");", []string{}},
		{"Node.js, constants of a call", "javascript", `tls.connect({ secureOptions: require('crypto').constants.SSL_OP_NO_TLSv1_3 })`, []string{"1 TLS 1.2 at_risk"}},
		{"Node.js, masks", "javascript", `tls.connect({ secureOptions: flags & mask | constants.SSL_OP_NO_TLSv1_3 })`, []string{"1 TLS 1.2 at_risk"}},
		{"Node.js, an index", "javascript", `tlsOptions['maxVersion'] = 'TLSv1.2'`, []string{"1 TLS 1.2 at_risk"}},
		{"Java, the old greeting", "java", "s.setEnabledProtocols(new String[] {\"SSLv2Hello\", \"TLSv1.2\"});\ns.setProtocols(\"TLSv1.2\" + \",\" + \"TLSv1.1\");", []string{"1 TLS 1.2 at_risk", "2 TLS 1.2 at_risk", "2 legacy TLS 1.1 at_risk"}},
		{"Java, Apache, ciphers", "java", `new SSLConnectionSocketFactory(context, new String[] {"TLSv1.3"}, new String[] {"TLS_RSA_WITH_RC4_128_SHA"}, verifier);`, []string{"1 TLS 1.3 listed", "1 RC4 at_risk", "1 RSA at_risk"}},
		{"C#, a new list", "csharp", `new CipherSuitesPolicy(new List<TlsCipherSuite>() { TlsCipherSuite.TLS_RSA_WITH_RC4_128_MD5 })`, []string{"1 RC4 at_risk", "1 MD5 at_risk", "1 RSA at_risk"}},
		{"C#, the value of a property", "csharp", `public SslProtocols SslProtocols { get; set; } = SslProtocols.Tls11;`, []string{"1 legacy TLS 1.1 at_risk"}},
		{"C#, more for another object", "csharp", "a.SslProtocols = SslProtocols.Tls12;\nb.SslProtocols |= SslProtocols.Tls13;", []string{"1 TLS 1.2 at_risk", "2 TLS 1.3 listed"}},
		{"C#, a function beside it", "csharp", `a.SslProtocols = Choose(1) | SslProtocols.Tls12;`, []string{"1 TLS 1.2 listed"}},
		{"PHP, implode", "php", `<?php $o = ['ssl' => ['ciphers' => implode(':', ['RC4-SHA', 'AES128-SHA'])]];`, []string{"1 RC4 at_risk", "1 RSA at_risk", "1 AES 128 listed"}},
		{"PHP, an index", "php", `<?php $o['ssl']['crypto_method'] = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT; $guzzle['crypto_method'] = STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT;`, []string{"1 TLS 1.2 at_risk", "1 legacy TLS 1.1 at_risk"}},
		{"Python, a constant of a call", "python", `s = wrap(s, ssl_version=import_module("ssl").PROTOCOL_TLSv1_2)`, []string{"1 TLS 1.2 at_risk"}},
		{"Python, named arguments", "python", "ssl.SSLContext(protocol=ssl.PROTOCOL_TLSv1_2)\nkwargs[\"ssl_version\"] = ssl.PROTOCOL_TLSv1\n", []string{"1 TLS 1.2 at_risk", "2 legacy TLS 1.0 at_risk"}},
		{"The RSA key exchange", "c", `SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:kRSA");`, []string{"1 AES gcm listed", "1 RSA at_risk"}},
		{"C, a long number", "c", `curl_easy_setopt(curl, CURLOPT_SSLVERSION, 4L);`, []string{"1 legacy TLS 1.0 at_risk"}},
		{"C++, Boost, an option", "c", `ctx.set_options(ssl::context::default_workarounds | ssl::context::no_tlsv1_3);`, []string{"1 TLS 1.2 at_risk"}},
		{"Go, Kubernetes", "go", `o := Options{MinTLSVersion: "VersionTLS10"}`, []string{"1 legacy TLS 1.0 at_risk"}},
		{"Go, a draft", "go", `c := tls.Config{CurvePreferences: []tls.CurveID{tls.X25519Kyber768Draft00, tls.X25519}}`, []string{"1 Kyber 768 named", "1 X25519 named"}},
		{"Go, a list with its own names", "go", `c := tls.Config{CipherSuites: append([]uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, more...)}`, []string{"1 RC4 at_risk", "1 RSA at_risk"}},
		{"Java, Tomcat", "java", `ssl.setProtocols("TLSv1.2+TLSv1.1");`, []string{"1 TLS 1.2 at_risk", "1 legacy TLS 1.1 at_risk"}},
		{"Java, Mail and Kafka", "java", "props.put(\"mail.smtp.ssl.protocols\", \"TLSv1.1 TLSv1.2\");\nprops.put(SslConfigs.SSL_ENABLED_PROTOCOLS_CONFIG, \"TLSv1.2\");\nprops.put(\"other\", SSLContext.getInstance(\"TLSv1\"));",
			[]string{"1 legacy TLS 1.1 at_risk", "1 TLS 1.2 at_risk", "2 TLS 1.2 at_risk", "3 legacy TLS 1.0 at_risk"}},
		{"PHP, Laravel", "php", `<?php Http::withOptions(['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]);`, []string{"1 TLS 1.2 listed"}},
		{"PHP, a stream in a class", "php", `<?php class HttpClient { function f() { stream_context_create(array('ssl' => array('verify_peer' => true, 'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT))); } }`, []string{"1 TLS 1.2 at_risk"}},
		{"PHP, an option of a stream", "php", `<?php stream_context_set_option($c, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT);`, []string{"1 legacy TLS 1.1 at_risk"}},
		{"PHP, joined texts", "php", `<?php $o = ['ssl' => ['ciphers' => 'ECDHE-RSA-AES128-GCM-SHA256:' . 'RC4-SHA']];`, []string{"1 AES gcm 128 listed", "1 SHA-256 listed", "1 RC4 at_risk", "1 RSA at_risk"}},
	} {
		if got := settingsOfSource(t, test.language, test.source); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

func countOf(run *engine.Run, algorithm, purpose, kind string) (count int) {
	for _, item := range run.Observations {
		if item.Algorithm == algorithm && item.Purpose == purpose && item.Kind == kind {
			count++
		}
	}
	return count
}

// A setting hides nothing else on its line. Files that were made small have
// everything on one line.
func TestTLSSettingsHideNothing(t *testing.T) {
	run := scanned(t, "a.js", "const jwt=require('jsonwebtoken'),https=require('https');https.request({ecdhCurve:'P-384',ciphers:'AES128-SHA'});jwt.sign(p,k,{algorithm:'ES256'});jwt.sign(p,k,{algorithm:'RS256'});\n", Defaults())
	for _, want := range []struct{ algorithm, purpose string }{{"ECC", "signature"}, {"ECC", "key_establishment"}, {"RSA", "signature"}, {"RSA", "key_establishment"}} {
		found := false
		for _, item := range run.Observations {
			found = found || item.Algorithm == want.algorithm && item.Purpose == want.purpose && item.Result == engine.AtRisk
		}
		if !found {
			t.Errorf("no %s for %s: %+v", want.algorithm, want.purpose, run.Observations)
		}
	}
	run = scanned(t, "a.py", "ctx.set_ciphers('RC4-SHA'); x = 'ES256'; y = 'RS256'  # ssl\n", Defaults())
	if countOf(run, "RC4", "protocol_configuration", "CONFIGURED") != 1 || countOf(run, "ECC", "signature", engine.Named) != 1 || countOf(run, "RSA", "signature", engine.Named) != 1 {
		t.Errorf("a name is gone: %+v", run.Observations)
	}
}

// Normal settings, and the names of a draft, leave the exit code as it was.
func TestTLSSettingsKeepTheExitCode(t *testing.T) {
	for name, source := range map[string]string{
		"a.c":  "SSL_CTX_set1_groups_list(ctx, \"X25519Kyber768Draft00:X25519\");\nSSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n",
		"a.rs": "let p = CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519], ..tls };\n",
		"a.js": "tls.createServer({ minVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-AES128-GCM-SHA256', ecdhCurve: 'X25519MLKEM768:X25519' })\n",
		"a.go": "package a\n\nvar o = Options{MinTLSVersion: \"VersionTLS12\"}\n",
	} {
		if run := scanned(t, name, source, Defaults()); run.Status(true) != 0 || len(run.Observations) == 0 {
			t.Errorf("%s: the exit code is %d: %+v", name, run.Status(true), run.Observations)
		}
	}
}

// Many normal settings do not hide an old one behind the limit of findings.
func TestTLSSettingsAndTheLimit(t *testing.T) {
	options := Defaults()
	options.MaxFindings = 10
	run := scanned(t, "a.js", strings.Repeat("tls.connect({ minVersion: 'TLSv1.2' })\n", 40)+"tls.connect({ minVersion: 'TLSv1' })\n", options)
	if countOf(run, "legacy TLS", "protocol_configuration", "CONFIGURED") != 1 || run.Status(true) != 1 {
		t.Errorf("the old version is not there: exit code %d", run.Status(true))
	}
	run = scanned(t, "a.js", strings.Repeat("tls.connect({ minVersion: 'TLSv1' })\n", 40), options)
	if run.Status(true) != 2 {
		t.Errorf("a full list does not say so: exit code %d", run.Status(true))
	}
}

// The list of normal settings stops at the limit too, and the report says so.
func TestTLSSettingsListedLimit(t *testing.T) {
	source := []byte(strings.Repeat("tls.connect({ minVersion: 'TLSv1.2' })\n", 500))
	if found := tlsSettings(context.Background(), source, "javascript", nil, 10); len(found) != 11 {
		t.Errorf("%d are listed", len(found))
	}
}

// Another purpose of the same method keeps its name in the report.
func TestTLSSettingsKeepOtherPurposes(t *testing.T) {
	run := scanned(t, "A.java", "SSLParameters p; p.setNamedGroups(new String[] {\"secp256r1\"}); g.initialize(new ECGenParameterSpec(\"secp256r1\"));\n", Defaults())
	old := scanned(t, "A.java", "g.initialize(new ECGenParameterSpec(\"secp256r1\"));\n", Defaults())
	for _, item := range old.Observations {
		if countOf(run, item.Algorithm, item.Purpose, item.Kind) == 0 {
			t.Errorf("%s for %s is gone", item.Algorithm, item.Purpose)
		}
	}
	if countOf(run, "ECC", "key_establishment", "CONFIGURED") != 1 {
		t.Errorf("the setting is not there: %+v", run.Observations)
	}
}

// Settings in each other are read, but not without an end: a file that is made
// for it could use up the memory.
func TestTLSSettingsDepth(t *testing.T) {
	for depth, want := range map[int]int{10: 1, 100: 0} {
		source := strings.Repeat("SSLContext(", depth) + "ssl.PROTOCOL_TLSv1" + strings.Repeat(")", depth)
		if found := tlsSettings(context.Background(), []byte(source), "python", nil, 10); len(found) != want {
			t.Errorf("%d in each other: %d findings", depth, len(found))
		}
	}
}

// One very long value, and brackets in each other, end soon.
func TestTLSSettingsLongValues(t *testing.T) {
	const size = 1 << 20
	for name, source := range map[string]string{
		"one long list":  "tls.connect({ ciphers: '" + strings.Repeat("RC4-SHA:", size/8) + "RC4-SHA' })",
		"many selectors": "tls.connect({ ciphers: '" + strings.Repeat("!RC4:RC4-SHA:", size/13) + "RC4-SHA' })",
		"other words":    "tls.connect({ ciphers: '" + strings.Repeat("a:", size/2) + "' })",
		"many versions":  "tls.connect({ minVersion: '" + strings.Repeat("TLSv1,", size/6) + "' })",
		"many groups":    "tls.connect({ ecdhCurve: '" + strings.Repeat("P-256:", size/6) + "' })",
		"keys in keys":   "tls " + strings.Repeat("{minVersion:", size/12),
		"many methods":   "tls.connect({ ciphers: x" + strings.Repeat(".filter('RC4')", size/14) + " })",
		"many options":   "tls " + strings.Repeat("({options:minVersion=", size/21),
	} {
		start := time.Now()
		tlsSettings(context.Background(), []byte(source), "javascript", nil, 10000)
		if took := time.Since(start); took > timeFactor*5*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
	calls := "tls " + strings.Repeat("options=SSLContext(", size/19)
	start := time.Now()
	tlsSettings(context.Background(), []byte(calls), "python", nil, 10000)
	tlsSettings(context.Background(), []byte("tls "+strings.Repeat("put(", size/4)), "java", nil, 10000)
	if took := time.Since(start); took > timeFactor*10*time.Second {
		t.Errorf("calls in calls took %v", took)
	}
}
