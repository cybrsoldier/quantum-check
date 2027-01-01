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

// settingsIn is what a file of settings shows: its line, the method with the
// version or the size, and r when it is at risk.
func settingsIn(t *testing.T, name, text string) []string {
	t.Helper()
	options := Defaults()
	options.ShowPaths = true
	run := scanFiles(t, map[string]string{name: text, "a.py": "a = 1\n"}, options)
	if len(run.Coverage.Skipped) != 0 {
		t.Errorf("%s was not read: %+v", name, run.Coverage.Skipped)
	}
	got := []string{}
	// What is only for the inventory comes last, so the lines are put in order.
	slices.SortStableFunc(run.Observations, func(a, b engine.Observation) int { return a.Line - b.Line })
	for _, item := range run.Observations {
		if item.Source != "server_settings" || item.Kind != "CONFIGURED" && (item.Kind != engine.Inventory || item.Algorithm != "TLS") {
			t.Errorf("%s: %+v", name, item)
		}
		one := strings.TrimSpace(strings.Join([]string{item.Algorithm, item.ProtocolVersion, item.Parameter}, " "))
		if item.Algorithm == "RSA" {
			one = "RSA " + strings.Repeat("I", item.Bits/1024)
		}
		if item.Result == engine.AtRisk {
			one += " r"
		}
		if item.Kind == engine.Inventory {
			one += " i"
		}
		got = append(got, strings.Join(strings.Fields(string(rune('0'+item.Line/10))+string(rune('0'+item.Line%10))+" "+one), " "))
	}
	return got
}

type settingsCase struct {
	name, file, text string
	want             []string
}

func checkSettings(t *testing.T, cases []settingsCase) {
	t.Helper()
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			for ending, text := range map[string]string{"as it is": one.text, "Windows lines": strings.ReplaceAll(one.text, "\n", "\r\n")} {
				if got := settingsIn(t, one.file, text); !slices.Equal(got, one.want) {
					t.Errorf("%s:\n got %q\nwant %q", ending, got, one.want)
				}
			}
		})
	}
}

func TestPostfixSettings(t *testing.T) {
	checkSettings(t, []settingsCase{
		{"versions left out", "etc/postfix/main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3\n", []string{"01 legacy TLS 1.0 r", "01 legacy TLS 1.1 r", "01 TLS 1.2 i", "01 TLS 1.3 i"}},
		{"all old versions left out", "main.cf", "smtp_tls_mandatory_protocols=!SSLv2,!SSLv3,!TLSv1,!TLSv1.1\n", []string{"01 TLS 1.2 i", "01 TLS 1.3 i"}},
		{"only SSL 2.0 left out", "main.cf", "lmtp_tls_protocols = !SSLv2:!TLSv1:!TLSv1.1:!TLSv1.2\n", []string{"01 legacy TLS SSL 3.0 r", "01 TLS 1.3 i"}},
		{"the oldest version", "main.cf", "smtpd_tls_mandatory_protocols = >=TLSv1.2\nsmtp_tls_protocols = >= TLSv1, <= TLSv1.2\n",
			[]string{"01 TLS 1.2 i", "01 TLS 1.3 i", "02 legacy TLS 1.0 r", "02 legacy TLS 1.1 r", "02 TLS 1.2"}},
		{"the newest version", "main.cf", "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, <=TLSv1.2\nsmtp_tls_protocols = <=TLSv1\n",
			[]string{"01 legacy TLS 1.0 r", "01 legacy TLS 1.1 r", "01 TLS 1.2", "02 legacy TLS SSL 3.0 r", "02 legacy TLS 1.0 r"}},
		{"numbers of versions", "main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3, >=0303\nsmtp_tls_protocols = >=0x0304\nlmtp_tls_protocols = !SSLv3, >=TLSv9\n", []string{"01 TLS 1.2 i", "01 TLS 1.3 i", "02 TLS 1.3 i"}},
		{"a list", "main.cf", "smtpd_tls_mandatory_protocols = TLSv1.1 TLSv1.2 TLSv1.3\n", []string{"01 legacy TLS 1.1 r", "01 TLS 1.2 i", "01 TLS 1.3 i"}},
		{"more lines", "main.cf", "# a comment\nsmtpd_tls_protocols =\n  !SSLv2, !SSLv3,\n# between\n\n\t!TLSv1, !TLSv1.1\n  # and one more\nsmtpd_tls_ciphers = export\n",
			[]string{"02 TLS 1.2 i", "02 TLS 1.3 i", "08 legacy TLS r"}},
		{"ciphers", "main.cf", "smtpd_tls_mandatory_ciphers = high\nsmtp_tls_ciphers = low\ntls_medium_cipherlist = aNULL:-aNULL:HIGH:MEDIUM:+RC4:DES-CBC3-SHA:@STRENGTH\nsmtpd_tls_exclude_ciphers = RC4, DES\nsmtp_tls_ciphers = null\n",
			[]string{"02 legacy TLS r", "03 3DES r", "05 legacy TLS r"}},
		{"key exchange", "main.cf", "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\n", []string{"01 X25519MLKEM768"}},
		{"other settings", "main.cf", "smtp_tls_protocols = $smtpd_tls_protocols\nsmtpd_tls_protocols =\nmy_tls_protocols = TLSv1\n#smtpd_tls_protocols = TLSv1\nsmtpd_tls_security_level = may\nmyhostname = TLSv1\n  smtpd_tls_protocols = TLSv1\n", []string{}},
		{"services", "etc/postfix/master.cf", "smtp inet n - y - - smtpd\n  -o syslog_name=a -o smtpd_tls_protocols=TLSv1\n  -o { smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1 }\n#  -o smtpd_tls_protocols=SSLv3\n  -x-osmtpd_tls_protocols=TLSv1\n",
			[]string{"02 legacy TLS 1.0 r", "03 legacy TLS 1.1 r", "03 TLS 1.2 i", "03 TLS 1.3 i"}},
		{"services with longer settings", "master.cf", "submission inet n - y - - smtpd\n  -o { smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3,\n       !TLSv1, !TLSv1.1 }\n  -o\n  smtpd_tls_protocols=TLSv1.1\nsmtps inet n - y - - smtpd -o { smtpd_tls_protocols = TLSv1\n",
			[]string{"02 TLS 1.2 i", "02 TLS 1.3 i", "05 legacy TLS 1.1 r"}},
	})
}

func TestCaddySettings(t *testing.T) {
	const tls = "example.com {\n\ttls {\n\t\t"
	checkSettings(t, []settingsCase{
		{"versions", "Caddyfile", tls + "protocols tls1.2 tls1.3\n\t}\n}\n", []string{"03 TLS 1.2 i"}},
		{"ciphers", "caddy/Caddyfile.production", tls + "ciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_3DES_EDE_CBC_SHA # old\n\t}\n}\n", []string{"03 3DES r"}},
		{"key exchange", "shop.caddyfile", tls + "curves x25519mlkem768 x25519\n\t}\n\treverse_proxy https://a {\n\t\ttransport http {\n\t\t\ttls_curves x25519mlkem768\n\t\t}\n\t}\n}\n", []string{"03 X25519MLKEM768", "07 X25519MLKEM768"}},
		{"keys", "Caddyfile", "{\n\tkey_type rsa2048\n}\n" + tls + "key_type p384\n\t}\n}\nb.example.com {\n\ttls a@example.com {\n\t\tkey_type ed25519\n\t}\n}\n", []string{"02 RSA II r", "06 ECC P-384 r", "11 Ed25519 r"}},
		{"from outside", "Caddyfile", tls + "key_type {$KEY}\n\t\tprotocols {$OLDEST}\n\t}\n}\n", []string{"03", "04 TLS"}},
		{"a snippet", "Caddyfile", "(modern) {\n\tprotocols tls1.3\n\tcurves x25519mlkem768\n}\n(other) {\n\tprotocols h1 h2\n}\na.example.com {\n\ttls {\n\t\timport modern\n\t}\n}\n", []string{"02 TLS 1.3 i", "03 X25519MLKEM768"}},
		{"longer lines", "Caddyfile", tls + "ciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 \\\n\t\t\tTLS_RSA_WITH_3DES_EDE_CBC_SHA\n\t\tprotocols tls1.2\n\t}\n}\n", []string{"03 3DES r", "05 TLS 1.2 i"}},
		{"examples in a text", "Caddyfile", "a.example.com {\n\trespond <<TEXT\n\t\ttls {\n\t\t\tkey_type rsa2048\n\t\t}\n\t\tTEXT 200\n\trespond `\n\ttls {\n\t\tkey_type rsa2048\n\t}`\n\trespond \"say \\\"tls {\n\tkey_type rsa2048\"\n\ttls {\n\t\tkey_type p256\n\t}\n}\n", []string{"14 ECC P-256 r"}},
		{"other settings", "Caddyfile", "{\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n# protocols tls1.0\nexample.com {\n\trespond \"protocols tls1.0\"\n\tencode {\n\t\tkey_type rsa2048\n\t\tcurves x25519mlkem768\n\t}\n}\n", []string{}},
	})
}

func TestLighttpdSettings(t *testing.T) {
	const command = "ssl.openssl.ssl-conf-cmd = "
	checkSettings(t, []settingsCase{
		{"the oldest version", "lighttpd.conf", command + "(\"MinProtocol\" => \"TLSv1.2\")\n" + command + "(\"MinProtocol\" => \"TLSv1\")\n", []string{"01 TLS 1.2 i", "02 legacy TLS 1.0 r"}},
		{"more lines", "etc/lighttpd/conf-available/10-ssl.conf", "$SERVER[\"socket\"] == \":443\" {\n  " + command + "(\"MinProtocol\" => \"TLSv1.3\",\n    \"CipherString\" => \"HIGH:RC4-SHA\", # \"MinProtocol\" => \"SSLv3\"\n    \"Groups\" => \"X25519MLKEM768:X25519\")\n}\n",
			[]string{"02 TLS 1.3 i", "03 RC4 r", "04 X25519MLKEM768"}},
		{"versions", "lighttpd.conf", command + "(\"Protocol\" => \"-ALL, TLSv1.2, TLSv1.3\")\n" + command + "(\"Protocol\" => \"ALL, -SSLv2, -SSLv3, -TLSv1\")\n", []string{"01 TLS 1.2 i", "01 TLS 1.3 i", "02 legacy TLS 1.1 r", "02 TLS 1.2 i", "02 TLS 1.3 i"}},
		{"old settings", "lighttpd.conf", "ssl.use-sslv2 = \"disable\"\nssl.use-sslv3 = \"enable\"\nssl.cipher-list = \"DES-CBC3-SHA\"\nssl.ec-curve = \"secp384r1\"\n", []string{"02 legacy TLS SSL 3.0 r", "03 3DES r"}},
		{"a text in parts", "lighttpd.conf", command + "(\"CipherString\" => \"HIGH:RC4-SHA\" + \":!RC4\", \"Groups\" => var.first + \"X25519MLKEM768\")\n", []string{}},
		{"what stands after it", "lighttpd.conf", command + "(\n  \"MinProtocol\" => \"TLSv1.2\",\n)\nother = (\"MinProtocol\" => \"SSLv3\")\n", []string{"02 TLS 1.2 i"}},
	})
	for _, item := range scanFiles(t, map[string]string{"lighttpd.conf": command + "(\"Protocol\" => \"ALL\")\n"}, Defaults()).Observations {
		if strings.Contains(item.Reason, "Apache") || item.Fix != "" { // They share the words for the versions.
			t.Errorf("%+v", item)
		}
	}
}

func TestTraefikAndEnvoySettings(t *testing.T) {
	const envoy = "a:\n- common_tls_context:\n    tls_params:\n      "
	checkSettings(t, []settingsCase{
		{"options", "deploy/anything.yml", "tls:\n  options:\n    default:\n      minVersion: VersionTLS10\n      cipherSuites:\n        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n        - TLS_RSA_WITH_RC4_128_SHA\n      curvePreferences: [X25519MLKEM768, CurveP256]\n",
			[]string{"04 legacy TLS 1.0 r", "07 RC4 r", "08 X25519MLKEM768"}},
		{"options in TOML", "deploy/anything.toml", "[tls.options]\n  [tls.options.default]\n    minVersion = \"VersionTLS12\" # good\n    cipherSuites = [\n      \"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\", # RC4\n      \"TLS_RSA_WITH_3DES_EDE_CBC_SHA\",\n    ]\n    curvePreferences = [\"SecP256r1MLKEM768\"]\n[other]\nminVersion = \"VersionTLS10\"\n",
			[]string{"03 TLS 1.2 i", "06 3DES r", "08 SecP256r1MLKEM768"}},
		{"to the servers behind", "traefik.yaml", "http:\n  serversTransports:\n    a:\n      minVersion: \"VersionTLS11\"\n", []string{"04 legacy TLS 1.1 r"}},
		{"to the servers behind in TOML", "traefik.toml", "[http.serversTransports.a]\nminVersion = \"VersionTLS11\"\n[tcp]\nserversTransports.b.tls.minVersion = \"VersionTLS13\"\n", []string{"02 legacy TLS 1.1 r", "04 TLS 1.3 i"}},
		{"keys", "traefik.yml", "certificatesResolvers:\n  one:\n    acme:\n      keyType: EC384\n  two:\n    acme: {email: a, keyType: RSA2048}\n  three:\n    acme:\n      keyType: \"{{ env `KEY` }}\"\n", []string{"04 ECC P-384 r", "06 RSA II r", "09"}},
		{"keys in TOML", "a.toml", "[certificatesResolvers.one.acme]\n  keyType = \"RSA4096\"\n", []string{"02 RSA IIII r"}},
		{"Envoy", "any.yaml", envoy + "tls_minimum_protocol_version: TLSv1_1\n      tls_maximum_protocol_version: TLSv1_3\n      cipher_suites:\n      - \"[ECDHE-ECDSA-AES128-GCM-SHA256|DES-CBC3-SHA]\"\n      - RC4-SHA\n      ecdh_curves: [X25519MLKEM768, P-256]\n",
			[]string{"04 legacy TLS 1.1 r", "07 3DES r", "08 RC4 r", "09 X25519MLKEM768"}},
		{"Envoy, other names", "any.yaml", "a:\n- commonTlsContext:\n    tlsParams:\n      tlsMinimumProtocolVersion: TLSv1_0\n      cipherSuites: [RC4-SHA]\n      ecdhCurves: [X25519MLKEM768]\n", []string{"04 legacy TLS 1.0 r", "05 RC4 r", "06 X25519MLKEM768"}},
		{"tables in a line", "a.toml", "\ufeff[tls.options]\ndefault = { minVersion = \"VersionTLS10\", cipherSuites = [\n  \"RC4-SHA\", # old\n] }\n[certificatesResolvers.le]\nacme = { email = \"a\", keyType = 'EC256' }\n", []string{"02 legacy TLS 1.0 r", "03 RC4 r", "06 ECC P-256 r"}},
		{"a first table after a mark", "a.toml", "\ufeff[tls.options.a]\nminVersion = \"VersionTLS10\"\n", []string{"02 legacy TLS 1.0 r"}},
		{"texts and lists in TOML", "traefik.toml", "note = \"\"\"\n[tls.options.b]\nminVersion = \"VersionTLS10\"\n\"\"\"\n[tls.options.a]\nmore = [[1, 2], [\n 3]]\nminVersion = {{ env \"MIN\" }}\n", []string{"08 TLS"}},
		{"Envoy decides", "envoy.yaml", envoy + "tls_minimum_protocol_version: TLS_AUTO\n", []string{}},
		{"other programs", "other.yaml", "minVersion: VersionTLS10\napp:\n  minVersion: 1.0\n  cipherSuites: [RC4-SHA]\n  acme: {keyType: RSA2048}\noptions:\n  tls:\n    a:\n      minVersion: VersionTLS10\ntls:\n  options:\n    web:\n      minVersion: 1.0\n", []string{}},
		{"other programs in TOML", "envoy.toml", "minVersion = \"VersionTLS10\"\ncipherSuites = [\"RC4-SHA\"]\n[tls]\nminVersion = \"VersionTLS10\"\n", []string{}},
	})
}

// A large YAML file of another program is no gap, though it has the same names.
func TestLargeFilesOfOtherPrograms(t *testing.T) {
	options := Defaults()
	options.MaxFileBytes = 1 << 10
	text := "keyType: RSA2048\nminVersion: 1\n" + strings.Repeat("a: b\n", 1000)
	for _, name := range []string{"a.yaml", "a.toml"} {
		if run := scanFiles(t, map[string]string{name: text, "a.py": "a = 1\n"}, options); len(run.Coverage.Skipped) != 0 || len(run.Observations) != 0 {
			t.Errorf("%s: %+v", name, run)
		}
	}
}

// Pairs with => are in the files of many programs, which stay as they were.
func TestPairsOfOtherPrograms(t *testing.T) {
	for name, text := range map[string]string{
		"logs/pipeline.conf": "filter { mutate { add_field => { \"protocol\" => \"TLSv1\" } } }\ninput { tcp { \"protocol\" => \"tcp\" } }\n",
		"app.conf":           "%c = (\"MinProtocol\" => \"SSLv3\");\n",
	} {
		run := scanFiles(t, map[string]string{name: text, "a.py": "a = 1\n"}, Defaults())
		if len(run.Observations) != 0 || run.Coverage.Checked != 1 {
			t.Errorf("%s: %+v, %+v", name, run.Observations, run.Coverage)
		}
	}
	checkSettings(t, []settingsCase{
		{"HAProxy", "haproxy.cfg", "bind :443 ssl crt a.pem ssl-min-ver TLSv1.0 name \"a=>b\"\n", []string{"01 legacy TLS 1.0 r"}},
	})
	if got := shownIn(t, map[string]string{"caddyfile.go": "package a\nimport \"crypto/md5\"\nvar h = md5.New()\n", "Caddyfile.md": "```\n{\n\tkey_type rsa2048\n}\n```\n"}); !slices.Equal(got, []string{"caddyfile.go:3 MD5 unknown unknown"}) {
		t.Errorf("files about Caddy: %q", got)
	}
}

// A file of the two programs that cannot be read to its end is a gap.
func TestBrokenProxySettings(t *testing.T) {
	for name, want := range map[string]int{"envoy.yaml": 1, "any.yaml": 1, "other.yaml": 0} {
		text := "a: \"{{ %PROTOCOL%\ntls_params:\n  ecdh_curves: [X25519]\n"
		if name == "other.yaml" {
			text = "a: \"{{ %PROTOCOL%\nminVersion: 1\n"
		}
		if run := scanFiles(t, map[string]string{name: text, "a.py": "a = 1\n"}, Defaults()); len(run.Coverage.Skipped) != want {
			t.Errorf("%s: %+v", name, run.Coverage.Skipped)
		}
	}
	for name, want := range map[string]int{"traefik.toml": 1, "a.toml": 0} {
		if run := scanFiles(t, map[string]string{name: "minVersion = \"a\nb = 1\n", "a.py": "a = 1\n"}, Defaults()); len(run.Coverage.Skipped) != want {
			t.Errorf("%s: %+v", name, run.Coverage.Skipped)
		}
	}
}

// Input that made the readers slow, or go too deep.
func TestLargeMailAndProxySettings(t *testing.T) {
	many := func(text string) string { return strings.Repeat(text, 2<<20/len(text)) }
	for name, text := range map[string]string{
		"long names": "tls.options.a.minVersion = \"VersionTLS12\"\n[" + many("a.") + "a]\n" + many("a=1\n"), "lists": "a = " + many("["), "tables": many("a={"), "texts": many("\"\"\""),
	} {
		ctx, stop := context.WithTimeout(t.Context(), timeFactor*20*time.Second)
		if scanProxyTOML("traefik.toml", false)(ctx, []byte(text), 100); ctx.Err() != nil {
			t.Errorf("TOML with %s takes too long", name)
		}
		stop()
	}
	for name, text := range map[string]string{
		"lists": "tls:\n  a: " + strings.Repeat("[", 150_000) + "{" + strings.Repeat("minVersion: a, ", 150_000), "names": many("a: {"),
	} {
		ctx, stop := context.WithTimeout(t.Context(), timeFactor*20*time.Second)
		if scanProxyYAML("traefik.yaml", false)(ctx, []byte(text), 100); ctx.Err() != nil {
			t.Errorf("YAML with %s takes too long", name)
		}
		stop()
	}
	for _, text := range []string{"a << ", "<<a\n", "\"", "{ ", "a `", " -o {", " -o a=b", "smtpd_tls_protocols=!a,", "ssl.openssl.ssl-conf-cmd=(", "\"a\"=>\"b\",", "\"a\"+"} {
		for _, read := range []settingsReader{scanPostfix, scanCaddy, scanServerSettingsContext} {
			ctx, stop := context.WithTimeout(t.Context(), timeFactor*20*time.Second)
			if read(ctx, []byte("ssl.openssl.ssl-conf-cmd=("+many(text)), 100, true); ctx.Err() != nil {
				t.Errorf("%q takes too long", text)
			}
			stop()
		}
	}
}

func TestNamesOfMailAndProxySettings(t *testing.T) {
	for name, want := range map[string]bool{"etc/postfix/main.cf": true, "master.cf": true, "Caddyfile": true, "Caddyfile.test": true, "a.caddyfile": true,
		"etc/lighttpd/lighttpd.conf": true, "etc/traefik/traefik.toml": true, "envoy.yaml": true, "virtual.cf": false, "caddyfile.md": false, "my-caddyfile.txt": false} {
		if Reads(name, Defaults()) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

func TestP256InMailAndProxySettings(t *testing.T) {
	options := Defaults()
	options.P256 = true
	for name, text := range map[string]string{
		"main.cf":       "tls_eecdh_auto_curves = X25519 prime256v1\n",
		"Caddyfile":     "a {\n tls {\n  curves secp256r1\n }\n}\n",
		"lighttpd.conf": "ssl.openssl.ssl-conf-cmd = (\"Groups\" => \"prime256v1\")\n",
		"envoy.yaml":    "tls_params:\n  ecdh_curves: [X25519, P-256]\n",
		"traefik.yml":   "tls:\n  options:\n    a:\n      curvePreferences: [CurveP256]\n",
		"traefik.toml":  "[tls.options.a]\ncurvePreferences = [\"CurveP256\"]\n",
	} {
		found := false
		for _, item := range scanFiles(t, map[string]string{name: text}, options).Observations {
			found = found || item.Parameter == "P-256" && item.Bits == 256
		}
		if !found {
			t.Errorf("P-256 was not found in %s", name)
		}
	}
}

func FuzzMailAndProxySettings(f *testing.F) {
	for _, seed := range []string{"smtpd_tls_protocols = >=, <= TLSv1\n -o { a = b", "a {\n tls {\n key_type rsa\n}\n}\n}", "(\"Protocol\" => \"ALL\" => ", "[tls.options.a]\nminVersion = [\n\"a\", ]\n",
		"tls: {options: {a: {minVersion: VersionTLS10, cipherSuites: [\"[A|B]\"]}}}", "tls_params:\n  ecdh_curves: *a"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		lines := 1 + strings.Count(string(content), "\n")
		for _, read := range []settingsReader{scanPostfix, scanCaddy, scanServerSettingsContext} {
			items, _, _ := read(t.Context(), content, 50, true)
			for _, item := range items {
				if item.Line < 1 || item.Line > lines {
					t.Fatalf("%+v", item)
				}
			}
		}
		for _, read := range []settingsParser{scanProxyYAML("envoy.yaml", true), scanProxyTOML("traefik.toml", true)} {
			items, _, _ := read(t.Context(), content, 50)
			for _, item := range items {
				if item.Line < 1 || item.Line > lines {
					t.Fatalf("%+v", item)
				}
			}
		}
	})
}

func TestKeyTypeInTheChartOfTraefik(t *testing.T) {
	run := scanFiles(t, map[string]string{"chart/values.yaml": "certificatesResolvers:\n  one:\n    acme:\n      keyType: RSA2048\nother:\n  acme:\n    keyType: RSA2048\n"}, Defaults())
	if len(run.Observations) != 1 || run.Observations[0].Line != 4 || run.Observations[0].Bits != 2048 {
		t.Errorf("%+v", run.Observations)
	}
}

// Apache and OpenSSL go on in the next line after a backslash, and NGINX until a
// semicolon.
func TestSettingsInTheNextLine(t *testing.T) {
	checkSettings(t, []settingsCase{
		{"NGINX ciphers", "nginx.conf", "ssl_ciphers\n  \"HIGH:RC4-SHA\";\nssl_protocols\n  TLSv1.1 # old\n\n  TLSv1.3;\n", []string{"01 RC4 r", "03 legacy TLS 1.1 r", "03 TLS 1.3 i"}},
		{"NGINX without an end", "nginx.conf", "ssl_ciphers\n", nil},
		{"Apache versions", "httpd.conf", "SSLProtocol all \\\n  -SSLv2 -SSLv3 -TLSv1 \\\n  -TLSv1.1\nSSLProtocol TLSv1.1\n", []string{"01 TLS 1.2 i", "01 TLS 1.3 i", "04 legacy TLS 1.1 r"}},
		{"Apache ciphers", "httpd.conf", "SSLCipherSuite HIGH:\\\nRC4-SHA\nSSLCipherSuite RC4-SHA:HIGH:\\\n!RC4\n", []string{"01 RC4 r"}},
		{"Apache takes the last version", "httpd.conf", "SSLProtocol TLSv1 TLSv1.2\nSSLProtocol TLSv1.1 +TLSv1.3\n", []string{"01 TLS 1.2", "02 legacy TLS 1.1 r", "02 TLS 1.3 i"}},
		{"OpenSSL", "openssl.cnf", "[s]\nCipherString = HIGH:\\\nRC4-SHA\n# a comment \\\nMinProtocol = TLSv1.1\n", []string{"02 RC4 r", "05 legacy TLS 1.1 r"}},
		{"PostgreSQL", "postgresql.conf", "ssl_ciphers = 'HIGH:RC4-SHA'\n", []string{"01 RC4 r"}},
		{"two halves of a group", "nginx.conf", "ssl_ciphers ADH-AES128-SHA:!ADH;\nssl_ciphers !ADH:ADH-AES128-SHA;\nssl_ciphers AECDH-AES128-SHA:!ADH;\nssl_ciphers \"HIGH;RC4-SHA\";\n", []string{"03 legacy TLS r", "04 RC4 r"}},
		{"HAProxy versions", "haproxy.cfg", "bind :1 ssl force-tlsv10\nbind :2 ssl no-tlsv12 no-tlsv13\nbind :3 ssl no-tlsv13\nbind :4 ssl force-sslv3\nbind :5 ssl no-tlsv12\n",
			[]string{"01 legacy TLS 1.0 r", "02 legacy TLS 1.1 r", "03 TLS 1.2", "04 legacy TLS SSL 3.0 r"}},
		{"HAProxy with one version and no newer one", "haproxy.cfg", "bind :1 ssl force-tlsv11 no-tlsv13\nbind :2 ssl force-tlsv13 no-tlsv13\n", []string{"01 legacy TLS 1.1 r"}},
		{"a folder on Windows for NGINX", "nginx.conf", "ssl_ciphers HIGH:RC4-SHA; # was C:\\x\\\nssl_protocols TLSv1.1;\n", []string{"01 RC4 r", "02 legacy TLS 1.1 r"}},
		{"for SSH", "sshd_config", "ChrootDirectory C:\\sftp\\\nCiphers 3des-cbc\n", []string{"02 3DES r"}},
		{"for MySQL", "my.cnf", "[mysqld]\ndatadir=C:\\mysql\\data\\\ntls_version=TLSv1\n", []string{"03 legacy TLS 1.0 r"}},
		{"for Redis", "redis.conf", "dir C:\\redis\\data\\\ntls-protocols \"TLSv1\"\n", []string{"02 legacy TLS 1.0 r"}},
		{"HAProxy groups", "haproxy.cfg", "ssl-default-bind-curves X25519MLKEM768:X25519\nbind :1 ssl curves X25519MLKEM768\n", []string{"01 X25519MLKEM768", "02 X25519MLKEM768"}},
	})
}
