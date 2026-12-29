// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestServerSettingsDirectiveInterpretation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		atRisk    string
		uncertain string
	}{
		{"explicit SSL", "ssl_protocols SSLv2 SSLv3 TLSv1.3;", "legacy TLS,legacy TLS", "TLS"},
		{"Apache older builds", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", "", "legacy TLS,TLS,TLS"},
		{"Apache implicit SSLv3", "SSLProtocol all -TLSv1 -TLSv1.1", "legacy TLS", "legacy TLS,TLS,TLS"},
		{"Apache explicit SSLv2", "SSLProtocol all -SSLv2 +SSLv2 -SSLv3 -TLSv1 -TLSv1.1", "legacy TLS", "TLS,TLS"},
		{"Apache exclusions", "SSLProtocol all -SSLv2 -SSLv3 -TLSv1.0 -TLSv1.1", "", "TLS,TLS"},
		{"Apache ordered changes", "SSLProtocol all -all +TLSv1.1 +TLSv1.3", "legacy TLS", "TLS"},
		{"Apache re-add", "SSLProtocol all -TLSv1 -SSLv2 -SSLv3 -TLSv1.1 +TLSv1", "legacy TLS", "TLS,TLS"},
		{"OpenSSL MinProtocol", "MinProtocol=TLSv1.0", "legacy TLS", ""},
		{"compound cipher names", "SSLCipherSuite RC4-SHA:DES-CBC3-SHA:EXP-RC4-MD5:DES-CBC-SHA", "RC4,DES,3DES,MD5,legacy TLS", ""},
		{"cipher exact components", "ssl_ciphers TLS_DH_anon_WITH_RC4_128_MD5:TLS_RSA_WITH_NULL_SHA", "RC4,MD5,legacy TLS,legacy TLS", ""},
		{"null and export selectors", "ssl_ciphers 'aNULL:eNULL:EXPORT';", "legacy TLS,legacy TLS,legacy TLS", ""},
		{"substring negatives", "ssl_ciphers /xRC4/RC40:NOTDES:DESIGN-CBC-SHA:ANULLABLE:MD5SUM:EXPORTER;", "", ""},
		{"cipher permanent removal", "ssl_ciphers 'RC4-SHA:!RC4:RC4-MD5';", "", ""},
		{"cipher exact removal", "ssl_ciphers 'RC4-MD5:RC4-SHA:!RC4-MD5';", "RC4", ""},
		{"cipher temporary removal", "ssl_ciphers 'DES:-DES:DES-CBC-SHA';", "DES", ""},
		{"cipher reorder does not add", "ssl_ciphers 'DEFAULT:+RC4:+aNULL:+EXPORT';", "", ""},
		{"anonymous cipher subset", "ssl_ciphers 'aNULL:!ADH';", "legacy TLS", ""},
		{"unknown directives", "message = SSLProtocol SSLv3\nvalue = HostKeyAlgorithms ssh-rsa\n", "", ""},
		{"inline nginx blocks", "server { ssl_protocols SSLv3; ssl_ciphers RC4-SHA; }", "legacy TLS,RC4", ""},
		{"quoted nginx text", `set $message "x; ssl_ciphers RC4-SHA"; # ssl_protocols SSLv3;`, "", ""},
		{"ssh addition", "KexAlgorithms +curve25519-sha256,diffie-hellman-group14-sha1", "SHA-1", ""},
		{"ssh removal", "KexAlgorithms -curve25519-sha256,diffie-hellman-group14-sha1", "", ""},
		{"ssh preference", "HostKeyAlgorithms ^ssh-rsa,rsa-sha2-512", "SHA-1", ""},
		{"ssh certificate", "HostKeyAlgorithms = +ssh-rsa-cert-v01@openssh.com", "SHA-1", ""},
		{"ssh modern names", "HostKeyAlgorithms rsa-sha2-512,ssh-ed25519", "", ""},
		{"ssh cipher addition", "Ciphers +aes128-ctr,3des-cbc", "3DES", ""},
		{"ssh mac removal", "MACs -hmac-sha2-256,hmac-md5", "", ""},
		{"ssh mac addition", "MACs +hmac-sha1", "HMAC-SHA-1", ""},
		{"ssh mac preference", "MACs ^hmac-sha1-etm@openssh.com,hmac-md5", "MD5,HMAC-SHA-1", ""},
		{"ssh mac removal includes SHA1", "MACs -hmac-sha2-256,hmac-sha1", "", ""},
		{"ssh invalid second operator", "MACs ^+hmac-sha1", "", ""},
		{"initial semicolon comment", "; HostKeyAlgorithms ssh-rsa", "", ""},
		{"HAProxy oldest version of all listeners", "ssl-default-bind-options no-tls-tickets ssl-min-ver TLSv1.0", "legacy TLS", ""},
		{"HAProxy oldest version of all servers", "ssl-default-server-options ssl-min-ver SSLv3 no-tls-tickets", "legacy TLS", ""},
		{"HAProxy oldest version of one listener", "bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.1 alpn h2,http/1.1", "legacy TLS", ""},
		{"HAProxy oldest version of one server", `server app "${APP}:443" check ssl ssl-min-ver "TLSv1.0" ca-file ca.pem`, "legacy TLS", ""},
		{"HAProxy newer version", "bind :443 ssl crt site.pem ssl-min-ver TLSv1.2", "", "TLS"},
		{"HAProxy ciphers of all listeners", "ssl-default-bind-ciphers ECDHE-RSA-AES128-SHA:DES-CBC3-SHA", "3DES", ""},
		{"HAProxy ciphers of all servers", "ssl-default-server-ciphers HIGH:RC4-SHA:!DES-CBC3-SHA", "RC4", ""},
		{"HAProxy ciphers and version of one line", "default-server ssl ciphers RC4-SHA:HIGH ssl-min-ver TLSv1.0 weight 10", "RC4,legacy TLS", ""},
		{"HAProxy strong ciphers", "bind :443 ssl ciphers ECDHE-RSA-AES128-GCM-SHA256:!RC4:!3DES", "", ""},
		{"HAProxy comment and other words", "bind :443 ssl crt ssl-min-ver.pem # ssl-min-ver TLSv1.0", "", ""},
		{"HAProxy word without a value", "bind :443 ssl ssl-min-ver", "", ""},
		{"PostgreSQL oldest version", "ssl_min_protocol_version = 'TLSv1'", "legacy TLS", ""},
		{"PostgreSQL oldest version without an equals sign", "SSL_min_protocol_version 'tlsv1.1' # was 'TLSv1.2'", "legacy TLS", ""},
		{"PostgreSQL newer version", "ssl_min_protocol_version = 'TLSv1.2'", "", "TLS"},
		{"PostgreSQL default in a comment", "#ssl_min_protocol_version = 'TLSv1'", "", ""},
		{"Dovecot oldest version", "ssl_min_protocol = TLSv1", "legacy TLS", ""},
		{"Dovecot newer version", "ssl_min_protocol = TLSv1.2", "", "TLS"},
		{"Dovecot default in a comment", "#ssl_min_protocol = TLSv1", "", ""},
		{"Redis legacy TLS", `tls-protocols "TLSv1 TLSv1.2"`, "legacy TLS", "TLS"},
		{"Redis modern TLS", `tls-protocols "TLSv1.2 TLSv1.3"`, "", "TLS,TLS"},
		{"Redis commented directive", `#tls-protocols "TLSv1 TLSv1.2"`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items, overflow, _ := scanServerSettings([]byte("# fixture\n"+tc.body+"\n"), 50)
			var atRisk, uncertain []string
			for _, item := range items {
				if item.Line != 2 || item.Source != "server_settings" || item.Kind != map[bool]string{false: "CONFIGURED", true: engine.Inventory}[item.Algorithm == "TLS" && !strings.HasPrefix(item.Reason, engine.NoTLS13)] ||
					(!strings.Contains(item.Reason, "runtime use remain unobserved") && item.Reason != apacheImplicitSSLv2Reason) {
					t.Fatalf("wrong configured evidence: %+v", item)
				}
				if item.Algorithm == "HMAC-SHA-1" && item.Purpose != "mac" {
					t.Fatalf("HMAC was not classified as a MAC: %+v", item)
				}
				switch item.Result {
				case engine.AtRisk:
					atRisk = append(atRisk, item.Algorithm)
				case engine.Unknown:
					uncertain = append(uncertain, item.Algorithm)
				default:
					t.Fatalf("unexpected result %q", item.Result)
				}
			}
			if overflow || strings.Join(atRisk, ",") != tc.atRisk || strings.Join(uncertain, ",") != tc.uncertain {
				t.Fatalf("at risk %v and unknown %v, want %q and %q", atRisk, uncertain, tc.atRisk, tc.uncertain)
			}
		})
	}
}

func TestApacheImplicitSSLv2ExplainsVersionEvenWhenSSLv3IsAtRisk(t *testing.T) {
	items, _, _ := scanServerSettings([]byte("SSLProtocol all -TLSv1 -TLSv1.1"), 20)
	if len(items) != 4 || items[0].Algorithm != "legacy TLS" || items[0].Result != engine.Unknown ||
		items[0].Reason != "depends on the Apache version (2.4 removed SSLv2)" ||
		items[1].Algorithm != "legacy TLS" || items[1].Result != engine.AtRisk || !strings.Contains(items[1].Reason, "SSLv3") {
		t.Fatalf("Apache implicit SSLv2 and SSLv3 were not distinguished: %+v", items)
	}
}

func TestServerSettingsSelectionAndFixtureRedaction(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"conf.d/tls.conf":                   "# comment\nssl_protocols SSLv3;\n",
		"sub/sites-enabled/site.conf":       "SSLProtocol -all +TLSv1.1\n",
		"sub/sites-available/default.conf":  "SSLCipherSuite DES-CBC3-SHA\n",
		"mods-enabled/config.conf":          "# known path with unrelated content\n",
		"sshd_config.d/legacy.conf":         "HostKeyAlgorithms ^ssh-rsa\n",
		"arbitrary/custom-settings.conf":    "ssl_ciphers RC4-SHA; # synthetic-sensitive-value\n",
		"ssl.conf":                          "SSLProtocol -all +SSLv2\n",
		"arbitrary/no-known-directive.conf": "unrelated synthetic-sensitive-value TLSv1 # SSLProtocol SSLv2\n",
		"arbitrary/unselected.txt":          "SSLProtocol SSLv3\n",
		"sites-enabled/default":             "server {\n  ssl_protocols TLSv1.3;\n}\n",
		"deep/sites-available/site":         "HostKeyAlgorithms +ssh-rsa\n",
		"sites-available/unrelated":         "message = SSLProtocol SSLv3\n",
		"sites-enabled/notes.txt":           "SSLProtocol SSLv3\n",
		"mods-enabled/no-extension":         "SSLProtocol SSLv3\n",
		"arbitrary/no-extension":            "SSLProtocol SSLv3\n",
	}
	for name, content := range fixtures {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := engine.NewRun("code", "fixture", "server-settings")
	if err := Scan(context.Background(), root, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Selected != 9 || run.Coverage.Checked != 9 || run.Coverage.Excluded != 6 || len(run.Observations) != 8 {
		t.Fatalf("unexpected file selection: %+v, items %+v", run.Coverage, run.Observations)
	}
	data, err := cbom.Build(run)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "synthetic-sensitive-value") || strings.Contains(string(data), "custom-settings.conf") {
		t.Fatal("configuration output retained source data")
	}
}

func TestHAProxySettingsOfAProject(t *testing.T) {
	const config = `global
    ssl-default-bind-options ssl-min-ver TLSv1.0
    ssl-default-bind-ciphers ECDHE-RSA-AES128-SHA:DES-CBC3-SHA

frontend web
    bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.0
`
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"proxy/haproxy.cfg": config,
		"proxy/other.cfg":   config,
		"new/haproxy.cfg":   strings.NewReplacer("TLSv1.0", "TLSv1.2", ":DES-CBC3-SHA", "").Replace(config),
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s %s", item.Locator, item.Line, item.Algorithm, item.ProtocolVersion))
		}
	}
	want := []string{"proxy/haproxy.cfg:2 legacy TLS 1.0", "proxy/haproxy.cfg:3 3DES ", "proxy/haproxy.cfg:6 legacy TLS 1.0"}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestPostgreSQLSettingsOfAProject(t *testing.T) {
	// The file that comes with PostgreSQL has long comments before its TLS settings.
	config := strings.Repeat("# This file consists of lines of the form: name = value\n", 2000) +
		"ssl = on\nssl_ciphers = 'HIGH:RC4-SHA'\nssl_min_protocol_version = 'TLSv1'\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"db/postgresql.conf":  config,
		"db/postgresql.txt":   config,
		"new/postgresql.conf": strings.NewReplacer("'TLSv1'", "'TLSv1.2'", ":RC4-SHA", "").Replace(config),
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s %s guide=%q", item.Locator, item.Line, item.Algorithm, item.ProtocolVersion, item.Fix))
		}
	}
	want := []string{`db/postgresql.conf:2002 RC4  guide=""`, `db/postgresql.conf:2003 legacy TLS 1.0 guide=""`}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestDovecotSettingsOfAProject(t *testing.T) {
	config := "ssl = required\nssl_min_protocol = TLSv1\n"
	safe := "ssl = required\nssl_min_protocol = TLSv1.2\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"mail/dovecot.conf":  config,
		"conf.d/10-ssl.conf": config,
		"safe/dovecot.conf":  safe,
		"other/dovecot.txt":  config,
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s %s guide=%q", item.Locator, item.Line, item.Algorithm, item.ProtocolVersion, item.Fix))
		}
	}
	want := []string{
		`conf.d/10-ssl.conf:2 legacy TLS 1.0 guide=""`,
		`mail/dovecot.conf:2 legacy TLS 1.0 guide=""`,
	}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestRedisSettingsOfAProject(t *testing.T) {
	config := "tls-port 6379\ntls-protocols \"TLSv1 TLSv1.2\"\n"
	safe := "tls-port 6379\ntls-protocols \"TLSv1.2 TLSv1.3\"\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"cache/redis.conf": config,
		"safe/redis.conf":  safe,
		"other/redis.txt":  config,
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s %s guide=%q", item.Locator, item.Line, item.Algorithm, item.ProtocolVersion, item.Fix))
		}
	}
	want := []string{`cache/redis.conf:2 legacy TLS 1.0 guide=""`}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestMySQLSettingsOfAProject(t *testing.T) {
	config := "[mysqld]\ntls_version = TLSv1,TLSv1.2\n"
	safe := "[mysqld]\ntls_version = TLSv1.2,TLSv1.3\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"db/my.cnf":       config,
		"safe/my.cnf":     safe,
		"dash/my.cnf":     "[mysqld]\ntls-version=TLSv1.1\n",
		"other/mysql.txt": config,
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s %s guide=%q", item.Locator, item.Line, item.Algorithm, item.ProtocolVersion, item.Fix))
		}
	}
	want := []string{`dash/my.cnf:2 legacy TLS 1.1 guide=""`, `db/my.cnf:2 legacy TLS 1.0 guide=""`}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestSSHClientConfigOfAProject(t *testing.T) {
	config := "Host old-router\n    KexAlgorithms diffie-hellman-group1-sha1\n    HostKeyAlgorithms ssh-rsa\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanTree(t, map[string]string{
		"etc/ssh_config":            config,
		"etc/ssh_config.d/old.conf": config,
		"other/ssh.txt":             config,
	}, options)
	var atRisk []string
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk {
			atRisk = append(atRisk, fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm))
		}
	}
	want := []string{
		"etc/ssh_config:2 SHA-1",
		"etc/ssh_config:3 SHA-1",
		"etc/ssh_config.d/old.conf:2 SHA-1",
		"etc/ssh_config.d/old.conf:3 SHA-1",
	}
	if !reflect.DeepEqual(atRisk, want) {
		t.Errorf("at risk: %q, want %q", atRisk, want)
	}
}

func TestLongSettingsLineIsReadOnce(t *testing.T) {
	const repeats = 2000
	line := []byte("bind :443 ssl " + strings.Repeat("ssl-min-ver TLSv1.0 ciphers RC4-SHA ", repeats))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	found, overflow, _ := scanServerSettings(line, 10*repeats)
	runtime.ReadMemStats(&after)
	if len(found) != 2*repeats || overflow {
		t.Fatalf("%d findings, overflow %t", len(found), overflow)
	}
	// A copy of the line for each finding would take about 290 MB.
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 50 {
		t.Errorf("%d MB for a line of %d bytes", used, len(line))
	}
}

// A list of NGINX can go over many lines. Joining them again for each line would
// take gigabytes here.
func TestLongListOverManyLinesIsReadOnce(t *testing.T) {
	text := []byte("ssl_protocols TLSv1.1\n" + strings.Repeat("TLSv1.2\n", 20000) + ";\nssl_ciphers RC4-SHA;\n")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	found, overflow, _ := scanServerSettings(text, 100000)
	runtime.ReadMemStats(&after)
	if overflow || len(found) == 0 || found[0].Line != 1 || found[len(found)-1].Line != 20003 {
		t.Fatalf("%d findings, overflow %t", len(found), overflow)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 100 {
		t.Errorf("%d MB for a list of %d bytes", used, len(text))
	}
}

func TestSettingsReaderKeepsOnlyUnprotectedPrefix(t *testing.T) {
	const before = "ssl_protocols TLSv1.3;\r\n"
	const payload = "SYNTHETIC-CANARY\r\nssl_protocols SSLv3;\r\n"
	for _, marker := range []string{
		"[Interface]\r\n\tPrivateKey=", "PrivateKey ", "[Peer]\r\nPresharedKey\t", "# PrivateKey=",
		"<key>\r\n", "<tls-auth>\n", "<tls-crypt>\n", "<tls-crypt-v2>\n", "<secret>\n", "<pkcs12>\n", "<auth-user-pass>\n",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\n", "-----BEGIN OpenVPN Static key V1-----\n",
	} {
		t.Run(strings.TrimSpace(marker), func(t *testing.T) {
			input := strings.NewReader(before + marker + payload)
			content, protected, err := readSettingsPrefix(context.Background(), input)
			if err != nil || !protected || !strings.HasPrefix(string(content), before) ||
				strings.Contains(string(content), "SYNTHETIC-CANARY") || strings.Contains(string(content), "SSLv3") {
				t.Fatal("settings reader retained data at or after the protected marker")
			}
		})
	}
	const unrelated = "PrivateKeyLocation=/fixture\nset $note '<key>';\nssl_protocols TLSv1.3;\n"
	content, protected, err := readSettingsPrefix(context.Background(), strings.NewReader(unrelated))
	if err != nil || protected || string(content) != unrelated {
		t.Fatal("ordinary names or quoted text caused an early stop")
	}
	withBOM := strings.NewReader("\ufeffPrivateKey=" + payload)
	if content, protected, err := readSettingsPrefix(context.Background(), withBOM); err != nil || !protected || len(content) != 0 {
		t.Fatal("byte-order mark hid a protected directive")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	input := strings.NewReader(before + payload)
	if _, _, err := readSettingsPrefix(canceled, input); err != context.Canceled || input.Len() != len(before+payload) {
		t.Fatal("canceled settings read consumed input")
	}
}

func TestProtectedSettingsKeepOnlyPriorEvidenceAndReportGap(t *testing.T) {
	for _, fixture := range []struct {
		name, before string
		want         int
	}{
		{"inline.conf", "ssl_protocols TLSv1.3;\n", 1},
		{"sites-available/redacted", "", 0},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			root := t.TempDir()
			name := filepath.Join(root, fixture.name)
			if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
				t.Fatal(err)
			}
			body := fixture.before + "<tls-crypt>\nSYNTHETIC-CANARY\n</tls-crypt>\nssl_protocols SSLv3;\n"
			if err := os.WriteFile(name, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun("code", "fixture", "protected-settings")
			if err := Scan(context.Background(), root, Defaults(), run); err != nil {
				t.Fatal(err)
			}
			var redacted bool
			for _, gap := range run.Coverage.Skipped {
				if gap.Reason == protectedSettingsGap {
					redacted = true
				}
			}
			if !redacted || run.Coverage.Selected != 1 || run.Coverage.Checked != 0 || len(run.Observations) != fixture.want ||
				(fixture.want != 0 && (run.Observations[0].Algorithm != "TLS" || run.Observations[0].Line != 1)) {
				t.Fatalf("protected input did not leave bounded coverage: %+v %+v", run.Coverage, run.Observations)
			}
			data, err := cbom.Build(run)
			if err != nil || strings.Contains(string(data), "SYNTHETIC-CANARY") || strings.Contains(string(data), "tls-crypt") {
				t.Fatal("protected value or marker escaped the scanner")
			}
		})
	}
}

func TestExtraConfigurationCandidateUsesReadAndFindingBudgets(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "any.conf"), []byte("ssl_protocols SSLv3 TLSv1.1 TLSv1.3;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := Defaults()
	opts.MaxFileBytes = 8
	run := engine.NewRun("code", "fixture", "bounded-settings")
	if err := Scan(context.Background(), root, opts, run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Checked != 0 || len(run.Observations) != 0 || !strings.Contains(run.Coverage.Skipped[0].Reason, "budget") {
		t.Fatalf("configuration candidate bypassed input limit: %+v", run.Coverage)
	}
	opts = Defaults()
	opts.MaxFindings = 1
	run = engine.NewRun("code", "fixture", "bounded-settings")
	if err := Scan(context.Background(), root, opts, run); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, item := range run.Observations {
		found = append(found, item.Algorithm)
	}
	if !reflect.DeepEqual(found, []string{"legacy TLS"}) || run.Coverage.Checked != 0 || len(run.Coverage.Skipped) == 0 {
		t.Fatalf("configuration result limit not enforced: %+v %+v", run.Coverage, found)
	}
}

// A good setting is no open question. Only a setting that leaves TLS 1.3 out
// asks for something, because the post quantum key exchange needs it.
func TestSettingsForTLSThatAreGood(t *testing.T) {
	const good, without = "INVENTORY", "CONFIGURED"
	for _, tc := range []struct {
		name, file, text string
		want             []string
	}{
		{"NGINX", "nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;", []string{"1.2 " + good, "1.3 " + good}},
		{"NGINX without TLS 1.3", "nginx.conf", "ssl_protocols TLSv1.2;", []string{"1.2 " + without}},
		{"NGINX with an old version", "nginx.conf", "ssl_protocols TLSv1.1 TLSv1.2;", []string{"1.1 " + without, "1.2 " + without}},
		{"NGINX with old and new ones", "nginx.conf", "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;", []string{"1.1 " + without, "1.2 " + good, "1.3 " + good}},
		{"Apache", "httpd.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3", []string{"1.2 " + good, "1.3 " + good}},
		{"Apache without TLS 1.3", "httpd.conf", "SSLProtocol -all +TLSv1.2", []string{"1.2 " + without}},
		{"Apache takes TLS 1.3 out", "httpd.conf", "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.3", []string{"1.2 " + without}},
		{"the oldest version", "openssl.cnf", "MinProtocol = TLSv1.2", []string{"1.2 " + good}},
		{"the newest version", "openssl.cnf", "MaxProtocol = TLSv1.2", []string{"1.2 " + without}},
		{"HAProxy", "haproxy.cfg", "bind :443 ssl crt a.pem ssl-min-ver TLSv1.2", []string{"1.2 " + good}},
		{"Postfix", "main.cf", "smtpd_tls_protocols = >=TLSv1.2", []string{"1.2 " + good, "1.3 " + good}},
		{"Postfix without TLS 1.3", "main.cf", "smtpd_tls_protocols = >=TLSv1.2, <=TLSv1.2", []string{"1.2 " + without}},
		{"Terraform", "main.tf", "resource \"azurerm_storage_account\" \"a\" {\n  min_tls_version = \"TLS1_2\"\n}", []string{"1.2 " + good}},
		{"NGINX on two lines", "nginx.conf", "ssl_protocols TLSv1.2 # one\n\n  \"TLSv1.3\";", []string{"1.2 " + good, "1.3 " + good}},
		{"NGINX on many lines", "nginx.conf", "ssl_protocols\n\tTLSv1.1\n\tTLSv1.2\n;\nssl_ciphers RC4;", []string{" " + without, "1.1 " + without, "1.2 " + without}},
		{"NGINX without a semicolon", "nginx.conf", "ssl_protocols TLSv1.2\nssl_ciphers RC4;", []string{" " + without, "1.2 " + without}},
		{"HAProxy without TLS 1.3", "haproxy.cfg", "bind :443 ssl crt a.pem ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2", []string{"1.2 " + without}},
		{"HAProxy with the newest version first", "haproxy.cfg", "bind :443 ssl ssl-max-ver TLSv1.2 ssl-min-ver TLSv1.1", []string{"1.1 " + without, "1.2 " + without}},
		{"HAProxy up to TLS 1.3", "haproxy.cfg", "bind :443 ssl ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3", []string{"1.2 " + good}},
		{"HAProxy turns it off", "haproxy.cfg", "ssl-default-bind-options no-sslv3 no-tlsv13", []string{"1.2 " + without}},
		{"HAProxy passes over a word", "haproxy.cfg", "ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13", []string{"1.2 " + good}},
		{"HAProxy passes over it first, too", "haproxy.cfg", "ssl-default-bind-options no-tlsv13 ssl-max-ver TLSv1.3", nil},
		{"HAProxy only one version", "haproxy.cfg", "bind :443 ssl force-tlsv12", []string{"1.2 " + without}},
		{"HAProxy only TLS 1.1", "haproxy.cfg", "bind :443 ssl ssl-min-ver TLSv1.1 ssl-max-ver TLSv1.1", []string{"1.1 " + without}},
		{"PostgreSQL", "postgresql.conf", "ssl_min_protocol_version = 'TLSv1.2'\nssl_max_protocol_version = ''", []string{"1.2 " + good}},
		{"PostgreSQL without TLS 1.3", "postgresql.conf", "ssl_min_protocol_version = 'TLSv1.2'\nssl_max_protocol_version = 'TLSv1.2'", []string{"1.2 " + without, "1.2 " + good}},
		{"Envoy", "envoy.yaml", "a:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n    tls_maximum_protocol_version: TLSv1_3", []string{"1.2 " + good}},
		{"Envoy without TLS 1.3", "envoy.yaml", "a:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n    tls_maximum_protocol_version: TLSv1_2", []string{"1.2 " + without, "1.2 " + good}},
		{"Traefik without TLS 1.3", "a.yaml", "tls:\n  options:\n    default:\n      maxVersion: VersionTLS12", []string{"1.2 " + without}},
		{"Traefik in TOML", "a.toml", "[tls.options.a]\nminVersion = \"VersionTLS12\"\nmaxVersion = \"VersionTLS12\"", []string{"1.2 " + without, "1.2 " + good}},
		{"Traefik in Kubernetes", "a.yaml", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  minVersion: VersionTLS12\n  maxVersion: VersionTLS12", []string{"1.2 " + without, "1.2 " + good}},
		{"Istio", "a.yaml", "apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - tls:\n      minProtocolVersion: TLSV1_2\n      maxProtocolVersion: TLSV1_2", []string{"1.2 " + without, "1.2 " + good}},
		{"another version in Kubernetes", "a.yaml", "apiVersion: v1\nkind: Thing\nspec:\n  maxVersion: \"1.2\"", nil},
		{"Caddy", "Caddyfile", "a.example {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}", []string{"1.2 " + good}},
		{"Caddy without TLS 1.3", "Caddyfile", "a.example {\n  tls {\n    protocols tls1.2 tls1.2\n  }\n}", []string{"1.2 " + without}},
		{"Caddy with old versions", "Caddyfile", "a.example {\n  tls {\n    protocols tls1.0 tls1.1\n  }\n}", []string{"1.0 " + without, "1.1 " + without}},
		{"a load balancer without TLS 1.3", "main.tf", "resource \"aws_load_balancer_policy\" \"a\" {\n  policy_attribute {\n    name  = \"Protocol-TLSv1.2\"\n    value = \"true\"\n  }\n}", []string{"1.2 " + without}},
		{"CloudFront to the server behind", "main.tf", "resource \"aws_cloudfront_distribution\" \"a\" {\n  origin {\n    custom_origin_config {\n      origin_ssl_protocols = [\"TLSv1.2\"]\n    }\n  }\n}", []string{"1.2 " + good}},
		{"a list in Kubernetes", "ingress.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: TLSv1.2\n", []string{"1.2 " + without}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := scanTree(t, map[string]string{tc.file: tc.text + "\n"}, Defaults())
			var got []string
			for _, item := range run.Observations {
				got = append(got, item.ProtocolVersion+" "+item.Kind)
				asks := item.Kind == without && item.Algorithm == "TLS"
				if asks != strings.HasPrefix(item.Reason, engine.NoTLS13) || asks != strings.HasPrefix(item.ReplaceWith, "TLS 1.3 with a hybrid") {
					t.Errorf("TLS %s: reason %q, suggestion %q", item.ProtocolVersion, item.Reason, item.ReplaceWith)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
