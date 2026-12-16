// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestLabeledSource(t *testing.T) {
	for _, tc := range []struct {
		lang     string
		scan     func([]byte, int) ([]engine.Observation, bool, string)
		input    []string
		expected []int
	}{
		{"typescript", lexicalSource(context.Background(), "typescript"), []string{`const sum: string = crypto.createHash("sha1").digest("hex");`, `crypto.generateKeyPairSync("rsa");`, `// crypto.createHash("md5")`, `let x = 'crypto.createHash("md5")';`}, []int{1, 1, 0, 0}},
		{"python", lexicalSource(context.Background(), "python"), []string{`h = hashlib.md5(b"sample")`, `hashlib.new("sha1")`, `rsa.generate_private_key(65537, 2048)`, `# hashlib.sha1(b"x")`, `x = """hashlib.md5(b'sample')"""`}, []int{1, 1, 1, 0, 0}},
		{"java", lexicalSource(context.Background(), "java"), []string{`MessageDigest.getInstance("SHA-1");`, `/* MessageDigest.getInstance("SHA-1"); */`, `String note = "MessageDigest.getInstance(\"SHA-1\")";`}, []int{1, 0, 0}},
		{"go", func(raw []byte, limit int) ([]engine.Observation, bool, string) {
			return scanGoSource(context.Background(), raw, limit)
		}, []string{"package main\nimport legacy \"crypto/sha1\"\nfunc f(){legacy.New()}", "package main\nvar message = \"md5.New()\"", "package main\nimport \"example.com/md5\"\nfunc f(){md5.New()}"}, []int{1, 0, 0}},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			hits, misses, falseHits, wanted := 0, 0, 0, 0
			for i, body := range tc.input {
				items, overflow, gap := tc.scan([]byte(body), 20)
				if overflow || gap != "" {
					t.Fatalf("fixture %d: %s", i, gap)
				}
				if len(items) < tc.expected[i] {
					misses += tc.expected[i] - len(items)
				}
				if len(items) > tc.expected[i] {
					falseHits += len(items) - tc.expected[i]
				}
				wanted += tc.expected[i]
				hits += min(len(items), tc.expected[i])
				for _, item := range items {
					if item.Result != engine.Unknown {
						t.Fatal("source cue was measured as runtime evidence")
					}
				}
			}
			t.Logf("%s: %d detected, %d missed, %d false positives over %d samples", tc.lang, hits, misses, falseHits, len(tc.input))
			if hits != wanted || misses != 0 || falseHits != 0 {
				t.Fatal("labeled source cases differ")
			}
		})
	}
}

func TestDependencyAndSettingsFixtures(t *testing.T) {
	for _, tc := range []struct {
		name, input, expected string
	}{
		{"requirements.txt", "cryptography==44.0.0\ncryptography @ https://fixture.invalid/private-value\n", "cryptography"},
		{"pyproject.toml", "[project]\ndependencies = [\n \"cryptography>=44.0.0\",\n \"randomproject==1.2.0\",\n]\n", "cryptography"},
		{"poetry.lock", "[[package]]\nname = \"cryptography\"\nversion = \"44.0.0\"\n", "cryptography"},
		{"Pipfile.lock", `{"default":{"cryptography":{"version":"==44.0.0"}}}`, "cryptography"},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency></dependencies></project>", "org.bouncycastle:bcprov-jdk18on"},
		{"build.gradle", "// implementation 'com.google.crypto.tink:tink:0.0.0'\nimplementation 'com.google.crypto.tink:tink:1.17.0'", "com.google.crypto.tink:tink"},
		{"gradle.lockfile", "org.bouncycastle:bcprov-jdk18on:1.80=runtimeClasspath", "org.bouncycastle:bcprov-jdk18on"},
		{"go.mod", "module example.org/app\nrequire (\n golang.org/x/crypto v0.53.0\n)", "golang.org/x/crypto"},
		{"go.sum", "golang.org/x/crypto v0.53.0 h1:fixture", "golang.org/x/crypto"},
		{"nginx.conf", "ssl_protocols TLSv1.3;\n# ssl_protocols TLSv1;\n", "TLS"},
		{"httpd.conf", "SSLProtocol -TLSv1 +TLSv1.3", "TLS"},
		{"sshd_config", "HostKeyAlgorithms +ssh-rsa", "SHA-1"},
		{"openssl.cnf", "MinProtocol = TLSv1", "legacy TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.name), []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun("code", "fixture", "test")
			if err := Scan(context.Background(), root, Defaults(), run); err != nil {
				t.Fatal(err)
			}
			if len(run.Observations) != 1 || (run.Observations[0].Package != tc.expected && run.Observations[0].Algorithm != tc.expected) {
				t.Fatalf("expected one static finding %s, got %+v", tc.expected, run.Observations)
			}
			data, err := cbom.Build(run)
			if err != nil || !bytes.Contains(data, []byte(`"specVersion":"1.7"`)) && !bytes.Contains(data, []byte(`"specVersion": "1.7"`)) {
				t.Fatalf("invalid pinned output %v", err)
			}
		})
	}
}

func TestMaterialNeverReadsPrivateBody(t *testing.T) {
	input := bytes.NewBufferString("-----BEGIN RSA PRIVATE KEY-----\nsynthetic-private-body")
	marker, gap := scanMaterial(input, "pem", int64(input.Len()))
	if gap != "" || marker.Algorithm != "RSA" || marker.Fingerprint != "" || input.String() != "synthetic-private-body" {
		t.Fatalf("private marker mismatch: %+v %s", marker, gap)
	}
	pfx := bytes.NewBuffer([]byte{0x30, 0x07, 0x02, 0x01, 0x03, 0x04, 0x02, 0x01, 0x01})
	container, gap := scanMaterial(pfx, "pkcs12", int64(pfx.Len()))
	if gap != "" || container.Algorithm != "PKCS#12" || pfx.Len() != 4 || container.Fingerprint != "" {
		t.Fatal("PKCS#12 contents were read")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().UTC(), NotAfter: time.Now().UTC().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, fixture := range []struct {
		kind  string
		bytes []byte
	}{{"pem", encoded}, {"der", der}} {
		item, gap := scanMaterial(bytes.NewReader(fixture.bytes), fixture.kind, int64(len(fixture.bytes)))
		if gap != "" || item.Bits != 256 || len(item.Fingerprint) != 64 || item.NotAfter == "" {
			t.Fatalf("public cert metadata: %+v %s", item, gap)
		}
	}
	wire := binary.BigEndian.AppendUint32(nil, 11)
	wire = append(wire, "ssh-ed25519"...)
	wire = binary.BigEndian.AppendUint32(wire, 32)
	wire = append(wire, bytes.Repeat([]byte{1}, 32)...)
	ssh := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " custom-user-comment\n"
	item, gap := scanMaterial(strings.NewReader(ssh), "ssh", int64(len(ssh)))
	if gap != "" || item.Algorithm != "Ed25519" || len(item.Fingerprint) != 64 {
		t.Fatalf("OpenSSH metadata: %+v %s", item, gap)
	}
	run := engine.NewRun("code", "synthetic material", "test")
	certItem, _ := certificateObservation(der, "der_certificate")
	for _, observation := range []engine.Observation{certItem, marker, container, item} {
		run.Add(observation)
	}
	cyclone, err := cbom.Build(run)
	if err != nil || !bytes.Contains(cyclone, []byte("related-crypto-material")) || !bytes.Contains(cyclone, []byte("fingerprintSha256")) {
		t.Fatalf("material CBOM did not preserve type and public metadata: %v", err)
	}
	raw, _ := json.Marshal([]engine.Observation{marker, container, item})
	if bytes.Contains(raw, []byte("synthetic-private-body")) || bytes.Contains(raw, []byte("custom-user-comment")) {
		t.Fatal("body data escaped")
	}
}
