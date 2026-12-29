// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The mode, the padding and the variant of a method, where the code names them.
func TestMethodDetails(t *testing.T) {
	const pythonPadding = "from cryptography.hazmat.primitives.asymmetric import padding\n"
	const java = "import javax.crypto.Cipher;\nimport java.security.Signature;\nclass A { void f() { "
	for _, tc := range []struct{ language, source, want string }{
		{"go", "package a\nimport \"crypto/rsa\"\nfunc f() { rsa.SignPKCS1v15() }", "RSA |pkcs1v15|"},
		{"go", "package a\nimport \"crypto/rsa\"\nfunc f() { rsa.VerifyPSS() }", "RSA |other|"},
		{"go", "package a\nimport \"crypto/rsa\"\nfunc f() { rsa.EncryptOAEP() }", "RSA |oaep|"},
		{"go", "package a\nimport \"crypto/rsa\"\nfunc f() { rsa.DecryptPKCS1v15() }", "RSA |pkcs1v15|"},
		{"go", "package a\nimport \"crypto/rsa\"\nfunc f() { rsa.GenerateKey(r, 2048) }", "RSA ||"},
		{"go", "package a\nimport \"crypto/sha512\"\nfunc f() { sha512.New384() }", "SHA-512 ||SHA-384"},
		{"go", "package a\nimport \"crypto/sha512\"\nfunc f() { sha512.Sum512_256() }", "SHA-512 ||SHA-512/256"},
		{"go", "package a\nimport \"crypto/sha512\"\nfunc f() { sha512.New() }", "SHA-512 ||"},
		{"go", "package a\nimport \"crypto/sha256\"\nfunc f() { sha256.Sum224() }", "SHA-256 ||SHA-224"},
		{"python", pythonPadding + "padding.PSS()\n", "RSA |other|"},
		{"python", pythonPadding + "padding.OAEP()\n", "RSA |oaep|"},
		{"python", pythonPadding + "padding.PKCS1v15()\n", "RSA |pkcs1v15|"},
		{"python", "from Crypto.Cipher import PKCS1_OAEP\nPKCS1_OAEP.new(key)\n", "RSA |oaep|"},
		{"java", java + `Cipher.getInstance("AES/GCM/NoPadding"); }}`, "AES gcm||"},
		{"java", java + `Cipher.getInstance("AES/CBC/PKCS5Padding"); }}`, "AES cbc|pkcs5|"},
		{"java", java + `Cipher.getInstance("AES"); }}`, "AES ||"},
		{"java", java + `Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }}`, "RSA |oaep|"},
		{"java", java + `Cipher.getInstance("RSA/ECB/PKCS1Padding"); }}`, "RSA |pkcs1v15|"},
		{"java", java + `Cipher.getInstance("RSA/ECB/NoPadding"); }}`, "RSA |raw|"},
		{"java", java + `Signature.getInstance("ML-DSA-65"); }}`, "ML-DSA ||"},
		{"java", java + `Signature.getInstance("ML-DSA-65-WITH-SHA512"); }}`, "ML-DSA ||pre-hash"},
		{"rust", "use rsa::pss::SigningKey;\nfn f() { SigningKey::<Sha256>::new(key); }", "RSA |other|"},
		{"rust", "use rsa::Oaep;\nfn f() { Oaep::new::<Sha256>(); }", "RSA |oaep|"},
		{"rust", "use rsa::Pkcs1v15Sign;\nfn f() { Pkcs1v15Sign::new::<Sha256>(); }", "RSA |pkcs1v15|"},
		{"java", java + `Cipher.getInstance("RSA/CBC/PKCS1Padding"); }}`, "RSA |pkcs1v15|"}, // RSA has no mode.
		{"rust", "use ring::signature;\nfn f() { signature::UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, key); }", "RSA |other|"},
		{"rust", "use ring::signature;\nfn f() { signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, key); }", "RSA |pkcs1v15|"},
		{"csharp", "using Org.BouncyCastle.Crypto.Signers;\nclass A { void F() { new PssSigner(engine); } }", "RSA |other|"},
	} {
		scan := scanGoSource
		if tc.language != "go" {
			scan = func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
				return boundedSource(ctx, tc.language)(content, limit)
			}
		}
		found, _, gap := scan(context.Background(), []byte(tc.source), 10)
		if gap != "" || len(found) != 1 {
			t.Errorf("%s: %+v %s", tc.source, found, gap)
			continue
		}
		if got := found[0].Algorithm + " " + found[0].Mode + "|" + found[0].Padding + "|" + found[0].Variant; got != tc.want && got+"|" != tc.want {
			t.Errorf("%s: %q, want %q", tc.source, got, tc.want)
		}
	}
}

func TestProtocolVersions(t *testing.T) {
	found, _, _ := scanServerSettings([]byte("ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\nssl_ciphers NULL;\n"), 20)
	var got []string
	for _, item := range found {
		got = append(got, item.Algorithm+" "+item.ProtocolVersion)
	}
	if want := "legacy TLS SSL 3.0,legacy TLS 1.0,legacy TLS 1.1,TLS 1.2,TLS 1.3,legacy TLS "; strings.Join(got, ",") != want {
		t.Errorf("%q", got)
	}
}

// Names in certificates can show people, so they are there only when asked for.
func TestCertificateNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "internal\x1b[31m.example.test", Organization: []string{strings.Repeat("a", 2000)}}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Server.CRT"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, names := range []bool{false, true} {
		options := Defaults()
		options.CertificateNames = names
		run := engine.NewRun("code", "synthetic", "test")
		if err := Scan(context.Background(), root, options, run); err != nil || len(run.Observations) != 1 {
			t.Fatal(err, run.Observations)
		}
		item := run.Observations[0]
		if (item.Subject != "") != names || (item.Issuer != "") != names || item.FileExtension != "crt" || len(item.KeyFingerprint) != 64 {
			t.Errorf("%+v", item)
		}
		if names && (len([]rune(item.Subject)) != longestDistinguishedName || strings.Contains(item.Subject, "\x1b")) {
			t.Errorf("%d characters: %q", len(item.Subject), item.Subject[:60])
		}
	}
}

// Each directive belongs to one server, and its finding names that guide.
func TestServerGuides(t *testing.T) {
	for text, want := range map[string]string{
		"ssl_protocols TLSv1;": "nginx", "ssl_ciphers RC4;": "nginx", "SSLProtocol TLSv1": "apache", "SSLCipherSuite RC4": "apache",
		"KexAlgorithms diffie-hellman-group1-sha1": "openssh", "Ciphers 3des-cbc": "openssh", "MACs hmac-sha1": "openssh",
		"HostKeyAlgorithms ssh-rsa": "openssh", "MinProtocol = TLSv1": "", "CipherString = RC4": "",
		"ssl-default-bind-options ssl-min-ver TLSv1.0": "", "ssl-default-server-ciphers RC4": "", "bind :443 ssl ssl-min-ver TLSv1.0": "",
		"ssl_min_protocol_version = 'TLSv1'": "", "ssl_min_protocol_version 'TLSv1'": "", "ssl_min_protocol = TLSv1": "", `tls-protocols "TLSv1 TLSv1.2"`: "", "ssl_ciphers = 'RC4'": "", "ssl_ciphers='RC4'": "",
		"ssl_ciphers 'a=b:RC4';": "nginx",
	} {
		found, _, _ := scanServerSettings([]byte(text), 20)
		if len(found) == 0 {
			t.Errorf("%s: nothing found", text)
		}
		for _, item := range found {
			if item.Fix != want {
				t.Errorf("%s: %q, want %q", text, item.Fix, want)
			}
		}
	}
}
