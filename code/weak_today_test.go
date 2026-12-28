// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestCertificatesThatAreWeakToday(t *testing.T) {
	root := t.TempDir()
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer.test"}, NotAfter: time.Now().Add(1e6 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	write := func(name string, bits int, signature x509.SignatureAlgorithm, selfSigned bool) {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.test"}, NotAfter: time.Now().Add(1e6 * time.Hour), SignatureAlgorithm: signature}
		parent, signer := issuer, issuerKey
		if selfSigned {
			parent, signer = leaf, key
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("good.crt", 2048, x509.SHA256WithRSA, false)
	write("small.crt", 1024, x509.SHA256WithRSA, false)
	write("self.crt", 2048, x509.SHA1WithRSA, true)
	write("old.crt", 2048, x509.SHA1WithRSA, false)

	options := Defaults()
	options.ShowPaths = true
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), root, options, run); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range run.Observations {
		got = append(got, item.Locator+" "+item.Algorithm+" "+item.Result)
	}
	want := "good.crt RSA unknown,old.crt RSA unknown,old.crt SHA-1 at_risk,self.crt RSA unknown,small.crt RSA at_risk"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(got, ","), want)
	}
	if _, err := cbom.Build(run); err != nil {
		t.Fatal(err)
	}

	options.MaxFindings = 2 // Room for the certificate in old.crt and not for its signature.
	run = engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), root, options, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Observations) != 2 || len(run.Coverage.Skipped) == 0 {
		t.Fatalf("%d findings and %v", len(run.Observations), run.Coverage.Skipped)
	}
}

func TestHybridKeyExchangeInSettings(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", "ML-KEM"},
		{"KexAlgorithms ^sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512", "NTRU Prime"},
		{"KexAlgorithms mlkem768x25519-sha256,mlkem1024nistp384-sha384,diffie-hellman-group1-sha1", "ML-KEM,SHA-1"},
		{"KexAlgorithms -mlkem768x25519-sha256", ""},
		{"KexAlgorithms curve25519-sha256", ""},
		{"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", "X25519MLKEM768"},
		{"ssl_ecdh_curve X25519:prime256v1;", ""},
		{"SSLOpenSSLConfCmd Groups X25519MLKEM768:secp256r1mlkem768", "X25519MLKEM768,SecP256r1MLKEM768"},
		{"Groups = ?*X25519MLKEM768/?X25519", "X25519MLKEM768"},
	} {
		items, _, known := scanServerSettings([]byte(tc.body), 50)
		run := engine.NewRun("code", "synthetic", "test")
		var got []string
		for _, item := range items {
			got = append(got, item.Algorithm)
			if (item.Result == engine.AtRisk) != (item.Algorithm == "SHA-1") || engine.NamesNewMethod(item) == (item.Algorithm == "SHA-1") {
				t.Errorf("%s: %+v", tc.body, item)
			}
			run.Add(item)
		}
		if strings.Join(got, ",") != tc.want || tc.want != "" && !known {
			t.Errorf("%s: got %v, want %s", tc.body, got, tc.want)
		}
		if run.Status(false) != 0 {
			t.Errorf("%s: a good step asks for attention", tc.body)
		}
		if _, err := cbom.Build(run); err != nil {
			t.Error(err)
		}
	}
}

func TestLibrariesWithNewMethods(t *testing.T) {
	manifest, _, _ := scanManifest([]byte(`{"dependencies":{"@noble/post-quantum":"0.5.2","mlkem":"2.5.0","node-forge":"1.3.1"}}`), 10)
	python, _, _ := scanPythonRequirements([]byte("liboqs-python==0.14.0\nbcrypt==4.0.0\n"), 10)
	golang, _, _ := scanGoManifest("go_mod")([]byte("module x\nrequire github.com/cloudflare/circl v1.6.1\n"), 10)
	dotnet, _, _ := scanPackagesConfigContext(context.Background(), []byte(`<packages><package id="BouncyCastle.Cryptography" version="2.5.1" /><package id="NSec.Cryptography" version="24.4.0" /></packages>`), 10)
	swift, _, _ := scanSwiftManifest(context.Background(), []byte(`dependencies: [.package(url: "https://github.com/apple/swift-crypto.git", from: "4.3.1"), .package(url: "https://github.com/krzyzanowskim/CryptoSwift", from: "1.8.0")]`), 10)
	got := map[string]bool{}
	for _, item := range slices.Concat(manifest, python, golang, dotnet, swift) {
		got[item.Package] = strings.Contains(item.Reason, "offer post quantum methods")
		if item.Result != engine.Unknown || item.Version == "" {
			t.Errorf("%+v", item)
		}
	}
	for name, want := range map[string]bool{"@noble/post-quantum": true, "mlkem": true, "node-forge": false, "liboqs-python": true, "bcrypt": false, "github.com/cloudflare/circl": true,
		"bouncycastle.cryptography": true, "nsec.cryptography": false, "swift-crypto": true, "CryptoSwift": false} {
		if offers, found := got[name]; !found || offers != want {
			t.Errorf("%s: found %v, offers %v", name, found, offers)
		}
	}
	for name := range newMethodPackages {
		_, cargo := cargoPackage(name)
		if _, swift := swiftPackage(name); swift {
			continue
		}
		if _, nuget := nugetPackage(name); !pythonCrypto[name] && !javaPackages[name] && !goPackages[name] && !nuget && !cargo && !slices.Contains(vcpkgPackages, name) &&
			!strings.Contains(strings.Join(cryptoPackages, " "), name) {
			t.Errorf("%s is never found", name)
		}
	}
}
