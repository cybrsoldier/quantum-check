// SPDX-License-Identifier: Apache-2.0

package p256

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

var today = time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)

// made is a certificate of a made up authority or site, with its key.
type made struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

// issue makes a certificate that ends after so many days. Without an issuer it
// signs itself.
func issue(t *testing.T, name string, key crypto.Signer, issuer *made, authority bool, days int, usage ...x509.ExtKeyUsage) *made {
	t.Helper()
	serial++
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: today.AddDate(0, 0, -400), NotAfter: today.AddDate(0, 0, days), BasicConstraintsValid: true, IsCA: authority, ExtKeyUsage: usage}
	if authority {
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{name}
	}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &made{cert, key}
}

func ec(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func text(list ...*made) string {
	var out bytes.Buffer
	for _, one := range list {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: one.cert.Raw})
	}
	return out.String()
}

func look(t *testing.T, files map[string]string, roots ...*made) *Answer {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		place := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(place), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	options := code.Defaults()
	options.P256, options.ShowPaths = true, true
	run := engine.NewRun("code", "local source tree", "test")
	if err := code.Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root.cert)
	}
	answer := New("test", today)
	answer.AddFiles(context.Background(), []Files{{Target{Name: "shop", Kind: "folder"}, run}}, pool)
	return answer
}

func TestCertificatesInFiles(t *testing.T) {
	small, large := ec(t, elliptic.P256()), ec(t, elliptic.P384())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	root := issue(t, "Root", rsaKey, nil, true, 4000)
	smallRoot := issue(t, "Small root", small, nil, true, 4000)
	smallCA := issue(t, "Small authority", ec(t, elliptic.P256()), root, true, 2000)
	largeCA := issue(t, "Large authority", large, root, true, 2000)
	rsaCA := issue(t, "RSA authority", rsaKey, root, true, 2000)
	// The same authority, signed by a small root and by a large one.
	bothKey := ec(t, elliptic.P384())
	bothOld, bothNew := issue(t, "Both", bothKey, smallRoot, true, 2000), issue(t, "Both", bothKey, root, true, 2000)
	home := issue(t, "Home authority", ec(t, elliptic.P256()), nil, true, 2000)
	site := func(issuer *made, days int) *made {
		return issue(t, "www.example.com", ec(t, elliptic.P384()), issuer, false, days)
	}

	// The same private authority, signed by itself and by a small one that is missing.
	twiceKey := ec(t, elliptic.P384())
	twiceSelf, twiceCross := issue(t, "Twice", twiceKey, nil, true, 2000), issue(t, "Twice", twiceKey, home, true, 2000)
	endedCA := issue(t, "Ended authority", ec(t, elliptic.P256()), smallRoot, true, -1)
	// A way without P-256 that ends before the day.
	shortNew := issue(t, "Both", bothKey, root, true, 30)
	purpose := func(usage x509.ExtKeyUsage, issuer *made) *made {
		return issue(t, "www.example.com", ec(t, elliptic.P384()), issuer, false, 200, usage)
	}

	for _, tc := range []struct {
		name   string
		files  map[string]string
		answer string
		reason string // Of the first affected certificate, or the first one to look at.
	}{
		{"small authority", map[string]string{"fullchain.pem": text(site(smallCA, 200), smallCA)}, Affected, "still valid on 15 March 2027"},
		{"ends before the day", map[string]string{"fullchain.pem": text(site(smallCA, 30), smallCA)}, Affected, "the next one comes from another chain"},
		{"chain in two files", map[string]string{"site.crt": text(site(smallCA, 200)), "ca/middle.crt": text(smallCA)}, Affected, "still valid"},
		{"small root", map[string]string{"fullchain.pem": text(site(bothOld, 200), bothOld)}, Affected, "still valid"},
		{"another chain is there", map[string]string{"fullchain.pem": text(site(bothOld, 200), bothOld, bothNew)}, NotFound, ""},
		{"large authority", map[string]string{"fullchain.pem": text(site(largeCA, 200), largeCA)}, NotFound, ""},
		{"own key is small", map[string]string{"fullchain.pem": text(issue(t, "www.example.com", small, largeCA, false, 200), largeCA)}, NotFound, ""},
		{"alone, signed with SHA-256", map[string]string{"site.crt": text(site(smallCA, 200))}, Check, "is not in these files"},
		{"alone, signed with SHA-384", map[string]string{"site.crt": text(site(largeCA, 200))}, NotFound, ""},
		{"alone, signed with RSA", map[string]string{"site.crt": text(site(rsaCA, 200))}, NotFound, ""},
		{"private authority", map[string]string{"site.crt": text(site(home, 200)), "home.crt": text(home)}, NotFound, ""},
		{"self signed", map[string]string{"site.crt": text(issue(t, "localhost", small, nil, false, 200))}, NotFound, ""},
		{"ended", map[string]string{"fullchain.pem": text(site(largeCA, -5), largeCA)}, NotFound, ""},
		{"public authority alone", map[string]string{"middle.crt": text(smallCA)}, Check, "browsers refuse the certificates under it"},
		{"open authority", map[string]string{"middle.crt": text(issue(t, "Lost", small, home, true, 200))}, Check, "do not show if it is a public one"},
		{"list of trusted roots", map[string]string{"ca-bundle.crt": text(root, smallRoot)}, NoCertificates, ""},
		{"for websites", map[string]string{"a.crt": text(purpose(x509.ExtKeyUsageServerAuth, smallCA), smallCA)}, Affected, "still valid"},
		{"for mail", map[string]string{"a.crt": text(purpose(x509.ExtKeyUsageEmailProtection, smallCA), smallCA)}, NoCertificates, ""},
		{"for mail, alone", map[string]string{"a.crt": text(purpose(x509.ExtKeyUsageEmailProtection, smallCA))}, NoCertificates, ""},
		{"signed twice", map[string]string{"a.crt": text(site(twiceSelf, 200), twiceSelf, twiceCross)}, Check, "is not in these files"},
		{"signed twice, other order", map[string]string{"a.crt": text(site(twiceSelf, 200), twiceCross, twiceSelf)}, Check, "is not in these files"},
		{"an authority has ended", map[string]string{"a.crt": text(site(endedCA, 200), endedCA, smallRoot)}, Check, "could not be verified"},
		{"ended below a public authority", map[string]string{"a.crt": text(site(smallCA, -5), smallCA)}, Check, "browsers refuse the certificates under it"},
		{"the other chain ends too early", map[string]string{"a.crt": text(site(bothOld, 300), bothOld, shortNew)}, Affected, "still valid"},
		{"the other chain is long enough", map[string]string{"a.crt": text(site(bothOld, 20), bothOld, shortNew)}, NotFound, ""},
		{"other endings", map[string]string{"site.cert": text(site(smallCA, 200)), "site.ca-bundle": text(smallCA)}, Affected, "still valid"},
		{"no certificate", map[string]string{"readme.txt": "hello"}, NoCertificates, ""},
		{"only a test", map[string]string{"test/fullchain.pem": text(site(smallCA, 200), smallCA)}, NoCertificates, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := look(t, tc.files, root, smallRoot)
			list := answer.Browsers.Affected
			if tc.answer == Check {
				list = answer.Browsers.Check
			}
			if answer.Browsers.Answer != tc.answer || (tc.reason != "") != (len(list) == 1) || tc.reason != "" && !strings.Contains(list[0].Reason, tc.reason) {
				t.Errorf("%+v", answer.Browsers)
			}
			for _, item := range list {
				if strings.HasPrefix(item.Place, "file-") {
					t.Errorf("the place of a certificate is hidden: %+v", item)
				}
			}
		})
	}
}

func TestOtherUses(t *testing.T) {
	key := ec(t, elliptic.P256())
	public, _ := x509.MarshalPKIXPublicKey(key.Public())
	other, _ := x509.MarshalPKIXPublicKey(ec(t, elliptic.P384()).Public())
	block := func(kind string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))
	}
	answer := look(t, map[string]string{
		"nginx.conf":     "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n",
		"new/nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:secp384r1;\n",
		"sshd_config":    "KexAlgorithms mlkem768nistp256-sha256,curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp256,ssh-ed25519\nCASignatureAlgorithms -ecdsa-sha2-nistp256\n",
		"a.go":           "package a\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc a() {\n\tecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n\tecdsa.GenerateKey(elliptic.P384(), rand.Reader)\n}\n",
		"test/b.go":      "package a\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc b() { ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }\n",
		"small.pem":      block("PUBLIC KEY", public),
		"large.pem":      block("PUBLIC KEY", other),
		"own.pem":        block("EC PRIVATE KEY", []byte("made up")),
		"store.p12":      "0\x82\x00\x03\x02\x01\x03",
		"rsa.pem":        block("RSA PRIVATE KEY", []byte("made up")),
	})
	var got []string
	for _, item := range answer.Uses {
		place := item.Place
		if strings.HasPrefix(place, "file-") {
			place = "hidden"
		}
		got = append(got, item.Kind+" "+place+" "+item.Reason)
	}
	want := map[string]bool{"settings nginx.conf key exchange with P-256": true, "settings sshd_config signature with P-256": true,
		"code a.go makes a P-256 key": true, "key hidden a P-256 public key": true}
	for _, line := range got {
		if !want[line] {
			t.Errorf("unexpected %q", line)
		}
		delete(want, line)
	}
	if len(want) != 0 || answer.NotCounted != 1 || len(answer.Gaps) != 2 || answer.Gaps[0].Kind != "private key" || answer.Gaps[1].Kind != "key store" || !answer.Unclear() {
		t.Errorf("missing %v, not counted %d, gaps %+v", want, answer.NotCounted, answer.Gaps)
	}
}

// Many authorities with one name do not take long, and the time limit holds.
func TestManyAuthorities(t *testing.T) {
	run := engine.NewRun("code", "local source tree", "test")
	for range 150 {
		authority := issue(t, "Test CA", ec(t, elliptic.P384()), nil, true, 2000)
		for _, one := range []*made{issue(t, "www.example.com", ec(t, elliptic.P256()), authority, false, 200), authority} {
			run.Add(engine.Observation{Source: "pem_certificate", Certificate: one.cert.Raw, Locator: "all.pem"})
		}
	}
	files := []Files{{Target{Name: "shop", Kind: "folder"}, run}}
	start, answer := time.Now(), New("test", today)
	answer.AddFiles(context.Background(), files, x509.NewCertPool())
	if took := time.Since(start); took > 20*time.Second || answer.Browsers.Private != 150 {
		t.Errorf("%v, %+v", took, answer.Browsers)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	answer = New("test", today)
	answer.AddFiles(ended, files, x509.NewCertPool())
	if len(answer.Gaps) != 1 || answer.Gaps[0].Reason != outOfTime {
		t.Errorf("%+v", answer.Gaps)
	}
}

// The authority can be in another folder or file than the certificate.
func TestChainAcrossTargets(t *testing.T) {
	root := issue(t, "Root", ec(t, elliptic.P384()), nil, true, 4000)
	authority := issue(t, "Small authority", ec(t, elliptic.P256()), root, true, 2000)
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	var files []Files
	for name, one := range map[string]*made{"site": issue(t, "www.example.com", ec(t, elliptic.P384()), authority, false, 200), "authority": authority} {
		run := engine.NewRun("code", "local source tree", "test")
		run.Add(engine.Observation{Source: "pem_certificate", Certificate: one.cert.Raw, Locator: name + ".pem"})
		files = append(files, Files{Target{Name: name, Kind: "folder"}, run})
	}
	answer := New("test", today)
	answer.AddFiles(context.Background(), files, pool)
	if answer.Browsers.Answer != Affected || answer.Browsers.Affected[0].Target != "site" {
		t.Errorf("%+v", answer.Browsers)
	}
}

// The option is for this check only, so other reports stay as they were.
func TestOnlyWithTheOption(t *testing.T) {
	folder := t.TempDir()
	files := map[string]string{"nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve prime256v1;\n", "sshd_config": "HostKeyAlgorithms ecdsa-sha2-nistp256\n",
		"fullchain.pem": text(issue(t, "localhost", ec(t, elliptic.P256()), nil, false, 200))}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	options := code.Defaults()
	options.ShowPaths = true
	run := engine.NewRun("code", "local source tree", "test")
	if err := code.Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	for _, item := range run.Observations {
		if item.Certificate != nil || item.Parameter == "P-256" || item.Locator == "fullchain.pem" {
			t.Errorf("%+v", item)
		}
	}
	if len(run.Observations) != 2 {
		t.Errorf("%d findings", len(run.Observations))
	}
}

func siteRun(parameters ...string) *engine.Run {
	run := engine.NewRun("web", "www.example.com", "test")
	var chain []engine.CertificateLink
	for i, parameter := range parameters {
		chain = append(chain, engine.CertificateLink{Authority: i != 0, Key: "ECDSA", Parameter: parameter, NotAfter: "2027-05-01T00:00:00Z", Fingerprint: strings.Repeat("a", 64)})
	}
	if len(chain) == 0 {
		run.Skip("hybrid-tls13", "connection could not be established within the profile budget")
		run.Skip("classical-comparison", "connection could not be established within the profile budget")
		run.TLS = []engine.TLSObservation{{PeerStatus: "unknown"}, {PeerStatus: "unknown"}}
		return run
	}
	run.Skip("hybrid-tls13", "TLS handshake did not yield an authenticated observation for this profile")
	run.TLS = []engine.TLSObservation{{PeerStatus: "unknown", Result: engine.Unknown},
		{PeerStatus: "verified", Group: "CurveP256", Result: engine.AtRisk, VerifiedChain: chain}}
	return run
}

func TestSites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		run    *engine.Run
		answer string
		uses   int
		hybrid string
	}{
		{"affected", siteRun("P-256", "P-256", "P-384"), Affected, 2, "at www.example.com: no"},
		{"own key only", siteRun("P-256", "P-384", "P-384"), NotFound, 2, "at www.example.com: no"},
		{"large", siteRun("P-384", "P-384"), NotFound, 1, "at www.example.com: no"},
		{"not reached", siteRun(), Check, 0, "the site could not be checked: connection could not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := New("test", today)
			answer.AddSite(tc.run)
			if answer.Browsers.Answer != tc.answer || len(answer.Uses) != tc.uses || len(answer.Gaps) != 0 {
				t.Errorf("%+v", answer)
			}
			var out bytes.Buffer
			if err := answer.Write(&out, "text"); err != nil || !strings.Contains(out.String(), tc.hybrid) {
				t.Errorf("%v %s", err, out.String())
			}
		})
	}
}

func TestWrite(t *testing.T) {
	answer := New("test", today)
	answer.AddSite(siteRun("P-256", "P-256", "P-384"))
	var out, data bytes.Buffer
	if err := answer.Write(&out, "text"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"YES, 1 certificate:", "www.example.com · it is still valid on 15 March 2027", "ends on 2027-05-01", "ask for a new certificate", "quantum-check fix p256"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %s", want, out.String())
		}
	}
	if err := New("test", today).Write(&data, "json"); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if json.Unmarshal(data.Bytes(), &parsed) != nil || strings.Contains(data.String(), "null") || !strings.Contains(data.String(), `"answer": "no_certificates"`) {
		t.Error(data.String()) // An empty list is a list for the programs that read this.
	}
}
