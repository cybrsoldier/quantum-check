// SPDX-License-Identifier: Apache-2.0

package code

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
)

// An object that holds a key does not sign yet, and it is new only when it is
// made of random numbers.
func TestObjectsThatHoldKeys(t *testing.T) {
	const java = "import org.bouncycastle.crypto.params.*;\nimport java.security.SecureRandom;\nclass A {\n"
	checkBound(t, "Input.java", []boundCase{
		{"read", java + "void f(byte[] b) {\nnew Ed25519PrivateKeyParameters(b, 0);\nnew X25519PublicKeyParameters(b, 0);\nnew RSAKeyParameters(true, n, d);\n}\n}\n",
			[]string{"5 Ed25519 key_loading at_risk", "6 X25519 key_loading at_risk", "7 RSA key_loading at_risk"}},
		{"new", java + "SecureRandom random = new SecureRandom();\nvoid f() {\nnew Ed25519PrivateKeyParameters(random);\nnew X25519PrivateKeyParameters(new SecureRandom());\n}\n}\n",
			[]string{"6 Ed25519 key_generation at_risk", "7 X25519 key_generation at_risk"}},
		{"another variable", java + "void f(byte[] randomBytes, SecureRandom randomBytesSource) {\nnew Ed25519PrivateKeyParameters(randomBytes);\n}\n}\n",
			[]string{"5 Ed25519 key_loading at_risk"}},
	})
	const csharp = "using Org.BouncyCastle.Crypto.Parameters;\nusing Org.BouncyCastle.Security;\nusing System.Security.Cryptography;\nclass A {\n"
	checkBound(t, "Input.cs", []boundCase{
		{"both", csharp + "void F(byte[] b, SecureRandom random) {\nnew Ed25519PrivateKeyParameters(b, 0);\nnew Ed25519PrivateKeyParameters(random);\nnew Ed25519PrivateKeyParameters(RandomNumberGenerator.GetBytes(32), 0);\nnew ECPublicKeyParameters(q, domain);\n}\n}\n",
			[]string{"6 Ed25519 key_loading at_risk", "7 Ed25519 key_generation at_risk", "8 Ed25519 key_generation at_risk", "9 ECC key_loading at_risk"}},
	})
}

// A key manager takes the keys for TLS. The connection is made elsewhere.
func TestKeyManagersInJava(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"keys and trust", "import javax.net.ssl.*;\nclass A {\nvoid f() {\nKeyManagerFactory.getInstance(\"SunX509\");\nTrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());\n}\n}\n",
			[]string{"4 TLS key_loading unknown", "5 TLS key_loading unknown"}},
		{"beside the connection", "import javax.net.ssl.*;\nclass A {\nvoid f() {\nKeyManagerFactory.getInstance(\"SunX509\");\nSSLContext.getInstance(\"TLS\");\n}\n}\n",
			[]string{"5 TLS unknown unknown", "4 TLS key_loading unknown"}},
		{"it gets its keys later", "import java.security.*;\nimport javax.net.ssl.*;\nclass A {\nvoid f() {\nKeyManagerFactory keys = KeyManagerFactory.getInstance(\"SunX509\");\nkeys.init(store, password);\nTrustManagerFactory trust = TrustManagerFactory.getInstance(\"PKIX\");\ntrust.init(store);\nKeyFactory other = KeyFactory.getInstance(\"RSA\");\nother.init(store);\n}\n}\n",
			[]string{"9 RSA key_loading at_risk", "5 TLS key_loading unknown", "7 TLS key_loading unknown", "6 TLS key_loading unknown", "8 TLS key_loading unknown"}},
		{"a class of the project", "import com.example.KeyManagerFactory;\nclass A {\nvoid f() {\nKeyManagerFactory.getInstance(\"SunX509\");\n}\n}\n", nil},
	})
}

// OpenSSL has one call for a key agreement and for HKDF.
func TestDerivationInOpenSSL(t *testing.T) {
	const head = "#include <openssl/evp.h>\n#include <openssl/kdf.h>\n"
	checkBound(t, "input.c", []boundCase{
		{"HKDF", head + "int f(void) {\n    EVP_PKEY_CTX *ctx;\n    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);\n    return EVP_PKEY_derive_init(ctx);\n}\n",
			[]string{"5 HKDF key_derivation unknown", "6 HKDF key_derivation unknown"}},
		{"HKDF by name", head + "int f(void) {\n    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(lib, \"HKDF\", NULL);\n    return EVP_PKEY_derive_init_ex(ctx, params);\n}\n",
			[]string{"4 HKDF key_derivation unknown", "5 HKDF key_derivation unknown"}},
		{"an agreement", head + "int f(EVP_PKEY *key) {\n    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);\n    return EVP_PKEY_derive_init(ctx);\n}\n",
			[]string{"5 key_establishment unknown"}},
		{"another context", head + "int f(EVP_PKEY *key) {\n    EVP_PKEY_CTX *kdf = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);\n    return EVP_PKEY_derive_init(ctx);\n}\n",
			[]string{"5 key_establishment unknown", "4 HKDF key_derivation unknown"}},
		{"another function", head + "void g(void) {\n    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);\n}\nint f(void) {\n    return EVP_PKEY_derive_init(ctx);\n}\n",
			[]string{"7 key_establishment unknown", "4 HKDF key_derivation unknown"}},
	})
}

// A list of revoked certificates has no key in it.
func TestListsOfRevokedCertificates(t *testing.T) {
	checkBound(t, "input.c", []boundCase{{"C", "#include <openssl/x509.h>\nvoid f(void) {\n    d2i_X509_CRL(NULL, &p, n);\n    d2i_X509(NULL, &p, n);\n}\n", []string{"3 unknown unknown", "4 key_loading unknown"}}})
	checkBound(t, "input.go", []boundCase{{"Go", "package a\n\nimport \"crypto/x509\"\n\nfunc f() {\n\tx509.ParseRevocationList(der)\n\tx509.ParseCertificate(der)\n}\n", []string{"6 unknown unknown", "7 key_loading unknown"}}})
	checkBound(t, "input.py", []boundCase{{"Python", "from cryptography import x509\nx509.load_pem_x509_crl(data)\nx509.load_pem_x509_certificate(data)\n", []string{"2 unknown unknown", "3 key_loading unknown"}}})
	checkBound(t, "input.rb", []boundCase{{"Ruby", "require 'openssl'\nOpenSSL::X509::CRL.new(data)\nOpenSSL::X509::Certificate.new(data)\n", []string{"2 unknown unknown", "3 key_loading unknown"}}})
	checkBound(t, "input.rs", []boundCase{{"Rust", "use openssl::x509::{X509, X509Crl};\nfn f() {\n    X509Crl::from_pem(data);\n    X509::from_pem(data);\n}\n", []string{"3 unknown unknown", "4 key_loading unknown"}}})
}

// Without a method of its own, the question names the certificate with SHA-1.
func TestQuestionsToAnOCSPServer(t *testing.T) {
	const head = "#include <openssl/ocsp.h>\nvoid f(void) {\n"
	checkBound(t, "input.c", []boundCase{
		{"the usual one", head + "    OCSP_cert_to_id(NULL, cert, issuer);\n}\n", []string{"3 SHA-1 hash unknown"}},
		{"with a method", head + "    OCSP_cert_to_id(EVP_sha256(), cert, issuer);\n}\n", []string{"3 SHA-256 hash unknown"}},
		{"a function of the project", "void f(void) {\n    OCSP_cert_to_id(NULL, cert, issuer);\n}\n", nil},
	})
}

// The report has a key once, where the code reads it.
func TestKeysReadInRust(t *testing.T) {
	const head = "use rustls_pki_types::PrivateKeyDer;\n"
	const reading = "    let mut keys = rustls_pemfile::pkcs8_private_keys(&mut file);\n"
	checkBound(t, "input.rs", []boundCase{
		{"read and wrapped", head + "fn f() {\n" + reading + "    PrivateKeyDer::Pkcs8(keys.pop().unwrap())\n}\n", []string{"3 key_loading unknown"}},
		{"over a variable", head + "fn f() {\n" + reading + "    let key = keys.remove(0);\n    PrivateKeyDer::Pkcs8(key)\n}\n", []string{"3 key_loading unknown"}},
		{"in one statement", head + "fn f() {\n    rustls_pemfile::pkcs8_private_keys(&mut file).next().map(|key| PrivateKeyDer::Pkcs8(key.unwrap()))\n}\n", []string{"3 key_loading unknown"}},
		{"another key", head + "fn f(der: Vec<u8>) {\n" + reading + "    PrivateKeyDer::Pkcs8(der.into())\n}\n", []string{"3 key_loading unknown", "4 key_loading unknown"}},
		{"another function", head + "fn g() {\n" + reading + "}\nfn f(keys: Vec<u8>) {\n    PrivateKeyDer::Pkcs8(keys.into())\n}\n", []string{"3 key_loading unknown", "6 key_loading unknown"}},
		{"the method is new", head + "fn f() {\n    let key = rustls_pemfile::private_key(&mut file);\n    PrivateKeyDer::Pkcs1(key.unwrap())\n}\n", []string{"4 RSA key_loading at_risk", "3 key_loading unknown"}},
		{"with a provider", "use rustls::crypto::ring;\nfn f() {\n    ring::default_provider().key_provider.load_private_key(key);\n    ring::default_provider();\n}\n",
			[]string{"3 TLS key_loading unknown", "4 TLS key_establishment unknown"}},
	})
}

func TestPurposeOfCertificates(t *testing.T) {
	named := func(name string) pkix.Name { return pkix.Name{CommonName: name} }
	for name, test := range map[string]struct {
		cert x509.Certificate
		want string
	}{
		"an authority":                {x509.Certificate{Subject: named("Example Root"), IsCA: true}, "signature"},
		"for code":                    {x509.Certificate{Subject: named("Example Developer"), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, "signature"},
		"a server":                    {x509.Certificate{DNSNames: []string{"shop.example.com"}}, "peer_authentication"},
		"a server that signs itself":  {x509.Certificate{Subject: named("localhost"), IsCA: true}, "peer_authentication"},
		"an address":                  {x509.Certificate{IPAddresses: []net.IP{{127, 0, 0, 1}}, IsCA: true}, "peer_authentication"},
		"a client":                    {x509.Certificate{Subject: named("Ravi"), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, "peer_authentication"},
		"code and a client":           {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageClientAuth}}, "peer_authentication"},
		"nothing is said about it":    {x509.Certificate{Subject: named("Something")}, "peer_authentication"},
		"an old one for a whole name": {x509.Certificate{Subject: named("*.example.com"), IsCA: true}, "peer_authentication"},
	} {
		if got := certificatePurpose(&test.cert); got != test.want {
			t.Errorf("%s: got %s, want %s", name, got, test.want)
		}
	}
}
