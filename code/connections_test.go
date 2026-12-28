// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"testing"
)

const (
	tlsOpened = " TLS key_establishment unknown"
	keyLoaded = " key_loading unknown"
	keyUsed   = " signature unknown"
)

// The calls that open a connection with TLS, and those that load a key or a
// certificate without a method in the call.
func TestConnectionsAndKeys(t *testing.T) {
	for name, one := range map[string]struct {
		file, text string
		want       []string
	}{
		"Python, contexts": {"a.py", `import ssl
import urllib3
a = ssl._create_unverified_context()
b = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
c = ssl.SSLContext()
d = ssl.wrap_socket(s)
e = urllib3.HTTPSConnectionPool(host, 443)
f = b.wrap_socket(s)
ssl._create_default_https_context = ssl._create_unverified_context
g = urllib3.HTTPConnectionPool(host, 80)
`, []string{"3" + tlsOpened, "4" + tlsOpened, "5" + tlsOpened, "6" + tlsOpened, "7" + tlsOpened}},
		"Python, pyOpenSSL": {"a.py", `from OpenSSL import SSL, crypto
a = SSL.Context(SSL.SSLv23_METHOD)
a.use_privatekey_file("key.pem")
b = SSL.Connection(a, s)
c = crypto.load_pkcs12(data, word)
`, []string{"2" + tlsOpened, "3" + keyLoaded, "4" + tlsOpened, "5" + keyLoaded}},
		"Python, one version is one finding": {"a.py", `import ssl
from OpenSSL import SSL
a = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
b = SSL.Context(SSL.TLSv1_2_METHOD)
c = ssl.wrap_socket(s, ssl_version=ssl.PROTOCOL_TLSv1)
`, []string{"3 TLS protocol_configuration at_risk", "4 TLS protocol_configuration at_risk", "5 legacy TLS protocol_configuration at_risk"}},
		"Python, files of a context": {"a.py", `import ssl
def a(context):
    context.load_cert_chain(certificate, key)
    context.load_verify_locations("ca.pem")
class B:
    def load_cert_chain(self, name): pass
    def b(self): self.load_cert_chain(1)
`, []string{"3" + keyLoaded, "4" + keyLoaded}},
		"Python, files of something else": {"a.py", "import tools\ndef a(context):\n    context.load_cert_chain(certificate, key)\n", nil},
		"Python, Fernet":                  {"a.py", "from cryptography.fernet import Fernet\na = Fernet(key)\n", []string{"2 AES 128 encryption unknown", "2 HMAC-SHA-256 mac unknown"}},

		"Java": {"A.java", `import io.netty.handler.ssl.SslContextBuilder;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.TlsChannelCredentials;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder;
import javax.net.ssl.*;
class A {
  void a() {
    var a = SslContextBuilder.forClient().build();
    var b = GrpcSslContexts.forServer(chain, key).build();
    var c = TlsChannelCredentials.newBuilder().build();
    var d = new SslContextFactory.Server();
    var e = new SSLConnectionSocketFactory(context, names);
    var f = SSLConnectionSocketFactoryBuilder.create().build();
    var g = SSLContext.getDefault();
    var h = SSLSocketFactory.getDefault();
    var i = SSLServerSocketFactory.getDefault();
  }
}
`, []string{"10" + tlsOpened, "11" + tlsOpened, "12" + tlsOpened, "13" + tlsOpened, "14" + tlsOpened, "15" + tlsOpened, "16" + tlsOpened, "17" + tlsOpened, "18" + tlsOpened}},
		"Java, a certificate for tests of Netty": {"A.java", `import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.SelfSignedCertificate;
class A {
  void a() {
    var one = new SelfSignedCertificate();
    var two = new SelfSignedCertificate("localhost", "EC", 256);
    var three = SslContextBuilder
        .forServer(one.certificate(), one.privateKey())
        .build();
  }
}
`, []string{"5 RSA 2048 key_generation at_risk", "6 ECC key_generation at_risk", "7" + tlsOpened}},
		"Java, classes of the project": {"A.java", `import com.example.SslContextBuilder;
import com.example.SslContextFactory;
class A {
  Object a = SslContextBuilder.forClient(), b = new SslContextFactory.Server(), c = SSLSocketFactory.getDefault();
}
`, nil},
		"Kotlin": {"a.kt", `import io.netty.handler.ssl.SslContextBuilder
import javax.net.ssl.SSLSocketFactory
val a = SslContextBuilder.forServer(chain, key).build()
val b = SSLSocketFactory.getDefault()
`, []string{"3" + tlsOpened, "4" + tlsOpened}},
		"C#": {"A.cs", `using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
class A {
  async Task B() {
    using var a = new SslStream(stream, false);
    await using var b = await QuicConnection.ConnectAsync(options);
    chain.ImportFromPemFile("ca.pem");
  }
}
`, []string{"6" + tlsOpened, "7" + tlsOpened, "8" + keyLoaded}},
		"C#, certificates from a text": {"A.cs", `using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
class A {
  X509Certificate2Collection kept = new();
  void B(X509Certificate2Collection given) {
    var all = new X509Certificate2Collection();
    all.ImportFromPem(text);
    given.ImportFromPem(text);
    kept.ImportFromPem(text);
    other.ImportFromPem(text);
    small.ImportFromPem(text);
  }
  X509Certificate2Collection smaller;
}
`, []string{"7" + keyLoaded, "8" + keyLoaded, "9" + keyLoaded}},
		"C#, classes of the project": {"A.cs", "using Example.Net;\nclass A { object a = new SslStream(stream); void B() { chain.ImportFromPemFile(name); } }\n", nil},
		"Go": {"a.go", `package a

import "crypto/x509"

func a(pem []byte) {
	pool, _ := x509.SystemCertPool()
	pool.AppendCertsFromPEM(pem)
	settings.RootCAs.AppendCertsFromPEM(pem)
	x509.NewCertPool()
}
`, []string{"6" + keyLoaded, "7" + keyLoaded, "8" + keyLoaded}},
		"Go, another pool": {"a.go", "package a\n\nfunc a(pool pool) { pool.AppendCertsFromPEM(pem) }\n", nil},
		"Rust, connections": {"a.rs", `use openssl::ssl::{SslAcceptor, SslConnector, SslMethod};
use tokio_rustls::TlsAcceptor;
fn a() {
    let a = SslConnector::builder(SslMethod::tls())?;
    let b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    let c = TlsAcceptor::from(Arc::new(config));
    let d = rustls::ClientConnection::new(config, name)?;
    let e = other::TlsAcceptor::from(config);
}
`, []string{"4" + tlsOpened, "5" + tlsOpened, "6" + tlsOpened, "7" + tlsOpened}},
		"Rust, keys": {"a.rs", `use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, pem::PemObject};
fn a() {
    let a = PrivateKeyDer::from_pem_file("key.pem")?;
    let b = CertificateDer::pem_file_iter("chain.pem")?;
    let c = PrivatePkcs1KeyDer::from_pem_slice(text)?;
    let d = rustls_pemfile::certs(&mut reader);
    let e = rustls_pemfile::ec_private_keys(&mut reader);
    let f = rustls_native_certs::load_native_certs();
    let g = other::certs(&mut reader);
}
`, []string{"5 RSA key_loading at_risk", "7 ECC key_loading at_risk", "3" + keyLoaded, "4" + keyLoaded, "6" + keyLoaded, "8" + keyLoaded}},
		"Rust, tokens": {"a.rs", `use jsonwebtoken::{decode, encode, Algorithm, Header, Validation};
fn a() {
    let a = decode::<Claims>(token, &key, &validation)?;
    let b = decode::<Claims>(token, &KEYS.decoding, &Validation::new(Algorithm::RS256))?;
    let c = encode(&Header::default(), &claims, &key)?;
    let d = encode(&header, &claims, &key)?;
    let e = other::decode(token, &key, &validation)?;
}
`, []string{"4 RSA signature at_risk", "3" + keyUsed, "5 HMAC-SHA-256 mac unknown", "6" + keyUsed}},
		"PHP": {"a.php", `<?php
stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
stream_socket_enable_crypto($s, true);
stream_socket_enable_crypto($s, false);
`, []string{"3 TLS protocol_configuration at_risk", "2" + tlsOpened, "4" + tlsOpened}},
		"Ruby": {"a.rb", `require "openssl"
a = OpenSSL::SSL::SSLSocket.new(io, context)
a.connect
b = OpenSSL::X509::Store.new
b.set_default_paths
b.add_file("ca.pem")
b.add_cert(one)
c = Fernet.generate(key, text)
`, []string{"2" + tlsOpened, "5" + keyLoaded, "6" + keyLoaded, "8 AES 128 encryption unknown", "8 HMAC-SHA-256 mac unknown"}},
		"Ruby, a field that is not encrypted": {"a.rb", `class User < ApplicationRecord
  attr_encrypted :one, if: false, prefix: "plain_"
  attr_encrypted :two, key: key
  attr_encrypted :three, key: key, if: :ready?
end
`, []string{"3 AES 256 encryption unknown", "4 AES 256 encryption unknown"}},

		"C, OpenSSL": {"a.c", `#include <openssl/ssl.h>
#include <openssl/store.h>
void a(SSL_CTX *context) {
  SSL_CTX *one = SSL_CTX_new(TLS_client_method());
  const SSL_METHOD *two = TLS_method();
  SSL *three = SSL_new(context);
  if (SSL_CTX_use_PrivateKey_file(context, name, SSL_FILETYPE_PEM) != 1) return;
  SSL_CTX_use_RSAPrivateKey_file(context, name, SSL_FILETYPE_PEM);
  four = OSSL_STORE_load(store);
  five = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &text, size);
  six = d2i_PrivateKey(kind, NULL, &text, size);
  if (X509_verify_cert(chain) <= 0) return;
  SSL_free(three);
  SSL_CTX_use_PrivateKey(context, key);
}
`, []string{"8 RSA key_loading at_risk", "10 RSA key_loading at_risk", "4" + tlsOpened, "5" + tlsOpened, "6" + tlsOpened, "7" + keyLoaded, "9" + keyLoaded, "11" + keyLoaded, "12" + keyUsed}},
		"C, GnuTLS": {"a.c", `#include <gnutls/gnutls.h>
void a(void) {
  gnutls_certificate_set_x509_key_file(all, one, two, GNUTLS_X509_FMT_PEM);
  gnutls_certificate_verify_peers2(session, &status);
  gnutls_privkey_import_rsa_raw(key, &m, &e, &d, &p, &q, &u, &e1, &e2);
}
`, []string{"5 RSA key_loading at_risk", "3" + keyLoaded, "4" + keyUsed}},
		"C, the TLS of Windows": {"a.c", `#include <windows.h>
#include <schnlsp.h>
void a(void) {
  one = all->AcquireCredentialsHandle(NULL, UNISP_NAME, SECPKG_CRED_OUTBOUND, NULL, &data, NULL, NULL, &handle, &time);
  two = AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_OUTBOUND, NULL, &data, NULL, NULL, &handle, &time);
  three = all->InitializeSecurityContext(&handle, NULL, name, flags, 0, 0, NULL, 0, &context, &out, &attributes, &time);
  CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob, flags, form, 0, 0, 0, 0, 0, 0, &one);
}
`, []string{"4" + tlsOpened, "6" + tlsOpened, "7" + keyLoaded}},
		"C, a login with NTLM": {"a.c", "#include <windows.h>\n#include <sspi.h>\nvoid a(void) { all->InitializeSecurityContext(&handle, NULL, name, 0, 0, 0, NULL, 0, &context, &out, &a, &time); }\n", nil},
		"C, declarations with STACK_OF": {"a.h", `#include <openssl/pem.h>
OPENSSL_EXPORT STACK_OF(X509_NAME) *SSL_load_client_CA_file(const char *file);
STACK_OF(X509_INFO) *PEM_X509_INFO_read_bio(BIO *bio, STACK_OF(X509_INFO) *list, pem_password_cb *cb, void *u);
`, nil},
		"C, a call after STACK_OF": {"a.c", "#include <openssl/pem.h>\nvoid a(void) {\n  STACK_OF(X509_INFO) *all = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);\n  all = (STACK_OF(X509_INFO) *)PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);\n}\n",
			[]string{"3" + keyLoaded, "4" + keyLoaded}},
		"C, functions of the project": {"a.c", "static int SSL_new(int one) { return one; }\nvoid a(void) { SSL_new(1); X509_verify_cert(one); ssh_connect(two); }\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, want := linesIn(t, one.file, one.text), slices.Clone(one.want)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s\n got %q\nwant %q", one.text, got, want)
			}
		})
	}
}

// Code in a text of C# that starts with $, and keys that are used in a text.
func TestCallsInTextOfCSharp(t *testing.T) {
	const from = "using System.Security.Cryptography;\n"
	checkBound(t, "a.cs", []boundCase{
		{"a hash", from + "var a = $\"{Hex(SHA256.HashData(key))}\";\n", []string{"2 SHA-256 hash unknown"}},
		{"with a form", from + "var a = $\"a {b,10:x2} {SHA384.HashData(key).Length:x2} c\";\nSHA512.HashData(key);\n", []string{"2 SHA-384 hash unknown", "3 SHA-512 hash unknown"}},
		{"a text in the place", from + "var a = $\"{Hex(SHA256.HashData(Get(\"a}\")))}\";\n", []string{"2 SHA-256 hash unknown"}},
		{"a place in a place", from + "var a = $\"{b} {$\"{Hex(SHA256.HashData(key))}\"}\";\n", []string{"2 SHA-256 hash unknown"}},
		{"a path", from + "var a = $@\"C:\\{Hex(SHA256.HashData(key))}\\\";\nvar b = @$\"\"\"{Hex(SHA384.HashData(key))}\"\"\";\n", []string{"2 SHA-256 hash unknown", "3 SHA-384 hash unknown"}},
		{"a raw text", from + "var a = $$\"\"\"\n  {\"a\": \"{{Hex(SHA256.HashData(key))}}\", \"b\": {SHA384.HashData(key)}}\n  \"\"\";\nSHA512.HashData(key);\n", []string{"3 SHA-256 hash unknown", "5 SHA-512 hash unknown"}},
		{"not a place", from + "var a = \"{SHA256.HashData(key)}\";\nvar b = $\"{{SHA256.HashData(key)}}\";\nvar c = @\"{SHA256.HashData(key)}\";\n", nil},
		{"text in the place", from + "var a = $\"{Show(\"SHA256.HashData(key)\")}\";\n", nil},
		{"a text that does not close", from + "var a = $\"{Hex(\nSHA256.HashData(key);\n", []string{"3 SHA-256 hash unknown"}},
		{"a key that is used", from + "var key = RSA.Create(2048);\nvar a = $\"{Hex(key.SignData(data, hash, padding))}\";\n", []string{"2 RSA 2048 key_generation at_risk", "3 RSA 2048 signature at_risk"}},
	})
	checkBound(t, "a.py", []boundCase{
		{"a key that is used", "from cryptography.hazmat.primitives.asymmetric import ed25519\nkey = ed25519.Ed25519PrivateKey.generate()\na = f\"{key.sign(data).hex()}\"\nb = f\"{{key.sign(data)}}\"\n",
			[]string{"2 Ed25519 key_generation at_risk", "3 Ed25519 signature at_risk"}},
	})
}
