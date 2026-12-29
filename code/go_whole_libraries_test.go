// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestGoWholeLibraries(t *testing.T) {
	const x = "golang.org/x/crypto/"
	start := func(imports ...string) string {
		text := "package a\n\nimport ("
		for _, path := range imports {
			text += " " + path + ";"
		}
		return text + ")\n"
	}
	checkBound(t, "input.go", []boundCase{
		{"hashes of the package crypto", start(`"crypto"`, `"crypto/hmac"`) + "func f() {\n\tcrypto.SHA256.New()\n\tcrypto.MD5.New()\n\thmac.New(crypto.SHA512.New, key)\n\thmac.New(crypto.SHA1.New, key)\n\tcrypto.SHA256.Available()\n}\n",
			[]string{"6 MD5 unknown unknown", "8 SHA-1 mac at_risk", "5 SHA-256 hash unknown", "7 HMAC-SHA-512 mac unknown"}},
		{"web servers", start(`"net/http"`, `"net/http/httptest"`, `"github.com/gin-gonic/gin"`, `"github.com/labstack/echo/v4"`) +
			"func f() {\n\thttp.ListenAndServeTLS(a, b, c, h)\n\thttp.ListenAndServe(a, h)\n\ts := &http.Server{Addr: a}\n\ts.ListenAndServeTLS(a, b)\n\ts.ListenAndServe()\n\thttptest.NewTLSServer(h)\n\tr := gin.Default()\n\tr.RunTLS(a, b, c)\n\tr.Run(a)\n\techo.New().StartTLS(a, b, c)\n}\n",
			[]string{"5 TLS key_establishment unknown", "10 TLS key_establishment unknown", "8 TLS key_establishment unknown", "12 TLS key_establishment unknown", "14 TLS key_establishment unknown"}},
		{"TLS", start(`"crypto/tls"`, `"google.golang.org/grpc/credentials"`, `"`+x+`acme/autocert"`) +
			"func f(d *tls.Dialer) {\n\ttls.LoadX509KeyPair(a, b)\n\td.DialContext(ctx, a, b)\n\tcredentials.NewTLS(c)\n\tm := autocert.Manager{Cache: c}\n\tm.TLSConfig()\n\tcredentials.RequestInfoFromContext(ctx)\n}\n",
			[]string{"5 TLS unknown unknown", "5 key_loading unknown", "7 TLS key_establishment unknown", "6 TLS key_establishment unknown", "9 TLS key_establishment unknown"}},
		{"certificates", start(`"crypto/x509"`) + "func f(p *x509.Certificate, q *x509.CertPool) {\n\tc, err := x509.ParseCertificate(der)\n\tc.Verify(options)\n\tp.CheckSignatureFrom(c)\n\tc.VerifyHostname(name)\n\tc.PublicKey.Verify(a)\n\tq.Verify(a)\n}\n",
			[]string{"5 key_loading unknown", "6 signature unknown", "7 signature unknown"}},
		{"HPKE", start(`"crypto/hpke"`) + "func f() {\n\thpke.NewDHKEMPrivateKey(k)\n\thpke.NewMLKEMPrivateKey(k)\n\thpke.NewAEAD(1)\n\thpke.ExportOnly()\n}\n",
			[]string{"5 ECC key_loading at_risk", "6 ML-KEM key_loading unknown", "7 encryption unknown"}},
		{"values with a type of an interface", start(`"crypto"`, `"crypto/cipher"`, `"crypto/ecdh"`) + "func f(s crypto.Signer, a cipher.AEAD, k *ecdh.PrivateKey) {\n\ts.Sign(r, d, o)\n\ta.Seal(nil, n, m, nil)\n\tk.ECDH(p)\n\ts.Public()\n\ta.Overhead()\n}\n",
			[]string{"7 ECC key_establishment at_risk", "5 signature unknown", "6 encryption unknown"}},
		{"SSH", start(`"`+x+`ssh"`, `"`+x+`ssh/agent"`, `"`+x+`ssh/knownhosts"`) +
			"func f() {\n\tssh.NewClient(a, b, c)\n\tssh.ParseDSAPrivateKey(b)\n\tssh.FingerprintSHA256(k)\n\tssh.FingerprintLegacyMD5(k)\n\tagent.NewClient(c)\n\tknownhosts.HashHostname(h)\n\ts, err := ssh.ParsePrivateKey(b)\n\ts.Sign(r, d)\n\tssh.MarshalAuthorizedKey(k)\n}\n",
			[]string{"6 DSA key_loading at_risk", "8 MD5 unknown unknown", "10 SHA-1 mac at_risk", "5 SSH key_establishment unknown", "7 SHA-256 hash unknown", "9 signature unknown", "11 key_loading unknown", "12 signature unknown"}},
		{"the rest of x/crypto", start(`"crypto/aes"`, `"`+x+`xts"`, `"`+x+`ocsp"`, `"`+x+`pkcs12"`, `"`+x+`nacl/auth"`, `"`+x+`nacl/box"`, `"`+x+`openpgp/packet"`) +
			"func f() {\n\txts.NewCipher(aes.NewCipher, k)\n\txts.NewCipher(other, k)\n\tocsp.ParseResponse(b, c)\n\tpkcs12.Decode(b, p)\n\tauth.Sum(m, k)\n\tbox.SealAfterPrecomputation(a, b, c, d)\n\tpacket.NewRSAPrivateKey(t, k)\n\tocsp.CreateRequest(a, b, nil)\n}\n",
			[]string{"11 RSA key_loading at_risk", "5 AES encryption unknown", "6 encryption unknown", "7 signature unknown", "8 key_loading unknown", "9 HMAC-SHA-512 mac unknown", "10 XSalsa20-Poly1305 encryption unknown"}},
		{"tokens", start(`"github.com/golang-jwt/jwt/v5"`, `"github.com/go-jose/go-jose/v4"`, `jwt3 "github.com/lestrrat-go/jwx/v3/jwt"`, `"github.com/lestrrat-go/jwx/v3/jwa"`, `"github.com/lestrrat-go/jwx/v3/jwk"`) +
			"func f() {\n\ttoken := jwt.NewWithClaims(method, claims)\n\ttoken.SignedString(k)\n\tjwt.NewParser().Parse(t, f)\n\to, err := jose.ParseSigned(t, a)\n\to.Verify(k)\n\tjwt3.Sign(t, jwt3.WithKey(jwa.RS256(), k))\n\tjwk.Import(k)\n\tjwk.NewSet()\n\to.FullSerialize()\n}\n",
			[]string{"10 RSA signature at_risk", "7 signature unknown", "8 signature unknown", "11 key_loading unknown", "6 signature unknown", "9 signature unknown"}},
		{"a list of methods", start(`"github.com/go-jose/go-jose/v4"`) +
			"func f() {\n\tall := []jose.SignatureAlgorithm{jose.RS256}\n\tjose.ParseSigned(t, all)\n\tjose.ParseSigned(t, []jose.SignatureAlgorithm{jose.ES256})\n\tjose.ParseSigned(t, other)\n}\n",
			[]string{"5 RSA signature at_risk", "7 ECC P-256 signature at_risk", "8 signature unknown"}},
		{"a list for each method", start(`"github.com/go-jose/go-jose/v4"`, `"github.com/go-jose/go-jose/v4/jwt"`) +
			"func f() {\n\tkeys := []jose.KeyAlgorithm{jose.RSA_OAEP}\n\ttexts := []jose.ContentEncryption{jose.A128GCM}\n\tjose.ParseEncrypted(t, keys, texts)\n\tjose.ParseEncrypted(t, other, texts)\n\tjose.ParseEncrypted(t, keys, other)\n" +
			"\tjwt.ParseSignedAndEncrypted(t, keys, texts, []jose.SignatureAlgorithm{jose.ES256})\n\tjwt.ParseSignedAndEncrypted(t, other, texts, []jose.SignatureAlgorithm{jose.ES256})\n}\n",
			[]string{"5 RSA unknown at_risk", "10 ECC P-256 signature at_risk", "11 ECC P-256 signature at_risk", "8 encryption unknown", "9 encryption unknown", "11 encryption unknown"}},
		{"two versions of OpenPGP", start(`"github.com/ProtonMail/go-crypto/openpgp"`, `"github.com/ProtonMail/go-crypto/openpgp/v2"`) +
			"func f() {\n\tv2.NewEntity(a, b, c, nil)\n\topenpgp.ReadArmoredKeyRing(r)\n\tv3.NewEntity(a, b, c, nil)\n}\n",
			[]string{"5 key_generation unknown", "6 key_loading unknown"}},
		{"Tink", start(`"github.com/tink-crypto/tink-go/v2/aead"`, `"github.com/tink-crypto/tink-go/v2/keyset"`, `"github.com/tink-crypto/tink-go/v2/signature"`, `"github.com/tink-crypto/tink-go/v2/hybrid"`) +
			"func f() {\n\tkeyset.NewHandle(signature.ECDSAP256KeyTemplate())\n\tkeyset.NewHandle(signature.RSA_SSA_PSS_4096_SHA512_64_F4_Key_Template())\n\tkeyset.NewHandle(aead.AES256GCMKeyTemplate())\n\thybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM_Key_Template()\n\taead.New(h)\n\tkeyset.NewManager()\n}\n",
			[]string{"5 ECC P-256 key_generation at_risk", "6 RSA 4096 key_generation at_risk", "8 X25519 key_generation at_risk", "7 AES 256 encryption unknown", "9 encryption unknown"}},
		{"kinds of keys without a call", start(`"github.com/caddyserver/certmagic"`, `"github.com/go-acme/lego/v4/certcrypto"`, `"github.com/miekg/pkcs11"`, `"github.com/flynn/noise"`) +
			"func f() {\n\tcertmagic.Default.KeyType = certmagic.RSA4096\n\tcertcrypto.GeneratePrivateKey(certcrypto.EC256)\n\tpkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)\n\tnoise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)\n\tif kind == certcrypto.RSA2048 {\n\t}\n}\n",
			[]string{"5 RSA 4096 key_generation at_risk", "6 ECC P-256 key_generation at_risk", "7 ECC signature at_risk", "8 X25519 key_establishment at_risk"}},
		{"the size of an RSA key", start(`"github.com/spacemonkeygo/openssl"`, `"github.com/libp2p/go-libp2p/core/crypto"`, `"crypto/rsa"`) +
			"func f() {\n\topenssl.GenerateRSAKeyWithExponent(2048, 65537)\n\tcrypto.GenerateRSAKeyPair(1024, r)\n\topenssl.GenerateRSAKey(4096)\n\trsa.GenerateMultiPrimeKey(r, 3, 3072)\n}\n",
			[]string{"5 RSA 2048 key_generation at_risk", "6 RSA 1024 key_generation at_risk", "7 RSA 4096 key_generation at_risk", "8 RSA 3072 key_generation at_risk"}},
		{"names for a log", start(`"github.com/miekg/pkcs11"`, `"github.com/go-acme/lego/v4/certcrypto"`) +
			"var names = map[uint]string{pkcs11.CKM_ECDSA: \"a\", pkcs11.CKM_RSA_PKCS: \"b\"}\n\nfunc f() {\n\tnames[pkcs11.CKM_ECDSA_SHA256] = \"c\"\n\tkinds := map[string]certcrypto.KeyType{\"a\": certcrypto.RSA2048}\n}\n",
			[]string{"8 RSA 2048 key_generation at_risk"}},
		{"keys of one kind", start(`"github.com/nats-io/nkeys"`, `"filippo.io/age/agessh"`, `"github.com/btcsuite/btcd/btcec"`, `"github.com/libp2p/go-libp2p/core/crypto"`, `"k8s.io/client-go/util/cert"`, `"github.com/tjfoc/gmsm/sm2"`) +
			"func f() {\n\tk, err := nkeys.CreateUser()\n\tk.Seed()\n\tagessh.NewRSAIdentity(k)\n\tbtcec.NewPrivateKey(btcec.S256())\n\tcrypto.GenerateSecp256k1Key(r)\n\tcrypto.UnmarshalPrivateKey(b)\n\tcert.GenerateSelfSignedCertKey(h, nil, nil)\n\tsm2.GenerateKey(r)\n}\n",
			[]string{"5 Ed25519 key_generation at_risk", "7 RSA key_loading at_risk", "8 ECC secp256k1 key_generation at_risk", "9 ECC secp256k1 key_generation at_risk", "11 RSA 2048 key_generation at_risk", "12 ECC SM2 key_generation at_risk", "10 key_loading unknown"}},
		{"passkeys", start(`"github.com/go-webauthn/webauthn/webauthn"`) + "func f() {\n\tw, err := webauthn.New(c)\n\tw.FinishLogin(u, s, r)\n\tw.BeginLogin(u)\n}\n",
			[]string{"5 signature unknown", "6 signature unknown"}},

		{"the same names in other modules", start(`"example.com/own/http"`, `"example.com/own/credentials"`, `"example.com/own/keyset"`, `"example.com/crypto"`, `"example.com/own/cert"`) +
			"func f() {\n\thttp.ListenAndServeTLS(a, b, c, h)\n\tcredentials.NewTLS(c)\n\tkeyset.NewHandle(t)\n\tcrypto.SHA256.New()\n\tcert.GenerateSelfSignedCertKey(h, nil, nil)\n}\n", nil},
		{"own types with these methods", start(`"net/http"`, `"crypto/x509"`) + "type server struct{}\n\nfunc f(s *server, c Certificate) {\n\ts.ListenAndServeTLS(a, b)\n\tc.Verify(options)\n\tx := x509.NewCertPool()\n\tx.Verify(options)\n}\n", nil},
	})
}
