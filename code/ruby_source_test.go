// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestRubyKeys(t *testing.T) {
	checkBound(t, "input.rb", []boundCase{
		{"new keys", "a = OpenSSL::PKey::RSA.new(2048)\nb = OpenSSL::PKey::RSA.generate 4096\nc = OpenSSL::PKey::EC.generate('secp384r1')\nd = OpenSSL::PKey::DSA.new(1024)\ne = OpenSSL::PKey::DH.new(2048)\nf = ::OpenSSL::PKey::RSA.new 3_072, 65537\n",
			[]string{"1 RSA 2048 key_generation at_risk", "2 RSA 4096 key_generation at_risk", "3 ECC P-384 key_generation at_risk", "4 DSA 1024 key_generation at_risk", "5 DH 2048 key_establishment at_risk", "6 RSA 3072 key_generation at_risk"}},
		{"keys that are read", "a = OpenSSL::PKey::RSA.new(File.read('key.pem'), 'pass')\nb = OpenSSL::PKey::EC.new(pem)\nc = OpenSSL::PKey.read(ENV.fetch('KEY'))\nd = OpenSSL::PKey::RSA.new <<~PEM\n  -----BEGIN PUBLIC KEY-----\nPEM\ne = OpenSSL::PKey::RSA.new\n",
			[]string{"1 RSA key_loading at_risk", "2 ECC key_loading at_risk", "3 key_loading unknown", "4 RSA key_loading at_risk"}},
		{"a size with a name", "SIZE = 3072\ndef make(bits) = OpenSSL::PKey::RSA.new(bits)\na = OpenSSL::PKey::RSA.new(SIZE)\nb = OpenSSL::PKey::RSA.new(Settings::KEY_SIZE)\n",
			[]string{"2 RSA key_generation at_risk", "3 RSA 3072 key_generation at_risk", "4 RSA key_generation at_risk"}},
		{"a curve first", "group = OpenSSL::PKey::EC::Group.new('prime256v1')\nkey = OpenSSL::PKey::EC.new(group)\nkey.generate_key\nkey.dsa_sign_asn1(digest)\nother = OpenSSL::PKey::EC.new 'secp256k1'\nother.generate_key!\n",
			[]string{"2 ECC P-256 unknown at_risk", "3 ECC P-256 key_generation at_risk", "4 ECC P-256 signature at_risk", "5 ECC secp256k1 unknown at_risk", "6 ECC secp256k1 key_generation at_risk"}},
		{"what a key does", "key = OpenSSL::PKey::RSA.new(2048)\nkey.sign(OpenSSL::Digest.new('SHA256'), data)\nkey.sign_pss('SHA256', data, salt_length: :digest, mgf1_hash: 'SHA256')\nkey.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)\nkey.public_key.verify('SHA256', signature, data)\nkey.to_pem\n",
			[]string{"1 RSA 2048 key_generation at_risk", "2 RSA 2048 signature at_risk", "3 RSA 2048 signature at_risk", "4 RSA 2048 unknown at_risk", "5 RSA 2048 signature at_risk", "2 SHA-256 hash unknown"}},
		{"in one chain", "s = OpenSSL::PKey::RSA.new(File.read(path)).sign(OpenSSL::Digest::SHA256.new, data)\nOpenSSL::PKey::EC.generate('prime256v1').dh_compute_key(other)\n",
			[]string{"1 RSA key_loading at_risk", "1 RSA signature at_risk", "2 ECC P-256 key_generation at_risk", "2 ECC P-256 key_establishment at_risk", "1 SHA-256 hash unknown"}},
		{"a key of unknown kind", "key = OpenSSL::PKey.read(pem)\nkey.sign('SHA256', data)\nkey.derive(peer)\ndef go(key) = key.sign(OpenSSL::Digest::SHA256.new, data)\ndef check(key) = key.verify('SHA256', signature, data)\n",
			[]string{"1 key_loading unknown", "2 signature unknown", "3 key_establishment unknown", "4 signature unknown", "5 signature unknown", "4 SHA-256 hash unknown"}},
		{"kinds by name", "a = OpenSSL::PKey.generate_key('ED25519')\na.sign(nil, data)\nb = OpenSSL::PKey.generate_key('X25519')\nb.derive(peer)\nc = OpenSSL::PKey.generate_key('RSA', rsa_keygen_bits: 3072)\nd = OpenSSL::PKey.generate_key('EC', 'ec_paramgen_curve' => 'P-521')\ne = OpenSSL::PKey.generate_key('ML-DSA-65')\nf = OpenSSL::PKey.generate_key(kind)\ng = OpenSSL::PKey.new_raw_private_key('ED25519', bytes)\n",
			[]string{"1 Ed25519 key_generation at_risk", "2 Ed25519 signature at_risk", "3 X25519 key_generation at_risk", "4 X25519 key_establishment at_risk", "5 RSA 3072 key_generation at_risk", "6 ECC P-521 key_generation at_risk", "7 ML-DSA 65 key_generation unknown", "8 key_generation unknown", "9 Ed25519 key_loading at_risk"}},
		{"certificates", "cert = OpenSSL::X509::Certificate.new(File.read('a.pem'))\ncert.public_key.verify('SHA256', s, d)\nmine = OpenSSL::X509::Certificate.new\nmine.sign(OpenSSL::PKey::RSA.new(2048), 'SHA256')\nbundle = OpenSSL::PKCS12.new(data, pass)\nother.sign(key, OpenSSL::Digest.new('SHA256'))\n",
			[]string{"2 signature unknown", "4 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk", "1 key_loading unknown", "5 key_loading unknown", "6 SHA-256 hash unknown", "6 signature unknown"}},
		{"other gems", "Ed25519::SigningKey.generate.sign(message)\nEd25519::VerifyKey.new(bytes).verify(s, m)\nX25519::Scalar.generate.diffie_hellman(other)\nk = RbNaCl::PrivateKey.generate\nRbNaCl::Box.new(k.public_key, k)\nRbNaCl::SigningKey.new(seed).sign(m)\nSSHKey.generate(type: 'RSA', bits: 4096)\nECDSA.sign(ECDSA::Group::Secp256k1, k, d, n)\n",
			[]string{"1 Ed25519 key_generation at_risk", "1 Ed25519 signature at_risk", "2 Ed25519 key_loading at_risk", "2 Ed25519 signature at_risk", "3 X25519 key_generation at_risk", "3 X25519 key_establishment at_risk", "4 X25519 key_generation at_risk", "5 X25519 key_establishment at_risk", "6 Ed25519 key_loading at_risk", "6 Ed25519 signature at_risk", "7 RSA 4096 key_generation at_risk", "8 ECC secp256k1 signature at_risk"}},
	})
}

func TestRubyTokens(t *testing.T) {
	checkBound(t, "input.rb", []boundCase{
		{"jwt", "ALGORITHM = 'ES256'.freeze\nJWT.encode(payload, key, 'RS256')\nJWT.encode payload, key, ALGORITHM, { kid: 'a' }\nJWT.encode(payload, secret)\nJWT.encode(payload, nil, 'none')\nJWT.encode(payload, key, method)\nJWT.decode(token, key, true, algorithm: 'RS512')\nJWT.decode(token, key, true, { algorithms: %w[ES384 PS256] })\nJWT.decode(token, nil, false)\nJWT.decode(token, key, true, options)\nJWT.decode(token, secret, true)\n",
			[]string{"2 RSA signature at_risk", "3 ECC P-256 signature at_risk", "7 RSA signature at_risk", "8 ECC P-384 signature at_risk", "8 RSA signature at_risk", "4 HMAC-SHA-256 mac unknown", "6 signature unknown", "10 signature unknown", "11 HMAC-SHA-256 mac unknown"}},
		{"jwt with objects", "token = JWT::Token.new(payload: payload)\ntoken.sign!(algorithm: 'RS256', key: key)\nencoded = JWT::EncodedToken.new(text)\nencoded.verify_signature!(algorithm: 'EdDSA', key: key)\nencoded.verify!(signature: { algorithm: 'ES256', key: key })\nJWT::JWK.new(key)\n",
			[]string{"2 RSA signature at_risk", "4 ECC signature at_risk", "5 ECC P-256 signature at_risk", "6 key_loading unknown"}},
		{"json-jwt", "jws = JSON::JWT.new(claims).sign(key, :RS256)\njwe = jws.encrypt(other, :'RSA-OAEP', :A256GCM)\nJSON::JWT.decode(text, key)\nJSON::JWT.decode(text, :skip_verification)\nJSON::JWT.new(claims).sign('secret')\n",
			[]string{"1 RSA signature at_risk", "2 RSA unknown at_risk", "2 AES 256 encryption unknown", "3 signature unknown", "5 HMAC-SHA-256 mac unknown"}},
		{"jwe", "JWE.encrypt(text, key)\nJWE.encrypt(text, key, alg: 'A128KW', enc: 'A256GCM')\nJWE.decrypt(text, key)\n",
			[]string{"1 RSA unknown at_risk", "1 AES 128 encryption unknown", "2 AES 128 key_wrap unknown", "2 AES 256 encryption unknown", "3 unknown unknown"}},
		{"the project's own class", "module Shop\n  class JWT\n    def self.encode(a, b, c) = ::JWT.encode(a, b, 'RS256')\n  end\nend\nJWT.encode(a, b, 'RS256')\n",
			[]string{"3 RSA signature at_risk", "6 RSA signature unknown"}},
	})
	names := ""
	for _, item := range scanOne(t, "input.rb", "config.algorithm = 'RS256'\nallowed = [:ES384, 'none']\nputs 'use RS256 here'\n", Defaults()).Observations {
		names += fmt.Sprintln(item.Line, item.Kind, item.Algorithm, item.Parameter)
	}
	if want := "1 NAMED RSA \n2 NAMED ECC P-384\n"; names != want {
		t.Errorf("only named: got %q, want %q", names, want)
	}
}

func TestRubyHashesAndCiphers(t *testing.T) {
	checkBound(t, "input.rb", []boundCase{
		{"hashes", "Digest::MD5.hexdigest(x)\nDigest::SHA1.new.update(x).hexdigest\nDigest::SHA256.file(path)\nDigest::SHA2.new(512)\nOpenSSL::Digest.new('sha384')\nOpenSSL::Digest::SHA1.digest(x)\nOpenSSL::Digest.hexdigest(name, x)\nOpenSSL::Digest('SHA512')\n",
			[]string{"1 MD5 unknown unknown", "2 SHA-1 unknown unknown", "6 SHA-1 unknown unknown", "3 SHA-256 hash unknown", "4 SHA-512 hash unknown", "5 SHA-384 hash unknown", "7 hash unknown", "8 SHA-512 hash unknown"}},
		{"message codes", "OpenSSL::HMAC.hexdigest('sha1', key, x)\nOpenSSL::HMAC.digest(OpenSSL::Digest.new('SHA256'), key, x)\nOpenSSL::HMAC.new(key, OpenSSL::Digest::MD5.new)\nOpenSSL::HMAC.hexdigest(kind, key, x)\nd = OpenSSL::Digest.new('sha512')\nOpenSSL::HMAC.hexdigest(d, key, x)\n",
			[]string{"1 SHA-1 mac at_risk", "3 MD5 mac at_risk", "2 HMAC-SHA-256 mac unknown", "4 HMAC mac unknown", "5 SHA-512 hash unknown", "6 HMAC-SHA-512 mac unknown"}},
		{"ciphers", "OpenSSL::Cipher.new('aes-256-gcm').encrypt\nOpenSSL::Cipher.new 'DES-EDE3-CBC'\nOpenSSL::Cipher::AES.new(128, :CBC)\nOpenSSL::Cipher::AES256.new(:CTR)\nOpenSSL::Cipher.new(\"aes-#{bits}-cbc\")\nOpenSSL::Cipher.new('chacha20-poly1305')\nOpenSSL::Cipher::Cipher.new('rc4')\n",
			[]string{"2 3DES unknown unknown", "7 RC4 unknown unknown", "1 AES 256 encryption unknown", "3 AES 128 encryption unknown", "4 AES 256 encryption unknown", "5 encryption unknown", "6 ChaCha20-Poly1305 encryption unknown"}},
		{"keys from passwords", "OpenSSL::KDF.pbkdf2_hmac(p, salt: s, iterations: 1000, length: 32, hash: 'SHA256')\nOpenSSL::PKCS5.pbkdf2_hmac_sha1(p, s, 1000, 32)\nOpenSSL::PKCS5.pbkdf2_hmac(p, s, 1000, 32, OpenSSL::Digest.new('SHA1'))\nOpenSSL::KDF.scrypt(p, salt: s, N: 1, r: 8, p: 1, length: 32)\nBCrypt::Password.create(p)\nSCrypt::Password.create(p)\nArgon2::Password.new(t_cost: 2).create(p)\n",
			[]string{"2 SHA-1 key_derivation at_risk", "3 SHA-1 key_derivation at_risk", "1 PBKDF2 key_derivation unknown", "4 scrypt key_derivation unknown", "5 bcrypt key_derivation unknown", "6 scrypt key_derivation unknown", "7 Argon2 key_derivation unknown"}},
		{"Rails", "class User < ApplicationRecord\n  has_secure_password\n  encrypts :phone\nend\nActiveSupport::MessageEncryptor.new(key, cipher: 'aes-128-gcm')\nActiveSupport::MessageVerifier.new(key, digest: 'SHA1')\nActiveSupport::MessageVerifier.new(key)\nActiveSupport::KeyGenerator.new(key, hash_digest_class: OpenSSL::Digest::SHA1)\nconfig.active_support.hash_digest_class = OpenSSL::Digest::SHA256\n",
			[]string{"6 SHA-1 mac at_risk", "7 SHA-1 mac at_risk", "8 SHA-1 key_derivation at_risk", "2 bcrypt key_derivation unknown", "3 AES 256 encryption unknown", "5 AES 128 encryption unknown", "9 SHA-256 hash unknown"}},
		{"libsodium", "RbNaCl::SecretBox.new(key).encrypt(n, m)\nRbNaCl::Hash.sha256(m)\nRbNaCl::PasswordHash.argon2_str(p)\nRbNaCl::AEAD::XChaCha20Poly1305IETF.new(key)\nRbNaCl::HMAC::SHA256.auth(key, m)\n",
			[]string{"1 XSalsa20-Poly1305 encryption unknown", "2 SHA-256 hash unknown", "3 Argon2 key_derivation unknown", "4 XChaCha20-Poly1305 encryption unknown", "5 HMAC-SHA-256 mac unknown"}},
	})
}

func TestRubyTLSSettings(t *testing.T) {
	got := func(source string) (list []string) {
		for _, item := range scanOne(t, "input.rb", source, Defaults()).Observations {
			if item.Purpose == "protocol_configuration" || item.Purpose == "key_establishment" {
				list = append(list, fmt.Sprintf("%d %s %s %s", item.Line, strings.TrimSpace(item.Algorithm+" "+item.ProtocolVersion), item.Kind, item.Result))
			}
		}
		return list
	}
	for _, tc := range []boundCase{
		{"a context", "ctx = OpenSSL::SSL::SSLContext.new\nctx.min_version = OpenSSL::SSL::TLS1_VERSION\nctx.max_version = OpenSSL::SSL::TLS1_2_VERSION\nctx.ecdh_curves = 'X25519MLKEM768:P-256'\n",
			[]string{"2 legacy TLS 1.0 CONFIGURED at_risk", "3 TLS 1.2 CONFIGURED at_risk", "4 X25519MLKEM768 CONFIGURED unknown", "4 ECC NAMED unknown", "1 TLS INVENTORY unknown"}},
		{"a server", "OpenSSL::SSL::SSLServer.new(TCPServer.new(8443), context)\n", []string{"1 TLS INVENTORY unknown"}},
		{"the version of a context", "OpenSSL::SSL::SSLContext.new(:TLSv1_2)\nOpenSSL::SSL::SSLContext.new(:SSLv23)\n", []string{"1 TLS 1.2 CONFIGURED at_risk", "1 TLS INVENTORY unknown", "2 TLS INVENTORY unknown"}},
		{"net/http", "http = Net::HTTP.new(host, 443)\nhttp.use_ssl = true\nhttp.ssl_version = :TLSv1_1\nother.use_ssl = false\nNet::HTTP.start(host, 443, use_ssl: true, min_version: :TLS1_2) { |h| h.get('/') }\n",
			[]string{"3 legacy TLS 1.1 CONFIGURED at_risk", "5 TLS 1.2 INVENTORY unknown", "2 TLS INVENTORY unknown", "5 TLS INVENTORY unknown"}},
		{"options", "ctx.options |= OpenSSL::SSL::OP_NO_SSLv3 | OpenSSL::SSL::OP_NO_TLSv1_3\nctx.options &= ~OpenSSL::SSL::OP_NO_TLSv1_3\n", []string{"1 TLS 1.2 CONFIGURED at_risk"}},
		{"other clients", "Faraday.new(url, ssl: { version: :TLSv1_2 })\nclass Api\n  include HTTParty\n  ssl_version :TLSv1\nend\nRestClient::Request.execute(url: url, ssl_version: 'TLSv1_2')\n",
			[]string{"1 TLS 1.2 CONFIGURED at_risk", "4 legacy TLS 1.0 CONFIGURED at_risk", "6 TLS 1.2 CONFIGURED at_risk"}},
		{"a value set by its key", "options = {}\noptions[:ssl_version] = :TLSv1_1\n", []string{"2 legacy TLS 1.1 CONFIGURED at_risk"}},
		{"nothing about TLS", "min_version = '1.2'\napp.min_version = '2.0'\nitem.options = [:a]\nx.groups = %w[admins users]\n", nil},
		{"ssh", "Net::SSH.start(host, user, keys: [path])\nNet::SFTP.start(host, user) { |s| s.upload!(a, b) }\n", []string{"1 SSH INVENTORY unknown", "2 SSH INVENTORY unknown"}},
	} {
		if list := got(tc.source); fmt.Sprint(list) != fmt.Sprint(tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, list, tc.want)
		}
	}
}

// A name can get its value in many ways, and each of them can also leave it
// open.
func TestWhatARubyFileKnows(t *testing.T) {
	const made = "key = OpenSSL::PKey::RSA.new(2048)\n"
	checkBound(t, "input.rb", []boundCase{
		{"a variable of the object", "class A\n  def initialize\n    @key = OpenSSL::PKey::EC.generate('prime256v1')\n  end\n\n  def sign(d) = @key.dsa_sign_asn1(d)\nend\n", []string{"3 ECC P-256 key_generation at_risk", "6 ECC P-256 signature at_risk"}},
		{"a method that gives it", "class A\n  def go(d)\n    key.sign('SHA256', d)\n  end\n\n  private\n\n  def key\n    @key ||= OpenSSL::PKey::RSA.new(File.read(path))\n  end\nend\n", []string{"3 RSA signature at_risk", "9 RSA key_loading at_risk"}},
		{"a constant of the class", "module A\n  class B\n    KIND = 'RS256'\n    def go = JWT.encode(p, k, KIND)\n  end\nend\nJWT.encode(p, k, A::B::KIND)\nJWT.encode(p, k, KIND)\n", []string{"4 RSA signature at_risk", "7 RSA signature at_risk", "8 signature unknown"}},
		{"another value in a part that may not run", made + "key = OpenSSL::PKey.read(pem) if pem\nkey.sign('SHA256', d)\n", []string{"1 RSA 2048 key_generation at_risk", "2 key_loading unknown", "3 signature unknown", "3 RSA 2048 signature at_risk"}},
		{"another value in one of two parts", made + "if pem\n  key = OpenSSL::PKey::EC.new(pem)\n  key.sign('SHA256', d)\nelse\n  key.sign('SHA256', d)\nend\n", []string{"1 RSA 2048 key_generation at_risk", "3 ECC key_loading at_risk", "4 ECC signature at_risk", "6 RSA 2048 signature at_risk"}},
		{"not in another method", made + "def go(d)\n  key.sign('SHA256', d)\nend\n", []string{"1 RSA 2048 key_generation at_risk", "3 signature unknown"}},
		{"in a block", made + "3.times do |i|\n  key.sign('SHA256', i)\nend\n[pem].each { |key| key.sign('SHA256', d) }\n", []string{"1 RSA 2048 key_generation at_risk", "3 RSA 2048 signature at_risk", "5 signature unknown"}},
		{"in tap", "OpenSSL::PKey::RSA.new(2048).tap { |k| k.sign('SHA256', d) }\n", []string{"1 RSA 2048 key_generation at_risk", "1 RSA 2048 signature at_risk"}},
		{"by its key", "keys = { main: OpenSSL::PKey::RSA.new(2048), other: nil }\nkeys[:main].sign('SHA256', d)\nkeys.fetch(:main).sign('SHA256', d)\nkeys[name].sign('SHA256', d)\n", []string{"1 RSA 2048 key_generation at_risk", "2 RSA 2048 signature at_risk", "3 RSA 2048 signature at_risk", "4 RSA 2048 signature at_risk"}},
		{"two values at once", "a, b = OpenSSL::PKey::RSA.new(2048), 1\na.sign('SHA256', d)\n", []string{"1 RSA 2048 key_generation at_risk", "2 RSA 2048 signature at_risk"}},
		{"code in a text", "puts \"a #{Digest::MD5.hexdigest(\"b #{Digest::SHA1.hexdigest(c)}\")} d\"\nx = <<~SQL\n  a #{Digest::MD5.hexdigest(y)}\n  Digest::SHA1.new\nSQL\n", []string{"1 SHA-1 unknown unknown", "1 MD5 unknown unknown", "3 MD5 unknown unknown"}},
		{"names without the first part", "include OpenSSL\nPKey::RSA.new(2048)\nCipher.new('aes-128-cbc')\n", []string{"2 RSA 2048 key_generation at_risk", "3 AES 128 encryption unknown"}},
		{"over lines", "OpenSSL::PKey::RSA\n  .new(2048) # new\n  # a comment\n  .sign(\n    'SHA256',\n    data\n  )\n", []string{"1 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk"}},
	})
}

func TestWhatIsNoCallInRuby(t *testing.T) {
	checkBound(t, "input.rb", []boundCase{
		{"comments and texts", "# Digest::MD5.new\n=begin\nDigest::MD5.new\n=end\na = 'Digest::MD5.new'\nb = %q(Digest::MD5.new #{Digest::MD5.new})\nc = <<~'END'\n  #{Digest::MD5.new}\nEND\nd = /Digest::MD5.new/\n:\"Digest::MD5\"\n__END__\nDigest::MD5.new\n", nil},
		{"names only", "require 'openssl'\nrescue_from OpenSSL::PKey::RSAError\nx.is_a?(OpenSSL::PKey::RSA)\nclass A < OpenSSL::PKey::RSA; end\ncase k\nwhen OpenSSL::PKey::EC then 1\nend\nOpenSSL::VERSION\n", nil},
		{"other classes", "Company::OpenSSL::PKey::RSA.new(2048)\nMy::Digest::MD5.hexdigest(x)\nRSA.new(2048)\nCipher.new('aes-128-cbc')\n", nil},
		{"methods with such names", "totp.verify(token, at: now)\nclient.verify.v2.services('a')\nnumber.sign\napp.encrypts?\nencrypts 'x'\n", nil},
	})
}

func TestOddRubySources(t *testing.T) {
	for _, source := range []string{
		"", "\"", "'", "`", "/", "%", "%w", "%w[", "%w[a", "%q(", "%=", "?", "?\\", "?a", ":", ":\"", ":'", "::", "#", "#{", "\"#{", "\"#{\"#{", "\"#{}", "<<", "<<~", "<<~A", "<<~A\n", "<<~A\nA", "<<~'A", "<<~A.a(<<~B)\n#{\nA\nB",
		"=begin", "=begin\n=end", "__END__", "def", "def a", "def a(", "def a =", "def self.", "def ==(o)", "def a=(b)", "class", "class <<", "class A <", "class ::", "module", "end", "end end", ")", "]", "}", "(", "[", "{", "{ |", "do", "do |a", "-> (", "->", "a.", "a&.", "a::", "a.()", "a[", "a[1", "a[1] =", "a =", "a ||=", "a, b =", "*", "**", "&", "!", "not", "return", "alias", "undef a", "BEGIN {", "if", "if a then", "while a do", "for a in b do", "case", "case a when", "begin", "begin rescue", "a ? b : c", "a ? :b : :c",
		"OpenSSL", "OpenSSL::", "OpenSSL::PKey::RSA", "OpenSSL::PKey::RSA.new", "OpenSSL::PKey::RSA.new(", "OpenSSL::PKey::RSA.new(,)", "OpenSSL::PKey::RSA.new 1,", "OpenSSL::Cipher::AES.new(,)", "JWT.encode(", "JWT.decode a, b, true, {", "JWT.encode(*a, **b, &c)", "a.min_version =", "x(ssl: {", "a \"\":", "a(\"\":)", "{\"\":}", "@", "@@", "$", "$!", "$-", "\\", "\\\n", "\xff\xfe", "\xef\xbb\xbfa",
	} {
		for _, start := range []string{"", "Digest\n", "a = OpenSSL::PKey::RSA.new(1); "} {
			if _, _, gap := rubySource(context.Background())([]byte(start+source), 10); gap != "" {
				t.Errorf("%q: %s", start+source, gap)
			}
		}
	}
}

func TestRubyLimits(t *testing.T) {
	ten := strings.Repeat("Digest::MD5.new\n", 11)
	found, overflow, gap := rubySource(context.Background())([]byte(ten), 10)
	if len(found) != 10 || !overflow || gap != "" {
		t.Errorf("%d findings, %v, %q", len(found), overflow, gap)
	}
	// Deep parts are read as well.
	deep := strings.Repeat("a(", 3000) + "Digest::MD5.new" + strings.Repeat(")", 3000)
	if found, _, _ := rubySource(context.Background())([]byte(deep), 10); len(found) != 1 {
		t.Errorf("%d findings in a deep part", len(found))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, gap := rubySource(ctx)([]byte(ten), 10); gap != sourceDeadlineGap {
		t.Errorf("gap %q", gap)
	}
}

func TestRubyTakesNoLongTime(t *testing.T) {
	for _, piece := range []string{
		"\"", "'", "`", "/", "/a ", "%w[", "%q(", "\"#{", "#{", "<<~A\n", "<<~A ", "x <<~A\nA\n", "=begin\n", "?", ":", "::A", ".a", "(", "[", "{", "a(", "a.b(", "if ", "do ", "do |a| ", "def ", "def a ", "class A ", "end ", "a, ", "a = ", "a.b = ", "a ||= ", "| ", "a | ", "! ", "-> ", "{ |", "a: ", "a ? b : ", "return ", "\\\n", "@", "$", "case ", "else ", "a[", "a[1] = ", "a \"b\" ", "'a' 'b' ", "x = {a: 1, ", "a\n.b\n", "*", "include A\n", "OpenSSL::", "Digest::MD5.new\n", "h[:a] = 1\n", "h = {}\nh[:a] = 1\n", "a = b\n", "b { ", "%w[a b c] ", "\"\\", "begin; ", "x rescue ", "x if ", "<<~'", "<<~\"a\n", "h = h.merge(a: 1)\n", "h = [h, h]\n", "a.tap { |a| ", "class << self\n", "def a; a; end\n", "def a = a\n", "\" ' ` / ", "' \"\n", "%(\n", "%i(a", "#", "# a\n", "\r", "\x00", "é",
		"b { |c=(", "b { |c=begin\na\n", "for a in b; ", "while a, b = ", "a = b { ", "a = 1; while b; a = 2; ", "begin; a = 1; retry; ", "begin; a = 1; end while b\n", "begin\na = 1\nrescue\n",
		"a => {b:, c:}\n", "a(*b, ", "{a: 1}.tap { |o| o[:a] = 2; ", "h = {a: 1}\nb = h; b[:a] = 2\n", "h[:a][:b] = 1\n", "A = Class.new do; ", "a ** ", "a + 1 * 2 | ", "alias a b\n", "yield self\n", "a ? ",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
		if _, _, gap := rubySource(ctx)([]byte("Digest\n"+strings.Repeat(piece, (1<<17)/len(piece))), 1000); gap != "" {
			t.Errorf("%q takes too long", piece)
		}
		cancel()
	}
}

func TestRubyComments(t *testing.T) {
	source := []byte("a = '# no' # one\n=begin\ntwo\n=end\nb = \"#{c # three\n}\" # four\n")
	spans, done := commentSpans(context.Background(), source, "ruby", nil)
	var got []string
	for _, span := range spans {
		got = append(got, string(source[span[0]:span[1]]))
	}
	if want := "# one|=begin\ntwo\n=end|# three|# four"; !done || strings.Join(got, "|") != want {
		t.Errorf("%q", got)
	}
}

// Some files of Ruby code have a name and no ending.
func TestRubyFilesWithoutEnding(t *testing.T) {
	const line = "Digest::MD5.hexdigest(a) # it is old\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanFiles(t, map[string]string{
		"Rakefile": line, "deploy/Capfile": line, "fastlane/Fastfile": line, "a.ru": line,
		"Makefile": line, "Rakefile.txt": line, "Rakefile.bak": line,
	}, options)
	var got []string
	for _, item := range run.Observations {
		got = append(got, fmt.Sprint(item.Locator, ":", item.Line, " ", item.Algorithm))
	}
	slices.Sort(got)
	if want := []string{"Rakefile:1 MD5", "a.ru:1 MD5", "deploy/Capfile:1 MD5", "fastlane/Fastfile:1 MD5"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func FuzzRuby(f *testing.F) {
	for _, seed := range []string{
		"class A\n  KEY = OpenSSL::PKey::RSA.new(2048)\n  def a(b) = JWT.encode(b, KEY, 'RS256')\nend\n",
		"x = <<~A + %w[a b].join(\"#{c ? /d/ : ?e}\")\n text #{Digest::MD5.new}\nA\n",
		"if a then b else c end while d do e end\nf { |g, h = 1, *i, j: 2| g.sign('SHA256', i) }\n",
		"ctx.options |= A::B | C\nh = { 'a': 1, b: 2, :c => 3, d: }\nh[:ssl_version] = :TLSv1_1\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		found, _, _ := rubySource(context.Background())([]byte("Digest\n"+source), 50)
		lines := 2 + strings.Count(source, "\n") + strings.Count(source, "\r")
		for _, item := range found {
			if item.Line < 1 || item.Line > lines || item.Kind == "" || item.Result == "" {
				t.Fatalf("%+v", item)
			}
			if item.Result == engine.AtRisk && item.Algorithm == "" {
				t.Fatalf("no name: %+v", item)
			}
		}
		tokens, comments := rubyTokens(&parseWork{ctx: context.Background()}, source)
		last := -1
		for i, token := range tokens {
			if token.start < last || token.pair != 0 && token.pair <= i || token.pair > len(tokens) {
				t.Fatalf("token %d: %+v", i, token)
			}
			last = token.start
		}
		for _, span := range comments {
			if span[0] < 0 || span[1] < span[0] || span[1] > len(source) {
				t.Fatalf("comment %v", span)
			}
		}
	})
}
