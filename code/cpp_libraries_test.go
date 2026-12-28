// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
	"testing"
)

// checkCPP puts each line into a function of its own, after the headers.
func checkCPP(t *testing.T, headers string, lines []cLine) {
	t.Helper()
	for _, line := range lines {
		var got []string
		for _, one := range found(t, "input.cpp", headers+"void f(int n) {\n\t"+line.call+"\n}\n") {
			_, one, _ = strings.Cut(one, " ")
			got = append(got, one)
		}
		slices.Sort(got)
		if text := strings.Join(got, ", "); text != line.want {
			t.Errorf("%s\n got  %s\n want %s", line.call, text, line.want)
		}
	}
}

func TestBotan(t *testing.T) {
	checkCPP(t, "#include <botan/rsa.h>\n", []cLine{
		{`Botan::RSA_PrivateKey key(rng, 3072);`, "RSA 3072 key_generation at_risk"},
		{`auto key = std::make_unique<Botan::RSA_PrivateKey>(rng, 2048);`, "RSA 2048 key_generation at_risk"},
		{`auto key = new Botan::ECDSA_PrivateKey(rng, Botan::EC_Group("secp256r1"));`, "ECC P-256 key_generation at_risk"},
		{`Botan::ECDH_PrivateKey key(*rng, group);`, "ECC key_generation at_risk"},
		{`Botan::Ed25519_PrivateKey key(rng);`, "Ed25519 key_generation at_risk"},
		{`Botan::X25519_PrivateKey key(rng);`, "X25519 key_generation at_risk"},
		{`Botan::DH_PrivateKey key(rng, Botan::DL_Group("modp/ietf/3072"));`, "DH 3072 key_establishment at_risk"},
		{`Botan::ML_KEM_PrivateKey key(rng, Botan::ML_KEM_Mode::ML_KEM_768);`, "ML-KEM 768 key_generation unknown"},
		{`Botan::RSA_PublicKey key(n, e);`, "RSA key_loading at_risk"},
		{`Botan::RSA_PrivateKey key(p, q, e);`, "RSA key_loading at_risk"},
		{`auto key = Botan::create_private_key("ECDSA", rng, "secp384r1");`, "ECC P-384 key_generation at_risk"},
		{`auto key = Botan::create_private_key(name, rng);`, "key_generation unknown"},
		{`Botan::EC_Group group("brainpool256r1");`, "ECC unknown at_risk"},
		{`auto group = Botan::EC_Group::from_name("secp521r1");`, "ECC P-521 unknown at_risk"},
		{`Botan::PK_Signer signer(key, rng, "EMSA4(SHA-256)");`, "RSA signature at_risk"},
		{`Botan::PK_Signer signer(*key, rng, "PKCS1v15(SHA-1)");`, "RSA signature at_risk, SHA-1 signature at_risk"},
		{`Botan::PK_Verifier verifier(*key, "EMSA1(SHA-256)");`, "signature unknown"},
		{`Botan::PK_Encryptor_EME box(*key, rng, "OAEP(SHA-256)");`, "RSA unknown at_risk"},
		{`Botan::PK_Key_Agreement both(key, rng, "KDF2(SHA-256)");`, "key_establishment unknown"},
		{`auto h = Botan::HashFunction::create("SHA-256");`, "SHA-256 hash unknown"},
		{`auto h = Botan::HashFunction::create_or_throw("SHA-1");`, "SHA-1 unknown unknown"},
		{`auto h = Botan::HashFunction::create(name);`, "hash unknown"},
		{`auto h = Botan::HashFunction::create("CRC32");`, ""},
		{`auto m = Botan::MessageAuthenticationCode::create("HMAC(SHA-256)");`, "HMAC-SHA-256 mac unknown"},
		{`auto m = Botan::MessageAuthenticationCode::create("HMAC(SHA-1)");`, "SHA-1 mac at_risk"},
		{`auto c = Botan::Cipher_Mode::create("AES-256/CBC/PKCS7", Botan::Cipher_Dir::Encryption);`, "AES 256 encryption unknown"},
		{`auto c = Botan::StreamCipher::create("CTR-BE(AES-128)");`, "AES 128 encryption unknown"},
		{`auto c = Botan::get_cipher_mode("TripleDES/CBC", Botan::ENCRYPTION);`, "3DES unknown unknown"},
		{`auto k = Botan::KDF::create("HKDF(SHA-256)");`, "HKDF key_derivation unknown"},
		{`auto k = Botan::PasswordHashFamily::create("Argon2id");`, "Argon2id key_derivation unknown"},
		{`Botan::SHA_256 hash;`, "SHA-256 hash unknown"},
		{`Botan::MD5 hash;`, "MD5 unknown unknown"},
		{`Botan::TLS::Client client(a, b, c, d, rng);`, "TLS key_establishment unknown"},
		{`std::unique_ptr<Botan::Private_Key> key = Botan::PKCS8::load_key(source);`, "key_loading unknown"},
		{`auto s = Botan::base64_encode(d);`, ""},
		{`std::unique_ptr<Botan::HashFunction> h;`, ""},
		{`run([](const Botan::RSA_PrivateKey &key) {});`, ""},
	})
	checkBound(t, "input.cpp", []boundCase{
		{"functions of the program", "#include <botan/rsa.h>\nBotan::RSA_PrivateKey make(int size);\nBotan::RSA_PrivateKey load(const std::string &path) {\n\treturn read(path);\n}\nvoid use(const Botan::RSA_PrivateKey &key, Botan::RSA_PublicKey *other);\nclass Keys {\n\tBotan::RSA_PrivateKey *key;\n\tstd::unique_ptr<Botan::RSA_PrivateKey> other;\n};\n", nil},
		{"names with using", "#include <botan/auto_rng.h>\nusing namespace Botan;\nvoid f() {\n\tRSA_PrivateKey key(rng, 2048);\n\tauto h = HashFunction::create(\"MD5\");\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 MD5 unknown unknown"}},
		{"one name with using", "using Botan::RSA_PrivateKey;\nnamespace B = Botan;\nvoid f() {\n\tRSA_PrivateKey key(rng, 2048);\n\tB::Ed25519_PrivateKey other(rng);\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 Ed25519 key_generation at_risk"}},
		{"in comments and texts", "#include <botan/rsa.h>\n// Botan::RSA_PrivateKey key(rng, 2048);\nconst char *a = \"Botan::RSA_PrivateKey key(rng, 2048);\";\n", nil},
		{"a type of the program", "#include \"keys.h\"\nvoid f() {\n\tRSA_PrivateKey key(rng, 2048);\n\tmine::RSA_PrivateKey other(rng, 2048);\n}\nconst char *a = \"Botan\";\n", nil},
	})
	checkLines(t, "botan/ffi.h", []cLine{
		{`botan_privkey_create(&k, "RSA", "3072", r)`, "RSA 3072 key_generation at_risk"},
		{`botan_privkey_create(&k, "ECDSA", "secp256r1", r)`, "ECC P-256 key_generation at_risk"},
		{`botan_privkey_create_rsa(&k, r, 2048)`, "RSA 2048 key_generation at_risk"},
		{`botan_hash_init(&h, "SHA-1", 0)`, "SHA-1 unknown unknown"},
		{`botan_mac_init(&m, "HMAC(SHA-512)", 0)`, "HMAC-SHA-512 mac unknown"},
		{`botan_cipher_init(&c, "AES-128/GCM", 0)`, "AES 128 encryption unknown"},
		{`botan_pk_op_sign_create(&o, k, "PSS(SHA-256)", 0)`, "RSA signature at_risk"},
		{`botan_pk_op_encrypt_create(&o, k, "OAEP(SHA-256)", 0)`, "RSA unknown at_risk"},
		{`botan_kdf("HKDF(SHA-256)", o, n, s, m, t, l, a, b)`, "HKDF key_derivation unknown"},
		{`botan_privkey_load(&k, r, b, n, p)`, "key_loading unknown"},
		{`botan_privkey_destroy(k)`, ""},
	})
}

func TestCryptoPP(t *testing.T) {
	const head = "#include <cryptopp/rsa.h>\nusing namespace CryptoPP;\n"
	checkCPP(t, head, []cLine{
		{`RSASS<PSS, SHA256>::Signer signer(privateKey);`, "RSA signature at_risk"},
		{`RSASS<PKCS1v15, SHA1>::Verifier verifier(publicKey);`, "RSA signature at_risk, SHA-1 signature at_risk"},
		{`RSASSA_PKCS1v15_SHA_Signer signer(key);`, "RSA signature at_risk, SHA-1 signature at_risk"},
		{`RSAES<OAEP<SHA256> >::Encryptor box(key);`, "RSA unknown at_risk"},
		{`RSAES_OAEP_SHA_Decryptor box(key);`, "RSA unknown at_risk"},
		{`ECDSA<ECP, SHA256>::Signer signer(key);`, "ECC signature at_risk"},
		{`ECIES<ECP>::Encryptor box(prng, ASN1::secp256r1());`, "ECC P-256 key_establishment at_risk"},
		{`ECDH<ECP>::Domain domain(ASN1::secp384r1());`, "ECC P-384 key_establishment at_risk"},
		{`ECHMQV256 domain(ASN1::secp256r1());`, "ECC P-256 key_establishment at_risk"},
		{`HMQV domain(p, g);`, "DH key_establishment at_risk"},
		{`Keccak_384 hash;`, "Keccak-384 hash unknown"},
		{`x25519 both(prng);`, "X25519 key_establishment at_risk"},
		{`ed25519::Signer signer(prng);`, "Ed25519 signature at_risk"},
		{`ElGamal::Encryptor box(key);`, "DH ElGamal key_establishment at_risk"},
		{`CBC_Mode<AES>::Encryption box(key, key.size(), iv);`, "AES encryption unknown"},
		{`GCM< AES >::Decryption box;`, "AES encryption unknown"},
		{`ECB_Mode<DES_EDE3>::Encryption box;`, "3DES unknown unknown"},
		{`AES::Encryption box(key, 32);`, "AES encryption unknown"},
		{`Weak::MD5 hash;`, "MD5 unknown unknown"},
		{`SHA1 hash;`, "SHA-1 unknown unknown"},
		{`SHA256().CalculateDigest(o, i, n);`, "SHA-256 hash unknown"},
		{`HMAC<SHA256> mac(key, 32);`, "HMAC-SHA-256 mac unknown"},
		{`HMAC<SHA1> mac(key, 32);`, "SHA-1 mac at_risk"},
		{`PKCS5_PBKDF2_HMAC<SHA512> derive;`, "PBKDF2 key_derivation unknown"},
		{`RSA::PrivateKey key; key.GenerateRandomWithKeySize(prng, 3072);`, "RSA 3072 key_generation at_risk"},
		{`InvertibleRSAFunction key; key.Initialize(prng, 2048);`, "RSA 2048 key_generation at_risk"},
		{`ECDSA<ECP, SHA256>::PrivateKey key; key.Initialize(prng, ASN1::secp256k1());`, "ECC secp256k1 key_generation at_risk"},
		{`RSA::PublicKey key; key.Load(queue);`, "RSA key_loading at_risk"},
		{`RSA::PublicKey key(other);`, "RSA key_loading at_risk"},
		{`RSA::PublicKey key;`, ""},
		{`byte digest[SHA256::DIGESTSIZE];`, ""},
		{`SecByteBlock key(AES::DEFAULT_KEYLENGTH);`, ""},
		{`AutoSeededRandomPool prng;`, ""},
		{`if (n < SHA256::DIGESTSIZE && n > 2) {}`, ""},
	})
	checkBound(t, "input.cpp", []boundCase{
		{"with its namespace", "#include \"aes.h\"\nvoid f() {\n\tCryptoPP::CTR_Mode<CryptoPP::AES>::Encryption box(k, 16, iv);\n\tCryptoPP::Weak1::MD5 hash;\n\tnew CryptoPP::SHA256();\n}\n",
			[]string{"4 MD5 unknown unknown", "3 AES encryption unknown", "5 SHA-256 hash unknown"}},
		{"a short name", "typedef CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer Signer;\nusing Box = CryptoPP::GCM<CryptoPP::AES>::Encryption;\nvoid f() {\n\tSigner signer(key);\n\tBox box;\n}\n",
			[]string{"4 RSA signature at_risk", "5 AES encryption unknown"}},
		{"parameters and other types", "#include <cryptopp/rsa.h>\nusing namespace CryptoPP;\nvoid sign(const RSA::PrivateKey &key, SHA256 *hash);\nint size(int DH, int MQV) { return DH * MQV; }\nstruct Mine { int SHA1; };\n", nil},
		{"without the library", "#include \"sha.h\"\nvoid f() {\n\tSHA256 hash;\n\tCBC_Mode<AES>::Encryption box;\n}\n", nil},
	})
}

func TestTLSInCPP(t *testing.T) {
	checkBound(t, "input.cpp", []boundCase{
		{"Boost.Asio", "#include <boost/asio/ssl.hpp>\nnamespace ssl = boost::asio::ssl;\nvoid f() {\n\tssl::context a(ssl::context::tlsv12_client);\n\tboost::asio::ssl::context b{boost::asio::ssl::context::tls_client};\n}\nvoid g(ssl::context &a);\n",
			[]string{"4 TLS protocol_configuration at_risk", "4 TLS key_establishment unknown", "5 TLS key_establishment unknown"}},
		{"cpp-httplib", "#include \"httplib.h\"\nvoid f() {\n\thttplib::SSLClient a(\"example.test\");\n\thttplib::Client b(\"http://example.test\");\n}\n", []string{"3 TLS key_establishment unknown"}},
		{"gRPC", "#include <grpcpp/grpcpp.h>\nvoid f() {\n\tauto a = grpc::SslCredentials(grpc::SslCredentialsOptions());\n\tauto b = grpc::InsecureChannelCredentials();\n}\n", []string{"3 TLS key_establishment unknown"}},
		{"jwt-cpp", "#include <jwt-cpp/jwt.h>\nvoid f() {\n\tauto a = jwt::create().sign(jwt::algorithm::rs256(pub, key, \"\", \"\"));\n\tauto b = jwt::create().sign(jwt::algorithm::hs256{\"made-up\"});\n\tauto c = jwt::decode(t);\n}\n",
			[]string{"3 RSA signature at_risk", "4 HMAC-SHA-256 mac unknown"}},
		{"Poco", "#include <Poco/Crypto/RSAKey.h>\nvoid f() {\n\tPoco::Crypto::RSAKey a(Poco::Crypto::RSAKey::KL_2048, Poco::Crypto::RSAKey::EXP_LARGE);\n\tPoco::SHA1Engine b;\n\tPoco::Net::HTTPSClientSession c(\"example.test\");\n\tPoco::HMACEngine<Poco::SHA1Engine> d(k);\n\tPoco::Net::HTTPClientSession e(\"example.test\");\n}\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 SHA-1 unknown unknown", "6 SHA-1 mac at_risk", "5 TLS key_establishment unknown"}},
	})
}
