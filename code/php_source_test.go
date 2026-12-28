// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"
	"testing"
)

func TestPHPFunctions(t *testing.T) {
	checkBound(t, "input.php", []boundCase{
		{"new keys", "<?php\n$a = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n$b = openssl_pkey_new(array(\n  \"private_key_type\" => \\OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1',\n));\n$c = openssl_pkey_new();\n$d = openssl_pkey_new($options);\n$e = openssl_pkey_new(['private_key_bits' => $bits]);\n$f = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED25519]);\n",
			[]string{"2 RSA 2048 key_generation at_risk", "3 ECC P-256 key_generation at_risk", "6 RSA key_generation at_risk", "7 key_generation unknown", "8 RSA key_generation at_risk", "9 Ed25519 key_generation at_risk"}},
		{"keys from numbers", "<?php $a = openssl_pkey_new(['rsa' => ['n' => $n, 'e' => $e]]); $b = openssl_pkey_new(['private_key_type' => $type]);\n", []string{"1 RSA key_loading at_risk", "1 key_generation unknown"}},
		{"signatures", "<?php\nopenssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);\nopenssl_sign($d, $s, $k);\nopenssl_verify($d, $s, $k, 'sha256WithRSAEncryption');\nopenssl_sign($d, $s, $k, algorithm: OPENSSL_ALGO_MD5);\nopenssl_sign($d, $s, $k, $method);\n",
			[]string{"2 signature unknown", "3 signature unknown", "3 SHA-1 signature at_risk", "4 RSA signature at_risk", "5 signature unknown", "5 MD5 signature at_risk", "6 signature unknown"}},
		{"encryption", "<?php\nopenssl_public_encrypt($d, $o, $k, OPENSSL_PKCS1_OAEP_PADDING);\nopenssl_private_encrypt($d, $o, $k);\nopenssl_seal($d, $o, $e, $k, 'aes-256-gcm');\nopenssl_encrypt($d, 'des-ede3-cbc', $k);\nopenssl_encrypt($d, 'aes-256-gcm', $k);\n",
			[]string{"2 RSA unknown at_risk", "3 RSA unknown at_risk", "4 RSA unknown at_risk", "5 3DES unknown unknown", "6 AES 256 encryption unknown"}},
		{"hashes", "<?php\n$a = md5($x); $b = \\SHA1($x);\n$c = hash('sha1', $x); $d = hash('sha256', $x); $e = hash($name, $x);\n$f = hash_hmac('md5', $x, $k); $g = hash_hmac('sha256', $x, $k);\n$h = hash_init('sha1', HASH_HMAC, $k); $i = hash_init('sha1');\n$j = openssl_digest($x, 'SHA1'); $k = openssl_pbkdf2($p, $s, 32, 1000);\n",
			[]string{"2 MD5 unknown unknown", "2 SHA-1 unknown unknown", "3 SHA-1 unknown unknown", "4 MD5 mac at_risk", "5 SHA-1 mac at_risk", "5 SHA-1 unknown unknown", "6 SHA-1 unknown unknown", "6 SHA-1 unknown unknown", "3 SHA-256 hash unknown", "4 HMAC-SHA-256 mac unknown", "3 hash unknown"}},
		{"sodium and agreement", "<?php\nsodium_crypto_sign_keypair(); sodium_crypto_box_seal($m, $k); sodium_crypto_secretbox($m, $n, $k);\nopenssl_dh_compute_key($p, $k); openssl_pkey_derive($p, $k);\n",
			[]string{"2 Ed25519 key_generation at_risk", "2 X25519 key_establishment at_risk", "3 DH key_establishment at_risk", "3 key_establishment unknown", "2 XSalsa20-Poly1305 encryption unknown"}},
	})
}

func TestPHPLibraries(t *testing.T) {
	checkBound(t, "input.php", []boundCase{
		{"phpseclib 3", "<?php\nnamespace App;\nuse phpseclib3\\Crypt\\RSA;\nuse phpseclib3\\Crypt\\{EC as Curve, DSA, Hash};\n$a = RSA::createKey(3072);\n$b = Curve::createKey('nistp384'); $c = curve::createKey('Ed25519');\n$d = RSA::loadPrivateKey($pem);\n$e = new Hash('sha1'); $f = DSA::createParameters(2048, 256);\n",
			[]string{"5 RSA 3072 key_generation at_risk", "6 ECC P-384 key_generation at_risk", "6 Ed25519 key_generation at_risk", "7 RSA key_loading at_risk", "8 SHA-1 unknown unknown", "8 DSA 2048 key_generation at_risk"}},
		{"whole names", "<?php\nnamespace App;\nuse phpseclib3\\Crypt;\n$a = \\phpseclib3\\Crypt\\RSA::createKey();\n$b = Crypt\\DH::createParameters(2048);\n$c = phpseclib3\\Crypt\\RSA::createKey();\n", []string{"4 RSA key_generation at_risk", "5 DH 2048 key_establishment at_risk"}},
		{"phpseclib 2", "<?php\nuse phpseclib\\Crypt\\RSA, phpseclib\\Crypt\\Hash;\n$a = new RSA(); $b = new Hash; $c = new \\phpseclib\\Crypt\\RC4();\n", []string{"3 RSA unknown at_risk", "3 SHA-1 unknown unknown", "3 RC4 unknown unknown"}},
		{"tokens", "<?php\nuse Firebase\\JWT\\JWT;\nuse Firebase\\JWT\\Key;\n$a = JWT::encode($p, $k, 'RS256');\n$b = JWT::decode($t, new Key($k, 'ES384'));\n$c = JWT::encode($p, $k, 'HS256'); $d = JWT::encode($p, $k, 'EdDSA');\n",
			[]string{"4 RSA signature at_risk", "5 ECC P-384 signature at_risk", "6 Ed25519 signature at_risk", "6 HMAC-SHA-256 mac unknown"}},
		{"functions with another name", "<?php\nnamespace App;\nuse function hash_hmac as mac;\nuse function App\\Text\\{md5, sha1 as short};\n$a = mac('sha1', $d, $k); $b = md5($x); $c = \\md5($x);\n", []string{"5 SHA-1 mac at_risk", "5 MD5 unknown unknown"}},
	})
}

// A page of Laravel does not say that it is one, only its name does.
func TestPagesOfLaravel(t *testing.T) {
	const page = "<a href=\"{{ URL::signedRoute('leave') }}\">{{ Crypt::encrypt($a) }}</a>\n{{ encrypt($b) }}\n"
	for name, want := range map[string]int{"show.blade.php": 3, "show.php": 0} {
		if found := scanFiles(t, map[string]string{name: page}, Defaults()).Observations; len(found) != want {
			t.Errorf("%s: %+v", name, found)
		}
	}
}

func TestLaravel(t *testing.T) {
	checkBound(t, "input.php", []boundCase{
		{"passwords and encryption", "<?php\nnamespace App;\nuse Illuminate\\Support\\Facades\\Hash;\nuse Illuminate\\Support\\Facades\\{Crypt, URL};\nif (Hash::check($a, $b)) { $c = Hash::make($a); }\n$d = Crypt::encryptString($a);\n$e = decrypt($d);\n$f = bcrypt('secret');\n$g = URL::signedRoute('leave', ['user' => 1]);\n",
			[]string{"5 bcrypt key_derivation unknown", "5 bcrypt key_derivation unknown", "6 AES 256 encryption unknown", "7 AES 256 encryption unknown", "8 bcrypt key_derivation unknown", "9 HMAC-SHA-256 mac unknown"}},
		{"named methods", "<?php\nuse Illuminate\\Encryption\\Encrypter;\nuse Illuminate\\Support\\Facades\\Hash;\n$a = new Encrypter($key, 'AES-256-GCM');\n$b = new Encrypter($key);\n$c = new Encrypter($key, $cipher);\n$d = Hash::driver('argon')->make($p); $e = Hash::driver('argon2id'); $f = Hash::driver($name);\n$g = new \\Illuminate\\Hashing\\Argon2IdHasher();\n",
			[]string{"4 AES 256 encryption unknown", "5 AES 128 encryption unknown", "7 Argon2i key_derivation unknown", "7 Argon2id key_derivation unknown", "8 Argon2id key_derivation unknown", "6 encryption unknown", "7 key_derivation unknown"}},
		{"short names", "<?php\nnamespace App;\nuse Hash;\n$a = Hash::make($p); $b = \\Crypt::decryptString($c); $d = Hash::extract($p);\n",
			[]string{"4 bcrypt key_derivation unknown", "4 AES 256 encryption unknown"}},
		{"what is not of Laravel", "<?php\nnamespace App;\nuse App\\Tools\\Hash;\n$a = Hash::make($p); $b = Crypt::encryptString($p); $c = encrypt($p); $d = $box->encryptString($p);\nclass Box { function bcrypt($a) {} }\n", nil},
		{"classes of others", "<?php\nuse Cake\\Utility\\Hash;\nuse Joomla\\Crypt\\Crypt;\nHash::check($config, 'Acl.enabled'); Crypt::encryptString($x);\n", nil},
		{"a class without a sign of Laravel", "<?php\nApp::uses('Hash', 'Utility');\nHash::check($data, 'Post.id'); Crypt::encrypt($data);\n", nil},
		{"short names with one", "<?php\nuse Crypt;\n$a = Crypt::encrypt($p); $b = URL::temporarySignedRoute('leave', $end);\n",
			[]string{"3 AES 256 encryption unknown", "3 HMAC-SHA-256 mac unknown"}},
	})
}

func TestWhatIsNoCallInPHP(t *testing.T) {
	checkBound(t, "input.php", []boundCase{
		{"a page", "<p>md5($x) it's</p>\n<?= md5($x) ?>\n<p>\"md5($x)</p>\n<?php if ($a): ?> md5(1) <?php endif; // md5(1) ?> md5(1)\n<?php sha1($x);", []string{"2 MD5 unknown unknown", "5 SHA-1 unknown unknown"}},
		{"no code", "md5($x);\n<?xml md5($x); ?>\n", nil},
		{"comments and text", "<?php\n// md5(1)\n# md5(1)\n/* md5(1) */\n$a = 'md5(1) \\' md5(1)\n md5(1)'; $b = \"md5(1) \\\" {$c}\";\n#[Attribute] function f() { return sha1($x); }\n", []string{"7 SHA-1 unknown unknown"}},
		{"long texts", "<?php\n$a = <<<SQL\n  md5(1) \" SQLITE '\n  SQL . md5($x);\n$b = <<<'END'\nsha1(1) $x\nEND;\n$c = sha1($x);\n$d = hash(<<<\"E\"\n  sha1\n  E, $x);\n", []string{"4 MD5 unknown unknown", "8 SHA-1 unknown unknown", "9 hash unknown"}},
		{"methods and classes", "<?php\n$a->md5($x); $a?->md5($x); A::md5($x); new Md5($x); $md5($x); App\\md5($x);\nclass A { use B; function md5($x) { return \\md5($x); } public function &sha1() {} }\nsha1($x);\n", []string{"3 MD5 unknown unknown", "4 SHA-1 unknown unknown"}},
		{"its own function", "<?php\nnamespace App;\nfunction openssl_seal($a) {}\nopenssl_seal($a);\n", []string{"4 RSA unknown unknown"}},
		{"two classes with one name", "<?php\nnamespace A { use phpseclib3\\Crypt\\RSA; }\nnamespace B { use App\\RSA; RSA::createKey(2048); }\n", nil},
		{"the class of the project", "<?php\nnamespace App;\n$a = RSA::createKey(2048); $b = new RSA();\n", nil},
		{"joined names", "<?php $a = hash('sha' . '1', $x); $b = hash(\"$name\", $x);\n", []string{"1 hash unknown"}},
		{"capitals", "<?PHP\nMD5($x); Hash_HMAC('SHA1', $d, $k);\n", []string{"2 MD5 unknown unknown", "2 SHA-1 mac at_risk"}},
	})
}

func TestOddPHPSources(t *testing.T) {
	for _, source := range []string{
		"", "?", "?>", "use", "use a\\", "use a\\{", "use a\\{b as", "use function", "namespace", "class", "new", "new \\", "<<<", "<<<A", "<<<A\n", "<<<'A\nA", "'", "\"\\", "#", "//", "/*",
		"openssl_pkey_new(", "openssl_pkey_new([", "openssl_pkey_new(['a' =>", "openssl_pkey_new(['a' => [", "openssl_pkey_new(array", "hash(x:", "\\", "::", "md5", "}}}{", "openssl_sign(,,,)",
	} {
		for _, start := range []string{"", "<?", "<?php ", "<?php use phpseclib3\\Crypt\\RSA; "} {
			if _, _, gap := boundedSource(context.Background(), "php")([]byte(start+source), 10); gap != "" {
				t.Errorf("%q: %s", start+source, gap)
			}
		}
	}
}

func TestPHPComments(t *testing.T) {
	source := []byte("<?php // one ?> <p># no</p>\n<?php # two\n#[No] /* three */ $a = '# no // no';\n")
	var got []string
	sourceMaskComments(context.Background(), source, "php", func(start, end int) { got = append(got, string(source[start:end])) })
	if want := "// one |# two|/* three */"; strings.Join(got, "|") != want {
		t.Errorf("%q", got)
	}
}
