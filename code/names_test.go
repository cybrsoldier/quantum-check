// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// foundNames gives the uses as they are and each name with "named" before it.
func foundNames(t *testing.T, file, source string) []string {
	t.Helper()
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, file), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	list := []string{}
	for _, item := range run.Observations {
		kind := ""
		if item.Kind == engine.Named {
			kind = "named"
			if item.Result != engine.Unknown || run.Counts(item) {
				t.Errorf("a name counts: %+v", item)
			}
		}
		size := item.Parameter
		if size == "" && item.Bits != 0 {
			size = fmt.Sprint(item.Bits)
		}
		list = append(list, strings.Join(strings.Fields(fmt.Sprintf("%d %s %s %s %s", item.Line, kind, item.Algorithm, size, item.Purpose)), " "))
	}
	return list
}

func checkNames(t *testing.T, file string, cases []boundCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := foundNames(t, file, tc.source); !slices.Equal(got, append([]string{}, tc.want...)) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoginTokensInScripts(t *testing.T) {
	const jwt = "const jwt = require('jsonwebtoken');\n"
	cases := []boundCase{
		{"sign and verify", jwt + "jwt.sign({ a: 1 }, key, { algorithm: 'ES256' });\njwt.verify(t, key, { algorithms: ['RS256', \"PS384\"] }, (e) => {});\n",
			[]string{"2 ECC P-256 signature", "3 RSA signature", "3 RSA signature"}},
		{"import", "import jwt from 'jsonwebtoken';\njwt.sign(p, key, { algorithm: \"EdDSA\" });\n", []string{"2 ECC signature"}},
		{"options apart", jwt + "const options = { algorithm: 'RS512', expiresIn: '1h' };\njwt.sign(p, key, options);\n", []string{"2 RSA signature", "3 signature"}},
		{"a constant", jwt + "const ALGORITHM = 'ES384';\njwt.sign(p, key, { algorithm: ALGORITHM });\n", []string{"2 ECC P-384 signature", "3 named ECC P-384 signature"}},
		{"jose", "import { SignJWT, generateKeyPair, importPKCS8, jwtVerify } from 'jose';\nawait generateKeyPair('ES512');\nconst key = await importPKCS8(pem, 'RS256');\nawait new SignJWT(p).setProtectedHeader({ alg: 'RS256' }).sign(key);\nawait jwtVerify(t, key, { algorithms: ['ML-DSA-65'] });\n",
			[]string{"2 ECC P-521 key_generation", "3 RSA key_loading", "4 RSA signature", "5 ML-DSA 65 signature"}},
		{"a secret key is only named", jwt + "jwt.sign(p, secret, { algorithm: 'HS256' });\n", []string{"2 named HMAC-SHA-256 mac"}},
		{"no library", "sign(p, key, { algorithm: 'RS256' });\n", []string{"1 named RSA signature"}},
		{"a list", jwt + "const known = ['RS256', 'ES256', 'RS256'];\nif (alg === 'PS256') {}\n",
			[]string{"2 named RSA signature", "2 named ECC P-256 signature", "3 named RSA signature"}},
		{"a comment and a sentence", jwt + "// algorithm: 'RS256'\nconst text = 'use RS256 here';\n", nil},
	}
	checkNames(t, "a.js", cases)
	checkNames(t, "a.ts", append(cases,
		boundCase{"a type", "import jwt from 'jsonwebtoken';\ntype Algorithm = 'RS256' | 'ES256';\n", []string{"2 named RSA signature", "2 named ECC P-256 signature"}},
		boundCase{"a typed constant", "import jwt from 'jsonwebtoken';\nconst algorithm: Algorithm = 'RS256';\n", []string{"2 RSA signature"}}))
}

func TestWebCrypto(t *testing.T) {
	cases := []boundCase{
		{"make a key", "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']);\nawait window.crypto.subtle.generateKey({ modulusLength: 1024, name: 'RSA-OAEP', hash: 'SHA-256' }, false, use);\nawait subtle.generateKey('Ed25519', true, ['sign']);\n",
			[]string{"1 ECC P-384 key_generation", "2 RSA 1024 key_generation", "3 Ed25519 key_generation"}},
		{"use and read a key", "crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, data);\ncrypto.subtle.importKey('spki', der, { name: 'RSA-PSS', hash: { name: 'SHA-1' } }, true, ['verify']);\ncrypto.subtle.deriveBits({ name: 'ECDH', public: other }, mine, 256);\ncrypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data);\n",
			[]string{"1 RSA signature", "2 RSA rsa-pss key_loading", "3 ECC key_establishment", "4 RSA unknown"}},
		{"old hash", "crypto.subtle.digest('SHA-1', data);\ncrypto.subtle.digest('SHA-256', data);\n", []string{"1 SHA-1 unknown", "2 SHA-256 hash"}},
		{"new method", "crypto.subtle.generateKey({ name: 'ML-KEM-768' }, true, ['encapsulateKey']);\n", []string{"1 ML-KEM 768 key_generation"}},
		{"AES", "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\n", []string{"1 AES key_generation"}},
		{"a constant", "const NAME = 'RSASSA-PKCS1-v1_5';\ncrypto.subtle.sign(NAME, key, data);\ncrypto.subtle.sign(other, key, data);\n", []string{"2 RSA signature", "1 named RSA signature", "3 signature"}},
		{"another object", "keys.generateKey({ name: 'ECDSA' });\n", nil},
	}
	checkNames(t, "a.js", cases)
	checkNames(t, "a.ts", cases)
}

func TestLoginTokensInOtherLanguages(t *testing.T) {
	checkNames(t, "a.py", []boundCase{
		{"PyJWT", "import jwt\nALGORITHM = \"RS256\"\njwt.encode(p, key, algorithm=\"ES256\")\njwt.decode(t, key, algorithms=[\"EdDSA\"])\njwt.encode(p, key, headers={\"alg\": 'PS256'})\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature", "4 ECC signature", "5 RSA signature"}},
		{"python-jose", "from jose import jwt\nfrom jose.constants import ALGORITHMS\njwt.encode(p, key, algorithm=ALGORITHMS.RS256)\n", []string{"3 RSA signature"}},
		{"another package", "import jwtools\njwtools.encode(p, key, algorithm=\"RS256\")\n", []string{"2 named RSA signature"}},
		{"a typed constant", "import jwt\nALGORITHM: str = 'RS256'\n", []string{"2 RSA signature"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"jjwt", "import io.jsonwebtoken.SignatureAlgorithm;\nclass A { void f() { Jwts.builder().signWith(key, SignatureAlgorithm.RS256); Jwts.builder().signWith(key, Jwts.SIG.ES384); } }\n",
			[]string{"2 RSA signature", "2 ECC P-384 signature"}},
		{"java-jwt", "import com.auth0.jwt.algorithms.Algorithm;\nclass A { Object a = Algorithm.RSA256(pub, priv);\n Object b = Algorithm.ECDSA256(pub, priv);\n Object c = Algorithm.HMAC256(secret); }\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature", "4 HMAC-SHA-256 mac"}},
		{"Nimbus", "import com.nimbusds.jose.*;\nclass A { Object a = new JWSHeader(JWSAlgorithm.PS256); }\n", []string{"2 RSA signature"}},
		{"another Algorithm", "import shop.Algorithm;\nclass A { Object a = Algorithm.RS256; }\n", []string{"2 named RSA signature"}},
		{"one finding, not two", "import java.security.*;\nclass A { void f() throws Exception { Signature.getInstance(\"SHA256withRSA\"); } }\n", []string{"2 RSA signature"}},
		{"a constant of another class", "import java.security.*;\nclass A { void f() throws Exception { KeyPairGenerator.getInstance(KeyUtils.RSA_ALGORITHM); KeyPairGenerator.getInstance(KeyUtils.CHOSEN); } }\n",
			[]string{"2 RSA key_generation", "2 key_generation"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"Microsoft", "using Microsoft.IdentityModel.Tokens;\nclass A { object a = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);\n object b = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384);\n object c = new SigningCredentials(key, SecurityAlgorithms.HmacSha256); }\n",
			[]string{"2 RSA signature", "3 ECC P-384 signature", "4 HMAC-SHA-256 mac"}},
	})
	checkNames(t, "a.go", []boundCase{
		{"golang-jwt", "package a\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\nvar a = jwt.NewWithClaims(jwt.SigningMethodES256, c)\nvar b = jwt.New(jwt.SigningMethodRS256)\nvar d = jwt.New(jwt.SigningMethodHS256)\n",
			[]string{"5 ECC P-256 signature", "6 RSA signature", "7 HMAC-SHA-256 mac"}},
		{"go-jose", "package a\n\nimport jose \"github.com/go-jose/go-jose/v4\"\n\nvar a = jose.SigningKey{Algorithm: jose.PS256, Key: k}\nvar b = jose.Recipient{Algorithm: jose.RSA_OAEP, Key: k}\n",
			[]string{"5 RSA signature", "6 RSA unknown"}},
	})
	checkNames(t, "a.rs", []boundCase{
		{"jsonwebtoken", "use jsonwebtoken::{Algorithm, Header, Validation};\nfn f() { let h = Header::new(Algorithm::RS256); let mut v = Validation::default();\n v.algorithms = vec![Algorithm::ES256]; }\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature", "2 HMAC-SHA-256 mac"}},
	})
}

func TestNamesWithoutUse(t *testing.T) {
	checkNames(t, "a.py", []boundCase{
		{"SSH", "KEX = (\n    'curve25519-sha256@libssh.org',\n    'diffie-hellman-group14-sha256',\n    'mlkem768x25519-sha256',\n    'ecdh-sha2-nistp256',\n)\nKEYS = ['ssh-rsa', 'ssh-ed25519-cert-v01@openssh.com', 'ssh-dss']\n",
			[]string{"2 named X25519 key_establishment", "3 named DH 2048 key_establishment", "4 named ML-KEM 768 key_establishment", "5 named ECC P-256 key_establishment",
				"7 named RSA signature", "7 named Ed25519 signature", "7 named DSA signature"}},
		{"XML", "M = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'\n", []string{"1 named RSA signature"}},
		{"unclear words", "K = ['RSA', 'DH', 'EC', 'none', 'AES-256-GCM', 'sha256', 'ssh-rsa-fan', '256']\n", nil},
		{"each name once", "A = 'ssh-rsa'\nB = 'ssh-rsa'\nC = 'SSH-RSA'\n", []string{"1 named RSA signature"}},
	})
}

// A name never takes the room of another finding, and never stops the check.
func TestNamesLeaveRoom(t *testing.T) {
	folder := t.TempDir()
	os.WriteFile(filepath.Join(folder, "a.py"), []byte("A = ['ssh-rsa', 'ssh-dss', 'ssh-ed25519']\n"), 0600)
	os.WriteFile(filepath.Join(folder, "b.py"), []byte("import hashlib\nhashlib.md5(x)\n"), 0600)
	options := Defaults()
	options.MaxFindings = 2
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Checked != 2 || len(run.Coverage.Skipped) != 0 || len(run.Observations) != 2 || run.Observations[0].Algorithm != "MD5" {
		t.Errorf("a name took the room of a finding: %+v %+v", run.Coverage, run.Observations)
	}
	if !strings.Contains(strings.Join(run.Limitations, "\n"), "left out") {
		t.Error("nothing says that names were left out")
	}
}

// Hostile input ends, and needs time in step with its size.
func TestNamesInHostileInput(t *testing.T) {
	for name, source := range map[string]string{
		"brackets":     strings.Repeat("f(['RS256',", 200000),
		"closing":      strings.Repeat(")]}", 200000) + "'ssh-rsa'",
		"one name":     "x = " + strings.Repeat("a.", 400000) + "RS256",
		"many names":   strings.Repeat("algorithm: 'RS256', ", 50000),
		"no ending":    "'RS256" + strings.Repeat(" x", 400000),
		"subtle calls": strings.Repeat("crypto.subtle.sign({name:", 50000),
	} {
		t.Run(name, func(t *testing.T) {
			for _, language := range []string{"javascript", "typescript", "python", "java", "csharp", "rust", "go"} {
				namedMethods(context.Background(), []byte(source), language, nil, 100)
			}
		})
	}
}

// The start of a name that is put together can say the method.
func TestSigningNamePutTogether(t *testing.T) {
	for _, file := range []string{"a.mjs", "a.ts"} {
		checkNames(t, file, []boundCase{{"RSA and a hash", "import { createSign, createVerify } from 'crypto';\ncreateSign('RSA-' + hash);\ncreateVerify('RSA-SHA' + bits + end);\n",
			[]string{"2 RSA signature", "3 RSA signature"}}})
		for _, source := range []string{"createSign(start + 'RSA-')", "createSign('sha' + bits)"} {
			for _, found := range foundNames(t, file, "import { createSign } from 'crypto';\n"+source+";\n") {
				if strings.Contains(found, "RSA") {
					t.Errorf("%s: %s gives %s", file, source, found)
				}
			}
		}
	}
}

// The module and the call can stand on one line.
func TestRequireAndCallInOne(t *testing.T) {
	for _, file := range []string{"a.js", "a.ts", "a.jsx"} {
		checkNames(t, file, []boundCase{
			{"a hash and a key", "const h = require('crypto').createHash('md5').update(x);\nrequire(\"node:crypto\").generateKeyPairSync('rsa', { modulusLength: 1024 });\n", []string{"1 MD5 unknown", "2 RSA 1024 key_generation"}},
			{"another module", "require('./crypto').createHash('md5');\nrequire('crypto').randomBytes(4);\n", nil},
		})
	}
}

// Constants of the libraries with longer names.
func TestLongConstantsOfTokens(t *testing.T) {
	checkNames(t, "a.go", []boundCase{{"go-jose", "package a\nimport \"github.com/go-jose/go-jose/v4\"\nvar a = jose.RSA_OAEP_256\nvar b = jose.ECDH_ES_A256KW\nvar c = jose.ES256K\n",
		[]string{"3 RSA unknown", "4 ECC key_establishment", "5 ECC secp256k1 signature"}}})
	checkNames(t, "a.java", []boundCase{
		{"Nimbus", "import com.nimbusds.jose.*;\nclass A { Object a = JWEAlgorithm.RSA_OAEP_256;\nObject b = JWEAlgorithm.ECDH_ES_A128KW; }\n", []string{"2 RSA unknown", "3 ECC key_establishment"}},
		{"jose4j", "import org.jose4j.jws.AlgorithmIdentifiers;\nclass A { Object a = AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256; }\n", []string{"2 ECC P-256 signature"}},
	})
	checkNames(t, "a.cs", []boundCase{{"Microsoft", "using Microsoft.IdentityModel.Tokens;\nvar a = SecurityAlgorithms.RsaSha256Signature;\nvar b = SecurityAlgorithms.EcdsaSha256Signature;\nvar c = SecurityAlgorithms.RsaOAEP;\nvar d = SecurityAlgorithms.HmacSha256Signature;\n" +
		"var p = new P { ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256, \"ES256\" } };\n",
		[]string{"2 RSA signature", "3 ECC P-256 signature", "4 RSA unknown", "6 RSA signature", "6 ECC P-256 signature", "5 HMAC-SHA-256 mac"}}})
}

// What is a use, and what only says which values there are.
func TestUseOrOnlyAName(t *testing.T) {
	const jwt = "import jwt from 'jsonwebtoken';\n"
	checkNames(t, "a.ts", []boundCase{
		{"one finding for one line", jwt + "jwt.verify(t, k, { algorithms: ['RS256', 'RS384', 'RS512', 'ES256'] });\n", []string{"2 RSA signature", "2 ECC P-256 signature"}},
		{"either of two", jwt + "const algorithm = prod ? 'RS256' : 'ES256';\nconst o = { algorithm: a?.b ?? 'ES384' };\n", []string{"2 RSA signature", "2 ECC P-256 signature", "3 ECC P-384 signature"}},
		{"a list", jwt + "const algorithms = ['RS256',\n'ES256'];\n", []string{"2 RSA signature", "3 ECC P-256 signature"}},
		{"types", jwt + "interface Opts { alg: 'PS384'; }\ntype More = { deep: { alg: 'ES256' } };\nfunction pick(alg: 'ES384') { return { alg: 'ES512' }; }\ninterface Other { alg?: 'RS512' }\n",
			[]string{"4 ECC P-521 signature", "2 named RSA signature", "3 named ECC P-256 signature", "5 named RSA signature"}},
		{"the newer name", jwt + "jwt.verify(t, k, { algorithms: ['Ed25519'] });\n", []string{"2 Ed25519 signature"}},
	})
	checkNames(t, "a.py", []boundCase{{"two imports in one", "import os, jwt\njwt.encode(p, k, algorithm=\"RS256\")\n", []string{"2 RSA signature"}}})
	checkNames(t, "a.go", []boundCase{{"an error text", "package a\nimport (\n\"errors\"\n\"github.com/golang-jwt/jwt/v5\"\n)\nvar e = errors.New(\"RS256\")\nvar s = jwt.New(jwt.SigningMethodEdDSA)\n",
		[]string{"7 Ed25519 signature", "6 named RSA signature"}}})
}

func TestWebCryptoPurposes(t *testing.T) {
	checkNames(t, "a.ts", []boundCase{
		{"a wrapped key", "await crypto.subtle.unwrapKey('raw', w, priv, { name: 'RSA-OAEP' }, 'AES-GCM', true, u);\nawait crypto.subtle.unwrapKey('jwk', w, k, { name: 'AES-KW' }, { name: 'RSA-PSS', hash: 'SHA-256' }, true, u);\n",
			[]string{"1 RSA unknown", "2 RSA rsa-pss key_loading", "1 AES key_loading", "2 AES key_wrap"}},
		{"a MAC", "await crypto.subtle.sign({ name: 'HMAC', hash: 'SHA-1' }, k, d);\nawait crypto.subtle.sign({ hash: 'SHA-1', name: 'HMAC' }, k, d);\n", []string{"1 SHA-1 mac", "2 SHA-1 mac"}},
	})
}

// A default is a value, and a type without brackets ends with its statement.
func TestDefaultsAreUses(t *testing.T) {
	const jwt = "import jwt from 'jsonwebtoken'\n"
	checkNames(t, "a.ts", []boundCase{
		{"a default", jwt + "function verify(t, k, { algorithms = ['RS256'] } = {}) { return jwt.verify(t, k, { algorithms }) }\nexport function issue(p: P, alg = 'ES256') {}\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature"}},
		{"a type and an object", jwt + "type UserId = string\nconst options = { algorithm: 'RS256' }\nfor (const type of types) { use({ alg: 'ES256' }) }\n",
			[]string{"3 RSA signature", "4 ECC P-256 signature"}},
	})
}

// TypeScript needs no semicolon after a type, and a type can have more parts.
func TestTypesWithoutSemicolon(t *testing.T) {
	const jwt = "import jwt from 'jsonwebtoken'\n"
	checkNames(t, "a.ts", []boundCase{
		{"a call after a type", jwt + "type Payload = string\n\njwt.sign(data, key, { algorithm: 'RS256' })\n", []string{"4 RSA signature"}},
		{"a type that is imported", jwt + "import type Foo from './foo'\nmodule.exports = (p) => jwt.sign(p, key, { algorithm: 'ES256' })\n", []string{"3 ECC P-256 signature"}},
		{"a type over lines", jwt + "type Mode =\n  string\ntype Other = A |\n  { algorithm: 'RS256' }\n", []string{"5 named RSA signature"}},
		{"a union", jwt + "type Options = { kind: 'mac' } | { kind: 'key', algorithm: 'RS256' };\n", []string{"2 named RSA signature"}},
		{"a name for a method", jwt + "type SignAlgorithm = 'RS256';\n", []string{"2 named RSA signature"}},
		{"an interface over lines", jwt + "interface A\n  extends B { algorithm: 'RS256' }\n", []string{"3 named RSA signature"}},
	})
}

func TestNamesThatAreOnlyCompared(t *testing.T) {
	const tokens = "using Microsoft.IdentityModel.Tokens;\n"
	checkNames(t, "A.cs", []boundCase{
		{"patterns", tokens + "bool a = x is SecurityAlgorithms.RsaSha256 or\n SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.EcdsaSha256;\n", []string{"2 named RSA signature", "3 named RSA signature", "3 named ECC P-256 signature"}},
		{"a question", tokens + "if (key.IsSupportedAlgorithm(SecurityAlgorithms.RsaSha256)) { return new SigningCredentials(key, SecurityAlgorithms.RsaSha256); }\n", []string{"2 RSA signature"}},
		{"only a question", tokens + "if (key.IsSupportedAlgorithm(SecurityAlgorithms.EcdsaSha256)) { }\n", []string{"2 named ECC P-256 signature"}},
		{"a switch", tokens + "var a = x switch {\n SecurityAlgorithms.RsaSha256 => SecurityAlgorithms.RsaSha256,\n SecurityAlgorithms.EcdsaSha256 => 1 };\n",
			[]string{"3 named RSA signature", "4 named ECC P-256 signature"}},
		{"a property", tokens + "string Method => SecurityAlgorithms.RsaSha256;\n", []string{"2 RSA signature"}},
		{"equal", tokens + "if (a == SecurityAlgorithms.RsaSha256) { }\nif (SecurityAlgorithms.EcdsaSha256 != a) { }\n", []string{"2 named RSA signature", "3 named ECC P-256 signature"}},
		{"test input", tokens + "[InlineData(SecurityAlgorithms.RsaSha256)]\nvoid A() { Assert.Equal(SecurityAlgorithms.EcdsaSha256, a); }\n", []string{"2 named RSA signature", "3 named ECC P-256 signature"}},
		{"an assignment", tokens + "a.Algorithm = SecurityAlgorithms.RsaSha256;\n", []string{"2 RSA signature"}},
	})
	checkNames(t, "a.rs", []boundCase{
		{"match", "use jsonwebtoken::Algorithm;\nfn a() { match x { Algorithm::RS256 | Algorithm::PS256 => 1,\n Alg::E => Algorithm::ES256, }; }\n",
			[]string{"3 ECC P-256 signature", "2 named RSA signature", "2 named RSA signature"}},
		{"another name for the same", "use jsonwebtoken::Algorithm;\nfn a() { match x { \"RS256\" => Algorithm::RS256, _ => b }; }\n", []string{"2 named RSA signature"}},
		{"a closure", "use jsonwebtoken::{Algorithm, Header};\nfn a() { b(|| Header::new(Algorithm::RS256)); }\n", []string{"2 RSA signature"}},
	})
	checkNames(t, "a.py", []boundCase{
		{"assert", "import jwt\nassert decoded.header == {'alg': 'RS256'}\nassert jwt.decode(t, key, algorithms=['ES256'])\nalgorithm = algorithm or 'PS256'\n",
			[]string{"3 ECC P-256 signature", "4 RSA signature", "2 named RSA signature"}},
	})
	checkNames(t, "a.test.js", []boundCase{
		{"expect", "import jwt from 'jsonwebtoken';\nexpect(head).toEqual({ alg: 'RS256' });\nexpect(jwt.verify(t, key, { algorithms: ['ES256'] })).toBe(1);\n",
			[]string{"3 ECC P-256 signature", "2 named RSA signature"}},
	})
	checkNames(t, "a.go", []boundCase{
		{"case", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc a() { switch b { case jwt.SigningMethodRS256: } }\n", []string{"3 named RSA signature"}},
		{"new sizes", "package a\nimport \"crypto/mldsa\"\nfunc a() { switch b { case mldsa.MLDSA44(): }\n if b == mldsa.MLDSA65() { }\n mldsa.GenerateKey(mldsa.MLDSA87()) }\n",
			[]string{"5 ML-DSA 87 key_generation", "3 named ML-DSA 44 signature", "4 named ML-DSA 65 signature"}},
	})
}

func TestUsesThatLookLikeNames(t *testing.T) {
	checkNames(t, "a.rs", []boundCase{
		{"ssh-key", "use ssh_key::{Algorithm, PrivateKey};\nfn a() { PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519);\n ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Rsa { hash: None });\n PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: c }); }\n",
			[]string{"2 Ed25519 key_generation", "3 RSA key_generation", "4 ECC key_generation"}},
		{"another library", "use other::PrivateKey;\nfn a() { PrivateKey::random(&mut rng, Algorithm::Ed25519); }\n", []string{"2 named Ed25519 signature"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"XML", "import javax.xml.crypto.dsig.*;\nclass A { void a() { f.newSignatureMethod(\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\", null);\n f.newSignatureMethod(SignatureMethod.DSA_SHA1, null);\n f.newSignatureMethod(SignatureMethod.ECDSA_SHA256, null);\n f.newSignatureMethod(SignatureMethod.HMAC_SHA1, null);\n f.newSignatureMethod(SignatureMethod.SHA256_RSA_MGF1, null); } }\n",
			[]string{"2 RSA signature", "2 SHA-1 signature", "3 DSA signature", "3 SHA-1 signature", "4 ECC signature", "6 RSA signature"}},
	})
	checkNames(t, "a.py", []boundCase{
		{"authlib", "from authlib.jose import OKPKey, ECKey, RSAKey\nOKPKey.generate_key(\"X25519\", is_private=True)\nOKPKey.generate_key()\nECKey.generate_key('P-384')\nRSAKey.generate_key(key_size=3072)\nOKPKey.generate_key(crv)\n",
			[]string{"2 X25519 key_generation", "3 Ed25519 key_generation", "4 ECC P-384 key_generation", "5 RSA 3072 key_generation", "6 key_generation"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"a size or a curve", "using System.Security.Cryptography;\nclass A { object a = RSA.Create(keySizeInBits: 4096);\n object b = RSA.Create(size);\n object c = ECDsa.Create(curve);\n object d = RSA.Create(parameters); }\n",
			[]string{"2 RSA 4096 key_generation", "3 RSA key_generation", "4 ECC key_generation", "5 RSA key_loading"}},
	})
}

func TestCallsFoundInTheSecondCheck(t *testing.T) {
	checkNames(t, "a.go", []boundCase{
		{"a MAC with an old hash", "package a\nimport (\n\"crypto/hmac\"\n\"crypto/sha1\"\n\"crypto/sha256\"\n)\nvar a = hmac.New(sha1.New, key)\nvar b = hmac.New(sha256.New, key)\nvar c = hmac.Equal(a, b)\n", []string{"7 SHA-1 mac", "8 HMAC-SHA-256 mac"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"reading a key", "import java.security.*;\nclass A { void a() { KeyFactory.getInstance(\"RSA\");\n KeyFactory.getInstance(\"EC\");\n KeyFactory.getInstance(kind);\n KeyFactory.getInstance(\"ML-DSA-65\"); } }\n", []string{"2 RSA key_loading", "3 ECC key_loading", "5 ML-DSA 65 key_loading", "4 key_loading"}},
	})
	checkNames(t, "a.c", []boundCase{
		{"mbedTLS without its header", "#include <stdlib.h>\nint f(void) { return mbedtls_rsa_gen_key(&rsa, f, &c, 2048, 65537); }\n", []string{"2 RSA 2048 key_generation"}},
		{"another library still needs one", "#include <stdlib.h>\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n", nil},
	})
	checkNames(t, "a.rs", []boundCase{
		{"key exchange", "use p256::{ecdh::EphemeralSecret, NistP256};\nfn a() { EphemeralSecret::<NistP256>::generate_from_rng(&mut rng);\n elliptic_curve::ecdh::EphemeralSecret::<C>::generate_from_rng(&mut rng);\n ssh_key::private::RsaKeypair::random(&mut rng, 2048); }\n",
			[]string{"2 ECC P-256 key_establishment", "3 ECC key_establishment", "4 RSA 2048 key_generation"}},
	})
}

func TestUsesThatStayUses(t *testing.T) {
	const tokens = "using Microsoft.IdentityModel.Tokens;\n"
	checkNames(t, "a.rs", []boundCase{
		{"closures", "use jsonwebtoken::{Algorithm, Header};\nfn a() { let a = c.unwrap_or_else(|| Algorithm::RS256);\n let b = c.map(|_| Algorithm::ES256); }\n", []string{"2 RSA signature", "3 ECC P-256 signature"}},
		{"a match that chooses", "use jsonwebtoken::{Algorithm, Header};\nfn a() { Header::new(match k { Kind::Rsa => Algorithm::RS256, Kind::Ec => { Algorithm::ES256 } Kind::C if x => Algorithm::PS256 }); }\n",
			[]string{"2 RSA signature", "2 ECC P-256 signature", "2 RSA signature"}},
		{"assertions", "use jsonwebtoken::{decode, Algorithm, Validation};\nfn a() { assert_eq!(h.alg, Algorithm::RS256);\n let a = matches!(b, Algorithm::ES256 | Algorithm::ES384);\n assert!(decode(&Validation::new(Algorithm::PS256)).is_ok()); }\n",
			[]string{"4 RSA signature", "2 named RSA signature", "3 named ECC P-256 signature", "3 named ECC P-384 signature"}},
		{"tuple", "use jsonwebtoken::Algorithm;\nfn a() { match x { (Algorithm::RS256, _) => 1, _ => 2 } }\n", []string{"2 named RSA signature"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"lambdas", tokens + "services.AddSigner(o => SecurityAlgorithms.RsaSha256, key);\nvar m = new D { [\"a\"] = () => SecurityAlgorithms.EcdsaSha384 };\n", []string{"2 RSA signature", "3 ECC P-384 signature"}},
		{"a switch that chooses", tokens + "var a = new SigningCredentials(key, kind switch {\n K.Rsa => SecurityAlgorithms.RsaSha256,\n K.Ec => SecurityAlgorithms.EcdsaSha256 });\nstring A(K k) => k switch { K.A => SecurityAlgorithms.RsaSha384, _ => null };\n",
			[]string{"3 RSA signature", "4 ECC P-256 signature", "5 RSA signature"}},
		{"a call in an assertion", tokens + "using Jose;\nAssert.Equal(p, JWT.Decode(t, key, JwsAlgorithm.RS256));\nAssert.AreEqual(JwsAlgorithm.ES256, head);\n", []string{"3 RSA signature", "4 named ECC P-256 signature"}},
		{"a key and its signature", tokens + "using System.Security.Cryptography;\nvar a = new SigningCredentials(new RsaSecurityKey(RSA.Create(2048)), SecurityAlgorithms.RsaSha256);\n", []string{"3 RSA 2048 key_generation", "3 RSA signature"}},
		{"case and return", tokens + "switch (k) { case K.A: return SecurityAlgorithms.EcdsaSha256; }\n", []string{"2 ECC P-256 signature"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"a key and its signature", "import io.jsonwebtoken.*;\nimport java.security.KeyFactory;\nclass A { Object a = Jwts.builder().signWith(KeyFactory.getInstance(\"RSA\").generatePrivate(spec), SignatureAlgorithm.RS256); }\n", []string{"3 RSA key_loading", "3 RSA signature"}},
		{"a call in an assertion", "import com.auth0.jwt.algorithms.Algorithm;\nclass A { void a() { assertEquals(\"u\", JWT.require(Algorithm.RSA256(pub, null)).build()); } }\n", []string{"2 RSA signature"}},
		{"two values of a case", "import io.jsonwebtoken.*;\nclass A { int a() { return switch (b) { case SignatureAlgorithm.RS256, SignatureAlgorithm.ES256 -> 1; case C -> f(SignatureAlgorithm.PS256); }; } }\n", []string{"2 RSA signature", "2 named ECC P-256 signature"}},
		{"addresses of XML", "class A { void a() { f.newSignatureMethod(\"http://www.w3.org/2000/09/xmldsig#dsa-sha1\", null);\n f.newSignatureMethod(\"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1\", null);\n f.newSignatureMethod(\"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519\", null);\n f.newSignatureMethod(RSA_SHA256, null); } }\n",
			[]string{"1 DSA signature", "1 SHA-1 signature", "2 RSA signature", "3 Ed25519 signature", "4 RSA signature"}},
	})
	checkNames(t, "a.py", []boundCase{
		{"assert", "from jose import jwt\nassert jwt.decode(t, key, algorithms=[ALGORITHMS.RS256])\nassert KEY\n\n@requires(key=KEY, algorithms=['ES256'])\ndef a(): pass\n", []string{"2 RSA signature", "5 ECC P-256 signature"}},
		{"in and is", "from jose import jwt\nif alg in (ALGORITHMS.RS256, ALGORITHMS.RS384): pass\nif alg is ALGORITHMS.ES256: pass\nalgorithm_ok = head['alg'] == 'PS256'\nmatch alg:\n  case ALGORITHMS.ES384 | ALGORITHMS.ES512: pass\n",
			[]string{"2 named RSA signature", "2 named RSA signature", "3 named ECC P-256 signature", "4 named RSA signature", "6 named ECC P-384 signature", "6 named ECC P-521 signature"}},
		{"defaults", "from joserfc.jwk import OKPKey, ECKey, RSAKey\nOKPKey.generate_key(is_private=True)\nECKey.generate_key()\nRSAKey.generate_key()\nECKey.generate_key(curve)\n", []string{"2 Ed25519 key_generation", "3 ECC P-256 key_generation", "4 RSA 2048 key_generation", "5 ECC key_generation"}},
	})
	checkNames(t, "a.js", []boundCase{
		{"compared texts", "import jwt from 'jsonwebtoken';\nconst algorithmOk = head.alg === 'RS256';\njwt.sign(p, kind === 'ES256' ? a : b, c);\n", []string{"2 named RSA signature", "3 named ECC P-256 signature", "3 signature"}},
		{"a call in expect", "import { Strategy } from 'passport-jwt';\nexpect(() => new Strategy({ algorithms: ['RS256'] })).not.toThrow();\nexpect(issue(user, { algorithm: 'ES256' })).toBeDefined();\n", []string{"2 RSA signature", "3 ECC P-256 signature"}},
	})
	checkNames(t, "a.go", []boundCase{
		{"two values of a case", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc a() { switch b { case x, jwt.SigningMethodES256: c = jwt.SigningMethodRS256 } }\n", []string{"3 RSA signature", "3 named ECC P-256 signature"}},
	})
	checkNames(t, "b.rs", []boundCase{
		{"curves of ssh-key", "use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};\nfn a() { PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 });\n ssh_key::private::EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP256); }\n", []string{"2 ECC P-384 key_generation", "3 ECC P-256 key_generation"}},
		{"DSA alone", "use ssh_key::{Algorithm, PrivateKey};\nfn a() { PrivateKey::random(&mut rng, Algorithm::Dsa); }\n", []string{"2 DSA key_generation"}},
	})
}

// Many equal calls once took minutes, because each was compared with all others.
func TestManyUsesAreQuick(t *testing.T) {
	source := "import io.jsonwebtoken.*;\nclass A { void a() {\n" + strings.Repeat("f.newSignatureMethod(SignatureMethod.RSA_X); x = SignatureAlgorithm.RS256;\n", 100_000) + "} }\n"
	start := time.Now()
	namedMethods(context.Background(), []byte(source), "java", nil, 100)
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestWhatEndsAQuestion(t *testing.T) {
	const tokens, rust = "using Microsoft.IdentityModel.Tokens;\n", "use jsonwebtoken::{Algorithm, Header, encode};\n"
	const script, python = "import jwt from 'jsonwebtoken';\n", "from jose import jwt\n"
	checkNames(t, "a.rs", []boundCase{
		{"else in an arm", rust + "fn a() { Header::new(match k {\n Kind::A => if old { Algorithm::RS256 } else { Algorithm::ES256 },\n Kind::B => Algorithm::PS256 }) }\n",
			[]string{"3 RSA signature", "3 ECC P-256 signature", "4 RSA signature"}},
		{"types with a comma", rust + "fn a() { match k {\n Kind::A => sign_with::<Claims, Key>(Algorithm::RS256),\n Kind::B => Token::<Claims, Key> { alg: Algorithm::ES256 },\n K::D => |a, b| Algorithm::ES384 } }\n",
			[]string{"3 RSA signature", "4 ECC P-256 signature", "5 ECC P-384 signature"}},
		{"names in a wrapper", rust + "fn a() { match s { \"RS256\" => Ok(Algorithm::RS256), _ => b };\n match s { Some(Algorithm::ES256) | None => 2, _ => 3 };\n assert_eq!(v, vec![Algorithm::ES384]);\n match s { K::A => Ok(Algorithm::PS256), _ => c } }\n",
			[]string{"5 RSA signature", "2 named RSA signature", "3 named ECC P-256 signature", "4 named ECC P-384 signature"}},
		{"an arm without a comma", rust + "fn a() { match s { K::A => { b }\n Algorithm::RS256 => 1, _ => 2 } }\n", []string{"3 named RSA signature"}},
		{"a typed call in an assertion", rust + "fn a() { assert_eq!(issue::<Claims>(Algorithm::PS512), x); }\n", []string{"2 RSA signature"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"types with a comma", tokens + "object F(K k) => k switch {\n K.Rsa => new Dictionary<string, object> { [\"alg\"] = SecurityAlgorithms.RsaSha256 },\n K.Ec => Create<EcKey, EcOptions>(SecurityAlgorithms.EcdsaSha256),\n _ => null };\n",
			[]string{"3 RSA signature", "4 ECC P-256 signature"}},
		{"calls in an assertion", tokens + "Assert.Equal(a, Issue<Token>(SecurityAlgorithms.RsaSha384));\nAssert.Equal(a, handlers[0](SecurityAlgorithms.EcdsaSha512));\nAssert.Equal(new List<string>() { SecurityAlgorithms.RsaSha256 }, b);\n",
			[]string{"2 RSA signature", "3 ECC P-521 signature", "4 named RSA signature"}},
	})
	checkNames(t, "a.py", []boundCase{
		{"case as a name", python + "jwt.encode(\n    case,\n    key,\n    'ES384',\n)\nt = [issue(case, ALGORITHMS.ES512) for case in cases]\nfor case in [ALGORITHMS.RS256]:\n    pass\ncase, b = 1, ALGORITHMS.ES256\n",
			[]string{"5 ECC P-384 signature", "7 ECC P-521 signature", "8 RSA signature", "10 ECC P-256 signature"}},
		{"after an assertion", python + "assert key; algorithm = 'ES256'\n", []string{"2 ECC P-256 signature"}},
	})
	checkNames(t, "a.ts", []boundCase{
		{"calls in an assertion", script + "expect(await issue<Token>(user, { algorithm: 'RS256' })).toBeDefined();\nexpect(signer?.({ algorithm: 'ES384' })).toBeDefined();\nexpect((await signer)({ algorithm: 'ES256' })).toBeDefined();\n",
			[]string{"2 RSA signature", "3 ECC P-384 signature", "4 ECC P-256 signature"}},
		{"code in an assertion", script + "expect(() => { const options = { algorithm: 'ES256' }; jwt.sign(p, k, options); }).not.toThrow();\nexpect({ algorithm: 'RS256' }).toEqual(b);\n",
			[]string{"2 ECC P-256 signature", "3 named RSA signature"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"a MAC for XML", "class A { void a() { f.newSignatureMethod(\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\", null); } }\n", []string{"1 named HMAC-SHA-1 mac"}},
	})
}
