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
		{"import", "import jwt from 'jsonwebtoken';\njwt.sign(p, key, { algorithm: \"EdDSA\" });\n", []string{"2 Ed25519 signature"}},
		{"options apart", jwt + "const options = { algorithm: 'RS512', expiresIn: '1h' };\njwt.sign(p, key, options);\n", []string{"2 RSA signature"}},
		{"a constant", jwt + "const ALGORITHM = 'ES384';\njwt.sign(p, key, { algorithm: ALGORITHM });\n", []string{"2 ECC P-384 signature"}},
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
		{"old hash", "crypto.subtle.digest('SHA-1', data);\ncrypto.subtle.digest('SHA-256', data);\n", []string{"1 SHA-1 unknown"}},
		{"new method", "crypto.subtle.generateKey({ name: 'ML-KEM-768' }, true, ['encapsulateKey']);\n", []string{"1 ML-KEM 768 key_generation"}},
		{"AES", "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\n", nil},
		{"another object", "keys.generateKey({ name: 'ECDSA' });\n", nil},
	}
	checkNames(t, "a.js", cases)
	checkNames(t, "a.ts", cases)
}

func TestLoginTokensInOtherLanguages(t *testing.T) {
	checkNames(t, "a.py", []boundCase{
		{"PyJWT", "import jwt\nALGORITHM = \"RS256\"\njwt.encode(p, key, algorithm=\"ES256\")\njwt.decode(t, key, algorithms=[\"EdDSA\"])\njwt.encode(p, key, headers={\"alg\": 'PS256'})\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature", "4 Ed25519 signature", "5 RSA signature"}},
		{"python-jose", "from jose import jwt\nfrom jose.constants import ALGORITHMS\njwt.encode(p, key, algorithm=ALGORITHMS.RS256)\n", []string{"3 RSA signature"}},
		{"another package", "import jwtools\njwtools.encode(p, key, algorithm=\"RS256\")\n", []string{"2 named RSA signature"}},
		{"a typed constant", "import jwt\nALGORITHM: str = 'RS256'\n", []string{"2 RSA signature"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"jjwt", "import io.jsonwebtoken.SignatureAlgorithm;\nclass A { void f() { Jwts.builder().signWith(key, SignatureAlgorithm.RS256); Jwts.builder().signWith(key, Jwts.SIG.ES384); } }\n",
			[]string{"2 RSA signature", "2 ECC P-384 signature"}},
		{"java-jwt", "import com.auth0.jwt.algorithms.Algorithm;\nclass A { Object a = Algorithm.RSA256(pub, priv);\n Object b = Algorithm.ECDSA256(pub, priv);\n Object c = Algorithm.HMAC256(secret); }\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature"}},
		{"Nimbus", "import com.nimbusds.jose.*;\nclass A { Object a = new JWSHeader(JWSAlgorithm.PS256); }\n", []string{"2 RSA signature"}},
		{"another Algorithm", "import shop.Algorithm;\nclass A { Object a = Algorithm.RS256; }\n", []string{"2 named RSA signature"}},
		{"one finding, not two", "import java.security.*;\nclass A { void f() throws Exception { Signature.getInstance(\"SHA256withRSA\"); } }\n", []string{"2 RSA signature"}},
		{"a constant of another class", "import java.security.*;\nclass A { void f() throws Exception { KeyPairGenerator.getInstance(KeyUtils.RSA_ALGORITHM); KeyPairGenerator.getInstance(KeyUtils.CHOSEN); } }\n",
			[]string{"2 RSA unknown", "2 unknown"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"Microsoft", "using Microsoft.IdentityModel.Tokens;\nclass A { object a = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);\n object b = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384);\n object c = new SigningCredentials(key, SecurityAlgorithms.HmacSha256); }\n",
			[]string{"2 RSA signature", "3 ECC P-384 signature"}},
	})
	checkNames(t, "a.go", []boundCase{
		{"golang-jwt", "package a\n\nimport \"github.com/golang-jwt/jwt/v5\"\n\nvar a = jwt.NewWithClaims(jwt.SigningMethodES256, c)\nvar b = jwt.New(jwt.SigningMethodRS256)\nvar d = jwt.New(jwt.SigningMethodHS256)\n",
			[]string{"5 ECC P-256 signature", "6 RSA signature"}},
		{"go-jose", "package a\n\nimport jose \"github.com/go-jose/go-jose/v4\"\n\nvar a = jose.SigningKey{Algorithm: jose.PS256, Key: k}\nvar b = jose.Recipient{Algorithm: jose.RSA_OAEP, Key: k}\n",
			[]string{"5 RSA signature", "6 RSA unknown"}},
	})
	checkNames(t, "a.rs", []boundCase{
		{"jsonwebtoken", "use jsonwebtoken::{Algorithm, Header, Validation};\nfn f() { let h = Header::new(Algorithm::RS256); let mut v = Validation::default();\n v.algorithms = vec![Algorithm::ES256]; }\n",
			[]string{"2 RSA signature", "3 ECC P-256 signature"}},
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
				namedMethods(context.Background(), []byte(source), language, nil)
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
