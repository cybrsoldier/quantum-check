// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

func TestPostQuantumNames(t *testing.T) {
	for text, want := range map[string]string{
		"ML-KEM": "ML-KEM", "ml-kem-768": "ML-KEM 768", "ml_kem1024": "ML-KEM 1024", "MLKEM512": "ML-KEM 512",
		"ML-DSA-65": "ML-DSA 65", "ml_dsa87": "ML-DSA 87", "MLDSA44": "ML-DSA 44",
		"slh-dsa-sha2-128s": "SLH-DSA SHA2-128s", "slh_dsa_shake_256f": "SLH-DSA SHAKE-256f", "SLH_DSA_PURE_SHA2_192F": "SLH-DSA SHA2-192f", "SLH-DSA": "SLH-DSA",
		"Kyber768": "Kyber 768", "Dilithium3": "Dilithium 3", "SPHINCS+-SHA2-128f-simple": "SPHINCS+ SHA2-128f", "SPHINCSPlus": "SPHINCS+",
		"ML-KEM-769": "", "ML-KEM-768-ipd": "", "ML-DSA-65-with-SHA512": "ML-DSA 65", "SLH-DSA-SHA2-128S-WITH-SHA256": "SLH-DSA SHA2-128s", "MLDSA65-RSA3072-PSS-SHA512": "", "X-ML-KEM-768": "", "SLH-DSA-SHA2-128": "", "Kyber": "Kyber", "KYBERCRYSTALS": "", "HQC-128": "", "": "", "RSA": "",
	} {
		rule, known := postQuantumMethod(text)
		if got := strings.TrimSpace(rule.algorithm + " " + rule.parameter); got != want || known != (want != "") {
			t.Errorf("%s: got %q %v, want %q", text, got, known, want)
		}
		if known && (rule.result != engine.Unknown || engine.NamesNewMethod(rule.observation("go", 1)) != engine.NewMethod(rule.algorithm)) {
			t.Errorf("%s: %+v", text, rule)
		}
	}
}

func TestNewMethodsInPython(t *testing.T) {
	const from = "from cryptography.hazmat.primitives.asymmetric import "
	checkBound(t, "input.py", []boundCase{
		{"ML-KEM and ML-DSA", from + "mlkem, mldsa\na = mlkem.MLKEM768PrivateKey.generate()\nb = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)\n", []string{"2 ML-KEM 768 key_generation unknown", "3 ML-DSA 65 key_loading unknown"}},
		{"the class itself", from[:len(from)-8] + ".mldsa import MLDSA87PrivateKey\npair: MLDSA87PrivateKey = MLDSA87PrivateKey.generate()\n", []string{"2 ML-DSA 87 key_generation unknown"}},
		{"liboqs", "import oqs\nwith oqs.KeyEncapsulation('ML-KEM-512') as client:\n    pass\nsigner = oqs.Signature(\"Dilithium3\", key)\nother = oqs.Signature('Falcon-512')\nkind = oqs.KeyEncapsulation(name)\n",
			[]string{"2 ML-KEM 512 key_establishment unknown", "4 Dilithium 3 signature unknown", "6 unknown unknown"}},
		{"together with X25519", from + "mlkem, x25519, rsa\na = x25519.X25519PrivateKey.generate()\nb = mlkem.MLKEM768PrivateKey.generate()\nc = rsa.generate_private_key(65537, 2048)\n",
			[]string{"2 X25519 key_generation unknown", "3 ML-KEM 768 key_generation unknown", "4 RSA 2048 key_generation at_risk"}},
		{"a signature beside an elliptic curve", from + "mldsa, ec, x25519\nmldsa.MLDSA44PrivateKey.generate()\nec.generate_private_key(ec.SECP256R1())\nx25519.X25519PrivateKey.generate()\n",
			[]string{"2 ML-DSA 44 key_generation unknown", "3 ECC P-256 key_generation at_risk", "4 X25519 key_generation at_risk"}},
		{"Diffie-Hellman", from + "dh\na = dh.generate_parameters(generator=2, key_size=3072)\nb = dh.generate_parameters(2, 2048)\nc = dh.DHParameterNumbers(p, g)\n",
			[]string{"2 DH 3072 key_establishment at_risk", "3 DH 2048 key_establishment at_risk", "4 DH key_establishment at_risk"}},
		{"PyCryptodome agreement", "from Crypto.Protocol.DH import key_agreement\nkey_agreement(static_priv=a, static_pub=b, kdf=k)\n", []string{"2 ECC key_establishment at_risk"}},
		{"the other side", from + "mlkem, x25519, mldsa\nsecret, sent = mlkem.MLKEM768PublicKey.from_public_bytes(peer).encapsulate()\nx25519.X25519PrivateKey.generate()\nmldsa.MLDSA65PublicKey.from_public_bytes(b)\n",
			[]string{"2 ML-KEM 768 key_loading unknown", "3 X25519 key_generation unknown", "4 ML-DSA 65 key_loading unknown"}},
		{"a name that can be something else", from + "dh, x25519\nimport oqs\ndef f(oqs): oqs.KeyEncapsulation('ML-KEM-768')\ndh.generate_parameters(2, 1024)\nx25519.X25519PrivateKey.generate()\n",
			[]string{"3 ML-KEM 768 key_establishment unknown", "4 DH 1024 key_establishment at_risk", "5 X25519 key_generation at_risk"}},
		{"another library", "from company import mlkem, oqs\nmlkem.MLKEM768PrivateKey.generate()\noqs.Signature('ML-DSA-65')\n", nil},
		{"only text", "note = 'ML-KEM-768 and Diffie-Hellman'\n# oqs.Signature('ML-DSA-65')\n", nil},
	})
}

func TestNewMethodsInJava(t *testing.T) {
	const head = "import java.security.*; import javax.crypto.*;\n"
	checkBound(t, "Input.java", []boundCase{
		{"standards", head + "class A { Object a = KeyPairGenerator.getInstance(\"ML-KEM-768\"); Object b = KEM.getInstance(\"ML-KEM\");\n Object c = Signature.getInstance(\"ML-DSA-65\"); Object d = KeyPairGenerator.getInstance(\"SLH-DSA-SHA2-128S\"); }\n",
			[]string{"2 ML-KEM 768 key_generation unknown", "2 ML-KEM key_establishment unknown", "3 ML-DSA 65 signature unknown", "3 SLH-DSA SHA2-128s key_generation unknown"}},
		{"drafts", head + "class A { Object a = KeyPairGenerator.getInstance(\"Kyber\", \"BCPQC\"); Object b = Signature.getInstance(\"Dilithium\"); }\n", []string{"2 Kyber key_generation unknown", "2 Dilithium signature unknown"}},
		{"Diffie-Hellman", head + "class A { Object a = KeyPairGenerator.getInstance(\"DiffieHellman\"); Object b = KeyAgreement.getInstance(\"DH\"); Object c = KeyAgreement.getInstance(\"DHwithSHA256KDF\"); }\n",
			[]string{"2 DH key_establishment at_risk", "2 DH key_establishment at_risk", "2 DH key_establishment at_risk"}},
		{"keys that only agree", head + "class A { Object a = KeyPairGenerator.getInstance(\"XDH\"); Object b = KEM.getInstance(\"DHKEM\"); }\n", []string{"2 ECC key_establishment at_risk", "2 ECC key_establishment at_risk"}},
		{"both together", head + "class A { Object a = KeyAgreement.getInstance(\"X25519\"); Object b = KEM.getInstance(\"ML-KEM-1024\"); Object c = Cipher.getInstance(\"RSA/ECB/PKCS1Padding\"); }\n",
			[]string{"2 X25519 key_establishment unknown", "2 ML-KEM 1024 key_establishment unknown", "2 RSA unknown at_risk"}},
		{"no import", "class A { Object a = KeyPairGenerator.getInstance(\"DH\"); Object b = KeyPairGenerator.getInstance(\"ML-KEM\"); Object c = KEM.getInstance(\"ML-KEM\"); }\n", []string{"1 DH unknown unknown", "1 ML-KEM unknown unknown"}},
		{"joined names", head + "class A { Object a = KeyAgreement.getInstance(\"DH\" + kdf);\n Object b = KeyAgreement.getInstance(\"DiffieHellman\".concat(x));\n Object c = KEM.getInstance(\"ML-KEM\" + \"-768\");\n Object d = KeyAgreement.getInstance(\"ECDH\" + x); }\n",
			[]string{"2 DH key_establishment unknown", "3 DH key_establishment unknown", "4 ML-KEM key_establishment unknown", "5 key_establishment unknown"}},
		{"longer names", head + "class A { Object a = KeyAgreement.getInstance(\"X25519withSHA256KDF\"); Object b = KeyAgreement.getInstance(\"DHUwithSHA256KDF\"); Object c = KeyAgreement.getInstance(\"ECDHCwithSHA1KDF\"); Object d = Signature.getInstance(\"ML-DSA-65-WITH-SHA512\"); }\n",
			[]string{"2 X25519 key_establishment at_risk", "2 DH key_establishment at_risk", "2 ECC key_establishment at_risk", "2 ML-DSA 65 signature unknown"}},
		{"Bouncy Castle", head + "class A { Object a = KeyGenerator.getInstance(\"ML-KEM-768\", \"BC\"); Object b = KeyGenerator.getInstance(\"AES\"); Object c = KeyGenerator.getInstance(kind); }\n", []string{"2 ML-KEM 768 key_establishment unknown", "2 AES key_generation unknown", "2 key_generation unknown"}},
		{"a class of its own", "import com.fake.KeyPairGenerator;\nclass A { Object a = KeyPairGenerator.getInstance(\"ML-KEM\"); }\n", []string{"2 ML-KEM unknown unknown"}},
		{"a name that is not known", head + "class A { Object a = KEM.getInstance(name); Object b = KEM.getInstance(\"HQC\"); }\n", []string{"2 key_establishment unknown"}},
	})
}

func TestNewMethodsInScripts(t *testing.T) {
	cases := []boundCase{
		{"Node.js", "import crypto, { generateKeyPairSync } from 'node:crypto';\ngenerateKeyPairSync('ml-kem-768');\ncrypto.generateKeyPair('ml-dsa-65', {}, done);\ngenerateKeyPairSync('slh-dsa-shake-256s');\n",
			[]string{"2 ML-KEM 768 key_generation unknown", "3 ML-DSA 65 key_generation unknown", "4 SLH-DSA SHAKE-256s key_generation unknown"}},
		{"Diffie-Hellman", "import * as crypto from 'crypto';\ncrypto.createDiffieHellman(2048);\ncrypto.getDiffieHellman('modp14');\ncrypto.createDiffieHellmanGroup(\"modp18\");\ncrypto.createDiffieHellman(prime);\ncrypto.generateKeyPairSync('dh', { group: 'modp14' });\n",
			[]string{"2 DH 2048 key_establishment at_risk", "3 DH 2048 key_establishment at_risk", "4 DH 8192 key_establishment at_risk", "5 DH key_establishment at_risk", "6 DH key_establishment at_risk"}},
		{"DSA", "import crypto from 'crypto';\ncrypto.generateKeyPairSync('dsa', { modulusLength: 2048 });\n", []string{"2 DSA 2048 key_generation at_risk"}},
		{"noble", "import { ml_kem768, ml_kem1024 as big } from '@noble/post-quantum/ml-kem.js';\nimport { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa';\nimport { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';\nml_kem768.keygen();\nbig.encapsulate(key);\nslh_dsa_sha2_128s.sign(a, b);\nml_kem768_x25519.keygen();\nml_kem768.info();\n",
			[]string{"4 ML-KEM 768 key_generation unknown", "5 ML-KEM 1024 key_establishment unknown", "6 SLH-DSA SHA2-128s signature unknown", "7 ML-KEM 768 key_generation unknown"}},
		{"noble with require", "const { ml_dsa65: signer } = require('@noble/post-quantum/ml-dsa.js');\nsigner.sign(a, b);\n", []string{"2 ML-DSA 65 signature unknown"}},
		{"both together", "import crypto from 'crypto';\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\ncrypto.generateKeyPairSync('x25519'); crypto.createECDH('prime256v1'); crypto.generateKeyPairSync('ec');\nml_kem768.keygen();\n",
			[]string{"3 ECC x25519 key_generation unknown", "3 ECC P-256 key_establishment unknown", "3 ECC key_generation at_risk", "4 ML-KEM 768 key_generation unknown"}},
		{"never together", "import crypto from 'crypto';\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\ncrypto.getDiffieHellman('modp2');\ncrypto.createECDH('secp256k1');\ncrypto.generateKeyPairSync('rsa');\nml_kem768.keygen();\n",
			[]string{"3 DH 1024 key_establishment at_risk", "4 ECC secp256k1 key_establishment at_risk", "5 RSA key_generation at_risk", "6 ML-KEM 768 key_generation unknown"}},
		{"the same call twice", "import { createDiffieHellman, getDiffieHellman } from 'crypto';\nconst a = createDiffieHellman(2048);\nconst b = createDiffieHellman(2048);\nconst c = getDiffieHellman('modp14'), d = getDiffieHellman('modp14');\n",
			[]string{"2 DH 2048 key_establishment at_risk", "3 DH 2048 key_establishment at_risk", "4 DH 2048 key_establishment at_risk", "4 DH 2048 key_establishment at_risk"}},
		{"a whole noble module", "import * as kem from '@noble/post-quantum/ml-kem.js';\nimport { QSF_ml_kem768_p256 as q, XWing } from '@noble/post-quantum/hybrid.js';\nkem.ml_kem512.keygen(); kem.other.keygen(); kem.keygen();\nq.encapsulate(k); XWing.keygen();\n",
			[]string{"3 ML-KEM 512 key_generation unknown", "4 ML-KEM 768 key_establishment unknown", "4 ML-KEM 768 key_generation unknown"}},
		{"a whole noble module with require", "const kem = require('@noble/post-quantum/ml-kem.js');\nkem.ml_kem1024.decapsulate(a, b);\n", []string{"2 ML-KEM 1024 key_establishment unknown"}},
		{"another module", "import { ml_kem768 } from './ml-kem.js';\nimport { sign, ml_dsa65 } from '@company/post-quantum/ml-dsa.js';\nml_kem768.keygen(); ml_dsa65.sign(a); sign(b);\n", nil},
		{"only imported", "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nconst note = \"ml_kem768.keygen()\";\n", nil},
		{"Node.js has sign too", "import { sign, verify } from 'crypto';\nsign('sha256', data, key); verify(null, data, key, mark);\n", []string{"2 signature unknown"}},
	}
	checkBound(t, "input.ts", cases)
	checkBound(t, "input.tsx", cases)
	checkBound(t, "input.jsx", cases)
	// The JavaScript reader works by itself and says the same.
	checkBound(t, "input.mjs", cases)
	checkBound(t, "input.ts", []boundCase{
		{"name used again", "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nfunction f(ml_kem768: Fake) { ml_kem768.keygen(); }\n", []string{"2 ML-KEM 768 key_generation unknown"}},
		{"no import", "crypto.generateKeyPairSync('dh'); crypto.generateKeyPairSync('ml-kem-768');\n", []string{"1 DH unknown unknown", "1 ML-KEM unknown unknown"}},
	})
}

func TestNewMethodsInGo(t *testing.T) {
	file := func(imports, body string) string {
		return "package a\nimport (" + imports + ")\nfunc f() {\n" + body + "\n}\n"
	}
	checkBound(t, "input.go", []boundCase{
		{"standard library", file(`"crypto/mlkem"; "crypto/mldsa"; "crypto/hpke"`, "mlkem.GenerateKey1024(); mlkem.NewEncapsulationKey768(b)\nmldsa.GenerateKey(mldsa.MLDSA65()); mldsa.Verify(p, m, s, nil)\nhpke.MLKEM768X25519()"),
			[]string{"4 ML-KEM 1024 key_generation unknown", "4 ML-KEM 768 key_loading unknown", "5 ML-DSA 65 key_generation unknown", "5 ML-DSA signature unknown", "6 ML-KEM 768 key_establishment unknown"}},
		{"CIRCL", file(`"github.com/cloudflare/circl/kem/mlkem/mlkem768"; "github.com/cloudflare/circl/sign/dilithium/mode3"; k "github.com/cloudflare/circl/kem/kyber/kyber512"; "github.com/cloudflare/circl/sign/slhdsa"`,
			"mlkem768.GenerateKeyPair(r); mode3.GenerateKey(r); k.Scheme(); slhdsa.GenerateKey(r, slhdsa.SHA2_128s)"),
			[]string{"4 ML-KEM 768 key_generation unknown", "4 Dilithium 3 key_generation unknown", "4 Kyber 512 key_establishment unknown", "4 SLH-DSA key_generation unknown"}},
		{"TLS settings", file(`"crypto/tls"`, "_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024}}"), []string{"4 X25519MLKEM768 key_establishment unknown", "4 ML-KEM 1024 key_establishment unknown"}},
		{"together with a draft", file(`"crypto/ecdh"; "github.com/cloudflare/circl/kem/kyber/kyber768"`, "ecdh.X25519(); kyber768.Scheme()"), []string{"4 X25519 key_establishment unknown", "4 Kyber 768 key_establishment unknown"}},
		{"only its types", file(`"crypto/ecdh"; "crypto/mlkem"`, "var pk *mlkem.EncapsulationKey768; pk.Encapsulate(); ecdh.X25519()"), []string{"4 X25519 key_establishment unknown", "4 ML-KEM 768 key_establishment unknown"}},
		{"only a TLS setting", file(`"crypto/ecdh"; "crypto/tls"`, "if id != tls.X25519MLKEM768 { ecdh.P256() }"), []string{"4 X25519MLKEM768 key_establishment unknown", "4 ECC P-256 key_establishment at_risk"}},
		{"another tls", "package a\nimport \"crypto/tls\"\nfunc f(tls fake) { _ = tls.X25519MLKEM768 }\n", []string{"3 X25519MLKEM768 key_establishment unknown"}},
		{"by name", file(`"github.com/cloudflare/circl/kem/schemes"; s "github.com/cloudflare/circl/sign/schemes"; "github.com/cloudflare/circl/kem/hybrid"`, "schemes.ByName(\"ML-KEM-768\"); s.ByName(\"ML-DSA-65\"); s.ByName(\"Ed448\"); schemes.ByName(x); schemes.ByName(\"X25519MLKEM768\"); hybrid.X25519MLKEM768()"),
			[]string{"4 ML-KEM 768 key_establishment unknown", "4 ML-DSA 65 signature unknown", "4 unknown unknown", "4 X25519MLKEM768 key_establishment unknown", "4 ML-KEM 768 key_establishment unknown"}},
		{"a curve library with the name of the draft", file(`"crypto/ecdh"; "go.dedis.ch/kyber/v3"; "go.dedis.ch/kyber/v3/group/edwards25519"`, "var s kyber.Scalar; edwards25519.NewBlakeSHA256Ed25519(); ecdh.P256()"), []string{"4 ECC P-256 key_establishment at_risk"}},
		{"only the types of the draft", file(`"crypto/ecdh"; "github.com/cloudflare/circl/kem/kyber/kyber768"`, "var pk kyber768.PublicKey; ecdh.X25519()"), []string{"4 X25519 key_establishment unknown"}},
		{"ML-DSA without a size", file(`"crypto/mldsa"`, "mldsa.GenerateKey(size); mldsa.NewPublicKey(mldsa.MLDSA44(), b)\nmldsa.Verify(key.PublicKey(), m, s, nil); mldsa.GenerateKey(cfg.Params())"),
			[]string{"4 ML-DSA key_generation unknown", "4 ML-DSA 44 key_loading unknown", "5 ML-DSA signature unknown", "5 ML-DSA key_generation unknown"}},
		{"another package", file(`"company/crypto/mlkem"; tls "company/tls"`, "mlkem.GenerateKey768(); _ = tls.X25519MLKEM768"), nil},
	})
}

// New methods get their own part in the text, so nobody takes them for a risk.
func TestNewMethodsInTheReport(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	for _, name := range []string{"ML-KEM-768", "Kyber768", "SLH-DSA-SHA2-128s"} {
		rule, _ := postQuantumMethod(name)
		run.Add(rule.observation("go", 1))
	}
	run.Add(diffieHellman(2048).observation("go", 2))
	run.Add(sourceCue("java", "ML-DSA", 3)) // Found by text only, so it is not certain.
	run.Skip("broken.js", "JavaScript syntax could not be fully parsed")
	var text strings.Builder
	if err := report.Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(text.String(), "\n\n")
	heads := []string{}
	for _, part := range parts {
		head, _, _ := strings.Cut(part, "\n")
		heads = append(heads, head)
	}
	if want := []string{"ready", "at risk from quantum", "new_method", "unknown"}; !slices.Equal(heads[1:5], want) ||
		!strings.Contains(parts[2], "· DH ") || !strings.Contains(parts[3], "· ML-KEM ") || !strings.Contains(parts[3], "· SLH-DSA ") ||
		strings.Contains(parts[3], "Kyber") || strings.Contains(parts[3], "broken.js") || !strings.Contains(parts[4], "· Kyber ") || !strings.Contains(parts[4], "broken.js") ||
		!strings.Contains(parts[4], "ML-DSA") || strings.Contains(parts[3], "ML-DSA") {
		t.Fatal(text.String())
	}
	raw, err := cbom.Build(run)
	if err != nil || strings.Count(string(raw), `"primitive": "kem"`) != 2 || strings.Count(string(raw), `"primitive": "signature"`) != 2 || !strings.Contains(string(raw), `"value": "partial"`) ||
		strings.Count(string(raw), `"primitive": "key-agree"`) != 1 || !strings.Contains(string(raw), `"quantum-check:rules"`) {
		t.Fatalf("%v %s", err, raw)
	}
	// A new method alone is nothing to look into. A draft is.
	for name, want := range map[string]int{"ML-KEM-768": 0, "Kyber768": 2} {
		one := engine.NewRun("code", "synthetic", "test")
		rule, _ := postQuantumMethod(name)
		one.Add(rule.observation("go", 1))
		if got := one.Status(true); got != want {
			t.Errorf("%s alone: status %d, want %d", name, got, want)
		}
	}
	// Without one, the report has the three parts it always had.
	plain := engine.NewRun("code", "synthetic", "test")
	text.Reset()
	if err := report.Write(&text, plain, "text"); err != nil || strings.Contains(text.String(), "new_method") {
		t.Fatal(err, text.String())
	}
}

// A scan that stops at its limit rates what it has in the same way.
func TestNewMethodsAtTheLimit(t *testing.T) {
	source := "import crypto from 'crypto';\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nml_kem768.keygen();\ncrypto.createECDH('prime256v1');\ncrypto.createHash('md5');\n"
	script, _, _ := scanJavaScript([]byte(source), 2)
	typed, overflow, _ := boundedSource(context.Background(), "typescript")([]byte(source), 2)
	if len(script) != 2 || len(typed) != 2 || !overflow || script[1].Result != engine.Unknown || typed[1].Result != engine.Unknown {
		t.Fatalf("%+v %+v", script, typed)
	}
}
