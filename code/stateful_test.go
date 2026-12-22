// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

func TestStatefulNames(t *testing.T) {
	for text, want := range map[string]string{
		"LMS": "LMS", "HSS": "LMS", "HSS/LMS": "LMS", "HSS-LMS": "LMS", "lms_sha256_h10_w4_h5_w8": "LMS", "LMS_SHA256_M32_H10": "LMS", "LMS_SHAKE_M24_H5": "LMS",
		"XMSS": "XMSS", "XMSSMT": "XMSS MT", "XMSS^MT": "XMSS MT", "XMSS-SHA2_10_256": "XMSS", "XMSSMT-SHA2_20/2_256": "XMSS MT", "xmss_shake256_h16_192": "XMSS",
		"xmssmt_sha256_h60_12": "XMSS MT", "XMSS-SHA256": "XMSS", "SHA256withXMSS": "XMSS", "SHA512withXMSSMT-SHA512": "XMSS MT",
		"LM": "", "LMSX": "", "LMS course": "", "LMS_API_KEY": "", "HSSX": "", "HSS_ID": "", "XMSSX": "", "SHA256": "", "SHA256withRSA": "", "XMSS-SHA2_10_256_KEY": "",
	} {
		rule, known := postQuantumMethod(text)
		if got := strings.TrimSpace(rule.algorithm + " " + rule.parameter); got != want || known != (want != "") {
			t.Errorf("%s: got %q %v, want %q", text, got, known, want)
		}
		if known && (rule.reason != engine.StatefulReason || rule.result != engine.Unknown || rule.purpose != "signature" || (rule.variant != "") != strings.Contains(text, "with")) {
			t.Errorf("%s: %+v", text, rule)
		}
	}
}

func TestStatefulInC(t *testing.T) {
	checkBound(t, "input.c", []boundCase{
		{"wolfSSL", "#include <wolfssl/wolfcrypt/wc_lms.h>\n#include <wolfssl/wolfcrypt/wc_xmss.h>\nvoid f(void) {\n  wc_LmsKey_MakeKey(&k, &rng);\n  wc_LmsKey_Verify(&k, s, n, m, l);\n  wc_LmsKey_Reload(&k);\n" +
			"  wc_XmssKey_SetParamStr(&x, \"XMSSMT-SHA2_20/2_256\");\n  wc_XmssKey_Sign(&x, s, &n, m, l);\n  wc_LmsKey_Free(&k);\n}\n",
			[]string{"4 LMS key_generation unknown", "5 LMS signature unknown", "6 LMS key_loading unknown", "7 XMSS MT signature unknown", "8 XMSS signature unknown"}},
		{"liboqs", "#include <oqs/oqs.h>\nvoid f(void) {\n  OQS_SIG_STFL_new(OQS_SIG_STFL_alg_lms_sha256_h10_w4);\n  OQS_SIG_STFL_new(\"XMSS-SHA2_10_256\");\n  OQS_SIG_STFL_new(OQS_SIG_STFL_alg_xmssmt_sha256_h20_2);\n  OQS_SIG_STFL_new(name);\n}\n",
			[]string{"3 LMS signature unknown", "4 XMSS signature unknown", "5 XMSS MT signature unknown", "6 unknown unknown"}},
		{"Mbed TLS", "#include \"mbedtls/lms.h\"\nvoid f(void) {\n  mbedtls_lms_import_public_key(&k, p, n);\n  mbedtls_lms_verify(&k, m, l, s, n);\n}\n",
			[]string{"3 LMS key_loading unknown", "4 LMS signature unknown"}},
		{"OpenSSL", "#include <openssl/evp.h>\nvoid f(void) {\n  EVP_PKEY_CTX_new_from_name(ctx, \"LMS\", props);\n}\n", []string{"3 LMS signature unknown"}},
		{"Windows", "#include <windows.h>\n#include <bcrypt.h>\nvoid f(void) {\n  BCryptOpenAlgorithmProvider(&h, BCRYPT_LMS_ALGORITHM, NULL, 0);\n  BCryptOpenAlgorithmProvider(&h, L\"XMSS\", NULL, 0);\n}\n",
			[]string{"4 LMS signature unknown", "5 XMSS signature unknown"}},
		{"hash-sigs", "#include \"hss.h\"\nvoid f(void) {\n  hss_generate_private_key(r, l, a, b, u, c, p, n, x, y, i);\n  hss_validate_signature(p, m, l, s, n, i);\n}\n",
			[]string{"3 LMS key_generation unknown", "4 LMS signature unknown"}},
		{"xmss-reference", "#include \"xmss.h\"\nvoid f(void) {\n  xmss_keypair(p, s, oid);\n  xmssmt_sign(s, o, &n, m, l);\n}\n", []string{"3 XMSS key_generation unknown", "4 XMSS MT signature unknown"}},
		{"no library", "void f(void) {\n  hss_validate_signature(p, m, l, s, n, i);\n  xmss_sign(s, o, &n, m, l);\n}\n", nil},
		{"another library", "#include \"lms/course.h\"\nvoid f(void) {\n  lms_sign(a);\n  const char *site = \"LMS\";\n}\n", nil},
	})
}

func TestStatefulInJava(t *testing.T) {
	const head = "import java.security.*;\n"
	checkBound(t, "Input.java", []boundCase{
		{"by name", head + "class A { Object a = KeyPairGenerator.getInstance(\"LMS\", \"BC\");\n Object b = Signature.getInstance(\"HSS/LMS\");\n Object c = KeyFactory.getInstance(\"HSS/LMS\");\n Object d = Signature.getInstance(\"SHA256withXMSSMT\"); }\n",
			[]string{"2 LMS key_generation unknown", "3 LMS signature unknown", "4 LMS key_loading unknown", "5 XMSS MT signature unknown"}},
		{"Bouncy Castle", "import org.bouncycastle.pqc.crypto.lms.*;\nimport org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner;\nimport org.bouncycastle.crypto.signers.XMSSSigner;\nclass A { Object a = new HSSKeyPairGenerator();\n Object b = new LMSSigner();\n Object c = new XMSSMTSigner();\n Object d = new XMSSSigner(); }\n",
			[]string{"4 LMS key_generation unknown", "5 LMS signature unknown", "6 XMSS MT signature unknown", "7 XMSS signature unknown"}},
		{"another library", "import com.school.lms.LMSSigner;\nclass A { Object a = new LMSSigner(); String b = \"LMS\"; }\n", nil},
	})
}

func TestStatefulInOtherLanguages(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"Bouncy Castle", "using Org.BouncyCastle.Pqc.Crypto.Lms;\nusing Org.BouncyCastle.Security;\nclass A {\n object a = new LmsKeyPairGenerator();\n object b = new HssSigner();\n object c = SignerUtilities.GetSigner(\"LMS\");\n}\n",
			[]string{"4 LMS key_generation unknown", "5 LMS signature unknown", "6 LMS signature unknown"}},
		{"another library", "using School.Lms;\nclass A {\n object a = new LmsSigner();\n}\n", nil},
	})
	checkBound(t, "input.py", []boundCase{
		{"hsslms", "from hsslms import HSS_Priv, LMS_Pub\nkey = HSS_Priv(kinds, one)\npub = LMS_Pub(data)\n", []string{"2 LMS key_generation unknown", "3 LMS key_loading unknown"}},
		{"pyhsslms", "import pyhsslms\npyhsslms.HssLmsPrivateKey.genkey('k')\nkey = pyhsslms.HssLmsPublicKey('k')\n", []string{"2 LMS key_generation unknown", "3 LMS key_loading unknown"}},
		{"liboqs", "import oqs\noqs.StatefulSignature('LMS_SHA256_H10_W4')\noqs.StatefulSignature('XMSSMT-SHA2_20/2_256')\noqs.StatefulSignature(name)\n",
			[]string{"2 LMS signature unknown", "3 XMSS MT signature unknown", "4 unknown unknown"}},
		{"another library", "from lms import LMS_Priv\nkey = LMS_Priv(a)\nLMS = 'LMS'\n", nil},
	})
	checkBound(t, "input.go", []boundCase{
		{"libraries", "package a\nimport (\"github.com/trailofbits/lms-go/lms/lms\"; \"github.com/bwesterb/go-xmssmt\"; x \"github.com/bwesterb/go-xmssmt\")\nfunc f() {\n lms.NewPrivateKey(a, b)\n lms.LmsPublicKeyFromBytes(b)\n xmssmt.GenerateKeyPair(n, p)\n x.Verify(p, s, m)\n}\n",
			[]string{"4 LMS key_generation unknown", "5 LMS key_loading unknown", "6 XMSS key_generation unknown", "7 XMSS signature unknown"}},
		{"another library", "package a\nimport \"example.com/school/lms\"\nfunc f() { lms.NewPrivateKey(a, b) }\n", nil},
	})
	checkBound(t, "input.rs", []boundCase{
		{"crates", "use lms_signature::lms::{SigningKey, VerifyingKey};\nuse xmss::{KeyPair, XmssSha2_10_256, XmssmtSha2_20_2_256};\nfn f() {\nlet a = SigningKey::<Mode>::new(&mut rng);\nlet b = VerifyingKey::<Mode>::try_from(bytes);\n" +
			"let c = KeyPair::<XmssSha2_10_256>::generate(&mut rng);\nlet d = KeyPair::<XmssmtSha2_20_2_256>::generate(&mut rng);\nlet e = hbs_lms::keygen::<Sha256_256>(&p, &seed, None);\nlet g = hbs_lms::verify::<Sha256_256>(m, s, k);\n}\n",
			[]string{"4 LMS key_generation unknown", "5 LMS key_loading unknown", "6 XMSS key_generation unknown", "7 XMSS MT key_generation unknown", "8 LMS key_generation unknown", "9 LMS signature unknown"}},
		{"another crate", "use school::lms::SigningKey;\nfn f() { let a = SigningKey::new(&mut rng); }\n", nil},
	})
}

func TestStatefulLibraries(t *testing.T) {
	python, _, _ := scanPythonRequirements([]byte("hsslms==0.1.3\npyhsslms==2.0.1\nlms==1.1.0\n"), 10)
	golang, _, _ := scanGoManifest("go_mod")([]byte("module x\nrequire github.com/bwesterb/go-xmssmt v1.6.2\n"), 10)
	var got []string
	for _, item := range slices.Concat(python, golang) {
		got = append(got, item.Package)
	}
	if want := []string{"hsslms", "pyhsslms", "github.com/bwesterb/go-xmssmt"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, crate := range []string{"lms-signature", "hbs_lms", "xmss"} {
		if _, known := cargoPackage(crate); !known {
			t.Errorf("%s is not known", crate)
		}
	}
}

// Such a method is a new one in every report, with the word of caution that it
// needs, and it changes no exit code.
func TestStatefulInTheReports(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	for _, name := range []string{"LMS", "XMSSMT"} {
		rule, _ := postQuantumMethod(name)
		run.Add(rule.observation("go", 1))
	}
	var text strings.Builder
	if err := report.Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	_, part, found := strings.Cut(text.String(), "\nnew_method\n")
	part, _, _ = strings.Cut(part, "\n\n")
	if !found || !strings.Contains(part, "· LMS ") || !strings.Contains(part, "· XMSS ") || strings.Count(part, "never uses a part twice") != 2 {
		t.Error(text.String())
	}
	if status := run.Status(true); status != 0 {
		t.Errorf("status %d", status)
	}
	for _, item := range run.Observations {
		if engine.Replacement(item) != "" || len(item.Risks) != 0 {
			t.Errorf("%+v", item)
		}
	}
	if raw, err := cbom.Build(run); err != nil || strings.Count(string(raw), `"primitive": "signature"`) != 2 {
		t.Errorf("%v %s", err, raw)
	}
}

func TestStatefulInARuleFile(t *testing.T) {
	for _, name := range []string{"LMS", "XMSS"} {
		if rule, err := ruleMethod(name, "signature"); err != nil || rule.algorithm != name || rule.result != engine.Unknown {
			t.Errorf("%s: %+v %v", name, rule, err)
		}
		if _, err := ruleMethod(name, "encryption"); err == nil {
			t.Errorf("%s encrypts", name)
		}
	}
}

// Nothing in a rule file changes what the program says about such a call.
func TestRulesLeaveStatefulCallsAlone(t *testing.T) {
	for _, sample := range []struct{ language, library, call, source string }{
		{"python", "hsslms", "hsslms.LMS_Priv", "import hsslms\nkey = hsslms.LMS_Priv(a, b)\n"},
		{"java", "org.bouncycastle.pqc.crypto.lms", "org.bouncycastle.pqc.crypto.lms.LMSSigner", "import org.bouncycastle.pqc.crypto.lms.LMSSigner;\nclass A { Object a = new LMSSigner(); }\n"},
	} {
		rules, notes := NewRules(&RuleFile{RuleFormat, "lab", []Rule{{Language: sample.language, Library: sample.library, Calls: []string{sample.call}, Method: "RSA", Purpose: "signature", Result: engine.AtRisk, Finds: []string{"a"}, Ignores: []string{"b"}}}})
		if len(notes) != 1 || !strings.Contains(notes[0], "knows already") {
			t.Errorf("%s: notes %q", sample.language, notes)
		}
		found, _, _ := boundedSource(rules.with(context.Background()), sample.language)([]byte(sample.source), 10)
		if len(found) != 1 || found[0].Algorithm != "LMS" || found[0].Reason != engine.StatefulReason {
			t.Errorf("%s: %+v", sample.language, found)
		}
	}
}

// The JavaScript reader is a process of its own, and its answer is checked.
func TestStatefulFromTheJavaScriptReader(t *testing.T) {
	for _, name := range []string{"LMS", "XMSS", "XMSSMT"} {
		rule, _ := postQuantumMethod(name)
		wire, err := json.Marshal(jsWorkerReply{Findings: []jsWorkerFinding{{Algorithm: rule.algorithm, Parameter: rule.parameter, Purpose: rule.purpose, Result: rule.result, Reason: rule.reason, Line: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		if found, _, gap := decodeJavaScriptWorker(wire, 5, 99); gap != "" || len(found) != 1 || found[0].Algorithm != rule.algorithm || found[0].Parameter != rule.parameter {
			t.Errorf("%s: %+v %q", name, found, gap)
		}
	}
}
