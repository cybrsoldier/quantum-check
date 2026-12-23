// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

const javaHelper = `package com.example.lib;
import java.security.*;
import javax.crypto.*;
public class Keys {
  public static final String CURVE = "EC";
  static String changing = "RSA";
  public static Signature signature(String name) throws Exception { return Signature.getInstance(name); }
  public static Signature signature(String name, Provider p) throws Exception { return p == null ? signature(name) : Signature.getInstance(name, p); }
  public static KeyFactory factory(final String algorithm) { return KeyFactory.getInstance(algorithm); }
  public static MessageDigest digest(@Name("x") String algorithm) { return MessageDigest.getInstance(algorithm); }
  public static Cipher cipher(int mode, String transformation) { return Cipher.getInstance(transformation); }
  public static Mac mac(String name) { return Mac.getInstance(name); }
  public static KeyFactory changed(String name) { name = "X" + name; return KeyFactory.getInstance(name); }
  public static KeyFactory other(String name) { { String name2 = name; } return KeyFactory.getInstance(OTHER); }
  public static void log(String name) { System.out.println(name); }
}
`

func followed(t *testing.T, files map[string]string, options Options) *engine.Run {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		place := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(place), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options.ShowPaths = true
	run := engine.NewRun("code", "fixture", "test")
	if err := Scan(t.Context(), dir, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func foundIn(run *engine.Run, file string) []string {
	var list []string
	for _, item := range run.Observations {
		if item.Kind != engine.Named && filepath.Base(item.Locator) == file {
			through := ""
			if item.Through != "" {
				through = " " + filepath.Base(item.Through)
			}
			list = append(list, strings.Join(strings.Fields(fmt.Sprintf("%d %s %s %s", item.Line, item.Algorithm, item.Mode, item.Result)), " ")+through)
		}
	}
	slices.Sort(list)
	return list
}

func TestJavaFollowsHelpers(t *testing.T) {
	const same = "package com.example.lib;\n"
	const imported = "package com.example.app;\nimport com.example.lib.Keys;\n"
	for _, tc := range []struct {
		name, source string
		more         map[string]string
		want         []string
	}{
		{"an import", imported + "class Use { Object a = Keys.signature(\"Ed25519\"); }\n", nil, []string{"3 Ed25519 at_risk Keys.java:7"}},
		{"the whole package", "import com.example.lib.*;\nclass Use { Object a = Keys.factory(\"DH\"); }\n", nil, []string{"2 DH at_risk Keys.java:9"}},
		{"the same package", same + "class Use { Object a = Keys.factory(\"RSA\"); }\n", nil, []string{"2 RSA at_risk Keys.java:9"}},
		{"the whole name", "class Use { Object a = com.example.lib.Keys.factory(\"RSA\"); }\n", nil, []string{"1 RSA at_risk Keys.java:9"}},
		{"a static import", "import static com.example.lib.Keys.factory;\nclass Use { Object a = factory(\"RSA\"); }\n", nil, []string{"2 RSA at_risk Keys.java:9"}},
		{"another helper between", imported + "class Use { Object sign(String n) { return Keys.signature(n); }\n void a() { sign(\"Ed25519\"); } }\n", nil, []string{"4 Ed25519 at_risk Keys.java:7"}},
		{"two arguments", imported + "class Use { Object a = Keys.signature(\"Ed25519\", null); }\n", nil, []string{"3 Ed25519 at_risk Keys.java:7"}},
		{"the second place", imported + "class Use { Object a = Keys.cipher(1, \"DES/CBC/PKCS5Padding\"); }\n", nil, []string{"3 DES cbc unknown Keys.java:11"}},
		{"for the inventory", imported + "class Use { Object a = Keys.digest(\"SHA-256\");\n Object b = Keys.mac(\"HmacSHA256\");\n Object c = Keys.cipher(1, \"AES/GCM/NoPadding\"); }\n", nil,
			[]string{"3 SHA-256 unknown Keys.java:10", "4 HMAC-SHA-256 unknown Keys.java:12", "5 AES gcm unknown Keys.java:11"}},
		{"a constant of another file", imported + "class Use { Object a = Keys.factory(Keys.CURVE); }\n", nil, []string{"3 ECC at_risk Keys.java:9"}},
		{"a constant in a call of Java", imported + "import java.security.KeyFactory;\nclass Use { Object a = KeyFactory.getInstance(Keys.CURVE); }\n", nil, []string{"4 ECC at_risk"}},
		{"a constant of an interface", same + "class Use implements Names { Object a = Keys.factory(Names.OLD); }\n",
			map[string]string{"lib/Names.java": same + "interface Names { String OLD = \"DSA\"; }\n"}, []string{"2 DSA at_risk Keys.java:9"}},
		{"a class above", same + "class Use extends Base { Use() { super(\"Ed25519\"); } }\n",
			map[string]string{"lib/Base.java": same + "abstract class Base { private final String name;\n Base(String name) { this.name = name; }\n void init() { Keys.signature(name); } }\n"},
			[]string{"2 Ed25519 at_risk Keys.java:7"}},
		{"new", same + "class Use { Object a = new Base(\"Ed25519\"); }\n",
			map[string]string{"lib/Base.java": same + "class Base { Base(String name) { this(name, 1); }\n Base(String name, int size) { Keys.signature(name); } }\n"},
			[]string{"2 Ed25519 at_risk Keys.java:7"}},
		{"an enum", same + "enum Use { A(\"RSA\"), B(\"DSA\");\n Use(String name) { Keys.factory(name); } }\n", nil, []string{"2 DSA at_risk Keys.java:9", "2 RSA at_risk Keys.java:9"}},

		{"another class of that name", "import com.other.Keys;\nclass Use { Object a = Keys.factory(\"RSA\"); }\n", nil, nil},
		{"no import", "package com.example.app;\nclass Use { Object a = Keys.factory(\"RSA\"); }\n", nil, nil},
		{"a parameter that is changed", imported + "class Use { Object a = Keys.changed(\"RSA\"); }\n", nil, nil},
		{"a parameter that goes nowhere", imported + "class Use { Object a = Keys.log(\"RSA\"); Object b = Keys.other(\"RSA\"); }\n", nil, nil},
		{"another number of arguments", imported + "class Use { Object a = Keys.factory(\"RSA\", 1); }\n", nil, nil},
		{"more than a text", imported + "class Use { Object a = Keys.factory(\"R\" + \"SA\"); Object b = Keys.factory(\"RSA\".trim()); }\n", nil, nil},
		{"a value that can change", imported + "class Use { Object a = Keys.factory(Keys.changing); }\n", nil, nil},
		{"a variable of that name", imported + "class Use { void a(Other Keys) { Keys.factory(\"RSA\"); }\n void b() { Other Keys = null; Keys.factory(\"RSA\"); } }\n", nil, nil},
		{"a declared name", imported + "class Use { static final String K = \"RSA\"; void a() { String b, K; K = pick(); Keys.factory(K); } }\n", nil, nil},
		{"a field with two values", same + "class Use extends Base { Use() { super(\"Ed25519\"); } }\n",
			map[string]string{"lib/Base.java": same + "class Base { String name;\n Base(String name) { this.name = name; }\n void set(String n) { name = n; }\n void init() { Keys.signature(name); } }\n"}, nil},
		{"two classes of one name", same + "class Use { Object a = Keys.factory(\"RSA\"); }\n",
			map[string]string{"second/Keys.java": same + "class Keys { static Object factory(String name) { return null; } }\n"}, nil},
		{"a comment and a text", imported + "class Use { // Keys.factory(\"RSA\");\n String a = \"Keys.factory(\\\"RSA\\\")\"; }\n", nil, nil},
		{"an annotation", imported + "class Use { @Factory(\"RSA\") Object a; }\n", nil, nil},
		{"its own helper is not one", imported + "class Use { Object factory(String name) { return null; } Object a = factory(\"RSA\"); }\n", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"lib/Keys.java": javaHelper, "app/Use.java": tc.source}
			for name, text := range tc.more {
				files[name] = text
			}
			for _, lines := range []string{"\n", "\r\n"} {
				for name, text := range files {
					files[name] = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", lines)
				}
				if got := foundIn(followed(t, files, Defaults()), "Use.java"); !slices.Equal(got, tc.want) {
					t.Errorf("got %q, want %q", got, tc.want)
				}
			}
		})
	}
}

// A name in quotes is only named, until a helper is found to use it.
func TestJavaHelperEndsOnlyNamed(t *testing.T) {
	use := "package com.example.lib;\nclass Use { Object a = Keys.signature(\"SHA256withRSA\"); // quantum-check: ignore: kept for old files\n Object b = Keys.log(\"SHA256withRSA\"); }\n"
	run := followed(t, map[string]string{"Keys.java": javaHelper, "Use.java": use}, Defaults())
	var used, named int
	for _, item := range run.Observations {
		switch {
		case item.Algorithm != "RSA":
		case item.Kind == engine.Named:
			named++
		case item.Ignored && item.MatchKey != "" && item.IgnoreReason == "kept for old files":
			used++
		}
	}
	if used != 1 || named != 0 {
		t.Errorf("used %d, named %d: %+v", used, named, run.Observations)
	}
}

func TestJavaFollowingHasLimits(t *testing.T) {
	var use strings.Builder
	use.WriteString("package com.example.lib;\nclass Use {\n")
	for i := range 40 {
		fmt.Fprintf(&use, " Object a%d = Keys.factory(\"RSA\");\n", i)
	}
	use.WriteString("}\n")
	options := Defaults()
	options.MaxFindings = 20
	run := followed(t, map[string]string{"Keys.java": javaHelper, "Use.java": use.String()}, options)
	if len(run.Observations) > 20 || len(run.Coverage.Skipped) != 0 || !strings.Contains(strings.Join(run.Limitations, " "), "helper functions in Java and Kotlin were not followed") {
		t.Errorf("%d findings, gaps %v, notes %q", len(run.Observations), run.Coverage.Skipped, run.Limitations)
	}
	if run := followed(t, map[string]string{"Keys.java": javaHelper, "Use.java": use.String()}, Defaults()); strings.Contains(strings.Join(run.Limitations, " "), "not followed") {
		t.Error("a note without a reason")
	}
}

// The names of (a, b) -> ... are not the constants of the class.
func TestJavaNamesOfALambda(t *testing.T) {
	run := followed(t, map[string]string{"A.java": "import java.security.*;\nclass A { static final String ALG = \"MD5\";\n" +
		"  Object a() { return m.map((ALG, b) -> { return MessageDigest.getInstance(ALG); }); } }\n",
		"B.java": "import java.security.*;\nclass B { static final String ALG = \"MD5\";\n" +
			"  Object a() { return use(ALG, (a, b) -> MessageDigest.getInstance(ALG)); } }\n"}, Defaults())
	for _, item := range run.Observations {
		if known := item.Algorithm == "MD5"; known != strings.HasSuffix(item.Locator, "B.java") {
			t.Errorf("%s:%d is %q", item.Locator, item.Line, item.Algorithm)
		}
	}
	if len(run.Observations) != 2 {
		t.Errorf("%+v", run.Observations)
	}
}

// Helpers that call each other end, and broken or very long files are quick.
func TestJavaFollowingStaysQuick(t *testing.T) {
	size := 100000
	for name, source := range map[string]string{
		"a circle":          "class A { void a(String x) { b(x); } void b(String x) { a(x); } void c() { a(\"RSA\"); } }",
		"above itself":      "class A extends B { A() { super(\"RSA\"); } } class B extends A { B(String x) { super(x); } Object a = f(\"RSA\"); }",
		"many calls":        "import java.security.*; class A { void a(String x) { Signature.getInstance(x); } void b() { " + strings.Repeat("a(\"RSA\"); ", size) + "} }",
		"many brackets":     "class A { void a() { " + strings.Repeat("a(", size) + strings.Repeat("{", size),
		"many classes":      "class A { " + strings.Repeat("class B { ", size),
		"many methods":      "class A { " + strings.Repeat("void a(String x) { a(x); } ", size) + "}",
		"open signatures":   "class A { " + strings.Repeat("a(", size),
		"open annotations":  "class A { " + strings.Repeat("a(@B(", size),
		"class words":       "class A { " + strings.Repeat("class a ", size),
		"annotations":       "class A { " + strings.Repeat("@A(", size),
		"names in brackets": "class A { static final String B = \"MD5\"; void a() { " + strings.Repeat("a(B, B, B);", size) + "} }",
		"static imports":    "import static com.google.crypto.tink.signature.SignatureKeyTemplates.*;\n" + strings.Repeat("import static com.google.crypto.tink.KeyTemplates.*;\n", size/10) + "class A { void a() { " + strings.Repeat("a(ECDSA_P256);", size) + "} }",
		"tink templates":    "import com.google.crypto.tink.signature.*;\nclass A { void a() { " + strings.Repeat("SignatureKeyTemplates.createEcdsaKeyTemplate(", size/2) + "} }",
		"enum words":        "import com.google.crypto.tink.*;\nclass A { " + strings.Repeat("enum E { A, B(", size) + "}",
		"signs":             "class A { void a() { " + strings.Repeat("a<b>c[d]e=f->g;", size) + "} }",
	} {
		t.Run(name, func(t *testing.T) {
			quick(t, func() { followed(t, map[string]string{"A.java": source}, Defaults()) })
		})
	}
}
