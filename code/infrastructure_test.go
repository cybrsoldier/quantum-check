// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// scanFiles writes the files to a new folder and scans it.
func scanFiles(t *testing.T, files map[string]string, options Options) *engine.Run {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		file := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

const syntheticKey = "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n}\n"

// Other YAML files are left out, as they always were, and use no budget.
func TestOtherYAMLIsNoGap(t *testing.T) {
	options := Defaults()
	options.MaxFileBytes, options.MaxTotalBytes = 2<<10, 2<<10
	large := strings.Repeat("- name: one of many entries\n", 400)
	run := scanFiles(t, map[string]string{
		".github/workflows/test.yml": "on: push\njobs: {a: {steps: [{run: \"unclosed\n",
		"a-compose.yaml":             "services:\n  web:\n    environment:\n      algorithm: RSA\n",
		"b-large.yaml":               large,
		"c-chart/Chart.yaml":         "apiVersion: v2\nname: shop\n",
		"d-broken.yaml":              "a: [\n  'x",
		"e-empty.yml":                "",
		"z.tf":                       syntheticKey,
	}, options)
	if len(run.Coverage.Skipped) != 0 || run.Coverage.Selected != 1 || run.Coverage.Checked != 1 || run.Coverage.Excluded != 6 {
		t.Errorf("coverage is %+v", run.Coverage)
	}
	if len(run.Observations) != 1 {
		t.Errorf("got %d findings", len(run.Observations))
	}

	// One that is for Kubernetes and too large is a gap, and so is a cut one.
	run = scanFiles(t, map[string]string{
		"large.yaml":   "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: |\n" + strings.Repeat("    text\n", 400),
		"cut.yaml":     "apiVersion: v1\nkind: ConfigMap\ndata: {ssl-protocols: 'x\n",
		"none.yaml":    "apiVersion: v1\nkind: ConfigMap\ndata: {a: 'x\n", // Nothing in it is for this check.
		"cut.tf":       "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n",
		"cut.tf.json":  "{\"resource\": {",
		"large.tf":     strings.Repeat("# text\n", 400),
		"values.yaml":  "a: 1\n",
		"secret.yaml":  "apiVersion: v1\nkind: Secret\n",
		"x.tfvars":     "password = \"synthetic-value\"\n",
		"plain.tofu":   syntheticKey,
		"y.auto.conf1": "",
	}, options)
	reasons := map[string]int{}
	for _, gap := range run.Coverage.Skipped {
		reasons[gap.Reason]++
	}
	want := map[string]int{fileByteBudgetGap: 2, kubernetesGap: 1, terraformGap: 2, "sensitive input name excluded": 1}
	if fmt.Sprint(reasons) != fmt.Sprint(want) {
		t.Errorf("gaps are %v", reasons)
	}
}

func TestInfrastructureMarks(t *testing.T) {
	run := scanFiles(t, map[string]string{
		"a.tf": "resource \"tls_private_key\" \"a\" {\n  // quantum-check: ignore: lab only\n  algorithm = \"RSA\"\n}\n" +
			"resource \"tls_private_key\" \"b\" {\n  algorithm = \"RSA\" /* quantum-check: ignore */\n}\n" +
			"resource \"tls_private_key\" \"c\" {\n  note = \"# quantum-check: ignore\"\n  algorithm = \"RSA\"\n}\n",
		"b.yaml": "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA # quantum-check: ignore: lab only\n" +
			"---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  note: it's\n  privateKey:\n    # quantum-check: ignore\n    algorithm: RSA\n" +
			"---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    size: \"2048 # quantum-check: ignore\"\n    algorithm: RSA\n",
	}, Defaults())
	var got []string
	for _, item := range run.Observations {
		if item.Kind != "CONFIGURED" || item.MatchKey == "" || item.ReplaceWith == "" {
			t.Errorf("incomplete finding %+v", item)
		}
		got = append(got, fmt.Sprint(item.Source, " ", item.Line, " ", item.Ignored, " ", item.IgnoreReason))
	}
	want := []string{"terraform 3 true lab only", "terraform 6 true " + markerReason, "terraform 10 false ",
		"kubernetes 5 true lab only", "kubernetes 13 true " + markerReason, "kubernetes 20 false "}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q", got)
	}
}

// Nothing of the file is in the report, only names that the tool knows.
func TestInfrastructureTextStaysPrivate(t *testing.T) {
	const private = "synthetic-private-text"
	var files = map[string]string{"a.tf": "", "b.yaml": "", "values.yaml": ""}
	for _, rule := range []string{"aws_kms_key|customer_master_key_spec", "aws_lb_listener|ssl_policy", "azurerm_key_vault_key|key_type",
		"tls_private_key|algorithm", "google_compute_ssl_policy|min_tls_version", "google_compute_ssl_policy|custom_features", "aws_key_pair|public_key"} {
		kind, name, _ := strings.Cut(rule, "|")
		files["a.tf"] += fmt.Sprintf("resource %q \"x\" {\n  %s = %q\n}\n", kind, name, private)
	}
	for _, name := range []string{"ssl-protocols", "ssl-ciphers", "minProtocolVersion", "cipherSuites", nginxAnnotation + "ssl-ciphers",
		"alb.ingress.kubernetes.io/ssl-policy", certAlgorithm} {
		files["values.yaml"] += name + ": " + private + "\n"
		files["b.yaml"] += "---\napiVersion: " + private + "/v1\nkind: " + private + "\nmetadata:\n  annotations:\n    " + name + ": " + private + "\n"
	}
	run := scanFiles(t, files, Defaults())
	if len(run.Coverage.Skipped) != 0 || len(run.Observations) < 10 {
		t.Errorf("%d findings, gaps %v", len(run.Observations), run.Coverage.Skipped)
	}
	raw, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), private) {
		t.Error("the report repeats text of the files")
	}
}

func TestInfrastructureFindingsBudget(t *testing.T) {
	options := Defaults()
	options.MaxFindings = 3
	for name, content := range map[string]string{
		"a.tf":   strings.Repeat(syntheticKey, 5),
		"b.yaml": strings.Repeat("---\napiVersion: cert-manager.io/v1\nkind: Certificate\n", 5),
	} {
		run := scanFiles(t, map[string]string{name: content}, options)
		if len(run.Observations) != 3 || len(run.Coverage.Skipped) == 0 {
			t.Errorf("%s: %d findings, gaps %v", name, len(run.Observations), run.Coverage.Skipped)
		}
	}
}

// Long and broken input takes time in proportion to its length, and ends with
// a result or with a gap.
func TestInfrastructureHostileInput(t *testing.T) {
	const size = 2 << 20
	fill := func(text string) string { return strings.Repeat(text, size/len(text)+1) }
	deep := func() string {
		var text strings.Builder
		for i := 0; text.Len() < size; i++ {
			text.WriteString(strings.Repeat(" ", i) + "a:\n")
		}
		return text.String()
	}()
	head := "apiVersion: v1\nkind: ConfigMap\n"
	inputs := map[string][]string{
		"terraform": {fill("{"), fill("}"), fill("\""), fill("\"${"), fill("<<E\n"), "<<E\n" + fill("F\n"), fill("a "), fill("a"), fill("a {\n"), fill("/*"),
			fill("\\"), fill("["), "a = " + fill("["), "a = " + fill("\"b\" "), "a = \"" + fill("${\"") + "\"", fill("\x00"), fill("\xff="),
			"resource \"tls_private_key\" \"a\" {\n" + fill("algorithm = \"RSA\"\n") + "}", "resource \"tls_private_key\" \"a\" {\n" + fill("a {\nalgorithm = \"RSA\"\n}\n") + "}",
			"resource \"azurerm_x\" \"a\" {\n" + fill("dynamic \"a\" {\ncontent {\n")},
		"terraform JSON": {fill("["), fill("{\"a\":"), "{\"resource\":{\"tls_private_key\":{\"a\":" + fill("[") + fill("{},"),
			"{\"resource\":{\"tls_private_key\":{\"a\":{" + fill("\"algorithm\":\"RSA\",") + "\"b\":1}}}}", "{\"resource\":" + fill("{\"a\":")},
		"kubernetes": {fill("{{"), fill("{{ a }}"), fill("{{ a }} "), head + fill("a{{ b }}"), head + fill("{{\n"), head + fill("a: {"), head + "a: " + fill("{"), head + "a: " + fill("["), head + "a: " + fill("[{a: "),
			head + "a: " + fill("{a: 1, "), head + "a: {" + fill("]"), head + fill("- "), head + fill("- - a: 1\n"), head + fill("\""), head + fill("'a\n"), head + fill("a: \"\n"), head + fill("?"),
			head + fill("&a "), head + "a: " + fill("&a "), head + "a: |\n" + fill("  b\n"), head + fill("a: |\n"), head + fill("a:\n"), head + fill("---\n"), head + deep, fill("\t"), head + fill("\x00"),
			head + "data:\n" + fill("  ssl-ciphers: RC4-SHA\n"), head + "data:\n  ssl-ciphers: " + fill("RC4-SHA:"), head + fill("${"), head + "a: [" + fill("${"), head + "items:\n" + fill("- kind: a\n")},
	}
	scanners := map[string]func(context.Context, []byte, int) ([]engine.Observation, bool, string){
		"terraform": scanTerraformContext, "terraform JSON": scanTerraformJSONContext, "kubernetes": scanKubernetesContext(true),
	}
	for kind, list := range inputs {
		for i, input := range list {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			start := time.Now()
			_, _, reason := scanners[kind](ctx, []byte(input), 1000)
			if kind == "terraform" {
				terraformComments(ctx, []byte(input))
			}
			if ctx.Err() != nil || reason == sourceDeadlineGap {
				t.Errorf("%s input %d (%.20q) took more than %v", kind, i, input, time.Since(start))
			}
			cancel()
			if testing.Verbose() {
				t.Logf("%s %d %.20q %v %q", kind, i, input, time.Since(start).Round(time.Millisecond), reason)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, reason := scanners[kind](ctx, []byte(syntheticKey), 10); reason != sourceDeadlineGap {
			t.Errorf("%s without time gives %q", kind, reason)
		}
	}
}

func FuzzInfrastructure(f *testing.F) {
	for _, seed := range []string{syntheticKey, "apiVersion: v1\nkind: List\nitems:\n- {a: [b, 'c']}\n", "a: |\n  b\n{{ c }}\n", "{\"resource\":{\"a\":{\"b\":[{\"c\":1}]}}}", "a = \"${b}\" <<E\nE\n", "\"\\", "a: \"\\"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		lines := strings.Count(string(content), "\n") + 1
		check := func(items []engine.Observation, _ bool, _ string) {
			if len(items) > 20 {
				t.Errorf("%d findings", len(items))
			}
			for _, item := range items {
				if item.Line < 1 || item.Line > lines {
					t.Errorf("line %d of %d", item.Line, lines)
				}
			}
		}
		check(scanTerraformContext(context.Background(), content, 20))
		check(scanTerraformJSONContext(context.Background(), content, 20))
		check(scanKubernetesContext(false)(context.Background(), content, 20))
		check(scanKubernetesContext(true)(context.Background(), content, 20))
		for _, read := range []func(context.Context, []byte) ([][2]int, bool){terraformComments, yamlComments} {
			spans, _ := read(context.Background(), content)
			end := 0
			for _, span := range spans {
				if span[0] < end || span[1] < span[0] || span[1] > len(content) {
					t.Errorf("comment at %v", span)
				}
				end = span[1]
			}
		}
	})
}

// Kubernetes files never take the room of the files that were always read.
func TestNewKindsAreReadLast(t *testing.T) {
	options := Defaults()
	options.MaxTotalBytes = 3 << 10
	files := map[string]string{"z.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 1024)\n"}
	for _, name := range []string{"a/one.yaml", "a/two.yaml"} {
		files[name] = "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: |\n" + strings.Repeat("    text\n", 300)
	}
	files["a/b.c"], files["a/c.php"], files["a/d.tf"] = strings.Repeat("/* text */\n", 200), "<?php\n"+strings.Repeat("// text\n", 200), strings.Repeat("# text\n", 200)
	files["a/e.sol"] = strings.Repeat("// text\n", 380)
	run := scanFiles(t, files, options)
	if len(run.Observations) != 1 || run.Observations[0].Algorithm != "RSA" || len(run.Coverage.Skipped) == 0 {
		t.Errorf("%d findings, gaps %+v", len(run.Observations), run.Coverage.Skipped)
	}
}

// Text without quotes can go on in the next lines, with any sign in them.
func TestYAMLTextOfMoreLines(t *testing.T) {
	run := scanFiles(t, map[string]string{
		"crd.yaml": "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nspec:\n  a:\n    description: Weight is a number in the half-open range\n      [0, 100) and is optional. The minVersion\n\n      'tis {fine too\n    b: 1\n  list:\n  - text that goes on\n    \"here\n",
		"map.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  annotations:\n    note: a text\n      'tis fine\ndata:\n  ssl-protocols: \"TLSv1 TLSv1.2\"\n  ssl-ciphers: ECDHE-RSA-AES128-GCM-SHA256:\n    DES-CBC3-SHA\n",
	}, Defaults())
	if len(run.Coverage.Skipped) != 0 {
		t.Errorf("gaps %+v", run.Coverage.Skipped)
	}
	got := map[string]int{}
	for _, item := range run.Observations {
		got[item.Algorithm] = item.Line
	}
	if got["legacy TLS"] != 8 || got["3DES"] != 9 {
		t.Errorf("got %v", got)
	}
}

// The kind of a key that comes from somewhere else is not RSA.
func TestCertificateKeyFromElsewhere(t *testing.T) {
	const start = "apiVersion: cert-manager.io/v1\nkind: Certificate\n"
	for text, want := range map[string]string{
		start + "spec:\n  secretName: a\n":                                                  "RSA",
		start + "spec:\n  privateKey: {{- toYaml .Values.pk | nindent 4 }}\n":               "",
		start + "x: &pk\n  algorithm: ECDSA\nspec:\n  privateKey: *pk\n":                    "",
		start + "x: &pk\n  algorithm: ECDSA\nspec:\n  privateKey:\n    <<: *pk\n":           "",
		start + "x: &pk\n  algorithm: ECDSA\nspec:\n  privateKey:\n    <<: [*pk, *other]\n": "",
	} {
		run := scanFiles(t, map[string]string{"a.yaml": text}, Defaults())
		if len(run.Observations) != 1 || run.Observations[0].Algorithm != want || (want == "") != (run.Observations[0].Result == engine.Unknown) {
			t.Errorf("%q gives %+v", text, run.Observations)
		}
	}
}

func TestOptionInTwoEntries(t *testing.T) {
	run := scanFiles(t, map[string]string{"a.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - args: [\"--tls-min-version\", \"VersionTLS10\"]\n  - args:\n    - --tls-min-version\n    - VersionTLS12\n"}, Defaults())
	if len(run.Observations) != 2 || run.Observations[0].Algorithm != "legacy TLS" || run.Observations[1].Algorithm != "TLS" {
		t.Errorf("got %+v", run.Observations)
	}
}

func TestForwardSecrecyPolicies(t *testing.T) {
	for name, want := range map[string]string{"ELBSecurityPolicy-FS-2018-06": "legacy TLS", "ELBSecurityPolicy-FS-1-1-2019-08": "legacy TLS", "ELBSecurityPolicy-FS-1-2-Res-2020-10": "TLS"} {
		if got := policyFindings("elb", name); len(got) != 1 || got[0].algorithm != want {
			t.Errorf("%s gives %+v", name, got)
		}
	}
}

// What is cut off in a certificate is a gap, and no RSA key is assumed.
func TestCutSettingsAreGaps(t *testing.T) {
	for name, text := range map[string]string{
		"certificate": "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    rotationPolicy: \"Always\n    algorithm: ECDSA\n    size: 256\n",
		"curves":      "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  curvePreferences:\n  - \"CurveP521\n  - CurveP256\n",
	} {
		run := scanFiles(t, map[string]string{"a.yaml": text}, Defaults())
		if len(run.Observations) != 0 || len(run.Coverage.Skipped) == 0 || run.Coverage.Skipped[0].Reason != kubernetesGap {
			t.Errorf("%s: %+v, gaps %+v", name, run.Observations, run.Coverage.Skipped)
		}
	}
	label := "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  labels:\n    <<: *common\nspec:\n  secretName: a\n"
	if run := scanFiles(t, map[string]string{"a.yaml": label}, Defaults()); len(run.Observations) != 1 || run.Observations[0].Algorithm != "RSA" {
		t.Errorf("labels: %+v", run.Observations)
	}
}

func TestOpenTemplatesStayQuick(t *testing.T) {
	started := time.Now()
	run := scanFiles(t, map[string]string{"a.yaml": "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: x\n" + strings.Repeat("    \"{{\n", 500_000)}, Defaults())
	if spent := time.Since(started); spent > timeFactor*5*time.Second {
		t.Errorf("took %s with the gaps %+v", spent, run.Coverage.Skipped)
	}
}
