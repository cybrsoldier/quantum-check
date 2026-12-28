// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestPoetryManifestConstraints(t *testing.T) {
	body := strings.Join([]string{
		"[tool.poetry.dependencies]\t# main dependencies",
		`cryptography = "^44.0"`,
		`"PyNaCl" = {extras = ["feature-one", "feature-two"], markers = "os_name == 'tag,#v1'", 'version' = '~1.5'}` + "\t# outside comment",
		`pyjwt = { optional = true, version = "^2.10" }`,
		`pycryptodome = {git = "https://fixture.invalid/repo", version = "~3.20"}`,
		`pycryptodomex = {path = "./local", version = "~3.20"}`,
		`bcrypt = {url = "https://fixture.invalid/package", version = "~4.0"}`,
		`passlib = {metadata = {version = "^999"}}`,
		`pyopenssl = {markers = "version = '~999'", version = "not-a-version"}`,
		`[tool.poetry.group.tools.dependencies]`,
		`bcrypt = '~4.2'`,
		`[tool.poetry.dev-dependencies]`,
		`pyopenssl = {version = "^25.0"}`,
		`[tool.unrelated]`,
		`passlib = "~1.7"`,
	}, "\n")
	items, overflow, gap := scanPyproject([]byte(body), 20)
	if overflow || gap != "" {
		t.Fatal("unexpected Poetry coverage gap")
	}
	assertManifestItems(t, items, "python_pyproject", "declared", []string{
		"cryptography ^44.0", "pynacl ~1.5", "pyjwt ^2.10", "pyopenssl ", "bcrypt ~4.2", "pyopenssl ^25.0",
	})
}

func TestPipManifestContinuationAndHashes(t *testing.T) {
	body := strings.Join([]string{
		`# pyopenssl==999 \`,
		`cryptography==44.0.2 \`,
		`    --hash=sha256:synthetic-first \`,
		"\t--hash sha256:synthetic-second\t# ignored suffix",
		`PyJWT[crypto]==2.10.1 --hash=sha256:fixture`,
		`pycryptodome==3.22.0; sys_platform == "linux" \`,
		`    --hash=sha256:fixture`,
		"bcrypt==4.3.0\t# trailing comment",
		`passlib==1.7.4\\`,
		`pyopenssl \`,
		`    ==25.0.0`,
		`pynacl @ https://fixture.invalid/wheel#name \`,
		`    --hash=sha256:fixture`,
		`-r optional-requirements.txt`,
		`--hash=sha256:synthetic-standalone`,
		`pycryptodomex==3.22.1 \`,
	}, "\r\n")
	items, overflow, gap := scanPythonRequirements([]byte(body), 20)
	if overflow || gap != "" {
		t.Fatal("unexpected pip coverage gap")
	}
	assertManifestItems(t, items, "python_requirements", "declared", []string{
		"cryptography 44.0.2", "pyjwt 2.10.1", "pycryptodome 3.22.0", "bcrypt 4.3.0", "pyopenssl 25.0.0", "pycryptodomex 3.22.1",
	})
	items, overflow, gap = scanPythonRequirements([]byte(body), 1)
	if !overflow || gap != "" {
		t.Fatal("pip finding limit was not reported")
	}
	assertManifestItems(t, items, "python_requirements", "declared", []string{"cryptography 44.0.2"})
}

func TestManifestTabCommentsAndGoCRLF(t *testing.T) {
	t.Run("lock file", func(t *testing.T) {
		body := "[[package]]\t# package entry\r\nname = 'cryptography'\t# known package\r\nversion = '44.0.2'\t# locked\r\n"
		items, overflow, gap := scanPythonLock([]byte(body), 20)
		if overflow || gap != "" {
			t.Fatal("unexpected lockfile coverage gap")
		}
		assertManifestItems(t, items, "python_lockfile", "lockfile_recorded", []string{"cryptography 44.0.2"})
	})
	t.Run("go require blocks", func(t *testing.T) {
		body := strings.Join([]string{
			"module fixture.invalid/project",
			"require (\t// pinned block",
			"\tgolang.org/x/crypto v0.40.0\t// indirect",
			"\t// github.com/cloudflare/circl v1.0.0",
			") \t// end block",
			"exclude (",
			"\tfilippo.io/age v1.0.0",
			")",
			"require github.com/cloudflare/circl v1.6.0 \t// single requirement",
			"require (",
			"\tfilippo.io/age v1.1.0",
			")",
		}, "\r\n")
		items, overflow, gap := scanGoManifest("go_mod")([]byte(body), 20)
		if overflow || gap != "" {
			t.Fatal("unexpected Go coverage gap")
		}
		assertManifestItems(t, items, "go_mod", "declared", []string{
			"golang.org/x/crypto v0.40.0", "github.com/cloudflare/circl v1.6.0", "filippo.io/age v1.1.0",
		})
	})
}

func assertManifestItems(t *testing.T, items []engine.Observation, source, relation string, want []string) {
	t.Helper()
	if len(items) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(items), len(want), items)
	}
	for i, observation := range items {
		if label := observation.Package + " " + observation.Version; label != want[i] ||
			observation.Result != engine.Unknown || observation.Source != source || observation.Relation != relation {
			t.Fatalf("finding %d does not match %q: %+v", i, want[i], observation)
		}
	}
}

// go.sum also names versions that Go only compared. They have a line with
// /go.mod and none for their code.
func TestGoSumHasOnlyWhatIsUsed(t *testing.T) {
	run := scanFiles(t, map[string]string{"go.sum": strings.Join([]string{
		"filippo.io/edwards25519 v1.1.0/go.mod h1:old",
		"filippo.io/edwards25519 v1.2.0 h1:code",
		"filippo.io/edwards25519 v1.2.0/go.mod h1:file",
		"github.com/cloudflare/circl v1.3.7/go.mod h1:never",
		"golang.org/x/crypto v0.7.0/go.mod h1:old",
		"golang.org/x/crypto v0.50.0 h1:left",
		"golang.org/x/crypto v0.60.0 h1:code",
		"golang.org/x/crypto v0.60.0/go.mod h1:file",
	}, "\n")}, Defaults())
	var got []string
	for _, item := range run.Observations {
		got = append(got, item.Package+" "+item.Version)
	}
	if want := "filippo.io/edwards25519 v1.2.0,golang.org/x/crypto v0.50.0,golang.org/x/crypto v0.60.0"; strings.Join(got, ",") != want {
		t.Errorf("got %s\nwant %s", strings.Join(got, ","), want)
	}
	if len(run.Coverage.Skipped) != 0 || run.Coverage.Checked != 1 {
		t.Errorf("%+v", run.Coverage)
	}
}
