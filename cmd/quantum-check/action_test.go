// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The script of the GitHub Action with a program built from this code. A small
// script stands for gh, and a folder stands for GitHub.
func TestActionScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tests of the action on GitHub cover Windows")
	}
	for _, name := range []string{"bash", "git", "tar", "curl"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not here", name)
		}
	}
	script, err := filepath.Abs("../../scripts/action.sh")
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	base := t.TempDir()
	plain := append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull, "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.test",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.test")
	command := func(folder, name string, args ...string) string {
		t.Helper()
		call := exec.Command(name, args...)
		call.Dir, call.Env = folder, plain
		output, err := call.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(path), 0o700))
		must(os.WriteFile(path, []byte(content), mode))
	}

	// The download.
	system := map[string][2]string{"linux": {"linux", "Linux"}, "darwin": {"darwin", "macOS"}}[runtime.GOOS]
	arch := map[string][2]string{"amd64": {"amd64", "X64"}, "arm64": {"arm64", "ARM64"}}[runtime.GOARCH]
	if system[0] == "" || arch[0] == "" {
		t.Skip("there is no download for this system")
	}
	name := "quantum-check_" + version + "_" + system[0] + "_" + arch[0]
	release := filepath.Join(base, "v"+version)
	must(os.MkdirAll(filepath.Join(release, name), 0o700))
	command(".", "go", "build", "-o", filepath.Join(release, name, "quantum-check"), ".")
	command(release, "tar", "-czf", name+".tar.gz", name)
	archive, err := os.ReadFile(filepath.Join(release, name+".tar.gz"))
	must(err)
	write(filepath.Join(release, "SHA256SUMS"), fmt.Sprintf("%x  %s.tar.gz\n", sha256.Sum256(archive), name), 0o600)

	// A repository with a main branch that moved on, and a pull request.
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	server := filepath.Join(base, "server", "owner", "shop")
	must(os.MkdirAll(server, 0o700))
	command(server, "git", "init", "--quiet", "--initial-branch=main")
	command(server, "git", "config", "uploadpack.allowAnySHA1InWant", "true")
	write(filepath.Join(server, "src/old.py"), key, 0o600)
	write(filepath.Join(server, "src/gone.py"), key, 0o600)
	write(filepath.Join(server, "src/shop.js"), "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 0o600)
	commit := func(message string) string {
		command(server, "git", "add", "--all")
		command(server, "git", "commit", "--quiet", "--message", message)
		return command(server, "git", "rev-parse", "HEAD")
	}
	start := commit("start")
	command(server, "git", "switch", "--quiet", "--create", "change")
	write(filepath.Join(server, "src/new.py"), "import hashlib\n"+key+"# quantum-check: ignore: ::error::not a command\nother = rsa.generate_private_key(65537, 2048)\n", 0o600)
	write(filepath.Join(server, "src/odd\n::error::name.py"), key, 0o600)
	must(os.Remove(filepath.Join(server, "src/gone.py")))
	change := commit("change")
	command(server, "git", "switch", "--quiet", "main")
	write(filepath.Join(server, "src/main.py"), key, 0o600)
	main := commit("main moved on")
	command(server, "git", "merge", "--quiet", "--no-ff", "--message", "merge", "change")
	merge := command(server, "git", "rev-parse", "HEAD")
	command(server, "git", "reset", "--quiet", "--hard", main)
	command(server, "git", "update-ref", "refs/pull/7/merge", merge)

	tools := filepath.Join(base, "tools")
	write(filepath.Join(tools, "gh"), `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
case "$*" in
  *compare*) echo "$GH_COMMON" ;;
  *per_page*) [ -z "$GH_EARLIER" ] || echo "$GH_EARLIER" ;;
  *body=@-*) if [ -n "$GH_REFUSED" ]; then echo "HTTP 403" >&2; exit 1; fi; cat > "$GH_LOG.body" ;;
esac
`, 0o700)

	type result struct{ output, summary, values, calls, body string }
	check := func(t *testing.T, commit string, extra ...string) result {
		t.Helper()
		work := t.TempDir()
		clone := filepath.Join(work, "clone")
		must(os.MkdirAll(clone, 0o700))
		command(clone, "git", "init", "--quiet")
		command(clone, "git", "fetch", "--quiet", "--depth=1", "file://"+server, commit)
		command(clone, "git", "checkout", "--quiet", "--detach", commit)
		before := command(clone, "git", "for-each-ref") + command(clone, "git", "count-objects")
		call := exec.Command("bash", script)
		call.Dir = clone
		call.Env = append(append([]string{}, plain...), "PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"), "RUNNER_OS="+system[1], "RUNNER_ARCH="+arch[1],
			"RUNNER_TEMP="+work, "GITHUB_STEP_SUMMARY="+work+"/summary", "GITHUB_OUTPUT="+work+"/values", "GITHUB_SHA="+merge,
			"GITHUB_SERVER_URL=file://"+base+"/server", "GITHUB_REPOSITORY=owner/shop", "GH_TOKEN=synthetic", "GH_LOG="+work+"/calls",
			"QUANTUM_CHECK_DOWNLOADS=file://"+base, "CHECK_VERSION="+version, "CHECK_PATH=src", "CHECK_OPTIONS=--timeout 1m",
			"CHECK_ANNOTATIONS=true", "CHECK_BASE_SHA="+start, "CHECK_PULL_REQUEST=7")
		call.Env = append(call.Env, extra...)
		output, err := call.CombinedOutput()
		if err != nil {
			t.Fatalf("the script must not stop a job: %v\n%s", err, output)
		}
		if after := command(clone, "git", "for-each-ref") + command(clone, "git", "count-objects"); after != before || command(clone, "git", "status", "--porcelain") != "" {
			t.Errorf("the repository of the job changed: %s, was %s", after, before)
		}
		read := func(name string) string {
			data, _ := os.ReadFile(filepath.Join(work, name))
			return string(data)
		}
		return result{string(output), read("summary"), read("values"), read("calls"), read("calls.body")}
	}
	// Lines that GitHub would obey: not between the two lines that stop it.
	commands := func(output string) (list []string) {
		token := ""
		for _, line := range strings.Split(output, "\n") {
			switch rest, stops := strings.CutPrefix(line, "::stop-commands::"); {
			case token != "":
				if line == "::"+token+"::" {
					token = ""
				}
			case stops:
				token = rest
			case strings.HasPrefix(line, "::"):
				list = append(list, line)
			}
		}
		return list
	}
	expect := func(t *testing.T, got result, risk int, warnings ...string) {
		t.Helper()
		if !strings.Contains(got.values, fmt.Sprintf("at-risk=%d\n", risk)) || !strings.Contains(got.summary, "### Quantum Check") {
			t.Errorf("%s\n%s", got.values, got.output)
		}
		list := commands(got.output)
		if len(list) != len(warnings) {
			t.Fatalf("%d commands, want %d:\n%s", len(list), len(warnings), got.output)
		}
		for i, want := range warnings {
			if !strings.HasPrefix(list[i], want) {
				t.Errorf("%s\nwant %s", list[i], want)
			}
		}
	}
	const title = "title=At risk from quantum%3A RSA::"
	const odd = "::warning " + title

	t.Run("warnings", func(t *testing.T) {
		expect(t, check(t, merge), 5, "::warning file=src/main.py,line=2,"+title, "::warning file=src/new.py,line=3,"+title, odd,
			"::warning file=src/old.py,line=2,"+title, "::warning file=src/shop.js,line=2,"+title)
	})
	t.Run("no warnings", func(t *testing.T) {
		got := check(t, merge, "CHECK_ANNOTATIONS=false")
		expect(t, got, 5)
		if got.calls != "" {
			t.Error(got.calls)
		}
	})
	t.Run("compared with the base", func(t *testing.T) {
		// src/main.py came to main after the pull request began, so it is not new.
		got := check(t, merge, "CHECK_COMPARE=true")
		expect(t, got, 2, "::warning file=src/new.py,line=3,"+title, odd)
		if !strings.Contains(got.output, "At risk there and gone now: 1.") {
			t.Error(got.output)
		}
	})
	t.Run("the branch itself", func(t *testing.T) {
		got := check(t, change, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+main, "GH_COMMON="+start)
		expect(t, got, 2, "::warning file=src/new.py,line=3,"+title, odd)
		if !strings.Contains(got.calls, "compare/"+main+"..."+change) || !strings.Contains(got.output, "At risk there and gone now: 1.") {
			t.Error(got.calls, got.output)
		}
	})
	t.Run("no base to read", func(t *testing.T) {
		got := check(t, change, "CHECK_COMPARE=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+strings.Repeat("1", 40))
		expect(t, got, 4, "::warning::Quantum Check could not read the base version")
	})
	t.Run("no pull request", func(t *testing.T) {
		got := check(t, merge, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA=", "CHECK_PULL_REQUEST=")
		expect(t, got, 5)
		if got.calls != "" || !strings.Contains(got.output, "no base version to compare with") {
			t.Error(got.calls, got.output)
		}
	})
	t.Run("first comment", func(t *testing.T) {
		got := check(t, merge, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false")
		expect(t, got, 2)
		if !strings.Contains(got.calls, "api --silent repos/owner/shop/issues/7/comments --field body=@-") || strings.Contains(got.calls, "PATCH") ||
			!strings.Contains(got.body, "adds 2 findings at risk and removes 1.") || !strings.Contains(got.body, "`src/gone.py:2`") {
			t.Errorf("%s\n%s", got.calls, got.body)
		}
	})
	t.Run("later comment", func(t *testing.T) {
		got := check(t, main, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+main, "GH_EARLIER=55")
		expect(t, got, 0)
		if !strings.Contains(got.calls, "--method PATCH repos/owner/shop/issues/comments/55 ") || !strings.Contains(got.body, "This change adds nothing at risk.") {
			t.Errorf("%s\n%s", got.calls, got.body)
		}
	})
	t.Run("nothing to say", func(t *testing.T) {
		got := check(t, main, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+main)
		expect(t, got, 0)
		if strings.Contains(got.calls, "body=") {
			t.Error(got.calls)
		}
	})
	t.Run("from a fork", func(t *testing.T) {
		expect(t, check(t, merge, "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "GH_REFUSED=yes"), 5, "::notice::Quantum Check could not write its comment.")
	})
}
