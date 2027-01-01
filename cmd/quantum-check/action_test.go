// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The script of the GitHub Action with a program built from this code. A small
// script stands for gh, and a folder stands for GitHub.
func TestActionScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tests of the action on GitHub cover Windows")
	}
	for _, name := range []string{"bash", "git", "tar", "curl", "jq"} {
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
	download := func(version string, program func(path string)) {
		name := "quantum-check_" + version + "_" + system[0] + "_" + arch[0]
		release := filepath.Join(base, "v"+version)
		must(os.MkdirAll(filepath.Join(release, name), 0o700))
		program(filepath.Join(release, name, "quantum-check"))
		command(release, "tar", "-czf", name+".tar.gz", name)
		archive, err := os.ReadFile(filepath.Join(release, name+".tar.gz"))
		must(err)
		write(filepath.Join(release, "SHA256SUMS"), fmt.Sprintf("%x  %s.tar.gz\n", sha256.Sum256(archive), name), 0o600)
	}
	download(version, func(path string) { command(".", "go", "build", "-o", path, ".") })
	// An earlier version: it knows no folder as a baseline and no comment.
	download("0.7.0", func(path string) {
		write(path, `#!/usr/bin/env bash
if [ "$2" = --help ]; then printf '  -baseline string\n    \tan earlier JSON report\n  -sarif string\n'; exit 0; fi
printf 'called with: %s\n' "$*"
printf '{\n  "quantum-check/at-risk": 4\n}\n' > "$3"
`, 0o700)
	})

	// A repository with a main branch that moved on, and a pull request.
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	repository := func(name string) string {
		folder := filepath.Join(base, "server", "owner", name)
		must(os.MkdirAll(folder, 0o700))
		command(folder, "git", "init", "--quiet", "--initial-branch=main")
		command(folder, "git", "config", "uploadpack.allowAnySHA1InWant", "true")
		command(folder, "git", "config", "uploadpack.allowFilter", "true")
		return folder
	}
	server := repository("shop")
	write(filepath.Join(server, "src/old.py"), key, 0o600)
	write(filepath.Join(server, "src/gone.py"), key, 0o600)
	write(filepath.Join(server, "src/shop.js"), "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 0o600)
	commitIn := func(folder, message string) string {
		command(folder, "git", "add", "--all")
		command(folder, "git", "commit", "--quiet", "--message", message)
		return command(folder, "git", "rev-parse", "HEAD")
	}
	commit := func(message string) string { return commitIn(server, message) }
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

	// One with a submodule, a folder beside the code and a new folder in the
	// change. The change adds nothing at risk.
	parts := repository("parts")
	write(filepath.Join(parts, "part.py"), key, 0o600)
	partOne := commitIn(parts, "one")
	write(filepath.Join(parts, "more.py"), "# more\n", 0o600)
	partTwo := commitIn(parts, "two")
	large := repository("large")
	write(filepath.Join(large, "src/old.py"), key, 0o600)
	write(filepath.Join(large, "other/old.py"), key, 0o600)
	command(large, "git", "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "file://"+parts, "libs/part")
	command(filepath.Join(large, "libs/part"), "git", "checkout", "--quiet", partOne)
	command(large, "git", "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "--name", "odd", "file://"+parts, "libs/odd \"part ")
	largeBase := commitIn(large, "start")
	write(filepath.Join(large, "readme.txt"), "more\n", 0o600)
	write(filepath.Join(large, "fresh/a.txt"), "more\n", 0o600)
	write(filepath.Join(large, "-dash/a.txt"), "more\n", 0o600)
	largeHead := commitIn(large, "change")
	command(filepath.Join(large, "libs/part"), "git", "checkout", "--quiet", partTwo)
	largeMoved := commitIn(large, "another version of the submodule")
	// Two names that differ only in case. The index can hold them on any system.
	blob := command(large, "git", "rev-parse", largeBase+":src/old.py")
	command(large, "git", "update-index", "--add", "--cacheinfo", "100644,"+blob+",src/case.py", "--cacheinfo", "100644,"+blob+",src/CASE.py")
	command(large, "git", "commit", "--quiet", "--message", "two names")
	largeCase := command(large, "git", "rev-parse", "HEAD")
	// A version in which the folder fresh was a link to src.
	write(filepath.Join(base, "link"), "src", 0o600)
	link := command(large, "git", "hash-object", "-w", filepath.Join(base, "link"))
	command(large, "git", "read-tree", largeBase)
	command(large, "git", "update-index", "--add", "--cacheinfo", "120000,"+link+",fresh")
	command(large, "git", "commit", "--quiet", "--message", "a link")
	largeLink := command(large, "git", "rev-parse", "HEAD")

	tools := filepath.Join(base, "tools")
	write(filepath.Join(tools, "gh"), `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
printf '%s %s\n' "$GH_HOST" "$GH_ENTERPRISE_TOKEN" >> "$GH_LOG.host"
case "$*" in
  *compare*) echo "$GH_COMMON" ;;
  *per_page*) printf '%s' "${GH_COMMENTS:-[]}" | jq -r "${!#}" ;;
  *body=@-*) if [ -n "$GH_REFUSED" ]; then echo "$GH_REFUSED" >&2; exit 1; fi; cat > "$GH_LOG.body" ;;
esac
`, 0o700)
	realGit, err := exec.LookPath("git")
	must(err)
	write(filepath.Join(tools, "git"), `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG.git"
case "$*" in
  *" check-rules "*) [ -z "$OLD_GIT" ] || exit 129 ;;
  *" fetch "*) printf '%s|%s|%s|%s\n' "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_KEY_1" "$GIT_CONFIG_VALUE_1" >> "$GH_LOG.header" ;;
  *" checkout-index "*) printf '%s\n' "$GIT_LFS_SKIP_SMUDGE" >> "$GH_LOG.lfs" ;;
esac
exec "`+realGit+`" "$@"
`, 0o700)

	type result struct{ output, summary, values, calls, body, hosts, git, header, lfs string }
	// The job has the repository in clone and runs the script in folder.
	checkIn := func(t *testing.T, work, clone, folder string, extra ...string) result {
		t.Helper()
		read := func(path string) string {
			data, _ := os.ReadFile(path)
			return string(data)
		}
		state := func() string {
			return command(clone, "git", "for-each-ref") + command(clone, "git", "count-objects", "-v") +
				fmt.Sprintf("%x", sha256.Sum256([]byte(read(filepath.Join(clone, ".git/index")))))
		}
		before := state()
		call := exec.Command("bash", script)
		call.Dir = folder
		call.Env = append(append([]string{}, plain...), "PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"), "RUNNER_OS="+system[1], "RUNNER_ARCH="+arch[1],
			"RUNNER_TEMP="+work, "GITHUB_STEP_SUMMARY="+work+"/summary", "GITHUB_OUTPUT="+work+"/values", "GITHUB_SHA="+merge, "GITHUB_EVENT_NAME=pull_request",
			"GITHUB_SERVER_URL=file://"+base+"/server", "GITHUB_REPOSITORY=owner/shop", "GH_TOKEN=synthetic", "GH_LOG="+work+"/calls",
			"QUANTUM_CHECK_DOWNLOADS=file://"+base, "CHECK_VERSION="+version, "CHECK_PATH=src", "CHECK_OPTIONS=--timeout 1m",
			"CHECK_ANNOTATIONS=true", "CHECK_BASE_SHA="+start, "CHECK_PULL_REQUEST=7")
		call.Env = append(call.Env, extra...)
		output, err := call.CombinedOutput()
		if err != nil {
			t.Fatalf("the script must not stop a job: %v\n%s", err, output)
		}
		if after := state(); after != before || command(clone, "git", "status", "--porcelain", "--ignore-submodules") != "" {
			t.Errorf("the repository of the job changed: %s, was %s", after, before)
		}
		left, _ := filepath.Glob(filepath.Join(work, "quantum-check.*", "*"))
		if strings.Contains(string(output), "Quantum Check did not run") {
			if len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		} else {
			want := []string{"quantum-check.sarif"}
			if slices.Contains(extra, "CHECK_BADGE=true") {
				want = append(want, "quantum-check.svg")
			}
			for i := range left {
				left[i] = filepath.Base(left[i])
			}
			if !slices.Equal(left, want) {
				t.Errorf("left behind: %v", left)
			}
		}
		return result{string(output), read(work + "/summary"), read(work + "/values"), read(work + "/calls"), read(work + "/calls.body"),
			read(work + "/calls.host"), read(work + "/calls.git"), read(work + "/calls.header"), read(work + "/calls.lfs")}
	}
	// As actions/checkout does it by default: one version and no history.
	check := func(t *testing.T, commit string, extra ...string) result {
		t.Helper()
		work := t.TempDir()
		clone := filepath.Join(work, "clone")
		must(os.MkdirAll(clone, 0o700))
		command(clone, "git", "init", "--quiet")
		command(clone, "git", "fetch", "--quiet", "--depth=1", "file://"+server, commit)
		command(clone, "git", "checkout", "--quiet", "--detach", commit)
		return checkIn(t, work, clone, clone, extra...)
	}
	// With the whole history, and as the test wants it.
	whole := func(t *testing.T, name, commit string, args ...string) (work, clone string) {
		t.Helper()
		work = t.TempDir()
		clone = filepath.Join(work, "job", "clone")
		must(os.MkdirAll(filepath.Dir(clone), 0o700))
		command(work, "git", append(append([]string{"clone", "--quiet", "--no-checkout"}, args...), "file://"+filepath.Join(base, "server", "owner", name), clone)...)
		command(clone, "git", "checkout", "--quiet", "--detach", commit)
		return work, clone
	}
	withParts := func(t *testing.T, clone string, args ...string) {
		t.Helper()
		command(clone, "git", append([]string{"-c", "protocol.file.allow=always", "submodule", "--quiet", "update", "--init"}, args...)...)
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
	folder := sha256.Sum256([]byte("src"))
	mark := fmt.Sprintf("<!-- quantum-check %x -->", folder[:8])
	const title = "title=At risk from quantum%3A RSA::"
	const odd = "::warning " + title

	t.Run("warnings", func(t *testing.T) {
		t.Parallel()
		expect(t, check(t, merge), 5, "::warning file=src/main.py,line=2,"+title, "::warning file=src/new.py,line=3,"+title, odd,
			"::warning file=src/old.py,line=2,"+title, "::warning file=src/shop.js,line=2,"+title)
	})
	t.Run("no warnings", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_ANNOTATIONS=false")
		expect(t, got, 5)
		if got.calls != "" {
			t.Error(got.calls)
		}
	})
	t.Run("compared with the base", func(t *testing.T) {
		t.Parallel()
		// src/main.py came to main after the pull request began, so it is not new.
		got := check(t, merge, "CHECK_COMPARE=true")
		expect(t, got, 2, "::warning file=src/new.py,line=3,"+title, odd)
		if !strings.Contains(got.output, "At risk there and gone now: 1.") {
			t.Error(got.output)
		}
	})
	t.Run("the branch itself", func(t *testing.T) {
		t.Parallel()
		got := check(t, change, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+main, "GH_COMMON="+start)
		expect(t, got, 2, "::warning file=src/new.py,line=3,"+title, odd)
		if !strings.Contains(got.calls, "compare/"+main+"..."+change) || !strings.Contains(got.output, "At risk there and gone now: 1.") {
			t.Error(got.calls, got.output)
		}
	})
	t.Run("no base to read", func(t *testing.T) {
		t.Parallel()
		got := check(t, change, "CHECK_COMPARE=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+strings.Repeat("1", 40))
		expect(t, got, 4, "::warning::Quantum Check could not read the base version")
		if strings.Count(got.output, "::stop-commands::") != 2 {
			t.Error(got.output)
		}
	})
	t.Run("dates and a badge", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_ANNOTATIONS=false")
		if !strings.Contains(got.values, "badge=\npassed-dates=\n") {
			t.Error(got.values)
		}
		got = check(t, merge, "CHECK_ANNOTATIONS=false", "CHECK_BADGE=true", "CHECK_DATES=nist", "CHECK_DATES_ON=2031-01-01")
		expect(t, got, 5)
		if !strings.Contains(got.values, "quantum-check.svg\npassed-dates=5\n") || !strings.Contains(got.summary, "deprecated since 1 January 2029") {
			t.Error(got.values, got.summary)
		}
		got = check(t, merge, "CHECK_ANNOTATIONS=false", "CHECK_FAIL_ON_DATES=true", "CHECK_DATES_ON=2028-01-01")
		expect(t, got, 5)
		if !strings.Contains(got.values, "\npassed-dates=0\n") {
			t.Error(got.values)
		}
	})
	t.Run("progress since an earlier report", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_ANNOTATIONS=false", "CHECK_BADGE=true", "CHECK_SINCE=../start.json")
		expect(t, got, 5)
		if !strings.Contains(got.output, "The report for --since could not be read") {
			t.Error(got.output)
		}
		start := filepath.Join(t.TempDir(), "start.json")
		var report, diagnostics bytes.Buffer
		folder := t.TempDir()
		write(filepath.Join(folder, "old.py"), "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n", 0o600)
		if code := run(context.Background(), []string{"code", "--format", "json", folder}, &report, &diagnostics, "", nil); code != 0 {
			t.Fatal(code, diagnostics.String())
		}
		write(start, report.String(), 0o600)
		got = check(t, merge, "CHECK_ANNOTATIONS=false", "CHECK_BADGE=true", "CHECK_SINCE="+start)
		expect(t, got, 5)
		if !strings.Contains(got.summary, "Progress: ") || !strings.Contains(got.summary, " of 1 task done since ") {
			t.Error(got.summary)
		}
	})
	t.Run("no pull request", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA=", "CHECK_PULL_REQUEST=")
		expect(t, got, 5)
		if got.calls != "" || !strings.Contains(got.output, "no base version to compare with") {
			t.Error(got.calls, got.output)
		}
	})
	t.Run("first comment", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false")
		expect(t, got, 2)
		if !strings.Contains(got.calls, "api --silent repos/owner/shop/issues/7/comments --field body=@-") || strings.Contains(got.calls, "PATCH") ||
			!strings.Contains(got.body, "adds 2 findings at risk and removes 1.") || !strings.Contains(got.body, "`src/gone.py:2`") {
			t.Errorf("%s\n%s", got.calls, got.body)
		}
	})
	t.Run("later comment", func(t *testing.T) {
		t.Parallel()
		got := check(t, main, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+main, `GH_COMMENTS=[{"id":54,"user":{"login":"someone"},"body":"`+mark+`"},{"id":55,"user":{"login":"github-actions[bot]"},"body":"`+mark+`"}]`)
		expect(t, got, 0)
		if !strings.Contains(got.calls, "--method PATCH repos/owner/shop/issues/comments/55 ") || !strings.Contains(got.body, "This change adds nothing at risk.") {
			t.Errorf("%s\n%s", got.calls, got.body)
		}
	})
	t.Run("nothing to say", func(t *testing.T) {
		t.Parallel()
		got := check(t, main, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+main)
		expect(t, got, 0)
		if strings.Contains(got.calls, "body=") {
			t.Error(got.calls)
		}
	})
	t.Run("from a fork", func(t *testing.T) {
		t.Parallel()
		expect(t, check(t, merge, "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "GH_REFUSED=HTTP 403"), 5, "::notice::Quantum Check could not write its comment.")
	})
	t.Run("a comment of someone else", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", `GH_COMMENTS=[{"id":54,"user":{"login":"someone"},"body":"`+mark+`"},{"id":55,"user":{"login":"github-actions[bot]"},"body":"other"}]`)
		expect(t, got, 5)
		if strings.Contains(got.calls, "PATCH") || !strings.Contains(got.calls, "issues/7/comments --field") {
			t.Error(got.calls)
		}
	})
	t.Run("another reason for no comment", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "GH_REFUSED=::error::no network")
		expect(t, got, 5, "::notice::Quantum Check could not write its comment. The lines above say why.")
		if !strings.Contains(got.output, "\n::error::no network\n") {
			t.Error(got.output)
		}
	})
	t.Run("the token", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false")
		secret := base64.StdEncoding.EncodeToString([]byte("x-access-token:synthetic"))
		key := "http.file://" + base + "/server/.extraheader"
		if got.header != key+"||"+key+"|AUTHORIZATION: basic "+secret+"\n" {
			t.Error(got.header)
		}
		if all := got.git + got.calls + got.output + got.summary; strings.Contains(all, "synthetic") || strings.Contains(all, secret) {
			t.Error("the token is in a command line or in the output")
		}
		if got.lfs != "1\n" {
			t.Errorf("large files: %q", got.lfs)
		}
	})
	t.Run("an enterprise server", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "shop", change)
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_COMMENT=true", "CHECK_ANNOTATIONS=false", "GITHUB_SERVER_URL=https://github.example.test", "GH_COMMON="+start)
		expect(t, got, 2)
		if got.hosts != strings.Repeat("github.example.test synthetic\n", 3) || got.header != "" {
			t.Error(got.hosts, got.header)
		}
	})
	t.Run("pull_request_target", func(t *testing.T) {
		t.Parallel()
		// The job has the base branch, and its last commit is a merge. Its first
		// parent has nothing to do with this pull request.
		expect(t, check(t, merge, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+merge, "GITHUB_EVENT_NAME=pull_request_target"), 0)
	})
	t.Run("no merge", func(t *testing.T) {
		t.Parallel()
		// A commit with one parent is not the merge that GitHub makes.
		expect(t, check(t, change, "CHECK_COMPARE=true", "GITHUB_SHA="+change, "GH_COMMON="+change), 0)
		// The job has another commit than the one that GitHub made.
		expect(t, check(t, merge, "CHECK_COMPARE=true", "GITHUB_SHA="+change, "GH_COMMON="+merge), 0)
	})
	t.Run("an earlier version", func(t *testing.T) {
		t.Parallel()
		got := check(t, merge, "CHECK_VERSION=0.7.0", "CHECK_COMPARE=true", "CHECK_COMMENT=true")
		expect(t, got, 4, "::notice::Quantum Check 0.7.0 cannot compare with the base version.", "::notice::Quantum Check 0.7.0 has no option --annotations",
			"::notice::Quantum Check 0.7.0 has no option --comment")
		if !strings.Contains(got.output, " --timeout 1m -- src\n") || got.calls != "" || got.git != "" {
			t.Error(got.output, got.calls, got.git)
		}
	})
	t.Run("options", func(t *testing.T) {
		t.Parallel()
		for options, want := range map[string]string{"": ".sarif -- src\n", "--timeout 2m\n  --max-depth 9\n": ".sarif --timeout 2m --max-depth 9 -- src\n"} {
			if got := check(t, merge, "CHECK_VERSION=0.7.0", "CHECK_ANNOTATIONS=false", "CHECK_OPTIONS="+options); !strings.Contains(got.output, want) {
				t.Errorf("%q: %s", options, got.output)
			}
		}
	})
	t.Run("places", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead)
		withParts(t, clone)
		for _, test := range []struct{ folder, path string }{{clone, "."}, {clone, "src"}, {clone, filepath.Join(clone, "src")}, {filepath.Dir(clone), "clone"},
			{filepath.Dir(clone), "clone/src"}, {clone, "libs/part"}, {clone, "fresh"}, {clone, "-dash"}} {
			got := checkIn(t, work, clone, test.folder, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeBase, "CHECK_PATH="+test.path, "GITHUB_REPOSITORY=owner/large")
			expect(t, got, 0)
			if !strings.Contains(got.output, "Compared with a baseline") || strings.Contains(got.output, "gone now") {
				t.Errorf("%s: %s", test.path, got.output)
			}
			for _, pattern := range []string{"values", "quantum-check.*"} {
				old, _ := filepath.Glob(filepath.Join(work, pattern))
				for _, path := range old {
					must(os.RemoveAll(path))
				}
			}
		}
	})
	t.Run("a submodule that changed", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeMoved)
		withParts(t, clone, "--depth=1")
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_ANNOTATIONS=false", "CHECK_BASE_SHA="+largeHead, "CHECK_PATH=.", "GITHUB_REPOSITORY=owner/large")
		expect(t, got, 1, "::notice::The base version of 1 submodules is not in this job")
	})
	t.Run("a part of the files", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead)
		command(clone, "git", "sparse-checkout", "set", "src")
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeBase, "CHECK_PATH=.", "GITHUB_REPOSITORY=owner/large")
		expect(t, got, 0)
		if strings.Contains(got.output, "gone now") {
			t.Error(got.output)
		}
	})
	t.Run("a part of the files with an older git", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead)
		command(clone, "git", "sparse-checkout", "set", "src")
		expect(t, checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeBase, "CHECK_PATH=.", "GITHUB_REPOSITORY=owner/large", "OLD_GIT=1"), 0,
			"::notice::git on this runner is older than 2.41")
	})
	t.Run("a folder that was a link", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead)
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeLink, "CHECK_PATH=fresh", "GITHUB_REPOSITORY=owner/large")
		expect(t, got, 0)
		if strings.Contains(got.output, "gone now") {
			t.Error(got.output)
		}
	})
	t.Run("a check that cannot run", func(t *testing.T) {
		t.Parallel()
		if got := check(t, merge, "CHECK_COMPARE=true", "CHECK_OPTIONS=--nothing"); !strings.Contains(got.output, "::warning::Quantum Check did not run: it ended with code 3") {
			t.Error(got.output)
		}
	})
	t.Run("a clone that gets files later", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead, "--filter=blob:none")
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeBase, "CHECK_PATH=.", "GITHUB_REPOSITORY=owner/large")
		expect(t, got, 0)
		if strings.Count(got.header, "\n") != 1 {
			t.Errorf("fetched %s", got.header)
		}
	})
	t.Run("two names for one file", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "large", largeHead)
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_BASE_SHA="+largeCase, "CHECK_PATH=src", "GITHUB_REPOSITORY=owner/large")
		expect(t, got, 0)
		if !strings.Contains(got.output, "gone now") {
			t.Error(got.output)
		}
	})
	t.Run("hooks and another owner", func(t *testing.T) {
		t.Parallel()
		work, clone := whole(t, "shop", change)
		ran := filepath.Join(work, "hook-ran")
		write(filepath.Join(clone, ".git/hooks/post-index-change"), "#!/bin/sh\n[ -z \"$GH_LOG\" ] || touch '"+ran+"'\n", 0o700)
		got := checkIn(t, work, clone, clone, "CHECK_COMPARE=true", "CHECK_ANNOTATIONS=false", "GH_COMMON="+start, "GIT_TEST_ASSUME_DIFFERENT_OWNER=1")
		expect(t, got, 2)
		if _, err := os.Stat(ran); err == nil {
			t.Error("a hook of the job ran")
		}
	})
}
