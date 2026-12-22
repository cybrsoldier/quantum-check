// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// The results are written down, so that a change of them, for the better or
// the worse, is seen by the person who reviews it.
func TestResultsAreWrittenDown(t *testing.T) {
	answers, err := readAnswers(os.DirFS(samples))
	if err != nil {
		t.Fatal(err)
	}
	reports, err := scan(context.Background(), samples, answers)
	if err != nil {
		t.Fatal(err)
	}
	found, alarms := judge(answers, reports)
	old, err := os.ReadFile(results)
	if err != nil {
		t.Fatal(err)
	}
	const how = "If you meant to change what Quantum Check finds, run this and look at the difference:\n\n\tgo run ./accuracy -update\n"
	if fresh := resultTable(found, alarms); !bytes.Equal(old, fresh) {
		before, after := strings.Split(string(old), "\n"), strings.Split(string(fresh), "\n")
		var changes []string
		for _, line := range before {
			if !slices.Contains(after, line) {
				changes = append(changes, "- "+line)
			}
		}
		for _, line := range after {
			if !slices.Contains(before, line) {
				changes = append(changes, "+ "+line)
			}
		}
		t.Errorf("the results are not those of results.csv. %s\n%s", how, strings.Join(changes[:min(len(changes), 40)], "\n"))
	}
	text, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	if fresh, err := withTables(string(text), tables(found, alarms, true)); err != nil || fresh != string(text) {
		t.Errorf("the tables in README.md are old. %s%v", how, err)
	}
}

// Every answer is about a line that is there, and says it in our words.
func TestAnswersFitTheSamples(t *testing.T) {
	files := os.DirFS(samples)
	answers, err := readAnswers(files)
	if err != nil {
		t.Fatal(err)
	}
	lines, seen := map[string][]string{}, map[string]bool{}
	last := answer{}
	for _, one := range answers {
		if lines[one.File] == nil {
			data, err := fs.ReadFile(files, one.File)
			if err != nil {
				t.Error(err)
				continue
			}
			lines[one.File] = strings.Split(string(data), "\n")
		}
		if one.Line < 1 || one.Line > len(lines[one.File]) || !strings.Contains(lines[one.File][one.Line-1], one.Code) {
			t.Errorf("%s:%d does not have %q", one.File, one.Line, one.Code)
		}
		if !slices.Contains(counted, one.Kind) && one.Kind != trap && one.Kind != outside {
			t.Errorf("%s:%d: the kind %q is not known", one.File, one.Line, one.Kind)
		}
		if (one.Kind == trap || one.Kind == outside) && one.Method != "" {
			t.Errorf("%s:%d: a %s has no method", one.File, one.Line, one.Kind)
		}
		if one.Method != "" && !says(one.Method, one.Method) {
			t.Errorf("%s:%d: %q is not found by its own name", one.File, one.Line, one.Method)
		}
		if one.File == last.File && one.Line < last.Line {
			t.Errorf("%s:%d is not in order", one.File, one.Line)
		}
		key := one.File + "\x00" + one.Code + "\x00" + one.Method + "\x00" + one.Detail + "\x00" + one.Kind + "\x00" + string(rune(one.Line))
		if seen[key] {
			t.Errorf("%s:%d: %q is there twice", one.File, one.Line, one.Code)
		}
		seen[key], last = true, one
	}
	// A file without an answer is a mistake: a file with nothing in it has a trap.
	err = fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(files, name)
		if bytes.Contains(data, []byte("PRIVATE KEY-----\n")) {
			t.Errorf("%s has a private key", name)
		}
		if path.Base(name) != "answers.csv" && lines[name] == nil {
			t.Errorf("%s has no answers", name)
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
	if _, err := readAnswers(os.DirFS(projects)); err != nil {
		t.Error(err)
	}
}

func TestJudge(t *testing.T) {
	answers := []answer{
		{File: "go/a.go", Line: 10, Kind: "call", Code: "rsa.GenerateKey", Method: "RSA", Detail: "2048"},
		{File: "go/a.go", Line: 20, Kind: "call", Code: "Sign", Method: "ECC", Detail: "P-256;SHA-256"},
		{File: "go/a.go", Line: 30, Kind: "call", Code: "hash.New(name)"},
		{File: "go/a.go", Line: 40, Kind: trap, Code: "description"},
		{File: "go/a.go", Line: 50, Kind: outside, Code: "rand.Read"},
		{File: "go/a.go", Line: 60, Kind: "setting", Code: "AES128-SHA", Method: "AES", Detail: "128"},
		{File: "go/a.go", Line: 60, Kind: "setting", Code: "DES-CBC3-SHA", Method: "3DES"},
		{File: "go/go.mod", Line: 3, Kind: "library", Code: "golang.org/x/crypto v0.1.0"},
	}
	judged := func(reports ...report) (string, int) {
		found, alarms := judge(answers, reports)
		var out []string
		for _, one := range found {
			if one.Result != missed {
				text := one.Method + " " + one.Result
				if one.Sized {
					text += " sized"
				}
				out = append(out, strings.TrimSpace(text))
			}
		}
		return strings.Join(out, ", "), len(alarms)
	}
	for _, test := range []struct {
		name   string
		report report
		want   string
		alarms int
	}{
		{"right", report{"go/a.go", 10, "RSA", "2048"}, "RSA right sized", 0},
		{"another size", report{"go/a.go", 10, "RSA", "1024"}, "RSA right", 0},
		{"a size within a larger number", report{"go/a.go", 10, "RSA", "12048"}, "RSA right", 0},
		{"another name of the method", report{"go/a.go", 20, "ECDSA", "secp256r1"}, "ECC right sized", 0},
		{"the size in the name", report{"go/a.go", 10, "RSA-2048", ""}, "RSA right sized", 0},
		{"another method", report{"go/a.go", 10, "ECDSA", ""}, "RSA wrong", 0},
		{"no method", report{"go/a.go", 10, "", ""}, "RSA place", 0},
		{"the hash of a signature is not wrong", report{"go/a.go", 20, "SHA-256", ""}, "", 0},
		{"the code does not say it, and so does the tool", report{"go/a.go", 30, "", ""}, "right", 0},
		{"the code does not say it, and the tool does", report{"go/a.go", 30, "MD5", ""}, "wrong", 0},
		{"a trap", report{"go/a.go", 40, "DES", ""}, "", 1},
		{"a line without an answer", report{"go/a.go", 70, "RSA", ""}, "", 1},
		{"random numbers", report{"go/a.go", 50, "SHA-256", ""}, "", 0},
		{"the first line of a long call", report{"go/a.go", 8, "RSA", ""}, "RSA right", 0},
		{"near, and something else", report{"go/a.go", 8, "MD5", ""}, "", 1},
		{"too far away", report{"go/a.go", 7, "RSA", ""}, "", 1},
		{"one of two on a line", report{"go/a.go", 60, "AES", ""}, "AES right", 0},
		{"a library without a line", report{"go/go.mod", 0, "golang.org/x/crypto", ""}, "right", 0},
		{"a library that is not there", report{"go/go.mod", 0, "openssl", ""}, "", 1},
	} {
		if got, alarms := judged(test.report); got != test.want || alarms != test.alarms {
			t.Errorf("%s: %q and %d false alarms, want %q and %d", test.name, got, alarms, test.want, test.alarms)
		}
	}
	// The best of two reports counts.
	if got, _ := judged(report{"go/a.go", 10, "", ""}, report{"go/a.go", 10, "RSA", "2048"}, report{"go/a.go", 10, "MD5", ""}); got != "RSA right sized" {
		t.Errorf("two reports: %q", got)
	}
}

func TestSays(t *testing.T) {
	for text, want := range map[string]string{
		"RSA": "RSA", "SHA256withRSA": "RSA SHA-2", "RS256": "RSA", "RSASSA-PSS": "RSA", "ECDSA": "ECC", "secp384r1": "ECC", "ES256": "ECC", "DSA": "DSA", "SHA1withDSA": "DSA SHA-1",
		"ML-DSA-65": "ML-DSA", "SLH-DSA-SHA2-128s": "SHA-2 SLH-DSA", "DESEDE": "3DES", "DES": "DES", "DES-CBC3-SHA": "DES SHA-1", "TripleDES": "3DES", "ECDHE-RSA-AES128-GCM-SHA256": "AES ECC RSA SHA-2",
		"DHE-RSA-AES256-SHA": "AES DH RSA SHA-1", "SHA-1": "SHA-1", "SHA-512/256": "SHA-2", "SHA3-256": "SHA-3", "HMAC SHA-256": "HMAC SHA-2", "HS256": "HMAC", "X25519MLKEM768": "ML-KEM X25519",
		"Diffie-Hellman": "DH", "description": "", "golang.org/x/crypto": "", "legacy TLS": "TLS", "MD5": "MD5", "EdDSA": "Ed25519 Ed448", "ecdh-sha2-nistp256": "ECC SHA-2", "PBKDF2": "PBKDF2",
	} {
		var got []string
		for _, one := range spelling {
			if says(text, one.method) {
				got = append(got, one.method)
			}
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

// The inventory of another tool can use the whole path of a file or its end.
func TestReadCBOM(t *testing.T) {
	answers := []answer{{File: "go/shop/a.go", Line: 4, Kind: "call", Method: "RSA", Detail: "2048"}, {File: "go/b.go", Line: 1}, {File: "java/b.go", Line: 1}}
	const list = `{"bomFormat":"CycloneDX","components":[
		{"name":"RSA","cryptoProperties":{"algorithmProperties":{"parameterSetIdentifier":"2048"}},"evidence":{"occurrences":[{"location":"/home/me/go/shop/a.go","line":4},{"location":"shop/a.go","line":9},{"location":"b.go","line":1},{"location":"c.go"}]}},
		{"name":"nothing seen"}]}`
	reports, err := readCBOM(strings.NewReader(list), answers)
	want := []report{{"go/shop/a.go", 4, "RSA", "2048"}, {"go/shop/a.go", 9, "RSA", "2048"}}
	if err != nil || !slices.Equal(reports, want) {
		t.Errorf("%v %v", reports, err)
	}
	for _, text := range []string{"", "{}", `{"bomFormat":"SPDX"}`} {
		if _, err := readCBOM(strings.NewReader(text), answers); err == nil {
			t.Errorf("%q was read as an inventory", text)
		}
	}
}

func TestBadAnswers(t *testing.T) {
	for _, text := range []string{"", "file,line\n", strings.Join(columns, ",") + "\na.go,x,call,c,RSA,,\n", strings.Join(columns, ",") + "\na.go,1\n"} {
		if _, err := parseAnswers(strings.NewReader(text)); err == nil {
			t.Errorf("%q was read", text)
		}
	}
}
