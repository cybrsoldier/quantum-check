// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cybrsoldier/quantum-check/methods"
)

// The results are written down, so that a change of them, for the better or
// the worse, is seen by the person who reviews it.
func TestResultsAreWrittenDown(t *testing.T) {
	const how = "If you meant to change what Quantum Check finds, run this and look at the difference:\n\n\tgo run ./accuracy -update\n"
	for set, name := range map[string]string{samples: results, cloud: clouds, helpers: called} {
		fresh, tables, err := written(context.Background(), ".", set)
		if err != nil {
			t.Fatal(err)
		}
		old, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(old, fresh) {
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
			t.Errorf("the results are not those of %s. %s\n%s", name, how, strings.Join(changes[:min(len(changes), 40)], "\n"))
		}
		if set != samples {
			continue
		}
		text, err := os.ReadFile(readme)
		if err != nil {
			t.Fatal(err)
		}
		if fresh, err := withTables(string(text), tables); err != nil || fresh != string(text) {
			t.Errorf("the tables in README.md are old. %s%v", how, err)
		}
	}
}

// Every answer is about a line that is there, and says it in our words.
func TestAnswersFitTheSamples(t *testing.T) {
	for _, set := range []string{samples, cloud, helpers} {
		t.Run(set, func(t *testing.T) { checkAnswers(t, os.DirFS(set)) })
	}
}

func checkAnswers(t *testing.T, files fs.FS) {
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
		if one.Method != "" && !methods.Says(one.Method, one.Method) {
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
		for _, call := range strings.Fields(one.Callers) {
			name, number, _ := strings.Cut(call, ":")
			line, err := strconv.Atoi(number)
			data, missing := fs.ReadFile(files, name)
			if err != nil || missing != nil || line < 1 || line > bytes.Count(data, []byte("\n"))+1 {
				t.Errorf("%s:%d: there is no %s", one.File, one.Line, call)
			}
		}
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
		{File: "go/a.go", Line: 80, Kind: "call", Code: "XDH", Method: "X25519"},
		{File: "go/a.go", Line: 100, Kind: "call", Code: "a", Method: "RSA"},
		{File: "go/a.go", Line: 102, Kind: "call", Code: "b", Method: "RSA"},
		{File: "go/a.go", Line: 110, Kind: "setting", Code: "c", Method: "TLS", Detail: "1.2;1.3"},
		{File: "go/go.mod", Line: 3, Kind: "library", Code: "golang.org/x/crypto v0.1.0"},
	}
	judged := func(reports ...report) string {
		found, mistakes := judge(answers, reports, map[spot]bool{{"go/a.go", 5}: true})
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
		for _, one := range mistakes {
			out = append(out, one.Kind)
		}
		return strings.Join(out, ", ")
	}
	at := func(line int, name, detail string) report {
		return report{File: "go/a.go", Line: line, Name: name, Detail: detail}
	}
	for _, test := range []struct {
		name    string
		want    string
		reports []report
	}{
		{"right", "RSA right sized", []report{at(10, "RSA", "2048")}},
		{"another size", "RSA right", []report{at(10, "RSA", "1024")}},
		{"a size within a larger number", "RSA right", []report{at(10, "RSA", "12048")}},
		{"another name of the method", "ECC right sized", []report{at(20, "ECDSA", "secp256r1")}},
		{"the size in the name", "RSA right sized", []report{at(10, "RSA-2048", "")}},
		{"the size of the hash", "ECC right", []report{at(20, "SHA256withECDSA", "")}},
		{"another curve with this size", "ECC right", []report{at(20, "ECDSA", "secp256k1")}},
		{"another method", "RSA place, wrong name", []report{at(10, "ECDSA", "")}},
		{"no method", "RSA place", []report{at(10, "", "")}},
		{"a name that is no method", "RSA place", []report{at(10, "private-key", "")}},
		{"the hash of a signature is not wrong", "", []report{at(20, "SHA-256", "")}},
		{"the code does not say it, and so does the tool", "right", []report{at(30, "", "")}},
		{"the code does not say it, and the tool does", "place, wrong name", []report{at(30, "MD5", "")}},
		{"a trap", "false alarm", []report{at(40, "DES", "")}},
		{"a line without an answer", "false alarm", []report{at(90, "RSA", "")}},
		{"a line that brings in a library", "", []report{at(5, "RSA", "")}},
		{"the family of a method", "X25519 place", []report{at(80, "ECC", "")}},
		{"the other way it is wrong", "ECC place, wrong name", []report{at(20, "X25519", "")}},
		{"random numbers", "", []report{at(50, "SHA-256", "")}},
		{"the first line of a long call", "RSA right", []report{at(8, "RSA", "")}},
		{"near, and something else", "false alarm", []report{at(8, "MD5", "")}},
		{"too far away", "false alarm", []report{at(7, "RSA", "")}},
		{"one of two on a line", "AES right", []report{at(60, "AES", "")}},
		{"both on a line", "AES right sized, 3DES right", []report{at(60, "AES128", ""), at(60, "3DES", "")}},
		{"the second report has the size", "RSA right sized", []report{at(10, "", ""), at(10, "RSA", "2048")}},
		{"one report between two answers", "RSA right", []report{at(101, "RSA", "")}},
		{"two reports for two answers", "RSA right, RSA right", []report{at(100, "RSA", ""), at(102, "RSA", "")}},
		{"every method on a line", "RSA right sized, wrong name, wrong name", []report{at(10, "RSA", "2048"), at(10, "MD5", ""), at(10, "DES", "")}},
		{"one of two versions", "TLS right", []report{at(110, "TLS", "1.2")}},
		{"both versions", "TLS right sized", []report{at(110, "TLS", "1.2"), at(110, "TLS", "1.3")}},
		{"a library without a line", "right", []report{{File: "go/go.mod", Name: "golang.org/x/crypto"}}},
		{"a library that is not there", "false alarm", []report{{File: "go/go.mod", Name: "openssl"}}},
		{"a method on the line of a library", "place, wrong name", []report{{File: "go/go.mod", Line: 3, Name: "MD5"}}},
	} {
		if got := judged(test.reports...); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
		slices.Reverse(test.reports)
		if got := judged(test.reports...); got != test.want {
			t.Errorf("%s, in the other order: %q, want %q", test.name, got, test.want)
		}
	}
}

func TestCallersOfAnAnswer(t *testing.T) {
	answers := []answer{{File: "go/a.go", Line: 10, Kind: "call", Method: "RSA", Detail: "2048", Callers: "go/b.go:3 go/c.go:4"}, {File: "go/a.go", Line: 10, Kind: "call", Method: "RSA", Detail: "4096", Callers: "go/c.go:9"}}
	for reported, want := range map[string]string{"go/c.go:4 go/b.go:3": allCallers, "go/b.go:3": someCallers, "go/b.go:3 go/c.go:4 go/c.go:5": someCallers, "go/c.go:9": noCallers, "": noCallers} {
		found, _ := judge(answers, []report{{"go/a.go", 10, "RSA", "2048", reported}, {"go/a.go", 10, "RSA", "4096", "go/c.go:9"}}, nil)
		if got := found[0].callers(); got != want || found[1].callers() != allCallers {
			t.Errorf("%q: %s and %s, want %s", reported, got, found[1].callers(), want)
		}
	}
	if found, _ := judge(answers, nil, nil); found[0].callers() != "" {
		t.Error("a place that was missed has no result for its callers")
	}
}

func TestImportLines(t *testing.T) {
	files := fstest.MapFS{
		"a.py":   {Data: []byte("import bcrypt\nfrom a import b\nx = important()\n")},
		"a.go":   {Data: []byte("import (\n\t\"crypto/rsa\"\n\tx \"a/b\"\n)\nvar a = \"rsa\"\n")},
		"a.ts":   {Data: []byte("import { a } from 'jose';\nconst c = require('crypto');\r\nconst d = c.createHash('md5');\n")},
		"a.c":    {Data: []byte("# include <openssl/rsa.h>\nint include;\n")},
		"a.conf": {Data: []byte("include x\n")},
	}
	var answers []answer
	for name := range files {
		answers = append(answers, answer{File: name})
	}
	got, err := importLines(files, answers)
	want := map[spot]bool{{"a.py", 1}: true, {"a.py", 2}: true, {"a.go", 2}: true, {"a.go", 3}: true, {"a.ts", 1}: true, {"a.ts", 2}: true, {"a.c", 1}: true}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("%v %v", got, err)
	}
}

func TestSays(t *testing.T) {
	for text, want := range map[string]string{
		"RSA": "RSA", "SHA256withRSA": "RSA SHA-2", "RS256": "RSA", "RSASSA-PSS": "RSA", "ECDSA": "ECC", "secp384r1": "ECC", "ES256": "ECC", "DSA": "DSA", "SHA1withDSA": "DSA SHA-1",
		"ML-DSA-65": "ML-DSA", "SLH-DSA-SHA2-128s": "SHA-2 SLH-DSA", "DESEDE": "3DES", "DES": "DES", "DES-CBC3-SHA": "3DES SHA-1", "Triple DES": "3DES", "DES-EDE3-CBC": "3DES", "ffdhe2048": "DH", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA": "AES DH RSA SHA-1 TLS", "TLS_ECDHE_RSA": "ECC RSA TLS", "TripleDES": "3DES", "ECDHE-RSA-AES128-GCM-SHA256": "AES ECC RSA SHA-2",
		"DHE-RSA-AES256-SHA": "AES DH RSA SHA-1", "SHA-1": "SHA-1", "SHA-512/256": "SHA-2", "SHA3-256": "SHA-3", "HMAC SHA-256": "HMAC SHA-2", "HS256": "HMAC", "X25519MLKEM768": "ML-KEM X25519",
		"Diffie-Hellman": "DH", "description": "", "golang.org/x/crypto": "", "legacy TLS": "TLS", "MD5": "MD5", "EdDSA": "Ed25519 Ed448", "ecdh-sha2-nistp256": "ECC SHA-2", "PBKDF2": "PBKDF2",
	} {
		var got []string
		for _, one := range methods.Names {
			if methods.Says(text, one) {
				got = append(got, one)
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
		{"name":"books.example.com","cryptoProperties":{"certificateProperties":{"subjectPublicKeyRef":"key"}},"evidence":{"occurrences":[{"location":"shop/a.go"}]}},
		{"bom-ref":"key","name":"key","cryptoProperties":{"relatedCryptoMaterialProperties":{"size":3072,"algorithmRef":"rsa"}}},
		{"bom-ref":"rsa","name":"RSA"}]}`
	reports, lost, err := readCBOM(strings.NewReader(list), answers)
	want := []report{{File: "go/shop/a.go", Line: 4, Name: "RSA", Detail: "2048"}, {File: "go/shop/a.go", Line: 9, Name: "RSA", Detail: "2048"}, {File: "go/shop/a.go", Name: "RSA", Detail: "3072"}}
	if err != nil || !slices.Equal(reports, want) || lost != (left{noPlace: 2, noFile: 2, noLine: 1}) {
		t.Errorf("%v %v %v", reports, lost, err)
	}
	for _, text := range []string{"", "{}", `{"bomFormat":"SPDX"}`} {
		if _, _, err := readCBOM(strings.NewReader(text), answers); err == nil {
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
