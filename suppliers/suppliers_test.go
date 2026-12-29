// SPDX-License-Identifier: Apache-2.0

package suppliers

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func sample(t *testing.T, name string) *Source {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	source, err := Read(name, data)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func ours(t *testing.T) *Source {
	t.Helper()
	run := engine.NewRun("code", "local source tree", "test")
	run.Coverage.Checked, run.Coverage.Selected = 1, 1
	for _, item := range []engine.Observation{
		{Source: "java_source", Kind: "INFERRED", Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Locator: "Keys.java", Line: 3, Result: engine.AtRisk, Reason: "x"},
		{Source: "java_source", Kind: "INFERRED", Algorithm: "ML-KEM", Parameter: "ML-KEM-768", Purpose: "key_establishment", Locator: "New.java", Line: 8, Result: engine.Unknown, Reason: "x"},
		{Source: "java_source", Kind: "INFERRED", Algorithm: "DES", Purpose: "encryption", Locator: "src/test/OldTest.java", Line: 8, Result: engine.AtRisk, Reason: "x", Context: "test"},
	} {
		run.Add(item)
	}
	data, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	source, err := Read("Our app", data)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func all(t *testing.T) *Joined {
	t.Helper()
	return Join([]*Source{ours(t), sample(t, "other-tool.cdx.json"), sample(t, "libraries.cdx.json"), sample(t, "libraries.spdx.json")}, time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
}

func TestEachKindOfListIsRead(t *testing.T) {
	joined := all(t)
	for i, want := range []string{
		"Report of Quantum Check | RSA 1024 weak_today, ML-KEM 768 new |  | 0 | 1",
		"List of cryptography (CycloneDX) | MD5 weak_today, RSA 2048 quantum, AES 128, TLS 1.2 |  | 1 | 0",
		"List of libraries (CycloneDX) |  | node-forge 1.3.1, openssl 3.0.2, org.bouncycastle:bcprov-jdk18on 1.78 | 0 | 0",
		"List of libraries (SPDX) |  | golang.org/x/crypto v0.31.0, openssl 3.4.0 | 0 | 0",
	} {
		one := joined.Sources[i]
		var found, libraries []string
		for _, item := range one.Methods {
			found = append(found, strings.TrimSpace(item.title()+" "+item.Risk))
		}
		for _, item := range one.Libraries {
			libraries = append(libraries, item.Name+" "+item.Version)
		}
		got := fmt.Sprintf("%s | %s | %s | %d | %d", one.Kind, strings.Join(found, ", "), strings.Join(libraries, ", "), len(one.Certificates), one.LeftOut)
		if got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	other := joined.Sources[1]
	if other.Tool != "Other Scanner 2.1" || other.Software != "northwind-pay 7.4" || other.Made.Format("2006-01-02") != "2026-10-02" {
		t.Errorf("%q %q %s", other.Tool, other.Software, other.Made)
	}
	if places := other.Methods[1].Places; !slices.Equal(places, []string{"src/Pay.java:40"}) || other.Methods[1].Count != 2 {
		t.Errorf("RSA is in %v, %d entries", places, other.Methods[1].Count)
	}
}

func TestAReportOfALoginSystem(t *testing.T) {
	run := engine.NewRun("login-system", "https://login.example.com", "test")
	run.Coverage.Checked, run.Coverage.Selected = 2, 2
	run.Add(engine.Observation{Source: "login_system", Kind: "OBSERVED", Algorithm: "RSA", Bits: 2048, Purpose: "signature", Locator: run.Target, Result: engine.AtRisk, Reason: "x"})
	data, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	source, err := Read("login.json", data)
	if err != nil || source.Kind != OurReport || source.Software != run.Target {
		t.Errorf("%v, %+v", err, source)
	}
	run.Add(engine.Observation{Source: "login_system", Kind: "OBSERVED", Algorithm: engine.SecretShown, Purpose: "protocol_configuration", Locator: run.Target, Result: engine.AtRisk, Reason: "x"})
	if data, err = json.Marshal(run); err != nil {
		t.Fatal(err)
	}
	if source, err = Read("login.json", data); err != nil {
		t.Fatal(err)
	}
	asked := strings.Join(source.asks(), "\n")
	if source.Methods[0].Name != engine.SecretShown || source.Methods[0].Risk != Weak || !strings.Contains(asked, "Has the published secret key been replaced") || strings.Contains(asked, "older methods") {
		t.Errorf("%+v\n%s", source.Methods, asked)
	}
}

func TestQuestionsComeFromWhatIsMissing(t *testing.T) {
	joined := all(t)
	for i, want := range [][]string{
		{"replaced: RSA 1024?"},
		{"replaced: MD5?", "has RSA and no post quantum method"},
		{"3 of them are known to have cryptography", "Can you send a list of cryptography"},
		{"2 of them are known", "Can you send"},
	} {
		if len(joined.Sources[i].Ask) != len(want) {
			t.Errorf("%s: %q", joined.Sources[i].Name, joined.Sources[i].Ask)
			continue
		}
		for n, text := range want {
			if !strings.Contains(joined.Sources[i].Ask[n], text) {
				t.Errorf("%s: %q has not %q", joined.Sources[i].Name, joined.Sources[i].Ask[n], text)
			}
		}
	}
	bare, err := Read("bare", []byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"cryptographic-asset","name":"ECDSA","cryptoProperties":{"assetType":"algorithm"}},
		{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"certificate"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(bare.Ask, "\n")
	for _, want := range []string{"When was this list made", "Which key sizes or curves are used for ECC", "names no places", "no end for 1 of 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

func TestTheJoinedFileFollowsTheStandard(t *testing.T) {
	joined := Join([]*Source{ours(t), ours(t), sample(t, "other-tool.cdx.json"), sample(t, "libraries.cdx.json"), sample(t, "libraries.spdx.json")}, time.Now())
	if joined.Sources[1].Name != "Our app (2)" {
		t.Errorf("the second list is named %q", joined.Sources[1].Name)
	}
	data, problems, err := joined.CBOM("test")
	if err != nil || len(problems) != 0 {
		t.Fatal(err, problems)
	}
	if err := cbom.Validate(data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"source-3/a1"`, `"source-1/observation-000001"`, `"source-2/observation-000001"`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("no %s", want)
		}
	}
	// The joined file is a list too.
	again, err := Read("all", data)
	if err != nil || len(again.Methods) != 6 || len(again.Libraries) != 5 {
		t.Errorf("%v %+v %+v", err, again.Methods, again.Libraries)
	}
}

func TestAListThatBreaksTheStandardIsKeptAndNamed(t *testing.T) {
	bad, err := Read("Loose", []byte(`{"bomFormat":"CycloneDX","components":[7,{"type":"no such type","name":"AES-256"},
		{"bom-ref":"x","name":"RSA-3072","cryptoProperties":{"assetType":"algorithm"}},{"bom-ref":"x","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}]}`))
	if err == nil {
		_, problems, joinErr := Join([]*Source{bad, sample(t, "libraries.cdx.json")}, time.Now()).CBOM("test")
		if joinErr != nil || !slices.Equal(problems, []string{"Loose"}) {
			t.Error(joinErr, problems)
		}
	} else if bad != nil {
		t.Error("a list and an error")
	}
	bad, err = Read("Loose", []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"x","name":"RSA-3072","cryptoProperties":{"assetType":"algorithm"}},{"bom-ref":"x","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, problems, err := Join([]*Source{bad}, time.Now()).CBOM("test"); err != nil || len(problems) != 1 {
		t.Error(err, problems)
	}
}

func TestPageAndTableKeepTheirForm(t *testing.T) {
	hostile, err := Read("=1+1", []byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"name":"<script>alert(1)</script>"}},"components":[
		{"name":"@AES <img src=x onerror=alert(1)>","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"+cmd\u001b[31m\u202e"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	joined := Join([]*Source{hostile, sample(t, "other-tool.cdx.json")}, time.Now())
	page, err := joined.HTML("test", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{"<script", "<img", "\x1b", "\u202e"} {
		if bytes.Contains(page, []byte(never)) {
			t.Errorf("the page has %q", never)
		}
	}
	data, err := joined.CSV()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff")))).ReadAll()
	if err != nil || len(rows) != 7 {
		t.Fatal(err, len(rows))
	}
	for _, row := range rows {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Errorf("a spreadsheet can read %q as a formula", cell)
			}
		}
	}
	var text strings.Builder
	if err := joined.Write(&text); err != nil || strings.ContainsAny(text.String(), "\x1b\u202e") {
		t.Errorf("%v %q", err, text.String())
	}
}

func TestManyListsHaveNoWideTable(t *testing.T) {
	var sources []*Source
	for range mostColumns + 1 {
		sources = append(sources, sample(t, "other-tool.cdx.json"))
	}
	for count, table := range map[int]bool{mostColumns: true, mostColumns + 1: false} {
		page, err := Join(slices.Clone(sources[:count]), time.Now()).HTML("test", false)
		if err != nil || bytes.Contains(page, []byte("<table>")) != table || bytes.Contains(page, []byte("<footer>")) {
			t.Errorf("%d lists: %v", count, err)
		}
	}
}

func TestOtherFilesAreRefusedInPlainWords(t *testing.T) {
	for _, text := range []string{"", "x", "[]", "{}", `{"name":"x"}`, `{"observations":7}`, `{"bomFormat":"Other"}`} {
		if _, err := Read("x", []byte(text)); err == nil {
			t.Errorf("%q was read", text)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, name := range []string{"other-tool.cdx.json", "libraries.cdx.json", "libraries.spdx.json"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		one, err := Read("x", data)
		if err != nil {
			return
		}
		joined := Join([]*Source{one}, time.Now())
		if _, _, err := joined.CBOM("test"); err != nil {
			t.Error(err)
		}
		if _, err := joined.HTML("test", true); err != nil {
			t.Error(err)
		}
		if _, err := joined.CSV(); err != nil {
			t.Error(err)
		}
	})
}

func assets(parts ...string) []byte {
	for i, one := range parts {
		name, version, _ := strings.Cut(one, "|")
		kind := `"assetType":"algorithm"`
		if version != "" || strings.Contains(one, "|") {
			kind = `"assetType":"protocol","protocolProperties":{"type":"tls","version":"` + version + `"}`
		}
		parts[i] = `{"type":"cryptographic-asset","name":"` + name + `","cryptoProperties":{` + kind + `}}`
	}
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + strings.Join(parts, ",") + `]}`)
}

func TestTheGroupDependsOnTheMethodOnly(t *testing.T) {
	for name, want := range map[string]string{
		"DHKEM(X25519, HKDF-SHA256)": "X25519 quantum", "X25519": "X25519 quantum", "X25519MLKEM768": "ML-KEM 768 new", "sntrup761x25519-sha512": "NTRU Prime new",
		"RS512": "RSA quantum", "RSA-1024": "RSA 1024 weak_today", "SM2": "SM2 quantum", "MD4": "MD4 weak_today", "secp160r1": "ECC secp160r1 weak_today", "P-192": "ECC P-192 weak_today", "P-256": "ECC P-256 quantum",
		"TLSv1.0|": "TLS 1.0 weak_today", "TLS|1.1": "TLS 1.1 weak_today", "TLS|TLSv1.2": "TLS 1.2 ", "TLS 1.3|": "TLS 1.3 ", "SSLv3|3.0": "SSL 3.0 weak_today", "TLS|": "TLS ",
		"HMAC-SHA-1": "HMAC SHA-1 weak_today", "HMAC-MD5": "HMAC MD5 weak_today", "HmacSHA1": "HMAC SHA-1 weak_today", "HMAC-SHA-256": "HMAC 256 ", "HMAC": "HMAC ",
	} {
		list, err := Read("x", assets(name))
		if err != nil || len(list.Methods) != 1 {
			t.Fatalf("%s: %v %+v", name, err, list)
		}
		if got := list.Methods[0].title() + " " + list.Methods[0].Risk; got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	for _, names := range [][]string{{"DHKEM(X25519)", "X25519"}, {"X25519", "DHKEM(X25519)"}} {
		if list, err := Read("x", assets(names...)); err != nil || len(list.Methods) != 1 || list.Methods[0].Risk != Quantum {
			t.Errorf("%v %+v", err, list)
		}
	}
}

func TestReferencesOfTheJoinedFileAreAllDifferent(t *testing.T) {
	one := `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
		{"type":"library","name":"openssl"},
		{"type":"library","bom-ref":"entry-1","name":"nss","evidence":{"occurrences":[{"bom-ref":"place-1","location":"a.java"}]}}]}`
	var lists []*Source
	for range 2 {
		list, err := Read("x", []byte(one))
		if err != nil {
			t.Fatal(err)
		}
		lists = append(lists, list)
	}
	data, problems, err := Join(lists, time.Now()).CBOM("test")
	if err != nil || len(problems) != 0 {
		t.Fatal(err, problems)
	}
	seen := map[string]bool{}
	for _, match := range regexp.MustCompile(`"bom-ref": "([^"]*)"`).FindAllStringSubmatch(string(data), -1) {
		if seen[match[1]] {
			t.Errorf("%s is there twice", match[1])
		}
		seen[match[1]] = true
	}
	if len(seen) != 8 {
		t.Errorf("%v", seen)
	}
}

func TestAListWithManyPlacesIsQuick(t *testing.T) {
	var places []string
	for i := range 60000 {
		places = append(places, fmt.Sprintf(`{"location":"src/%d.java"}`, i))
	}
	started := time.Now()
	list, err := Read("x", []byte(`{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","name":"RSA","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[`+strings.Join(places, ",")+`]}}]}`))
	if err != nil || len(list.Methods[0].Places) != 60000 || time.Since(started) > 5*time.Second {
		t.Errorf("%v in %s", err, time.Since(started))
	}
}
