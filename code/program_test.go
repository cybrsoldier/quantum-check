// SPDX-License-Identifier: Apache-2.0

package code

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The compiled samples are in testdata as text, next to their source code.
func compiled(t testing.TB, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "programs", name+".gz.base64"))
	if err != nil {
		t.Fatal(err)
	}
	packed, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(text)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(packed)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func zipped(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for name, data := range files {
		file, err := archive.Create(name)
		if err == nil {
			_, err = file.Write(data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func programRun(t testing.TB, files map[string][]byte, change func(*Options)) *engine.Run {
	t.Helper()
	folder := t.TempDir()
	for name, data := range files {
		path := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options := ProgramDefaults()
	options.ShowPaths = true
	if change != nil {
		change(&options)
	}
	run := engine.NewRun("program", "compiled software", "test")
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

// shown gives the findings in one line each.
func shown(run *engine.Run) []string {
	var out []string
	for _, item := range run.Observations {
		name := item.Algorithm
		if name == "" {
			name = item.Package + item.Version
		}
		size := item.Parameter
		if size == "" && item.Bits != 0 {
			size = fmt.Sprint(item.Bits)
		}
		out = append(out, strings.Join(strings.Fields(fmt.Sprintf("%s:%d %s %s %s %s %s", item.Locator, item.Line, item.Context, item.Kind, name, size, item.Purpose)), " "))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func has(t *testing.T, run *engine.Run, want ...string) {
	t.Helper()
	found := shown(run)
	for _, one := range want {
		if !slices.Contains(found, one) {
			t.Errorf("no %q in\n%s", one, strings.Join(found, "\n"))
			return
		}
	}
}

// Kotlin has a guide of its own, also when the report hides the file names.
func TestKotlinClassNamesItsGuide(t *testing.T) {
	jar := zipped(t, map[string][]byte{"com/acme/pay/Wallet.class": compiled(t, "Wallet.class"), "com/acme/pay/Keys.class": compiled(t, "Keys.class")})
	for _, showPaths := range []bool{true, false} {
		run := programRun(t, map[string][]byte{"app.jar": jar}, func(options *Options) { options.ShowPaths = showPaths })
		got := map[string]string{}
		for _, item := range run.Observations {
			if item.Fix != "" {
				got[fmt.Sprint(item.Algorithm, " ", item.Line)] = item.Fix
			}
			if showPaths && item.Bits == 3072 && item.Locator != "app.jar/com/acme/pay/Keys.kt" {
				t.Errorf("place %q", item.Locator)
			}
		}
		want := map[string]string{"RSA 11": "kotlin", "ECC 12": "kotlin", "ECC 13": "signatures", "MD5 14": "old-hashes", "RSA 13": "java", "X25519 50": "java"}
		for name, fix := range want {
			if got[name] != fix {
				t.Errorf("paths %v, %s: %q, want %q", showPaths, name, got[name], fix)
			}
		}
	}
}

func TestJavaClass(t *testing.T) {
	class := compiled(t, "Keys.class")
	want := []string{
		"Keys.java:13 INFERRED RSA 2048 key_generation", "Keys.java:19 INFERRED ECC signature", "Keys.java:26 INVENTORY AES encryption",
		"Keys.java:34 INFERRED SHA-1 unknown", "Keys.java:41 INFERRED ECC key_generation", "Keys.java:50 INFERRED X25519 key_establishment",
		"Keys.java:42 NAMED ECC P-256 unknown", "Keys.java:27 INVENTORY AES key_loading",
	}
	place := func(before, context string) []string {
		out := slices.Clone(want)
		for i := range out {
			where, rest, _ := strings.Cut(out[i], " ")
			out[i] = strings.Join(strings.Fields(before+where+" "+context+" "+rest), " ")
		}
		return out
	}
	jar := zipped(t, map[string][]byte{"com/acme/pay/Keys.class": class, "META-INF/maven/org.bouncycastle/x/pom.properties": []byte("version=1.78\ngroupId=org.bouncycastle\nartifactId=bcprov-jdk18on\n")})
	run := programRun(t, map[string][]byte{"out/Keys.class": class, "app.jar": jar,
		"shop.war": zipped(t, map[string][]byte{"WEB-INF/lib/other.jar": zipped(t, map[string][]byte{"Keys.class": class})})}, nil)
	has(t, run, place("out/", "")...)
	has(t, run, place("app.jar/com/acme/pay/", "")...)
	has(t, run, place("shop.war/WEB-INF/lib/other.jar/", "vendored")...)
	if found := strings.Join(shown(run), "\n"); !strings.Contains(found, "org.bouncycastle:bcprov-jdk18on1.78") {
		t.Errorf("the library of the archive is missing:\n%s", found)
	}
	if len(run.Coverage.Skipped) != 0 {
		t.Errorf("gaps: %+v", run.Coverage.Skipped)
	}
}

func TestDotnetProgram(t *testing.T) {
	run := programRun(t, map[string][]byte{"Acme.Billing.dll": compiled(t, "Acme.Billing.dll"),
		"App.deps.json": []byte(`{"libraries":{"BouncyCastle.Cryptography/2.4.0":{"type":"package"},"App/1.0.0":{"type":"project"}}}`)}, nil)
	var want []string
	for _, one := range []string{"INFERRED RSA 2048 key_generation", "INFERRED RSA signature", "INFERRED MD5 unknown", "INFERRED ECC P-256 key_generation", "INFERRED ML-KEM 768 key_generation",
		"INFERRED 3DES unknown", "INFERRED DSA 1024 key_generation", "INFERRED SHA-1 unknown", "INVENTORY SHA-256 hash", "INVENTORY PBKDF2 key_derivation"} {
		want = append(want, "Acme.Billing.dll/Acme/Billing/Keys.cs:0 "+one)
	}
	has(t, run, want...)
	if found := strings.Join(shown(run), "\n"); !strings.Contains(strings.ToLower(found), "bouncycastle.cryptography2.4.0") {
		t.Errorf("the package of the list is missing:\n%s", found)
	}
}

func TestProgramInC(t *testing.T) {
	for _, name := range []string{"c-program.elf", "c-program.macho"} {
		has(t, programRun(t, map[string][]byte{"tool": compiled(t, name)}, nil),
			"tool:0 INFERRED RSA key_generation", "tool:0 INFERRED MD5 unknown", "tool:0 INFERRED ECC unknown", "tool:0 INVENTORY AES 256 encryption", "tool:0 CONFIGURED openssl3 dependency_inventory")
	}
}

//go:noinline
func oldSum(data []byte) [16]byte { return md5.Sum(data) }

//go:noinline
func newKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 3072) }

// The test itself is a program written in Go, on each system that runs it.
func TestGoProgram(t *testing.T) {
	switch runtime.GOARCH {
	case "amd64", "arm64", "386":
	default:
		t.Skip("calls are read for these processors only")
	}
	if len(os.Args) > 90 { // Keeps the two calls in the program.
		_, _ = newKey()
		fmt.Println(oldSum(nil))
	}
	place, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(place)
	if err != nil {
		t.Fatal(err)
	}
	run := programRun(t, map[string][]byte{"tool": data}, func(options *Options) { options.MaxProgramBytes = 0 })
	found := strings.Join(shown(run), "\n")
	for _, want := range []string{"INFERRED RSA 3072 key_generation", "INFERRED MD5 unknown"} {
		if !slices.ContainsFunc(shown(run), func(line string) bool {
			return strings.Contains(line, "program_test.go:") && strings.Contains(line, want)
		}) {
			t.Errorf("no %q in\n%.4000s\n%+v", want, found, run.Coverage.Skipped)
		}
	}
}

func TestVersionTextsOfLibraries(t *testing.T) {
	for text, want := range map[string]string{
		"\x00OpenSSL 3.0.13 30 Jan 2024\x00": "openssl 3.0.13", "\x00OpenSSL 1.1.1w  11 Sep 2023\x00": "openssl 1.1.1w", "\x00OpenSSL 3.5.0-dev  1 Jan 2025\x00": "openssl 3.5.0",
		"\x00Mbed TLS 3.6.0\x00": "mbedtls 3.6.0", "\x00LibreSSL 4.0.0\x00": "libressl 4.0.0",
		"\x00needs OpenSSL 3.5 or newer\x00": "", "OpenSSL 3.5, or a hybrid": "", "\x00LibreSSL 4.0.0 is old\x00": "", "OpenSSL 3.": "",
	} {
		got := ""
		for _, item := range new(nativeProgram).packages([]byte(text)) {
			got += item.Package + " " + item.Version
		}
		if got != want {
			t.Errorf("%q gives %q, not %q", text, got, want)
		}
	}
}

func TestProgramsAreReadOnlyOnRequest(t *testing.T) {
	files := map[string][]byte{"Keys.class": compiled(t, "Keys.class"), "app.jar": zipped(t, map[string][]byte{"Keys.class": compiled(t, "Keys.class")}), "tool": compiled(t, "c-program.elf")}
	run := programRun(t, files, func(options *Options) { options.Programs = false })
	if len(run.Observations) != 0 || run.Coverage.Checked != 0 {
		t.Errorf("%v %+v", shown(run), run.Coverage)
	}
}

func TestOneFileCanBeChecked(t *testing.T) {
	place := filepath.Join(t.TempDir(), "app.jar")
	if err := os.WriteFile(place, zipped(t, map[string][]byte{"Keys.class": compiled(t, "Keys.class")}), 0o600); err != nil {
		t.Fatal(err)
	}
	options := ProgramDefaults()
	options.ShowPaths = true
	run := engine.NewRun("program", "compiled software", "test")
	if err := Scan(context.Background(), place, options, run); err != nil {
		t.Fatal(err)
	}
	has(t, run, "app.jar/Keys.java:13 INFERRED RSA 2048 key_generation")
}

func TestNamesInAProgramAreHiddenLikeOthers(t *testing.T) {
	run := programRun(t, map[string][]byte{"app.jar": zipped(t, map[string][]byte{"com/acme/pay/Keys.class": compiled(t, "Keys.class")})}, func(options *Options) { options.ShowPaths = false })
	if len(run.Observations) == 0 {
		t.Fatal("nothing found")
	}
	for _, item := range run.Observations {
		if strings.Contains(item.Locator, "acme") || strings.Contains(item.Locator, "app") {
			t.Fatalf("the report shows %q", item.Locator)
		}
	}
}

func TestLimitsOfProgramsAreGaps(t *testing.T) {
	class := compiled(t, "Keys.class")
	inner := zipped(t, map[string][]byte{"Keys.class": class, "zeros": make([]byte, 1<<20)})
	locked := zipped(t, map[string][]byte{"Keys.class": class})
	directory := bytes.Index(locked, []byte("PK\x01\x02"))
	locked[directory+8] |= 1 // The mark of a file with a password.
	for name, one := range map[string]struct {
		files  map[string][]byte
		change func(*Options)
		reason string
	}{
		"size":          {map[string][]byte{"tool": compiled(t, "c-program.elf")}, func(o *Options) { o.MaxProgramBytes = 100 }, "program is larger than --max-program-bytes"},
		"in each other": {map[string][]byte{"a.jar": zipped(t, map[string][]byte{"b.jar": zipped(t, map[string][]byte{"c.jar": inner, "zeros": make([]byte, 1<<10)})})}, func(o *Options) { o.MaxProgramBytes = int64(len(inner)) + 100 }, "packed files in each other are larger than --max-program-bytes"},
		"total":         {map[string][]byte{"a.jar": inner}, func(o *Options) { o.MaxTotalBytes = 100 }, totalBytesGap},
		"entries":       {map[string][]byte{"a.jar": inner}, func(o *Options) { o.MaxEntries = 2 }, ""},
		"password":      {map[string][]byte{"a.jar": locked}, nil, "packed file has files with a password, which were not read"},
		"broken":        {map[string][]byte{"a.jar": inner[:len(inner)/2]}, nil, archiveGap},
		"broken class":  {map[string][]byte{"A.class": class[:len(class)/2]}, nil, errClass.Error()},
		"no class":      {map[string][]byte{"A.class": []byte("text")}, nil, errClass.Error()},
	} {
		run := programRun(t, one.files, one.change)
		text := fmt.Sprintf("%+v", run.Coverage)
		if len(run.Coverage.Skipped) == 0 || !strings.Contains(text, one.reason) {
			t.Errorf("%s: %s", name, text)
		}
	}
}

func TestAnArchiveThatHasItselfEnds(t *testing.T) {
	data := zipped(t, map[string][]byte{"x": nil})
	for range 150 {
		data = zipped(t, map[string][]byte{"a.jar": data})
	}
	run := programRun(t, map[string][]byte{"a.jar": data}, nil)
	if len(run.Coverage.Skipped) == 0 {
		t.Error("the end of the search is no gap")
	}
}

func TestNamesThatLeaveTheArchive(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, compiled(t, "Keys.class"), 0o600); err != nil {
		t.Fatal(err)
	}
	class := compiled(t, "Keys.class")
	run := programRun(t, map[string][]byte{"a.jar": zipped(t, map[string][]byte{"../Up.class": class, "/abs/Root.class": class, "a\\b\\Win.class": class, "ok/Keys.class": class, "ok/\x1b[31mRed.class": class})}, nil)
	for _, item := range run.Observations {
		if !strings.HasPrefix(item.Locator, "a.jar/") || strings.Contains(item.Locator, "..") || strings.Contains(item.Locator, "\x1b") {
			t.Errorf("place %q", item.Locator)
		}
	}
	has(t, run, "a.jar/ok/Keys.java:13 INFERRED RSA 2048 key_generation")
}

// Changed copies of real programs must give a result or a gap, and never a
// crash or an endless search.
func TestDamagedPrograms(t *testing.T) {
	random := uint64(7)
	next := func(below int) int {
		random ^= random << 13
		random ^= random >> 7
		random ^= random << 17
		high, _ := bits.Mul64(random, uint64(below))
		return int(high)
	}
	files := map[string][]byte{}
	for _, name := range []string{"Keys.class", "Acme.Billing.dll", "c-program.elf", "c-program.macho"} {
		data := compiled(t, name)
		for i := range 150 {
			changed := slices.Clone(data)
			if i%5 == 0 {
				changed = changed[:next(len(changed))]
			} else {
				for range 1 << (i % 8) {
					changed[next(len(changed))] = byte(next(256))
				}
			}
			files[fmt.Sprintf("%s-%d%s", strings.ReplaceAll(name, ".", "-"), i, filepath.Ext(name))] = changed
		}
	}
	run := programRun(t, files, nil)
	for _, gap := range run.Coverage.Skipped { // The net below all readers has to stay empty.
		if strings.Contains(gap.Reason, "content is not as expected") {
			t.Errorf("a reader crashed: %+v", gap)
		}
	}
}

func FuzzJavaClass(f *testing.F) {
	f.Add(compiled(f, "Keys.class"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _ = readJavaClass(data, func(string) bool { return true }, newProgramWork(context.Background(), 1<<20))
	})
}

func FuzzNativeProgram(f *testing.F) {
	for _, name := range []string{"Acme.Billing.dll", "c-program.elf", "c-program.macho"} {
		f.Add(compiled(f, name))
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		if kind := programKind(data); kind != "" {
			work := newProgramWork(context.Background(), 1<<20)
			program := readNative(data, kind, work)
			program.calls()
			program.packages(data)
			if program.assembly != nil {
				program.assembly.calls(func(string) bool { return true }, work, func(string, []programCall, []string) {})
			}
		}
	})
}
