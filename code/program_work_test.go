// SPDX-License-Identifier: Apache-2.0

package code

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// javaClassOf makes a class with one method that gives a number and has code.
// The code finds the method owner.name in place 13 of the constants.
func javaClassOf(owner, name, kind string, code []byte) []byte {
	var out []byte
	two := func(numbers ...int) {
		for _, one := range numbers {
			out = binary.BigEndian.AppendUint16(out, uint16(one))
		}
	}
	text := func(value string) {
		out = append(out, 1)
		two(len(value))
		out = append(out, value...)
	}
	out = append(out, 0xca, 0xfe, 0xba, 0xbe)
	two(0, 61, 14)
	text("com/acme/Keys") // 1
	out = append(out, 7)
	two(1) // 2
	text("java/lang/Object")
	out = append(out, 7)
	two(3) // 4
	text("make")
	text("(I)V") // 6
	text("Code")
	text(owner) // 8
	out = append(out, 7)
	two(8) // 9
	text(name)
	text(kind) // 11
	out = append(out, 12)
	two(10, 11)
	out = append(out, 10)
	two(9, 12) // 13
	two(0x21, 2, 4, 0, 0, 1, 9, 5, 6, 1, 7)
	out = binary.BigEndian.AppendUint32(out, uint32(12+len(code)))
	two(100, 100)
	out = binary.BigEndian.AppendUint32(out, uint32(len(code)))
	out = append(out, code...)
	two(0, 0, 0)
	return out
}

func javaCalls(t *testing.T, work *programWork, data []byte) []string {
	t.Helper()
	_, calls, err := readJavaClass(data, func(name string) bool { return strings.HasPrefix(name, "java") && name != "java.lang.Object" }, work)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, one := range calls {
		out = append(out, one.text)
	}
	return out
}

func TestSmallClassesCannotAskForMuchWork(t *testing.T) {
	call := []byte{0xb8, 0, 13}
	// No machine for Java takes a method with so many values.
	many := javaClassOf("javax/crypto/Cipher", "getInstance", "("+strings.Repeat("I", 65000)+")V", bytes.Repeat(call, 2000))
	if calls := javaCalls(t, newProgramWork(context.Background(), 1<<20), many); len(calls) != 0 {
		t.Errorf("%d calls", len(calls))
	}
	most := javaClassOf("javax/crypto/Cipher", "getInstance", "("+strings.Repeat("I", 250)+")V", call)
	if calls := javaCalls(t, newProgramWork(context.Background(), 1<<20), most); len(calls) != 1 || strings.Count(calls[0], ",") != mostArguments-1 {
		t.Errorf("%.300q", calls)
	}

	// A deep stack and a jump at every place after it.
	started := time.Now()
	javaCalls(t, newProgramWork(context.Background(), 1<<20), javaClassOf("javax/crypto/Cipher", "getInstance", "()V", append(bytes.Repeat([]byte{1}, 65000), bytes.Repeat([]byte{0xa7, 0, 3}, 100000)...)))
	if spent := time.Since(started); spent > 10*time.Second {
		t.Errorf("it took %s", spent)
	}

	// Room and time that end.
	lots := javaClassOf("javax/crypto/Cipher", "getInstance", "()V", bytes.Repeat(call, 20000))
	small := newProgramWork(context.Background(), 1000)
	if calls := javaCalls(t, small, lots); len(calls) == 0 || len(calls) > 20 || !small.full {
		t.Errorf("%d calls, full %v", len(calls), small.full)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if calls := javaCalls(t, newProgramWork(ended, 1<<30), lots); len(calls) > 10000 {
		t.Errorf("%d calls after the end", len(calls))
	}
	run := programRun(t, map[string][]byte{"Keys.class": lots}, func(options *Options) { options.MaxFileBytes = 1 << 17 })
	if !slices.ContainsFunc(run.Coverage.Skipped, func(gap engine.Skip) bool { return gap.Reason == programTooMany }) {
		t.Errorf("%+v", run.Coverage.Skipped)
	}
}

func TestANumberThatCanChangeIsNoSize(t *testing.T) {
	size := []byte{0x11, 4, 0} // 1024
	call := []byte{0xb8, 0, 13}
	for name, test := range map[string]struct {
		code []byte
		want string
	}{
		"kept":                       {slices.Concat(size, []byte{0x3c, 0x1b}, call), "java.security.K.of(1024);"},
		"made larger":                {slices.Concat(size, []byte{0x3c, 0x84, 1, 1, 0x1b}, call), "java.security.K.of(v1);"},
		"made larger by much":        {slices.Concat(size, []byte{0x3c, 0xc4, 0x84, 0, 1, 4, 0, 0x1b}, call), "java.security.K.of(v1);"},
		"a parameter":                {slices.Concat([]byte{0x1a, 0x99, 0, 7}, size, []byte{0x3b, 0x1a}, call), "java.security.K.of(v2);"},
		"set again in the same part": {slices.Concat(size, []byte{0x3c}, []byte{0x11, 8, 0, 0x3c, 0x1b}, call), "java.security.K.of(2048);"},
	} {
		if got := javaCalls(t, newProgramWork(context.Background(), 1<<20), javaClassOf("java/security/K", "of", "(I)V", test.code)); !slices.Equal(got, []string{test.want}) {
			t.Errorf("%s: %q", name, got)
		}
	}

	// C#: a method that gets the address of a value can change it.
	code := dotnetCode{shared: map[int]bool{0: true}}
	code.locals, code.stores = map[int]stackValue{}, map[int]int{0: 1, 1: 1}
	for slot, want := range []bool{false, true} {
		code.push(stackValue{text: "1024"})
		code.step(0x0a+slot, nil)
		code.step(0x06+slot, nil)
		if got := code.pop().text == "1024"; got != want {
			t.Errorf("local value %d is known: %v", slot, got)
		}
	}
}

func TestSizeBeforeACallInGo(t *testing.T) {
	number, call := []byte{0xb9, 0, 4, 0, 0}, []byte{0xe8, 0, 0, 0, 0}
	for name, test := range map[string]struct {
		before []byte
		want   int
	}{
		"just before":             {number, 1024},
		"with other places":       {slices.Concat(number, []byte{0x48, 0x89, 0xc3, 0x48, 0x8d, 0x05, 1, 2, 3, 4, 0x31, 0xc0, 0x90}), 1024},
		"another call between":    {slices.Concat(number, call), 0},
		"another value":           {slices.Concat(number, []byte{0x48, 0x8b, 0x4c, 0x24, 8}), 0},
		"a number later":          {slices.Concat(number, []byte{0xb9, 0, 16, 0, 0}), 4096},
		"a jump to the place":     {slices.Concat([]byte{0x74, 5}, number), 0},
		"a jump to another place": {slices.Concat([]byte{0x74, 0x40}, number), 1024},
	} {
		text := slices.Concat(test.before, call)
		if got := goSize("amd64", text, 0, len(test.before), len(text)); got != test.want {
			t.Errorf("amd64, %s: %d", name, got)
		}
	}
	words := func(list ...uint32) (out []byte) {
		for _, one := range list {
			out = binary.LittleEndian.AppendUint32(out, one)
		}
		return out
	}
	const mov, other, bl = 0x52800002 | 1024<<5, 0xaa0103e0, 0x94000001
	for name, test := range map[string]struct {
		before []byte
		want   int
	}{
		"just before":          {words(mov, other), 1024},
		"another call between": {words(mov, bl), 0},
		"another value":        {words(mov, 0xf94007e2), 0},             // LDR X2, [SP, #8]
		"a jump to the place":  {words(0x54000040, mov), 0},             // B.EQ over the number
		"a way out":            {words(mov, 0x54000040, other), 0},      // B.EQ to the call
		"a jump elsewhere":     {words(0x54000400, mov, other), 1024},   // B.EQ far away
		"a branch on a bit":    {words(0x36000040, mov, 0xd503201f), 0}, // TBZ
	} {
		text := append(slices.Clone(test.before), words(bl)...)
		if got := goSize("arm64", text, 0, len(test.before), len(text)); got != test.want {
			t.Errorf("arm64, %s: %d", name, got)
		}
	}
}

func TestImportsOfAProgramForWindows(t *testing.T) {
	const libraries, functions = 4000, 4000
	data := make([]byte, 20*(libraries+1)+8*(functions+1)+64)
	names := 20 * (libraries + 1)
	texts := names + 8*(functions+1)
	for i := range libraries { // All of them have the same list of functions.
		binary.LittleEndian.PutUint32(data[20*i:], uint32(0x1000+names))
		binary.LittleEndian.PutUint32(data[20*i+12:], uint32(0x1000+texts))
	}
	for i := range functions {
		binary.LittleEndian.PutUint64(data[names+8*i:], uint64(0x1000+texts+14))
	}
	copy(data[texts:], "bcrypt.dll\x00")
	copy(data[texts+16:], "BCryptOpenAlgorithmProvider\x00")
	header := &pe.OptionalHeader64{}
	header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000
	file := &pe.File{OptionalHeader: header, Sections: []*pe.Section{{SectionHeader: pe.SectionHeader{VirtualAddress: 0x1000, Size: uint32(len(data)), VirtualSize: uint32(len(data))}}}}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	seen, started := map[string]bool{}, time.Now()
	peImports(file, data, newProgramWork(ctx, 1<<20), func(library, name string) { seen[library+" "+name] = true })
	if !seen["bcrypt.dll BCryptOpenAlgorithmProvider"] || len(seen) != 2 {
		t.Errorf("%v", seen)
	}
	if spent := time.Since(started); spent > timeFactor*5*time.Second {
		t.Errorf("it took %s", spent)
	}
}

func TestNamesOfLibraryFiles(t *testing.T) {
	for file, want := range map[string]string{
		"libcrypto.so.3": "openssl 3", "libssl.so.1.1": "openssl 1.1", "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib": "openssl 3", "libcrypto-3-x64.dll": "openssl 3",
		"libcrypto-1_1-x64.dll": "openssl 1.1", "libcrypto.so.10": "openssl", "/usr/lib/libcrypto.46.dylib": "libressl", "libssl3.so": "nss", "libcryptopp.so.8": "cryptopp",
		"libcrypto++.so.6": "cryptopp", "libsodium.so.23": "libsodium", "libgnutls.so.30": "gnutls", "libgcrypt.so.20": "libgcrypt", "libmbedcrypto.so.7": "mbedtls", "libc.so.6": "",
	} {
		got := ""
		for _, one := range (&nativeProgram{libraries: []string{file}}).packages(nil) {
			got += strings.TrimSpace(one.Package + " " + one.Version)
		}
		if got != want {
			t.Errorf("%s is %q, want %q", file, got, want)
		}
	}
	// Every version of a long list, and each of them once.
	var texts bytes.Buffer
	for i := range 20000 {
		texts.WriteString("\x00GnuTLS 3." + string(rune('0'+i%10)) + "." + strings.TrimLeft(string([]byte{byte('0' + i/10000), byte('0' + i/1000%10), byte('0' + i/100%10), byte('0' + i/10%10), byte('0' + i%10)}), "0") + "\x00")
	}
	started := time.Now()
	if found := (&nativeProgram{}).packages(texts.Bytes()); len(found) < 19000 || time.Since(started) > 10*time.Second {
		t.Errorf("%d in %s", len(found), time.Since(started))
	}
}

func TestArchivesWithFilesThatNobodyCanRead(t *testing.T) {
	class := javaClassOf("java/security/KeyPairGenerator", "getInstance", "(I)V", []byte{0x04, 0xb8, 0, 13})
	archive := func(names ...string) []byte {
		var out bytes.Buffer
		files := zip.NewWriter(&out)
		for i, name := range names {
			name, locked := strings.CutSuffix(name, " locked")
			data := class
			if !strings.HasSuffix(name, ".class") {
				data = []byte{byte('a' + i)}
			}
			head := &zip.FileHeader{Name: name}
			if locked {
				head.Flags = 1
			}
			file, err := files.CreateHeader(head)
			if err == nil {
				_, err = file.Write(data)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := files.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	for gap, names := range map[string][]string{
		"packed file has several files with one name, and only the first was read":  {"LICENSE", "com/acme/Keys.class", "LICENSE"},
		"packed file has files with a password, which were not read":                {"LICENSE locked", "com/acme/Keys.class"},
		"packed file has several files with one name, and only the first was read ": {"com/acme", "com/acme/Keys.class"},
	} {
		run := programRun(t, map[string][]byte{"app.jar": archive(names...)}, nil)
		if len(run.Observations) != 1 || len(run.Coverage.Skipped) != 1 || run.Coverage.Skipped[0].Reason != strings.TrimSpace(gap) {
			t.Errorf("%q: %q, gaps %+v", names, shown(run), run.Coverage.Skipped)
		}
	}
}

func TestALinkToAProgramIsFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights of their own there")
	}
	folder := t.TempDir()
	for _, name := range []string{"cellar", "bin"} {
		if err := os.Mkdir(filepath.Join(folder, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	real, link := filepath.Join(folder, "cellar", "SecretKey.class"), filepath.Join(folder, "bin", "tool")
	if err := os.WriteFile(real, javaClassOf("java/security/KeyPairGenerator", "getInstance", "(I)V", []byte{0x04, 0xb8, 0, 13}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	options := Defaults()
	options.Programs = true
	run := engine.NewRun("program", "test", "test")
	if err := Scan(context.Background(), link, options, run); err != nil || len(run.Observations) != 1 {
		t.Errorf("%v %+v %+v", err, run.Observations, run.Coverage)
	}
	// A check of source code does not read it, and still says so.
	options.Programs = false
	run = engine.NewRun("code", "test", "test")
	if err := Scan(context.Background(), filepath.Dir(real), options, run); err != nil || len(run.Coverage.Skipped) == 0 || run.Coverage.Skipped[0].Reason != "sensitive input name excluded" {
		t.Errorf("%v %+v", err, run.Coverage)
	}
}
