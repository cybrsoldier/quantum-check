// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A nativeProgram is a program for a processor: what it takes from other
// libraries, and its instructions.
type nativeProgram struct {
	machine   string
	libraries []string
	imports   map[string]string // The library of each function, where the program says it.
	text      []byte
	assembly  *assembly // Of a program for .NET.
	broken    string
}

// programKind says from its first bytes if a file is a program.
func programKind(head []byte) string {
	if len(head) < 4 {
		return ""
	}
	switch {
	case string(head[:4]) == "\x7fELF":
		return "elf"
	case string(head[:2]) == "MZ":
		return "pe"
	case string(head[:4]) == "\xca\xfe\xba\xbe":
		return "fat"
	}
	switch at32(head, 0) {
	case 0xfeedface, 0xfeedfacf:
		return "macho"
	}
	return ""
}

func readNative(data []byte, kind string, work *programWork) *nativeProgram {
	out := &nativeProgram{imports: map[string]string{}}
	var err error
	switch kind {
	case "elf":
		err = out.elf(data)
	case "pe":
		err = out.pe(data, work)
	case "macho", "fat":
		if kind == "fat" { // The parts are the same program for other processors.
			data = firstOfFat(data)
		}
		var file *macho.File
		if !machoNamesFit(data) {
			err = errNames
		} else if file, err = macho.NewFile(bytes.NewReader(data)); err == nil {
			out.macho(file)
		}
	}
	if err != nil {
		out.broken = "compiled program could not be read"
	}
	return out
}

func (p *nativeProgram) elf(data []byte) error {
	if !elfNamesFit(data) {
		return errNames
	}
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return err
	}
	// Every list of names that is copied below. A program never packs them.
	names := 0
	for _, section := range file.Sections {
		switch section.Type {
		case elf.SHT_DYNSYM, elf.SHT_GNU_VERNEED, elf.SHT_GNU_VERDEF, elf.SHT_DYNAMIC:
			if section.Flags&elf.SHF_COMPRESSED != 0 || int(section.Link) >= len(file.Sections) {
				return errNames
			}
			names += int(min(section.Size, uint64(len(data)))) / 8
			if from := file.Sections[section.Link]; from.Flags&elf.SHF_COMPRESSED != 0 || !namesFit(names, inside(data, from.Offset, from.FileSize), len(data)) {
				return errNames
			}
		}
	}
	p.machine = map[elf.Machine]string{elf.EM_X86_64: "amd64", elf.EM_386: "386", elf.EM_AARCH64: "arm64"}[file.Machine]
	p.libraries, _ = file.ImportedLibraries()
	symbols, _ := file.ImportedSymbols()
	for _, one := range symbols {
		p.imports[one.Name] = one.Library
	}
	if section := file.Section(".text"); section != nil && section.Type != elf.SHT_NOBITS && section.Flags&elf.SHF_COMPRESSED == 0 {
		p.text, _ = section.Data()
	}
	return nil
}

func (p *nativeProgram) macho(file *macho.File) {
	p.machine = map[macho.Cpu]string{macho.CpuAmd64: "amd64", macho.Cpu386: "386", macho.CpuArm64: "arm64"}[file.Cpu]
	p.libraries, _ = file.ImportedLibraries()
	symbols, _ := file.ImportedSymbols()
	for _, name := range symbols {
		p.imports[strings.TrimPrefix(name, "_")] = ""
	}
	if section := file.Section("__text"); section != nil {
		p.text, _ = section.Data()
	}
}

// peFile opens a program for Windows or for .NET. A .NET file that was
// prepared for macOS or Linux has a mark on its kind of processor, which
// debug/pe does not know.
func peFile(data []byte) (*pe.File, error) {
	if at := at32(data, 0x3c); at > 0 && at+6 <= len(data) && string(data[at:min(at+4, len(data))]) == "PE\x00\x00" {
		machine := binary.LittleEndian.Uint16(data[at+4:])
		for _, system := range []uint16{0x4644, 0x7b79, 0xadc4, 0x1993, 0x1992} { // Apple, Linux, FreeBSD, NetBSD, SunOS.
			switch machine ^ system {
			case pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_MACHINE_ARM64, pe.IMAGE_FILE_MACHINE_I386, pe.IMAGE_FILE_MACHINE_ARMNT:
				binary.LittleEndian.PutUint16(data[at+4:], machine^system)
			}
		}
	}
	// The symbols are not needed, and debug/pe would copy every one of them. The
	// texts after them hold the long names of sections.
	if at := at32(data, 0x3c); at > 0 && at+24 <= len(data) {
		place, count := binary.LittleEndian.Uint32(data[at+12:]), binary.LittleEndian.Uint32(data[at+16:])
		texts := uint64(place) + 18*uint64(count)
		if place != 0 && texts < 1<<32 {
			binary.LittleEndian.PutUint32(data[at+12:], uint32(texts))
			binary.LittleEndian.PutUint32(data[at+16:], 0)
			if sections := int(binary.LittleEndian.Uint16(data[at+6:])); !namesFit(sections, inside(data, texts, uint64(max(0, at32(data, int(texts))))), len(data)) {
				return nil, errNames
			}
		}
	}
	return pe.NewFile(bytes.NewReader(data))
}

// peImports gives what a program for Windows takes from which library. debug/pe
// has the same, but copies a list as often as a hostile file names it.
func peImports(file *pe.File, data []byte, work *programWork, found func(library, name string)) {
	var place uint32
	width := 4
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		place = header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress
	case *pe.OptionalHeader64:
		place, width = header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress, 8
	}
	memory := func(address uint32) []byte {
		for _, section := range file.Sections {
			if address >= section.VirtualAddress && address-section.VirtualAddress < section.Size {
				return inside(data, uint64(section.Offset)+uint64(address-section.VirtualAddress), uint64(section.Size-(address-section.VirtualAddress)))
			}
		}
		return nil
	}
	text := func(address uint32) string {
		part := memory(address)
		part = part[:min(len(part), longestCall)]
		end := max(0, bytes.IndexByte(part, 0))
		return string(part[:end])
	}
	for list := memory(place); place != 0 && len(list) >= 20 && !work.stop(64); list = list[20:] {
		names, library := binary.LittleEndian.Uint32(list), text(binary.LittleEndian.Uint32(list[12:]))
		if names == 0 {
			names = binary.LittleEndian.Uint32(list[16:])
		}
		if library == "" || names == 0 {
			return
		}
		found(library, "")
		for part := memory(names); len(part) >= width && !work.stop(64); part = part[width:] {
			value := littleNumber(part[:width])
			if value == 0 {
				break
			}
			if value>>(8*width-1) == 0 && value < 1<<31 { // Otherwise it has a number and no name.
				found(library, text(uint32(value)+2))
			}
		}
	}
}

func (p *nativeProgram) pe(data []byte, work *programWork) error {
	file, err := peFile(data)
	if err != nil {
		return err
	}
	if p.assembly, err = readAssembly(file, int64(len(data))); err != nil {
		p.broken = err.Error()
	}
	p.machine = map[uint16]string{pe.IMAGE_FILE_MACHINE_AMD64: "amd64", pe.IMAGE_FILE_MACHINE_I386: "386", pe.IMAGE_FILE_MACHINE_ARM64: "arm64"}[file.Machine]
	libraries := map[string]bool{}
	peImports(file, data, work, func(library, name string) {
		if name != "" {
			p.imports[name] = library
		}
		if !libraries[library] {
			libraries[library] = true
			p.libraries = append(p.libraries, library)
		}
	})
	if section := file.Section(".text"); section != nil {
		p.text, _ = section.Data()
	}
	return nil
}

// The files of the libraries whose functions are known, by the library that
// cCalls names, and the package that they come from.
var nativeLibraries = []struct{ start, library, name string }{
	{"libcryptopp", "", "cryptopp"}, {"libcrypto++", "", "cryptopp"}, {"libssl3.", "", "nss"}, // Before the shorter names.
	{"libcrypto", "openssl", "openssl"}, {"libssl", "openssl", "openssl"}, {"libeay32", "openssl", "openssl"}, {"ssleay32", "openssl", "openssl"},
	{"libmbedtls", "mbedtls", "mbedtls"}, {"libmbedcrypto", "mbedtls", "mbedtls"}, {"libmbedx509", "mbedtls", "mbedtls"},
	{"libwolfssl", "wolfcrypt", "wolfssl"}, {"wolfssl", "wolfcrypt", "wolfssl"},
	{"libsodium", "sodium", "libsodium"}, {"liboqs", "oqs", "liboqs"}, {"oqs.", "oqs", "liboqs"},
	{"bcrypt.dll", "windows", ""}, {"ncrypt.dll", "windows", ""}, {"advapi32.dll", "windows", ""}, {"crypt32.dll", "windows", ""},
	{"libsystem.", "apple", ""}, {"libcommoncrypto", "apple", ""},
	{"libgcrypt", "", "libgcrypt"}, {"libgnutls", "", "gnutls"}, {"libnss3", "", "nss"}, {"libnettle", "nettle", "nettle"}, {"libhogweed", "nettle", "nettle"},
	{"libbotan", "", "botan"},
}

// The OpenSSL that comes with macOS is LibreSSL, with numbers of its own.
var appleLibrary = regexp.MustCompile(`^/usr/lib/lib(?:crypto|ssl)\.[1-9][0-9]\.dylib$`)

func nativeLibrary(file string) (library, name string) {
	if appleLibrary.MatchString(file) {
		return "openssl", "libressl"
	}
	file = strings.ToLower(path.Base(strings.ReplaceAll(file, "\\", "/")))
	for _, one := range nativeLibraries {
		if strings.HasPrefix(file, one.start) {
			return one.library, one.name
		}
	}
	return "", ""
}

// nativeListed says what a function of OpenSSL is that the rules for C do not
// have. All of them are for the inventory only.
var nativeListed = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	add := func(names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[name] = rule
		}
	}
	for _, mode := range []string{"gcm", "cbc", "ctr", "ccm", "ecb", "xts", "ocb", "wrap"} {
		rule := listed("AES", "encryption")
		if mode != "xts" && mode != "ocb" && mode != "wrap" {
			rule = rule.in(mode)
		}
		add("EVP_aes_128_"+mode+" EVP_aes_192_"+mode+" EVP_aes_256_"+mode, rule)
	}
	add("AES_set_encrypt_key AES_set_decrypt_key AES_encrypt AES_decrypt AES_cbc_encrypt", listed("AES", "encryption"))
	add("EVP_chacha20_poly1305", listed("ChaCha20-Poly1305", "encryption"))
	add("EVP_chacha20", listed("ChaCha20", "encryption"))
	for _, size := range []string{"224", "256", "384", "512"} {
		add("EVP_sha"+size+" SHA"+size+" SHA"+size+"_Init", listed("SHA-"+size, "hash"))
		add("EVP_sha3_"+size, listed("SHA3-"+size, "hash"))
	}
	add("PKCS5_PBKDF2_HMAC PKCS5_PBKDF2_HMAC_SHA1", listed("PBKDF2", "key_derivation"))
	add("EVP_PBE_scrypt", listed("scrypt", "key_derivation"))
	add("SSL_CTX_new SSL_CTX_new_ex SSL_new", listed("TLS", "key_establishment"))
	return calls
}()

// calls gives what the functions show that the program takes from a library.
// Which arguments they get is not in the list of functions.
func (p *nativeProgram) calls() []engine.Observation {
	there := map[string]bool{}
	for _, file := range p.libraries {
		library, _ := nativeLibrary(file)
		there[library] = true
	}
	var out []engine.Observation
	names := make([]string, 0, len(p.imports))
	for name := range p.imports {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		from := p.imports[name]
		call, known := cCalls[name]
		if !known {
			if rule := nativeListed[name]; rule.reason != "" {
				call, known = cCall{library: "openssl", rule: rule}, true
			}
		}
		if library, _ := nativeLibrary(from); !known || from != "" && library != call.library || from == "" && !there[call.library] {
			continue
		}
		if call.library == "nettle" && !strings.HasPrefix(name, "nettle_") {
			continue // The other names are only in the headers, so this is a function of the program itself.
		}
		switch call.read {
		case "variable", "setting", "sexp":
			continue // Only what is given to it says that there is a method.
		}
		rule := call.rule
		if rule.algorithm == "" { // Its arguments or its key say it, and nobody can look at them here.
			purpose := rule.purpose
			if purpose == "" {
				purpose = "unknown"
			}
			rule = chosen(purpose)
		}
		item := rule.observation("native", 0)
		item.Source = "native_program"
		if !slices.ContainsFunc(out, func(known engine.Observation) bool { // MD5_Init and MD5 are one method.
			return known.Kind == item.Kind && known.Algorithm == item.Algorithm && known.Parameter == item.Parameter && known.Purpose == item.Purpose &&
				known.Mode == item.Mode && known.Padding == item.Padding && known.Reason == item.Reason
		}) {
			out = append(out, item)
		}
	}
	return out
}

var (
	fileVersion = regexp.MustCompile(`^lib(?:crypto|ssl)(?:\.so\.(1\.[01](?:\.[0-9])?|[34])$|[-.](1[._][01](?:[._][0-9])?|[34])(?:-[a-z0-9]+)?\.(?:dylib|dll)$)`)
	// The version text of a library is a text of its own, and that of OpenSSL
	// has a date. A message that only speaks of a version is none.
	librarySays = regexp.MustCompile(`^(?s:.)?(?:(OpenSSL) ([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-z]{0,2})(?:-[a-z0-9-]{1,20})? {1,2}[0-9]{1,2} [A-Z][a-z]{2} [0-9]{4}|(LibreSSL|wolfSSL|[mM]bed TLS|GnuTLS) ([0-9]+\.[0-9]+(?:\.[0-9]+)?)\x00)`)
	crateIn     = regexp.MustCompile(`^[^/\\\x00]{1,80}[/\\]([a-z0-9][a-z0-9_-]{0,60}?)-([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,30})[/\\]`)
)

// packages gives the libraries that the program names: the files that it loads
// when it starts, the version text of a library that is a part of it, and the
// places of Rust crates in its messages.
func (p *nativeProgram) packages(data []byte) []engine.Observation {
	found := map[[2]string]string{} // How it is there, by name and version.
	for _, file := range p.libraries {
		if _, name := nativeLibrary(file); name != "" {
			// Only OpenSSL has its version in the name of the file. Others have
			// another number there, such as 23 for libsodium 1.0.18.
			version := ""
			if name == "openssl" {
				if match := fileVersion.FindStringSubmatch(path.Base(strings.ReplaceAll(file, "\\", "/"))); match != nil {
					version = strings.ReplaceAll(match[1]+match[2], "_", ".")
				}
			}
			found[[2]string{name, version}] = "loaded"
		}
	}
	for _, word := range []string{"OpenSSL ", "LibreSSL ", "wolfSSL ", "bed TLS ", "GnuTLS "} {
		for rest, from := data, 0; ; {
			at := bytes.Index(rest[from:], []byte(word))
			if at < 0 {
				break
			}
			from += at
			if match := librarySays.FindSubmatch(rest[max(0, from-1):min(len(rest), from+60)]); match != nil {
				name := strings.ReplaceAll(strings.ToLower(string(match[1])+string(match[3])), " ", "")
				if key := [2]string{name, string(match[2]) + string(match[4])}; found[key] == "" {
					found[key] = "named"
				}
			}
			from += len(word)
		}
	}
	for _, folder := range []string{"/registry/src/", `\registry\src\`} {
		for from := 0; ; {
			at := bytes.Index(data[from:], []byte(folder))
			if at < 0 {
				break
			}
			from += at + len(folder)
			if match := crateIn.FindSubmatch(data[from:min(len(data), from+200)]); match != nil {
				if name := cargoPackages[strings.ReplaceAll(string(match[1]), "_", "-")]; name != "" {
					found[[2]string{name, string(match[2])}] = "included"
				}
			}
		}
	}
	for key := range found { // OpenSSL also has its short version, as in OpenSSL 3.6.
		for version := key[1]; ; {
			end := max(0, strings.LastIndexByte(version, '.'))
			if version = version[:end]; key[1] != "" {
				delete(found, [2]string{key[0], version})
			}
			if end == 0 {
				break
			}
		}
	}
	var out []engine.Observation
	for key, relation := range found {
		item := declaredDependency("native_program", key[0], key[1], relation)
		item.Version = key[1] // Also a version such as 1.1.1w.
		if key[1] == "" {
			item.Kind = engine.Inventory
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b engine.Observation) int {
		return strings.Compare(a.Package+"\x00"+a.Version, b.Package+"\x00"+b.Version)
	})
	return out
}

const chaChaOrSalsa = "a text that ChaCha20 and its older relative Salsa20 both need is a part of the program; whether it is used is unobserved"
const partOfProgram = "a table that only this method needs is a part of the program; whether it is used is unobserved"

// The tables that methods need. A program that has one holds the method, in a
// library that was copied into it.
var nativeTables = func() []struct {
	parts [][]byte
	rule  sourceRule
} {
	words := func(big bool, size int, values ...uint64) []byte {
		var out []byte
		for _, value := range values {
			for i := range size {
				shift := 8 * i
				if big {
					shift = 8 * (size - 1 - i)
				}
				out = append(out, byte(value>>shift))
			}
		}
		return out
	}
	both := func(size int, values ...uint64) [][]byte {
		return [][]byte{words(false, size, values...), words(true, size, values...)}
	}
	named := func(algorithm, parameter string, bits int, purpose string) sourceRule {
		return sourceRule{algorithm: algorithm, parameter: parameter, bits: bits, purpose: purpose, result: engine.Unknown, reason: engine.NamedReason}
	}
	return []struct {
		parts [][]byte
		rule  sourceRule
	}{
		{append(both(4, 0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d), []byte("\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76")), listed("AES", "encryption")},
		{both(4, 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5), listed("SHA-256", "hash")},
		{both(8, 0x428a2f98d728ae22, 0x7137449123ef65cd), listed("SHA-512", "hash")},
		{both(8, 0x0000000000000001, 0x0000000000008082, 0x800000000000808a), listed("SHA-3", "hash")},
		{both(4, 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee), listed("MD5", "hash")},
		{[][]byte{[]byte("expand 32-byte k")}, listed("ChaCha20", "encryption")},
		{[][]byte{[]byte("\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20")}, named("RSA", "", 0, "signature")},
		{[][]byte{ // The number b of the curve, in the orders that libraries use.
			[]byte("\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc"),
			words(false, 8, 0x3bce3c3e27d2604b, 0x651d06b0cc53b0f6),
			words(false, 8, 0xd89cdf6229c4bddf, 0xacf005cd78843090),
		}, named("ECC", "P-256", 256, "unknown")},
		{[][]byte{
			[]byte("\xb3\x31\x2f\xa7\xe2\x3e\xe7\xe4\x98\x8e\x05\x6b\xe3\xf8\x2d\x19"),
			words(false, 8, 0x2a85c8edd3ec2aef, 0xc656398d8a2ed19d),
		}, named("ECC", "P-384", 384, "unknown")},
		{both(2, 2285, 2571, 2970, 1812, 1493, 1422), named("ML-KEM", "", 0, "key_establishment")},
		{both(4, 25847, 0xffd83102, 0xfff81503, 0x00039e44), named("ML-DSA", "", 0, "signature")},
	}
}()

func nativeParts(data []byte) []engine.Observation {
	var out []engine.Observation
	for _, table := range nativeTables {
		if slices.ContainsFunc(table.parts, func(part []byte) bool { return bytes.Contains(data, part) }) {
			item := table.rule.observation("native", 0)
			item.Source, item.Reason = "native_program", partOfProgram
			if item.Algorithm == "ChaCha20" {
				item.Reason = chaChaOrSalsa
			}
			out = append(out, item)
		}
	}
	return out
}

func goBuild(data []byte) *buildinfo.BuildInfo {
	if programKind(data) == "fat" {
		data = firstOfFat(data)
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	return info
}
