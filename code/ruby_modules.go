// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Many projects have a class or a module of their own with the name of a
// library, such as AES or Schnorr, in another file than the one that uses it.
// Such a name counts as the library only when no file of the project says that
// it is its own.

// rubyOwnFirst are the libraries of ruby_whole_libraries.go with such a name.
var rubyOwnFirst = wordSet("AES Acme Argon2id Authlogic BCryptPbkdf Bitcoin Blake2b Branca Crypt Devise Dkim EllipticCurve Encryptor Eth GPGME Gibberish HKDF JOSE Macaroon MoneyTree " +
	"OneLogin PBKDF2 Paseto Puma RC4 ROTP RSA Schnorr Secp256k1 SymmetricEncryption U2F UnixCrypt WebAuthn XMLSecurity Xmldsig")

type rubyFilesKey struct{}

// rubyFileKey holds the path of the Ruby file that is read.
type rubyFileKey struct{}

// rubyFiles is shared by the Ruby files of one scan.
type rubyFiles struct {
	read  func(name string) ([]byte, bool) // A file of the scan, by its path in the folder.
	all   func() map[string][]string       // The Ruby files of the scan, by their plain name.
	named map[string][]string
	files map[string]*rubyModule
}

// A rubyModule has the classes and modules of a file, as in Shop.AES, and the
// files that it needs by their path.
type rubyModule struct {
	classes map[string]bool
	needs   []string
}

func newRubyFiles(read func(string) ([]byte, bool), all func() map[string][]string) *rubyFiles {
	return &rubyFiles{read: read, all: all, files: map[string]*rubyModule{}}
}

func withRubyFile(ctx context.Context, files *rubyFiles, name string) context.Context {
	return context.WithValue(context.WithValue(ctx, rubyFilesKey{}, files), rubyFileKey{}, name)
}

// rubyPlain makes web_authn.rb and WebAuthn the same.
func rubyPlain(name string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSuffix(name, ".rb"), "_", ""))
}

// So many files are read to see what the ones that a file needs bring in.
const rubyNeeded = 64

var (
	rubyClassLine = regexp.MustCompile(`(?m)^([ \t]*)(?:class|module)[ \t]+(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)`)
	rubyNeedLine  = regexp.MustCompile(`(?m)^[ \t]*require_relative[ \t(]+["']([^"'\n]+)["']`)
)

// module reads the classes of a file once. How far a line is moved in says in
// which class it is.
func (f *rubyFiles) module(name string) *rubyModule {
	if known, read := f.files[name]; read {
		return known
	}
	found := &rubyModule{classes: map[string]bool{}}
	f.files[name] = found
	content, ok := f.read(name)
	if !ok {
		return found
	}
	type outer struct {
		in   int
		name string
	}
	var around []outer
	for _, line := range rubyClassLine.FindAllSubmatch(content, -1) {
		in := len(line[1])
		for len(around) != 0 && around[len(around)-1].in >= in {
			around = around[:len(around)-1]
		}
		whole := strings.ReplaceAll(string(line[2]), "::", ".")
		if len(around) != 0 {
			whole = around[len(around)-1].name + "." + whole
		}
		around = append(around, outer{in, whole})
		for ; whole != ""; whole = whole[:max(0, strings.LastIndexByte(whole, '.'))] {
			found.classes[whole] = true
		}
	}
	for _, need := range rubyNeedLine.FindAllSubmatch(content, -1) {
		if needed := path.Join(path.Dir(name), strings.TrimSuffix(string(need[1]), ".rb")+".rb"); !strings.HasPrefix(needed, "../") {
			found.needs = append(found.needs, needed)
		}
	}
	return found
}

// own says if a file of the project has one of these classes: the file itself,
// one that it needs, or one with the name of the class.
func (f *rubyFiles) own(from string, classes []string) bool {
	has := func(file string) bool {
		module := f.module(file)
		return slices.ContainsFunc(classes, func(class string) bool { return module.classes[class] })
	}
	if f.named == nil {
		f.named = map[string][]string{}
		for base, places := range f.all() {
			for _, place := range places {
				if fileContext(place) != "vendored" { // There it is the library.
					f.named[rubyPlain(base)] = append(f.named[rubyPlain(base)], place)
				}
			}
		}
	}
	for _, part := range strings.Split(classes[len(classes)-1], ".") {
		if slices.ContainsFunc(f.named[rubyPlain(part)], has) {
			return true
		}
	}
	seen, next := map[string]bool{from: true}, []string{from}
	for len(next) != 0 {
		file := next[0]
		if next = next[1:]; has(file) {
			return true
		}
		for _, needed := range f.module(file).needs {
			if !seen[needed] && len(seen) < rubyNeeded {
				seen[needed] = true
				next = append(next, needed)
			}
		}
	}
	return false
}

// rubyPlaces lists the Ruby files in all folders that the check reads.
func (s *scanner) rubyPlaces() map[string][]string {
	return s.places(func(base string) bool { return path.Ext(base) == ".rb" })
}

// ownFirst says if the name of a library is a class of the project here.
func (r *rubyReader) ownFirst(name string, start int) bool {
	first, _, _ := strings.Cut(name, ".")
	if !rubyOwnFirst[first] {
		return false
	}
	var classes []string // The name in the class of this place, and outwards.
	if !strings.HasSuffix(r.source[:start], "::") {
		for class := r.class; class != ""; class = class[:max(0, strings.LastIndexByte(class, '.'))] {
			classes = append(classes, class+"."+name)
		}
	}
	classes = append(classes, name)
	for _, class := range classes {
		if _, own := r.collected.bases[class]; own {
			return true
		}
	}
	files, _ := r.work.ctx.Value(rubyFilesKey{}).(*rubyFiles)
	file, _ := r.work.ctx.Value(rubyFileKey{}).(string)
	return files != nil && file != "" && files.own(file, classes)
}
