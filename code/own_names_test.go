// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
	"testing"
)

// shownInFile gives what one of the files has, without its name.
func shownInFile(t *testing.T, file string, files map[string]string) []string {
	t.Helper()
	got := []string{}
	for _, line := range shownIn(t, files) {
		if text, found := strings.CutPrefix(line, file+":"); found {
			got = append(got, text)
		}
	}
	return got
}

// A file of the project with the name of a library comes first in Python.
func TestOwnPythonFileWithTheNameOfALibrary(t *testing.T) {
	const own = "def create_keypair(*a):\n    return a\n"
	const key = "3 Ed25519 key_generation at_risk"
	for _, one := range []struct {
		name, file, source string
		others             map[string]string
		want               []string
	}{
		{"beside it", "a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"ed25519.py": own}, nil},
		{"with another name", "a.py", "import ed25519 as e\n\ne.create_keypair()\n", map[string]string{"ed25519.py": own}, nil},
		{"a function of it", "a.py", "from ed25519 import create_keypair\n\ncreate_keypair()\n", map[string]string{"ed25519.py": own}, nil},
		{"all of it", "a.py", "from ed25519 import *\n\ncreate_keypair()\n", map[string]string{"ed25519.py": own}, nil},
		{"a package", "a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"ed25519/__init__.py": own}, nil},
		{"in the folder src", "tests/a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"src/ed25519.py": own}, nil},
		{"in a folder above", "tests/a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"ed25519.py": own}, nil},
		{"what it brings from a library", "a.py", "from md5 import make\n\nmake(b'a')\n", map[string]string{"md5.py": "from hashlib import md5 as make\n"}, []string{"3 MD5 unknown unknown"}},

		{"the library", "a.py", "import ed25519\n\ned25519.create_keypair()\n", nil, []string{key}},
		{"itself", "ed25519.py", "import ed25519\n\ned25519.create_keypair()\n", nil, []string{key}},
		{"in a folder that Python does not look in", "a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"tools/ed25519.py": own}, []string{key}},
		{"in the same package", "app/a.py", "import ed25519\n\ned25519.create_keypair()\n", map[string]string{"app/__init__.py": "", "app/ed25519.py": own}, []string{key}},
		{"a library that is always one", "a.py", "import hashlib\n\nhashlib.md5(b'a')\n", map[string]string{"hashlib.py": own}, []string{"3 MD5 unknown unknown"}},
	} {
		files := map[string]string{one.file: one.source}
		for name, text := range one.others {
			files[name] = text
		}
		if got := shownInFile(t, one.file, files); !slices.Equal(got, append([]string{}, one.want...)) {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
	}
}

// So does a class of the project in Ruby, in whatever file it is.
func TestOwnRubyClassWithTheNameOfALibrary(t *testing.T) {
	const signs, call = "1 ECC 256 signature at_risk", "Schnorr.sign(a, b)\n"
	const own = "module Schnorr\n  def self.sign(a, b)\n    a\n  end\nend\n"
	for _, one := range []struct {
		name, file, source string
		others             map[string]string
		want               []string
	}{
		{"in a file with its name", "app/a.rb", call, map[string]string{"lib/schnorr.rb": own}, nil},
		{"in a file that this one needs", "app/a.rb", call + "require_relative '../lib/all'\n", map[string]string{"lib/all.rb": "require_relative 'parts/keys'\n", "lib/parts/keys.rb": own}, nil},
		{"in a module of the project", "app/a.rb", "module Shop; def self.go; Schnorr.sign(a, b); end; end\n", map[string]string{"lib/shop/schnorr.rb": "module Shop\n  module Schnorr\n  end\nend\n"}, nil},
		{"in the same file", "app/a.rb", "class RC4; end\nRC4.new(k)\n", nil, nil},
		{"a class in a module", "app/a.rb", "Bitcoin::Key.generate\n", map[string]string{"lib/bitcoin/key.rb": "module Bitcoin\n  class Key\n  end\nend\n"}, nil},

		{"the library", "app/a.rb", call, nil, []string{signs}},
		{"another module of the project", "app/a.rb", call, map[string]string{"lib/shop/schnorr.rb": "module Shop\n  module Schnorr\n  end\nend\n"}, []string{signs}},
		{"the one of no module", "app/a.rb", "module Shop; def self.go; ::Schnorr.sign(a, b); end; end\n", map[string]string{"lib/shop/schnorr.rb": "module Shop\n  module Schnorr\n  end\nend\n"}, []string{signs}},
		{"a copy of the library", "app/a.rb", call, map[string]string{"vendor/bundle/schnorr/schnorr.rb": own}, []string{signs}},
		{"another class of the library", "app/a.rb", "Bitcoin::Key.generate\n", map[string]string{"lib/bitcoin.rb": "module Bitcoin\n  class Price\n  end\nend\n"}, []string{"1 ECC 256 key_generation at_risk"}},
		{"files that need each other", "app/a.rb", call + "require_relative 'b'\n", map[string]string{"app/b.rb": "require_relative 'a'\nrequire_relative '../../../outside'\n"}, []string{signs}},
	} {
		files := map[string]string{one.file: one.source}
		for name, text := range one.others {
			files[name] = text
		}
		if got := shownInFile(t, one.file, files); !slices.Equal(got, append([]string{}, one.want...)) {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
	}
}
