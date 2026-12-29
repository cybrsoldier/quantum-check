// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A module of the project can give a library to the other files.
func TestLibraryFromAModuleOfTheProject(t *testing.T) {
	const loads, encrypts = "2 RSA key_loading at_risk", "3 RSA unknown at_risk"
	const uses = "\nkey = RSA.import_key(data)\nPKCS1_OAEP.new(key).encrypt(data)\n"
	const gives = "from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\n"
	for _, one := range []struct {
		name, file, source string
		others             map[string]string
		want               []string
	}{
		{"beside it", "app/a.py", "from .compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"in a folder above", "app/web/a.py", "from ..compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"with the whole path", "app/web/a.py", "from app.compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"in the folder src", "tests/a.py", "from app.compat import RSA, PKCS1_OAEP" + uses, map[string]string{"src/app/compat.py": gives}, []string{loads, encrypts}},
		{"in a package", "app/a.py", "from .compat import (\n    RSA, PKCS1_OAEP)" + uses, map[string]string{"app/compat/__init__.py": gives}, []string{"3 RSA key_loading at_risk", "4 RSA unknown at_risk"}},
		{"everything", "app/a.py", "from .compat import *" + uses, map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"over two modules", "app/a.py", "from .compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": "from .more import RSA, PKCS1_OAEP\n", "app/more.py": gives}, []string{loads, encrypts}},
		{"the module itself", "app/a.py", "from . import compat\nkey = compat.RSA.import_key(data)\ncompat.PKCS1_OAEP.new(key).encrypt(data)\n", map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"the module with another name", "app/a.py", "import app.compat as c\nkey = c.RSA.import_key(data)\nc.PKCS1_OAEP.new(key).encrypt(data)\n", map[string]string{"app/compat.py": gives}, []string{loads, encrypts}},
		{"a module from a package", "app/web/a.py", "from ..parts import Cryptodome\nkey = Cryptodome.RSA.import_key(data)\nCryptodome.PKCS1_OAEP.new(key).encrypt(data)\n",
			map[string]string{"app/parts/__init__.py": "from . import Cryptodome\n", "app/parts/Cryptodome.py": "RSA = PKCS1_OAEP = None\ntry:\n    from Cryptodome.PublicKey import RSA\n    from Cryptodome.Cipher import PKCS1_OAEP\nexcept ImportError:\n    from Crypto.PublicKey import RSA\n    from Crypto.Cipher import PKCS1_OAEP\n"}, []string{loads, encrypts}},
		{"with another name", "app/a.py", "from .compat import quick\nquick(data)\n", map[string]string{"app/compat.py": "from hashlib import md5 as quick\n"}, []string{"2 MD5 unknown unknown"}},
		{"a context of the module", "app/a.py", "import ssl\nfrom . import helpers\nc = helpers.context.wrap_socket(c)\n", map[string]string{"app/helpers.py": "import ssl\ncontext = make()\n"}, []string{"3 TLS key_establishment unknown"}},
		{"nothing of a library", "app/a.py", "from .compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": "class RSA: pass\n"}, nil},
		{"only in a function", "app/a.py", "from .compat import RSA, PKCS1_OAEP" + uses, map[string]string{"app/compat.py": "def f():\n    from Crypto.PublicKey import RSA\n    from Crypto.Cipher import PKCS1_OAEP\n"}, nil},
		{"in a circle", "app/a.py", "from .one import RSA, PKCS1_OAEP" + uses, map[string]string{"app/one.py": "from .two import RSA, PKCS1_OAEP\n", "app/two.py": "from .one import RSA, PKCS1_OAEP\n"}, nil},
		{"outside of the folder", "a.py", "from ...compat import RSA, PKCS1_OAEP" + uses, nil, nil},
	} {
		files := map[string]string{one.file: one.source}
		for name, text := range one.others {
			files[name] = text
		}
		got := []string{}
		for _, line := range shownIn(t, files) {
			if text, found := strings.CutPrefix(line, one.file+":"); found {
				got = append(got, text)
			}
		}
		if !slices.Equal(got, append([]string{}, one.want...)) {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
	}
}

// When the module has a second meaning for the name, the finding is not sure.
func TestUnclearModulesOfTheProject(t *testing.T) {
	const use = "from .compat import md5\nmd5(data)\n"
	direct := shownIn(t, map[string]string{"app/a.py": use, "app/compat.py": "from hashlib import md5\n"})
	unclear := shownIn(t, map[string]string{"app/a.py": use, "app/compat.py": "from hashlib import md5\ndef md5(data): pass\n"})
	if len(direct) != 1 || !strings.Contains(direct[0], "app/a.py:2 MD5") {
		t.Errorf("got %q", direct)
	}
	if len(unclear) > 1 {
		t.Errorf("got %q", unclear)
	}
}

// Many modules that lead to each other do not make it slow.
func TestManyModulesInPython(t *testing.T) {
	files := map[string]string{}
	for i := range 300 {
		text := ""
		for j := range 5 {
			text += fmt.Sprintf("from .m%d import *\nfrom .m%d import RSA, a%d\n", (i*7+j)%300, (i+j+1)%300, j)
		}
		files[fmt.Sprintf("app/m%d.py", i)] = text + "RSA.import_key(data)\n"
	}
	files["app/long.py"] = "from .m1 import (" + strings.Repeat("a, ", 200000) + "\n" + strings.Repeat("from . import b\\\n", 50000)
	files["app/uses.py"] = "from .long import a\na(1)\n"
	start := time.Now()
	shownIn(t, files)
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("it takes %s", took)
	}
}

// Most of the folders that an import could mean are not there, and looking into
// each of them takes long.
func TestFoldersOfPythonFiles(t *testing.T) {
	there := map[string]map[string]bool{
		".":            {"shop/": true, "main.py": true, "closed/": true},
		"shop":         {"__init__.py": true, "keys.py": true, "old.py": true, "till/": true},
		"shop/till":    {"sums.py": true},
		"closed/below": {"one.py": true},
	}
	var listed []string
	files := newPythonFiles(nil, func(folder string) (map[string]bool, bool) {
		listed = append(listed, folder)
		return there[folder], folder != "closed"
	})
	for name, want := range map[string]bool{
		"main.py": true, "shop/keys.py": true, "shop/till/sums.py": true, "shop/none.py": false, "none/__init__.py": false, "none/of/these/__init__.py": false,
		"shop/keys/__init__.py": false, "shop/till/none/__init__.py": false, "closed/below/one.py": true, "closed/below/two.py": false,
	} {
		if files.has(name) != want {
			t.Errorf("%s: got %t", name, !want)
		}
	}
	slices.Sort(listed)
	if want := []string{".", "closed", "closed/below", "shop", "shop/till"}; !slices.Equal(listed, want) {
		t.Errorf("these folders were listed: %q, want %q", listed, want)
	}
}
