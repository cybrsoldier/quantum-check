// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// methodsOf lists what counts and what a mark takes out, with the lines of the
// callers.
func methodsOf(run *engine.Run) string {
	var out []string
	for _, item := range run.Observations {
		if item.Kind == engine.Named || item.Kind == engine.Inventory {
			continue
		}
		line := strings.TrimSpace(fmt.Sprintf("%s %d", item.Algorithm, item.Bits))
		line = strings.TrimSuffix(line, " 0")
		for _, caller := range item.Callers {
			line += fmt.Sprintf(" %s:%d", caller.Locator, caller.Line)
		}
		if item.Ignored {
			line += " ignored"
		}
		out = append(out, line)
	}
	return strings.Join(out, ", ")
}

// A value for a constructor says nothing about a choice in another function of
// the class. A mark at that call is not one for these methods.
func TestConstructorAndChoicesOfItsClass(t *testing.T) {
	const python = `import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
class Signer:
    SIZES = {"old": 1024, "new": 3072}
    def __init__(self, digest):
        self.digest = digest
    def sum(self, data):
        return hashlib.new(self.digest, data)
    def key(self, kind):
        return rsa.generate_private_key(65537, self.SIZES[kind])
`
	const goClass = `package keys
import ("crypto"; "crypto/rand"; "crypto/rsa"; _ "crypto/md5")
var sizes = map[string]int{"old": 1024, "new": 3072}
type Signer struct { digest crypto.Hash }
func NewSigner(digest crypto.Hash) *Signer { return &Signer{digest: digest} }
func (s *Signer) Sum(data []byte) []byte { h := s.digest.New(); return h.Sum(data) }
func (s *Signer) Key(kind string) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, sizes[kind]) }
`
	const script = `const crypto = require('crypto');
const SIZES = { old: 1024, new: 3072 };
class Signer {
  constructor(digest) { this.digest = digest; }
  sum(data) { return crypto.createHash(this.digest).update(data).digest(); }
  key(kind) { return crypto.generateKeyPairSync('rsa', { modulusLength: SIZES[kind] }); }
}
module.exports = { Signer };
`
	for title, files := range map[string]map[string]string{
		"Python": {"keys.py": python, "main.py": "from keys import Signer\ns = Signer(\"md5\")%s\ns.key(\"old\")\n"},
		"Go":     {"keys.go": goClass, "main.go": "package keys\nimport \"crypto\"\nfunc use() {\n\ts := NewSigner(crypto.MD5)%s\n\ts.Key(\"old\")\n}\n"},
		"script": {"keys.js": script, "main.js": "const { Signer } = require('./keys');\nconst s = new Signer('md5');%s\ns.key('old');\n"},
	} {
		for _, marked := range []bool{false, true} {
			tree := map[string]string{}
			for name, text := range files {
				mark := ""
				if marked {
					mark = " // quantum-check: ignore: only for the keys of a cache"
					if strings.HasSuffix(name, ".py") {
						mark = "  # quantum-check: ignore: only for the keys of a cache"
					}
				}
				tree[name] = strings.Replace(text, "%s", mark, 1)
			}
			options := Defaults()
			options.ShowPaths = true
			got := methodsOf(scanFiles(t, tree, options))
			t.Log(title, marked, got)
			for _, one := range strings.Split(got, ", ") {
				if strings.HasPrefix(one, "RSA") && strings.Contains(one, "ignored") {
					t.Errorf("%s: the mark for the digest takes %s", title, one)
				}
			}
			if !strings.Contains(got, "RSA 1024") {
				t.Errorf("%s: got %s", title, got)
			}
		}
	}
}

// A call whose value is not known can give each of the methods, so a mark at
// another call does not take one out.
func TestMarkAndACallWithoutAKnownValue(t *testing.T) {
	const keys = "const crypto = require('crypto');\nconst NAMES = { old: 'md5', new: 'sha256' };\nfunction digest(kind, data) {\n  return crypto.createHash(NAMES[kind]).update(data).digest('hex');\n}\nmodule.exports = { digest };\n"
	const seed = "const { digest } = require('./keys');\ndigest('old', 'a'); // quantum-check: ignore: only for the keys of a cache\n"
	const server = "const { digest } = require('./keys');\nfunction answer(req) {\n  return digest(req.body.kind, req.body.data);%s\n}\n"
	for title, one := range map[string]struct {
		files map[string]string
		want  string
	}{
		"only the marked call":          {map[string]string{"keys.js": keys, "seed.js": seed}, "MD5 seed.js:2 ignored"},
		"another one that is not known": {map[string]string{"keys.js": keys, "seed.js": seed, "server.js": fmt.Sprintf(server, "")}, "MD5 server.js:3"},
		"with a mark at both":           {map[string]string{"keys.js": keys, "seed.js": seed, "server.js": fmt.Sprintf(server, " // quantum-check: ignore: only for the keys of a cache")}, "MD5 seed.js:2 server.js:3 ignored"},
		"without a mark":                {map[string]string{"keys.js": keys, "seed.js": strings.Split(seed, " //")[0] + "\n", "server.js": fmt.Sprintf(server, "")}, "MD5 seed.js:2"},
	} {
		options := Defaults()
		options.ShowPaths = true
		if got := methodsOf(scanFiles(t, one.files, options)); got != one.want {
			t.Errorf("%s: got %s, want %s", title, got, one.want)
		}
	}
}

// When the time for the choices ends between two readings, what the second one
// does not show is not gone. Wherever that is, the report has the sizes that the
// caller can get, those of the whole table, or the call without a size.
func TestTimeOfTheChoicesEndsAnywhere(t *testing.T) {
	keys := "from cryptography.hazmat.primitives.asymmetric import rsa\nSIZES = {\"a\": 1024, \"b\": 2048, \"c\": 3072, \"d\": 1536}\n" + strings.Repeat("LEFT = 1\n", 300) +
		"def make(kind, e):\n    return rsa.generate_private_key(e, SIZES[kind])\n"
	for caller, sizes := range map[string][]int{"make(\"a\", 65537)": {1024}, "make(load(), 65537)": {1024, 1536, 2048, 3072}} {
		folder := t.TempDir()
		for name, text := range map[string]string{"keys.py": keys, "main.py": "from keys import make\n" + caller + "\n"} {
			if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		root, err := os.OpenRoot(folder)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		seen := map[string]int{}
		for limit := 20 * time.Microsecond; limit < 200*time.Millisecond; limit += limit / 16 {
			run := engine.NewRun("code", "synthetic", "test")
			s := &scanner{root: root, folder: folder, choiceLimit: limit}
			err := s.scan(t.Context(), Defaults(), run)
			if s.folders.close(); err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, item := range run.Observations {
				if item.Algorithm == "RSA" {
					got = append(got, item.Bits)
				}
			}
			slices.Sort(got)
			seen[fmt.Sprint(got)]++
			if !slices.Contains(got, 0) && !slices.Equal(got, sizes) && len(got) != 4 {
				t.Errorf("%s with %s: %d", caller, limit, got)
			}
		}
		t.Log(caller, seen)
		if seen[fmt.Sprint(sizes)] == 0 {
			t.Errorf("%s: no check had enough time", caller)
		}
	}
}

// What is left out is said also when nothing else in the file shows that a
// method is missing.
func TestNoteForMethodsThatAreLeftOut(t *testing.T) {
	const versions = "package a\nimport \"crypto/tls\"\nvar versions = map[string]uint16{\"old\": tls.VersionTLS10, \"new\": tls.VersionTLS13}\nfunc f(name string) *tls.Config { return &tls.Config{MinVersion: versions[name]} }\n"
	const ciphers = "from Crypto.Cipher import AES, DES\nCIPHERS = {\"old\": DES, \"new\": AES}\ndef f(name, key):\n    return CIPHERS[name].new(key, 1)\n"
	for name, text := range map[string]string{"a.go": versions + "// ", "a.py": ciphers + "# "} {
		text += strings.Repeat("-", 4000) + "\n" // The search for the values has room.
		options := Defaults()
		options.ShowPaths = true
		if got := notesOf(scanFiles(t, map[string]string{name: text}, options)); got != "" {
			t.Errorf("%s: with room for all of them there is a note: %s", name, got)
		}
		options.MaxFileBytes = int64(len(text) + 10)
		if got := notesOf(scanFiles(t, map[string]string{name: text}, options)); !strings.Contains(got, "--max-file-bytes") {
			t.Errorf("%s: the note is %q", name, got)
		}
	}
}
