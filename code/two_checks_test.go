// SPDX-License-Identifier: Apache-2.0

package code

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	terraformLarge = "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 3072\n}\n"
	terraformSmall = "resource \"tls_private_key\" \"b\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 1024\n}\n"
	nodeLarge      = "crypto.generateKeyPairSync('rsa', {\n  modulusLength: 3072,\n});\n"
	nodeSmall      = "crypto.generateKeyPairSync('rsa', {\n  modulusLength: 1024,\n});\n"
	nodeStart      = "const crypto = require('crypto');\n"
	pythonRSA      = "from Crypto.PublicKey import RSA\n"
)

// The size of a key and the version of TLS can stand in another line than the
// finding. Then a small key must not take the place of a large one.
func TestTwoChecksWithValuesInOtherLines(t *testing.T) {
	type files map[string]string
	for _, tc := range []struct {
		name        string
		before, now files
		became      []string // Of what was at risk before.
		fresh       []string // What a baseline calls new.
	}{
		{"two blocks change places", files{"main.tf": terraformLarge + terraformSmall}, files{"main.tf": terraformSmall + terraformLarge}, []string{"RSA 3072 still_there", "RSA 1024 still_there"}, nil},
		{"the large key goes", files{"main.tf": terraformLarge + terraformSmall}, files{"main.tf": terraformSmall}, []string{"RSA 3072 gone", "RSA 1024 still_there"}, nil},
		{"the small key goes", files{"a.js": nodeStart + nodeSmall + nodeLarge}, files{"a.js": nodeStart + nodeLarge}, []string{"RSA 1024 gone", "RSA 3072 still_there"}, nil},
		{"a key gets small", files{"a.js": nodeStart + nodeLarge}, files{"a.js": nodeStart + nodeSmall}, []string{"RSA 3072 changed"}, []string{"RSA 1024"}},
		{"a key gets large", files{"a.js": nodeStart + nodeSmall}, files{"a.js": nodeStart + nodeLarge}, []string{"RSA 1024 repaired"}, nil},
		{"a large key above a small one", files{"a.js": nodeStart + nodeSmall}, files{"a.js": nodeStart + nodeLarge + nodeSmall}, []string{"RSA 1024 still_there"}, []string{"RSA 3072"}},
		{"a constant gets small", files{"a.py": pythonRSA + "SIZE = 3072\nk = RSA.generate(SIZE)\n"}, files{"a.py": pythonRSA + "SIZE = 1024\nk = RSA.generate(SIZE)\n"}, []string{"RSA 3072 changed"}, []string{"RSA 1024"}},
		{"a small constant in place of a caller", files{"a.py": pythonRSA + "def mk(n):\n    return RSA.generate(n)\nmk(3072)\n"}, files{"a.py": pythonRSA + "def mk():\n    n = 1024\n    return RSA.generate(n)\nmk()\n"}, []string{"RSA 3072 changed"}, []string{"RSA 1024"}},
		{"one version of a list goes", files{"nginx.conf": "ssl_protocols\n  TLSv1\n  TLSv1.1\n  TLSv1.2;\n"}, files{"nginx.conf": "ssl_protocols\n  TLSv1.1\n  TLSv1.2;\n"},
			[]string{"legacy TLS 1.0 gone", "legacy TLS 1.1 still_there"}, nil},
		{"an older version in a list", files{"nginx.conf": "ssl_protocols\n  TLSv1.1\n  TLSv1.2;\n"}, files{"nginx.conf": "ssl_protocols\n  TLSv1\n  TLSv1.2;\n"}, []string{"legacy TLS 1.1 changed"}, []string{"legacy TLS 1.0"}},
		{"only the line breaks differ", files{"nginx.conf": "ssl_ciphers \"HIGH:RC4-SHA\";\n"}, files{"nginx.conf": "ssl_ciphers\n  \"HIGH:RC4-SHA\";\n"}, []string{"RC4 still_there"}, []string{"RC4"}}, // A line with other words is new, as in code.
		{"a good value in the same words", files{"a.py": "import ssl\ndef a(c):\n    v = ssl.TLSVersion.TLSv1\n    c.minimum_version = v\n"},
			files{"a.py": "import ssl\ndef a(c):\n    v = ssl.TLSVersion.TLSv1\n    c.minimum_version = v\ndef b(c):\n    v = ssl.TLSVersion.TLSv1_2\n    c.minimum_version = v\n"}, []string{"legacy TLS 1.0 still_there"}, nil},
		{"a marked copy goes", files{"k.py": pythonRSA + "# quantum-check: ignore\nkey = RSA.generate(1024)\nx = 1\nkey = RSA.generate(1024)\n"}, files{"k.py": pythonRSA + "x = 1\nkey = RSA.generate(1024)\n"},
			[]string{"RSA 1024 gone", "RSA 1024 still_there"}, nil},
		{"a marked copy comes", files{"k.py": pythonRSA + "x = 1\nkey = RSA.generate(1024)\n"}, files{"k.py": pythonRSA + "# quantum-check: ignore\nkey = RSA.generate(1024)\nx = 1\nkey = RSA.generate(1024)\n"}, []string{"RSA 1024 still_there"}, nil},
		{"one more beside an accepted one", files{"k.py": pythonRSA + "# quantum-check: ignore\nkey = RSA.generate(1024)\n"}, files{"k.py": pythonRSA + "# quantum-check: ignore\nkey = RSA.generate(1024)\nx = 1\nkey = RSA.generate(1024)\n"},
			[]string{"RSA 1024 still_there"}, []string{"RSA 1024"}},
		{"one more above an accepted one", files{"k.py": pythonRSA + "# quantum-check: ignore\nkey = RSA.generate(1024)\n"}, files{"k.py": pythonRSA + "key = RSA.generate(1024)\nx = 1\n# quantum-check: ignore\nkey = RSA.generate(1024)\n"},
			[]string{"RSA 1024 still_there"}, []string{"RSA 1024"}},
		{"both keys change, the large one first", files{"a.js": nodeStart + nodeSmall + nodeLarge}, files{"a.js": nodeStart + strings.Replace(nodeLarge, "3072", "4096", 1) + strings.Replace(nodeSmall, "1024", "1536", 1)},
			[]string{"RSA 1024 repaired", "RSA 3072 changed"}, nil},
		{"a file moves, and a copy is an example", files{"k.py": pythonRSA + "key = RSA.generate(1024)\n", "x.py": pythonRSA + "RSA.generate(4096)\n"},
			files{"examples/k.py": pythonRSA + "key = RSA.generate(1024)\n", "lib/k.py": pythonRSA + "key = RSA.generate(1024)\n", "x.py": pythonRSA + "RSA.generate(4096)\n"}, []string{"RSA 1024 moved", "RSA 4096 still_there"}, []string{"RSA 1024"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := Defaults()
			options.ShowPaths = true
			before, now := scanTree(t, tc.before, options), scanTree(t, tc.now, options)
			words := func(item engine.Observation) string {
				text := strings.TrimSpace(item.Algorithm + " " + item.ProtocolVersion)
				if item.Bits != 0 {
					text += fmt.Sprintf(" %d", item.Bits)
				}
				return text
			}
			result := compare.Compare(compare.Of(before), compare.Of(now))
			var became, fresh []string
			for i, item := range before.Observations {
				if item.Result == engine.AtRisk {
					became = append(became, words(item)+" "+result.Became(i).State)
				}
			}
			if !slices.Equal(became, tc.became) {
				t.Errorf("became %q", became)
			}
			data, err := json.Marshal(before)
			if err != nil {
				t.Fatal(err)
			}
			baseline, err := engine.ReadBaseline(data)
			if err != nil {
				t.Fatal(err)
			}
			now.CompareWith(baseline)
			for _, item := range now.Observations {
				if now.Gates(item) && item.Result == engine.AtRisk {
					fresh = append(fresh, words(item))
				}
			}
			if !slices.Equal(fresh, tc.fresh) {
				t.Errorf("new %q", fresh)
			}
		})
	}
}
