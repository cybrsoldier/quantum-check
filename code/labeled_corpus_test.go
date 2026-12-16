// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

type labeledSample struct {
	file   string
	source string
	wants  []string
	line   int // Optional exact line shared by the expected cues.
}

func labeledSource(file, source string, line int, wants ...string) labeledSample {
	return labeledSample{file: file, source: source, wants: wants, line: line}
}

func TestLabeledCorpus(t *testing.T) {
	corpus := map[string][]labeledSample{
		"typescript": {}, "javascript": {}, "python": {}, "java": {}, "go": {},
		"nginx": {}, "apache": {}, "openssh": {}, "openssl": {},
	}

	for _, c := range []struct{ js, python, java, goImport, selector, algorithm string }{
		{"crypto.createHash('md5')", "hashlib.md5(b'fixture')", "MessageDigest.getInstance(\"MD5\")", "crypto/md5", "Hash.New()", "MD5"},
		{"crypto.createHash('sha1')", "hashlib.new('sha1')", "Signature.getInstance(\"SHA1withRSA\")", "crypto/sha1", "Hash.New()", "SHA-1"},
		{"crypto.generateKeyPair('rsa')", "hashlib.sha256(b'fixture')", "KeyPairGenerator.getInstance(\"RSA\")", "crypto/rsa", "Hash.GenerateKey(nil, 2048)", "RSA"},
		{"crypto.generateKeyPairSync('ec')", "hashlib.new('sha512')", "Cipher.getInstance(\"DES\")", "crypto/des", "Hash.NewCipher(nil)", "ECC"},
	} {
		jsAlgorithm := c.algorithm
		pythonAlgorithm := map[string]string{"RSA": "SHA-256", "ECC": "SHA-512"}[c.algorithm]
		if pythonAlgorithm == "" {
			pythonAlgorithm = c.algorithm
		}
		javaAlgorithm := c.algorithm
		goAlgorithm := c.algorithm
		if c.algorithm == "ECC" {
			javaAlgorithm, goAlgorithm = "DES", "DES"
		}

		corpus["typescript"] = append(corpus["typescript"],
			labeledSource("input.ts", c.js+";\n", 1, jsAlgorithm),
			labeledSource("input.ts", "const note = 'unfinished\n"+c.js+";\n", 2, jsAlgorithm),
			labeledSource("input.tsx", "const label = <main>It's synthetic <span>\"text\"</span></main>;\n"+c.js+";\n", 2, jsAlgorithm),
			labeledSource("input.ts", "const pattern = /[\\/'\"]+/;\r\n"+c.js+";\r\n", 2, jsAlgorithm),
			labeledSource("input.ts", "// "+c.js+"\nconst safe=1;", 0),
			labeledSource("input.ts", "/* "+c.js+" */", 0),
			labeledSource("input.tsx", "const e = <main>"+c.js+"</main>;", 0),
			labeledSource("input.ts", "const text = `"+c.js+"`;", 0),
		)
		binding := "const crypto = require('node:crypto');"
		corpus["javascript"] = append(corpus["javascript"],
			labeledSource("input.js", binding+"\n"+c.js+";\n", 2, jsAlgorithm),
			labeledSource("input.cjs", binding+"\nconst pattern = /[\\/'\"]+/;\n"+c.js+";\n", 3, jsAlgorithm),
			labeledSource("input.js", binding+"\nlet note = 'unterminated\n"+c.js+";\n", 3, jsAlgorithm),
			labeledSource("input.jsx", "const node = <>It's JSX <b>sample</b></>;\n"+c.js+";\n", 2, jsAlgorithm),
			labeledSource("input.js", "// "+c.js+"\nconst safe=1;", 0),
			labeledSource("input.js", binding+"\nconst value = `"+c.js+"`;", 0),
			labeledSource("input.jsx", "const e = <p>"+c.js+"</p>;", 0),
			labeledSource("input.js", "const crypto = require('other-package');\n"+c.js+";", 0),
		)
		corpus["python"] = append(corpus["python"],
			labeledSource("input.py", c.python+"\n", 1, pythonAlgorithm),
			labeledSource("input.py", "note = 'unfinished\r\n"+c.python+"\r\n", 2, pythonAlgorithm),
			labeledSource("input.py", "note = \"\"\"ignore\n"+c.python+"\n\"\"\"\n"+c.python+"\n", 4, pythonAlgorithm),
			labeledSource("input.py", "# example\n\n\t"+c.python, 3, pythonAlgorithm),
			labeledSource("input.py", "# "+c.python, 0),
			labeledSource("input.py", "message = \"\"\""+c.python+"\"\"\"", 0),
			labeledSource("input.py", "message = \""+strings.NewReplacer("\"", "\\\"").Replace(c.python)+"\"", 0),
			labeledSource("input.py", "some_"+c.python, 0),
		)
		corpus["java"] = append(corpus["java"],
			labeledSource("Input.java", c.java+";", 1, javaAlgorithm),
			labeledSource("Input.java", "String message = \"unfinished\n"+c.java+";", 2, javaAlgorithm),
			labeledSource("Input.java", "/* ignore\n"+c.java+" */\n"+c.java+";", 3, javaAlgorithm),
			labeledSource("Input.java", "// example\r\n\r\n"+c.java, 3, javaAlgorithm),
			labeledSource("Input.java", "// "+c.java, 0),
			labeledSource("Input.java", "/* "+c.java+" */", 0),
			labeledSource("Input.java", "String note = \""+strings.ReplaceAll(c.java, "\"", "\\\"")+"\";", 0),
			labeledSource("Input.java", "String note = \"\"\"\n"+c.java+"\n\"\"\";", 0),
		)
		hdr := "package fixture\nimport Hash \"" + c.goImport + "\"\n"
		goCall := "func run(){" + c.selector + "}\n"
		corpus["go"] = append(corpus["go"],
			labeledSource("input.go", hdr+goCall, 3, goAlgorithm),
			labeledSource("input.go", strings.ReplaceAll(hdr+goCall, "\n", "\r\n"), 3, goAlgorithm),
			labeledSource("input.go", hdr+"var note = `"+c.selector+"`\n"+goCall, 4, goAlgorithm),
			labeledSource("input.go", hdr+"var bad = \"unfinished\n"+goCall, 4, goAlgorithm),
			labeledSource("input.go", hdr+"// "+goCall, 0),
			labeledSource("input.go", hdr+"var message = `"+c.selector+"`", 0),
			labeledSource("input.go", "package fixture\nimport Hash \"example.org/other\"\n"+goCall, 0),
			labeledSource("input.go", hdr+"func run(){ Unbound.Other() }", 0),
		)
	}
	corpus["python"] = append(corpus["python"],
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\ncryptography = {version=\"^44.0\"}\n", 0, "cryptography"),
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\ncryptography = \"~44.0\"\n", 0, "cryptography"),
		labeledSource("requirements.txt", "cryptography==44.0.0 \\\n    --hash=sha256:"+strings.Repeat("a", 64)+"\n", 0, "cryptography"),
		labeledSource("requirements.txt", "\t# cryptography==44.0.0\n", 0),
	)
	corpus["go"] = append(corpus["go"],
		labeledSource("go.mod", "module example.org/fixture\r\nrequire ( // block\r\n golang.org/x/crypto v0.53.0 // explanation\r\n)\r\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module example.org/fixture\r\nrequire golang.org/x/crypto v0.53.0\t// explanation\r\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module example.org/fixture\r\n\t// require golang.org/x/crypto v0.53.0\r\n", 0),
	)
	corpus["java"] = append(corpus["java"],
		labeledSource("pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency></dependencies></project>", 0, "org.bouncycastle:bcprov-jdk18on"),
		labeledSource("build.gradle", "implementation 'com.google.crypto.tink:tink:1.17.0'", 0, "com.google.crypto.tink:tink"),
		labeledSource("build.gradle", "// implementation 'com.google.crypto.tink:tink:1.17.0'", 0),
	)

	appendSettings := func(family string, files []string, entries [][2]string) {
		for i, file := range files {
			prefix := []string{"", "\n", "# synthetic settings\n", "\t"}[i]
			for _, entry := range entries {
				var wants []string
				if entry[1] != "" {
					wants = strings.Split(entry[1], ",")
				}
				corpus[family] = append(corpus[family], labeledSource(file, prefix+entry[0]+"\n", 0, wants...))
				corpus[family] = append(corpus[family], labeledSource(file, prefix+"# "+entry[0]+"\n", 0))
			}
		}
	}
	appendSettings("nginx", []string{"nginx.conf", "conf.d/transport.conf", "sites-enabled/site.conf", "tls-extra.conf"}, [][2]string{
		{"ssl_protocols SSLv2;", "legacy TLS"}, {"ssl_protocols SSLv3;", "legacy TLS"},
		{"ssl_ciphers RC4-SHA;", "RC4"}, {"ssl_ciphers DES-CBC3-SHA;", "3DES"},
	})
	appendSettings("apache", []string{"httpd.conf", "ssl.conf", "sites-available/local.conf", "mods-enabled/ssl.conf"}, [][2]string{
		{"SSLProtocol SSLv2", "legacy TLS"}, {"SSLProtocol -all +SSLv3", "legacy TLS"},
		{"SSLCipherSuite DES-CBC-SHA", "DES"}, {"SSLCipherSuite EXP-RC4-MD5", "legacy TLS,RC4,MD5"},
	})
	appendSettings("openssh", []string{"sshd_config", "sshd_config.d/hardening.conf", "conf.d/ssh.conf", "ssh-rules.conf"}, [][2]string{
		{"HostKeyAlgorithms +ssh-rsa", "SHA-1"}, {"KexAlgorithms ^diffie-hellman-group14-sha1", "SHA-1"},
		{"MACs +hmac-sha1", "HMAC-SHA-1"}, {"HostKeyAlgorithms -ssh-rsa", ""},
	})
	appendSettings("openssl", []string{"openssl.cnf", "ssl.conf", "conf.d/policy.conf", "libraries.conf"}, [][2]string{
		{"MinProtocol = TLSv1", "legacy TLS"}, {"MaxProtocol = SSLv3", "legacy TLS"},
		{"CipherString = aNULL", "legacy TLS"}, {"CipherString = eNULL", "legacy TLS"},
	})
	corpus["apache"] = append(corpus["apache"],
		labeledSource("ssl.conf", "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1", 0, "TLS", "TLS"),
		labeledSource("ssl.conf", "SSLCipherSuite HIGH:!RC4:!aNULL:!EXPORT:!MD5", 0),
	)
	corpus["nginx"] = append(corpus["nginx"],
		labeledSource("site-extra.conf", "unrelated ssl_protocols SSLv3", 0),
		labeledSource("ssl.conf", "ssl_ciphers RC4-SHA:!RC4", 0),
	)
	// Hand-written manifests cover independent shapes and negative examples.
	corpus["poetry"] = []labeledSample{
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\npython = '^3.12'\ncryptography = '^44.0.1'\n", 0, "cryptography"),
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\nPyOpenSSL = { extras = ['docs'], version = '~25.0', optional = true }\n", 0, "pyopenssl"),
		labeledSource("pyproject.toml", "[tool.poetry.group.compat.dependencies]\nPyNaCl = '>=1.5,<2'\n", 0, "pynacl"),
		labeledSource("pyproject.toml", "[tool.poetry.dev-dependencies]\nbcrypt = '4.2.*'\t# user passwords\n", 0, "bcrypt"),
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\ncryptography = { version = '^44.0', markers = \"python_version >= '3.12'\" }\npyjwt = '2.10.0'\n", 0, "cryptography", "pyjwt"),
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\npycryptodomex = {version = '~3.21', optional = true}\n", 0, "pycryptodomex"),
		labeledSource("pyproject.toml", "[tool.poetry]\nname = 'cryptography'\nversion = '1.0'\n", 0),
		labeledSource("pyproject.toml", "[tool.poetry.dependencies]\n\t# bcrypt = '^4.2'\nrequests = '^2.32'\n", 0),
		labeledSource("pyproject.toml", "[tool.poetry.urls]\ncryptography = 'https://fixture.invalid/package'\n", 0),
		labeledSource("pyproject.toml", "[tool.poetry.group.lint.dependencies]\nruff = '~0.9'\n", 0),
	}
	corpus["pip"] = []labeledSample{
		labeledSource("requirements.txt", "cryptography>=42,<45\n", 0, "cryptography"),
		labeledSource("requirements.txt", "PyJWT[crypto]==2.10.1\t# auth fixtures\n", 0, "pyjwt"),
		labeledSource("requirements.txt", "PyOpenSSL~=25.0; python_version >= '3.12'\n", 0, "pyopenssl"),
		labeledSource("requirements.txt", "PyNaCl==1.5.0 \\\n  --hash=sha256:aa \\\n  --hash=sha256:bb\n", 0, "pynacl"),
		labeledSource("requirements.txt", "\tbcrypt==4.3.0 --hash sha256:aa\n", 0, "bcrypt"),
		labeledSource("requirements.txt", "  passlib[bcrypt]\r\npycryptodome!=3.20,>=3.18\r\n", 0, "passlib", "pycryptodome"),
		labeledSource("requirements.txt", "\t# cryptography==44.0.1\nrequests>=2\n", 0),
		labeledSource("requirements.txt", "-r crypto-requirements.txt\n--require-hashes\n", 0),
		labeledSource("requirements.txt", "git+https://fixture.invalid/example#egg=cryptography\n", 0),
		labeledSource("requirements.txt", "requests==2.32.3 \\\n  --hash=sha256:aa\n", 0),
	}
	corpus["go.mod"] = []labeledSample{
		labeledSource("go.mod", "module fixture.invalid/a\r\n\r\nrequire ( // dependencies\r\n\tgolang.org/x/crypto v0.53.0 // indirect\r\n)\r\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/b\nrequire\tgolang.org/x/crypto\tv0.54.0\t// pinned\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/c\r\nrequire (\r\n    fixture.invalid/util v1.2.0\r\n    golang.org/x/crypto v0.52.0\r\n)\r\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/d\nrequire (\n\n\t// comment\n   golang.org/x/crypto v0.51.0\n) // end\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/e\nrequire fixture.invalid/other v0.1.2\nrequire golang.org/x/crypto v0.50.0\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/f\ngo 1.27\nrequire (\n\tgolang.org/x/crypto v0.49.0\n)\nreplace fixture.invalid/tool => ./tool\n", 0, "golang.org/x/crypto"),
		labeledSource("go.mod", "module fixture.invalid/g\nreplace golang.org/x/crypto => ./local\n", 0),
		labeledSource("go.mod", "module fixture.invalid/h\n\t// require golang.org/x/crypto v0.53.0\n", 0),
		labeledSource("go.mod", "module fixture.invalid/i\r\nexclude golang.org/x/crypto v0.53.0\r\n", 0),
		labeledSource("go.mod", "module fixture.invalid/j\nrequire (\n fixture.invalid/crypto v1.2.0 // unrelated\n)\n", 0),
	}
	corpus["nginx"] = append(corpus["nginx"],
		labeledSource("sites-enabled/default", "server {\n  listen 443 ssl;\n  server_name fixture.invalid;\n  ssl_protocols TLSv1 TLSv1.2;\n  location / { return 204; }\n}\n", 4, "legacy TLS", "TLS"),
		labeledSource("sites-available/customer", "server { listen 443 ssl; ssl_ciphers 'RC4-SHA'; }\n", 1, "RC4"),
		labeledSource("nginx.conf", "events {}\nhttp {\n include conf.d/*.conf;\n server { listen 80; return 204; }\n}\n", 0),
		labeledSource("sites-enabled/plain", "server {\n  listen 80;\n  return 301 https://fixture.invalid;\n}\n", 0),
		labeledSource("conf.d/settings.conf", "server {\n  ssl_ciphers HIGH:!EXPORT:!RC4;\n  set $notice 'ssl_protocols SSLv3';\n}\n", 0),
		labeledSource("nginx.conf", "http {\n server {\n ssl_protocols TLSv1.2 TLSv1.3; # allowed\n }\n}\n", 3, "TLS", "TLS"),
		labeledSource("sites-available/reverse-proxy", "server {\n  listen 443 ssl;\n  location /static/ { root /srv/fixture; }\n  ssl_protocols TLSv1.3;\n}\n", 4, "TLS"),
		labeledSource("conf.d/multi.conf", "server { listen 443 ssl; ssl_ciphers HIGH:!MD5; }\nserver { listen 8443 ssl; ssl_protocols TLSv1.2; }\n", 2, "TLS"),
		labeledSource("nginx.conf", "stream {\n server { listen 443; proxy_pass fixtures; }\n upstream fixtures { server 192.0.2.20:443; }\n}\n", 0),
		labeledSource("sites-enabled/cache", "server {\n  proxy_ssl_name fixture.invalid;\n  # ssl_ciphers RC4-SHA;\n  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n", 0),
	)
	corpus["apache"] = append(corpus["apache"],
		labeledSource("sites-available/ssl-vhost", "<VirtualHost *:443>\n ServerName fixture.invalid\n SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n</VirtualHost>\n", 3, "legacy TLS", "TLS", "TLS"),
		labeledSource("sites-enabled/local", "<VirtualHost *:443>\n SSLEngine on\n SSLCipherSuite 'RC4-SHA:!RC4'\n</VirtualHost>\n", 0),
		labeledSource("apache2.conf", "<IfModule mod_ssl.c>\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n</IfModule>\n", 2, "TLS", "TLS"),
		labeledSource("sites-enabled/plain", "<VirtualHost *:80>\n DocumentRoot /tmp/fixture\n</VirtualHost>\n", 0),
		labeledSource("mods-enabled/ssl.conf", "<IfModule mod_ssl.c>\n    SSLCipherSuite DES-CBC-SHA:SHA256\n</IfModule>\n", 2, "DES"),
		labeledSource("ssl.conf", "# SSLProtocol SSLv3\n<IfModule mod_ssl.c>\n  SSLEngine on\n</IfModule>", 0),
		labeledSource("sites-available/legacy", "<VirtualHost *:443>\n  ServerName fixture.invalid\n  <IfModule ssl_module>\n    SSLProtocol -all +TLSv1.2 +SSLv3\n  </IfModule>\n</VirtualHost>\n", 4, "legacy TLS", "TLS"),
		labeledSource("httpd.conf", "Listen 80\n<Directory \"/srv/fixture\">\n Require all granted\n</Directory>\n", 0),
		labeledSource("conf.d/tls-new.conf", "<IfModule mod_ssl.c>\n SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256\n SSLProtocol -all +TLSv1.3\n</IfModule>\n", 3, "TLS"),
		labeledSource("sites-enabled/report", "<VirtualHost *:443>\n  SSLEngine on\n  # SSLCipherSuite EXP-RC4-MD5\n  Header set X-Fixture \"SSLProtocol SSLv3\"\n</VirtualHost>\n", 0),
	)
	for group, samples := range corpus {
		t.Run(group, func(t *testing.T) {
			minimum := 30
			switch group {
			case "poetry", "pip", "go.mod":
				minimum = 10
			}
			if len(samples) < minimum {
				t.Fatalf("corpus has only %d cases, want at least %d", len(samples), minimum)
			}
			detected, missed, falsePositives := 0, 0, 0
			for i, sample := range samples {
				folder := t.TempDir()
				file := filepath.Join(folder, filepath.FromSlash(sample.file))
				if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(sample.source), 0600); err != nil {
					t.Fatal(err)
				}
				run := engine.NewRun("code", "synthetic", "v3")
				if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
					t.Fatal(err)
				}
				expected := map[string]int{}
				for _, want := range sample.wants {
					expected[want]++
				}
				for _, item := range run.Observations {
					key := item.Algorithm
					if item.Package != "" {
						key = item.Package
					}
					if expected[key] > 0 && (sample.line == 0 || item.Line == sample.line) {
						detected++
						expected[key]--
					} else {
						falsePositives++
						t.Errorf("case %d (%s) unexpected %s at line %d; expected %v at line %d", i+1, sample.file, key, item.Line, sample.wants, sample.line)
					}
				}
				for key, n := range expected {
					if n > 0 {
						missed += n
						t.Errorf("case %d (%s) missed %d %s", i+1, sample.file, n, key)
					}
				}
			}
			t.Log(fmt.Sprintf("%s: %d samples, %d detected, %d missed, %d false positives", group, len(samples), detected, missed, falsePositives))
		})
	}
}
