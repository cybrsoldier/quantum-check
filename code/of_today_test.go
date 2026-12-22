// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// AES and SHA-2 are listed and never count, however a file names them. A name
// that also stands for RSA, and old methods, count as before.
func TestMethodsOfTodayAreOnlyListed(t *testing.T) {
	for _, tc := range []struct{ file, source, listed, counted string }{
		{"a.go", "package a\nimport (\"crypto/aes\"; \"crypto/sha256\"; \"crypto/sha512\"; \"crypto/md5\")\nfunc f(k []byte) { aes.NewCipher(k); sha256.New(); sha512.New384(); md5.New() }\n", "AES SHA-256 SHA-512", "MD5"},
		{"a.py", "import hashlib\nhashlib.sha256(x); hashlib.new('sha512'); hashlib.sha256(x, usedforsecurity=False); hashlib.sha1(x)\n", "SHA-256 SHA-512 SHA-256", "SHA-1"},
		{"a.ts", "import { createHash } from 'crypto';\ncreateHash('sha256'); createHash('sha512'); createHash('md5');\n", "SHA-256 SHA-512", "MD5"},
		{"a.js", "const crypto = require('crypto');\ncrypto.createHash('sha256'); crypto.createHash('md5');\n", "SHA-256", "MD5"},
		{"mistake.js", "const crypto = require('crypto');\ncrypto.createHash('sha256'); crypto.createHash('md5');\nconst x = @@@ ;\n", "SHA-256", "MD5"},
		// This file does not say where the names come from.
		{"A.java", "class A { void f() throws Exception { Cipher.getInstance(\"AES/GCM/NoPadding\"); MessageDigest.getInstance(\"SHA-256\"); Mac.getInstance(\"HmacSHA256\"); Signature.getInstance(\"SHA256withRSA\"); } }\n",
			"AES SHA-256 HMAC-SHA-256", "SHA-256"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.source), 0o600); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun("code", "fixture", "of-today")
			if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
				t.Fatal(err)
			}
			listed, counted := "", ""
			for _, item := range run.Observations {
				switch {
				case item.Kind == engine.Inventory && !run.Counts(item) && !item.Ignored:
					listed += " " + item.Algorithm
				case run.Counts(item):
					counted += " " + item.Algorithm
				}
			}
			if listed != " "+tc.listed || counted != " "+tc.counted {
				t.Errorf("listed%s, counted%s", listed, counted)
			}
		})
	}
}
