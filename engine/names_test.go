// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"strings"
	"testing"
)

// The name of an algorithm that 0.7.0 did not know keeps its old match key.
func TestMatchKeyOfNewNames(t *testing.T) {
	old := MatchKey(Observation{Source: "pem_public_key", Algorithm: "unknown public key algorithm"}, "a.pem", "f")
	for _, name := range []string{"DSA", "X25519"} {
		if MatchKey(Observation{Source: "pem_public_key", Algorithm: name}, "a.pem", "f") != old {
			t.Errorf("%s: an old baseline does not match", name)
		}
		if MatchKey(Observation{Source: "go_source", Algorithm: name}, "a.pem", "f") == old {
			t.Errorf("%s: a finding in code has the same key", name)
		}
	}
}

// A curve that has a name since 0.22.0 keeps the key from before.
func TestMatchKeyOfRareCurves(t *testing.T) {
	old := MatchKey(Observation{Source: "python_source", Algorithm: "ECC"}, "a.py", "line")
	if MatchKey(Observation{Source: "python_source", Algorithm: "ECC", Parameter: "sect571r1", Bits: 571}, "a.py", "line") != old {
		t.Error("an old baseline does not match")
	}
	if MatchKey(Observation{Source: "python_source", Algorithm: "ECC", Parameter: "P-256", Bits: 256}, "a.py", "line") == old {
		t.Error("P-256 had a name before")
	}
}

func TestSensitiveName(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, "a/.env.local": true, ".env_prod": true, ".envs/a.py": true, ".envrc": true, ".envfile": true, "a/.envvars": true, "a.keystore": true, "a.keypair": true, "prod.env.js": true,
		"server.key": true, "server.key.old": true, "keys/a.pem": true, "a.p12": true, "a.pfx": true, ".npmrc": true, "id_rsa": true, "id_ed25519.pub": true,
		"secrets.json": true, "credentials": true, "secrets/a.json": true, "secrets/": true, "secrets.js/": true, "secrets/.env": true, "secrets/a.key.js": true, ".env/a.go": true, "keys.pem/a.go": true, "my-private-key.txt": true, "Secret.java/a.txt": true,
		"src/SecretKey.java": false, "secrets/a.go": false, "com/acme/credentials/Store.kt": false, "src/CredentialManager.kt": false, "secrets.gradle.kts": false, "credentials.py": false, "id_rsa.go": false, "secrets.spec.ts": false, "src/secret_key.c": false, "SecretKey.hpp": false, "src/Credential.php": false, "src/SecretVault.sol": false, "secrets.mk": true,
		"db/migrate/add_secret_to_hooks.rb": false, "lib/tasks/secret.rake": false, "credentials/config.ru": false, "client-secret.gemspec": false, "credentials/Rakefile": false, "Sources/SecretStore.swift": false, "pages/SecretForm.vue": false, "Credentials.svelte": false, "Secret.swift/a.json": true,
		"config/secrets.yml.erb": true, "config/credentials.yml.enc": true, "config/credentials/production.key": true, "secrets/server.key.rb": true, "secrets/Gemfile": true, "secrets/Profile": true, "Secrets.plist": true, "Secrets.xcconfig": true, "secrets/a.rbx": true,
		"Media.Keyframes/a.cs": false, "App.Environment/a.cs": false, "a.keyboard": false, "envoy.yaml": false,
	} {
		if got := SensitiveName(name); got != want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// These got a better name after 0.10.0, and an old baseline still knows them.
// Names of servers can end with .ru too.
func TestKeysOfRussianServers(t *testing.T) {
	for name, want := range map[string]bool{
		"deploy/id_rsa.example.ru": true, "certs/client-secret.example.ru": true, "secrets/config.ru": false, "secrets/admin.config.ru": false, "secrets/token.rb": false, "app/shop.ru": false,
		"sites-enabled/client-secret.example.rs": true, "etc/nginx/sites-available/secret.example.cc": true, "nginx/conf.d/secret.py": true, "sites-enabled/shop.example.rs": false,
		"src/secret.pb.cc": false, "src/secret.v1.rs": false, "app/secret.service.ts": false, "my-sites-enabled/secret.py": false,
	} {
		if SensitiveName(name) != want {
			t.Errorf("%s: %t", name, !want)
		}
	}
}

func TestMatchKeyAfterBetterNames(t *testing.T) {
	for _, pair := range [][2]Observation{
		{{Source: "go_source", Algorithm: "DES"}, {Source: "go_source", Algorithm: "3DES"}},
		{{Source: "pem_certificate", Algorithm: "unknown public key algorithm"}, {Source: "pem_certificate", Algorithm: "ML-DSA", Parameter: "65"}},
	} {
		if MatchKey(pair[0], "a", "f") != MatchKey(pair[1], "a", "f") {
			t.Errorf("%s is not found as %s", pair[1].Algorithm, pair[0].Algorithm)
		}
	}
	if MatchKey(Observation{Source: "python_source", Algorithm: "DES"}, "a", "f") == MatchKey(Observation{Source: "python_source", Algorithm: "3DES"}, "a", "f") {
		t.Error("two methods have one key")
	}
}

// Swift names files after the type and what they add, as in Data+Hash.swift.
func TestNamesThatAreShown(t *testing.T) {
	for name, shown := range map[string]bool{
		"src/a.go": true, "Sources/Data+Hash.swift": true, "src/routes/+page.svelte": true, "include/c++/a.hpp": true, "@scope/a-b_c.js": true,
		"My App/a b.swift": true, "app/(shop)/[id]/a.ts": true, "app/api/auth/[...nextauth]/route.ts": true, "routes/$user.tsx": true, "Téléchargements/clé.py": true, "使用说明/a.py": true,
		"My App/Data+Secret.json": false, "a\u202eb.go": false, "a\u00a0b.go": false, "a\u200bb.go": false, "a\tb.go": false, "a\xffb.go": false, "a:b.go": false, "a,b.go": false,
		"a|b.go": false, "a<b>.go": false, "a\"b.go": false, "a'b.go": false, "a&b.go": false, `a\b.go`: false,
		"Data+Secret.json": false, "a%2Bb.go": false, "a`b.go": false, "a\nb.go": false, "a=b.go": false, strings.Repeat("a", 241): false,
	} {
		if got := Locator(name, true); got == name != shown {
			t.Errorf("%q is written as %q", name, got)
		}
		if got := Locator(name, false); !HiddenLocator(got) {
			t.Errorf("%q is shown although nobody asked", name)
		}
	}
}

func TestNamesOfHMAC(t *testing.T) {
	for _, one := range [][3]string{
		{"SHA-1", "mac", "HMAC-SHA-1"}, {"MD5", "mac", "HMAC-MD5"}, {"SHA-512/256", "mac", "HMAC-SHA-512/256"}, {"SHA3-256", "mac", "HMAC-SHA3-256"},
		{"HMAC-SHA-256", "mac", "HMAC-SHA-256"}, {"HMAC", "mac", "HMAC"}, {"CMAC", "mac", "CMAC"}, {"BLAKE2b", "mac", "BLAKE2b"}, {"", "mac", ""},
		{"SHA-1", "signature", "SHA-1"}, {"MD5", "", "MD5"},
	} {
		if got := HMACName(one[0], one[1]); got != one[2] {
			t.Errorf("%s for %s is %q, want %q", one[0], one[1], got, one[2])
		}
	}
}
