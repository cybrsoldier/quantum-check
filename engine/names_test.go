// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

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

func TestSensitiveName(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, "a/.env.local": true, ".env_prod": true, ".envs/a.py": true, ".envrc": true, ".envfile": true, "a/.envvars": true, "a.keystore": true, "a.keypair": true, "prod.env.js": true,
		"server.key": true, "server.key.old": true, "keys/a.pem": true, "a.p12": true, "a.pfx": true, ".npmrc": true, "id_rsa": true, "id_ed25519.pub": true,
		"secrets.json": true, "credentials": true, "secrets/a.go": true, "my-private-key.txt": true, "Secret.java/a.txt": true,
		"src/SecretKey.java": false, "credentials.py": false, "id_rsa.go": false, "secrets.spec.ts": false, "src/secret_key.c": false, "SecretKey.hpp": false, "src/Credential.php": false, "secrets.mk": true,
		"Media.Keyframes/a.cs": false, "App.Environment/a.cs": false, "a.keyboard": false, "envoy.yaml": false,
	} {
		if got := SensitiveName(name); got != want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
