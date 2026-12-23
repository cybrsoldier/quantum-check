// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

func TestFixFor(t *testing.T) {
	for _, tc := range []struct {
		item Observation
		want string
	}{
		{Observation{Source: "go_source", Algorithm: "RSA", Purpose: "key_generation", Result: AtRisk}, "go"},
		{Observation{Source: "go_source", Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Result: AtRisk}, "small-keys"},
		{Observation{Source: "go_source", Algorithm: "ECC", Purpose: "signature", Result: AtRisk}, "signatures"},
		{Observation{Source: "java_source", Algorithm: "ECC", Purpose: "key_establishment", Result: AtRisk}, "java"},
		{Observation{Source: "javascript", Algorithm: "DH", Purpose: "key_establishment", Result: AtRisk}, "node"},
		{Observation{Source: "python_source", Algorithm: "X25519", Purpose: "key_generation", Result: AtRisk}, "python"},
		{Observation{Source: "rust_source", Algorithm: "X25519", Purpose: "key_generation", Result: AtRisk}, "rust"},
		{Observation{Source: "rust_source", Algorithm: "MD5", Purpose: "unknown", Result: Unknown}, "old-hashes"},
		{Observation{Source: "rust_source", Algorithm: "ECC", Purpose: "signature", Result: AtRisk}, "signatures"},
		{Observation{Source: "php_source", Algorithm: "RSA", Purpose: "key_generation", Result: AtRisk}, "php"},
		{Observation{Source: "php_source", Algorithm: "MD5", Purpose: "unknown", Result: Unknown}, "old-hashes"},
		{Observation{Source: "c_source", Algorithm: "RSA", Purpose: "key_generation", Result: AtRisk}, "c"},
		{Observation{Source: "native_program", Algorithm: "RSA", Purpose: "key_generation", Result: AtRisk}, "c"},
		{Observation{Source: "solidity_source", Algorithm: "RSA", Purpose: "key_generation", Result: AtRisk}, ""},
		{Observation{Source: "csharp_source", Algorithm: "SHA-1", Purpose: "unknown", Result: Unknown}, "old-hashes"},
		{Observation{Source: "csharp_source", Algorithm: "ECC", Purpose: "key_establishment", Result: AtRisk}, "csharp"},
		{Observation{Source: "csharp_source", Algorithm: "ECC", Purpose: "signature", Result: AtRisk}, "signatures"},
		{Observation{Source: "dotnet_program", Algorithm: "RSA", Purpose: "unknown", Result: AtRisk}, "csharp"},
		{Observation{Source: "java_source", Algorithm: "DESEDE", Purpose: "unknown", Result: AtRisk}, "old-ciphers"},
		{Observation{Source: "java_source", Algorithm: "AES", Purpose: "unknown", Result: Unknown}, ""},
		{Observation{Source: "go_source", Algorithm: "ML-KEM", Purpose: "key_establishment", Result: Unknown}, ""},
		{Observation{Source: "go_source", Algorithm: "SHA-256", Purpose: "unknown", Result: Unknown}, ""},
		{Observation{Source: "server_settings", Algorithm: "legacy TLS", Purpose: "protocol_configuration", Result: AtRisk, Fix: "nginx"}, "nginx"},
		{Observation{Source: "server_settings", Algorithm: "legacy TLS", Purpose: "protocol_configuration", Result: AtRisk}, ""},
		{Observation{Source: "server_settings", Algorithm: "TLS", Purpose: "protocol_configuration", Result: Unknown, Fix: "nginx"}, ""},
		{Observation{Source: "certificate_signature", Algorithm: "SHA-1", Purpose: "signature", Result: AtRisk}, "signatures"},
		{Observation{Source: "pem_certificate", Algorithm: "RSA", Bits: 1024, Purpose: "peer_authentication", Result: AtRisk}, "signatures"},
		{Observation{Source: "pem_public_key", Algorithm: "RSA", Bits: 1024, Purpose: "key_material", Result: AtRisk}, "small-keys"},
	} {
		tc.item.ReplaceWith = Replacement(tc.item)
		if got := FixFor(tc.item); got != tc.want {
			t.Errorf("%s %s %s: %q, want %q", tc.item.Source, tc.item.Algorithm, tc.item.Purpose, got, tc.want)
		}
	}
}
