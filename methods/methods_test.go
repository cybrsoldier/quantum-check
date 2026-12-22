// SPDX-License-Identifier: Apache-2.0

package methods

import "testing"

func TestNamesOfOtherToolsGiveTheMethodAndTheSize(t *testing.T) {
	for text, want := range map[string][2]string{
		"SHA256withRSA": {"RSA", ""}, "RSA-2048": {"RSA", "2048"}, "RSASSA-PSS-SHA512": {"RSA", ""}, "RS256": {"RSA", ""},
		"SHA384withECDSA": {"ECC", ""}, "ECDSA-secp256r1": {"ECC", "P-256"}, "EC-P-384": {"ECC", "P-384"}, "ES512": {"ECC", "P-521"}, "ES256K": {"ECC", "secp256k1"},
		"secp256k1": {"ECC", "secp256k1"}, "brainpoolP384r1": {"ECC", "brainpoolp384r1"},
		"AES128-GCM": {"AES", "128"}, "AES-256-CBC-HMAC-SHA512": {"AES", "256"}, "PBKDF2WithHmacSHA256": {"PBKDF2", ""}, "DESede": {"3DES", ""}, "DES": {"DES", ""}, "3DES": {"3DES", ""},
		"HMAC-SHA256": {"HMAC", "256"}, "SHA-512": {"SHA-2", "512"}, "SHA1": {"SHA-1", ""}, "SHA3-256": {"SHA-3", "256"}, "MD5": {"MD5", ""},
		"X25519MLKEM768": {"ML-KEM", "768"}, "Kyber1024": {"ML-KEM", "1024"}, "ML-DSA-65": {"ML-DSA", "65"}, "SLH-DSA-SHA2-128s": {"SLH-DSA", "128s"},
		"RS512": {"RSA", ""}, "PS512": {"RSA", ""}, "RSA-OAEP-512": {"RSA", ""}, "RSA-PKCS1-1.5-SHA-512-1024": {"RSA", "1024"}, "RSA-512": {"RSA", "512"},
		"conversationKey": {"", ""}, "universal-token": {"", ""}, "saveRSAKey": {"RSA", ""}, "DHKEM(X25519, HKDF-SHA256)": {"X25519", ""},
		"FFDH-3072": {"DH", "3072"}, "DH2048": {"DH", "2048"}, "ElGamal": {"ElGamal", ""}, "MQV": {"MQV", ""}, "ECMQV": {"ECC", ""}, "SM2": {"SM2", ""}, "MD2": {"MD2", ""}, "MD4": {"MD4", ""},
		"sntrup761x25519-sha512@openssh.com": {"NTRU Prime", ""}, "XMSS": {"XMSS", ""}, "Falcon-512": {"Falcon", ""}, "X-Wing": {"ML-KEM", ""},
		"DSA-1024": {"DSA", "1024"}, "ffdhe2048": {"DH", "2048"}, "Ed25519": {"Ed25519", ""}, "x25519": {"X25519", ""},
		"ChaCha20-Poly1305": {"ChaCha20", ""}, "TLSv1.2": {"TLS", ""}, "salt": {"", ""}, "description": {"", ""}, "": {"", ""},
	} {
		if got := Of(text); got != want[0] || Size(got, text) != want[1] {
			t.Errorf("%q is %q %q, want %q", text, got, Size(got, text), want)
		}
	}
}
