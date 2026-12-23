// Package keys makes, saves and loads the keys that sign parcel labels.
package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

const defaultPartnerBits = 3072

// ErrNoKey is returned when a file has no key that we can use.
var ErrNoKey = errors.New("no usable key in file")

// NewDepotKey makes the key of one depot. The scanners of the depot have to
// know the curve, so the caller picks it.
func NewDepotKey(curve elliptic.Curve) (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(curve, rand.Reader)
}

// NewPartnerKey makes a key for a carrier that prints labels for us. Zero
// stands for the size that new partners get.
func NewPartnerKey(bits int) (*rsa.PrivateKey, error) {
	if bits == 0 {
		bits = defaultPartnerBits
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

// Save writes a key to a file that only this user can read.
func Save(path string, key any) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode key: %w", err)
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}

// LoadPartner reads the public key that a carrier sent us.
func LoadPartner(path string) (*rsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, ErrNoKey
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, ErrNoKey
	}
	return pub, nil
}
