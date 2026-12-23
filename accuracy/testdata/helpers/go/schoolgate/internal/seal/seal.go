// Package seal encrypts documents before they go to a disk or to a backup.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Algorithm is the name that is stored next to every document.
type Algorithm string

const (
	AESGCM  Algorithm = "aes-256-gcm"
	XChaCha Algorithm = "xchacha20-poly1305"
)

const keySize = 32

// ErrShort is returned for a document that was cut off.
var ErrShort = errors.New("sealed document is too short")

// Sealer encrypts with one key.
type Sealer struct {
	alg  Algorithm
	aead cipher.AEAD
}

// New returns a sealer for the algorithm.
func New(alg Algorithm, key []byte) (*Sealer, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("key has %d bytes, not %d", len(key), keySize)
	}
	switch alg {
	case AESGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		return &Sealer{alg: alg, aead: aead}, err
	case XChaCha:
		aead, err := chacha20poly1305.NewX(key)
		return &Sealer{alg: alg, aead: aead}, err
	}
	return nil, fmt.Errorf("unknown algorithm %q", alg)
}

// Algorithm tells how this sealer encrypts.
func (s *Sealer) Algorithm() Algorithm { return s.alg }

// Seal encrypts a document. The name is bound to it, so that nobody can swap
// two documents.
func (s *Sealer) Seal(name string, document []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, document, []byte(name)), nil
}

// Open is the reverse of Seal.
func (s *Sealer) Open(name string, sealed []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, ErrShort
	}
	return s.aead.Open(nil, sealed[:n], sealed[n:], []byte(name))
}
