// Package secure has the few functions of the game server that touch keys.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Options says what a box is for.
type Options struct {
	Purpose string
	KeySize int // in bytes, 32 when it is zero
}

// Box keeps small pieces of game state away from curious players.
type Box struct {
	aead cipher.AEAD
}

// NewBox makes a box with a key of its own, so that the boxes for different
// purposes cannot open each other.
func NewBox(master []byte, opts Options) (*Box, error) {
	if opts.KeySize == 0 {
		opts.KeySize = 32
	}
	key, err := subkey(master, opts.Purpose, opts.KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plain and puts the nonce in front of it.
func (b *Box) Seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, nil), nil
}

// Open is the reverse of Seal.
func (b *Box) Open(sealed []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed state is too short")
	}
	return b.aead.Open(nil, sealed[:n], sealed[n:], nil)
}

func subkey(master []byte, purpose string, size int) ([]byte, error) {
	key := make([]byte, size)
	_, err := io.ReadFull(hkdf.New(sha256.New, master, nil, []byte(purpose)), key)
	return key, err
}
