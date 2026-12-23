// Package digest makes the fingerprints of files that we exchange with carriers.
package digest

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
)

// Reader returns the fingerprint of everything in r.
func Reader(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("read content: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Bytes is Reader for content that is in memory already.
func Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Named returns the fingerprint in the form that a carrier asks for in its
// contract.
func Named(name string, data []byte) ([]byte, error) {
	var h hash.Hash
	switch name {
	case "md5":
		h = md5.New()
	case "sha1":
		h = sha1.New()
	case "sha256":
		h = sha256.New()
	default:
		return nil, fmt.Errorf("no fingerprint called %q", name)
	}
	h.Write(data)
	return h.Sum(nil), nil
}
