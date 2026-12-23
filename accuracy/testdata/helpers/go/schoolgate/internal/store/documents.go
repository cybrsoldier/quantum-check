// Package store keeps the documents of the pupils: letters, photos, consent
// forms.
package store

import (
	"crypto/sha1"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"example.com/schoolgate/internal/accounts"
	"example.com/schoolgate/internal/seal"
)

// Documents is a folder of sealed files.
type Documents struct {
	folder string
	sealer *seal.Sealer
}

// NewDocuments opens a folder.
func NewDocuments(folder string, sealer *seal.Sealer) *Documents {
	return &Documents{folder: folder, sealer: sealer}
}

// Put keeps a document of a pupil.
func (d *Documents) Put(name string, document []byte) error {
	sealed, err := d.sealer.Seal(name, document)
	if err != nil {
		return err
	}
	return os.WriteFile(d.path(name), sealed, 0o600)
}

// Get returns a document that Put has kept.
func (d *Documents) Get(name string) ([]byte, error) {
	sealed, err := os.ReadFile(d.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("no document called " + name)
	}
	if err != nil {
		return nil, err
	}
	return d.sealer.Open(name, sealed)
}

// Unlock checks the code word that a parent chose in the program we had
// before. Its database came with the salts and hashes.
func Unlock(word string, salt, want []byte) bool {
	got := accounts.Derive(word, salt, accounts.WithHash(sha1.New), accounts.WithRounds(10_000))
	return string(got) == string(want)
}

func (d *Documents) path(name string) string {
	return filepath.Join(d.folder, strings.ReplaceAll(name, "/", "_")+"."+string(d.sealer.Algorithm()))
}
