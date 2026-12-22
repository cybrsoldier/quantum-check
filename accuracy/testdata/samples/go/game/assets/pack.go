package assets

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"

	"golang.org/x/crypto/blake2b"
)

type File struct {
	Path string `json:"path"`
	Sum  []byte `json:"sum"`
	CRC  uint32 `json:"crc"`
}

// Pack describes one downloadable level and its entry in the credits.
type Pack struct {
	Name      string `json:"name"`
	Signature string `json:"signature_image"`
	Files     []File `json:"files"`
}

// Publish is run by the build server and returns the pack file and its seal.
func Publish(p Pack, seed []byte) (body, seal []byte, err error) {
	body, err = json.Marshal(p)
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	return body, ed25519.Sign(key, body), nil
}

func Open(body, seal, publisher []byte) (*Pack, error) {
	if !ed25519.Verify(publisher, body, seal) {
		return nil, errors.New("pack was not published by us")
	}
	var p Pack
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	for _, f := range p.Files {
		data, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, err
		}
		if sum := blake2b.Sum256(data); !bytes.Equal(sum[:], f.Sum) {
			return nil, fmt.Errorf("%s is damaged", f.Path)
		}
	}
	return &p, nil
}

// QuickCheck is good enough between two levels.
func QuickCheck(data []byte, f File) bool {
	return crc32.ChecksumIEEE(data) == f.CRC
}
