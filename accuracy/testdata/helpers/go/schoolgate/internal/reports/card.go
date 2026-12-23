// Package reports makes the report cards and signs them for other schools.
package reports

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Card is the report card of one pupil.
type Card struct {
	Pupil  string         `json:"pupil"`
	Term   string         `json:"term"`
	Marks  map[string]int `json:"marks"`
	Issued time.Time      `json:"issued"`
}

// Signed is a card as another school gets it.
type Signed struct {
	Card      json.RawMessage `json:"card"`
	Signature []byte          `json:"signature"`
}

// Office signs for the school.
type Office struct {
	key ed25519.PrivateKey
}

// OpenOffice reads the seed of the school from a file.
func OpenOffice(path string) (*Office, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s has %d bytes", path, len(seed))
	}
	return &Office{key: ed25519.NewKeyFromSeed(seed)}, nil
}

// Issue signs a card.
func (o *Office) Issue(c Card) (*Signed, error) {
	c.Issued = time.Now().UTC()
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return &Signed{Card: body, Signature: ed25519.Sign(o.key, body)}, nil
}

// Accept checks a card that a pupil brings from another school.
func Accept(school ed25519.PublicKey, s Signed) (*Card, error) {
	if !ed25519.Verify(school, s.Card, s.Signature) {
		return nil, errors.New("the card was not signed by that school")
	}
	var c Card
	return &c, json.Unmarshal(s.Card, &c)
}
