// Package label makes the text in the square code of a parcel label.
package label

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"example.com/parcelpost/internal/keys"
)

// Label is what a scanner has to know about a parcel.
type Label struct {
	Parcel   string `json:"parcel"`
	Postcode string `json:"postcode"`
	Grams    int    `json:"grams"`
}

func (l Label) text() []byte {
	return fmt.Appendf(nil, "%s|%s|%d", l.Parcel, l.Postcode, l.Grams)
}

// Signer signs the labels of one depot.
type Signer struct {
	depot string
	key   *ecdsa.PrivateKey
}

// NewSigner makes a signer with a fresh key.
func NewSigner(depot string, curve elliptic.Curve) (*Signer, error) {
	key, err := keys.NewDepotKey(curve)
	if err != nil {
		return nil, fmt.Errorf("depot %s: %w", depot, err)
	}
	return &Signer{depot: depot, key: key}, nil
}

// Sign returns the signature that is printed next to the text.
func (s *Signer) Sign(l Label) (string, error) {
	sum := sha256.Sum256(l.text())
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		return "", err
	}
	return s.depot + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Check tells if the signature belongs to the label.
func (s *Signer) Check(l Label, sig []byte) bool {
	sum := sha256.Sum256(l.text())
	return ecdsa.VerifyASN1(&s.key.PublicKey, sum[:], sig)
}

// CheckPartner does the same for a label that a carrier printed.
func CheckPartner(pub *rsa.PublicKey, l Label, sig []byte) error {
	sum := sha256.Sum256(l.text())
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
}
