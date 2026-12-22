package records

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
)

const recordKeyLen = 32

var newHash = sha512.New384

// Sealer prepares visit notes for the database. The notes of one patient can
// not be opened with the number of another.
type Sealer struct {
	clinicKey []byte
}

func NewSealer(clinicKey []byte) (*Sealer, error) {
	if len(clinicKey) < recordKeyLen {
		return nil, errors.New("clinic key is too short")
	}
	return &Sealer{clinicKey: clinicKey}, nil
}

func (s *Sealer) forPatient(patientID string) (cipher.AEAD, error) {
	key, err := hkdf.Key(newHash, s.clinicKey, nil, "visit-notes/"+patientID, recordKeyLen)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Sealer) Seal(patientID string, note []byte) ([]byte, error) {
	aead, err := s.forPatient(patientID)
	if err != nil {
		return nil, fmt.Errorf("patient %s: %w", patientID, err)
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(note)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, note, []byte(patientID)), nil
}

func (s *Sealer) Open(patientID string, sealed []byte) ([]byte, error) {
	aead, err := s.forPatient(patientID)
	if err != nil {
		return nil, fmt.Errorf("patient %s: %w", patientID, err)
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("record is cut short")
	}
	nonce, body := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	return aead.Open(nil, nonce, body, []byte(patientID))
}
