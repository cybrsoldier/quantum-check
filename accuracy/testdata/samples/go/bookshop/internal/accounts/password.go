package accounts

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	schemeImported = 1 // accounts that came from the old shop
	schemeSecond   = 2
	schemeCurrent  = 3
)

var ErrWrongPassword = errors.New("wrong email or password")

type Credential struct {
	Scheme int
	Salt   []byte
	Value  []byte
}

type params struct {
	time    uint32
	memory  uint32
	threads uint8
	keyLen  uint32
}

var defaults = params{time: 3, memory: 64 * 1024, threads: 2, keyLen: 32}

func derive(password string, salt []byte, p params) []byte {
	return argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, p.keyLen)
}

// NewCredential is used at sign up and when a customer picks a new password.
func NewCredential(password string) (Credential, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Credential{}, err
	}
	return Credential{Scheme: schemeCurrent, Salt: salt, Value: derive(password, salt, defaults)}, nil
}

// Check compares the password and tells the caller if the stored value is due
// for an upgrade.
func (c Credential) Check(password string) (upgrade bool, err error) {
	switch c.Scheme {
	case schemeImported:
		got, err := pbkdf2.Key(sha256.New, password, c.Salt, 120_000, 32)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare(got, c.Value) != 1 {
			return false, ErrWrongPassword
		}
		return true, nil
	case schemeSecond:
		if bcrypt.CompareHashAndPassword(c.Value, []byte(password)) != nil {
			return false, ErrWrongPassword
		}
		return true, nil
	case schemeCurrent:
		if subtle.ConstantTimeCompare(derive(password, c.Salt, defaults), c.Value) != 1 {
			return false, ErrWrongPassword
		}
		return false, nil
	}
	return false, errors.New("unknown credential scheme")
}

// StaffPIN stores the short code for the till. The tills still run release 4,
// which can only read this format.
func StaffPIN(pin string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(pin), 12)
}
