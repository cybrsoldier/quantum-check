// Package accounts checks who comes in: pupils with a PIN, teachers and
// parents with a password.
package accounts

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"

	"golang.org/x/crypto/pbkdf2"
)

type settings struct {
	newHash func() hash.Hash
	rounds  int
}

// Option changes how a secret is derived.
type Option func(*settings)

// WithHash takes another hash than the usual one.
func WithHash(newHash func() hash.Hash) Option {
	return func(s *settings) { s.newHash = newHash }
}

// WithRounds takes another number of rounds than the usual one.
func WithRounds(n int) Option {
	return func(s *settings) { s.rounds = n }
}

// Derive turns a secret into the bytes that we keep.
func Derive(secret string, salt []byte, options ...Option) []byte {
	s := settings{newHash: sha256.New, rounds: 600_000}
	for _, option := range options {
		option(&s)
	}
	return pbkdf2.Key([]byte(secret), salt, s.rounds, 32, s.newHash)
}

// CheckPIN is for the pupils at the door clocks.
func CheckPIN(pin string, salt, want []byte) bool {
	return same(Derive(pin, salt), want)
}

// CheckTeacher is for the staff, whose accounts can change marks.
func CheckTeacher(password string, salt, want []byte) bool {
	return same(Derive(password, salt, WithHash(sha512.New), WithRounds(210_000)), want)
}

func same(got, want []byte) bool {
	return subtle.ConstantTimeCompare(got, want) == 1
}
