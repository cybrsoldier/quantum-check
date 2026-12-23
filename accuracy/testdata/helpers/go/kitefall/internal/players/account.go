// Package players keeps the accounts of the game.
package players

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"example.com/kitefall/internal/secure"
)

// Account is one player.
type Account struct {
	Name   string
	Secret string // salt and hash, or the older form of the first season
}

// New makes the account of a player who is here for the first time.
func New(name, password string) (*Account, error) {
	a := &Account{Name: name}
	return a, a.SetPassword(password)
}

// SetPassword replaces the password of the player.
func (a *Account) SetPassword(password string) error {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	enc := base64.RawStdEncoding
	a.Secret = enc.EncodeToString(salt) + ":" + enc.EncodeToString(stretch(password, salt))
	return nil
}

// Login returns a session token when the password is right.
func (a *Account) Login(password string, master []byte) (string, bool) {
	if !a.matches(password) {
		return "", false
	}
	if a.old() {
		_ = a.SetPassword(password)
	}
	key, err := secure.SessionKey(master)
	if err != nil {
		return "", false
	}
	token, err := secure.NewToken(jwt.SigningMethodHS256, key, a.Name, "", 12*time.Hour)
	return token, err == nil
}

func (a *Account) old() bool {
	return strings.HasPrefix(a.Secret, "$2")
}

func (a *Account) matches(password string) bool {
	if a.old() {
		return bcrypt.CompareHashAndPassword([]byte(a.Secret), []byte(password)) == nil
	}
	first, second, _ := strings.Cut(a.Secret, ":")
	salt, err := base64.RawStdEncoding.DecodeString(first)
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(second)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(stretch(password, salt), want) == 1
}

func stretch(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
}
