package secure

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuer = "kitefall.example.com"

// Claims is what our tokens say about a player.
type Claims struct {
	Region string `json:"region,omitempty"`
	jwt.RegisteredClaims
}

// NewToken makes a token for a player. Who has to read the token decides about
// the method: our own servers share a key, the region servers do not.
func NewToken(method jwt.SigningMethod, key any, player, region string, life time.Duration) (string, error) {
	now := time.Now().UTC()
	token := jwt.NewWithClaims(method, Claims{
		Region: region,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   player,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(life)),
		},
	})
	return token.SignedString(key)
}

// SessionPlayer returns the player of a session token.
func SessionPlayer(token string, master []byte) (string, error) {
	key, err := SessionKey(master)
	if err != nil {
		return "", err
	}
	var claims Claims
	_, err = jwt.ParseWithClaims(token, &claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(issuer))
	if err != nil {
		return "", fmt.Errorf("session: %w", err)
	}
	return claims.Subject, nil
}

// SessionKey is the key that all our own servers use for sessions.
func SessionKey(master []byte) ([]byte, error) {
	return subkey(master, "session", 32)
}
