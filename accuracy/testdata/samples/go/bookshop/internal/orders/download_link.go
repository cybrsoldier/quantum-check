package orders

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuer = "https://shop.example.com"

var ErrLinkExpired = errors.New("download link has expired")

// DownloadClaims travel in the link that a reader gets for a bought e-book.
type DownloadClaims struct {
	OrderID string `json:"order"`
	Title   string `json:"title"`
	jwt.RegisteredClaims
}

type LinkService struct {
	key    any
	pub    any
	keyID  string
	expiry time.Duration
}

func NewLinkService(keyPath, pubPath, keyID string) (*LinkService, error) {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse signing key: %w", err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	pub, err := jwt.ParseRSAPublicKeyFromPEM(pubPEM)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	return &LinkService{key: key, pub: pub, keyID: keyID, expiry: 48 * time.Hour}, nil
}

func (s *LinkService) Create(orderID, title string) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, DownloadClaims{
		OrderID: orderID,
		Title:   title,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.expiry)),
		},
	})
	token.Header["kid"] = s.keyID
	return token.SignedString(s.key)
}

func (s *LinkService) Check(link string) (*DownloadClaims, error) {
	var claims DownloadClaims
	_, err := jwt.ParseWithClaims(link, &claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "RS256" {
			return nil, fmt.Errorf("unexpected method %q", t.Method.Alg())
		}
		return s.pub, nil
	}, jwt.WithIssuer(issuer))
	if errors.Is(err, jwt.ErrTokenExpired) {
		return nil, ErrLinkExpired
	}
	return &claims, err
}
