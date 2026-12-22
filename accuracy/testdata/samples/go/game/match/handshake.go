package match

import (
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// Hello is the first packet that a player sends to the match server.
type Hello struct {
	Point []byte
	Encap []byte
}

type Client struct {
	scalar []byte
	decap  *mlkem.DecapsulationKey768
}

func NewClient() (*Client, Hello, error) {
	scalar := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, scalar); err != nil {
		return nil, Hello{}, err
	}
	point, err := curve25519.X25519(scalar, curve25519.Basepoint)
	if err != nil {
		return nil, Hello{}, err
	}
	decap, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, Hello{}, err
	}
	hello := Hello{Point: point, Encap: decap.EncapsulationKey().Bytes()}
	return &Client{scalar: scalar, decap: decap}, hello, nil
}

// Finish is called with the answer of the server.
func (c *Client) Finish(serverPoint, ciphertext []byte) (cipher.AEAD, error) {
	classic, err := curve25519.X25519(c.scalar, serverPoint)
	if err != nil {
		return nil, err
	}
	shared, err := c.decap.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	return packetCipher(append(shared, classic...))
}

func packetCipher(secret []byte) (cipher.AEAD, error) {
	key := make([]byte, 32)
	kdf := hkdf.New(sha256.New, secret, nil, []byte("match packets v2"))
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}
