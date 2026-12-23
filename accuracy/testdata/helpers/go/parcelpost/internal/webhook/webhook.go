// Package webhook checks the calls that carriers make when a parcel moves.
package webhook

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"strings"
)

// maxBody is far above the largest event that we have seen.
const maxBody = 1 << 20

// ErrBadSignature means that the call did not come from the carrier.
var ErrBadSignature = errors.New("signature does not match")

// Verifier knows how one carrier signs its calls.
type Verifier struct {
	header  string
	newHash func() hash.Hash
	secret  []byte
}

// NewVerifier returns the verifier of one carrier. Every carrier has a header
// and a hash of its own.
func NewVerifier(header string, newHash func() hash.Hash, secret []byte) *Verifier {
	return &Verifier{header: header, newHash: newHash, secret: secret}
}

// Read returns the body of the call when its signature is right.
func (v *Verifier) Read(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		return nil, err
	}
	sent := r.Header.Get(v.header)
	if i := strings.IndexByte(sent, '='); i >= 0 {
		sent = sent[i+1:]
	}
	want, err := hex.DecodeString(sent)
	if err != nil {
		return nil, ErrBadSignature
	}
	mac := hmac.New(v.newHash, v.secret)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), want) {
		return nil, ErrBadSignature
	}
	return body, nil
}
