package webhook

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
)

// Partner is one entry of partners.json. Each web shop has its own.
type Partner struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
	Header string `json:"header"`
	Secret string `json:"-"`
}

var digests = map[string]func() hash.Hash{
	"sha1":   sha1.New,
	"sha256": sha256.New,
	"sha512": sha512.New,
}

func LoadPartners(path string) (map[string]Partner, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []Partner
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	partners := make(map[string]Partner, len(list))
	for _, p := range list {
		if _, ok := digests[p.Digest]; !ok {
			return nil, fmt.Errorf("partner %s: digest %q is not supported", p.ID, p.Digest)
		}
		p.Secret = os.Getenv("PARTNER_SECRET_" + p.ID)
		partners[p.ID] = p
	}
	return partners, nil
}

// ReadBody returns the body of a status update after the header was checked.
func (p Partner) ReadBody(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	want, err := hex.DecodeString(r.Header.Get(p.Header))
	if err != nil {
		return nil, err
	}
	mac := hmac.New(digests[p.Digest], []byte(p.Secret))
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), want) {
		return nil, fmt.Errorf("partner %s: header does not match the body", p.ID)
	}
	return body, nil
}
