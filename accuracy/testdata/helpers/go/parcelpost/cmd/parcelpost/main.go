package main

import (
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"example.com/parcelpost/internal/digest"
	"example.com/parcelpost/internal/keys"
	"example.com/parcelpost/internal/label"
	"example.com/parcelpost/internal/webhook"
)

func main() {
	addr := flag.String("addr", ":8080", "address to listen on")
	partner := flag.String("new-partner", "", "make a key for this carrier and stop")
	printer := flag.String("printer", "", "kind of label printer of the carrier: old or custom")
	archive := flag.String("archive", "", "print the fingerprint of this photo archive and stop")
	flag.Parse()

	if *archive != "" {
		log.Println(fingerprint(*archive))
		return
	}
	if *partner != "" {
		log.Println(newPartner(*partner, *printer))
		return
	}

	srv := &server{
		signers: map[string]*label.Signer{
			"inland":  mustSigner("inland", elliptic.P256()),
			"customs": mustSigner("customs", elliptic.P384()),
		},
		hooks: map[string]*webhook.Verifier{
			"northway": webhook.NewVerifier("X-Northway-Signature", sha256.New, hookSecret("NORTHWAY")),
			"bluevan":  webhook.NewVerifier("X-Bluevan-Hmac", sha1.New, hookSecret("BLUEVAN")),
			"pedalers": webhook.NewVerifier("X-Pedalers-Signature", sha256.New, hookSecret("PEDALERS")),
		},
	}
	log.Fatal(http.ListenAndServe(*addr, srv.routes()))
}

func mustSigner(depot string, curve elliptic.Curve) *label.Signer {
	s, err := label.NewSigner(depot, curve)
	if err != nil {
		log.Fatal(err)
	}
	return s
}

func hookSecret(carrier string) []byte {
	return []byte(os.Getenv("HOOK_SECRET_" + carrier))
}

func fingerprint(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return digest.Reader(f)
}

func newPartner(name, printer string) error {
	var key *rsa.PrivateKey
	var err error
	switch printer {
	case "old":
		key, err = keys.NewPartnerKey(2048)
	case "custom":
		bits, _ := strconv.Atoi(os.Getenv("PARTNER_KEY_BITS"))
		key, err = keys.NewPartnerKey(bits)
	default:
		key, err = keys.NewPartnerKey(0)
	}
	if err != nil {
		return err
	}
	return keys.Save(filepath.Join("partners", name+".pem"), key)
}
