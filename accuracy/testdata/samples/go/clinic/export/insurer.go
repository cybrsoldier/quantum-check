// Package export writes the nightly claims file for the insurer. The format
// dates from 2004 and the insurer has no plan to change it.
package export

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"fmt"
	"io"
)

type Claim struct {
	Number string
	Des    string // short text for the statement, 40 characters at most
	Cents  int64
}

func buildBody(claims []Claim) []byte {
	var buf bytes.Buffer
	for _, c := range claims {
		fmt.Fprintf(&buf, "%s;%-40.40s;%012d\r\n", c.Number, c.Des, c.Cents)
	}
	fmt.Fprintf(&buf, "END;%X\r\n", md5.Sum(buf.Bytes()))
	return buf.Bytes()
}

func wrapKey(random io.Reader, insurerDER, fileKey []byte) ([]byte, error) {
	pub, err := x509.ParsePKCS1PublicKey(insurerDER)
	if err != nil {
		return nil, fmt.Errorf("insurer key: %w", err)
	}
	return rsa.EncryptOAEP(sha1.New(), random, pub, fileKey, nil)
}

func encryptBody(fileKey, iv, body []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(fileKey)
	if err != nil {
		return nil, err
	}
	pad := block.BlockSize() - len(body)%block.BlockSize()
	body = append(body, bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(body))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, body)
	return out, nil
}

// Job holds what the scheduler hands over for one night.
type Job struct {
	Random     io.Reader
	InsurerDER []byte
	FileKey    []byte
	IV         []byte
}

func (j Job) Write(w io.Writer, claims []Claim) error {
	head, err := wrapKey(j.Random, j.InsurerDER, j.FileKey)
	if err != nil {
		return err
	}
	body, err := encryptBody(j.FileKey, j.IV, buildBody(claims))
	if err != nil {
		return err
	}
	_, err = w.Write(append(append(head, j.IV...), body...))
	return err
}
